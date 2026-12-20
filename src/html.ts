/**
 * Strictly O(N), XSS-safe HTML helpers, Lume template filters, declarative
 * `<paymos-checkout>` / `data-paymos-checkout` markup expander, and build-time
 * Secret Leak Guard for `lume-paymos` (`@paymos/lume`).
 *
 * Security invariants:
 * - Zero raw unsanitized innerHTML injection; every emitted attribute & text node is HTML-escaped.
 * - Fail-closed Hosted Checkout URL allowlist (`https://checkout.paymos.io/invoice/{id}` and
 *   `https://pay.paymos.io/i/{id}`) enforced after decoding HTML entities in markup attributes.
 * - `XAUT` is explicitly labeled **gold-backed** (ERC20 only, 6 decimals), never a stablecoin.
 * - Build-time O(N) Secret Leak Guard prevents Paymos API keys, signing secrets, webhook secrets,
 *   webhook signatures, or auth headers from shipping in generated static HTML.
 */

import {
  assertCheckoutUrl,
  getCompatibleNetworksForAsset,
  getInvoiceStatusCategory,
  isAssetCompatibleWithNetwork,
  isPaymosCryptoAsset,
  isPaymosCurrency,
  isPaymosDepositNetwork,
  isPaymosFiatCurrency,
  isPaymosGoldBackedAsset,
  isPaymosInvoiceStatus,
  isPaymosStablecoin,
  isPaymosWithdrawalNetwork,
  parseDecimalAmount,
  PAYMOS_DEPOSIT_NETWORKS,
  PAYMOS_NETWORK_DISPLAY_NAMES,
  PAYMOS_WITHDRAWAL_NETWORKS,
  type PaymosDepositNetwork,
  type PaymosInvoiceStatus,
} from "./catalog.ts";
import { PaymosSecretLeakError } from "./problemDetails.ts";
import {
  containsControlChar,
  containsLoneSurrogate,
  containsSecretOrCredential,
  isWellFormedUtf8String,
  redactSecrets,
  sanitizeForDisplay,
  toAsciiLowerCase,
} from "./redactor.ts";
import type { PaymosCheckoutButtonInput } from "./types.ts";

const SAFE_CSS_CLASS_RE = /^[A-Za-z0-9 _-]{1,200}$/;
const MAX_CLASS_NAME_LENGTH = 200;
const MAX_LABEL_LENGTH = 120;
const MAX_HTML_INPUT_LENGTH = 16 * 1024 * 1024; // 16 MiB safety cap
const PAYMOS_CHECKOUT_MARKER_RE = /paymos-checkout/i;
const REDACTED_MARKER = "[REDACTED]";

const NAMED_HTML_ENTITIES: Readonly<Record<string, string>> = Object.freeze({
  amp: "&",
  lt: "<",
  gt: ">",
  quot: '"',
  apos: "'",
  colon: ":",
  equals: "=",
  lowbar: "_",
  sol: "/",
  bsol: "\\",
  plus: "+",
  hyphen: "-",
  dash: "-",
  period: ".",
  comma: ",",
  semi: ";",
  tab: "\t",
  newline: "\n",
  nbsp: " ",
  lpar: "(",
  rpar: ")",
  lsqb: "[",
  rsqb: "]",
  lcub: "{",
  rcub: "}",
  num: "#",
  percnt: "%",
  quest: "?",
  excl: "!",
  commat: "@",
  dollar: "$",
  ast: "*",
  tilde: "~",
  verbar: "|",
  hat: "^",
  grave: "`",
});

const INVOICE_STATUS_LABELS: Readonly<Record<PaymosInvoiceStatus, string>> = Object.freeze({
  awaiting_client: "Awaiting Client",
  awaiting_payment: "Awaiting Payment",
  confirming: "Confirming",
  underpaid_waiting: "Underpaid (Waiting)",
  paid: "Paid",
  paid_over: "Paid (Overpaid)",
  underpaid: "Underpaid",
  expired: "Expired",
  cancelled: "Cancelled",
});

const ALLOWED_CUSTOM_TAG_ATTRS: ReadonlySet<string> = new Set([
  "url",
  "payment-url",
  "hosted-checkout-url",
  "invoice-id",
  "label",
  "amount",
  "currency",
  "network",
  "class",
  "target",
  "show-badges",
]);

const ALLOWED_DATA_CONTAINER_TAGS: ReadonlySet<string> = new Set([
  "div",
  "section",
  "aside",
  "span",
  "p",
  "article",
  "figure",
]);

const RAW_TEXT_HTML_TAGS: ReadonlySet<string> = new Set([
  "script",
  "style",
  "textarea",
  "title",
]);

/** Strictly escapes HTML text and attribute content after scrubbing control chars and secrets. */
export function escapeHtml(input: unknown): string {
  if (typeof input !== "string" || input.length === 0) return "";
  const safe = sanitizeForDisplay(input);
  let out = "";
  let last = 0;
  for (let i = 0; i < safe.length; i += 1) {
    let replacement: string | undefined;
    switch (safe.charCodeAt(i)) {
      case 0x26: // &
        replacement = "&amp;";
        break;
      case 0x3c: // <
        replacement = "&lt;";
        break;
      case 0x3e: // >
        replacement = "&gt;";
        break;
      case 0x22: // "
        replacement = "&quot;";
        break;
      case 0x27: // '
        replacement = "&#39;";
        break;
      case 0x60: // `
        replacement = "&#96;";
        break;
      default:
        break;
    }
    if (replacement !== undefined) {
      if (i > last) out += safe.slice(last, i);
      out += replacement;
      last = i + 1;
    }
  }
  if (last === 0) return safe;
  if (last < safe.length) out += safe.slice(last);
  return out;
}

function isAsciiHexDigit(code: number): boolean {
  return (
    (code >= 0x30 && code <= 0x39) ||
    (code >= 0x41 && code <= 0x46) ||
    (code >= 0x61 && code <= 0x66)
  );
}

function isAsciiDigit(code: number): boolean {
  return code >= 0x30 && code <= 0x39;
}

function isAsciiAlpha(code: number): boolean {
  return (code >= 0x41 && code <= 0x5a) || (code >= 0x61 && code <= 0x7a);
}

/**
 * Decodes a single HTML named or numeric character reference starting at `start` (`&`)
 * in strictly O(1) bounded lookahead. Supports named HTML5 entities (`&quot;`, `&colon;`,
 * `&equals;`, `&lowbar;`, etc.) and numeric decimal/hex character references (`&#115;`,
 * `&#x5f;`, with optional trailing `;` per HTML5 parsing rules).
 */
function decodeHtmlEntityAt(
  raw: string,
  start: number,
): { readonly decoded: string; readonly nextIndex: number } | null {
  const n = raw.length;
  if (start + 2 >= n || raw.charCodeAt(start) !== 0x26) return null;

  const c1 = raw.charCodeAt(start + 1);
  if (c1 === 0x23) {
    // Numeric character reference: &#... or &#x...
    let pos = start + 2;
    if (pos >= n) return null;
    const c2 = raw.charCodeAt(pos);
    const isHex = c2 === 0x78 || c2 === 0x58; // x or X
    if (isHex) pos += 1;

    const digitsStart = pos;
    let leadingZeros = 0;
    while (pos < n && raw.charCodeAt(pos) === 0x30 && leadingZeros < 32) {
      pos += 1;
      leadingZeros += 1;
    }
    const sigStart = pos;
    const maxSigDigits = isHex ? 6 : 7;
    let sigCount = 0;
    while (
      pos < n &&
      sigCount <= maxSigDigits &&
      (isHex ? isAsciiHexDigit(raw.charCodeAt(pos)) : isAsciiDigit(raw.charCodeAt(pos)))
    ) {
      pos += 1;
      sigCount += 1;
    }
    if (pos === digitsStart || sigCount > maxSigDigits) return null;

    const cp = sigCount === 0 ? 0 : Number.parseInt(raw.slice(sigStart, pos), isHex ? 16 : 10);
    if (pos < n && raw.charCodeAt(pos) === 0x3b) {
      pos += 1;
    }
    if (cp >= 0 && cp <= 0x10ffff && !(cp >= 0xd800 && cp <= 0xdfff)) {
      return { decoded: String.fromCodePoint(cp), nextIndex: pos };
    }
    return null;
  }

  // Named character reference: &name;
  let pos = start + 1;
  const maxNameEnd = Math.min(n, pos + 12);
  while (pos < maxNameEnd && isAsciiAlpha(raw.charCodeAt(pos))) {
    pos += 1;
  }
  if (pos === start + 1 || pos >= n || raw.charCodeAt(pos) !== 0x3b) return null;
  const nameLower = toAsciiLowerCase(raw.slice(start + 1, pos));
  if (Object.prototype.hasOwnProperty.call(NAMED_HTML_ENTITIES, nameLower)) {
    return { decoded: NAMED_HTML_ENTITIES[nameLower]!, nextIndex: pos + 1 };
  }
  return null;
}

/**
 * Decodes HTML named & numeric character references in strictly O(N) time so entity-smuggled
 * attribute payloads (e.g. `javascript&#58;alert(1)`) and obfuscated secrets are caught.
 */
function decodeHtmlEntitiesLinear(raw: string): string {
  if (!raw.includes("&")) return raw;
  let out = "";
  let lastEmit = 0;
  let i = 0;
  const n = raw.length;
  while (i < n) {
    const amp = raw.indexOf("&", i);
    if (amp === -1) break;
    const ent = decodeHtmlEntityAt(raw, amp);
    if (ent !== null) {
      if (amp > lastEmit) out += raw.slice(lastEmit, amp);
      out += ent.decoded;
      lastEmit = ent.nextIndex;
      i = ent.nextIndex;
    } else {
      i = amp + 1;
    }
  }
  if (lastEmit === 0) return raw;
  if (lastEmit < n) out += raw.slice(lastEmit);
  return out;
}

/**
 * Strips HTML comments (`<!-- ... -->`) in strictly O(N) time so comment-split secrets
 * like `sk_<!-- c -->live_...` or `wh<!-- x -->sec_...` cannot evade secret scanning.
 */
function stripHtmlCommentsLinear(raw: string): string {
  if (!raw.includes("<!--")) return raw;
  const n = raw.length;
  let out = "";
  let lastEmit = 0;
  let pos = 0;
  while (pos < n) {
    const open = raw.indexOf("<!--", pos);
    if (open === -1) break;
    if (open > lastEmit) out += raw.slice(lastEmit, open);
    const close = raw.indexOf("-->", open + 4);
    if (close === -1) {
      lastEmit = n;
      break;
    }
    lastEmit = close + 3;
    pos = close + 3;
  }
  if (lastEmit < n) out += raw.slice(lastEmit);
  return out;
}

/**
 * Lume filter `paymosCheckoutUrl`:
 * Fail-closed validator returning ONLY canonical Paymos Hosted Checkout URLs
 * (`https://checkout.paymos.io/invoice/{invoice_id}` or `https://pay.paymos.io/i/{invoice_id}`).
 * Rejects `javascript:`, `data:`, `//evil.com`, `/\evil.com`, userinfo, custom ports, and invoice ID mismatches.
 */
export function paymosCheckoutUrl(rawUrl: unknown, expectedInvoiceId?: string): string {
  return assertCheckoutUrl(rawUrl, expectedInvoiceId).url;
}

/**
 * Lume filter `paymosAssetLabel`:
 * Returns a human-readable classification label for any supported Paymos currency:
 * - `USDT`, `USDC`, `USD1`, `DAI` -> stablecoin
 * - `XAUT` -> explicitly **gold-backed** (ERC20, 6 decimals), NEVER a stablecoin
 * - 45 supported ISO 4217 fiats -> fiat currency
 */
export function paymosAssetLabel(currency: unknown): string {
  if (typeof currency !== "string" || !isPaymosCurrency(currency)) {
    throw new RangeError(
      "Unsupported Paymos currency. Expected USDT, USDC, USD1, DAI, gold-backed XAUT, or one of the 45 supported ISO 4217 fiat currencies.",
    );
  }
  if (isPaymosGoldBackedAsset(currency)) {
    return "XAUT (Tether Gold — gold-backed asset, ERC20)";
  }
  if (isPaymosStablecoin(currency)) {
    return `${currency} (Stablecoin)`;
  }
  if (isPaymosFiatCurrency(currency)) {
    return `${currency} (Fiat)`;
  }
  throw new RangeError("Unsupported Paymos currency.");
}

export type PaymosInvoiceStatusFormat = "badge" | "label" | "category";

/**
 * Lume filter `paymosInvoiceStatus`:
 * Formats one of the 9 canonical lowercase Paymos invoice statuses as an XSS-safe HTML badge,
 * plain label, or lifecycle category (`open` / `settled` / `failed` / `unknown`).
 * Never reflects unvalidated input.
 */
export function paymosInvoiceStatus(
  status: unknown,
  format: PaymosInvoiceStatusFormat = "badge",
): string {
  const isKnown = isPaymosInvoiceStatus(status);
  const safeStatus = isKnown ? status : "unknown";
  const category = isKnown ? getInvoiceStatusCategory(status) : "unknown";
  const label = isKnown ? INVOICE_STATUS_LABELS[status] : "Unknown";

  if (format === "label") return label;
  if (format === "category") return category;
  if (format !== "badge") {
    throw new RangeError('paymosInvoiceStatus format must be "badge", "label", or "category".');
  }
  return `<span class="paymos-status paymos-status--${safeStatus}" data-paymos-status="${safeStatus}" data-paymos-category="${category}">${label}</span>`;
}

/**
 * Lume filter `paymosNetworkBadges`:
 * Renders XSS-safe network badges for:
 * - all 13 mainnet deposit networks (default) or all 11 withdrawal/channel networks (`kind = "withdrawal"`),
 * - a single crypto asset (`USDT`, `USDC`, `USD1`, `DAI`, or gold-backed `XAUT`), showing ONLY compatible networks,
 * - or an explicit array of canonical network codes validated for `kind`.
 */
export function paymosNetworkBadges(
  assetOrNetworks?: unknown,
  kind: "deposit" | "withdrawal" = "deposit",
): string {
  if (kind !== "deposit" && kind !== "withdrawal") {
    throw new RangeError('paymosNetworkBadges kind must be "deposit" or "withdrawal".');
  }

  let networks: readonly PaymosDepositNetwork[];
  if (assetOrNetworks === undefined || assetOrNetworks === null) {
    networks = kind === "withdrawal" ? PAYMOS_WITHDRAWAL_NETWORKS : PAYMOS_DEPOSIT_NETWORKS;
  } else if (typeof assetOrNetworks === "string") {
    if (!isPaymosCryptoAsset(assetOrNetworks)) {
      throw new RangeError(
        `Unsupported Paymos crypto asset "${
          sanitizeForDisplay(assetOrNetworks).slice(0, 32)
        }" for network badges.`,
      );
    }
    networks = getCompatibleNetworksForAsset(assetOrNetworks, kind);
  } else if (Array.isArray(assetOrNetworks)) {
    if (assetOrNetworks.length === 0) {
      throw new RangeError("Network list for paymosNetworkBadges must not be empty.");
    }
    const seen = new Set<string>();
    const validated: PaymosDepositNetwork[] = [];
    for (const item of assetOrNetworks) {
      const ok = kind === "withdrawal"
        ? isPaymosWithdrawalNetwork(item)
        : isPaymosDepositNetwork(item);
      if (!ok) {
        throw new RangeError(
          kind === "withdrawal"
            ? "Unsupported Paymos withdrawal/channel network in network badges (NEAR and SUI are deposit-only)."
            : "Unsupported Paymos deposit network in network badges.",
        );
      }
      const code = item as PaymosDepositNetwork;
      if (!seen.has(code)) {
        seen.add(code);
        validated.push(code);
      }
    }
    networks = validated;
  } else {
    throw new RangeError(
      "paymosNetworkBadges expects undefined, a crypto asset symbol, or an array of network codes.",
    );
  }

  const itemsHtml = networks
    .map((net) => {
      const display = PAYMOS_NETWORK_DISPLAY_NAMES[net];
      return `<li class="paymos-network-badge" data-paymos-network="${net}">${
        escapeHtml(display)
      }</li>`;
    })
    .join("");

  return `<ul class="paymos-networks" data-paymos-network-kind="${kind}">${itemsHtml}</ul>`;
}

export interface PaymosCheckoutButtonRenderDefaults {
  readonly defaultButtonLabel?: string | undefined;
  readonly defaultTarget?: "_blank" | "_self" | undefined;
}

/**
 * Lume filter `paymosCheckoutButton`:
 * Renders a strictly HTML-escaped, XSS-safe Hosted Checkout button/card with
 * `rel="noopener noreferrer"` and fail-closed Paymos Hosted Checkout URL validation.
 */
export function paymosCheckoutButton(
  input: PaymosCheckoutButtonInput | string,
  overrides?: Partial<PaymosCheckoutButtonInput>,
  defaults?: PaymosCheckoutButtonRenderDefaults,
): string {
  const baseObj: PaymosCheckoutButtonInput = typeof input === "string"
    ? { url: input }
    : input && typeof input === "object" && !Array.isArray(input)
    ? input
    : (() => {
      throw new RangeError("paymosCheckoutButton expects a checkout URL string or options object.");
    })();

  const merged: PaymosCheckoutButtonInput = overrides && typeof overrides === "object"
    ? { ...baseObj, ...overrides }
    : baseObj;

  const rawUrl = merged.url ?? merged.hosted_checkout_url ?? merged.payment_url;
  const expectedInvoiceId = merged.invoiceId ?? merged.invoice_id;
  const validatedUrl = assertCheckoutUrl(rawUrl, expectedInvoiceId);

  const rawLabel = merged.label ?? defaults?.defaultButtonLabel ?? "Pay with Paymos";
  if (
    typeof rawLabel !== "string" ||
    rawLabel.trim().length === 0 ||
    rawLabel.length > MAX_LABEL_LENGTH ||
    containsControlChar(rawLabel) ||
    containsLoneSurrogate(rawLabel) ||
    containsSecretOrCredential(rawLabel)
  ) {
    throw new RangeError(
      `Checkout button label must be a clean non-empty string (<= ${MAX_LABEL_LENGTH} chars).`,
    );
  }
  const safeLabel = escapeHtml(rawLabel.trim());

  const target = merged.target ?? defaults?.defaultTarget ?? "_blank";
  if (target !== "_blank" && target !== "_self") {
    throw new RangeError('Checkout button target must be "_blank" or "_self".');
  }

  let extraClass = "";
  if (merged.className !== undefined) {
    if (
      typeof merged.className !== "string" ||
      merged.className.length > MAX_CLASS_NAME_LENGTH ||
      containsControlChar(merged.className) ||
      containsLoneSurrogate(merged.className) ||
      containsSecretOrCredential(merged.className)
    ) {
      throw new RangeError("Checkout button className contains invalid characters.");
    }
    const cleanCls = merged.className.trim();
    if (cleanCls.length > 0) {
      if (!SAFE_CSS_CLASS_RE.test(cleanCls)) {
        throw new RangeError("Checkout button className contains invalid characters.");
      }
      extraClass = ` ${escapeHtml(cleanCls)}`;
    }
  }

  const rawAmount: unknown = merged.amount;
  const rawCurrency: unknown = merged.currency;
  const rawNetwork: unknown = merged.network;

  if (typeof rawAmount === "number") {
    throw new RangeError("Checkout amount must be a canonical decimal string, never a float.");
  }

  let amountMetaHtml = "";
  let validatedCurrency: string | undefined;
  if (rawCurrency !== undefined) {
    if (typeof rawCurrency !== "string" || !isPaymosCurrency(rawCurrency)) {
      throw new RangeError("Unsupported Paymos currency in checkout button.");
    }
    validatedCurrency = rawCurrency;
  }

  let validatedAmount: string | undefined;
  if (rawAmount !== undefined) {
    if (validatedCurrency === undefined) {
      throw new RangeError("Checkout amount requires a matching Paymos currency.");
    }
    const parsedAmt = parseDecimalAmount(rawAmount, validatedCurrency);
    if (!parsedAmt.valid) {
      throw new RangeError(parsedAmt.message);
    }
    validatedAmount = parsedAmt.amount;
  }

  let validatedNetwork: PaymosDepositNetwork | undefined;
  if (rawNetwork !== undefined) {
    if (typeof rawNetwork !== "string" || !isPaymosDepositNetwork(rawNetwork)) {
      throw new RangeError("Unsupported Paymos deposit network in checkout button.");
    }
    if (validatedCurrency !== undefined) {
      if (!isPaymosCryptoAsset(validatedCurrency)) {
        throw new RangeError("Deposit network cannot be specified with a fiat currency.");
      }
      if (!isAssetCompatibleWithNetwork(validatedCurrency, rawNetwork, "deposit")) {
        throw new RangeError(
          `Asset ${validatedCurrency} is not supported on deposit network ${rawNetwork}.`,
        );
      }
    }
    validatedNetwork = rawNetwork;
  }

  if (validatedAmount !== undefined && validatedCurrency !== undefined) {
    const assetTag = isPaymosGoldBackedAsset(validatedCurrency)
      ? ` <span class="paymos-asset-kind">(Gold-backed)</span>`
      : "";
    const netTag = validatedNetwork !== undefined
      ? ` <span class="paymos-checkout-network" data-paymos-network="${validatedNetwork}">on ${
        escapeHtml(PAYMOS_NETWORK_DISPLAY_NAMES[validatedNetwork])
      }</span>`
      : "";
    amountMetaHtml =
      `<span class="paymos-checkout-amount" data-paymos-amount="${validatedAmount}" data-paymos-currency="${validatedCurrency}">${validatedAmount} ${validatedCurrency}${assetTag}${netTag}</span>`;
  } else if (validatedCurrency !== undefined) {
    amountMetaHtml =
      `<span class="paymos-checkout-asset" data-paymos-currency="${validatedCurrency}">${
        escapeHtml(paymosAssetLabel(validatedCurrency))
      }</span>`;
  }

  let badgesHtml = "";
  if (merged.showBadges === true) {
    badgesHtml = validatedCurrency !== undefined && isPaymosCryptoAsset(validatedCurrency)
      ? paymosNetworkBadges(validatedCurrency, "deposit")
      : paymosNetworkBadges(undefined, "deposit");
  }

  const linkHtml =
    `<a class="paymos-checkout-button" href="${validatedUrl.url}" target="${target}" rel="noopener noreferrer">${safeLabel}</a>`;

  return `<div class="paymos-checkout${extraClass}" data-paymos-invoice-id="${validatedUrl.invoiceId}">${amountMetaHtml}${linkHtml}${badgesHtml}</div>`;
}

// ---------------------------------------------------------------------------
// Strictly O(N) HTML Tag Scanner for `<paymos-checkout>` & `data-paymos-checkout`
// ---------------------------------------------------------------------------

interface ParsedHtmlTag {
  readonly kind: "tag";
  readonly nameLower: string;
  readonly isClosing: boolean;
  readonly selfClosing: boolean;
  readonly endIndex: number;
  readonly attrs: ReadonlyMap<string, string>;
}

interface MalformedHtmlTag {
  readonly kind: "malformed";
  readonly nameLower: string;
  readonly hasDataPaymosCheckout: boolean;
  readonly nextPos: number;
}

type ParseHtmlTagResult = ParsedHtmlTag | MalformedHtmlTag | null;

interface HtmlScanWatermarks {
  noGtFrom: number;
  noDoubleQuoteFrom: number;
  noSingleQuoteFrom: number;
}

function isAsciiSpace(code: number): boolean {
  return code === 0x20 || code === 0x09 || code === 0x0a || code === 0x0d || code === 0x0c;
}

function isTagNameChar(code: number): boolean {
  return (
    (code >= 0x61 && code <= 0x7a) ||
    (code >= 0x41 && code <= 0x5a) ||
    (code >= 0x30 && code <= 0x39) ||
    code === 0x2d ||
    code === 0x5f
  );
}

function isAttrNameChar(code: number): boolean {
  return (
    code > 0x20 &&
    code < 0x7f &&
    code !== 0x3c && // <
    code !== 0x3d && // =
    code !== 0x3e && // >
    code !== 0x2f && // /
    code !== 0x22 && // "
    code !== 0x27 // '
  );
}

function containsDataPaymosCheckoutAttrToken(slice: string): boolean {
  return /(?:^|[\s/])data-paymos-checkout(?:$|[\s=/>"'<])/i.test(slice);
}

function parseOpeningOrClosingTag(
  html: string,
  startIndex: number,
  wm: HtmlScanWatermarks,
): ParseHtmlTagResult {
  const n = html.length;
  if (startIndex >= n || html.charCodeAt(startIndex) !== 0x3c) return null;
  let pos = startIndex + 1;
  if (pos >= n) return null;

  let isClosing = false;
  if (html.charCodeAt(pos) === 0x2f) {
    isClosing = true;
    pos += 1;
  }
  const nameStart = pos;
  while (pos < n && isTagNameChar(html.charCodeAt(pos))) pos += 1;
  if (pos === nameStart) return null;
  const nameLower = toAsciiLowerCase(html.slice(nameStart, pos));

  if (pos >= wm.noGtFrom) {
    const nextLt = html.indexOf("<", pos);
    const segEnd = nextLt === -1 ? n : nextLt;
    const hasDataAttr = !isClosing &&
      ALLOWED_DATA_CONTAINER_TAGS.has(nameLower) &&
      containsDataPaymosCheckoutAttrToken(html.slice(pos, segEnd));
    return {
      kind: "malformed",
      nameLower,
      hasDataPaymosCheckout: hasDataAttr,
      nextPos: segEnd,
    };
  }

  if (isClosing) {
    while (pos < n) {
      const ch = html.charCodeAt(pos);
      if (ch === 0x3e) {
        return {
          kind: "tag",
          nameLower,
          isClosing: true,
          selfClosing: false,
          endIndex: pos + 1,
          attrs: new Map(),
        };
      }
      if (ch === 0x3c) {
        return {
          kind: "malformed",
          nameLower,
          hasDataPaymosCheckout: false,
          nextPos: pos,
        };
      }
      pos += 1;
    }
    wm.noGtFrom = Math.min(wm.noGtFrom, startIndex);
    return {
      kind: "malformed",
      nameLower,
      hasDataPaymosCheckout: false,
      nextPos: n,
    };
  }

  const attrs = new Map<string, string>();
  let selfClosing = false;
  let hasDataPaymosCheckout = false;

  while (pos < n) {
    while (pos < n && isAsciiSpace(html.charCodeAt(pos))) pos += 1;
    if (pos >= n) {
      wm.noGtFrom = Math.min(wm.noGtFrom, startIndex);
      return { kind: "malformed", nameLower, hasDataPaymosCheckout, nextPos: n };
    }
    const c = html.charCodeAt(pos);
    if (c === 0x3e) {
      return { kind: "tag", nameLower, isClosing: false, selfClosing, endIndex: pos + 1, attrs };
    }
    if (c === 0x2f && pos + 1 < n && html.charCodeAt(pos + 1) === 0x3e) {
      selfClosing = true;
      return { kind: "tag", nameLower, isClosing: false, selfClosing, endIndex: pos + 2, attrs };
    }
    if (c === 0x3c) {
      return { kind: "malformed", nameLower, hasDataPaymosCheckout, nextPos: pos };
    }

    const attrStart = pos;
    while (pos < n && isAttrNameChar(html.charCodeAt(pos))) pos += 1;
    if (pos === attrStart) {
      // Stray quote or '/' inside tag header
      if (c === 0x22 || c === 0x27) {
        return { kind: "malformed", nameLower, hasDataPaymosCheckout, nextPos: pos + 1 };
      }
      pos += 1;
      continue;
    }
    const attrName = toAsciiLowerCase(html.slice(attrStart, pos));
    if (attrName === "data-paymos-checkout") {
      hasDataPaymosCheckout = true;
    }
    while (pos < n && isAsciiSpace(html.charCodeAt(pos))) pos += 1;

    let attrVal = "";
    if (pos < n && html.charCodeAt(pos) === 0x3d) {
      pos += 1;
      while (pos < n && isAsciiSpace(html.charCodeAt(pos))) pos += 1;
      if (pos >= n) {
        wm.noGtFrom = Math.min(wm.noGtFrom, startIndex);
        return { kind: "malformed", nameLower, hasDataPaymosCheckout, nextPos: n };
      }
      const q = html.charCodeAt(pos);
      if (q === 0x22 || q === 0x27) {
        pos += 1;
        const valStart = pos;
        const noQuoteFrom = q === 0x22 ? wm.noDoubleQuoteFrom : wm.noSingleQuoteFrom;
        const closeQ = pos >= noQuoteFrom ? -1 : html.indexOf(q === 0x22 ? '"' : "'", pos);
        if (closeQ === -1) {
          if (q === 0x22) {
            wm.noDoubleQuoteFrom = Math.min(wm.noDoubleQuoteFrom, pos);
          } else {
            wm.noSingleQuoteFrom = Math.min(wm.noSingleQuoteFrom, pos);
          }
          const nextLt = html.indexOf("<", valStart);
          return {
            kind: "malformed",
            nameLower,
            hasDataPaymosCheckout,
            nextPos: nextLt === -1 ? n : nextLt,
          };
        }
        attrVal = html.slice(valStart, closeQ);
        pos = closeQ + 1;
      } else {
        const valStart = pos;
        while (pos < n) {
          const ch = html.charCodeAt(pos);
          if (
            isAsciiSpace(ch) ||
            ch === 0x3e || // >
            ch === 0x3c || // <
            ch === 0x22 || // "
            ch === 0x27 || // '
            (ch === 0x2f && pos + 1 < n && html.charCodeAt(pos + 1) === 0x3e) // />
          ) {
            break;
          }
          pos += 1;
        }
        attrVal = html.slice(valStart, pos);
      }
    }
    if (!attrs.has(attrName)) {
      attrs.set(attrName, decodeHtmlEntitiesLinear(attrVal));
    }
  }
  wm.noGtFrom = Math.min(wm.noGtFrom, startIndex);
  return { kind: "malformed", nameLower, hasDataPaymosCheckout, nextPos: n };
}

function findMatchingEmptyCloseTag(
  html: string,
  afterOpenIndex: number,
  tagLower: string,
  wm: HtmlScanWatermarks,
): number {
  const n = html.length;
  let pos = afterOpenIndex;
  while (pos < n && isAsciiSpace(html.charCodeAt(pos))) pos += 1;
  if (pos >= n || html.charCodeAt(pos) !== 0x3c) return -1;
  const closeTag = parseOpeningOrClosingTag(html, pos, wm);
  if (
    closeTag === null ||
    closeTag.kind !== "tag" ||
    !closeTag.isClosing ||
    closeTag.nameLower !== tagLower
  ) {
    return -1;
  }
  return closeTag.endIndex;
}

function findRawTextElementEnd(html: string, afterOpenIndex: number, tagLower: string): number {
  const n = html.length;
  const needle = `</${tagLower}`;
  let search = afterOpenIndex;
  while (search < n) {
    const idx = html.indexOf("<", search);
    if (idx === -1) return n;
    if (
      idx + needle.length <= n &&
      toAsciiLowerCase(html.slice(idx, idx + needle.length)) === needle
    ) {
      const nextPos = idx + needle.length;
      if (
        nextPos < n &&
        (html.charCodeAt(nextPos) === 0x3e || isAsciiSpace(html.charCodeAt(nextPos)))
      ) {
        const gt = html.indexOf(">", nextPos);
        return gt === -1 ? n : gt + 1;
      }
    }
    search = idx + 1;
  }
  return n;
}

function buildCheckoutButtonFromAttrs(
  attrs: ReadonlyMap<string, string>,
  mode: "custom" | "data",
  defaults?: PaymosCheckoutButtonRenderDefaults,
): string {
  for (const key of attrs.keys()) {
    if (key.startsWith("on")) {
      throw new RangeError(
        `Inline HTML event attribute "${key}" is forbidden on Paymos checkout markup.`,
      );
    }
    if (mode === "custom" && !ALLOWED_CUSTOM_TAG_ATTRS.has(key)) {
      throw new RangeError(`Unsupported attribute "${key}" on <paymos-checkout>.`);
    }
  }

  const get = (customName: string, dataName: string): string | undefined =>
    mode === "custom" ? attrs.get(customName) : attrs.get(dataName);

  const url = get("url", "data-paymos-url") ??
    get("hosted-checkout-url", "data-paymos-hosted-checkout-url") ??
    get("payment-url", "data-paymos-payment-url");
  const invoiceId = get("invoice-id", "data-paymos-invoice-id");
  const label = get("label", "data-paymos-label");
  const amount = get("amount", "data-paymos-amount");
  const currency = get("currency", "data-paymos-currency");
  const network = get("network", "data-paymos-network");
  const className = get("class", "data-paymos-class") ??
    (mode === "data" ? attrs.get("class") : undefined);
  const rawTarget = get("target", "data-paymos-target");
  const rawBadges = get("show-badges", "data-paymos-show-badges");

  const showBadges = rawBadges === "" || rawBadges === "true" || rawBadges === "1";
  if (
    rawBadges !== undefined &&
    rawBadges !== "" &&
    rawBadges !== "true" &&
    rawBadges !== "false" &&
    rawBadges !== "1" &&
    rawBadges !== "0"
  ) {
    throw new RangeError('show-badges attribute must be "true" or "false".');
  }

  const target = rawTarget === undefined ? undefined : (rawTarget as "_blank" | "_self");

  return paymosCheckoutButton(
    {
      ...(url !== undefined ? { url } : {}),
      ...(invoiceId !== undefined ? { invoiceId } : {}),
      ...(label !== undefined ? { label } : {}),
      ...(amount !== undefined ? { amount } : {}),
      ...(currency !== undefined
        ? { currency: currency as PaymosCheckoutButtonInput["currency"] }
        : {}),
      ...(network !== undefined
        ? { network: network as PaymosCheckoutButtonInput["network"] }
        : {}),
      ...(className !== undefined ? { className } : {}),
      ...(target !== undefined ? { target } : {}),
      ...(showBadges ? { showBadges: true } : {}),
    },
    undefined,
    defaults,
  );
}

/**
 * Strictly O(N) HTML expander converting `<paymos-checkout ...>` and
 * `<div data-paymos-checkout ...></div>` markers into XSS-safe Hosted Checkout HTML.
 * Skips HTML comments, `<script>`, `<style>`, `<textarea>`, and `<title>` verbatim.
 */
export function expandPaymosCheckoutMarkup(
  html: string,
  defaults?: PaymosCheckoutButtonRenderDefaults,
): string {
  if (typeof html !== "string") {
    throw new RangeError("HTML content must be a string.");
  }
  if (html.length > MAX_HTML_INPUT_LENGTH) {
    throw new RangeError("HTML content exceeds maximum allowed length for Paymos expansion.");
  }
  if (!isWellFormedUtf8String(html)) {
    throw new RangeError("HTML content contains invalid UTF-16 surrogate code units.");
  }
  if (!PAYMOS_CHECKOUT_MARKER_RE.test(html)) {
    return html;
  }

  const n = html.length;
  const wm: HtmlScanWatermarks = {
    noGtFrom: n,
    noDoubleQuoteFrom: n,
    noSingleQuoteFrom: n,
  };
  let out = "";
  let lastEmit = 0;
  let pos = 0;

  while (pos < n) {
    const lt = html.indexOf("<", pos);
    if (lt === -1) break;

    // Skip HTML comments verbatim
    if (html.startsWith("<!--", lt)) {
      const commentEnd = html.indexOf("-->", lt + 4);
      pos = commentEnd === -1 ? n : commentEnd + 3;
      continue;
    }

    const parsed = parseOpeningOrClosingTag(html, lt, wm);
    if (parsed === null) {
      pos = lt + 1;
      continue;
    }
    if (parsed.kind === "malformed") {
      if (parsed.nameLower === "paymos-checkout") {
        throw new RangeError(
          "Malformed or unclosed <paymos-checkout> tag (fail-closed).",
        );
      }
      if (parsed.hasDataPaymosCheckout) {
        throw new RangeError(
          `Malformed or unclosed <${parsed.nameLower} data-paymos-checkout> tag (fail-closed).`,
        );
      }
      pos = parsed.nextPos > lt ? parsed.nextPos : lt + 1;
      continue;
    }

    const tag = parsed;

    // Skip raw-text elements (<script>, <style>, <textarea>, <title>) verbatim
    if (!tag.isClosing && !tag.selfClosing && RAW_TEXT_HTML_TAGS.has(tag.nameLower)) {
      pos = findRawTextElementEnd(html, tag.endIndex, tag.nameLower);
      continue;
    }

    if (!tag.isClosing && tag.nameLower === "paymos-checkout") {
      let replaceEnd = tag.endIndex;
      if (!tag.selfClosing) {
        const closeEnd = findMatchingEmptyCloseTag(html, tag.endIndex, "paymos-checkout", wm);
        if (closeEnd === -1) {
          throw new RangeError(
            "<paymos-checkout> must be self-closing or paired with an empty </paymos-checkout> tag (raw inner HTML is forbidden).",
          );
        }
        replaceEnd = closeEnd;
      }
      const rendered = buildCheckoutButtonFromAttrs(tag.attrs, "custom", defaults);
      if (lt > lastEmit) out += html.slice(lastEmit, lt);
      out += rendered;
      lastEmit = replaceEnd;
      pos = replaceEnd;
      continue;
    }

    if (
      !tag.isClosing &&
      ALLOWED_DATA_CONTAINER_TAGS.has(tag.nameLower) &&
      tag.attrs.has("data-paymos-checkout")
    ) {
      let replaceEnd = tag.endIndex;
      if (!tag.selfClosing) {
        const closeEnd = findMatchingEmptyCloseTag(html, tag.endIndex, tag.nameLower, wm);
        if (closeEnd === -1) {
          throw new RangeError(
            `<${tag.nameLower} data-paymos-checkout> must have empty inner content (raw inner HTML is forbidden).`,
          );
        }
        replaceEnd = closeEnd;
      }
      const rendered = buildCheckoutButtonFromAttrs(tag.attrs, "data", defaults);
      if (lt > lastEmit) out += html.slice(lastEmit, lt);
      out += rendered;
      lastEmit = replaceEnd;
      pos = replaceEnd;
      continue;
    }

    pos = tag.endIndex;
  }

  if (lastEmit === 0) return html;
  if (lastEmit < n) out += html.slice(lastEmit);
  return out;
}

export interface HtmlSecretGuardOptions {
  readonly failOnSecretLeak?: boolean | undefined;
  readonly scrubSecrets?: boolean | undefined;
  readonly pagePath?: string | undefined;
}

interface MappedHtmlView {
  readonly text: string;
  readonly srcStart: Int32Array;
  readonly srcEnd: Int32Array;
}

/**
 * Builds a single-pass O(N) normalized HTML view with exact source-offset mapping
 * (`srcStart[j]..srcEnd[j]`) for optional HTML-comment stripping and HTML-entity decoding.
 */
function buildMappedHtmlView(
  html: string,
  stripComments: boolean,
  decodeEntities: boolean,
): MappedHtmlView {
  const n = html.length;
  const chars: string[] = [];
  const starts: number[] = [];
  const ends: number[] = [];

  let i = 0;
  while (i < n) {
    if (stripComments && html.charCodeAt(i) === 0x3c && html.startsWith("<!--", i)) {
      const close = html.indexOf("-->", i + 4);
      if (close === -1) break;
      i = close + 3;
      continue;
    }
    if (decodeEntities && html.charCodeAt(i) === 0x26) {
      const ent = decodeHtmlEntityAt(html, i);
      if (ent !== null) {
        for (let k = 0; k < ent.decoded.length; k += 1) {
          chars.push(ent.decoded[k]!);
          starts.push(i);
          ends.push(ent.nextIndex);
        }
        i = ent.nextIndex;
        continue;
      }
    }
    chars.push(html[i]!);
    starts.push(i);
    ends.push(i + 1);
    i += 1;
  }

  return {
    text: chars.join(""),
    srcStart: Int32Array.from(starts),
    srcEnd: Int32Array.from(ends),
  };
}

/**
 * Maps redacted spans in `redactedView` back onto original source offsets in `html`
 * in strictly O(N) time, preserving surrounding clean HTML while removing obfuscated secrets.
 */
function applyMappedViewRedactions(
  html: string,
  view: MappedHtmlView,
  redactedView: string,
): string {
  const orig = view.text;
  if (orig === redactedView) return html;

  const markerLen = REDACTED_MARKER.length;
  const origLen = orig.length;
  const redLen = redactedView.length;
  const spans: [number, number][] = [];

  let i = 0;
  let j = 0;
  let aligned = true;

  while (i < origLen || j < redLen) {
    if (i < origLen && j < redLen && orig.charCodeAt(i) === redactedView.charCodeAt(j)) {
      i += 1;
      j += 1;
      continue;
    }
    if (redactedView.startsWith(REDACTED_MARKER, j)) {
      const spanStart = i;
      j += markerLen;
      if (j === redLen) {
        spans.push([spanStart, origLen]);
        i = origLen;
        break;
      }
      const nextMarker = redactedView.indexOf(REDACTED_MARKER, j);
      if (nextMarker === -1) {
        const tail = redactedView.slice(j);
        const tailStart = origLen - tail.length;
        if (tailStart >= spanStart && orig.endsWith(tail)) {
          spans.push([spanStart, tailStart]);
          i = origLen;
          j = redLen;
          break;
        }
        aligned = false;
        break;
      }
      const anchor = redactedView.slice(j, nextMarker);
      if (anchor.length === 0) {
        aligned = false;
        break;
      }
      const found = orig.indexOf(anchor, spanStart);
      if (found === -1) {
        aligned = false;
        break;
      }
      spans.push([spanStart, found]);
      i = found;
      continue;
    }
    aligned = false;
    break;
  }

  const mappedSpans: [number, number][] = [];
  if (aligned && spans.length > 0) {
    for (const [a, b] of spans) {
      if (b > a && a >= 0 && b <= origLen) {
        const s0 = view.srcStart[a]!;
        const s1 = view.srcEnd[b - 1]!;
        if (s1 > s0) {
          mappedSpans.push([s0, s1]);
        }
      }
    }
  }

  if (mappedSpans.length === 0) {
    // O(N) common prefix/suffix fail-closed fallback
    let prefix = 0;
    const minLen = Math.min(origLen, redLen);
    while (prefix < minLen && orig.charCodeAt(prefix) === redactedView.charCodeAt(prefix)) {
      prefix += 1;
    }
    let suffix = 0;
    while (
      suffix < minLen - prefix &&
      orig.charCodeAt(origLen - 1 - suffix) === redactedView.charCodeAt(redLen - 1 - suffix)
    ) {
      suffix += 1;
    }
    const diffEnd = origLen - suffix;
    if (diffEnd > prefix && prefix < origLen) {
      const s0 = view.srcStart[prefix]!;
      const s1 = view.srcEnd[diffEnd - 1]!;
      if (s1 > s0) mappedSpans.push([s0, s1]);
    }
  }

  if (mappedSpans.length === 0) {
    return REDACTED_MARKER;
  }

  // Merge overlapping/adjacent source spans
  mappedSpans.sort((a, b) => a[0] - b[0]);
  const merged: [number, number][] = [];
  for (const span of mappedSpans) {
    const prev = merged.length > 0 ? merged[merged.length - 1] : undefined;
    if (prev !== undefined && span[0] <= prev[1]) {
      if (span[1] > prev[1]) prev[1] = span[1];
    } else {
      merged.push([span[0], span[1]]);
    }
  }

  let out = "";
  let last = 0;
  for (const [s0, s1] of merged) {
    if (s0 > last) out += html.slice(last, s0);
    out += REDACTED_MARKER;
    last = s1;
  }
  if (last < html.length) out += html.slice(last);
  return out;
}

function hasAnyHtmlSecretLeak(html: string): boolean {
  if (redactSecrets(html) !== html) return true;
  const hasComment = html.includes("<!--");
  const hasEntity = html.includes("&");
  if (hasComment) {
    const noComments = stripHtmlCommentsLinear(html);
    if (redactSecrets(noComments) !== noComments) return true;
    if (hasEntity) {
      const decodedNoComments = decodeHtmlEntitiesLinear(noComments);
      if (redactSecrets(decodedNoComments) !== decodedNoComments) return true;
    }
  }
  if (hasEntity) {
    const decoded = decodeHtmlEntitiesLinear(html);
    if (redactSecrets(decoded) !== decoded) return true;
  }
  return false;
}

/**
 * Build-time O(N) Secret Leak Guard scanning rendered static HTML across raw text,
 * HTML-comment-stripped view (`<!-- ... -->`), HTML-entity-decoded view (`&#115;`,
 * `&#x5f;`, `&quot;`, `&colon;`, etc.), and combined comment-stripped + entity-decoded view.
 * Throws {@link PaymosSecretLeakError} by default (`failOnSecretLeak !== false`), or
 * scrubs all detected leaks cleanly when `failOnSecretLeak === false && scrubSecrets === true`.
 */
export function guardHtmlSecrets(html: string, options: HtmlSecretGuardOptions = {}): string {
  const failOnLeak = options.failOnSecretLeak !== false;
  const scrub = options.scrubSecrets === true;
  if (!failOnLeak && !scrub) return html;

  if (failOnLeak) {
    if (hasAnyHtmlSecretLeak(html)) {
      throw new PaymosSecretLeakError(options.pagePath ?? "(static html page)");
    }
    return html;
  }

  // Scrub mode (failOnSecretLeak === false && scrubSecrets === true):
  // bounded multi-view mapped scrubbing with strict postcondition verification.
  let current = html;
  for (let pass = 0; pass < 3; pass += 1) {
    const before = current;
    const rawRed = redactSecrets(current);
    if (rawRed !== current) {
      current = rawRed;
    }
    if (current.includes("<!--")) {
      const vComment = buildMappedHtmlView(current, true, false);
      const rComment = redactSecrets(vComment.text);
      if (rComment !== vComment.text) {
        current = applyMappedViewRedactions(current, vComment, rComment);
      }
    }
    if (current.includes("&")) {
      const vEntity = buildMappedHtmlView(current, false, true);
      const rEntity = redactSecrets(vEntity.text);
      if (rEntity !== vEntity.text) {
        current = applyMappedViewRedactions(current, vEntity, rEntity);
      }
    }
    if (current.includes("<!--") && current.includes("&")) {
      const vBoth = buildMappedHtmlView(current, true, true);
      const rBoth = redactSecrets(vBoth.text);
      if (rBoth !== vBoth.text) {
        current = applyMappedViewRedactions(current, vBoth, rBoth);
      }
    }
    if (current === before || !hasAnyHtmlSecretLeak(current)) {
      break;
    }
  }

  // Fail-closed postcondition: never emit HTML that still trips any view
  if (hasAnyHtmlSecretLeak(current)) {
    return REDACTED_MARKER;
  }
  return current;
}
