/**
 * Idiomatic Lume v2/v3 static-site plugin (`paymos`) for `lume-paymos` (`@paymos/lume`).
 *
 * Zero runtime dependencies on `lume/*` (duck-typed `LumeSiteLike` / `LumePageLike` interfaces)
 * while seamlessly integrating with Lume v2 and v3 (`lume/mod.ts`).
 *
 * Build-time capabilities (100% static-site & zero-secret-leak safe):
 * 1. Registers Lume template filters (`paymosCheckoutUrl`, `paymosCheckoutButton`,
 *    `paymosInvoiceStatus`, `paymosNetworkBadges`, `paymosAssetLabel`).
 * 2. Registers non-secret frozen public metadata at `site.data("paymos", ...)`.
 * 3. Registers an HTML processor (`site.process([".html"], ...)`) expanding declarative
 *    `<paymos-checkout>` / `data-paymos-checkout` markers and running the O(N) build-time
 *    Secret Leak Guard (`failOnSecretLeak` / `scrubSecrets`).
 */

import {
  PAYMOS_API_BASE_URL,
  PAYMOS_ASSET_DECIMALS,
  PAYMOS_ASSET_DEPOSIT_NETWORKS,
  PAYMOS_ASSET_WITHDRAWAL_NETWORKS,
  PAYMOS_CATALOG,
  type PAYMOS_CHECKOUT_ORIGIN,
  PAYMOS_CRYPTO_ASSETS,
  PAYMOS_DEPOSIT_NETWORKS,
  PAYMOS_DEPOSIT_ONLY_NETWORKS,
  PAYMOS_FIAT_CURRENCIES,
  PAYMOS_GOLD_BACKED_ASSETS,
  PAYMOS_INVOICE_STATUSES,
  PAYMOS_NETWORK_CHAIN_IDS,
  PAYMOS_NETWORK_DISPLAY_NAMES,
  type PAYMOS_PAY_ORIGIN,
  PAYMOS_PAYMENT_CHANNEL_NETWORKS,
  PAYMOS_PAYMENT_CHANNEL_STATUSES,
  PAYMOS_STABLECOINS,
  PAYMOS_WEBHOOK_EVENTS,
  PAYMOS_WITHDRAWAL_NETWORKS,
  PAYMOS_WITHDRAWAL_STATUSES,
} from "./catalog.ts";
import {
  expandPaymosCheckoutMarkup,
  guardHtmlSecrets,
  paymosAssetLabel,
  paymosCheckoutButton,
  paymosCheckoutUrl,
  paymosInvoiceStatus,
  paymosNetworkBadges,
} from "./html.ts";
import {
  containsControlChar,
  containsLoneSurrogate,
  containsSecretOrCredential,
  toAsciiLowerCase,
} from "./redactor.ts";
import type {
  LumePageLike,
  LumePlugin,
  LumeSiteLike,
  PaymosCheckoutButtonInput,
  PaymosLumePluginOptions,
} from "./types.ts";

const ALLOWED_PLUGIN_OPTIONS: ReadonlySet<string> = new Set([
  "dataKey",
  "extensions",
  "expandCheckoutMarkup",
  "defaultButtonLabel",
  "defaultTarget",
  "failOnSecretLeak",
  "scrubSecrets",
]);

const FORBIDDEN_BUILD_SECRET_OPTION_KEYS: ReadonlySet<string> = new Set([
  "apikey",
  "api_key",
  "apisecret",
  "api_secret",
  "payoutapikey",
  "payout_api_key",
  "payoutapisecret",
  "payout_api_secret",
  "webhooksecret",
  "webhook_secret",
  "previouswebhooksecret",
  "previous_webhook_secret",
  "secondarywebhooksecret",
  "secondary_webhook_secret",
  "secret",
]);

const DATA_KEY_RE = /^[A-Za-z_][A-Za-z0-9_-]{0,63}$/;
const EXT_RE = /^\.[A-Za-z0-9]{1,16}$/;

const utf8LenientDecoder = new TextDecoder("utf-8", { fatal: false });
const utf8Encoder = new TextEncoder();

/** Frozen non-secret Paymos public metadata exposed via `site.data("paymos", ...)`. */
export interface PaymosLumeSiteData {
  readonly model: "custodial";
  readonly apiBaseUrl: typeof PAYMOS_API_BASE_URL;
  readonly checkoutOrigins: readonly [typeof PAYMOS_CHECKOUT_ORIGIN, typeof PAYMOS_PAY_ORIGIN];
  readonly networks: typeof PAYMOS_DEPOSIT_NETWORKS;
  readonly depositNetworks: typeof PAYMOS_DEPOSIT_NETWORKS;
  readonly withdrawalNetworks: typeof PAYMOS_WITHDRAWAL_NETWORKS;
  readonly paymentChannelNetworks: typeof PAYMOS_PAYMENT_CHANNEL_NETWORKS;
  readonly depositOnlyNetworks: typeof PAYMOS_DEPOSIT_ONLY_NETWORKS;
  readonly networkDisplayNames: typeof PAYMOS_NETWORK_DISPLAY_NAMES;
  readonly networkChainIds: typeof PAYMOS_NETWORK_CHAIN_IDS;
  readonly assets: typeof PAYMOS_CRYPTO_ASSETS;
  readonly stablecoins: typeof PAYMOS_STABLECOINS;
  readonly goldBackedAssets: typeof PAYMOS_GOLD_BACKED_ASSETS;
  readonly assetDecimals: typeof PAYMOS_ASSET_DECIMALS;
  readonly assetDepositNetworks: typeof PAYMOS_ASSET_DEPOSIT_NETWORKS;
  readonly assetWithdrawalNetworks: typeof PAYMOS_ASSET_WITHDRAWAL_NETWORKS;
  readonly fiatCurrencies: typeof PAYMOS_FIAT_CURRENCIES;
  readonly invoiceStatuses: typeof PAYMOS_INVOICE_STATUSES;
  readonly withdrawalStatuses: typeof PAYMOS_WITHDRAWAL_STATUSES;
  readonly paymentChannelStatuses: typeof PAYMOS_PAYMENT_CHANNEL_STATUSES;
  readonly webhookEvents: typeof PAYMOS_WEBHOOK_EVENTS;
  readonly docs: typeof PAYMOS_CATALOG.docs;
}

const FROZEN_LUME_SITE_DATA: PaymosLumeSiteData = Object.freeze({
  model: "custodial" as const,
  apiBaseUrl: PAYMOS_API_BASE_URL,
  checkoutOrigins: PAYMOS_CATALOG.checkoutOrigins,
  networks: PAYMOS_DEPOSIT_NETWORKS,
  depositNetworks: PAYMOS_DEPOSIT_NETWORKS,
  withdrawalNetworks: PAYMOS_WITHDRAWAL_NETWORKS,
  paymentChannelNetworks: PAYMOS_PAYMENT_CHANNEL_NETWORKS,
  depositOnlyNetworks: PAYMOS_DEPOSIT_ONLY_NETWORKS,
  networkDisplayNames: PAYMOS_NETWORK_DISPLAY_NAMES,
  networkChainIds: PAYMOS_NETWORK_CHAIN_IDS,
  assets: PAYMOS_CRYPTO_ASSETS,
  stablecoins: PAYMOS_STABLECOINS,
  goldBackedAssets: PAYMOS_GOLD_BACKED_ASSETS,
  assetDecimals: PAYMOS_ASSET_DECIMALS,
  assetDepositNetworks: PAYMOS_ASSET_DEPOSIT_NETWORKS,
  assetWithdrawalNetworks: PAYMOS_ASSET_WITHDRAWAL_NETWORKS,
  fiatCurrencies: PAYMOS_FIAT_CURRENCIES,
  invoiceStatuses: PAYMOS_INVOICE_STATUSES,
  withdrawalStatuses: PAYMOS_WITHDRAWAL_STATUSES,
  paymentChannelStatuses: PAYMOS_PAYMENT_CHANNEL_STATUSES,
  webhookEvents: PAYMOS_WEBHOOK_EVENTS,
  docs: PAYMOS_CATALOG.docs,
});

/** Returns frozen non-secret Paymos public catalog metadata for Lume templates. */
export function createPaymosLumeData(): PaymosLumeSiteData {
  return FROZEN_LUME_SITE_DATA;
}

interface NormalizedPluginOptions {
  readonly dataKey: string;
  readonly extensions: readonly string[];
  readonly expandCheckoutMarkup: boolean;
  readonly defaultButtonLabel: string;
  readonly defaultTarget: "_blank" | "_self";
  readonly failOnSecretLeak: boolean;
  readonly scrubSecrets: boolean;
}

function normalizePluginOptions(userOptions?: PaymosLumePluginOptions): NormalizedPluginOptions {
  if (userOptions === undefined) {
    return Object.freeze({
      dataKey: "paymos",
      extensions: Object.freeze([".html"]),
      expandCheckoutMarkup: true,
      defaultButtonLabel: "Pay with Paymos",
      defaultTarget: "_blank" as const,
      failOnSecretLeak: true,
      scrubSecrets: false,
    });
  }
  if (userOptions === null || typeof userOptions !== "object" || Array.isArray(userOptions)) {
    throw new RangeError("paymos() plugin options must be a plain object.");
  }

  for (const key of Object.getOwnPropertyNames(userOptions)) {
    if (FORBIDDEN_BUILD_SECRET_OPTION_KEYS.has(toAsciiLowerCase(key))) {
      throw new RangeError(
        `Paymos credentials ("${key}") must NEVER be passed to the static-site Lume build plugin; configure keys only in server/edge runtime (@paymos/lume/server).`,
      );
    }
    if (!ALLOWED_PLUGIN_OPTIONS.has(key)) {
      throw new RangeError(`Unsupported paymos() Lume plugin option "${key}".`);
    }
  }

  const dataKey = userOptions.dataKey ?? "paymos";
  if (
    typeof dataKey !== "string" ||
    !DATA_KEY_RE.test(dataKey) ||
    dataKey === "__proto__" ||
    dataKey === "constructor" ||
    dataKey === "prototype"
  ) {
    throw new RangeError("dataKey must match /^[A-Za-z_][A-Za-z0-9_-]{0,63}$/.");
  }

  let extensions: readonly string[] = [".html"];
  if (userOptions.extensions !== undefined) {
    if (!Array.isArray(userOptions.extensions) || userOptions.extensions.length === 0) {
      throw new RangeError(
        "extensions must be a non-empty array of file extensions (e.g. ['.html']).",
      );
    }
    const cleanExts: string[] = [];
    for (const ext of userOptions.extensions) {
      if (typeof ext !== "string" || !EXT_RE.test(ext)) {
        throw new RangeError('Each extension must be a clean dot-prefixed extension like ".html".');
      }
      if (!cleanExts.includes(ext)) cleanExts.push(ext);
    }
    extensions = Object.freeze(cleanExts);
  }

  const expandCheckoutMarkup = userOptions.expandCheckoutMarkup ?? true;
  if (typeof expandCheckoutMarkup !== "boolean") {
    throw new RangeError("expandCheckoutMarkup must be a strict boolean.");
  }

  const defaultButtonLabel = userOptions.defaultButtonLabel ?? "Pay with Paymos";
  if (
    typeof defaultButtonLabel !== "string" ||
    defaultButtonLabel.trim().length === 0 ||
    defaultButtonLabel.length > 120 ||
    containsControlChar(defaultButtonLabel) ||
    containsLoneSurrogate(defaultButtonLabel) ||
    containsSecretOrCredential(defaultButtonLabel)
  ) {
    throw new RangeError("defaultButtonLabel must be a clean non-empty string (<= 120 chars).");
  }

  const defaultTarget = userOptions.defaultTarget ?? "_blank";
  if (defaultTarget !== "_blank" && defaultTarget !== "_self") {
    throw new RangeError('defaultTarget must be "_blank" or "_self".');
  }

  const failOnSecretLeak = userOptions.failOnSecretLeak ?? true;
  if (typeof failOnSecretLeak !== "boolean") {
    throw new RangeError("failOnSecretLeak must be a strict boolean.");
  }

  const scrubSecrets = userOptions.scrubSecrets ?? false;
  if (typeof scrubSecrets !== "boolean") {
    throw new RangeError("scrubSecrets must be a strict boolean.");
  }

  return Object.freeze({
    dataKey,
    extensions,
    expandCheckoutMarkup,
    defaultButtonLabel: defaultButtonLabel.trim(),
    defaultTarget,
    failOnSecretLeak,
    scrubSecrets,
  });
}

function resolvePageLabel(page: LumePageLike): string {
  if (typeof page.outputPath === "string" && page.outputPath.length > 0) {
    return page.outputPath;
  }
  if (typeof page.src?.path === "string" && page.src.path.length > 0) {
    return `${page.src.path}${page.src.ext ?? ""}`;
  }
  const url = page.data?.url;
  if (typeof url === "string" && url.length > 0) {
    return url;
  }
  return "(lume html page)";
}

function processSinglePage(page: LumePageLike, opts: NormalizedPluginOptions): void {
  if (page === null || typeof page !== "object") return;
  const rawContent = page.content;
  if (rawContent === undefined || rawContent === null) return;

  const isBytes = rawContent instanceof Uint8Array;
  let html: string;
  if (typeof rawContent === "string") {
    html = rawContent;
  } else if (isBytes) {
    // Non-fatal UTF-8 decoding guarantees invalid byte prefixes can never bypass Secret Leak Guard.
    html = utf8LenientDecoder.decode(rawContent);
  } else {
    return;
  }

  let updated = html;
  if (opts.expandCheckoutMarkup) {
    updated = expandPaymosCheckoutMarkup(updated, {
      defaultButtonLabel: opts.defaultButtonLabel,
      defaultTarget: opts.defaultTarget,
    });
  }

  if (opts.failOnSecretLeak || opts.scrubSecrets) {
    updated = guardHtmlSecrets(updated, {
      failOnSecretLeak: opts.failOnSecretLeak,
      scrubSecrets: opts.scrubSecrets,
      pagePath: resolvePageLabel(page),
    });
  }

  if (updated !== html) {
    page.content = isBytes ? utf8Encoder.encode(updated) : updated;
  }
}

/**
 * Lume v2/v3 static-site plugin factory for Paymos.
 *
 * ```ts
 * import lume from "lume/mod.ts";
 * import paymos from "@paymos/lume";
 *
 * const site = lume();
 * site.use(paymos());
 * export default site;
 * ```
 */
export function paymos(userOptions?: PaymosLumePluginOptions): LumePlugin {
  const opts = normalizePluginOptions(userOptions);

  return (site: LumeSiteLike): void => {
    if (
      !site ||
      typeof site !== "object" ||
      typeof site.filter !== "function" ||
      typeof site.data !== "function" ||
      typeof site.process !== "function"
    ) {
      throw new RangeError(
        "paymos() requires a Lume Site instance implementing filter(), data(), and process().",
      );
    }

    site.data(opts.dataKey, createPaymosLumeData());

    site.filter(
      "paymosCheckoutUrl",
      (rawUrl: unknown, expectedInvoiceId?: string) => paymosCheckoutUrl(rawUrl, expectedInvoiceId),
    );

    site.filter(
      "paymosCheckoutButton",
      (
        input: PaymosCheckoutButtonInput | string,
        overrides?: Partial<PaymosCheckoutButtonInput>,
      ) =>
        paymosCheckoutButton(input, overrides, {
          defaultButtonLabel: opts.defaultButtonLabel,
          defaultTarget: opts.defaultTarget,
        }),
    );

    site.filter(
      "paymosInvoiceStatus",
      (status: unknown, format?: "badge" | "label" | "category") =>
        paymosInvoiceStatus(status, format),
    );

    site.filter(
      "paymosNetworkBadges",
      (assetOrNetworks?: unknown, kind?: "deposit" | "withdrawal") =>
        paymosNetworkBadges(assetOrNetworks, kind),
    );

    site.filter("paymosAssetLabel", (currency: unknown) => paymosAssetLabel(currency));

    site.process([...opts.extensions], (pages: LumePageLike[]) => {
      const list = Array.isArray(pages) ? pages : [pages as unknown as LumePageLike];
      for (const page of list) {
        processSinglePage(page, opts);
      }
    });
  };
}

export default paymos;
