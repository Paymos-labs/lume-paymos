/**
 * Pure Web Standards branchless constant-time Paymos `X-Webhook-Signature` verifier
 * (synchronous FIPS 180-4 / RFC 2104 AND async `crypto.subtle`), strict HTTP framing
 * validator, strict RFC 8259 webhook envelope parser, binary min-heap TTL
 * `<live|test>:<event_id>` replay store with 128-bit `crypto.getRandomValues` lease tokens,
 * Lume `Server` middleware (`createPaymosLumeMiddleware`), and optional duck-typed Node
 * `http` adapter for `lume-paymos` (`@paymos/lume/server`).
 *
 * Zero third-party dependencies; zero `node:*` imports.
 */

import {
  assertCheckoutUrl,
  bytesToHex,
  concatBytes,
  DEFAULT_WEBHOOK_TOLERANCE_SECONDS,
  hexToBytes,
  hmacSha256Bytes,
  hmacSha256Subtle,
  isAssetCompatibleWithNetwork,
  isPaymosCryptoAsset,
  isPaymosTerminalInvoiceStatus,
  isPaymosWebhookEventType,
  isPaymosWithdrawalNetwork,
  isValidCoupledNetworkChainId,
  MAX_PAYLOAD_BYTES,
  MAX_ROTATION_SECRETS,
  MAX_UNIX_TIMESTAMP_SECONDS,
  MAX_WEBHOOK_HEADER_BYTES,
  MAX_WEBHOOK_PAYLOAD_BYTES,
  MAX_WEBHOOK_SIGNATURES,
  MAX_WEBHOOK_TOLERANCE_SECONDS,
  MIN_WEBHOOK_TOLERANCE_SECONDS,
  PAYMOS_WEBHOOK_SIGNATURE_HEADER,
  type PaymosInvoiceStatus,
  type PaymosWebhookEventType,
  randomLeaseTokenHex,
  sha256Bytes,
  timingSafeEqualBytes,
  utf8Encode,
} from "./catalog.ts";
import { normalizeEnvironmentInput } from "./client.ts";
import {
  buildProblemDetailsHttpResponse,
  getUtf8ByteLengthBounded,
  HARDENED_JSON_HEADERS,
  mergeProtectedHttpHeaders,
  parseStrictJsonObject,
  type ProblemDetailsHttpResponse,
} from "./problemDetails.ts";
import {
  assertNoCredentialLeak,
  assertNoNumericFinancialFields,
  assertValidInvoiceId,
  reconcilePaymosInvoiceEvent,
} from "./reconcile.ts";
import {
  containsControlChar,
  containsLoneSurrogate,
  containsSecretOrCredential,
  isWellFormedUtf8String,
  redactAndTruncate,
  toAsciiLowerCase,
} from "./redactor.ts";
import type {
  LumeMiddleware,
  LumeRequestHandler,
  PaymosEnvironmentInput,
  PaymosInvoiceState,
  PaymosKeyEnvironment,
  PaymosReconcileInvoiceResult,
} from "./types.ts";

export interface PaymosWebhookEvent<TData = Record<string, unknown>> {
  readonly event_id: string;
  readonly event_type: PaymosWebhookEventType;
  readonly known_event_type: boolean;
  readonly version: number;
  readonly occurred_at: number;
  readonly data: TData;
}

export interface ParsedPaymosWebhookSignatureHeader {
  readonly timestamp: number;
  readonly signatures: readonly string[];
}

export type WebhookHeadersInput =
  | Headers
  | Readonly<Record<string, string | readonly string[] | undefined>>
  | readonly (readonly [string, string])[];

export interface VerifyPaymosWebhookSignatureInput {
  readonly secret: string | readonly string[] | null | undefined;
  readonly previousSecret?: string | null | undefined;
  readonly secondarySecret?: string | null | undefined;
  readonly signatureHeader?: string | null | undefined;
  readonly headers?: WebhookHeadersInput | null | undefined;
  readonly rawBody: string | Uint8Array;
  readonly nowSeconds?: number | undefined;
  /** Alias for {@link nowSeconds}. */
  readonly nowSec?: number | undefined;
  readonly toleranceSeconds?: number | undefined;
  readonly maxBodyBytes?: number | undefined;
}

export interface VerifyPaymosWebhookInput extends VerifyPaymosWebhookSignatureInput {
  readonly strictEventType?: boolean | undefined;
}

export interface VerifyWebhookHttpRequestInput {
  readonly method?: string | undefined;
  readonly url?: string | undefined;
  readonly headers: WebhookHeadersInput | null;
  readonly rawBody: string | Uint8Array;
  readonly secret: string | readonly string[] | null | undefined;
  readonly previousSecret?: string | null | undefined;
  readonly secondarySecret?: string | null | undefined;
  readonly nowSeconds?: number | undefined;
  /** Alias for {@link nowSeconds}. */
  readonly nowSec?: number | undefined;
  readonly toleranceSeconds?: number | undefined;
  readonly maxBodyBytes?: number | undefined;
  readonly strictEventType?: boolean | undefined;
  readonly requireJsonContentType?: boolean | undefined;
  readonly instance?: string | undefined;
}

export type WebhookHeaderExtractionResult =
  | { readonly ok: true; readonly value: string }
  | {
    readonly ok: false;
    readonly reason:
      | "missing_signature"
      | "duplicate_header"
      | "forbidden_legacy_header"
      | "invalid_header_name"
      | "malformed_header"
      | "unsupported_content_encoding";
    readonly message: string;
  };

export type WebhookVerificationFailureReason =
  | "invalid_input"
  | "invalid_body"
  | "payload_too_large"
  | "invalid_tolerance"
  | "invalid_timestamp"
  | "unsupported_content_encoding"
  | "missing_signature"
  | "duplicate_header"
  | "forbidden_legacy_header"
  | "invalid_header_name"
  | "malformed_header"
  | "timestamp_skew"
  | "signature_mismatch";

export type WebhookVerificationResult =
  | {
    readonly valid: true;
    readonly timestamp: number;
    readonly matchedIndex: number;
    readonly matchedSecretIndex: number;
    readonly signatureCount: number;
    readonly skewSeconds: number;
  }
  | {
    readonly valid: false;
    readonly reason: WebhookVerificationFailureReason;
    readonly message: string;
    readonly timestamp?: number | undefined;
    readonly skewSeconds?: number | undefined;
  };

export interface BuildPaymosWebhookHeaderInput {
  readonly secret: string;
  readonly timestamp: number;
  readonly rawBody: string | Uint8Array;
  readonly previousSecret?: string | undefined;
}

export type ParseWebhookEventResult<TData = Record<string, unknown>> =
  | { readonly ok: true; readonly event: PaymosWebhookEvent<TData>; readonly payloadSha256: string }
  | { readonly ok: false; readonly reason: string; readonly message: string };

export type VerifyPaymosWebhookResult<TData = Record<string, unknown>> =
  | {
    readonly ok: true;
    readonly verification: Extract<WebhookVerificationResult, { valid: true }>;
    readonly event: PaymosWebhookEvent<TData>;
    readonly payloadSha256: string;
  }
  | {
    readonly ok: false;
    readonly stage: "signature" | "payload";
    readonly reason: string;
    readonly message: string;
  };

export type VerifyWebhookHttpRequestResult<TData = Record<string, unknown>> =
  | {
    readonly ok: true;
    readonly verification: Extract<WebhookVerificationResult, { valid: true }>;
    readonly event: PaymosWebhookEvent<TData>;
    readonly payloadSha256: string;
  }
  | {
    readonly ok: false;
    readonly response: ProblemDetailsHttpResponse;
  };

/** Minimal duck-typed Node `http.IncomingMessage` interface (zero `node:http` import required). */
export interface NodeIncomingMessageLike {
  readonly method?: string | undefined;
  readonly url?: string | undefined;
  readonly rawHeaders?: readonly string[] | undefined;
  readonly headers: Readonly<Record<string, string | readonly string[] | undefined>>;
  readonly complete?: boolean | undefined;
  on(event: string, listener: (...args: unknown[]) => void): unknown;
  off(event: string, listener: (...args: unknown[]) => void): unknown;
  pause?(): unknown;
  destroy?(): unknown;
}

/** Minimal duck-typed Node `http.ServerResponse` interface (zero `node:http` import required). */
export interface NodeServerResponseLike {
  readonly writableEnded?: boolean | undefined;
  readonly destroyed?: boolean | undefined;
  readonly headersSent?: boolean | undefined;
  writeHead(statusCode: number, headers?: Readonly<Record<string, string>>): unknown;
  end(chunk?: string | Uint8Array, cb?: () => void): unknown;
  destroy?(): unknown;
}

const MAX_CREDENTIAL_LENGTH = 256;
const MAX_IDENTIFIER_LENGTH = 256;
const MAX_VERSION_INT = 2_147_483_647;
const DEFAULT_BODY_READ_TIMEOUT_MS = 15_000;
const MIN_BODY_READ_TIMEOUT_MS = 50;
const MAX_BODY_READ_TIMEOUT_MS = 60_000;

const PRINTABLE_ASCII_RE = /^[\x21-\x7e]+$/;
const UNIX_TIMESTAMP_RE = /^[1-9]\d{0,11}$/;
const RFC9110_FIELD_NAME_RE = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]{1,256}$/;
const STRUCTURED_JSON_MEDIA_TYPE_RE = /^application\/[a-z0-9!#$&^_.+-]+\+json$/;
const LOWER_HEX_64_RE = /^[0-9a-f]{64}$/;
const NON_PRINTABLE_ASCII_HEADER_RE = /[^\x21-\x7e]/;
const WEBHOOK_SECRET_FORMAT_RE = /^whsec_[\x21-\x7e]{1,250}$/;
const UNICODE_FORMAT_OR_SPACE_RE = /[\s\p{Cf}]/u;

// Non-prefixed constant-work dummy HMAC pad (zero secret-presence or timing oracle).
const DUMMY_TIMING_HMAC_KEY = utf8Encode("paymos-lume-constant-work-pad");

const WHSEC_PFX = "whsec";
const BARE_WEBHOOK_SECRETS: ReadonlySet<string> = new Set([
  `${WHSEC_PFX}_`,
  `${WHSEC_PFX}_live_`,
  `${WHSEC_PFX}_test_`,
]);

const METHOD_OVERRIDE_HEADERS: ReadonlySet<string> = new Set([
  "x-http-method-override",
  "x-method-override",
  "x-http-method",
]);

const INVOICE_WEBHOOK_EVENT_STATUS_MAP: Readonly<Record<string, PaymosInvoiceStatus>> = Object
  .freeze(
    Object.assign(Object.create(null) as Record<string, PaymosInvoiceStatus>, {
      "invoice.awaiting_payment": "awaiting_payment",
      "invoice.confirming": "confirming",
      "invoice.underpaid_waiting": "underpaid_waiting",
      "invoice.paid": "paid",
      "invoice.paid_over": "paid_over",
      "invoice.underpaid": "underpaid",
      "invoice.expired": "expired",
      "invoice.cancelled": "cancelled",
    }),
  );

export const FORBIDDEN_SIGNATURE_ALIASES: ReadonlySet<string> = (() => {
  const vendor = "paymos";
  return new Set([
    ["x", vendor, "signature"].join("-"),
    ["x", vendor, "signatures"].join("-"),
    ["x", vendor, "webhook"].join("-"),
    ["x", vendor, "webhook", "signature"].join("-"),
    [vendor, "webhook", "signature"].join("-"),
    [vendor, "signature"].join("-"),
    "x-webhook-signatures",
    "webhook-signature",
    "webhook-signatures",
    "x-signature",
    "x-hub-signature",
    "x-hub-signature-256",
  ]);
})();

function compareAscii(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

export function trimAsciiOws(value: string): string {
  let start = 0;
  let end = value.length;
  while (start < end) {
    const c = value.charCodeAt(start);
    if (c === 0x20 || c === 0x09) start += 1;
    else break;
  }
  while (end > start) {
    const c = value.charCodeAt(end - 1);
    if (c === 0x20 || c === 0x09) end -= 1;
    else break;
  }
  return start === 0 && end === value.length ? value : value.slice(start, end);
}

function hasForbiddenHeaderValueChar(value: string): boolean {
  if (!isWellFormedUtf8String(value)) return true;
  for (let i = 0; i < value.length; i += 1) {
    const code = value.charCodeAt(i);
    if (code <= 0x08 || (code >= 0x0a && code <= 0x1f) || code >= 0x7f) {
      return true;
    }
  }
  return false;
}

export function isValidHttpHeaderName(name: unknown): name is string {
  return typeof name === "string" && RFC9110_FIELD_NAME_RE.test(name);
}

export function isPaymosWebhookSecretFormat(secret: unknown): secret is string {
  if (typeof secret !== "string" || secret.length > MAX_CREDENTIAL_LENGTH) return false;
  if (!WEBHOOK_SECRET_FORMAT_RE.test(secret)) return false;
  if (BARE_WEBHOOK_SECRETS.has(toAsciiLowerCase(secret))) return false;
  return true;
}

export function isIdentityContentEncoding(
  headerValue: string | readonly string[] | null | undefined,
): boolean {
  if (headerValue === undefined || headerValue === null) return true;
  if (Array.isArray(headerValue)) {
    if (headerValue.length === 0) return true;
    if (headerValue.length > 1) return false;
    return isIdentityContentEncoding(headerValue[0]);
  }
  if (typeof headerValue !== "string") return false;
  if (hasForbiddenHeaderValueChar(headerValue) || headerValue.includes(",")) return false;
  const trimmed = trimAsciiOws(headerValue);
  if (trimmed === "") return false;
  return toAsciiLowerCase(trimmed) === "identity";
}

export function isJsonWebhookContentType(headerValue: string | null | undefined): boolean {
  if (typeof headerValue !== "string" || hasForbiddenHeaderValueChar(headerValue)) {
    return false;
  }
  const trimmedHeader = trimAsciiOws(headerValue);
  if (trimmedHeader === "" || trimmedHeader.includes(",")) return false;

  const parts = trimmedHeader.split(";");
  const essence = toAsciiLowerCase(trimAsciiOws(parts[0]!));
  if (essence !== "application/json" && !STRUCTURED_JSON_MEDIA_TYPE_RE.test(essence)) {
    return false;
  }

  let charsetCount = 0;
  for (let i = 1; i < parts.length; i += 1) {
    const param = trimAsciiOws(parts[i]!);
    if (param === "") continue;
    const eqIdx = param.indexOf("=");
    if (eqIdx < 1) return false;
    const rawName = trimAsciiOws(param.slice(0, eqIdx));
    const rawVal = trimAsciiOws(param.slice(eqIdx + 1));
    if (!RFC9110_FIELD_NAME_RE.test(rawName) || rawVal === "") return false;

    let unquoted = rawVal;
    if (rawVal.startsWith('"')) {
      if (rawVal.length < 2 || !rawVal.endsWith('"')) return false;
      unquoted = rawVal.slice(1, -1);
      if (unquoted.includes('"') || containsControlChar(unquoted)) return false;
    } else if (!RFC9110_FIELD_NAME_RE.test(rawVal)) {
      return false;
    }
    if (toAsciiLowerCase(rawName) === "charset") {
      charsetCount += 1;
      if (charsetCount > 1 || toAsciiLowerCase(unquoted) !== "utf-8") return false;
    }
  }

  return true;
}

export function hasDuplicateTimestampInSignatureHeader(header: string): boolean {
  const n = header.length;
  let tCount = 0;
  let start = 0;
  while (start <= n) {
    let end = start;
    while (end < n && header.charCodeAt(end) !== 0x2c) end += 1;
    const seg = header.slice(start, end);
    const eqIdx = seg.indexOf("=");
    if (eqIdx > 0) {
      const key = trimAsciiOws(seg.slice(0, eqIdx));
      if (key === "t") {
        tCount += 1;
        if (tCount > 1) return true;
      }
    }
    if (end === n) break;
    start = end + 1;
  }
  return false;
}

function isValidTransferEncodingHeader(values: readonly string[]): boolean {
  if (values.length === 0) return true;
  if (values.length > 1) return false;
  const raw = values[0]!;
  if (hasForbiddenHeaderValueChar(raw) || raw.includes(",")) return false;
  return toAsciiLowerCase(trimAsciiOws(raw)) === "chunked";
}

function parseValidatedContentLength(
  values: readonly string[],
  maxBodyBytes: number,
):
  | { readonly ok: true; readonly declared: number | null }
  | {
    readonly ok: false;
    readonly status: 400 | 413;
    readonly reason: "invalid_content_length" | "payload_too_large";
    readonly message: string;
  } {
  if (values.length === 0) {
    return Object.freeze({ ok: true, declared: null });
  }
  if (values.length > 1) {
    return Object.freeze({
      ok: false,
      status: 400,
      reason: "invalid_content_length",
      message: "Duplicate Content-Length headers are forbidden.",
    });
  }
  const raw = values[0]!;
  if (hasForbiddenHeaderValueChar(raw) || raw.includes(",")) {
    return Object.freeze({
      ok: false,
      status: 400,
      reason: "invalid_content_length",
      message: "Invalid Content-Length header.",
    });
  }
  const clStr = trimAsciiOws(raw);
  if (!/^(?:0|[1-9]\d*)$/.test(clStr) || clStr.length > 64) {
    return Object.freeze({
      ok: false,
      status: 400,
      reason: "invalid_content_length",
      message: "Invalid Content-Length header.",
    });
  }
  if (clStr.length > 15) {
    return Object.freeze({
      ok: false,
      status: 413,
      reason: "payload_too_large",
      message: `Webhook payload exceeds maximum allowed size (${maxBodyBytes} bytes).`,
    });
  }
  const declared = Number(clStr);
  if (!Number.isSafeInteger(declared) || declared > maxBodyBytes) {
    return Object.freeze({
      ok: false,
      status: 413,
      reason: "payload_too_large",
      message: `Webhook payload exceeds maximum allowed size (${maxBodyBytes} bytes).`,
    });
  }
  return Object.freeze({ ok: true, declared });
}

const MAX_QUERY_DECODE_PASSES = 6;
const utf8LenientDecoder = new TextDecoder("utf-8", { fatal: false });

function hexNibble(code: number): number {
  if (code >= 0x30 && code <= 0x39) return code - 0x30;
  if (code >= 0x41 && code <= 0x46) return code - 0x41 + 10;
  if (code >= 0x61 && code <= 0x66) return code - 0x61 + 10;
  return -1;
}

function decodePercentOnceUtf8(
  input: string,
): { readonly value: string; readonly changed: boolean } {
  if (!input.includes("%")) return { value: input, changed: false };
  const n = input.length;
  const bytes: number[] = [];
  let changed = false;

  for (let i = 0; i < n;) {
    const ch = input.charCodeAt(i);
    if (ch === 0x25 && i + 2 < n) {
      const hi = hexNibble(input.charCodeAt(i + 1));
      const lo = hexNibble(input.charCodeAt(i + 2));
      if (hi >= 0 && lo >= 0) {
        bytes.push((hi << 4) | lo);
        changed = true;
        i += 3;
        continue;
      }
    }
    if (ch < 0x80) {
      bytes.push(ch);
      i += 1;
    } else {
      const nextIdx = ch >= 0xd800 &&
          ch <= 0xdbff &&
          i + 1 < n &&
          input.charCodeAt(i + 1) >= 0xdc00 &&
          input.charCodeAt(i + 1) <= 0xdfff
        ? i + 2
        : i + 1;
      const encoded = utf8Encode(input.slice(i, nextIdx));
      for (let k = 0; k < encoded.length; k += 1) {
        bytes.push(encoded[k]!);
      }
      i = nextIdx;
    }
  }

  if (!changed) return { value: input, changed: false };
  return { value: utf8LenientDecoder.decode(Uint8Array.from(bytes)), changed: true };
}

function hasMalformedPercentEncoding(value: string): boolean {
  const n = value.length;
  for (let i = 0; i < n; i += 1) {
    if (value.charCodeAt(i) === 0x25) {
      if (
        i + 2 >= n ||
        hexNibble(value.charCodeAt(i + 1)) < 0 ||
        hexNibble(value.charCodeAt(i + 2)) < 0
      ) {
        return true;
      }
      i += 2;
    }
  }
  return false;
}

const PERCENT_ENCODED_CTL_OR_DEL_RE = /%(?:0[0-9a-f]|1[0-9a-f]|7f)/i;

function isValidWebhookUrlSyntax(rawUrl: unknown): boolean {
  if (rawUrl === undefined) return true;
  if (typeof rawUrl !== "string") return false;
  if (rawUrl.length === 0) return true;
  if (
    rawUrl.length > 8_192 ||
    containsControlChar(rawUrl) ||
    containsLoneSurrogate(rawUrl) ||
    !isWellFormedUtf8String(rawUrl)
  ) {
    return false;
  }
  const hashIdx = rawUrl.indexOf("#");
  const pathAndQuery = hashIdx >= 0 ? rawUrl.slice(0, hashIdx) : rawUrl;
  if (
    hasMalformedPercentEncoding(pathAndQuery) ||
    PERCENT_ENCODED_CTL_OR_DEL_RE.test(pathAndQuery)
  ) {
    return false;
  }
  return true;
}

function hasMethodOverrideQueryParam(rawUrl: string | undefined): boolean {
  if (typeof rawUrl !== "string" || rawUrl.length === 0) return false;
  const qIdx = rawUrl.indexOf("?");
  if (qIdx < 0) return false;
  let query = rawUrl.slice(qIdx + 1);
  const hashIdx = query.indexOf("#");
  if (hashIdx >= 0) query = query.slice(0, hashIdx);
  if (query.length === 0) return false;

  for (const seg of query.split(/[&;]/)) {
    if (seg === "") continue;
    const eqIdx = seg.indexOf("=");
    const key = eqIdx >= 0 ? seg.slice(0, eqIdx) : seg;
    if (toAsciiLowerCase(key) === "_method") return true;
    if (!key.includes("%")) continue;

    let current = key;
    let stillChanging = false;
    for (let pass = 0; pass < MAX_QUERY_DECODE_PASSES; pass += 1) {
      const step = decodePercentOnceUtf8(current);
      if (!step.changed || step.value === current) {
        stillChanging = false;
        break;
      }
      current = step.value;
      if (toAsciiLowerCase(current) === "_method") return true;
      stillChanging = true;
    }

    if (stillChanging) {
      let probe = current.replace(/%(?:25)+/gi, "%");
      for (let pass = 0; pass < MAX_QUERY_DECODE_PASSES; pass += 1) {
        if (toAsciiLowerCase(probe) === "_method") return true;
        const step = decodePercentOnceUtf8(probe);
        if (!step.changed || step.value === probe) break;
        probe = step.value;
        if (toAsciiLowerCase(probe) === "_method") return true;
      }
      const finalCheck = decodePercentOnceUtf8(probe);
      if (
        finalCheck.changed &&
        finalCheck.value !== probe &&
        /^[%0-9a-fA-F_mMeEtThHoOdD]+$/.test(probe)
      ) {
        return true;
      }
    }
  }
  return false;
}

function collectRawHeaderEntries(
  headers: WebhookHeadersInput | null | undefined,
):
  | { readonly ok: true; readonly entries: [string, string][] }
  | {
    readonly ok: false;
    readonly reason: "missing_signature" | "malformed_header";
    readonly message: string;
  } {
  if (headers === undefined) {
    return Object.freeze({ ok: true, entries: [] });
  }
  if (headers === null || typeof headers !== "object") {
    return Object.freeze({
      ok: false,
      reason: "malformed_header",
      message: "Webhook headers must be a Headers instance, plain object, or [name, value] array.",
    });
  }

  const rawEntries: [string, string][] = [];
  if (typeof Headers !== "undefined" && headers instanceof Headers) {
    headers.forEach((value, name) => {
      rawEntries.push([name, value]);
    });
  } else if (Array.isArray(headers)) {
    for (const item of headers) {
      if (
        !Array.isArray(item) ||
        item.length !== 2 ||
        typeof item[0] !== "string" ||
        typeof item[1] !== "string"
      ) {
        return Object.freeze({
          ok: false,
          reason: "malformed_header",
          message: "Webhook header tuples must be [string, string] pairs.",
        });
      }
      rawEntries.push([item[0], item[1]]);
    }
  } else if (
    typeof headers === "object" &&
    (Object.getPrototypeOf(headers) === Object.prototype || Object.getPrototypeOf(headers) === null)
  ) {
    const record = headers as Readonly<Record<string, string | readonly string[] | undefined>>;
    const sortedKeys = Object.keys(record).sort(compareAscii);
    for (const key of sortedKeys) {
      const rawVal = record[key];
      if (rawVal === undefined) continue;
      if (Array.isArray(rawVal)) {
        for (const v of rawVal) {
          if (typeof v !== "string") {
            return Object.freeze({
              ok: false,
              reason: "malformed_header",
              message: "Header values must be strings.",
            });
          }
          rawEntries.push([key, v]);
        }
      } else if (typeof rawVal === "string") {
        rawEntries.push([key, rawVal]);
      } else {
        return Object.freeze({
          ok: false,
          reason: "malformed_header",
          message: "Header values must be strings.",
        });
      }
    }
  } else {
    return Object.freeze({
      ok: false,
      reason: "malformed_header",
      message: "Webhook headers must be a Headers instance, plain object, or [name, value] array.",
    });
  }

  rawEntries.sort((a, b) => compareAscii(toAsciiLowerCase(a[0]), toAsciiLowerCase(b[0])));
  return Object.freeze({ ok: true, entries: rawEntries });
}

interface NormalizedHeaderMap {
  readonly entries: readonly (readonly [string, string])[];
  readonly contentEncodings: readonly string[];
  readonly contentTypes: readonly string[];
  readonly contentLengths: readonly string[];
  readonly transferEncodings: readonly string[];
  readonly signatures: readonly string[];
  readonly hasForbiddenAlias: boolean;
  readonly hasMethodOverride: boolean;
}

function normalizeAndValidateHeaders(
  headers: WebhookHeadersInput | null | undefined,
):
  | { readonly ok: true; readonly data: NormalizedHeaderMap }
  | {
    readonly ok: false;
    readonly reason: "missing_signature" | "invalid_header_name" | "malformed_header";
    readonly message: string;
  } {
  const collected = collectRawHeaderEntries(headers);
  if (!collected.ok) return collected;

  const sigTargetLower = toAsciiLowerCase(PAYMOS_WEBHOOK_SIGNATURE_HEADER);
  const contentEncodings: string[] = [];
  const contentTypes: string[] = [];
  const contentLengths: string[] = [];
  const transferEncodings: string[] = [];
  const signatures: string[] = [];
  let hasForbiddenAlias = false;
  let hasMethodOverride = false;

  for (const [name, value] of collected.entries) {
    if (!isValidHttpHeaderName(name)) {
      return Object.freeze({
        ok: false,
        reason: "invalid_header_name",
        message: "HTTP header name violates RFC 9110 token syntax.",
      });
    }
    if (hasForbiddenHeaderValueChar(value)) {
      return Object.freeze({
        ok: false,
        reason: "malformed_header",
        message: "HTTP header value contains disallowed control or non-ASCII characters.",
      });
    }
    const lower = toAsciiLowerCase(name);
    if (METHOD_OVERRIDE_HEADERS.has(lower)) {
      hasMethodOverride = true;
    }
    if (FORBIDDEN_SIGNATURE_ALIASES.has(lower)) {
      hasForbiddenAlias = true;
    } else if (lower === "content-encoding") {
      contentEncodings.push(value);
    } else if (lower === "content-type") {
      contentTypes.push(value);
    } else if (lower === "content-length") {
      contentLengths.push(value);
    } else if (lower === "transfer-encoding") {
      transferEncodings.push(value);
    } else if (lower === sigTargetLower) {
      signatures.push(value);
    }
  }

  return Object.freeze({
    ok: true,
    data: Object.freeze({
      entries: collected.entries,
      contentEncodings,
      contentTypes,
      contentLengths,
      transferEncodings,
      signatures,
      hasForbiddenAlias,
      hasMethodOverride,
    }),
  });
}

export function extractWebhookSignatureHeader(
  headers: WebhookHeadersInput | null | undefined,
): WebhookHeaderExtractionResult {
  const norm = normalizeAndValidateHeaders(headers);
  if (!norm.ok) return norm;

  const { contentEncodings, signatures, hasForbiddenAlias } = norm.data;

  if (contentEncodings.length > 0 && !isIdentityContentEncoding(contentEncodings)) {
    return Object.freeze({
      ok: false,
      reason: "unsupported_content_encoding",
      message: "Non-identity Content-Encoding is not supported for Paymos webhook requests.",
    });
  }

  if (hasForbiddenAlias) {
    return Object.freeze({
      ok: false,
      reason: "forbidden_legacy_header",
      message:
        `Non-canonical webhook signature header is forbidden; send ONLY ${PAYMOS_WEBHOOK_SIGNATURE_HEADER}.`,
    });
  }

  if (signatures.length === 0) {
    return Object.freeze({
      ok: false,
      reason: "missing_signature",
      message: `Missing ${PAYMOS_WEBHOOK_SIGNATURE_HEADER} header.`,
    });
  }

  if (signatures.length > 1) {
    return Object.freeze({
      ok: false,
      reason: "duplicate_header",
      message: `Duplicate ${PAYMOS_WEBHOOK_SIGNATURE_HEADER} headers are forbidden.`,
    });
  }

  const trimmed = trimAsciiOws(signatures[0]!);
  if (trimmed === "") {
    return Object.freeze({
      ok: false,
      reason: "missing_signature",
      message: `Missing ${PAYMOS_WEBHOOK_SIGNATURE_HEADER} header.`,
    });
  }

  if (trimmed.includes(", ") || hasDuplicateTimestampInSignatureHeader(trimmed)) {
    return Object.freeze({
      ok: false,
      reason: "duplicate_header",
      message: `Duplicate ${PAYMOS_WEBHOOK_SIGNATURE_HEADER} header values are forbidden.`,
    });
  }

  return Object.freeze({ ok: true, value: trimmed });
}

export function parsePaymosWebhookSignatureHeader(
  header: string | null | undefined,
): ParsedPaymosWebhookSignatureHeader | null {
  if (typeof header !== "string" || header.length === 0 || hasForbiddenHeaderValueChar(header)) {
    return null;
  }
  const trimmed = trimAsciiOws(header);
  if (
    trimmed.length === 0 ||
    trimmed.length > MAX_WEBHOOK_HEADER_BYTES ||
    getUtf8ByteLengthBounded(trimmed, MAX_WEBHOOK_HEADER_BYTES) > MAX_WEBHOOK_HEADER_BYTES ||
    NON_PRINTABLE_ASCII_HEADER_RE.test(trimmed)
  ) {
    return null;
  }

  let timestamp: number | undefined;
  let timestampCount = 0;
  const signatures: string[] = [];

  for (const part of trimmed.split(",")) {
    if (part.length === 0) return null;
    const eqIdx = part.indexOf("=");
    if (eqIdx < 1) return null;
    const key = part.slice(0, eqIdx);
    const value = part.slice(eqIdx + 1);
    if (key === "" || value === "" || value.includes("=")) return null;

    if (key === "t") {
      timestampCount += 1;
      if (timestampCount > 1 || !UNIX_TIMESTAMP_RE.test(value)) return null;
      const parsedTs = Number(value);
      if (
        !Number.isSafeInteger(parsedTs) ||
        parsedTs <= 0 ||
        parsedTs > MAX_UNIX_TIMESTAMP_SECONDS
      ) {
        return null;
      }
      timestamp = parsedTs;
    } else if (key === "v1") {
      if (!LOWER_HEX_64_RE.test(value)) return null;
      if (signatures.length >= MAX_WEBHOOK_SIGNATURES) return null;
      signatures.push(value);
    } else {
      return null;
    }
  }

  if (timestampCount !== 1 || timestamp === undefined || signatures.length === 0) {
    return null;
  }

  return Object.freeze({
    timestamp,
    signatures: Object.freeze(signatures),
  });
}

function isStringOrBytes(value: unknown): value is string | Uint8Array {
  return typeof value === "string" || value instanceof Uint8Array;
}

function toUtf8Bytes(rawBody: string | Uint8Array): Uint8Array {
  return typeof rawBody === "string" ? utf8Encode(rawBody) : rawBody;
}

export function computeWebhookPayloadSha256(rawBody: string | Uint8Array): string {
  return bytesToHex(sha256Bytes(toUtf8Bytes(rawBody)));
}

function buildWebhookSignedPayloadBytes(timestamp: number, bodyBytes: Uint8Array): Uint8Array {
  const prefix = utf8Encode(`${timestamp}.`);
  const payload = new Uint8Array(prefix.byteLength + bodyBytes.byteLength);
  payload.set(prefix, 0);
  payload.set(bodyBytes, prefix.byteLength);
  return payload;
}

function computeWebhookDigestBytes(
  secretBytes: Uint8Array,
  timestamp: number,
  bodyBytes: Uint8Array,
): Uint8Array {
  return hmacSha256Bytes(secretBytes, buildWebhookSignedPayloadBytes(timestamp, bodyBytes));
}

export function computePaymosWebhookSignatureHex(
  secret: string,
  timestamp: number,
  rawBody: string | Uint8Array,
): string {
  if (!isPaymosWebhookSecretFormat(secret)) {
    throw new RangeError("Webhook secret must match canonical whsec_* format.");
  }
  if (
    typeof timestamp !== "number" ||
    !Number.isSafeInteger(timestamp) ||
    timestamp <= 0 ||
    timestamp > MAX_UNIX_TIMESTAMP_SECONDS
  ) {
    throw new RangeError(
      `Webhook timestamp must be a positive integer <= ${MAX_UNIX_TIMESTAMP_SECONDS}.`,
    );
  }
  if (
    !isStringOrBytes(rawBody) ||
    (typeof rawBody === "string" && !isWellFormedUtf8String(rawBody))
  ) {
    throw new RangeError("Webhook rawBody must be a valid UTF-8 string or Uint8Array.");
  }
  return bytesToHex(
    computeWebhookDigestBytes(utf8Encode(secret), timestamp, toUtf8Bytes(rawBody)),
  );
}

export function buildPaymosWebhookSignatureHeader(input: BuildPaymosWebhookHeaderInput): string {
  const sig1 = computePaymosWebhookSignatureHex(input.secret, input.timestamp, input.rawBody);
  if (input.previousSecret !== undefined) {
    const sig2 = computePaymosWebhookSignatureHex(
      input.previousSecret,
      input.timestamp,
      input.rawBody,
    );
    return `t=${input.timestamp},v1=${sig1},v1=${sig2}`;
  }
  return `t=${input.timestamp},v1=${sig1}`;
}

function resolveCandidateSecrets(input: VerifyPaymosWebhookSignatureInput): {
  readonly allValid: boolean;
  readonly buffers: readonly Uint8Array[];
} {
  const rawList: unknown[] = [];
  let primaryValid = true;

  if (Array.isArray(input.secret)) {
    if (input.secret.length === 0 || input.secret.length > MAX_ROTATION_SECRETS) {
      primaryValid = false;
    } else {
      for (const s of input.secret) rawList.push(s);
    }
  } else {
    rawList.push(input.secret);
  }

  if (input.previousSecret !== undefined && input.previousSecret !== null) {
    rawList.push(input.previousSecret);
  }
  if (input.secondarySecret !== undefined && input.secondarySecret !== null) {
    rawList.push(input.secondarySecret);
  }

  if (!primaryValid || rawList.length === 0 || rawList.length > MAX_ROTATION_SECRETS) {
    return { allValid: false, buffers: [DUMMY_TIMING_HMAC_KEY] };
  }

  const buffers: Uint8Array[] = [];
  let allOk = true;
  for (let i = 0; i < rawList.length; i += 1) {
    const item = rawList[i];
    if (isPaymosWebhookSecretFormat(item)) {
      buffers.push(utf8Encode(item));
    } else {
      allOk = false;
      buffers.push(DUMMY_TIMING_HMAC_KEY);
    }
  }

  return { allValid: allOk, buffers };
}

interface PreparedWebhookSigVerify {
  readonly parsed: ParsedPaymosWebhookSignatureHeader;
  readonly skewSeconds: number;
  readonly toleranceSeconds: number;
  readonly bodyBytes: Uint8Array;
  readonly candidateSecrets: {
    readonly allValid: boolean;
    readonly buffers: readonly Uint8Array[];
  };
}

function prepareWebhookSigVerification(
  input: VerifyPaymosWebhookSignatureInput,
):
  | { readonly ok: true; readonly data: PreparedWebhookSigVerify }
  | { readonly ok: false; readonly failure: Extract<WebhookVerificationResult, { valid: false }> } {
  if (!input || typeof input !== "object" || Array.isArray(input)) {
    return {
      ok: false,
      failure: Object.freeze({
        valid: false,
        reason: "invalid_input",
        message: "Webhook verification input must be a plain object.",
      }),
    };
  }

  const maxBodyBytes = input.maxBodyBytes === undefined
    ? MAX_WEBHOOK_PAYLOAD_BYTES
    : input.maxBodyBytes;
  if (
    !Number.isSafeInteger(maxBodyBytes) ||
    maxBodyBytes < 1 ||
    maxBodyBytes > MAX_WEBHOOK_PAYLOAD_BYTES
  ) {
    return {
      ok: false,
      failure: Object.freeze({
        valid: false,
        reason: "invalid_body",
        message: `maxBodyBytes must be an integer between 1 and ${MAX_WEBHOOK_PAYLOAD_BYTES}.`,
      }),
    };
  }

  if (!isStringOrBytes(input.rawBody)) {
    return {
      ok: false,
      failure: Object.freeze({
        valid: false,
        reason: "invalid_body",
        message: "Webhook rawBody must be a string or Uint8Array.",
      }),
    };
  }

  if (typeof input.rawBody === "string" && !isWellFormedUtf8String(input.rawBody)) {
    return {
      ok: false,
      failure: Object.freeze({
        valid: false,
        reason: "invalid_body",
        message: "Webhook rawBody contains unpaired UTF-16 surrogate code units.",
      }),
    };
  }

  const bodyLen = getUtf8ByteLengthBounded(input.rawBody, maxBodyBytes);
  if (bodyLen > maxBodyBytes) {
    return {
      ok: false,
      failure: Object.freeze({
        valid: false,
        reason: "payload_too_large",
        message: `Webhook payload exceeds maximum allowed size (${maxBodyBytes} bytes).`,
      }),
    };
  }

  const toleranceSeconds = input.toleranceSeconds === undefined
    ? DEFAULT_WEBHOOK_TOLERANCE_SECONDS
    : input.toleranceSeconds;
  if (
    typeof toleranceSeconds !== "number" ||
    !Number.isSafeInteger(toleranceSeconds) ||
    toleranceSeconds < MIN_WEBHOOK_TOLERANCE_SECONDS ||
    toleranceSeconds > MAX_WEBHOOK_TOLERANCE_SECONDS
  ) {
    return {
      ok: false,
      failure: Object.freeze({
        valid: false,
        reason: "invalid_tolerance",
        message:
          `toleranceSeconds must be an integer between ${MIN_WEBHOOK_TOLERANCE_SECONDS} and ${MAX_WEBHOOK_TOLERANCE_SECONDS}.`,
      }),
    };
  }

  const rawNow = input.nowSeconds !== undefined ? input.nowSeconds : input.nowSec;
  const nowSeconds = rawNow === undefined ? Math.floor(Date.now() / 1_000) : rawNow;
  if (
    typeof nowSeconds !== "number" ||
    !Number.isSafeInteger(nowSeconds) ||
    nowSeconds <= 0 ||
    nowSeconds > MAX_UNIX_TIMESTAMP_SECONDS
  ) {
    return {
      ok: false,
      failure: Object.freeze({
        valid: false,
        reason: "invalid_timestamp",
        message: "nowSeconds must be a valid positive Unix timestamp in seconds.",
      }),
    };
  }

  let rawHeaderValue: string | null | undefined = input.signatureHeader;
  if (rawHeaderValue === undefined && input.headers !== undefined) {
    const extracted = extractWebhookSignatureHeader(input.headers);
    if (!extracted.ok) {
      return {
        ok: false,
        failure: Object.freeze({
          valid: false,
          reason: extracted.reason,
          message: extracted.message,
        }),
      };
    }
    rawHeaderValue = extracted.value;
  } else if (rawHeaderValue !== undefined && input.headers !== undefined) {
    const extracted = extractWebhookSignatureHeader(input.headers);
    if (!extracted.ok && extracted.reason !== "missing_signature") {
      return {
        ok: false,
        failure: Object.freeze({
          valid: false,
          reason: extracted.reason,
          message: extracted.message,
        }),
      };
    }
  }

  if (
    rawHeaderValue === undefined ||
    rawHeaderValue === null ||
    trimAsciiOws(rawHeaderValue) === ""
  ) {
    return {
      ok: false,
      failure: Object.freeze({
        valid: false,
        reason: "missing_signature",
        message: `Missing ${PAYMOS_WEBHOOK_SIGNATURE_HEADER} header.`,
      }),
    };
  }

  const parsed = parsePaymosWebhookSignatureHeader(rawHeaderValue);
  if (parsed === null) {
    return {
      ok: false,
      failure: Object.freeze({
        valid: false,
        reason: "malformed_header",
        message: `Malformed ${PAYMOS_WEBHOOK_SIGNATURE_HEADER} header.`,
      }),
    };
  }

  return {
    ok: true,
    data: {
      parsed,
      skewSeconds: Math.abs(nowSeconds - parsed.timestamp),
      toleranceSeconds,
      bodyBytes: toUtf8Bytes(input.rawBody),
      candidateSecrets: resolveCandidateSecrets(input),
    },
  };
}

function finalizeWebhookSigResult(
  prep: PreparedWebhookSigVerify,
  matched: number,
  matchedIndex: number,
  matchedSecretIndex: number,
): WebhookVerificationResult {
  if (!prep.candidateSecrets.allValid) {
    return Object.freeze({
      valid: false,
      reason: "signature_mismatch",
      message: "Webhook signature verification failed.",
      timestamp: prep.parsed.timestamp,
      skewSeconds: prep.skewSeconds,
    });
  }

  if (prep.skewSeconds > prep.toleranceSeconds) {
    return Object.freeze({
      valid: false,
      reason: "timestamp_skew",
      message:
        `Webhook timestamp skew (${prep.skewSeconds}s) exceeds tolerance (${prep.toleranceSeconds}s).`,
      timestamp: prep.parsed.timestamp,
      skewSeconds: prep.skewSeconds,
    });
  }

  if (matched === 1) {
    return Object.freeze({
      valid: true,
      timestamp: prep.parsed.timestamp,
      matchedIndex,
      matchedSecretIndex,
      signatureCount: prep.parsed.signatures.length,
      skewSeconds: prep.skewSeconds,
    });
  }

  return Object.freeze({
    valid: false,
    reason: "signature_mismatch",
    message: "Webhook signature did not match payload bytes.",
    timestamp: prep.parsed.timestamp,
    skewSeconds: prep.skewSeconds,
  });
}

/**
 * Branchless constant-time synchronous Paymos `X-Webhook-Signature` verifier supporting primary
 * + rotated dual `whsec_*` secrets with zero secret-presence timing oracle.
 */
export function verifyPaymosWebhookSignature(
  input: VerifyPaymosWebhookSignatureInput,
): WebhookVerificationResult {
  const prepRes = prepareWebhookSigVerification(input);
  if (!prepRes.ok) return prepRes.failure;
  const prep = prepRes.data;

  let matched = 0;
  let matchedIndex = -1;
  let matchedSecretIndex = -1;

  for (let sIdx = 0; sIdx < prep.candidateSecrets.buffers.length; sIdx += 1) {
    const expected = computeWebhookDigestBytes(
      prep.candidateSecrets.buffers[sIdx]!,
      prep.parsed.timestamp,
      prep.bodyBytes,
    );
    for (let vIdx = 0; vIdx < prep.parsed.signatures.length; vIdx += 1) {
      const provided = hexToBytes(prep.parsed.signatures[vIdx]!);
      const eq = provided !== null && timingSafeEqualBytes(provided, expected);
      if (eq && matched === 0) {
        matched = 1;
        matchedIndex = vIdx;
        matchedSecretIndex = sIdx;
      }
    }
  }

  return finalizeWebhookSigResult(prep, matched, matchedIndex, matchedSecretIndex);
}

/**
 * Branchless constant-time asynchronous Web Crypto (`crypto.subtle`) Paymos `X-Webhook-Signature`
 * verifier producing identical verdicts to {@link verifyPaymosWebhookSignature}.
 */
export async function verifyPaymosWebhookSignatureAsync(
  input: VerifyPaymosWebhookSignatureInput,
): Promise<WebhookVerificationResult> {
  const prepRes = prepareWebhookSigVerification(input);
  if (!prepRes.ok) return prepRes.failure;
  const prep = prepRes.data;
  const signedPayload = buildWebhookSignedPayloadBytes(prep.parsed.timestamp, prep.bodyBytes);

  let matched = 0;
  let matchedIndex = -1;
  let matchedSecretIndex = -1;

  for (let sIdx = 0; sIdx < prep.candidateSecrets.buffers.length; sIdx += 1) {
    const expected = await hmacSha256Subtle(prep.candidateSecrets.buffers[sIdx]!, signedPayload);
    for (let vIdx = 0; vIdx < prep.parsed.signatures.length; vIdx += 1) {
      const provided = hexToBytes(prep.parsed.signatures[vIdx]!);
      const eq = provided !== null && timingSafeEqualBytes(provided, expected);
      if (eq && matched === 0) {
        matched = 1;
        matchedIndex = vIdx;
        matchedSecretIndex = sIdx;
      }
    }
  }

  return finalizeWebhookSigResult(prep, matched, matchedIndex, matchedSecretIndex);
}

const FORBIDDEN_WEBHOOK_IDENTIFIERS: ReadonlySet<string> = new Set([
  "__proto__",
  "constructor",
  "prototype",
]);

function isValidWebhookIdentifier(value: unknown): value is string {
  if (typeof value !== "string" || value.length === 0 || value.length > MAX_IDENTIFIER_LENGTH) {
    return false;
  }
  if (getUtf8ByteLengthBounded(value, MAX_IDENTIFIER_LENGTH) > MAX_IDENTIFIER_LENGTH) return false;
  if (!isWellFormedUtf8String(value) || containsControlChar(value)) return false;
  if (value.trim() !== value || UNICODE_FORMAT_OR_SPACE_RE.test(value)) return false;
  if (FORBIDDEN_WEBHOOK_IDENTIFIERS.has(value)) return false;
  return true;
}

/**
 * Strictly parses a Paymos webhook JSON envelope.
 * Rejects `payment_url` / `hosted_checkout_url` on non-invoice events.
 */
export function parsePaymosWebhookEvent<TData = Record<string, unknown>>(
  rawBody: string | Uint8Array,
  options?: {
    readonly maxBodyBytes?: number | undefined;
    readonly strictEventType?: boolean | undefined;
  } | null,
): ParseWebhookEventResult<TData> {
  if (!isStringOrBytes(rawBody)) {
    return Object.freeze({
      ok: false,
      reason: "invalid_body",
      message: "Webhook rawBody must be a string or Uint8Array.",
    });
  }

  const opts = options && typeof options === "object" ? options : {};
  const maxBodyBytes = opts.maxBodyBytes ?? MAX_WEBHOOK_PAYLOAD_BYTES;
  const parsed = parseStrictJsonObject(rawBody, maxBodyBytes);
  if (!parsed.ok) {
    return Object.freeze({
      ok: false,
      reason: parsed.reason === "root_not_object" ? "validation_error" : parsed.reason,
      message: parsed.message,
    });
  }

  const rec = parsed.value;
  if (
    !isValidWebhookIdentifier(rec.event_id) ||
    rec.event_id.includes("/") ||
    rec.event_id.includes("\\")
  ) {
    return Object.freeze({
      ok: false,
      reason: "validation_error",
      message: "Webhook payload is missing a valid event_id.",
    });
  }

  if (!isValidWebhookIdentifier(rec.event_type) || !PRINTABLE_ASCII_RE.test(rec.event_type)) {
    return Object.freeze({
      ok: false,
      reason: "validation_error",
      message: "Webhook payload is missing a valid printable ASCII event_type.",
    });
  }

  const knownEventType = isPaymosWebhookEventType(rec.event_type);
  if (opts.strictEventType === true && !knownEventType) {
    return Object.freeze({
      ok: false,
      reason: "validation_error",
      message: "Webhook event_type is not in the canonical Paymos webhook event catalog.",
    });
  }

  if (
    typeof rec.version !== "number" ||
    !Number.isSafeInteger(rec.version) ||
    rec.version < 1 ||
    rec.version > MAX_VERSION_INT
  ) {
    return Object.freeze({
      ok: false,
      reason: "validation_error",
      message: "Webhook payload is missing required positive integer field version.",
    });
  }

  if (
    typeof rec.occurred_at !== "number" ||
    !Number.isSafeInteger(rec.occurred_at) ||
    rec.occurred_at <= 0 ||
    rec.occurred_at > MAX_UNIX_TIMESTAMP_SECONDS
  ) {
    return Object.freeze({
      ok: false,
      reason: "validation_error",
      message: "Webhook payload is missing required positive Unix timestamp field occurred_at.",
    });
  }

  if (rec.data === null || typeof rec.data !== "object" || Array.isArray(rec.data)) {
    return Object.freeze({
      ok: false,
      reason: "validation_error",
      message: "Webhook payload is missing required object field data.",
    });
  }

  if (!rec.event_type.startsWith("invoice.")) {
    const dataObj = rec.data as Record<string, unknown>;
    if (
      (Object.prototype.hasOwnProperty.call(dataObj, "payment_url") &&
        dataObj.payment_url !== undefined) ||
      (Object.prototype.hasOwnProperty.call(dataObj, "hosted_checkout_url") &&
        dataObj.hosted_checkout_url !== undefined)
    ) {
      return Object.freeze({
        ok: false,
        reason: "validation_error",
        message: "Non-invoice webhook events must not carry payment_url or hosted_checkout_url.",
      });
    }
  }

  const payloadSha256 = computeWebhookPayloadSha256(rawBody);
  return Object.freeze({
    ok: true,
    payloadSha256,
    event: Object.freeze({
      event_id: rec.event_id,
      event_type: rec.event_type,
      known_event_type: knownEventType,
      version: rec.version,
      occurred_at: rec.occurred_at,
      data: rec.data as TData,
    }),
  });
}

export function verifyPaymosWebhook<TData = Record<string, unknown>>(
  input: VerifyPaymosWebhookInput,
): VerifyPaymosWebhookResult<TData> {
  const redactionList: (string | null | undefined)[] = [];
  if (input && typeof input === "object") {
    if (typeof input.secret === "string") redactionList.push(input.secret);
    else if (Array.isArray(input.secret)) {
      for (const s of input.secret) redactionList.push(s);
    }
    if (typeof input.previousSecret === "string") redactionList.push(input.previousSecret);
    if (typeof input.secondarySecret === "string") redactionList.push(input.secondarySecret);
    if (typeof input.signatureHeader === "string") redactionList.push(input.signatureHeader);
  }

  const verification = verifyPaymosWebhookSignature(input);
  if (!verification.valid) {
    return Object.freeze({
      ok: false,
      stage: "signature",
      reason: verification.reason,
      message: redactAndTruncate(verification.message, 240, redactionList),
    });
  }

  const parsed = parsePaymosWebhookEvent<TData>(input.rawBody, {
    maxBodyBytes: input.maxBodyBytes,
    strictEventType: input.strictEventType,
  });
  if (!parsed.ok) {
    return Object.freeze({
      ok: false,
      stage: "payload",
      reason: parsed.reason,
      message: redactAndTruncate(parsed.message, 240, redactionList),
    });
  }

  return Object.freeze({
    ok: true,
    verification,
    event: parsed.event,
    payloadSha256: parsed.payloadSha256,
  });
}

function buildMethodNotAllowedResponse(
  detail: string,
  instance?: string,
): ProblemDetailsHttpResponse {
  return buildProblemDetailsHttpResponse({
    status: 405,
    code: "method_not_allowed",
    title: "Method Not Allowed",
    detail,
    instance,
    extraHeaders: { Allow: "POST", Connection: "close" },
  });
}

/**
 * Validates HTTP webhook preflight in strict RFC 9457 framing order BEFORE reading any body stream:
 * 1. `405` + `Allow: POST` + `Connection: close`
 * 2. `413` + `Connection: close` declared `Content-Length > maxBodyBytes`
 * 3. `415` + `Connection: close` non-identity `Content-Encoding` or non-UTF-8-JSON `Content-Type`
 * 4. `400` + `Connection: close` malformed URL path/query `%ZZ` or `%00..%1F`/`%7F`
 */
export function checkWebhookMethodAndUrlPreflight(input: {
  readonly method?: string | undefined;
  readonly url?: string | undefined;
  readonly headers?: WebhookHeadersInput | null | undefined;
  readonly maxBodyBytes?: number | undefined;
  readonly requireJsonContentType?: boolean | undefined;
  readonly checkMediaHeaders?: boolean | undefined;
  readonly instance?: string | undefined;
}): ProblemDetailsHttpResponse | null {
  // 1. 405 Method Not Allowed
  if (input.method !== undefined && input.method !== "POST") {
    return buildMethodNotAllowedResponse(
      "Paymos webhook endpoints accept HTTP POST requests only.",
      input.instance,
    );
  }

  if (typeof input.url === "string" && hasMethodOverrideQueryParam(input.url)) {
    return buildMethodNotAllowedResponse(
      "HTTP method override query parameter is not permitted.",
      input.instance,
    );
  }

  const rawEntriesRes = collectRawHeaderEntries(input.headers);
  if (rawEntriesRes.ok) {
    for (const [name] of rawEntriesRes.entries) {
      if (METHOD_OVERRIDE_HEADERS.has(toAsciiLowerCase(name))) {
        return buildMethodNotAllowedResponse(
          "HTTP method override headers are not permitted.",
          input.instance,
        );
      }
    }
  }

  // 2. 413 Payload Too Large
  const maxBodyBytes = input.maxBodyBytes ?? MAX_WEBHOOK_PAYLOAD_BYTES;
  if (rawEntriesRes.ok) {
    const clPeek: string[] = [];
    let hasTePeek = false;
    for (const [name, value] of rawEntriesRes.entries) {
      const lower = toAsciiLowerCase(name);
      if (lower === "content-length") clPeek.push(value);
      else if (lower === "transfer-encoding") hasTePeek = true;
    }
    if (!hasTePeek && clPeek.length === 1) {
      const clCheck = parseValidatedContentLength(clPeek, maxBodyBytes);
      if (!clCheck.ok && clCheck.status === 413) {
        return buildProblemDetailsHttpResponse({
          status: 413,
          code: "payload_too_large",
          title: "Payload Too Large",
          detail: clCheck.message,
          instance: input.instance,
          extraHeaders: { Connection: "close" },
        });
      }
    }
  }

  // 3. 415 Unsupported Media Type
  if (
    input.checkMediaHeaders !== false &&
    input.headers !== undefined &&
    input.headers !== null &&
    rawEntriesRes.ok
  ) {
    const cePeek: string[] = [];
    const ctPeek: string[] = [];
    for (const [name, value] of rawEntriesRes.entries) {
      const lower = toAsciiLowerCase(name);
      if (lower === "content-encoding") cePeek.push(value);
      else if (lower === "content-type") ctPeek.push(value);
    }
    if (cePeek.length > 0 && !isIdentityContentEncoding(cePeek)) {
      return buildProblemDetailsHttpResponse({
        status: 415,
        code: "unsupported_content_encoding",
        title: "Unsupported Media Type",
        detail: "Non-identity Content-Encoding is not supported for Paymos webhook requests.",
        instance: input.instance,
        extraHeaders: { Connection: "close" },
      });
    }
    const requireJsonCt = input.requireJsonContentType !== false;
    if (ctPeek.length > 0 || requireJsonCt) {
      if (ctPeek.length !== 1 || !isJsonWebhookContentType(ctPeek[0])) {
        return buildProblemDetailsHttpResponse({
          status: 415,
          code: "unsupported_media_type",
          title: "Unsupported Media Type",
          detail: "Webhook requests must specify Content-Type: application/json (UTF-8).",
          instance: input.instance,
          extraHeaders: { Connection: "close" },
        });
      }
    }
  }

  // 4. 400 Invalid URL syntax (path + query malformed %XX or %00..%1F / %7F)
  if (!isValidWebhookUrlSyntax(input.url)) {
    return buildProblemDetailsHttpResponse({
      status: 400,
      code: "invalid_url",
      title: "Bad Request",
      detail: "Webhook request URL contains invalid percent-encoding or disallowed characters.",
      instance: input.instance,
      extraHeaders: { Connection: "close" },
    });
  }

  // 4b. 400 Pre-body header syntax, framing (CL+TE, invalid TE, invalid/duplicate CL),
  // forbidden legacy signature aliases, and duplicate X-Webhook-Signature checks.
  if (input.headers !== undefined && input.headers !== null) {
    const norm = normalizeAndValidateHeaders(input.headers);
    if (!norm.ok) {
      return buildProblemDetailsHttpResponse({
        status: 400,
        code: norm.reason,
        title: "Bad Request",
        detail: norm.message,
        instance: input.instance,
        extraHeaders: { Connection: "close" },
      });
    }

    if (norm.data.contentLengths.length > 0 && norm.data.transferEncodings.length > 0) {
      return buildProblemDetailsHttpResponse({
        status: 400,
        code: "conflicting_framing_headers",
        title: "Bad Request",
        detail: "Content-Length and Transfer-Encoding headers must not coexist.",
        instance: input.instance,
        extraHeaders: { Connection: "close" },
      });
    }

    if (
      norm.data.transferEncodings.length > 0 &&
      !isValidTransferEncodingHeader(norm.data.transferEncodings)
    ) {
      return buildProblemDetailsHttpResponse({
        status: 400,
        code: "invalid_transfer_encoding",
        title: "Bad Request",
        detail: "Unsupported or malformed Transfer-Encoding header.",
        instance: input.instance,
        extraHeaders: { Connection: "close" },
      });
    }

    if (norm.data.contentLengths.length > 0) {
      const parsedCl = parseValidatedContentLength(norm.data.contentLengths, maxBodyBytes);
      if (!parsedCl.ok) {
        return buildProblemDetailsHttpResponse({
          status: parsedCl.status,
          code: parsedCl.reason,
          title: parsedCl.status === 413 ? "Payload Too Large" : "Bad Request",
          detail: parsedCl.message,
          instance: input.instance,
          extraHeaders: { Connection: "close" },
        });
      }
    }

    if (norm.data.hasForbiddenAlias) {
      return buildProblemDetailsHttpResponse({
        status: 400,
        code: "forbidden_legacy_header",
        title: "Bad Request",
        detail:
          `Non-canonical webhook signature header is forbidden; send ONLY ${PAYMOS_WEBHOOK_SIGNATURE_HEADER}.`,
        instance: input.instance,
        extraHeaders: { Connection: "close" },
      });
    }

    if (
      norm.data.signatures.length > 1 ||
      (norm.data.signatures.length === 1 &&
        (trimAsciiOws(norm.data.signatures[0]!).includes(", ") ||
          hasDuplicateTimestampInSignatureHeader(trimAsciiOws(norm.data.signatures[0]!))))
    ) {
      return buildProblemDetailsHttpResponse({
        status: 400,
        code: "duplicate_header",
        title: "Bad Request",
        detail: `Duplicate ${PAYMOS_WEBHOOK_SIGNATURE_HEADER} header is forbidden.`,
        instance: input.instance,
        extraHeaders: { Connection: "close" },
      });
    }
  }

  return null;
}

/**
 * Full deterministic HTTP webhook verifier enforcing canonical RFC 9457 framing order:
 * `405 -> 413 -> 415 -> 400 -> 401 -> 400`.
 */
export function verifyWebhookHttpRequest<TData = Record<string, unknown>>(
  input: VerifyWebhookHttpRequestInput,
): VerifyWebhookHttpRequestResult<TData> {
  if (!input || typeof input !== "object" || Array.isArray(input)) {
    return Object.freeze({
      ok: false,
      response: buildProblemDetailsHttpResponse({
        status: 400,
        code: "invalid_request",
        title: "Bad Request",
        detail: "Webhook request input must be a plain object.",
      }),
    });
  }

  const preflightErr = checkWebhookMethodAndUrlPreflight({
    method: input.method,
    url: input.url,
    headers: input.headers,
    maxBodyBytes: input.maxBodyBytes,
    requireJsonContentType: input.requireJsonContentType,
    checkMediaHeaders: true,
    instance: input.instance,
  });
  if (preflightErr !== null) {
    return Object.freeze({ ok: false, response: preflightErr });
  }

  const rawEntriesRes = collectRawHeaderEntries(input.headers);

  const maxBodyBytes = input.maxBodyBytes === undefined
    ? MAX_WEBHOOK_PAYLOAD_BYTES
    : input.maxBodyBytes;
  if (
    !Number.isSafeInteger(maxBodyBytes) ||
    maxBodyBytes < 1 ||
    maxBodyBytes > MAX_WEBHOOK_PAYLOAD_BYTES
  ) {
    return Object.freeze({
      ok: false,
      response: buildProblemDetailsHttpResponse({
        status: 400,
        code: "invalid_body",
        title: "Bad Request",
        detail: `maxBodyBytes must be an integer between 1 and ${MAX_WEBHOOK_PAYLOAD_BYTES}.`,
        instance: input.instance,
      }),
    });
  }

  if (!isStringOrBytes(input.rawBody)) {
    return Object.freeze({
      ok: false,
      response: buildProblemDetailsHttpResponse({
        status: 400,
        code: "invalid_body",
        title: "Bad Request",
        detail: "Webhook rawBody must be a string or Uint8Array.",
        instance: input.instance,
      }),
    });
  }

  const rawBodyIsWellFormedString = typeof input.rawBody === "string"
    ? isWellFormedUtf8String(input.rawBody)
    : true;

  if (typeof input.rawBody === "string" && input.rawBody.length > maxBodyBytes) {
    return Object.freeze({
      ok: false,
      response: buildProblemDetailsHttpResponse({
        status: 413,
        code: "payload_too_large",
        title: "Payload Too Large",
        detail: `Webhook payload exceeds maximum allowed size (${maxBodyBytes} bytes).`,
        instance: input.instance,
        extraHeaders: { Connection: "close" },
      }),
    });
  }

  const actualByteLen = rawBodyIsWellFormedString
    ? getUtf8ByteLengthBounded(input.rawBody, maxBodyBytes)
    : (input.rawBody as string).length;
  if (actualByteLen > maxBodyBytes) {
    return Object.freeze({
      ok: false,
      response: buildProblemDetailsHttpResponse({
        status: 413,
        code: "payload_too_large",
        title: "Payload Too Large",
        detail: `Webhook payload exceeds maximum allowed size (${maxBodyBytes} bytes).`,
        instance: input.instance,
        extraHeaders: { Connection: "close" },
      }),
    });
  }

  if (rawEntriesRes.ok) {
    const clPeek: string[] = [];
    let hasTePeek = false;
    for (const [name, value] of rawEntriesRes.entries) {
      const lower = toAsciiLowerCase(name);
      if (lower === "content-length") clPeek.push(value);
      else if (lower === "transfer-encoding") hasTePeek = true;
    }
    if (!hasTePeek && clPeek.length === 1) {
      const clCheck = parseValidatedContentLength(clPeek, maxBodyBytes);
      if (!clCheck.ok && clCheck.status === 413) {
        return Object.freeze({
          ok: false,
          response: buildProblemDetailsHttpResponse({
            status: 413,
            code: "payload_too_large",
            title: "Payload Too Large",
            detail: clCheck.message,
            instance: input.instance,
            extraHeaders: { Connection: "close" },
          }),
        });
      }
    }
  }

  if (rawEntriesRes.ok) {
    const cePeek: string[] = [];
    for (const [name, value] of rawEntriesRes.entries) {
      if (toAsciiLowerCase(name) === "content-encoding") {
        cePeek.push(value);
      }
    }
    if (cePeek.length > 0 && !isIdentityContentEncoding(cePeek)) {
      return Object.freeze({
        ok: false,
        response: buildProblemDetailsHttpResponse({
          status: 415,
          code: "unsupported_content_encoding",
          title: "Unsupported Media Type",
          detail: "Non-identity Content-Encoding is not supported for Paymos webhook requests.",
          instance: input.instance,
          extraHeaders: { Connection: "close" },
        }),
      });
    }
  }

  if (!rawBodyIsWellFormedString) {
    return Object.freeze({
      ok: false,
      response: buildProblemDetailsHttpResponse({
        status: 400,
        code: "invalid_utf8",
        title: "Bad Request",
        detail: "Webhook payload contains unpaired UTF-16 surrogate code units.",
        instance: input.instance,
      }),
    });
  }

  const norm = normalizeAndValidateHeaders(input.headers);
  if (!norm.ok) {
    return Object.freeze({
      ok: false,
      response: buildProblemDetailsHttpResponse({
        status: norm.reason === "missing_signature" ? 401 : 400,
        code: norm.reason === "missing_signature" ? "invalid_signature" : norm.reason,
        title: norm.reason === "missing_signature" ? "Unauthorized" : "Bad Request",
        detail: norm.reason === "missing_signature"
          ? "Webhook signature verification failed."
          : norm.message,
        instance: input.instance,
        ...(norm.reason === "missing_signature" ? {} : { extraHeaders: { Connection: "close" } }),
      }),
    });
  }

  if (norm.data.contentLengths.length > 0 && norm.data.transferEncodings.length > 0) {
    return Object.freeze({
      ok: false,
      response: buildProblemDetailsHttpResponse({
        status: 400,
        code: "conflicting_framing_headers",
        title: "Bad Request",
        detail: "Content-Length and Transfer-Encoding headers must not coexist.",
        instance: input.instance,
        extraHeaders: { Connection: "close" },
      }),
    });
  }

  if (
    norm.data.transferEncodings.length > 0 &&
    !isValidTransferEncodingHeader(norm.data.transferEncodings)
  ) {
    return Object.freeze({
      ok: false,
      response: buildProblemDetailsHttpResponse({
        status: 400,
        code: "invalid_transfer_encoding",
        title: "Bad Request",
        detail: "Unsupported or malformed Transfer-Encoding header.",
        instance: input.instance,
        extraHeaders: { Connection: "close" },
      }),
    });
  }

  if (norm.data.contentLengths.length > 0) {
    const parsedCl = parseValidatedContentLength(norm.data.contentLengths, maxBodyBytes);
    if (!parsedCl.ok) {
      return Object.freeze({
        ok: false,
        response: buildProblemDetailsHttpResponse({
          status: parsedCl.status,
          code: parsedCl.reason,
          title: parsedCl.status === 413 ? "Payload Too Large" : "Bad Request",
          detail: parsedCl.message,
          instance: input.instance,
          extraHeaders: { Connection: "close" },
        }),
      });
    }
    if (parsedCl.declared !== null && parsedCl.declared !== actualByteLen) {
      return Object.freeze({
        ok: false,
        response: buildProblemDetailsHttpResponse({
          status: 400,
          code: "content_length_mismatch",
          title: "Bad Request",
          detail: "Webhook request body byte length does not match Content-Length header.",
          instance: input.instance,
          extraHeaders: { Connection: "close" },
        }),
      });
    }
  }

  if (norm.data.hasForbiddenAlias) {
    return Object.freeze({
      ok: false,
      response: buildProblemDetailsHttpResponse({
        status: 400,
        code: "forbidden_legacy_header",
        title: "Bad Request",
        detail:
          `Non-canonical webhook signature header is forbidden; send ONLY ${PAYMOS_WEBHOOK_SIGNATURE_HEADER}.`,
        instance: input.instance,
        extraHeaders: { Connection: "close" },
      }),
    });
  }

  if (
    norm.data.signatures.length > 1 ||
    (norm.data.signatures.length === 1 &&
      (trimAsciiOws(norm.data.signatures[0]!).includes(", ") ||
        hasDuplicateTimestampInSignatureHeader(trimAsciiOws(norm.data.signatures[0]!))))
  ) {
    return Object.freeze({
      ok: false,
      response: buildProblemDetailsHttpResponse({
        status: 400,
        code: "duplicate_header",
        title: "Bad Request",
        detail: `Duplicate ${PAYMOS_WEBHOOK_SIGNATURE_HEADER} header is forbidden.`,
        instance: input.instance,
        extraHeaders: { Connection: "close" },
      }),
    });
  }

  const requireJsonCt = input.requireJsonContentType !== false;
  if (norm.data.contentTypes.length > 0 || requireJsonCt) {
    if (
      norm.data.contentTypes.length !== 1 ||
      !isJsonWebhookContentType(norm.data.contentTypes[0])
    ) {
      return Object.freeze({
        ok: false,
        response: buildProblemDetailsHttpResponse({
          status: 415,
          code: "unsupported_media_type",
          title: "Unsupported Media Type",
          detail: "Webhook requests must send a single application/json Content-Type header.",
          instance: input.instance,
          extraHeaders: { Connection: "close" },
        }),
      });
    }
  }

  const verified = verifyPaymosWebhook<TData>({
    secret: input.secret,
    previousSecret: input.previousSecret,
    secondarySecret: input.secondarySecret,
    headers: input.headers,
    rawBody: input.rawBody,
    nowSeconds: input.nowSeconds !== undefined ? input.nowSeconds : input.nowSec,
    toleranceSeconds: input.toleranceSeconds,
    maxBodyBytes: input.maxBodyBytes,
    strictEventType: input.strictEventType,
  });

  if (verified.ok) return verified;

  if (verified.stage === "signature") {
    return Object.freeze({
      ok: false,
      response: buildProblemDetailsHttpResponse({
        status: 401,
        code: "invalid_signature",
        title: "Unauthorized",
        detail: "Webhook signature verification failed.",
        instance: input.instance,
      }),
    });
  }

  return Object.freeze({
    ok: false,
    response: buildProblemDetailsHttpResponse({
      status: 400,
      code: verified.reason,
      title: "Bad Request",
      detail: verified.message,
      instance: input.instance,
    }),
  });
}

// ---------------------------------------------------------------------------
// Bounded Binary Min-Heap Two-Stage TTL Replay Store (`begin` / `complete` / `release`)
// ---------------------------------------------------------------------------

const DEFAULT_MAX_DEDUP_ENTRIES = 10_000;
const DEFAULT_PROCESSED_TTL_MS = 24 * 60 * 60 * 1_000;
const DEFAULT_IN_FLIGHT_TTL_MS = 60_000;

/** Formats the canonical environment-partitioned replay key `<live|test>:<event_id>`. */
export function formatReplayKey(isTest: boolean, eventId: string): string {
  if (typeof isTest !== "boolean") {
    throw new RangeError("isTest must be a strict boolean.");
  }
  if (!isValidWebhookIdentifier(eventId)) {
    throw new RangeError("eventId must be a valid non-empty webhook identifier.");
  }
  return `${isTest ? "test" : "live"}:${eventId}`;
}

export type PaymosWebhookReplayBeginResult =
  | { readonly accepted: true; readonly status: "acquired"; readonly leaseToken: string }
  | { readonly accepted: false; readonly status: "in_flight" | "processed" | "saturated" };

/**
 * Two-stage webhook replay protection interface (`begin` / `complete` / `release`).
 * `complete()` MUST return `true` to confirm durable deduplication (`false` or throw yields HTTP `503`).
 */
export interface PaymosWebhookReplayStore {
  begin(
    replayKey: string,
    nowSeconds?: number,
  ): PaymosWebhookReplayBeginResult | Promise<PaymosWebhookReplayBeginResult>;
  complete(
    replayKey: string,
    leaseToken?: string,
    nowSeconds?: number,
  ): boolean | Promise<boolean>;
  release(replayKey: string, leaseToken?: string): boolean | void | Promise<boolean | void>;
}

export interface InMemoryWebhookReplayStoreOptions {
  readonly maxEntries?: number | undefined;
  readonly ttlMs?: number | undefined;
  readonly ttlSeconds?: number | undefined;
  readonly inFlightTtlMs?: number | undefined;
  readonly leaseTtlSeconds?: number | undefined;
  readonly clock?: (() => number) | undefined;
  /** Optional clock returning Unix seconds (alias support alongside `nowSec`). */
  readonly nowSeconds?: (() => number) | undefined;
  /** Alias for {@link nowSeconds}. */
  readonly nowSec?: (() => number) | undefined;
}

interface InFlightLeaseEntry {
  readonly expiresAtMs: number;
  readonly token: string;
  readonly seq: number;
}

interface ProcessedReplayEntry {
  readonly expiresAtMs: number;
  readonly seq: number;
}

interface ExpiryHeapNode {
  readonly key: string;
  readonly expiresAtMs: number;
  readonly seq: number;
}

/** Binary min-heap ordered by ascending `expiresAtMs` for O(log N) amortized TTL eviction. */
class ExpiryMinHeap {
  readonly #items: ExpiryHeapNode[] = [];

  get size(): number {
    return this.#items.length;
  }

  peek(): ExpiryHeapNode | undefined {
    return this.#items[0];
  }

  push(node: ExpiryHeapNode): void {
    const items = this.#items;
    items.push(node);
    let idx = items.length - 1;
    while (idx > 0) {
      const parent = (idx - 1) >>> 1;
      if (items[parent]!.expiresAtMs <= items[idx]!.expiresAtMs) break;
      const tmp = items[parent]!;
      items[parent] = items[idx]!;
      items[idx] = tmp;
      idx = parent;
    }
  }

  pop(): ExpiryHeapNode | undefined {
    const items = this.#items;
    const n = items.length;
    if (n === 0) return undefined;
    const top = items[0]!;
    const last = items.pop()!;
    if (n > 1) {
      items[0] = last;
      let idx = 0;
      const len = items.length;
      while (true) {
        const left = (idx << 1) + 1;
        const right = left + 1;
        let smallest = idx;
        if (left < len && items[left]!.expiresAtMs < items[smallest]!.expiresAtMs) {
          smallest = left;
        }
        if (right < len && items[right]!.expiresAtMs < items[smallest]!.expiresAtMs) {
          smallest = right;
        }
        if (smallest === idx) break;
        const tmp = items[idx]!;
        items[idx] = items[smallest]!;
        items[smallest] = tmp;
        idx = smallest;
      }
    }
    return top;
  }

  clear(): void {
    this.#items.length = 0;
  }
}

/**
 * Bounded, binary min-heap `O(log N)` amortized TTL in-memory replay store keyed on
 * `<live|test>:<event_id>` (handles out-of-order `nowSeconds`/`nowSec` accurately).
 * Active in-flight leases are NEVER evicted; each `begin()` acquisition returns a unique
 * cryptographically random 128-bit `leaseToken` (`32` lowercase hex chars via Web Crypto
 * `crypto.getRandomValues`) so `complete()` and `release()` enforce strict lease ownership.
 */
export class InMemoryWebhookReplayStore implements PaymosWebhookReplayStore {
  readonly #inFlight = new Map<string, InFlightLeaseEntry>();
  readonly #processed = new Map<string, ProcessedReplayEntry>();
  readonly #inFlightHeap = new ExpiryMinHeap();
  readonly #processedHeap = new ExpiryMinHeap();
  readonly #maxEntries: number;
  readonly #ttlMs: number;
  readonly #inFlightTtlMs: number;
  readonly #clock: () => number;
  #seq = 0;

  constructor(options: InMemoryWebhookReplayStoreOptions = {}) {
    if (options === null || typeof options !== "object" || Array.isArray(options)) {
      throw new RangeError("InMemoryWebhookReplayStore options must be an object.");
    }
    if (options.clock !== undefined && typeof options.clock !== "function") {
      throw new RangeError("InMemoryWebhookReplayStore clock must be a function.");
    }
    const secClock = options.nowSeconds ?? options.nowSec;
    if (secClock !== undefined && typeof secClock !== "function") {
      throw new RangeError("InMemoryWebhookReplayStore nowSeconds/nowSec must be a function.");
    }
    this.#maxEntries = options.maxEntries ?? DEFAULT_MAX_DEDUP_ENTRIES;
    this.#ttlMs = options.ttlMs ??
      (options.ttlSeconds !== undefined ? options.ttlSeconds * 1_000 : DEFAULT_PROCESSED_TTL_MS);
    this.#inFlightTtlMs = options.inFlightTtlMs ??
      (options.leaseTtlSeconds !== undefined
        ? options.leaseTtlSeconds * 1_000
        : DEFAULT_IN_FLIGHT_TTL_MS);
    this.#clock = options.clock ??
      (secClock !== undefined ? () => Math.trunc(secClock() * 1_000) : Date.now);

    if (!Number.isSafeInteger(this.#maxEntries) || this.#maxEntries < 1) {
      throw new RangeError("maxEntries must be a positive safe integer.");
    }
    if (!Number.isSafeInteger(this.#ttlMs) || this.#ttlMs < 1) {
      throw new RangeError("ttlMs must be a positive safe integer.");
    }
    if (!Number.isSafeInteger(this.#inFlightTtlMs) || this.#inFlightTtlMs < 1) {
      throw new RangeError("inFlightTtlMs must be a positive safe integer.");
    }
  }

  #resolveNowMs(nowSeconds?: number): number {
    if (typeof nowSeconds === "number" && Number.isFinite(nowSeconds) && nowSeconds > 0) {
      return Math.trunc(nowSeconds * 1_000);
    }
    return this.#clock();
  }

  #pruneInFlight(nowMs: number): void {
    while (this.#inFlightHeap.size > 0) {
      const top = this.#inFlightHeap.peek()!;
      const cur = this.#inFlight.get(top.key);
      if (cur === undefined || cur.seq !== top.seq) {
        this.#inFlightHeap.pop();
        continue;
      }
      if (top.expiresAtMs <= nowMs) {
        this.#inFlightHeap.pop();
        this.#inFlight.delete(top.key);
        continue;
      }
      break;
    }
  }

  #pruneProcessed(nowMs: number): void {
    while (this.#processedHeap.size > 0) {
      const top = this.#processedHeap.peek()!;
      const cur = this.#processed.get(top.key);
      if (cur === undefined || cur.seq !== top.seq) {
        this.#processedHeap.pop();
        continue;
      }
      if (top.expiresAtMs <= nowMs) {
        this.#processedHeap.pop();
        this.#processed.delete(top.key);
        continue;
      }
      break;
    }
  }

  #compactHeapsIfNeeded(): void {
    const cap = this.#maxEntries * 4 + 64;
    if (this.#inFlightHeap.size > cap) {
      this.#inFlightHeap.clear();
      for (const [key, entry] of this.#inFlight) {
        this.#inFlightHeap.push({ key, expiresAtMs: entry.expiresAtMs, seq: entry.seq });
      }
    }
    if (this.#processedHeap.size > cap) {
      this.#processedHeap.clear();
      for (const [key, entry] of this.#processed) {
        this.#processedHeap.push({ key, expiresAtMs: entry.expiresAtMs, seq: entry.seq });
      }
    }
  }

  #pruneExpired(nowMs: number): void {
    this.#pruneInFlight(nowMs);
    this.#pruneProcessed(nowMs);
  }

  #evictCompletedToMakeRoom(): void {
    while (
      this.#inFlight.size + this.#processed.size >= this.#maxEntries &&
      this.#processed.size > 0
    ) {
      const top = this.#processedHeap.pop();
      if (top === undefined) {
        const oldestKey = this.#processed.keys().next().value;
        if (oldestKey === undefined) break;
        this.#processed.delete(oldestKey);
        continue;
      }
      const cur = this.#processed.get(top.key);
      if (cur !== undefined && cur.seq === top.seq) {
        this.#processed.delete(top.key);
      }
    }
  }

  begin(replayKey: string, nowSeconds?: number): PaymosWebhookReplayBeginResult {
    const nowMs = this.#resolveNowMs(nowSeconds);
    this.#pruneExpired(nowMs);

    if (this.#processed.has(replayKey)) {
      return Object.freeze({ accepted: false as const, status: "processed" as const });
    }
    if (this.#inFlight.has(replayKey)) {
      return Object.freeze({ accepted: false as const, status: "in_flight" as const });
    }

    if (this.#inFlight.size + this.#processed.size >= this.#maxEntries) {
      this.#evictCompletedToMakeRoom();
    }
    if (this.#inFlight.size + this.#processed.size >= this.#maxEntries) {
      return Object.freeze({ accepted: false as const, status: "saturated" as const });
    }

    const leaseToken = randomLeaseTokenHex();
    const seq = (this.#seq += 1);
    const expiresAtMs = nowMs + this.#inFlightTtlMs;
    this.#inFlight.set(replayKey, {
      expiresAtMs,
      token: leaseToken,
      seq,
    });
    this.#inFlightHeap.push({ key: replayKey, expiresAtMs, seq });
    this.#compactHeapsIfNeeded();
    return Object.freeze({ accepted: true as const, status: "acquired" as const, leaseToken });
  }

  complete(replayKey: string, leaseToken?: string, nowSeconds?: number): boolean {
    const nowMs = this.#resolveNowMs(nowSeconds);
    const active = this.#inFlight.get(replayKey);
    if (leaseToken !== undefined) {
      if (active === undefined || active.token !== leaseToken) {
        return false;
      }
    }
    this.#inFlight.delete(replayKey);
    this.#pruneExpired(nowMs);
    this.#processed.delete(replayKey);
    if (this.#inFlight.size + this.#processed.size >= this.#maxEntries) {
      this.#evictCompletedToMakeRoom();
    }
    if (this.#inFlight.size + this.#processed.size >= this.#maxEntries) {
      return false;
    }
    const seq = (this.#seq += 1);
    const expiresAtMs = nowMs + this.#ttlMs;
    this.#processed.set(replayKey, { expiresAtMs, seq });
    this.#processedHeap.push({ key: replayKey, expiresAtMs, seq });
    this.#compactHeapsIfNeeded();
    return true;
  }

  release(replayKey: string, leaseToken?: string): boolean {
    if (leaseToken !== undefined) {
      const active = this.#inFlight.get(replayKey);
      if (active === undefined || active.token !== leaseToken) {
        return false;
      }
    }
    const deleted = this.#inFlight.delete(replayKey);
    this.#compactHeapsIfNeeded();
    return deleted;
  }

  clear(): void {
    this.#inFlight.clear();
    this.#processed.clear();
    this.#inFlightHeap.clear();
    this.#processedHeap.clear();
  }

  get size(): number {
    return this.#inFlight.size + this.#processed.size;
  }

  get inFlightCount(): number {
    return this.#inFlight.size;
  }

  get processedCount(): number {
    return this.#processed.size;
  }
}

export const verifyWebhookSignature = verifyPaymosWebhookSignature;

// ---------------------------------------------------------------------------
// Hardened Web Fetch, Lume `Server` Middleware, & Optional Duck-Typed Node Adapter
// ---------------------------------------------------------------------------

export interface WebhookHandlerRequestInput {
  readonly method: string;
  readonly url?: string | undefined;
  readonly headers: WebhookHeadersInput | null;
  readonly body?: string | Uint8Array | null | undefined;
}

export interface WebhookHandlerResponseOutput {
  readonly status: number;
  readonly headers: Readonly<Record<string, string>>;
  readonly body: string;
}

export interface PaymosWebhookDispatchContext {
  readonly replayKey: string;
  readonly payloadSha256: string;
  readonly matchedSecretIndex: number;
  readonly timestamp: number;
  readonly skewSeconds: number;
  readonly environment: PaymosKeyEnvironment;
  readonly isTest: boolean;
  readonly reconciledInvoice?: PaymosInvoiceState | undefined;
  readonly reconcileResult?: PaymosReconcileInvoiceResult | undefined;
  readonly commit: () => void;
}

export interface PaymosWebhookHandlerOptions {
  /** Target environment (`"live"` vs `"sandbox"` / `"test"`). */
  readonly environment: PaymosEnvironmentInput;
  /** Primary `whsec_*` webhook secret (or array of rotated secrets). */
  readonly webhookSecret: string | readonly string[] | null | undefined;
  /** Optional previous `whsec_*` secret for zero-downtime key rotation. */
  readonly previousWebhookSecret?: string | null | undefined;
  /** Optional rotated secondary `whsec_*` secret for zero-downtime key rotation. */
  readonly secondaryWebhookSecret?: string | null | undefined;
  readonly toleranceSeconds?: number | undefined;
  readonly maxBodyBytes?: number | undefined;
  readonly bodyTimeoutMs?: number | undefined;
  readonly bodyReadTimeoutMs?: number | undefined;
  readonly strictEventType?: boolean | undefined;
  readonly replayStore?: PaymosWebhookReplayStore | undefined;
  readonly nowSeconds?: (() => number) | undefined;
  /** Alias for {@link nowSeconds}. */
  readonly nowSec?: (() => number) | undefined;
  readonly getInvoiceState?:
    | ((
      invoiceId: string,
      isTest: boolean,
    ) => PaymosInvoiceState | null | undefined | Promise<PaymosInvoiceState | null | undefined>)
    | undefined;
  readonly saveInvoiceState?:
    | ((
      invoice: PaymosInvoiceState,
      event: PaymosWebhookEvent,
      context: PaymosWebhookDispatchContext,
    ) => void | Promise<void>)
    | undefined;
  readonly onVerifiedEvent?:
    | ((event: PaymosWebhookEvent, context: PaymosWebhookDispatchContext) => void | Promise<void>)
    | undefined;
  readonly onWebhookEvent?:
    | ((event: PaymosWebhookEvent, context: PaymosWebhookDispatchContext) => void | Promise<void>)
    | undefined;
  readonly onInvoiceEvent?:
    | ((
      event: PaymosWebhookEvent,
      invoice: PaymosInvoiceState,
      context: PaymosWebhookDispatchContext,
    ) => void | Promise<void>)
    | undefined;
  readonly onInvoicePaid?:
    | ((
      event: PaymosWebhookEvent,
      invoice: PaymosInvoiceState,
      context: PaymosWebhookDispatchContext,
    ) => void | Promise<void>)
    | undefined;
  readonly onInvoicePaidOver?:
    | ((
      event: PaymosWebhookEvent,
      invoice: PaymosInvoiceState,
      context: PaymosWebhookDispatchContext,
    ) => void | Promise<void>)
    | undefined;
  readonly onInvoiceSettled?:
    | ((
      event: PaymosWebhookEvent,
      invoice: PaymosInvoiceState,
      context: PaymosWebhookDispatchContext,
    ) => void | Promise<void>)
    | undefined;
  readonly onInvoicePaidLate?:
    | ((
      event: PaymosWebhookEvent,
      invoice: PaymosInvoiceState,
      context: PaymosWebhookDispatchContext,
    ) => void | Promise<void>)
    | undefined;
  readonly onInvoiceExpired?:
    | ((
      event: PaymosWebhookEvent,
      invoice: PaymosInvoiceState,
      context: PaymosWebhookDispatchContext,
    ) => void | Promise<void>)
    | undefined;
  readonly onInvoiceCancelled?:
    | ((
      event: PaymosWebhookEvent,
      invoice: PaymosInvoiceState,
      context: PaymosWebhookDispatchContext,
    ) => void | Promise<void>)
    | undefined;
  readonly onInvoiceUnderpaid?:
    | ((
      event: PaymosWebhookEvent,
      invoice: PaymosInvoiceState,
      context: PaymosWebhookDispatchContext,
    ) => void | Promise<void>)
    | undefined;
  readonly onPaymentChannelDeposit?:
    | ((event: PaymosWebhookEvent, context: PaymosWebhookDispatchContext) => void | Promise<void>)
    | undefined;
  readonly onWithdrawalEvent?:
    | ((event: PaymosWebhookEvent, context: PaymosWebhookDispatchContext) => void | Promise<void>)
    | undefined;
}

export interface PaymosWebhookHandler {
  readonly environment: PaymosKeyEnvironment;
  readonly isTest: boolean;
  readonly replayStore: PaymosWebhookReplayStore;
  handleRequest: (input: WebhookHandlerRequestInput) => Promise<WebhookHandlerResponseOutput>;
  handleWebRequest: (request: Request) => Promise<Response>;
  /** Fetch API alias for Deno / Lume / Cloudflare Workers / Bun / Edge runtimes. */
  fetch: (request: Request) => Promise<Response>;
  handleNodeRequest: (req: NodeIncomingMessageLike, res: NodeServerResponseLike) => Promise<void>;
  /** Node `http.createServer` requestListener alias. */
  nodeListener: (req: NodeIncomingMessageLike, res: NodeServerResponseLike) => Promise<void>;
}

export interface PaymosLumeMiddlewareOptions extends PaymosWebhookHandlerOptions {
  /**
   * Exact pathname handled by the webhook middleware.
   * Defaults to `"/webhooks/paymos"`. All other paths delegate to `next(request)`.
   */
  readonly path?: string | undefined;
}

export interface PaymosLumeMiddleware extends LumeMiddleware {
  readonly path: string;
  readonly handler: PaymosWebhookHandler;
}

const WITHDRAWAL_EVENT_ALLOWED_STATUSES: Readonly<Record<string, ReadonlySet<string>>> = Object
  .freeze({
    "withdrawal.created": new Set(["created"]),
    "withdrawal.processing": new Set(["pending_review", "signed", "cancelling"]),
    "withdrawal.completed": new Set(["completed"]),
    "withdrawal.failed": new Set(["failed"]),
    "withdrawal.cancelled": new Set(["cancelled"]),
    "withdrawal.completion_rewound": new Set(["signed"]),
  });

const WITHDRAWAL_EVENT_IS_FINAL: Readonly<Record<string, boolean>> = Object.freeze({
  "withdrawal.created": false,
  "withdrawal.processing": false,
  "withdrawal.completion_rewound": false,
  "withdrawal.completed": true,
  "withdrawal.failed": true,
  "withdrawal.cancelled": true,
});

const DEPOSIT_EVENT_STATUS_MAP: Readonly<Record<string, string>> = Object.freeze({
  "payment_channel.deposit.confirming": "confirming",
  "payment_channel.deposit.reorged": "reorged",
  "payment_channel.deposit.confirmed": "confirmed",
});

const DEPOSIT_EVENT_IS_FINAL: Readonly<Record<string, boolean>> = Object.freeze({
  "payment_channel.deposit.confirming": false,
  "payment_channel.deposit.reorged": false,
  "payment_channel.deposit.confirmed": true,
});

function isValidUnixSeconds(value: unknown): value is number {
  return (
    typeof value === "number" &&
    Number.isSafeInteger(value) &&
    value >= 1 &&
    value <= MAX_UNIX_TIMESTAMP_SECONDS
  );
}

function toProblemOutput(problemRes: ProblemDetailsHttpResponse): WebhookHandlerResponseOutput {
  return Object.freeze({
    status: problemRes.status,
    headers: problemRes.headers,
    body: problemRes.body,
  });
}

function collectNodeRawHeaders(req: NodeIncomingMessageLike): WebhookHeadersInput {
  if (Array.isArray(req.rawHeaders) && req.rawHeaders.length >= 2) {
    const pairs: [string, string][] = [];
    for (let i = 0; i + 1 < req.rawHeaders.length; i += 2) {
      pairs.push([req.rawHeaders[i]!, req.rawHeaders[i + 1]!]);
    }
    return pairs;
  }
  return req.headers;
}

function readNodeRequestBody(
  req: NodeIncomingMessageLike,
  maxBytes: number,
  timeoutMs: number,
): Promise<
  | { readonly ok: true; readonly bytes: Uint8Array }
  | { readonly ok: false; readonly reason: "payload_too_large" | "timeout" | "stream_error" }
> {
  return new Promise((resolvePromise) => {
    const chunks: Uint8Array[] = [];
    let total = 0;
    let settled = false;
    let ended = false;

    const cleanup = (): void => {
      clearTimeout(timer);
      req.off("data", onData);
      req.off("end", onEnd);
      req.off("error", onError);
      req.off("aborted", onAborted);
      req.off("close", onClose);
    };

    const finish = (
      result:
        | { readonly ok: true; readonly bytes: Uint8Array }
        | { readonly ok: false; readonly reason: "payload_too_large" | "timeout" | "stream_error" },
    ): void => {
      if (settled) return;
      settled = true;
      cleanup();
      resolvePromise(result);
    };

    const timer = setTimeout(() => {
      if (typeof req.pause === "function") req.pause();
      finish({ ok: false, reason: "timeout" });
    }, timeoutMs);

    const onData = (chunk: unknown): void => {
      const buf = typeof chunk === "string"
        ? utf8Encode(chunk)
        : chunk instanceof Uint8Array
        ? chunk
        : new Uint8Array(0);
      total += buf.byteLength;
      if (total > maxBytes) {
        if (typeof req.pause === "function") req.pause();
        finish({ ok: false, reason: "payload_too_large" });
        return;
      }
      chunks.push(buf);
    };

    const onEnd = (): void => {
      ended = true;
      finish({ ok: true, bytes: concatBytes(chunks, total) });
    };

    const onError = (): void => {
      finish({ ok: false, reason: "stream_error" });
    };

    const onAborted = (): void => {
      finish({ ok: false, reason: "stream_error" });
    };

    const onClose = (): void => {
      if (!ended && !req.complete) {
        finish({ ok: false, reason: "stream_error" });
      }
    };

    req.on("data", onData);
    req.on("end", onEnd);
    req.on("error", onError);
    req.on("aborted", onAborted);
    req.on("close", onClose);
  });
}

async function readWebRequestBody(
  request: Request,
  maxBytes: number,
  timeoutMs: number,
): Promise<
  | { readonly ok: true; readonly bytes: Uint8Array }
  | { readonly ok: false; readonly reason: "payload_too_large" | "timeout" | "stream_error" }
> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  let timedOut = false;

  try {
    if (request.body && typeof request.body.getReader === "function") {
      const reader = request.body.getReader();
      const chunks: Uint8Array[] = [];
      let total = 0;

      const timeoutPromise = new Promise<never>((_, rejectPromise) => {
        timer = setTimeout(() => {
          timedOut = true;
          void reader.cancel().catch(() => {/* ignore cancel errors */});
          rejectPromise(new Error("body_timeout"));
        }, timeoutMs);
      });
      timeoutPromise.catch(() => {/* handled in race */});

      try {
        while (true) {
          const readPromise = reader.read();
          readPromise.catch(() => {/* handled in race */});
          const next = await Promise.race([readPromise, timeoutPromise]);
          if (timedOut) return { ok: false, reason: "timeout" };
          if (next.done) break;
          const val = next.value;
          if (!(val instanceof Uint8Array)) continue;
          total += val.byteLength;
          if (total > maxBytes) {
            await reader.cancel().catch(() => {/* ignore cancel errors */});
            return { ok: false, reason: "payload_too_large" };
          }
          chunks.push(val);
        }
      } finally {
        if (timer !== undefined) clearTimeout(timer);
        try {
          reader.releaseLock();
        } catch {
          // Reader already released
        }
      }
      if (timedOut) return { ok: false, reason: "timeout" };
      return { ok: true, bytes: concatBytes(chunks, total) };
    }

    const ab = await request.arrayBuffer();
    if (ab.byteLength > maxBytes) return { ok: false, reason: "payload_too_large" };
    return { ok: true, bytes: new Uint8Array(ab) };
  } catch {
    if (timer !== undefined) clearTimeout(timer);
    return { ok: false, reason: timedOut ? "timeout" : "stream_error" };
  }
}

function writeSafeNodeResponse(
  req: NodeIncomingMessageLike,
  res: NodeServerResponseLike,
  status: number,
  headers: Readonly<Record<string, string>>,
  body: string,
  forceClose = false,
): void {
  if (res.writableEnded || res.destroyed || res.headersSent) return;
  const shouldClose = forceClose || status === 413 || status === 408;
  const contentLength = String(utf8Encode(body).byteLength);
  const finalHeaders = shouldClose
    ? mergeProtectedHttpHeaders(headers, {
      "Content-Length": contentLength,
      Connection: "close",
    })
    : mergeProtectedHttpHeaders(headers, { "Content-Length": contentLength });

  res.writeHead(status, finalHeaders);
  if (shouldClose) {
    const fallbackClose = setTimeout(() => {
      if (typeof req.destroy === "function") req.destroy();
      if (typeof res.destroy === "function") res.destroy();
    }, 1_000);
    res.end(body, () => {
      clearTimeout(fallbackClose);
      if (typeof req.destroy === "function") req.destroy();
    });
  } else {
    res.end(body);
  }
}

/**
 * Creates a hardened Paymos webhook handler for Deno / Lume `Server` / Web Fetch / Node `http`.
 */
export function createPaymosWebhookHandler(
  options: PaymosWebhookHandlerOptions,
): PaymosWebhookHandler {
  if (!options || typeof options !== "object" || Array.isArray(options)) {
    throw new RangeError("createPaymosWebhookHandler options must be a plain object.");
  }

  const environment: PaymosKeyEnvironment = normalizeEnvironmentInput(options.environment);
  const expectedIsTest = environment === "test";
  const secretSnapshot: string | readonly string[] | null | undefined = Array.isArray(
      options.webhookSecret,
    )
    ? Object.freeze([...options.webhookSecret])
    : options.webhookSecret;
  const previousSecretSnapshot = options.previousWebhookSecret;
  const secondarySecretSnapshot = options.secondaryWebhookSecret;
  const replayStore = options.replayStore ?? new InMemoryWebhookReplayStore();
  const toleranceSeconds = options.toleranceSeconds;
  const maxBodyBytes = options.maxBodyBytes ?? MAX_PAYLOAD_BYTES;
  const bodyReadTimeoutMs = options.bodyTimeoutMs ??
    options.bodyReadTimeoutMs ??
    DEFAULT_BODY_READ_TIMEOUT_MS;
  const strictEventType = options.strictEventType ?? false;
  const nowSecondsFn = options.nowSeconds ?? options.nowSec;

  if (
    !Number.isSafeInteger(maxBodyBytes) ||
    maxBodyBytes < 1 ||
    maxBodyBytes > MAX_PAYLOAD_BYTES
  ) {
    throw new RangeError(`maxBodyBytes must be an integer between 1 and ${MAX_PAYLOAD_BYTES}.`);
  }
  if (
    !Number.isSafeInteger(bodyReadTimeoutMs) ||
    bodyReadTimeoutMs < MIN_BODY_READ_TIMEOUT_MS ||
    bodyReadTimeoutMs > MAX_BODY_READ_TIMEOUT_MS
  ) {
    throw new RangeError(
      `bodyReadTimeoutMs must be an integer between ${MIN_BODY_READ_TIMEOUT_MS} and ${MAX_BODY_READ_TIMEOUT_MS}.`,
    );
  }

  async function handleRequest(
    input: WebhookHandlerRequestInput,
  ): Promise<WebhookHandlerResponseOutput> {
    const nowSec = nowSecondsFn ? nowSecondsFn() : Math.floor(Date.now() / 1_000);
    const rawBody = input.body ?? new Uint8Array(0);
    const verified = verifyWebhookHttpRequest({
      method: input.method,
      url: input.url,
      headers: input.headers,
      rawBody,
      secret: secretSnapshot,
      previousSecret: previousSecretSnapshot,
      secondarySecret: secondarySecretSnapshot,
      toleranceSeconds,
      maxBodyBytes,
      strictEventType,
      nowSeconds: nowSec,
      instance: input.url,
    });

    if (!verified.ok) {
      return toProblemOutput(verified.response);
    }

    const event = verified.event;
    const data = event.data;

    // 403 Environment isolation checked BEFORE getInvoiceState and BEFORE replay store!
    if (typeof data.is_test !== "boolean" || data.is_test !== expectedIsTest) {
      return toProblemOutput(
        buildProblemDetailsHttpResponse({
          status: 403,
          code: "environment_mismatch",
          title: "Forbidden",
          detail: "Webhook payload environment (is_test) does not match endpoint environment.",
          instance: input.url,
        }),
      );
    }

    // Check numeric financial fields & credential leaks across ALL event families BEFORE replay store
    try {
      assertNoNumericFinancialFields(data);
      assertNoCredentialLeak(data, {
        allowWidgetExternalOrderId: true,
        allowWidgetExternalId: true,
      });
    } catch {
      return toProblemOutput(
        buildProblemDetailsHttpResponse({
          status: 400,
          code: "invalid_webhook_payload",
          title: "Bad Request",
          detail: "Webhook payload contains disallowed numeric financial fields or credentials.",
          instance: input.url,
        }),
      );
    }

    // Validate strict integer coupled (network, chain_id) across top-level & nested payment payloads
    const topChainInvalid = (data.network === "TON_TESTNET" && !expectedIsTest) ||
      (data.chain_id !== undefined &&
        data.chain_id !== null &&
        !isValidCoupledNetworkChainId(data.network, data.chain_id, { isTest: expectedIsTest }));
    let paymentChainInvalid = false;
    if (data.payment && typeof data.payment === "object" && !Array.isArray(data.payment)) {
      const payRec = data.payment as Record<string, unknown>;
      if (
        (payRec.network === "TON_TESTNET" && !expectedIsTest) ||
        (payRec.chain_id !== undefined &&
          payRec.chain_id !== null &&
          !isValidCoupledNetworkChainId(payRec.network, payRec.chain_id, {
            isTest: expectedIsTest,
          }))
      ) {
        paymentChainInvalid = true;
      }
    }
    if (topChainInvalid || paymentChainInvalid) {
      return toProblemOutput(
        buildProblemDetailsHttpResponse({
          status: 400,
          code: "invalid_chain_id",
          title: "Bad Request",
          detail:
            "Webhook payload contains an invalid, non-integer, testnet-only, or network-mismatched chain_id.",
          instance: input.url,
        }),
      );
    }

    let reconciledInvoice: PaymosInvoiceState | undefined;
    let reconcileResult: PaymosReconcileInvoiceResult | undefined;

    if (event.event_type.startsWith("invoice.")) {
      let validInvoiceId: string;
      try {
        validInvoiceId = assertValidInvoiceId(data.invoice_id);
      } catch {
        return toProblemOutput(
          buildProblemDetailsHttpResponse({
            status: 400,
            code: "invalid_invoice_payload",
            title: "Bad Request",
            detail: "Invoice webhook payload contains an invalid invoice_id.",
            instance: input.url,
          }),
        );
      }

      if (data.payment_url !== undefined && data.payment_url !== null) {
        try {
          assertCheckoutUrl(data.payment_url, validInvoiceId);
        } catch {
          return toProblemOutput(
            buildProblemDetailsHttpResponse({
              status: 400,
              code: "invalid_payment_url",
              title: "Bad Request",
              detail:
                "Invoice webhook payment_url is not a valid Paymos Hosted Checkout URL bound to invoice_id.",
              instance: input.url,
            }),
          );
        }
      }
      if (data.hosted_checkout_url !== undefined && data.hosted_checkout_url !== null) {
        try {
          assertCheckoutUrl(data.hosted_checkout_url, validInvoiceId);
        } catch {
          return toProblemOutput(
            buildProblemDetailsHttpResponse({
              status: 400,
              code: "invalid_payment_url",
              title: "Bad Request",
              detail:
                "Invoice webhook hosted_checkout_url is not a valid Paymos Hosted Checkout URL bound to invoice_id.",
              instance: input.url,
            }),
          );
        }
      }

      if (
        data.expires_at !== undefined &&
        data.expires_at !== null &&
        !isValidUnixSeconds(data.expires_at)
      ) {
        return toProblemOutput(
          buildProblemDetailsHttpResponse({
            status: 400,
            code: "invalid_invoice_payload",
            title: "Bad Request",
            detail:
              "Invoice webhook expires_at must be a positive integer Unix timestamp in seconds.",
            instance: input.url,
          }),
        );
      }

      if (event.event_type === "invoice.paid_late") {
        if (
          data.status !== undefined &&
          data.status !== null &&
          data.status !== "expired" &&
          data.status !== "underpaid"
        ) {
          return toProblemOutput(
            buildProblemDetailsHttpResponse({
              status: 400,
              code: "invalid_paid_late_status",
              title: "Bad Request",
              detail:
                'invoice.paid_late payload must preserve terminal status "expired" or "underpaid".',
              instance: input.url,
            }),
          );
        }
        if (data.is_final !== true) {
          return toProblemOutput(
            buildProblemDetailsHttpResponse({
              status: 400,
              code: "invalid_invoice_payload",
              title: "Bad Request",
              detail: "invoice.paid_late payload requires strict is_final === true.",
              instance: input.url,
            }),
          );
        }
        let effectivePaidLateAt = event.occurred_at;
        if (data.paid_late_at !== undefined && data.paid_late_at !== null) {
          if (!isValidUnixSeconds(data.paid_late_at)) {
            return toProblemOutput(
              buildProblemDetailsHttpResponse({
                status: 400,
                code: "invalid_paid_late_timestamp",
                title: "Bad Request",
                detail:
                  "invoice.paid_late paid_late_at must be a positive integer Unix timestamp in seconds.",
                instance: input.url,
              }),
            );
          }
          effectivePaidLateAt = data.paid_late_at;
        }
        if (isValidUnixSeconds(data.expires_at) && effectivePaidLateAt < data.expires_at) {
          return toProblemOutput(
            buildProblemDetailsHttpResponse({
              status: 400,
              code: "invalid_paid_late_timestamp",
              title: "Bad Request",
              detail: "invoice.paid_late paid_late_at must be greater than or equal to expires_at.",
              instance: input.url,
            }),
          );
        }
      } else if (
        Object.prototype.hasOwnProperty.call(INVOICE_WEBHOOK_EVENT_STATUS_MAP, event.event_type)
      ) {
        const expectedStatus = INVOICE_WEBHOOK_EVENT_STATUS_MAP[event.event_type]!;
        if (
          data.status !== undefined &&
          data.status !== null &&
          data.status !== expectedStatus
        ) {
          return toProblemOutput(
            buildProblemDetailsHttpResponse({
              status: 400,
              code: "event_status_mismatch",
              title: "Bad Request",
              detail: "Invoice webhook data.status contradicts event_type.",
              instance: input.url,
            }),
          );
        }
        if (data.is_final !== undefined && data.is_final !== null) {
          const expectedFinal = isPaymosTerminalInvoiceStatus(expectedStatus);
          if (typeof data.is_final !== "boolean" || data.is_final !== expectedFinal) {
            return toProblemOutput(
              buildProblemDetailsHttpResponse({
                status: 400,
                code: "invalid_invoice_payload",
                title: "Bad Request",
                detail: "Invoice webhook data.is_final contradicts invoice status.",
                instance: input.url,
              }),
            );
          }
        }
        if (data.paid_late_at !== undefined && data.paid_late_at !== null) {
          if (
            !isValidUnixSeconds(data.paid_late_at) ||
            (expectedStatus !== "expired" && expectedStatus !== "underpaid") ||
            (isValidUnixSeconds(data.expires_at) && data.paid_late_at < data.expires_at)
          ) {
            return toProblemOutput(
              buildProblemDetailsHttpResponse({
                status: 400,
                code: "invalid_paid_late_timestamp",
                title: "Bad Request",
                detail: "Invoice webhook paid_late_at is invalid for this status or timestamp.",
                instance: input.url,
              }),
            );
          }
        }
      }

      let previousState: PaymosInvoiceState | undefined;
      if (options.getInvoiceState) {
        try {
          const loaded = await options.getInvoiceState(validInvoiceId, expectedIsTest);
          previousState = loaded ?? undefined;
        } catch {
          return toProblemOutput(
            buildProblemDetailsHttpResponse({
              status: 503,
              code: "invoice_state_unavailable",
              title: "Service Unavailable",
              detail: "Invoice state store is temporarily unavailable.",
              instance: input.url,
              extraHeaders: { "Retry-After": "5" },
            }),
          );
        }
      }

      try {
        reconcileResult = reconcilePaymosInvoiceEvent(previousState, event);
        reconciledInvoice = reconcileResult.invoice;
      } catch {
        return toProblemOutput(
          buildProblemDetailsHttpResponse({
            status: 400,
            code: "invalid_invoice_transition",
            title: "Bad Request",
            detail: "Invoice webhook payload violates canonical invoice state invariants.",
            instance: input.url,
          }),
        );
      }

      if (previousState !== undefined && reconcileResult.reason === "monotonic_status_preserved") {
        return toProblemOutput(
          buildProblemDetailsHttpResponse({
            status: 400,
            code: "invalid_invoice_transition",
            title: "Bad Request",
            detail: "Invoice webhook event violates monotonic invoice lifecycle rules.",
            instance: input.url,
          }),
        );
      }
    }

    let dispatchEvent: PaymosWebhookEvent<Record<string, unknown>> = event;
    if (
      Object.prototype.hasOwnProperty.call(WITHDRAWAL_EVENT_ALLOWED_STATUSES, event.event_type)
    ) {
      const allowedStatuses = WITHDRAWAL_EVENT_ALLOWED_STATUSES[event.event_type]!;
      const expectedIsFinal = WITHDRAWAL_EVENT_IS_FINAL[event.event_type]!;
      if (
        data.status !== undefined &&
        data.status !== null &&
        (typeof data.status !== "string" || !allowedStatuses.has(data.status))
      ) {
        return toProblemOutput(
          buildProblemDetailsHttpResponse({
            status: 400,
            code: "event_status_mismatch",
            title: "Bad Request",
            detail: "Withdrawal webhook data.status contradicts event_type.",
            instance: input.url,
          }),
        );
      }
      if (data.is_final !== undefined && data.is_final !== null) {
        if (typeof data.is_final !== "boolean" || data.is_final !== expectedIsFinal) {
          return toProblemOutput(
            buildProblemDetailsHttpResponse({
              status: 400,
              code: "invalid_withdrawal_payload",
              title: "Bad Request",
              detail: "Withdrawal webhook data.is_final contradicts event_type.",
              instance: input.url,
            }),
          );
        }
      }
      const hasWdCurrency = data.currency !== undefined && data.currency !== null;
      const hasWdNetwork = data.network !== undefined && data.network !== null;
      let normalizedWdNet: string | undefined;
      if (hasWdCurrency) {
        if (typeof data.currency !== "string" || !isPaymosCryptoAsset(data.currency)) {
          return toProblemOutput(
            buildProblemDetailsHttpResponse({
              status: 400,
              code: "invalid_withdrawal_payload",
              title: "Bad Request",
              detail: "Withdrawal webhook currency is not a supported Paymos crypto asset.",
              instance: input.url,
            }),
          );
        }
      }
      if (hasWdNetwork) {
        const net = data.network === "TON_TESTNET" && expectedIsTest ? "TON" : data.network;
        if (typeof net !== "string" || !isPaymosWithdrawalNetwork(net)) {
          return toProblemOutput(
            buildProblemDetailsHttpResponse({
              status: 400,
              code: "invalid_withdrawal_payload",
              title: "Bad Request",
              detail: "Withdrawal webhook network is not a supported Paymos withdrawal network.",
              instance: input.url,
            }),
          );
        }
        normalizedWdNet = net;
      }
      if (hasWdCurrency && normalizedWdNet !== undefined) {
        if (
          !isAssetCompatibleWithNetwork(
            data.currency as string,
            normalizedWdNet,
            "withdrawal",
          )
        ) {
          return toProblemOutput(
            buildProblemDetailsHttpResponse({
              status: 400,
              code: "invalid_withdrawal_payload",
              title: "Bad Request",
              detail: "Withdrawal webhook currency and network pair is not supported.",
              instance: input.url,
            }),
          );
        }
      }
      if ((data.status === undefined || data.status === null) && allowedStatuses.size === 1) {
        const inferredStatus = allowedStatuses.values().next().value as string;
        dispatchEvent = Object.freeze({
          ...event,
          data: Object.freeze({ ...data, status: inferredStatus }),
        });
      }
    } else if (Object.prototype.hasOwnProperty.call(DEPOSIT_EVENT_STATUS_MAP, event.event_type)) {
      const expectedDepStatus = DEPOSIT_EVENT_STATUS_MAP[event.event_type]!;
      const expectedIsFinal = DEPOSIT_EVENT_IS_FINAL[event.event_type]!;
      if (
        data.status !== undefined &&
        data.status !== null &&
        data.status !== expectedDepStatus
      ) {
        return toProblemOutput(
          buildProblemDetailsHttpResponse({
            status: 400,
            code: "event_status_mismatch",
            title: "Bad Request",
            detail: "Payment channel deposit webhook data.status contradicts event_type.",
            instance: input.url,
          }),
        );
      }
      if (data.is_final !== undefined && data.is_final !== null) {
        if (typeof data.is_final !== "boolean" || data.is_final !== expectedIsFinal) {
          return toProblemOutput(
            buildProblemDetailsHttpResponse({
              status: 400,
              code: "invalid_deposit_payload",
              title: "Bad Request",
              detail: "Payment channel deposit webhook data.is_final contradicts event_type.",
              instance: input.url,
            }),
          );
        }
      }
      const hasDepCurrency = data.currency !== undefined && data.currency !== null;
      const hasDepNetwork = data.network !== undefined && data.network !== null;
      let normalizedDepNet: string | undefined;
      if (hasDepCurrency) {
        if (typeof data.currency !== "string" || !isPaymosCryptoAsset(data.currency)) {
          return toProblemOutput(
            buildProblemDetailsHttpResponse({
              status: 400,
              code: "invalid_deposit_payload",
              title: "Bad Request",
              detail:
                "Payment channel deposit webhook currency is not a supported Paymos crypto asset.",
              instance: input.url,
            }),
          );
        }
      }
      if (hasDepNetwork) {
        const net = data.network === "TON_TESTNET" && expectedIsTest ? "TON" : data.network;
        if (typeof net !== "string" || !isPaymosWithdrawalNetwork(net)) {
          return toProblemOutput(
            buildProblemDetailsHttpResponse({
              status: 400,
              code: "invalid_deposit_payload",
              title: "Bad Request",
              detail:
                "Payment channel deposit webhook network is not a supported Paymos channel network.",
              instance: input.url,
            }),
          );
        }
        normalizedDepNet = net;
      }
      if (hasDepCurrency && normalizedDepNet !== undefined) {
        if (
          !isAssetCompatibleWithNetwork(
            data.currency as string,
            normalizedDepNet,
            "withdrawal",
          )
        ) {
          return toProblemOutput(
            buildProblemDetailsHttpResponse({
              status: 400,
              code: "invalid_deposit_payload",
              title: "Bad Request",
              detail: "Payment channel deposit webhook currency and network pair is not supported.",
              instance: input.url,
            }),
          );
        }
      }
      if (data.status === undefined || data.status === null) {
        dispatchEvent = Object.freeze({
          ...event,
          data: Object.freeze({ ...data, status: expectedDepStatus }),
        });
      }
    }

    // Two-stage replay protection: begin() -> dispatch -> complete() (or release() on failure)
    const replayKey = formatReplayKey(expectedIsTest, event.event_id);
    let beginRes: PaymosWebhookReplayBeginResult;
    try {
      beginRes = await replayStore.begin(replayKey, nowSec);
    } catch {
      return toProblemOutput(
        buildProblemDetailsHttpResponse({
          status: 503,
          code: "replay_store_unavailable",
          title: "Service Unavailable",
          detail: "Webhook deduplication store is temporarily unavailable.",
          instance: input.url,
          extraHeaders: { "Retry-After": "5" },
        }),
      );
    }

    if (!beginRes.accepted) {
      if (beginRes.status === "saturated") {
        return toProblemOutput(
          buildProblemDetailsHttpResponse({
            status: 503,
            code: "replay_store_saturated",
            title: "Service Unavailable",
            detail: "Webhook deduplication capacity is temporarily exhausted.",
            instance: input.url,
            extraHeaders: { "Retry-After": "5" },
          }),
        );
      }
      return toProblemOutput(
        buildProblemDetailsHttpResponse({
          status: 409,
          code: beginRes.status === "in_flight" ? "webhook_in_flight" : "webhook_replay",
          title: "Conflict",
          detail: beginRes.status === "in_flight"
            ? "Webhook event is currently being processed."
            : "Webhook event has already been processed.",
          instance: input.url,
        }),
      );
    }

    const leaseToken = beginRes.leaseToken;
    let committed = false;
    const context: PaymosWebhookDispatchContext = Object.freeze({
      replayKey,
      payloadSha256: verified.payloadSha256,
      matchedSecretIndex: verified.verification.matchedSecretIndex,
      timestamp: verified.verification.timestamp,
      skewSeconds: verified.verification.skewSeconds,
      environment,
      isTest: expectedIsTest,
      ...(reconciledInvoice !== undefined ? { reconciledInvoice } : {}),
      ...(reconcileResult !== undefined ? { reconcileResult } : {}),
      commit: () => {
        committed = true;
      },
    });

    const shouldDispatch = reconcileResult === undefined || reconcileResult.applied === true;

    try {
      if (shouldDispatch) {
        if (reconciledInvoice !== undefined && options.saveInvoiceState) {
          await options.saveInvoiceState(reconciledInvoice, dispatchEvent, context);
        }

        if (options.onVerifiedEvent) {
          await options.onVerifiedEvent(dispatchEvent, context);
        }
        if (options.onWebhookEvent) {
          await options.onWebhookEvent(dispatchEvent, context);
        }

        if (reconciledInvoice !== undefined) {
          if (options.onInvoiceEvent) {
            await options.onInvoiceEvent(dispatchEvent, reconciledInvoice, context);
          }
          if (dispatchEvent.event_type === "invoice.paid") {
            if (options.onInvoicePaid) {
              await options.onInvoicePaid(dispatchEvent, reconciledInvoice, context);
            }
            if (options.onInvoiceSettled) {
              await options.onInvoiceSettled(dispatchEvent, reconciledInvoice, context);
            }
          } else if (dispatchEvent.event_type === "invoice.paid_over") {
            if (options.onInvoicePaidOver) {
              await options.onInvoicePaidOver(dispatchEvent, reconciledInvoice, context);
            }
            if (options.onInvoiceSettled) {
              await options.onInvoiceSettled(dispatchEvent, reconciledInvoice, context);
            }
          } else if (
            dispatchEvent.event_type === "invoice.paid_late" &&
            options.onInvoicePaidLate
          ) {
            await options.onInvoicePaidLate(dispatchEvent, reconciledInvoice, context);
          } else if (dispatchEvent.event_type === "invoice.expired" && options.onInvoiceExpired) {
            await options.onInvoiceExpired(dispatchEvent, reconciledInvoice, context);
          } else if (
            dispatchEvent.event_type === "invoice.cancelled" &&
            options.onInvoiceCancelled
          ) {
            await options.onInvoiceCancelled(dispatchEvent, reconciledInvoice, context);
          } else if (
            dispatchEvent.event_type === "invoice.underpaid" &&
            options.onInvoiceUnderpaid
          ) {
            await options.onInvoiceUnderpaid(dispatchEvent, reconciledInvoice, context);
          }
        } else if (
          dispatchEvent.event_type.startsWith("payment_channel.deposit.") &&
          options.onPaymentChannelDeposit
        ) {
          await options.onPaymentChannelDeposit(dispatchEvent, context);
        } else if (
          dispatchEvent.event_type.startsWith("withdrawal.") &&
          options.onWithdrawalEvent
        ) {
          await options.onWithdrawalEvent(dispatchEvent, context);
        }
      }

      committed = true;
    } catch {
      try {
        if (committed) {
          await replayStore.complete(replayKey, leaseToken, nowSec);
        } else {
          await replayStore.release(replayKey, leaseToken);
        }
      } catch {
        // Swallow secondary replay-store error so scrubbed 503 response completes cleanly.
      }
      return toProblemOutput(
        buildProblemDetailsHttpResponse({
          status: 503,
          code: "webhook_handler_unavailable",
          title: "Service Unavailable",
          detail: "Webhook event processing is temporarily unavailable.",
          instance: input.url,
          extraHeaders: { "Retry-After": "5" },
        }),
      );
    }

    let completedOk: boolean;
    try {
      completedOk = await replayStore.complete(replayKey, leaseToken, nowSec);
    } catch {
      completedOk = false;
    }
    if (!completedOk) {
      return toProblemOutput(
        buildProblemDetailsHttpResponse({
          status: 503,
          code: "replay_store_unavailable",
          title: "Service Unavailable",
          detail: "Webhook deduplication store failed to record completion.",
          instance: input.url,
          extraHeaders: { "Retry-After": "5" },
        }),
      );
    }

    const body = JSON.stringify({
      received: true,
      applied: shouldDispatch,
      ...(reconcileResult !== undefined ? { reason: reconcileResult.reason } : {}),
      event_id: dispatchEvent.event_id,
      event_type: dispatchEvent.event_type,
      replay_key: replayKey,
    });

    return Object.freeze({
      status: 200,
      headers: HARDENED_JSON_HEADERS,
      body,
    });
  }

  async function handleWebRequest(request: Request): Promise<Response> {
    const preflightErr = checkWebhookMethodAndUrlPreflight({
      method: request.method,
      url: request.url,
      headers: request.headers,
      maxBodyBytes,
      instance: request.url,
    });
    if (preflightErr !== null) {
      if (request.body && typeof request.body.cancel === "function") {
        await request.body.cancel().catch(() => {/* ignore cancel errors */});
      }
      return new Response(preflightErr.body, {
        status: preflightErr.status,
        headers: preflightErr.headers,
      });
    }

    const readRes = await readWebRequestBody(request, maxBodyBytes, bodyReadTimeoutMs);
    if (!readRes.ok) {
      const p = readRes.reason === "payload_too_large"
        ? buildProblemDetailsHttpResponse({
          status: 413,
          code: "payload_too_large",
          title: "Payload Too Large",
          detail: `Webhook payload exceeds maximum allowed size (${maxBodyBytes} bytes).`,
          instance: request.url,
          extraHeaders: { Connection: "close" },
        })
        : readRes.reason === "timeout"
        ? buildProblemDetailsHttpResponse({
          status: 408,
          code: "request_timeout",
          title: "Request Timeout",
          detail: "Webhook request body read timed out.",
          instance: request.url,
          extraHeaders: { Connection: "close" },
        })
        : buildProblemDetailsHttpResponse({
          status: 400,
          code: "invalid_body",
          title: "Bad Request",
          detail: "Failed to read webhook request body.",
          instance: request.url,
        });
      return new Response(p.body, { status: p.status, headers: p.headers });
    }

    const out = await handleRequest({
      method: request.method,
      url: request.url,
      headers: request.headers,
      body: readRes.bytes,
    });
    return new Response(out.body, { status: out.status, headers: out.headers });
  }

  async function handleNodeRequest(
    req: NodeIncomingMessageLike,
    res: NodeServerResponseLike,
  ): Promise<void> {
    const noopErr = (): void => {};
    req.on("error", noopErr);
    const detachErr = (): void => {
      req.off("error", noopErr);
      req.off("close", detachErr);
    };
    req.on("close", detachErr);

    try {
      const method = req.method ?? "";
      const rawHeaders = collectNodeRawHeaders(req);

      const preflightErr = checkWebhookMethodAndUrlPreflight({
        method,
        url: req.url,
        headers: rawHeaders,
        maxBodyBytes,
        instance: req.url,
      });
      if (preflightErr !== null) {
        writeSafeNodeResponse(
          req,
          res,
          preflightErr.status,
          preflightErr.headers,
          preflightErr.body,
          true,
        );
        return;
      }

      const bodyRes = await readNodeRequestBody(req, maxBodyBytes, bodyReadTimeoutMs);
      if (!bodyRes.ok) {
        const p = bodyRes.reason === "payload_too_large"
          ? buildProblemDetailsHttpResponse({
            status: 413,
            code: "payload_too_large",
            title: "Payload Too Large",
            detail: `Webhook payload exceeds maximum allowed size (${maxBodyBytes} bytes).`,
            instance: req.url,
            extraHeaders: { Connection: "close" },
          })
          : bodyRes.reason === "timeout"
          ? buildProblemDetailsHttpResponse({
            status: 408,
            code: "request_timeout",
            title: "Request Timeout",
            detail: "Webhook request body read timed out.",
            instance: req.url,
            extraHeaders: { Connection: "close" },
          })
          : buildProblemDetailsHttpResponse({
            status: 400,
            code: "invalid_body",
            title: "Bad Request",
            detail: "Failed to read webhook request body.",
            instance: req.url,
          });
        writeSafeNodeResponse(req, res, p.status, p.headers, p.body);
        return;
      }

      const out = await handleRequest({
        method,
        url: req.url,
        headers: rawHeaders,
        body: bodyRes.bytes,
      });
      writeSafeNodeResponse(req, res, out.status, out.headers, out.body);
    } catch {
      const p = buildProblemDetailsHttpResponse({
        status: 500,
        code: "webhook_handler_failed",
        title: "Internal Server Error",
        detail: "Webhook request processing failed.",
        instance: req.url,
      });
      writeSafeNodeResponse(req, res, p.status, p.headers, p.body);
    }
  }

  return Object.freeze({
    environment,
    isTest: expectedIsTest,
    replayStore,
    handleRequest,
    handleWebRequest,
    fetch: handleWebRequest,
    handleNodeRequest,
    nodeListener: handleNodeRequest,
  });
}

function extractRawRequestPathname(rawUrl: string): string {
  if (rawUrl.startsWith("/")) {
    const qIdx = rawUrl.indexOf("?");
    const hIdx = rawUrl.indexOf("#");
    let end = rawUrl.length;
    if (qIdx >= 0 && qIdx < end) end = qIdx;
    if (hIdx >= 0 && hIdx < end) end = hIdx;
    return rawUrl.slice(0, end);
  }
  const schemeIdx = rawUrl.indexOf("://");
  if (schemeIdx >= 0) {
    const pathStart = rawUrl.indexOf("/", schemeIdx + 3);
    if (pathStart < 0) return "/";
    const qIdx = rawUrl.indexOf("?", pathStart);
    const hIdx = rawUrl.indexOf("#", pathStart);
    let end = rawUrl.length;
    if (qIdx >= 0 && qIdx < end) end = qIdx;
    if (hIdx >= 0 && hIdx < end) end = hIdx;
    return rawUrl.slice(pathStart, end);
  }
  return "";
}

/**
 * Creates a Lume `Server` middleware (`(request: Request, next) => Promise<Response>`)
 * handling verified Paymos webhooks on `POST /webhooks/paymos` (or custom `options.path`).
 * All other routes transparently delegate to `next(request)`.
 */
export function createPaymosLumeMiddleware(
  options: PaymosLumeMiddlewareOptions,
): PaymosLumeMiddleware {
  if (!options || typeof options !== "object" || Array.isArray(options)) {
    throw new RangeError("createPaymosLumeMiddleware options must be a plain object.");
  }
  const targetPath = options.path ?? "/webhooks/paymos";
  if (
    typeof targetPath !== "string" ||
    targetPath.length === 0 ||
    targetPath.length > 512 ||
    !targetPath.startsWith("/") ||
    !PRINTABLE_ASCII_RE.test(targetPath) ||
    targetPath.includes("?") ||
    targetPath.includes("#") ||
    targetPath.includes(";") ||
    targetPath.includes("\\") ||
    targetPath.includes("..")
  ) {
    throw new RangeError('Webhook middleware path must be a clean pathname starting with "/".');
  }

  const handler = createPaymosWebhookHandler(options);

  const middleware = async (
    request: Request,
    next: LumeRequestHandler,
  ): Promise<Response> => {
    const pathname = extractRawRequestPathname(request.url);
    if (pathname === targetPath) {
      return await handler.handleWebRequest(request);
    }
    return await next(request);
  };

  Object.defineProperty(middleware, "path", {
    value: targetPath,
    enumerable: true,
    writable: false,
    configurable: false,
  });
  Object.defineProperty(middleware, "handler", {
    value: handler,
    enumerable: true,
    writable: false,
    configurable: false,
  });

  return middleware as PaymosLumeMiddleware;
}

export interface CreateSignedTestWebhookInput {
  readonly secret: string;
  readonly previousSecret?: string | undefined;
  readonly eventType?: PaymosWebhookEventType | undefined;
  readonly eventId?: string | undefined;
  readonly timestamp?: number | undefined;
  readonly webhookPath?: string | undefined;
  readonly data?: Readonly<Record<string, unknown>> | undefined;
}

export interface SignedTestWebhookFixture {
  readonly method: "POST";
  readonly path: string;
  readonly timestamp: number;
  readonly signatureHeader: string;
  readonly headers: Readonly<{
    "Content-Type": "application/json; charset=utf-8";
    [PAYMOS_WEBHOOK_SIGNATURE_HEADER]: string;
  }>;
  readonly rawBody: string;
  readonly payloadSha256: string;
  readonly event: PaymosWebhookEvent;
}

const TEST_WEBHOOK_EVENT_DEFAULT_STATUS: Readonly<Record<string, string>> = Object.freeze({
  "invoice.awaiting_payment": "awaiting_payment",
  "invoice.confirming": "confirming",
  "invoice.underpaid_waiting": "underpaid_waiting",
  "invoice.paid": "paid",
  "invoice.paid_over": "paid_over",
  "invoice.underpaid": "underpaid",
  "invoice.expired": "expired",
  "invoice.cancelled": "cancelled",
  "invoice.paid_late": "expired",
});

const TEST_WITHDRAWAL_EVENT_DEFAULT_STATUS: Readonly<Record<string, string>> = Object.freeze({
  "withdrawal.created": "created",
  "withdrawal.processing": "signed",
  "withdrawal.completed": "completed",
  "withdrawal.failed": "failed",
  "withdrawal.cancelled": "cancelled",
  "withdrawal.completion_rewound": "signed",
});

/** Sandbox-only test webhook generator (`is_test: true` enforced). */
export function createSignedTestWebhook(
  input: CreateSignedTestWebhookInput,
): SignedTestWebhookFixture {
  if (!input || typeof input !== "object" || Array.isArray(input)) {
    throw new RangeError("createSignedTestWebhook input must be a plain object.");
  }
  if (!isPaymosWebhookSecretFormat(input.secret)) {
    throw new RangeError("createSignedTestWebhook requires a valid whsec_* webhook secret.");
  }
  if (
    input.previousSecret !== undefined &&
    !isPaymosWebhookSecretFormat(input.previousSecret)
  ) {
    throw new RangeError("previousSecret must be a valid whsec_* webhook secret.");
  }

  const timestamp = input.timestamp === undefined
    ? Math.floor(Date.now() / 1_000)
    : input.timestamp;
  if (
    typeof timestamp !== "number" ||
    !Number.isSafeInteger(timestamp) ||
    timestamp <= 0 ||
    timestamp > MAX_UNIX_TIMESTAMP_SECONDS
  ) {
    throw new RangeError(
      `timestamp must be a positive safe integer Unix timestamp <= ${MAX_UNIX_TIMESTAMP_SECONDS}.`,
    );
  }

  const eventType = input.eventType ?? "invoice.paid";
  if (!isPaymosWebhookEventType(eventType)) {
    throw new RangeError(
      "eventType must be a canonical Paymos webhook event type from PAYMOS_WEBHOOK_EVENTS.",
    );
  }

  const eventId = input.eventId ?? `evt_test_${timestamp}`;
  if (!isValidWebhookIdentifier(eventId) || eventId.includes("/") || eventId.includes("\\")) {
    throw new RangeError("eventId must be a valid non-empty webhook identifier (<= 256 chars).");
  }

  const webhookPath = input.webhookPath ?? "/webhooks/paymos";
  if (
    typeof webhookPath !== "string" ||
    !webhookPath.startsWith("/") ||
    webhookPath.includes("..") ||
    containsControlChar(webhookPath)
  ) {
    throw new RangeError('webhookPath must be a clean path starting with "/".');
  }

  const customData: Record<string, unknown> = {};
  if (input.data !== undefined) {
    if (input.data === null || typeof input.data !== "object" || Array.isArray(input.data)) {
      throw new RangeError("data must be a plain object when provided.");
    }
    if (input.data.is_test !== undefined && input.data.is_test !== true) {
      throw new RangeError(
        "createSignedTestWebhook is strictly for sandbox fixtures (is_test: true).",
      );
    }
    if (
      eventType === "invoice.paid_late" &&
      input.data.status !== undefined &&
      input.data.status !== "expired" &&
      input.data.status !== "underpaid"
    ) {
      throw new RangeError(
        'createSignedTestWebhook requires invoice.paid_late data.status to be "expired", "underpaid", or omitted.',
      );
    }
    for (const [k, v] of Object.entries(input.data)) {
      if (k === "__proto__" || k === "constructor" || k === "prototype") {
        throw new RangeError(`Forbidden prototype key "${k}" in test webhook data.`);
      }
      customData[k] = v;
    }
  }

  const defaultData: Record<string, unknown> = eventType.startsWith("invoice.")
    ? {
      invoice_id: "inv_test_fixture_1",
      status: TEST_WEBHOOK_EVENT_DEFAULT_STATUS[eventType] ?? "paid",
      is_test: true,
      ...(eventType === "invoice.paid_late" ? { is_final: true, paid_late_at: timestamp } : {}),
      payment: {
        network: "TRC20",
        currency: "USDT",
        chain_id: 728126428,
        expected: "10.00",
      },
    }
    : eventType.startsWith("withdrawal.")
    ? {
      withdrawal_id: "wdr_test_fixture_1",
      status: TEST_WITHDRAWAL_EVENT_DEFAULT_STATUS[eventType] ?? "signed",
      is_test: true,
      network: "TRC20",
      currency: "USDT",
      amount: "10.00",
    }
    : {
      id: "pcd_test_fixture_1",
      status: eventType.replace("payment_channel.deposit.", ""),
      is_test: true,
      network: "TRC20",
      currency: "USDT",
      gross: "10.00",
    };

  const mergedData: Record<string, unknown> = {
    ...defaultData,
    ...customData,
    is_test: true,
  };

  const envelope = {
    event_id: eventId,
    event_type: eventType,
    version: 1,
    occurred_at: timestamp,
    data: mergedData,
  };

  const rawBody = JSON.stringify(envelope);
  if (containsSecretOrCredential(rawBody)) {
    throw new RangeError(
      "createSignedTestWebhook payload must not contain Paymos credentials, secrets, or authorization tokens.",
    );
  }
  const signatureHeader = buildPaymosWebhookSignatureHeader({
    secret: input.secret,
    timestamp,
    rawBody,
    ...(input.previousSecret !== undefined ? { previousSecret: input.previousSecret } : {}),
  });

  const parsed = parsePaymosWebhookEvent(rawBody, { strictEventType: true });
  if (!parsed.ok) {
    throw new RangeError(`Generated test webhook fixture failed validation: ${parsed.message}`);
  }

  return Object.freeze({
    method: "POST",
    path: webhookPath,
    timestamp,
    signatureHeader,
    headers: Object.freeze({
      "Content-Type": "application/json; charset=utf-8",
      [PAYMOS_WEBHOOK_SIGNATURE_HEADER]: signatureHeader,
    }),
    rawBody,
    payloadSha256: parsed.payloadSha256,
    event: parsed.event,
  });
}
