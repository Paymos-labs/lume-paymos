/**
 * Pure Web Standards Paymos Merchant API v1 HTTP client (`PaymosClient`) for `lume-paymos`.
 *
 * Works identically in Deno 2, Node 20/22, Cloudflare Workers, and Bun (zero third-party
 * dependencies, zero `node:*` imports).
 *
 * Security & wire invariants:
 * - Supports Payment (`pk_*` + `sk_*`) AND optional Payout (`rk_*` + `sk_*`) key pairs
 *   with strict environment isolation (`live` vs `sandbox`/`test`).
 * - Strict host lock to `https://api.paymos.io` (loopback HTTP allowed ONLY with explicit
 *   `allowLoopbackHttp: true` for local tests).
 * - Full IPv4/IPv6 BigInt SSRF validation via `resolveAndPinHost`.
 * - Strict 3xx redirect ban (`redirect: "manual"`), wall-clock Slowloris deadline covering
 *   DNS + connect + headers + streaming body read, and `<= 1 MiB` response cap.
 * - Contract-compliant retries (`GET` on transport/5xx/429; `POST` on 429 only).
 * - Asset-network compatibility enforced across ALL request builders & response normalizers.
 * - Secret redaction on every thrown `PaymosHttpError`.
 */

import {
  concatBytes,
  isAssetCompatibleWithNetwork,
  isPaymosCryptoAsset,
  isPaymosDepositNetwork,
  isPaymosInvoiceStatus,
  isPaymosPaymentChannelNetwork,
  isPaymosPaymentChannelStatus,
  isPaymosWithdrawalNetwork,
  isPaymosWithdrawalStatus,
  isValidCoupledNetworkChainId,
  MAX_LIST_UNIX_TIMESTAMP_SECONDS,
  MAX_PAYLOAD_BYTES,
  MAX_UNIX_TIMESTAMP_SECONDS,
  PAYMOS_API_BASE_URL,
  PAYMOS_REQUEST_TIMESTAMP_HEADER,
  PAYMOS_TIME_PATH,
  PAYMOS_USER_AGENT,
  type PaymosPaymentChannelStatus,
} from "./catalog.ts";
import {
  parseRetryAfterSeconds,
  parseStrictJsonObject,
  parseStrictJsonValue,
  PaymosHttpError,
  PaymosPartitionConflictError,
} from "./problemDetails.ts";
import {
  assertNoCredentialLeak,
  assertNoNumericFinancialFields,
  assertValidCancelReason,
  assertValidCustomerFeePercent,
  assertValidExternalId,
  assertValidExternalOrderId,
  assertValidInvoiceId,
  assertValidProjectId,
  isCanonicalNonNegativeDecimal18,
  isCanonicalPositiveDecimal18,
  sanitizePaymosInvoiceState,
  validateCreateInvoiceInput,
  validateCreatePaymentChannelInput,
  validateCreateRefundInput,
  validateCreateWithdrawalInput,
} from "./reconcile.ts";
import {
  containsAnchoredSecretPrefix,
  containsControlChar,
  containsLoneSurrogate,
  containsNonWidgetSecretPrefix,
  isCleanAllowingWidgetToken,
  isWellFormedUtf8String,
  redactSecrets,
} from "./redactor.ts";
import {
  encodePathSegment,
  normalizeApiBaseUrl,
  PaymosMerchantSigner,
  type QueryParamsInput,
} from "./signer.ts";
import { type AsyncDnsResolver, resolveAndPinHost } from "./ssrf.ts";
import type {
  ConfirmPaymosInvoicePaymentInput,
  CreatePaymosInvoiceInput,
  CreatePaymosPaymentChannelInput,
  CreatePaymosRefundInput,
  CreatePaymosWithdrawalInput,
  ListPaymosInvoicesQuery,
  ListPaymosInvoicesResult,
  ListPaymosPaymentChannelDepositsQuery,
  ListPaymosPaymentChannelDepositsResult,
  ListPaymosPaymentChannelsQuery,
  ListPaymosPaymentChannelsResult,
  ListPaymosRefundsQuery,
  ListPaymosRefundsResult,
  ListPaymosWithdrawalsQuery,
  ListPaymosWithdrawalsResult,
  PaymosAssetBalance,
  PaymosEnvironmentInput,
  PaymosInvoiceState,
  PaymosKeyEnvironment,
  PaymosPaymentChannelDepositFeedBlockage,
  PaymosPaymentChannelDepositRecord,
  PaymosPaymentChannelDepositStatus,
  PaymosPaymentChannelNetworkInfo,
  PaymosPaymentChannelRecord,
  PaymosPaymentChannelTokenInfo,
  PaymosRefundRecord,
  PaymosSystemTimeResult,
  PaymosWithdrawalRecord,
  SimulatePaymosInvoicePaymentInput,
  SimulatePaymosPaymentChannelDepositInput,
} from "./types.ts";

export type ServerFetchLike = (input: string, init?: RequestInit) => Promise<Response>;

export interface PaymosKeyPairConfig {
  readonly apiKey: string;
  readonly apiSecret: string;
}

export interface PaymosClientOptions {
  /** Primary API key (`pk_*` Payment key, or `rk_*` Payout key for payout-only usage). */
  readonly apiKey?: string | undefined;
  /** Primary API signing secret (`sk_live_*` or `sk_test_*`). */
  readonly apiSecret?: string | undefined;
  /** Optional Payout API key (`rk_live_*` or `rk_test_*`) when `apiKey` is a Payment key. */
  readonly payoutApiKey?: string | undefined;
  /** Optional Payout API signing secret (`sk_live_*` or `sk_test_*`). */
  readonly payoutApiSecret?: string | undefined;
  /** Explicit Payment key pair (`pk_*` + `sk_*`). */
  readonly payment?: PaymosKeyPairConfig | undefined;
  /** Explicit Payout key pair (`rk_*` + `sk_*`). */
  readonly payout?: PaymosKeyPairConfig | undefined;
  /** Optional expected environment (`"live"` vs `"sandbox"` / `"test"`) verified against keys. */
  readonly environment?: PaymosEnvironmentInput | undefined;
  /** Default Paymos project ID (`prj_*`) applied to invoice & payment channel creation. */
  readonly defaultProjectId?: string | undefined;
  /** Base URL (strictly locked to `https://api.paymos.io` unless `allowLoopbackHttp: true`). */
  readonly baseUrl?: string | undefined;
  /** Strictly for local automated tests against loopback HTTP servers. */
  readonly allowLoopbackHttp?: boolean | undefined;
  /** Wall-clock timeout per attempt in milliseconds (50..60,000; default 15,000). */
  readonly timeoutMs?: number | undefined;
  /** Maximum response payload bytes (1..1,048,576; default 1 MiB). */
  readonly maxResponseBytes?: number | undefined;
  /** Maximum retries per contract.json (0..5; default 2). */
  readonly maxRetries?: number | undefined;
  /** Base exponential backoff delay in ms (1..10,000; default 150). */
  readonly baseDelayMs?: number | undefined;
  /** Injectable Unix seconds clock for deterministic signing tests. */
  readonly nowSeconds?: (() => number) | undefined;
  /** Injectable async DNS resolver for SSRF / DNS-pinning tests. */
  readonly resolveDns?: AsyncDnsResolver | undefined;
  /** Optional custom Fetch implementation (defaults to `globalThis.fetch`). */
  readonly fetch?: ServerFetchLike | undefined;
}

const DEFAULT_TIMEOUT_MS = 15_000;
const MIN_TIMEOUT_MS = 50;
const MAX_TIMEOUT_MS = 60_000;
const DEFAULT_MAX_RETRIES = 2;
const MAX_RETRIES_LIMIT = 5;
const DEFAULT_BASE_DELAY_MS = 150;
const MAX_CURSOR_BINDINGS = 512;

const PRINTABLE_ASCII_RE = /^[\x21-\x7e]+$/;
const CONTENT_LENGTH_DIGITS_RE = /^(?:0|[1-9]\d*)$/;
const RFC3339_TIMESTAMP_RE =
  /^(\d{4})-(\d{2})-(\d{2})[Tt](\d{2}):(\d{2}):(\d{2})(?:\.(\d{1,9}))?(?:[Zz]|([+-])(\d{2}):(\d{2}))$/;

const ALLOWED_INVOICE_LIST_FIELDS: ReadonlySet<string> = new Set([
  "project_id",
  "status",
  "external_order_id",
  "created_from",
  "created_to",
  "cursor",
  "limit",
]);

const ALLOWED_WITHDRAWAL_LIST_FIELDS: ReadonlySet<string> = new Set([
  "limit",
  "cursor",
  "status",
  "external_order_id",
  "created_from",
  "created_to",
]);

const ALLOWED_REFUND_LIST_FIELDS: ReadonlySet<string> = new Set([
  "limit",
  "cursor",
  "invoice_id",
  "status",
  "created_from",
  "created_to",
]);

const ALLOWED_PAYMENT_CHANNEL_LIST_FIELDS: ReadonlySet<string> = new Set([
  "limit",
  "cursor",
  "status",
  "external_id",
  "project_id",
]);

const ALLOWED_DEPOSIT_LIST_FIELDS: ReadonlySet<string> = new Set([
  "limit",
  "cursor",
  "project_id",
  "payment_channel_id",
  "confirmed_from",
]);

const ALLOWED_CONFIRM_PAYMENT_FIELDS: ReadonlySet<string> = new Set(["currency", "network"]);
const ALLOWED_SIMULATE_INVOICE_FIELDS: ReadonlySet<string> = new Set(["stage"]);
const ALLOWED_SIMULATE_DEPOSIT_FIELDS: ReadonlySet<string> = new Set([
  "currency",
  "network",
  "amount",
  "stage",
]);
const SANDBOX_INVOICE_SIMULATE_STAGES: ReadonlySet<string> = new Set([
  "paid",
  "overpaid",
  "underpay",
  "cancel",
]);
const SANDBOX_REFUND_STATUSES: ReadonlySet<string> = new Set([
  "completed",
  "failed",
  "cancelled",
]);
const WITHDRAWAL_TERMINAL_STATUS_SET: ReadonlySet<string> = new Set([
  "completed",
  "failed",
  "cancelled",
]);
const DEPOSIT_STATUS_SET: ReadonlySet<string> = new Set(["confirming", "reorged", "confirmed"]);

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  if (value === null || typeof value !== "object" || Array.isArray(value)) return false;
  return Object.prototype.toString.call(value) === "[object Object]";
}

function isValidUnixSeconds(value: unknown): value is number {
  return (
    typeof value === "number" &&
    Number.isSafeInteger(value) &&
    value >= 1 &&
    value <= MAX_UNIX_TIMESTAMP_SECONDS
  );
}

function isValidListUnixSeconds(value: unknown): value is number {
  return (
    typeof value === "number" &&
    Number.isSafeInteger(value) &&
    value >= 0 &&
    value <= MAX_LIST_UNIX_TIMESTAMP_SECONDS
  );
}

export function normalizeEnvironmentInput(env: PaymosEnvironmentInput): PaymosKeyEnvironment {
  if (env === "live") return "live";
  if (env === "sandbox" || env === "test") return "test";
  throw new RangeError('environment must be "live", "sandbox", or "test".');
}

function parseStrictRfc3339Millis(value: unknown, fieldName: string): number {
  if (
    typeof value !== "string" ||
    value.length === 0 ||
    value.length > 64 ||
    containsControlChar(value) ||
    containsLoneSurrogate(value)
  ) {
    throw new RangeError(`${fieldName} must be a strict RFC 3339 timestamp string.`);
  }
  const match = RFC3339_TIMESTAMP_RE.exec(value);
  if (!match) {
    throw new RangeError(`${fieldName} must be a strict RFC 3339 timestamp string.`);
  }
  const year = Number(match[1]);
  const month = Number(match[2]);
  const day = Number(match[3]);
  const hour = Number(match[4]);
  const minute = Number(match[5]);
  const second = Number(match[6]);
  if (month < 1 || month > 12 || hour > 23 || minute > 59 || second > 60) {
    throw new RangeError(`${fieldName} contains an out-of-range RFC 3339 date/time component.`);
  }
  if (match[9] !== undefined && match[10] !== undefined) {
    const tzH = Number(match[9]);
    const tzM = Number(match[10]);
    if (tzH > 23 || tzM > 59) {
      throw new RangeError(`${fieldName} contains an invalid RFC 3339 timezone offset.`);
    }
  }
  const maxDay = new Date(Date.UTC(year, month, 0)).getUTCDate();
  if (day < 1 || day > maxDay) {
    throw new RangeError(`${fieldName} contains an invalid calendar date.`);
  }
  const ms = Date.parse(value);
  if (!Number.isFinite(ms)) {
    throw new RangeError(`${fieldName} is not a valid RFC 3339 timestamp.`);
  }
  return ms;
}

function normalizeUniqueStatusFilter<T extends string>(
  raw: unknown,
  validator: (value: unknown) => value is T,
  label: string,
): T | readonly T[] {
  if (Array.isArray(raw)) {
    if (raw.length === 0) {
      throw new RangeError(`${label} filter array must not be empty.`);
    }
    const seen = new Set<string>();
    const out: T[] = [];
    for (const item of raw) {
      if (!validator(item)) {
        throw new RangeError(`Invalid ${label} filter value.`);
      }
      if (seen.has(item)) {
        throw new RangeError(`Duplicate ${label} filter value "${item}" is not allowed.`);
      }
      seen.add(item);
      out.push(item);
    }
    return out;
  }
  if (!validator(raw)) {
    throw new RangeError(`Invalid ${label} filter value.`);
  }
  return raw;
}

function assertCleanWireString(value: unknown, fieldName: string, maxLen = 256): string {
  if (
    typeof value !== "string" ||
    value.length === 0 ||
    value.length > maxLen ||
    containsControlChar(value) ||
    containsLoneSurrogate(value) ||
    containsAnchoredSecretPrefix(value) ||
    redactSecrets(value) !== value
  ) {
    throw new RangeError(`Paymos response field "${fieldName}" must be a clean UTF-8 string.`);
  }
  return value;
}

function assertCleanCursorOrId(
  value: unknown,
  fieldName: string,
  maxLen = 128,
): string | undefined {
  if (value === undefined) return undefined;
  if (
    typeof value !== "string" ||
    value.trim().length === 0 ||
    value.length > maxLen ||
    containsControlChar(value) ||
    containsLoneSurrogate(value) ||
    containsAnchoredSecretPrefix(value) ||
    redactSecrets(value) !== value
  ) {
    throw new RangeError(
      `${fieldName} must be a valid non-empty UTF-8 string (<= ${maxLen} chars) without secrets.`,
    );
  }
  return value.trim();
}

function normalizeOptionalSafeString(value: unknown, maxLen = 256): string | undefined {
  if (typeof value !== "string") return undefined;
  const trimmed = value.trim();
  if (
    trimmed.length === 0 ||
    trimmed.length > maxLen ||
    !isWellFormedUtf8String(trimmed) ||
    containsControlChar(trimmed) ||
    containsAnchoredSecretPrefix(trimmed)
  ) {
    return undefined;
  }
  return trimmed;
}

function normalizeOptionalWidgetSafeString(value: unknown, maxLen = 256): string | undefined {
  if (typeof value !== "string") return undefined;
  const trimmed = value.trim();
  if (
    trimmed.length === 0 ||
    trimmed.length > maxLen ||
    !isWellFormedUtf8String(trimmed) ||
    containsControlChar(trimmed) ||
    containsNonWidgetSecretPrefix(trimmed) ||
    !isCleanAllowingWidgetToken(trimmed)
  ) {
    return undefined;
  }
  return trimmed;
}

function normalizeOptionalHttpsUrl(value: unknown, fieldName: string): string | null | undefined {
  if (value === undefined) return undefined;
  if (value === null) return null;
  if (
    typeof value !== "string" ||
    value.length === 0 ||
    value.length > 2_048 ||
    !value.startsWith("https://") ||
    !PRINTABLE_ASCII_RE.test(value) ||
    containsControlChar(value) ||
    containsAnchoredSecretPrefix(value) ||
    redactSecrets(value) !== value
  ) {
    throw new RangeError(`${fieldName} must be a valid https:// URL or null.`);
  }
  return value;
}

function delayMs(ms: number): Promise<void> {
  return new Promise((resolvePromise) => {
    setTimeout(resolvePromise, ms);
  });
}

async function readBoundedWebResponse(
  response: Response,
  maxBytes: number,
  deadlineMs: number,
  abortController: AbortController,
): Promise<
  | { readonly ok: true; readonly bytes: Uint8Array }
  | { readonly ok: false; readonly reason: "payload_too_large" | "timeout" | "stream_error" }
> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  let timedOut = false;

  try {
    const cl = response.headers?.get("content-length");
    if (cl !== null && cl !== undefined) {
      const trimmedCl = cl.trim();
      if (CONTENT_LENGTH_DIGITS_RE.test(trimmedCl)) {
        const declared = Number(trimmedCl);
        if (trimmedCl.length > 15 || !Number.isSafeInteger(declared) || declared > maxBytes) {
          if (response.body && typeof response.body.cancel === "function") {
            await response.body.cancel().catch(() => {/* ignore cancel errors */});
          }
          return { ok: false, reason: "payload_too_large" };
        }
      }
    }

    const remainingMs = deadlineMs - Date.now();
    if (remainingMs <= 0) {
      if (response.body && typeof response.body.cancel === "function") {
        await response.body.cancel().catch(() => {/* ignore cancel errors */});
      }
      abortController.abort();
      return { ok: false, reason: "timeout" };
    }

    if (response.body && typeof response.body.getReader === "function") {
      const reader = response.body.getReader();
      const chunks: Uint8Array[] = [];
      let total = 0;

      const timeoutPromise = new Promise<never>((_, rejectPromise) => {
        timer = setTimeout(() => {
          timedOut = true;
          abortController.abort();
          void reader.cancel().catch(() => {/* ignore cancel errors */});
          rejectPromise(new Error("response_timeout"));
        }, remainingMs);
      });
      timeoutPromise.catch(() => {/* handled in race */});

      try {
        while (true) {
          const readPromise = reader.read();
          readPromise.catch(() => {/* handled in race */});
          const next = await Promise.race([readPromise, timeoutPromise]);
          if (timedOut) return { ok: false, reason: "timeout" };
          if (next.done) break;
          const chunk = next.value;
          if (!(chunk instanceof Uint8Array)) continue;
          total += chunk.byteLength;
          if (total > maxBytes) {
            await reader.cancel().catch(() => {/* ignore cancel errors */});
            return { ok: false, reason: "payload_too_large" };
          }
          chunks.push(chunk);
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

    const abPromise = response.arrayBuffer();
    abPromise.catch(() => {/* handled in race */});
    const timeoutPromise = new Promise<never>((_, rejectPromise) => {
      timer = setTimeout(() => {
        timedOut = true;
        abortController.abort();
        rejectPromise(new Error("response_timeout"));
      }, remainingMs);
    });
    timeoutPromise.catch(() => {/* handled in race */});

    try {
      const ab = await Promise.race([abPromise, timeoutPromise]);
      if (ab.byteLength > maxBytes) {
        return { ok: false, reason: "payload_too_large" };
      }
      return { ok: true, bytes: new Uint8Array(ab) };
    } finally {
      if (timer !== undefined) clearTimeout(timer);
    }
  } catch {
    if (timer !== undefined) clearTimeout(timer);
    return { ok: false, reason: timedOut ? "timeout" : "stream_error" };
  }
}

export function normalizeRefundRecord(raw: unknown, expectedIsTest: boolean): PaymosRefundRecord {
  if (!isPlainRecord(raw)) {
    throw new RangeError("Paymos refund response must be a JSON object.");
  }
  assertNoCredentialLeak(raw, { allowWidgetExternalOrderId: true });
  assertNoNumericFinancialFields(raw);
  const withdrawalId = assertCleanWireString(raw.withdrawal_id, "withdrawal_id", 128);
  const invoiceId = assertValidInvoiceId(raw.invoice_id);
  if (raw.mode !== "full" && raw.mode !== "overpayment") {
    throw new RangeError("Paymos refund response has invalid mode.");
  }
  if (typeof raw.currency !== "string" || !isPaymosCryptoAsset(raw.currency)) {
    throw new RangeError("Paymos refund response has invalid crypto currency.");
  }
  if (typeof raw.network !== "string" || !isPaymosPaymentChannelNetwork(raw.network)) {
    throw new RangeError(
      "Paymos refund response has invalid network (NEAR and SUI are deposit-only).",
    );
  }
  if (!isAssetCompatibleWithNetwork(raw.currency, raw.network, "withdrawal")) {
    throw new RangeError(
      `Paymos refund response asset ${raw.currency} is not supported on network ${raw.network}.`,
    );
  }
  if (!isCanonicalPositiveDecimal18(raw.amount)) {
    throw new RangeError(
      "Paymos refund response amount must be a positive canonical decimal string (up to 18 decimals).",
    );
  }
  if (typeof raw.status !== "string" || !isPaymosWithdrawalStatus(raw.status)) {
    throw new RangeError("Paymos refund response has invalid withdrawal/refund status.");
  }
  const expectedIsFinal = WITHDRAWAL_TERMINAL_STATUS_SET.has(raw.status);
  if (typeof raw.is_final !== "boolean") {
    throw new RangeError("Paymos refund response requires strict boolean is_final.");
  }
  if (raw.is_final !== expectedIsFinal) {
    throw new RangeError(
      `Paymos refund is_final (${String(raw.is_final)}) contradicts status "${raw.status}".`,
    );
  }
  const firstSender = assertCleanWireString(raw.first_sender, "first_sender", 256);
  if (!isValidUnixSeconds(raw.created_at)) {
    throw new RangeError("Paymos refund response is missing valid created_at.");
  }
  if (typeof raw.is_test !== "boolean") {
    throw new RangeError("Paymos refund response requires strict boolean is_test.");
  }
  if (raw.is_test !== expectedIsTest) {
    throw new PaymosPartitionConflictError(withdrawalId, expectedIsTest, raw.is_test);
  }
  if (raw.type !== undefined && raw.type !== "refund") {
    throw new RangeError('Paymos refund response field "type" must be "refund".');
  }
  const projectId = assertValidProjectId(raw.project_id);
  const destinationAddress = normalizeOptionalSafeString(raw.destination_address, 256);
  const txHash = normalizeOptionalSafeString(raw.tx_hash, 256);
  const explorerUrl = normalizeOptionalHttpsUrl(raw.explorer_url, "explorer_url");

  return Object.freeze({
    withdrawal_id: withdrawalId,
    invoice_id: invoiceId,
    mode: raw.mode,
    amount: raw.amount,
    currency: raw.currency,
    network: raw.network,
    status: raw.status,
    first_sender: firstSender,
    created_at: raw.created_at,
    type: "refund",
    project_id: projectId,
    is_test: raw.is_test,
    is_final: raw.is_final,
    ...(typeof raw.external_order_id === "string"
      ? { external_order_id: assertValidExternalOrderId(raw.external_order_id, 200, false) }
      : {}),
    ...(isValidUnixSeconds(raw.completed_at) ? { completed_at: raw.completed_at } : {}),
    ...(destinationAddress !== undefined ? { destination_address: destinationAddress } : {}),
    ...(txHash !== undefined ? { tx_hash: txHash } : {}),
    ...(explorerUrl !== undefined ? { explorer_url: explorerUrl } : {}),
  });
}

export function normalizeWithdrawalRecord(
  raw: unknown,
  expectedIsTest: boolean,
): PaymosWithdrawalRecord {
  if (!isPlainRecord(raw)) {
    throw new RangeError("Paymos withdrawal response must be a JSON object.");
  }
  assertNoCredentialLeak(raw, { allowWidgetExternalOrderId: true });
  assertNoNumericFinancialFields(raw);

  const withdrawalId = assertCleanWireString(raw.withdrawal_id, "withdrawal_id", 128);
  const externalOrderId = assertValidExternalOrderId(raw.external_order_id, 200, false);
  if (typeof raw.status !== "string" || !isPaymosWithdrawalStatus(raw.status)) {
    throw new RangeError("Paymos withdrawal response has invalid status.");
  }
  const expectedIsFinal = WITHDRAWAL_TERMINAL_STATUS_SET.has(raw.status);
  if (typeof raw.is_final !== "boolean") {
    throw new RangeError("Paymos withdrawal response requires strict boolean is_final.");
  }
  if (raw.is_final !== expectedIsFinal) {
    throw new RangeError(
      `Paymos withdrawal is_final (${String(raw.is_final)}) contradicts status "${raw.status}".`,
    );
  }
  if (typeof raw.is_test !== "boolean") {
    throw new RangeError("Paymos withdrawal response requires strict boolean is_test.");
  }
  if (raw.is_test !== expectedIsTest) {
    throw new PaymosPartitionConflictError(withdrawalId, expectedIsTest, raw.is_test);
  }
  if (!isCanonicalPositiveDecimal18(raw.amount)) {
    throw new RangeError(
      "Paymos withdrawal response amount must be a positive canonical decimal string (up to 18 decimals).",
    );
  }
  let fee: string | undefined;
  if (raw.fee !== undefined && raw.fee !== null) {
    if (!isCanonicalNonNegativeDecimal18(raw.fee)) {
      throw new RangeError(
        "Paymos withdrawal response fee must be a non-negative canonical decimal string (up to 18 decimals).",
      );
    }
    fee = raw.fee;
  }
  if (typeof raw.currency !== "string" || !isPaymosCryptoAsset(raw.currency)) {
    throw new RangeError("Paymos withdrawal response has invalid crypto currency.");
  }
  if (typeof raw.network !== "string" || !isPaymosWithdrawalNetwork(raw.network)) {
    throw new RangeError(
      "Paymos withdrawal response has invalid network (NEAR and SUI are deposit-only).",
    );
  }
  if (!isAssetCompatibleWithNetwork(raw.currency, raw.network, "withdrawal")) {
    throw new RangeError(
      `Paymos withdrawal response asset ${raw.currency} is not supported on withdrawal network ${raw.network}.`,
    );
  }
  const destinationAddress = assertCleanWireString(
    raw.destination_address,
    "destination_address",
    256,
  );
  if (!isValidUnixSeconds(raw.created_at)) {
    throw new RangeError("Paymos withdrawal response is missing valid created_at.");
  }
  const txHash = normalizeOptionalSafeString(raw.tx_hash, 256);
  const explorerUrl = normalizeOptionalHttpsUrl(raw.explorer_url, "explorer_url");

  return Object.freeze({
    withdrawal_id: withdrawalId,
    external_order_id: externalOrderId,
    status: raw.status,
    is_final: raw.is_final,
    is_test: raw.is_test,
    amount: raw.amount,
    ...(fee !== undefined ? { fee } : {}),
    currency: raw.currency,
    network: raw.network,
    destination_address: destinationAddress,
    ...(txHash !== undefined ? { tx_hash: txHash } : {}),
    ...(explorerUrl !== undefined ? { explorer_url: explorerUrl } : {}),
    created_at: raw.created_at,
    ...(isValidUnixSeconds(raw.completed_at) ? { completed_at: raw.completed_at } : {}),
    ...(isValidUnixSeconds(raw.failed_at) ? { failed_at: raw.failed_at } : {}),
    ...(isValidUnixSeconds(raw.cancelled_at) ? { cancelled_at: raw.cancelled_at } : {}),
  });
}

export function normalizePaymentChannelRecord(
  raw: unknown,
  expectedIsTest: boolean,
): PaymosPaymentChannelRecord {
  if (!isPlainRecord(raw)) {
    throw new RangeError("Paymos payment channel response must be a JSON object.");
  }
  assertNoCredentialLeak(raw, { allowWidgetExternalId: true });
  assertNoNumericFinancialFields(raw);

  const id = assertCleanWireString(raw.id, "id", 128);
  const projectId = assertValidProjectId(raw.project_id);
  const externalId = assertValidExternalId(raw.external_id, 128);
  if (typeof raw.status !== "string" || !isPaymosPaymentChannelStatus(raw.status)) {
    throw new RangeError(
      'Paymos payment channel status must be "active", "blocked", or "provisioning".',
    );
  }
  const status = raw.status;

  if (typeof raw.is_accepting_payments !== "boolean") {
    throw new RangeError("Paymos payment channel response requires boolean is_accepting_payments.");
  }
  if (typeof raw.is_fully_provisioned !== "boolean") {
    throw new RangeError("Paymos payment channel response requires boolean is_fully_provisioned.");
  }
  if (typeof raw.is_test !== "boolean") {
    throw new RangeError("Paymos payment channel response requires boolean is_test.");
  }
  if (raw.is_test !== expectedIsTest) {
    throw new PaymosPartitionConflictError(id, expectedIsTest, raw.is_test);
  }
  if (
    typeof raw.applied_fee_percent !== "number" ||
    !Number.isFinite(raw.applied_fee_percent) ||
    raw.applied_fee_percent < 0 ||
    raw.applied_fee_percent > 100
  ) {
    throw new RangeError(
      "Paymos payment channel response has invalid numeric applied_fee_percent.",
    );
  }
  const customerFeePercent = assertValidCustomerFeePercent(raw.customer_fee_percent);
  if (!isValidUnixSeconds(raw.created_at)) {
    throw new RangeError("Paymos payment channel response has invalid created_at.");
  }
  if (!isValidUnixSeconds(raw.updated_at)) {
    throw new RangeError("Paymos payment channel response has invalid updated_at.");
  }
  if (!Array.isArray(raw.networks)) {
    throw new RangeError("Paymos payment channel response requires a networks array.");
  }

  if (status === "provisioning") {
    if (raw.address !== undefined && raw.address !== null) {
      throw new RangeError(
        'Provisioning payment channel must not carry a populated top-level "address".',
      );
    }
    if (raw.minimum_deposit !== undefined && raw.minimum_deposit !== null) {
      throw new RangeError(
        'Provisioning payment channel must not carry a populated top-level "minimum_deposit".',
      );
    }
  }

  const networks: PaymosPaymentChannelNetworkInfo[] = [];
  for (const rawNet of raw.networks) {
    if (!isPlainRecord(rawNet)) {
      throw new RangeError("Each payment channel network entry must be a JSON object.");
    }
    if (typeof rawNet.network !== "string" || !isPaymosPaymentChannelNetwork(rawNet.network)) {
      throw new RangeError(
        "Paymos payment channel network must be one of the 11 canonical networks (NEAR and SUI are deposit-only).",
      );
    }
    let netStatus: PaymosPaymentChannelStatus;
    if (rawNet.status === undefined) {
      netStatus = status;
    } else if (typeof rawNet.status === "string" && isPaymosPaymentChannelStatus(rawNet.status)) {
      netStatus = rawNet.status;
    } else {
      throw new RangeError(
        'Payment channel networks[].status must be "active", "blocked", or "provisioning".',
      );
    }
    const isProvisioningNet = status === "provisioning" || netStatus === "provisioning";
    const hasAddress = rawNet.address !== undefined;
    if (isProvisioningNet && rawNet.address !== undefined && rawNet.address !== null) {
      throw new RangeError(
        'Provisioning payment channel network must omit "address" (or set it to null).',
      );
    }
    if (
      isProvisioningNet &&
      rawNet.minimum_deposit !== undefined &&
      rawNet.minimum_deposit !== null
    ) {
      throw new RangeError(
        'Provisioning payment channel network must omit "minimum_deposit" (or set it to null).',
      );
    }
    const address = rawNet.address === undefined
      ? undefined
      : rawNet.address === null
      ? null
      : assertCleanWireString(rawNet.address, "networks[].address", 256);
    if (!Array.isArray(rawNet.tokens)) {
      throw new RangeError("Each payment channel network entry requires a tokens array.");
    }
    const tokens: PaymosPaymentChannelTokenInfo[] = [];
    for (const rawTok of rawNet.tokens) {
      if (!isPlainRecord(rawTok)) {
        throw new RangeError("Each payment channel token entry must be a JSON object.");
      }
      if (typeof rawTok.symbol !== "string" || !isPaymosCryptoAsset(rawTok.symbol)) {
        throw new RangeError(
          "Payment channel token symbol must be a canonical Paymos crypto asset (USDT, USDC, USD1, DAI, or XAUT).",
        );
      }
      if (!isAssetCompatibleWithNetwork(rawTok.symbol, rawNet.network, "withdrawal")) {
        throw new RangeError(
          `Payment channel token ${rawTok.symbol} is not supported on network ${rawNet.network}.`,
        );
      }
      if (
        isProvisioningNet &&
        rawTok.address !== undefined &&
        rawTok.address !== null
      ) {
        throw new RangeError(
          'Provisioning payment channel token must omit "address" (or set it to null).',
        );
      }
      const hasMinDep = rawTok.minimum_deposit !== undefined;
      if (
        isProvisioningNet &&
        rawTok.minimum_deposit !== undefined &&
        rawTok.minimum_deposit !== null
      ) {
        throw new RangeError(
          'Provisioning payment channel token must omit "minimum_deposit" (or set it to null).',
        );
      }
      let minimumDeposit: string | null | undefined;
      if (rawTok.minimum_deposit === undefined) {
        minimumDeposit = undefined;
      } else if (rawTok.minimum_deposit === null) {
        minimumDeposit = null;
      } else if (isCanonicalNonNegativeDecimal18(rawTok.minimum_deposit)) {
        minimumDeposit = rawTok.minimum_deposit;
      } else {
        throw new RangeError(
          "Payment channel token minimum_deposit must be a canonical non-negative decimal string or null.",
        );
      }
      tokens.push(
        Object.freeze({
          symbol: rawTok.symbol,
          ...(hasMinDep ? { minimum_deposit: minimumDeposit } : {}),
        }),
      );
    }
    networks.push(
      Object.freeze({
        network: rawNet.network,
        status: netStatus,
        ...(hasAddress ? { address } : {}),
        tokens: Object.freeze(tokens),
      }),
    );
  }

  return Object.freeze({
    id,
    project_id: projectId,
    external_id: externalId,
    status,
    is_accepting_payments: raw.is_accepting_payments,
    is_fully_provisioned: raw.is_fully_provisioned,
    is_test: raw.is_test,
    applied_fee_percent: raw.applied_fee_percent,
    customer_fee_percent: customerFeePercent,
    networks: Object.freeze(networks),
    created_at: raw.created_at,
    updated_at: raw.updated_at,
  });
}

export function normalizePaymentChannelDepositRecord(
  raw: unknown,
  expectedIsTest: boolean,
): PaymosPaymentChannelDepositRecord {
  if (!isPlainRecord(raw)) {
    throw new RangeError("Paymos payment channel deposit response must be a JSON object.");
  }
  assertNoCredentialLeak(raw, { allowWidgetExternalId: true });
  assertNoNumericFinancialFields(raw);

  const id = assertCleanWireString(raw.id, "id", 128);
  if (typeof raw.status !== "string" || !DEPOSIT_STATUS_SET.has(raw.status)) {
    throw new RangeError("Paymos payment channel deposit has invalid status.");
  }
  if (typeof raw.is_test !== "boolean") {
    throw new RangeError("Paymos payment channel deposit requires strict boolean is_test.");
  }
  if (raw.is_test !== expectedIsTest) {
    throw new PaymosPartitionConflictError(id, expectedIsTest, raw.is_test);
  }
  if (typeof raw.currency !== "string" || !isPaymosCryptoAsset(raw.currency)) {
    throw new RangeError("Paymos payment channel deposit has invalid crypto currency.");
  }
  if (typeof raw.network !== "string" || !isPaymosPaymentChannelNetwork(raw.network)) {
    throw new RangeError(
      "Paymos payment channel deposit network must be one of the 11 canonical networks (NEAR and SUI are deposit-only).",
    );
  }
  if (!isAssetCompatibleWithNetwork(raw.currency, raw.network, "withdrawal")) {
    throw new RangeError(
      `Paymos payment channel deposit asset ${raw.currency} is not supported on network ${raw.network}.`,
    );
  }
  if (!isCanonicalPositiveDecimal18(raw.gross)) {
    throw new RangeError(
      "Paymos payment channel deposit gross must be a positive canonical decimal string.",
    );
  }

  let chainId: number | undefined;
  if (raw.chain_id !== undefined && raw.chain_id !== null) {
    if (!isValidCoupledNetworkChainId(raw.network, raw.chain_id, { isTest: raw.is_test })) {
      throw new RangeError(
        "Paymos payment channel deposit has invalid or network-mismatched chain_id.",
      );
    }
    chainId = raw.chain_id;
  }

  const fee = raw.fee !== undefined && raw.fee !== null
    ? (() => {
      if (!isCanonicalNonNegativeDecimal18(raw.fee)) {
        throw new RangeError("Paymos payment channel deposit fee must be a decimal string.");
      }
      return raw.fee;
    })()
    : undefined;

  const net = raw.net !== undefined && raw.net !== null
    ? (() => {
      if (!isCanonicalNonNegativeDecimal18(raw.net)) {
        throw new RangeError("Paymos payment channel deposit net must be a decimal string.");
      }
      return raw.net;
    })()
    : undefined;

  const paymentChannelId = normalizeOptionalSafeString(raw.payment_channel_id, 128);
  const projectId = raw.project_id !== undefined && raw.project_id !== null
    ? assertValidProjectId(raw.project_id)
    : undefined;
  const paymentChannelExternalId = normalizeOptionalWidgetSafeString(
    raw.payment_channel_external_id,
    128,
  );
  const contractAddress = normalizeOptionalSafeString(raw.contract_address, 256);
  const txHash = normalizeOptionalSafeString(raw.tx_hash, 256);
  const transferId = normalizeOptionalSafeString(raw.transfer_id, 128);
  const sourceAddress = normalizeOptionalSafeString(raw.source_address, 256);
  const destinationAddress = normalizeOptionalSafeString(raw.destination_address, 256);
  const explorerUrl = normalizeOptionalHttpsUrl(raw.explorer_url, "explorer_url");

  const expectedDepositIsFinal = raw.status === "confirmed";
  if (raw.is_final !== undefined && raw.is_final !== null) {
    if (typeof raw.is_final !== "boolean") {
      throw new RangeError("Paymos payment channel deposit is_final must be a strict boolean.");
    }
    if (raw.is_final !== expectedDepositIsFinal) {
      throw new RangeError(
        `Paymos payment channel deposit is_final (${
          String(raw.is_final)
        }) contradicts status "${raw.status}".`,
      );
    }
  }

  return Object.freeze({
    id,
    status: raw.status as PaymosPaymentChannelDepositStatus,
    is_test: raw.is_test,
    currency: raw.currency,
    network: raw.network,
    gross: raw.gross,
    ...(paymentChannelId !== undefined ? { payment_channel_id: paymentChannelId } : {}),
    ...(projectId !== undefined ? { project_id: projectId } : {}),
    ...(paymentChannelExternalId !== undefined
      ? { payment_channel_external_id: paymentChannelExternalId }
      : {}),
    ...(typeof raw.is_final === "boolean" ? { is_final: raw.is_final } : {}),
    ...(chainId !== undefined ? { chain_id: chainId } : {}),
    ...(contractAddress !== undefined ? { contract_address: contractAddress } : {}),
    ...(fee !== undefined ? { fee } : {}),
    ...(net !== undefined ? { net } : {}),
    ...(txHash !== undefined ? { tx_hash: txHash } : {}),
    ...(transferId !== undefined ? { transfer_id: transferId } : {}),
    ...(sourceAddress !== undefined ? { source_address: sourceAddress } : {}),
    ...(destinationAddress !== undefined ? { destination_address: destinationAddress } : {}),
    ...(typeof raw.block_height === "number" &&
        Number.isSafeInteger(raw.block_height) &&
        raw.block_height >= 0
      ? { block_height: raw.block_height }
      : {}),
    ...(explorerUrl !== undefined ? { explorer_url: explorerUrl } : {}),
    ...(isValidUnixSeconds(raw.created_at) ? { created_at: raw.created_at } : {}),
    ...(isValidUnixSeconds(raw.updated_at) ? { updated_at: raw.updated_at } : {}),
    ...(isValidUnixSeconds(raw.confirmed_at) ? { confirmed_at: raw.confirmed_at } : {}),
  });
}

export function normalizeBalancesPayload(raw: unknown): readonly PaymosAssetBalance[] {
  if (!Array.isArray(raw)) {
    throw new RangeError(
      "Paymos GET /v1/balances response must be a top-level JSON array of asset balances.",
    );
  }
  assertNoNumericFinancialFields(raw);

  const normalized: PaymosAssetBalance[] = [];
  for (const entry of raw) {
    if (!isPlainRecord(entry)) {
      throw new RangeError("Each Paymos balance item must be a JSON object.");
    }
    assertNoCredentialLeak(entry);
    if (typeof entry.currency !== "string" || !isPaymosCryptoAsset(entry.currency)) {
      throw new RangeError("Paymos balance entry contains unsupported crypto asset.");
    }
    if (!isCanonicalNonNegativeDecimal18(entry.available)) {
      throw new RangeError(
        "Paymos balance available amount must be a canonical non-negative decimal string (up to 18 decimals).",
      );
    }
    const parseOptBalance = (field: string, val: unknown): string | undefined => {
      if (val === undefined || val === null) return undefined;
      if (!isCanonicalNonNegativeDecimal18(val)) {
        throw new RangeError(
          `Paymos balance ${field} amount must be a canonical non-negative decimal string (up to 18 decimals).`,
        );
      }
      return val;
    };
    const pending = parseOptBalance("pending", entry.pending);
    const locked = parseOptBalance("locked", entry.locked);
    const total = parseOptBalance("total", entry.total);
    normalized.push(
      Object.freeze({
        currency: entry.currency,
        available: entry.available,
        ...(pending !== undefined ? { pending } : {}),
        ...(locked !== undefined ? { locked } : {}),
        ...(total !== undefined ? { total } : {}),
      }),
    );
  }

  return Object.freeze(normalized);
}

/**
 * Hardened Paymos Merchant API v1 client supporting Payment (`pk_*`) + optional Payout (`rk_*`)
 * credentials with strict environment isolation (`live` vs `sandbox`), SSRF protection,
 * Slowloris deadlines, zero redirects, bounded response reading, and contract-compliant retries.
 */
export class PaymosClient {
  readonly #paymentSigner: PaymosMerchantSigner | undefined;
  readonly #payoutSigner: PaymosMerchantSigner | undefined;
  readonly #defaultProjectId: string | undefined;
  readonly #timeoutMs: number;
  readonly #maxResponseBytes: number;
  readonly #maxRetries: number;
  readonly #baseDelayMs: number;
  readonly #allowLoopbackHttp: boolean;
  readonly #resolveDns: AsyncDnsResolver | undefined;
  readonly #customFetch: ServerFetchLike | undefined;
  readonly #depositCursorBindings = new Map<string, number | undefined>();

  readonly baseUrl: string;
  readonly environment: PaymosKeyEnvironment;
  readonly isTest: boolean;
  readonly hasPaymentKey: boolean;
  readonly hasPayoutKey: boolean;

  constructor(options: PaymosClientOptions) {
    if (!isPlainRecord(options as unknown)) {
      throw new RangeError("PaymosClient options must be a plain object.");
    }
    if (options.allowLoopbackHttp !== undefined && typeof options.allowLoopbackHttp !== "boolean") {
      throw new RangeError("allowLoopbackHttp must be a strict boolean.");
    }

    let paymentSigner: PaymosMerchantSigner | undefined;
    let payoutSigner: PaymosMerchantSigner | undefined;

    const registerPair = (
      pair: PaymosKeyPairConfig,
      expectedScope?: "payment" | "payout",
    ): void => {
      if (!isPlainRecord(pair as unknown)) {
        throw new RangeError("Paymos API key pair configuration must be a plain object.");
      }
      const signer = new PaymosMerchantSigner({
        apiKey: pair.apiKey,
        apiSecret: pair.apiSecret,
        nowSeconds: options.nowSeconds,
      });
      if (expectedScope !== undefined && signer.scope !== expectedScope) {
        throw new RangeError(
          expectedScope === "payment"
            ? "payment credentials require a Paymos Payment key (pk_live_* or pk_test_*)."
            : "payout credentials require a Paymos Payout key (rk_live_* or rk_test_*).",
        );
      }
      if (signer.scope === "payment") {
        if (paymentSigner !== undefined) {
          throw new RangeError("Duplicate Payment key configuration provided.");
        }
        paymentSigner = signer;
      } else {
        if (payoutSigner !== undefined) {
          throw new RangeError("Duplicate Payout key configuration provided.");
        }
        payoutSigner = signer;
      }
    };

    if (options.payment !== undefined) {
      registerPair(options.payment, "payment");
    }
    if (options.payout !== undefined) {
      registerPair(options.payout, "payout");
    }
    if (options.apiKey !== undefined || options.apiSecret !== undefined) {
      if (typeof options.apiKey !== "string" || typeof options.apiSecret !== "string") {
        throw new RangeError("Both apiKey and apiSecret must be provided together.");
      }
      registerPair({ apiKey: options.apiKey, apiSecret: options.apiSecret });
    }
    if (options.payoutApiKey !== undefined || options.payoutApiSecret !== undefined) {
      if (
        typeof options.payoutApiKey !== "string" ||
        typeof options.payoutApiSecret !== "string"
      ) {
        throw new RangeError("Both payoutApiKey and payoutApiSecret must be provided together.");
      }
      registerPair({ apiKey: options.payoutApiKey, apiSecret: options.payoutApiSecret }, "payout");
    }

    if (paymentSigner === undefined && payoutSigner === undefined) {
      throw new RangeError(
        "PaymosClient requires at least one Paymos API key pair (Payment pk_* or Payout rk_*).",
      );
    }

    if (
      paymentSigner !== undefined &&
      payoutSigner !== undefined &&
      paymentSigner.environment !== payoutSigner.environment
    ) {
      throw new RangeError(
        `Environment isolation violation: Payment key (${paymentSigner.environment}) and Payout key (${payoutSigner.environment}) must target the same environment.`,
      );
    }

    const derivedEnv = (paymentSigner ?? payoutSigner)!.environment;
    if (options.environment !== undefined) {
      const expectedEnv = normalizeEnvironmentInput(options.environment);
      if (expectedEnv !== derivedEnv) {
        throw new RangeError(
          `Environment isolation violation: configured environment "${options.environment}" does not match API key environment "${derivedEnv}".`,
        );
      }
    }

    this.#paymentSigner = paymentSigner;
    this.#payoutSigner = payoutSigner;
    this.environment = derivedEnv;
    this.isTest = derivedEnv === "test";
    this.hasPaymentKey = paymentSigner !== undefined;
    this.hasPayoutKey = payoutSigner !== undefined;

    this.#allowLoopbackHttp = options.allowLoopbackHttp === true;
    this.baseUrl = normalizeApiBaseUrl(options.baseUrl ?? PAYMOS_API_BASE_URL, {
      allowLoopbackHttp: this.#allowLoopbackHttp,
    });

    this.#defaultProjectId = options.defaultProjectId !== undefined
      ? assertValidProjectId(options.defaultProjectId)
      : undefined;

    const timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
    if (
      !Number.isSafeInteger(timeoutMs) ||
      timeoutMs < MIN_TIMEOUT_MS ||
      timeoutMs > MAX_TIMEOUT_MS
    ) {
      throw new RangeError(
        `timeoutMs must be an integer between ${MIN_TIMEOUT_MS} and ${MAX_TIMEOUT_MS}.`,
      );
    }
    this.#timeoutMs = timeoutMs;

    const maxResponseBytes = options.maxResponseBytes ?? MAX_PAYLOAD_BYTES;
    if (
      !Number.isSafeInteger(maxResponseBytes) ||
      maxResponseBytes < 1 ||
      maxResponseBytes > MAX_PAYLOAD_BYTES
    ) {
      throw new RangeError(
        `maxResponseBytes must be an integer between 1 and ${MAX_PAYLOAD_BYTES}.`,
      );
    }
    this.#maxResponseBytes = maxResponseBytes;

    const maxRetries = options.maxRetries ?? DEFAULT_MAX_RETRIES;
    if (
      !Number.isSafeInteger(maxRetries) ||
      maxRetries < 0 ||
      maxRetries > MAX_RETRIES_LIMIT
    ) {
      throw new RangeError(`maxRetries must be an integer between 0 and ${MAX_RETRIES_LIMIT}.`);
    }
    this.#maxRetries = maxRetries;

    const baseDelayMs = options.baseDelayMs ?? DEFAULT_BASE_DELAY_MS;
    if (!Number.isSafeInteger(baseDelayMs) || baseDelayMs < 1 || baseDelayMs > 10_000) {
      throw new RangeError("baseDelayMs must be an integer between 1 and 10000.");
    }
    this.#baseDelayMs = baseDelayMs;

    if (options.resolveDns !== undefined && typeof options.resolveDns !== "function") {
      throw new RangeError("resolveDns must be a function when provided.");
    }
    this.#resolveDns = options.resolveDns;

    if (options.fetch !== undefined && typeof options.fetch !== "function") {
      throw new RangeError("fetch must be a function when provided.");
    }
    this.#customFetch = options.fetch;
  }

  #getAllRedactionSecrets(): readonly string[] {
    const out: string[] = [];
    if (this.#paymentSigner) out.push(...this.#paymentSigner.getRedactionSecrets());
    if (this.#payoutSigner) out.push(...this.#payoutSigner.getRedactionSecrets());
    return Object.freeze(out);
  }

  #requirePaymentSigner(operation: string): PaymosMerchantSigner {
    if (!this.#paymentSigner) {
      throw PaymosHttpError.fromProblemInput({
        status: 403,
        code: "payment_key_required",
        title: "Forbidden",
        detail: `${operation} requires a Paymos Payment key (pk_live_* or pk_test_*).`,
        secrets: this.#getAllRedactionSecrets(),
      });
    }
    return this.#paymentSigner;
  }

  #requirePayoutSigner(operation: string): PaymosMerchantSigner {
    if (!this.#payoutSigner) {
      throw PaymosHttpError.fromProblemInput({
        status: 403,
        code: "payout_key_required",
        title: "Forbidden",
        detail: `${operation} requires a Paymos Payout key (rk_live_* or rk_test_*).`,
        secrets: this.#getAllRedactionSecrets(),
      });
    }
    return this.#payoutSigner;
  }

  async #performHttpRequest(
    method: "GET" | "POST",
    url: string,
    headers: Readonly<Record<string, string>>,
    serializedBody: string | undefined,
    redactionSecrets: readonly string[],
  ): Promise<{
    readonly status: number;
    readonly statusText: string;
    readonly retryAfterHeader: string | undefined;
    readonly bytes: Uint8Array;
  }> {
    let parsedUrl: URL;
    try {
      parsedUrl = new URL(url);
    } catch {
      throw PaymosHttpError.fromProblemInput({
        status: 502,
        code: "upstream_unreachable",
        title: "Bad Gateway",
        detail: "Invalid Paymos API request URL.",
        secrets: redactionSecrets,
      });
    }

    const deadlineMs = Date.now() + this.#timeoutMs;
    const hostname = parsedUrl.hostname;

    // Run SSRF DNS/IP validation on all real network calls AND whenever resolveDns is provided.
    if (this.#customFetch === undefined || this.#resolveDns !== undefined) {
      let dnsTimer: ReturnType<typeof setTimeout> | undefined;
      try {
        const dnsRemaining = Math.max(1, deadlineMs - Date.now());
        const dnsPromise = resolveAndPinHost(hostname, {
          allowLoopbackHttp: this.#allowLoopbackHttp,
          resolveAll: this.#resolveDns,
        });
        const dnsTimeoutPromise = new Promise<never>((_, rejectPromise) => {
          dnsTimer = setTimeout(() => {
            rejectPromise(new Error("DNS lookup exceeded wall-clock deadline."));
          }, dnsRemaining);
        });
        dnsTimeoutPromise.catch(() => {/* handled in race */});
        await Promise.race([dnsPromise, dnsTimeoutPromise]);
      } catch (dnsErr) {
        const msg = dnsErr instanceof Error ? dnsErr.message : "";
        const isSsrf = msg.includes("SSRF guard");
        const isTimeout = msg.includes("wall-clock deadline");
        throw PaymosHttpError.fromProblemInput({
          status: 502,
          code: isSsrf ? "ssrf_blocked" : isTimeout ? "upstream_timeout" : "upstream_unreachable",
          title: "Bad Gateway",
          detail: isSsrf
            ? "Upstream Paymos API connection blocked by SSRF IP guard."
            : isTimeout
            ? "Upstream Paymos API DNS resolution exceeded wall-clock deadline."
            : "Upstream Paymos API DNS resolution failed.",
          secrets: redactionSecrets,
        });
      } finally {
        if (dnsTimer !== undefined) clearTimeout(dnsTimer);
      }
    }

    const fetchFn: ServerFetchLike = this.#customFetch ??
      ((input: string, init?: RequestInit) => globalThis.fetch(input, init));

    const controller = new AbortController();
    let fetchTimer: ReturnType<typeof setTimeout> | undefined;
    let fetchTimedOut = false;
    let res: Response;
    try {
      const fetchRemaining = Math.max(1, deadlineMs - Date.now());
      fetchTimer = setTimeout(() => {
        fetchTimedOut = true;
        controller.abort();
      }, fetchRemaining);

      const init: RequestInit = {
        method,
        headers: { ...headers },
        redirect: "manual",
        signal: controller.signal,
        ...(serializedBody !== undefined ? { body: serializedBody } : {}),
      };
      res = await fetchFn(url, init);
    } catch {
      throw PaymosHttpError.fromProblemInput({
        status: 502,
        code: fetchTimedOut ? "upstream_timeout" : "upstream_unreachable",
        title: "Bad Gateway",
        detail: fetchTimedOut
          ? "Upstream Paymos API request exceeded wall-clock deadline."
          : "Upstream Paymos API request failed or timed out.",
        secrets: redactionSecrets,
      });
    } finally {
      if (fetchTimer !== undefined) clearTimeout(fetchTimer);
    }

    if (
      res.type === "opaqueredirect" ||
      res.status === 0 ||
      (res.status >= 300 && res.status <= 399)
    ) {
      if (res.body && typeof res.body.cancel === "function") {
        await res.body.cancel().catch(() => {/* ignore cancel errors */});
      }
      throw PaymosHttpError.fromProblemInput({
        status: 502,
        code: "upstream_redirect_forbidden",
        title: "Bad Gateway",
        detail: "Upstream Paymos API returned an unexpected HTTP redirect.",
        secrets: redactionSecrets,
      });
    }

    const bounded = await readBoundedWebResponse(
      res,
      this.#maxResponseBytes,
      deadlineMs,
      controller,
    );
    if (!bounded.ok) {
      throw PaymosHttpError.fromProblemInput({
        status: 502,
        code: bounded.reason === "payload_too_large"
          ? "response_too_large"
          : bounded.reason === "timeout"
          ? "upstream_timeout"
          : "upstream_unreachable",
        title: "Bad Gateway",
        detail: bounded.reason === "payload_too_large"
          ? `Upstream Paymos API response exceeded maximum allowed size (${this.#maxResponseBytes} bytes).`
          : bounded.reason === "timeout"
          ? "Upstream Paymos API response body exceeded wall-clock deadline."
          : "Upstream Paymos API response stream terminated unexpectedly.",
        secrets: redactionSecrets,
      });
    }

    return {
      status: res.status,
      statusText: res.statusText,
      retryAfterHeader: res.headers?.get("retry-after") ?? undefined,
      bytes: bounded.bytes,
    };
  }

  #sanitizeAndVerifyInvoice(raw: unknown): PaymosInvoiceState {
    const sanitized = sanitizePaymosInvoiceState(raw);
    if (sanitized.is_test !== this.isTest) {
      throw new PaymosPartitionConflictError(sanitized.invoice_id, this.isTest, sanitized.is_test);
    }
    return sanitized;
  }

  async #executeSignedRequest(
    signer: PaymosMerchantSigner,
    method: "GET" | "POST",
    path: string,
    query?: QueryParamsInput,
    body?: Readonly<Record<string, unknown>>,
  ): Promise<unknown> {
    const serializedBody = body !== undefined ? JSON.stringify(body) : undefined;
    const redactionSecrets = this.#getAllRedactionSecrets();

    for (let attempt = 0; attempt <= this.#maxRetries; attempt += 1) {
      const signed = signer.sign({
        method,
        path,
        query,
        body: serializedBody,
      });
      const url = `${this.baseUrl}${signed.path}${signed.query}`;
      const headers: Record<string, string> = {
        Authorization: signed.headers.Authorization,
        [PAYMOS_REQUEST_TIMESTAMP_HEADER]: signed.headers[PAYMOS_REQUEST_TIMESTAMP_HEADER],
        Accept: "application/json, application/problem+json",
        "User-Agent": PAYMOS_USER_AGENT,
        ...(serializedBody !== undefined
          ? { "Content-Type": "application/json; charset=utf-8" }
          : {}),
      };

      let res: {
        readonly status: number;
        readonly statusText: string;
        readonly retryAfterHeader: string | undefined;
        readonly bytes: Uint8Array;
      };
      try {
        res = await this.#performHttpRequest(
          method,
          url,
          headers,
          serializedBody,
          redactionSecrets,
        );
      } catch (err) {
        const isRetryableTransport = method === "GET" &&
          attempt < this.#maxRetries &&
          err instanceof PaymosHttpError &&
          (err.code === "upstream_unreachable" || err.code === "upstream_timeout");
        if (isRetryableTransport) {
          await delayMs(this.#baseDelayMs * 2 ** attempt);
          continue;
        }
        throw err;
      }

      if (res.status < 200 || res.status > 299) {
        const retryAfterSeconds = res.status === 429 || res.status === 503
          ? parseRetryAfterSeconds(res.retryAfterHeader)
          : undefined;
        const canRetryStatus = attempt < this.#maxRetries &&
          (res.status === 429 || (method === "GET" && res.status >= 500 && res.status <= 599));
        if (canRetryStatus) {
          const backoffMs = retryAfterSeconds !== undefined
            ? Math.min(this.#timeoutMs, retryAfterSeconds * 1_000)
            : this.#baseDelayMs * 2 ** attempt;
          await delayMs(backoffMs);
          continue;
        }
        throw PaymosHttpError.fromResponseBody(
          res.status,
          res.bytes,
          res.statusText,
          redactionSecrets,
          retryAfterSeconds,
        );
      }

      const parsed = parseStrictJsonValue(res.bytes, this.#maxResponseBytes);
      if (!parsed.ok) {
        throw PaymosHttpError.fromProblemInput({
          status: 502,
          code: "invalid_upstream_json",
          title: "Bad Gateway",
          detail: "Upstream Paymos API returned invalid JSON.",
          secrets: redactionSecrets,
        });
      }

      return parsed.value;
    }

    throw PaymosHttpError.fromProblemInput({
      status: 502,
      code: "upstream_unreachable",
      title: "Bad Gateway",
      detail: "Upstream Paymos API request failed after retries.",
      secrets: redactionSecrets,
    });
  }

  /** Unsigned `GET /v1/time` returning canonical `server_time` (Unix seconds). */
  async getTime(): Promise<PaymosSystemTimeResult> {
    const redactionSecrets = this.#getAllRedactionSecrets();
    const url = `${this.baseUrl}${PAYMOS_TIME_PATH}`;
    const res = await this.#performHttpRequest(
      "GET",
      url,
      {
        Accept: "application/json, application/problem+json",
        "User-Agent": PAYMOS_USER_AGENT,
      },
      undefined,
      redactionSecrets,
    );

    if (res.status < 200 || res.status > 299) {
      throw PaymosHttpError.fromResponseBody(
        res.status,
        res.bytes,
        res.statusText,
        redactionSecrets,
      );
    }

    const parsed = parseStrictJsonObject(res.bytes, this.#maxResponseBytes);
    if (!parsed.ok || !isValidUnixSeconds(parsed.value.server_time)) {
      throw PaymosHttpError.fromProblemInput({
        status: 502,
        code: "invalid_upstream_json",
        title: "Bad Gateway",
        detail: "Upstream Paymos /v1/time response is missing valid server_time.",
        secrets: redactionSecrets,
      });
    }

    return Object.freeze({
      server_time: parsed.value.server_time,
      raw: Object.freeze({ ...parsed.value }),
    });
  }

  /** Signed `GET /v1/balances` (`rk_*` Payout key ONLY; top-level JSON array response). */
  async getBalances(): Promise<readonly PaymosAssetBalance[]> {
    const signer = this.#requirePayoutSigner("getBalances");
    const raw = await this.#executeSignedRequest(signer, "GET", "/v1/balances");
    return normalizeBalancesPayload(raw);
  }

  /** Signed `POST /v1/invoices` (`pk_*` Payment key). */
  async createInvoice(input: CreatePaymosInvoiceInput): Promise<PaymosInvoiceState> {
    const signer = this.#requirePaymentSigner("createInvoice");
    const body = validateCreateInvoiceInput(input, this.#defaultProjectId);
    if (body.project_id === undefined) {
      throw new RangeError('Invalid Paymos project_id (must match canonical "prj_*" format).');
    }
    const raw = await this.#executeSignedRequest(signer, "POST", "/v1/invoices", undefined, body);
    return this.#sanitizeAndVerifyInvoice(raw);
  }

  /** Signed `GET /v1/invoices/{id}` (`pk_*` Payment key). */
  async getInvoice(invoiceId: string): Promise<PaymosInvoiceState> {
    const signer = this.#requirePaymentSigner("getInvoice");
    const validId = assertValidInvoiceId(invoiceId);
    const raw = await this.#executeSignedRequest(
      signer,
      "GET",
      `/v1/invoices/${encodePathSegment(validId, "invoice_id")}`,
    );
    const invoice = this.#sanitizeAndVerifyInvoice(raw);
    if (invoice.invoice_id !== validId) {
      throw new RangeError("Upstream Paymos invoice_id did not match requested invoiceId.");
    }
    return invoice;
  }

  /** Signed `GET /v1/invoices` (`pk_*`; closed 7-param query without `client_id`). */
  async listInvoices(query?: ListPaymosInvoicesQuery): Promise<ListPaymosInvoicesResult> {
    const signer = this.#requirePaymentSigner("listInvoices");
    const q: Record<string, string | number | readonly string[]> = {};
    if (query !== undefined) {
      if (!isPlainRecord(query)) {
        throw new RangeError("listInvoices query must be a plain object.");
      }
      for (const key of Object.getOwnPropertyNames(query)) {
        if (!ALLOWED_INVOICE_LIST_FIELDS.has(key)) {
          throw new RangeError(
            `Unsupported query parameter "${key}" on GET /v1/invoices; allowed parameters are project_id, status, external_order_id, created_from, created_to, cursor, and limit (client_id is not supported).`,
          );
        }
      }
      if (query.project_id !== undefined) {
        q.project_id = assertValidProjectId(query.project_id);
      }
      if (query.status !== undefined) {
        q.status = normalizeUniqueStatusFilter(
          query.status,
          isPaymosInvoiceStatus,
          "invoice status",
        );
      }
      if (query.external_order_id !== undefined) {
        q.external_order_id = assertValidExternalOrderId(query.external_order_id, 128, false);
      }
      let createdFrom: number | undefined;
      if (query.created_from !== undefined) {
        if (!isValidListUnixSeconds(query.created_from)) {
          throw new RangeError(
            `created_from must be an integer Unix timestamp between 0 and ${MAX_LIST_UNIX_TIMESTAMP_SECONDS}.`,
          );
        }
        createdFrom = query.created_from;
        q.created_from = createdFrom;
      }
      let createdTo: number | undefined;
      if (query.created_to !== undefined) {
        if (!isValidListUnixSeconds(query.created_to)) {
          throw new RangeError(
            `created_to must be an integer Unix timestamp between 0 and ${MAX_LIST_UNIX_TIMESTAMP_SECONDS}.`,
          );
        }
        createdTo = query.created_to;
        q.created_to = createdTo;
      }
      if (createdFrom !== undefined && createdTo !== undefined && createdFrom >= createdTo) {
        throw new RangeError("created_from must be strictly less than created_to.");
      }
      if (query.cursor !== undefined) {
        q.cursor = assertCleanCursorOrId(query.cursor, "cursor", 512)!;
      }
      if (query.limit !== undefined) {
        const limitVal: unknown = query.limit;
        if (
          typeof limitVal !== "number" ||
          !Number.isSafeInteger(limitVal) ||
          limitVal < 1 ||
          limitVal > 100
        ) {
          throw new RangeError("limit must be an integer between 1 and 100.");
        }
        q.limit = limitVal;
      }
    }

    const raw = await this.#executeSignedRequest(signer, "GET", "/v1/invoices", q);
    if (!isPlainRecord(raw) || !Array.isArray(raw.items)) {
      throw new RangeError("Paymos listInvoices response must contain an items array.");
    }
    const items = raw.items.map((item) => this.#sanitizeAndVerifyInvoice(item));
    const nextCursor = typeof raw.next_cursor === "string"
      ? assertCleanWireString(raw.next_cursor, "next_cursor", 512)
      : raw.next_cursor === null
      ? null
      : undefined;
    return Object.freeze({
      items: Object.freeze(items),
      ...(nextCursor !== undefined ? { next_cursor: nextCursor } : {}),
    });
  }

  /** Signed `POST /v1/invoices/{id}/cancel` (`pk_*`) with required `{"reason"}`. */
  async cancelInvoice(invoiceId: string, reason: string): Promise<PaymosInvoiceState> {
    const signer = this.#requirePaymentSigner("cancelInvoice");
    const validId = assertValidInvoiceId(invoiceId);
    const validReason = assertValidCancelReason(reason);
    const raw = await this.#executeSignedRequest(
      signer,
      "POST",
      `/v1/invoices/${encodePathSegment(validId, "invoice_id")}/cancel`,
      undefined,
      { reason: validReason },
    );
    return this.#sanitizeAndVerifyInvoice(raw);
  }

  /** Signed `POST /v1/invoices/{id}/confirm-payment` (`pk_*`; validates crypto asset + deposit network). */
  async confirmInvoicePayment(
    invoiceId: string,
    payload: ConfirmPaymosInvoicePaymentInput,
  ): Promise<PaymosInvoiceState> {
    const signer = this.#requirePaymentSigner("confirmInvoicePayment");
    const validId = assertValidInvoiceId(invoiceId);
    if (!isPlainRecord(payload)) {
      throw new RangeError("confirmInvoicePayment payload must be a plain object.");
    }
    assertNoCredentialLeak(payload);
    assertNoNumericFinancialFields(payload);
    for (const key of Object.getOwnPropertyNames(payload)) {
      if (!ALLOWED_CONFIRM_PAYMENT_FIELDS.has(key)) {
        throw new RangeError(
          `Unsupported field "${key}" on POST /v1/invoices/{id}/confirm-payment; allowed fields are currency and network only.`,
        );
      }
    }
    const rawCurrency: unknown = payload.currency;
    const rawNetwork: unknown = payload.network;
    if (typeof rawCurrency !== "string" || !isPaymosCryptoAsset(rawCurrency)) {
      throw new RangeError(
        "confirmInvoicePayment currency must be a supported Paymos crypto asset (USDT, USDC, USD1, DAI, or XAUT).",
      );
    }
    if (typeof rawNetwork !== "string" || !isPaymosDepositNetwork(rawNetwork)) {
      throw new RangeError(
        "confirmInvoicePayment network must be one of the 13 supported Paymos deposit networks.",
      );
    }
    if (!isAssetCompatibleWithNetwork(rawCurrency, rawNetwork, "deposit")) {
      throw new RangeError(
        `Asset ${rawCurrency} is not supported on deposit network ${rawNetwork}.`,
      );
    }
    const raw = await this.#executeSignedRequest(
      signer,
      "POST",
      `/v1/invoices/${encodePathSegment(validId, "invoice_id")}/confirm-payment`,
      undefined,
      { currency: rawCurrency, network: rawNetwork },
    );
    return this.#sanitizeAndVerifyInvoice(raw);
  }

  /** Signed `POST /v1/withdrawals` (`rk_*`; strictly 5 fields without `project_id`). */
  async createWithdrawal(input: CreatePaymosWithdrawalInput): Promise<PaymosWithdrawalRecord> {
    const signer = this.#requirePayoutSigner("createWithdrawal");
    const body = validateCreateWithdrawalInput(input);
    const raw = await this.#executeSignedRequest(
      signer,
      "POST",
      "/v1/withdrawals",
      undefined,
      body,
    );
    return normalizeWithdrawalRecord(raw, this.isTest);
  }

  /** Signed `GET /v1/withdrawals/{id}` (`rk_*`). */
  async getWithdrawal(withdrawalId: string): Promise<PaymosWithdrawalRecord> {
    const signer = this.#requirePayoutSigner("getWithdrawal");
    const encoded = encodePathSegment(withdrawalId, "withdrawal_id");
    const raw = await this.#executeSignedRequest(signer, "GET", `/v1/withdrawals/${encoded}`);
    return normalizeWithdrawalRecord(raw, this.isTest);
  }

  /** Signed `GET /v1/withdrawals` (`rk_*`; closed 6 params with `external_order_id`, without `currency`/`network`/`project_id`). */
  async listWithdrawals(query?: ListPaymosWithdrawalsQuery): Promise<ListPaymosWithdrawalsResult> {
    const signer = this.#requirePayoutSigner("listWithdrawals");
    const q: Record<string, string | number | readonly string[]> = {};
    if (query !== undefined) {
      if (!isPlainRecord(query)) {
        throw new RangeError("listWithdrawals query must be a plain object.");
      }
      for (const key of Object.getOwnPropertyNames(query)) {
        if (!ALLOWED_WITHDRAWAL_LIST_FIELDS.has(key)) {
          throw new RangeError(
            `Unsupported query parameter "${key}" on GET /v1/withdrawals; allowed parameters are limit, cursor, status, external_order_id, created_from, and created_to (currency, network, and project_id are not supported).`,
          );
        }
      }
      if (query.limit !== undefined) {
        const limitVal: unknown = query.limit;
        if (
          typeof limitVal !== "number" ||
          !Number.isSafeInteger(limitVal) ||
          limitVal < 1 ||
          limitVal > 100
        ) {
          throw new RangeError("limit must be an integer between 1 and 100.");
        }
        q.limit = limitVal;
      }
      if (query.cursor !== undefined) {
        q.cursor = assertCleanCursorOrId(query.cursor, "cursor", 512)!;
      }
      if (query.status !== undefined) {
        q.status = normalizeUniqueStatusFilter(
          query.status,
          isPaymosWithdrawalStatus,
          "withdrawal status",
        );
      }
      if (query.external_order_id !== undefined) {
        q.external_order_id = assertValidExternalOrderId(query.external_order_id, 200, false);
      }
      let createdFrom: number | undefined;
      if (query.created_from !== undefined) {
        if (!isValidListUnixSeconds(query.created_from)) {
          throw new RangeError(
            `created_from must be an integer Unix timestamp between 0 and ${MAX_LIST_UNIX_TIMESTAMP_SECONDS}.`,
          );
        }
        createdFrom = query.created_from;
        q.created_from = createdFrom;
      }
      let createdTo: number | undefined;
      if (query.created_to !== undefined) {
        if (!isValidListUnixSeconds(query.created_to)) {
          throw new RangeError(
            `created_to must be an integer Unix timestamp between 0 and ${MAX_LIST_UNIX_TIMESTAMP_SECONDS}.`,
          );
        }
        createdTo = query.created_to;
        q.created_to = createdTo;
      }
      if (createdFrom !== undefined && createdTo !== undefined && createdFrom >= createdTo) {
        throw new RangeError("created_from must be strictly less than created_to.");
      }
    }

    const raw = await this.#executeSignedRequest(signer, "GET", "/v1/withdrawals", q);
    if (!isPlainRecord(raw) || !Array.isArray(raw.items)) {
      throw new RangeError("Paymos listWithdrawals response must contain an items array.");
    }
    const nextCursor = typeof raw.next_cursor === "string"
      ? assertCleanWireString(raw.next_cursor, "next_cursor", 512)
      : null;
    return Object.freeze({
      items: Object.freeze(raw.items.map((item) => normalizeWithdrawalRecord(item, this.isTest))),
      next_cursor: nextCursor,
    });
  }

  /** Signed `POST /v1/withdrawals/{id}/cancel` (`rk_*`) with required `{"reason"}`. */
  async cancelWithdrawal(withdrawalId: string, reason: string): Promise<PaymosWithdrawalRecord> {
    const signer = this.#requirePayoutSigner("cancelWithdrawal");
    const encoded = encodePathSegment(withdrawalId, "withdrawal_id");
    const validReason = assertValidCancelReason(reason);
    const raw = await this.#executeSignedRequest(
      signer,
      "POST",
      `/v1/withdrawals/${encoded}/cancel`,
      undefined,
      { reason: validReason },
    );
    return normalizeWithdrawalRecord(raw, this.isTest);
  }

  /** Signed `POST /v1/refunds` (`pk_*`; `external_order_id <= 200`, no `wgt_` ban). */
  async createRefund(input: CreatePaymosRefundInput): Promise<PaymosRefundRecord> {
    const signer = this.#requirePaymentSigner("createRefund");
    const body = validateCreateRefundInput(input);
    const raw = await this.#executeSignedRequest(signer, "POST", "/v1/refunds", undefined, body);
    return normalizeRefundRecord(raw, this.isTest);
  }

  /** Signed `GET /v1/refunds/{id}` (`pk_*`). */
  async getRefund(refundId: string): Promise<PaymosRefundRecord> {
    const signer = this.#requirePaymentSigner("getRefund");
    const encoded = encodePathSegment(refundId, "refund_id");
    const raw = await this.#executeSignedRequest(signer, "GET", `/v1/refunds/${encoded}`);
    return normalizeRefundRecord(raw, this.isTest);
  }

  /** Signed `GET /v1/refunds` (`pk_*`; RFC 3339 `created_from`/`created_to`). */
  async listRefunds(query?: ListPaymosRefundsQuery): Promise<ListPaymosRefundsResult> {
    const signer = this.#requirePaymentSigner("listRefunds");
    const q: Record<string, string | number | readonly string[]> = {};
    if (query !== undefined) {
      if (!isPlainRecord(query)) {
        throw new RangeError("listRefunds query must be a plain object.");
      }
      for (const key of Object.getOwnPropertyNames(query)) {
        if (!ALLOWED_REFUND_LIST_FIELDS.has(key)) {
          throw new RangeError(
            `Unsupported query parameter "${key}" on GET /v1/refunds; allowed parameters are limit, cursor, invoice_id, status, created_from, and created_to.`,
          );
        }
      }
      if (query.limit !== undefined) {
        const limitVal: unknown = query.limit;
        if (
          typeof limitVal !== "number" ||
          !Number.isSafeInteger(limitVal) ||
          limitVal < 1 ||
          limitVal > 100
        ) {
          throw new RangeError("limit must be an integer between 1 and 100.");
        }
        q.limit = limitVal;
      }
      if (query.cursor !== undefined) {
        q.cursor = assertCleanCursorOrId(query.cursor, "cursor", 512)!;
      }
      if (query.invoice_id !== undefined) {
        q.invoice_id = assertValidInvoiceId(query.invoice_id);
      }
      if (query.status !== undefined) {
        q.status = normalizeUniqueStatusFilter(
          query.status,
          isPaymosWithdrawalStatus,
          "refund status",
        );
      }
      let createdFromMs: number | undefined;
      if (query.created_from !== undefined) {
        createdFromMs = parseStrictRfc3339Millis(query.created_from, "created_from");
        q.created_from = query.created_from as string;
      }
      let createdToMs: number | undefined;
      if (query.created_to !== undefined) {
        createdToMs = parseStrictRfc3339Millis(query.created_to, "created_to");
        q.created_to = query.created_to as string;
      }
      if (
        createdFromMs !== undefined &&
        createdToMs !== undefined &&
        createdFromMs >= createdToMs
      ) {
        throw new RangeError("created_from must be strictly earlier than created_to.");
      }
    }

    const raw = await this.#executeSignedRequest(signer, "GET", "/v1/refunds", q);
    const arr = Array.isArray(raw)
      ? raw
      : isPlainRecord(raw) && Array.isArray(raw.items)
      ? raw.items
      : null;
    if (arr === null) {
      throw new RangeError("Paymos listRefunds response must contain an items array.");
    }
    const nextCursor = isPlainRecord(raw) && typeof raw.next_cursor === "string"
      ? assertCleanWireString(raw.next_cursor, "next_cursor", 512)
      : null;
    return Object.freeze({
      items: Object.freeze(arr.map((item) => normalizeRefundRecord(item, this.isTest))),
      next_cursor: nextCursor,
    });
  }

  /** Signed `POST /v1/payment-channels` (`pk_*`; `{ project_id, external_id }`). */
  async createPaymentChannel(
    input: CreatePaymosPaymentChannelInput,
  ): Promise<PaymosPaymentChannelRecord> {
    const signer = this.#requirePaymentSigner("createPaymentChannel");
    const body = validateCreatePaymentChannelInput(input, this.#defaultProjectId);
    const raw = await this.#executeSignedRequest(
      signer,
      "POST",
      "/v1/payment-channels",
      undefined,
      body,
    );
    return normalizePaymentChannelRecord(raw, this.isTest);
  }

  /** Signed `GET /v1/payment-channels/{id}` (`pk_*`). */
  async getPaymentChannel(channelId: string): Promise<PaymosPaymentChannelRecord> {
    const signer = this.#requirePaymentSigner("getPaymentChannel");
    const encoded = encodePathSegment(channelId, "channel_id");
    const raw = await this.#executeSignedRequest(signer, "GET", `/v1/payment-channels/${encoded}`);
    return normalizePaymentChannelRecord(raw, this.isTest);
  }

  /** Signed `GET /v1/payment-channels` (`pk_*`; repeated unique `status` in `active|blocked|provisioning`). */
  async listPaymentChannels(
    query?: ListPaymosPaymentChannelsQuery,
  ): Promise<ListPaymosPaymentChannelsResult> {
    const signer = this.#requirePaymentSigner("listPaymentChannels");
    const q: Record<string, string | number | readonly string[]> = {};
    if (query !== undefined) {
      if (!isPlainRecord(query)) {
        throw new RangeError("listPaymentChannels query must be a plain object.");
      }
      for (const key of Object.getOwnPropertyNames(query)) {
        if (!ALLOWED_PAYMENT_CHANNEL_LIST_FIELDS.has(key)) {
          throw new RangeError(
            `Unsupported query parameter "${key}" on GET /v1/payment-channels; allowed parameters are limit, cursor, status, external_id, and project_id.`,
          );
        }
      }
      if (query.limit !== undefined) {
        const limitVal: unknown = query.limit;
        if (
          typeof limitVal !== "number" ||
          !Number.isSafeInteger(limitVal) ||
          limitVal < 1 ||
          limitVal > 100
        ) {
          throw new RangeError("limit must be an integer between 1 and 100.");
        }
        q.limit = limitVal;
      }
      if (query.cursor !== undefined) {
        q.cursor = assertCleanCursorOrId(query.cursor, "cursor", 512)!;
      }
      if (query.status !== undefined) {
        q.status = normalizeUniqueStatusFilter(
          query.status,
          isPaymosPaymentChannelStatus,
          "payment channel status",
        );
      }
      if (query.external_id !== undefined) {
        q.external_id = assertValidExternalId(query.external_id, 128);
      }
      if (query.project_id !== undefined) {
        q.project_id = assertValidProjectId(query.project_id);
      }
    }

    const raw = await this.#executeSignedRequest(signer, "GET", "/v1/payment-channels", q);
    const arr = Array.isArray(raw)
      ? raw
      : isPlainRecord(raw) && Array.isArray(raw.items)
      ? raw.items
      : null;
    if (arr === null) {
      throw new RangeError("Paymos listPaymentChannels response must contain an items array.");
    }
    const nextCursor = isPlainRecord(raw) && typeof raw.next_cursor === "string"
      ? assertCleanWireString(raw.next_cursor, "next_cursor", 512)
      : null;
    return Object.freeze({
      items: Object.freeze(arr.map((item) => normalizePaymentChannelRecord(item, this.isTest))),
      next_cursor: nextCursor,
    });
  }

  /** Signed `POST /v1/payment-channels/{id}/block` (`pk_*`, empty body). */
  async blockPaymentChannel(channelId: string): Promise<PaymosPaymentChannelRecord> {
    const signer = this.#requirePaymentSigner("blockPaymentChannel");
    const encoded = encodePathSegment(channelId, "channel_id");
    const raw = await this.#executeSignedRequest(
      signer,
      "POST",
      `/v1/payment-channels/${encoded}/block`,
    );
    return normalizePaymentChannelRecord(raw, this.isTest);
  }

  /** Signed `POST /v1/payment-channels/{id}/unblock` (`pk_*`, empty body). */
  async unblockPaymentChannel(channelId: string): Promise<PaymosPaymentChannelRecord> {
    const signer = this.#requirePaymentSigner("unblockPaymentChannel");
    const encoded = encodePathSegment(channelId, "channel_id");
    const raw = await this.#executeSignedRequest(
      signer,
      "POST",
      `/v1/payment-channels/${encoded}/unblock`,
    );
    return normalizePaymentChannelRecord(raw, this.isTest);
  }

  /** Signed `GET /v1/payment-channel-deposits/{id}` (`pk_*`). */
  async getPaymentChannelDeposit(depositId: string): Promise<PaymosPaymentChannelDepositRecord> {
    const signer = this.#requirePaymentSigner("getPaymentChannelDeposit");
    const encoded = encodePathSegment(depositId, "deposit_id");
    const raw = await this.#executeSignedRequest(
      signer,
      "GET",
      `/v1/payment-channel-deposits/${encoded}`,
    );
    return normalizePaymentChannelDepositRecord(raw, this.isTest);
  }

  /**
   * Signed `GET /v1/payment-channel-deposits` (`pk_*`):
   * - Closed 5-param query `[limit, cursor, project_id, payment_channel_id, confirmed_from]`
   * - Binds `confirmed_from` across paginated `next_cursor` calls (re-sent on page 2+)
   * - Requires non-null `next_cursor` and preserves paired `blocked` metadata
   */
  async listPaymentChannelDeposits(
    query: ListPaymosPaymentChannelDepositsQuery = {},
  ): Promise<ListPaymosPaymentChannelDepositsResult> {
    const signer = this.#requirePaymentSigner("listPaymentChannelDeposits");
    if (!isPlainRecord(query)) {
      throw new RangeError("listPaymentChannelDeposits query must be a plain object.");
    }
    for (const key of Object.getOwnPropertyNames(query)) {
      if (!ALLOWED_DEPOSIT_LIST_FIELDS.has(key)) {
        throw new RangeError(
          `Unsupported query parameter "${key}" on GET /v1/payment-channel-deposits; allowed parameters are limit, cursor, project_id, payment_channel_id, and confirmed_from.`,
        );
      }
    }

    const q: Record<string, string | number> = {};
    let boundConfirmedFrom: unknown = query.confirmed_from;
    let projectId: string | undefined;
    let paymentChannelId: string | undefined;
    let limitVal: number | undefined;

    if (query.cursor !== undefined) {
      const cleanCursor = assertCleanCursorOrId(query.cursor, "cursor", 1_024)!;
      q.cursor = cleanCursor;
      if (this.#depositCursorBindings.has(cleanCursor)) {
        const expectedFrom = this.#depositCursorBindings.get(cleanCursor);
        if (boundConfirmedFrom === undefined && expectedFrom !== undefined) {
          boundConfirmedFrom = expectedFrom;
        } else if (boundConfirmedFrom !== expectedFrom) {
          throw new RangeError(
            "Payment channel deposit cursor was issued with a different confirmed_from bound; confirmed_from MUST remain identical across paginated requests.",
          );
        }
      }
    }

    let validatedConfirmedFrom: number | undefined;
    if (boundConfirmedFrom !== undefined) {
      if (!isValidListUnixSeconds(boundConfirmedFrom)) {
        throw new RangeError(
          `confirmed_from must be an integer Unix timestamp between 0 and ${MAX_LIST_UNIX_TIMESTAMP_SECONDS}.`,
        );
      }
      validatedConfirmedFrom = boundConfirmedFrom;
      q.confirmed_from = validatedConfirmedFrom;
    }

    if (query.project_id !== undefined) {
      projectId = assertValidProjectId(query.project_id);
      q.project_id = projectId;
    }

    if (query.payment_channel_id !== undefined) {
      paymentChannelId = assertCleanCursorOrId(
        query.payment_channel_id,
        "payment_channel_id",
        128,
      )!;
      q.payment_channel_id = paymentChannelId;
    }

    if (query.limit !== undefined) {
      if (
        typeof query.limit !== "number" ||
        !Number.isSafeInteger(query.limit) ||
        query.limit < 1 ||
        query.limit > 100
      ) {
        throw new RangeError("limit must be an integer between 1 and 100.");
      }
      limitVal = query.limit;
      q.limit = limitVal;
    }

    const raw = await this.#executeSignedRequest(signer, "GET", "/v1/payment-channel-deposits", q);
    if (!isPlainRecord(raw) || !Array.isArray(raw.items)) {
      throw new RangeError(
        "Paymos listPaymentChannelDeposits response must contain an items array.",
      );
    }
    if (typeof raw.next_cursor !== "string" || raw.next_cursor.length === 0) {
      throw new RangeError(
        "Paymos listPaymentChannelDeposits response must include a non-null, non-empty next_cursor.",
      );
    }
    const nextCursor = assertCleanWireString(raw.next_cursor, "next_cursor", 1_024);

    if (this.#depositCursorBindings.size >= MAX_CURSOR_BINDINGS) {
      const oldest = this.#depositCursorBindings.keys().next().value;
      if (oldest !== undefined) this.#depositCursorBindings.delete(oldest);
    }
    this.#depositCursorBindings.set(nextCursor, validatedConfirmedFrom);

    let blocked: PaymosPaymentChannelDepositFeedBlockage | undefined;
    if (raw.blocked !== undefined && raw.blocked !== null) {
      if (!isPlainRecord(raw.blocked)) {
        throw new RangeError("Paymos deposit feed blocked field must be an object.");
      }
      blocked = Object.freeze({
        deposit_id: assertCleanWireString(raw.blocked.deposit_id, "blocked.deposit_id", 128),
        reason: assertCleanWireString(raw.blocked.reason, "blocked.reason", 64),
      });
    }

    const items = Object.freeze(
      raw.items.map((item) => normalizePaymentChannelDepositRecord(item, this.isTest)),
    );

    const nextQuery = (overrideLimit?: number): ListPaymosPaymentChannelDepositsQuery =>
      Object.freeze({
        cursor: nextCursor,
        ...(validatedConfirmedFrom !== undefined ? { confirmed_from: validatedConfirmedFrom } : {}),
        ...(projectId !== undefined ? { project_id: projectId } : {}),
        ...(paymentChannelId !== undefined ? { payment_channel_id: paymentChannelId } : {}),
        ...(overrideLimit !== undefined
          ? { limit: overrideLimit }
          : limitVal !== undefined
          ? { limit: limitVal }
          : {}),
      });

    return Object.freeze({
      items,
      next_cursor: nextCursor,
      ...(validatedConfirmedFrom !== undefined ? { confirmed_from: validatedConfirmedFrom } : {}),
      ...(blocked !== undefined ? { blocked } : {}),
      nextQuery,
    });
  }

  /** Sandbox-only `POST /v1/sandbox/invoices/{id}/simulate-payment` (`pk_test_*`). */
  async simulateSandboxInvoicePayment(
    invoiceId: string,
    payload: SimulatePaymosInvoicePaymentInput,
  ): Promise<PaymosInvoiceState> {
    const signer = this.#requirePaymentSigner("simulateSandboxInvoicePayment");
    if (!this.isTest) {
      throw new RangeError("Sandbox simulation requires test credentials (pk_test_*).");
    }
    const validId = assertValidInvoiceId(invoiceId);
    if (!isPlainRecord(payload)) {
      throw new RangeError("simulateSandboxInvoicePayment payload must be a plain object.");
    }
    for (const key of Object.getOwnPropertyNames(payload)) {
      if (!ALLOWED_SIMULATE_INVOICE_FIELDS.has(key)) {
        throw new RangeError(`Unsupported field "${key}" on sandbox invoice simulation.`);
      }
    }
    if (typeof payload.stage !== "string" || !SANDBOX_INVOICE_SIMULATE_STAGES.has(payload.stage)) {
      throw new RangeError('stage must be "paid", "overpaid", "underpay", or "cancel".');
    }
    const raw = await this.#executeSignedRequest(
      signer,
      "POST",
      `/v1/sandbox/invoices/${encodePathSegment(validId, "invoice_id")}/simulate-payment`,
      undefined,
      { stage: payload.stage },
    );
    return this.#sanitizeAndVerifyInvoice(raw);
  }

  /** Sandbox-only `POST /v1/sandbox/withdrawals/{id}/simulate-completion` (`rk_test_*`). */
  async simulateSandboxWithdrawalCompletion(
    withdrawalId: string,
  ): Promise<PaymosWithdrawalRecord> {
    const signer = this.#requirePayoutSigner("simulateSandboxWithdrawalCompletion");
    if (!this.isTest) {
      throw new RangeError("Sandbox simulation requires test credentials (rk_test_*).");
    }
    const encoded = encodePathSegment(withdrawalId, "withdrawal_id");
    const raw = await this.#executeSignedRequest(
      signer,
      "POST",
      `/v1/sandbox/withdrawals/${encoded}/simulate-completion`,
    );
    return normalizeWithdrawalRecord(raw, true);
  }

  /** Sandbox-only `POST /v1/sandbox/refunds/{id}/simulate` (`pk_test_*`). */
  async simulateSandboxRefund(
    refundId: string,
    status: "completed" | "failed" | "cancelled",
  ): Promise<PaymosRefundRecord> {
    const signer = this.#requirePaymentSigner("simulateSandboxRefund");
    if (!this.isTest) {
      throw new RangeError("Sandbox simulation requires test credentials (pk_test_*).");
    }
    if (!SANDBOX_REFUND_STATUSES.has(status)) {
      throw new RangeError('Sandbox refund status must be "completed", "failed", or "cancelled".');
    }
    const encoded = encodePathSegment(refundId, "refund_id");
    const raw = await this.#executeSignedRequest(
      signer,
      "POST",
      `/v1/sandbox/refunds/${encoded}/simulate`,
      undefined,
      { status },
    );
    return normalizeRefundRecord(raw, true);
  }

  /** Sandbox-only `POST /v1/sandbox/payment-channels/{id}/simulate-deposit` (`pk_test_*`). */
  async simulateSandboxPaymentChannelDeposit(
    channelId: string,
    payload: SimulatePaymosPaymentChannelDepositInput,
  ): Promise<PaymosPaymentChannelDepositRecord> {
    const signer = this.#requirePaymentSigner("simulateSandboxPaymentChannelDeposit");
    if (!this.isTest) {
      throw new RangeError("Sandbox simulation requires test credentials (pk_test_*).");
    }
    const encoded = encodePathSegment(channelId, "channel_id");
    if (!isPlainRecord(payload)) {
      throw new RangeError("simulateSandboxPaymentChannelDeposit payload must be a plain object.");
    }
    assertNoCredentialLeak(payload);
    assertNoNumericFinancialFields(payload);
    for (const key of Object.getOwnPropertyNames(payload)) {
      if (!ALLOWED_SIMULATE_DEPOSIT_FIELDS.has(key)) {
        throw new RangeError(
          `Unsupported field "${key}" on sandbox payment channel deposit simulation.`,
        );
      }
    }
    const rawCurrency: unknown = payload.currency;
    const rawNetwork: unknown = payload.network;
    if (typeof rawCurrency !== "string" || !isPaymosCryptoAsset(rawCurrency)) {
      throw new RangeError("currency must be a canonical Paymos crypto asset.");
    }
    if (typeof rawNetwork !== "string" || !isPaymosPaymentChannelNetwork(rawNetwork)) {
      throw new RangeError(
        "network must be one of the 11 supported Paymos payment channel networks (NEAR and SUI are deposit-only).",
      );
    }
    if (!isAssetCompatibleWithNetwork(rawCurrency, rawNetwork, "withdrawal")) {
      throw new RangeError(
        `Asset ${rawCurrency} is not supported on payment channel network ${rawNetwork}.`,
      );
    }
    if (!isCanonicalPositiveDecimal18(payload.amount)) {
      throw new RangeError("amount must be a positive canonical decimal string.");
    }
    let stage: "confirming" | "reorged" | "confirmed" | undefined;
    if (payload.stage !== undefined) {
      if (typeof payload.stage !== "string" || !DEPOSIT_STATUS_SET.has(payload.stage)) {
        throw new RangeError('stage must be "confirming", "reorged", or "confirmed".');
      }
      stage = payload.stage as "confirming" | "reorged" | "confirmed";
    }
    const raw = await this.#executeSignedRequest(
      signer,
      "POST",
      `/v1/sandbox/payment-channels/${encoded}/simulate-deposit`,
      undefined,
      {
        currency: rawCurrency,
        network: rawNetwork,
        amount: payload.amount,
        ...(stage !== undefined ? { stage } : {}),
      },
    );
    return normalizePaymentChannelDepositRecord(raw, true);
  }
}

export function createPaymosClient(options: PaymosClientOptions): PaymosClient {
  return new PaymosClient(options);
}
