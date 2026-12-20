/**
 * `@paymos/lume/server` — Pure Web Standards server & edge runtime entrypoint for `lume-paymos`.
 *
 * Includes:
 * - Lume `Server` webhook middleware (`createPaymosLumeMiddleware`) for `POST /webhooks/paymos`
 * - Hardened Paymos Merchant API v1 client (`PaymosClient` / `createPaymosClient`)
 * - Synchronous FIPS 180-4 / RFC 2104 AND async Web Crypto `crypto.subtle` HMAC-SHA256 request
 *   signer & branchless constant-time dual-secret webhook verifier
 * - Bounded binary min-heap TTL replay store (`InMemoryWebhookReplayStore`)
 * - Allowlist-first IPv6 (`2000::/3` minus special ranges) + denylist IPv4 SSRF guard
 * - Monotonic 9-state invoice reconciler, RFC 9457 ProblemDetails, O(N) redactor, and domain catalog
 *
 * Zero third-party runtime dependencies; works in Deno 2, Lume `Server`, Node 20/22, and Edge runtimes.
 */

export {
  createPaymosClient,
  normalizeBalancesPayload,
  normalizeEnvironmentInput,
  normalizePaymentChannelDepositRecord,
  normalizePaymentChannelRecord,
  normalizeRefundRecord,
  normalizeWithdrawalRecord,
  PaymosClient,
  type PaymosClientOptions,
  type PaymosKeyPairConfig,
  type ServerFetchLike,
} from "./client.ts";

export {
  type BuildPaymosWebhookHeaderInput,
  buildPaymosWebhookSignatureHeader,
  checkWebhookMethodAndUrlPreflight,
  computePaymosWebhookSignatureHex,
  computeWebhookPayloadSha256,
  createPaymosLumeMiddleware,
  createPaymosWebhookHandler,
  createSignedTestWebhook,
  type CreateSignedTestWebhookInput,
  extractWebhookSignatureHeader,
  FORBIDDEN_SIGNATURE_ALIASES,
  formatReplayKey,
  hasDuplicateTimestampInSignatureHeader,
  InMemoryWebhookReplayStore,
  type InMemoryWebhookReplayStoreOptions,
  isIdentityContentEncoding,
  isJsonWebhookContentType,
  isPaymosWebhookSecretFormat,
  isValidHttpHeaderName,
  type NodeIncomingMessageLike,
  type NodeServerResponseLike,
  type ParsedPaymosWebhookSignatureHeader,
  parsePaymosWebhookEvent,
  parsePaymosWebhookSignatureHeader,
  type ParseWebhookEventResult,
  type PaymosLumeMiddleware,
  type PaymosLumeMiddlewareOptions,
  type PaymosWebhookDispatchContext,
  type PaymosWebhookEvent,
  type PaymosWebhookHandler,
  type PaymosWebhookHandlerOptions,
  type PaymosWebhookReplayBeginResult,
  type PaymosWebhookReplayStore,
  type SignedTestWebhookFixture,
  trimAsciiOws,
  verifyPaymosWebhook,
  type VerifyPaymosWebhookInput,
  type VerifyPaymosWebhookResult,
  verifyPaymosWebhookSignature,
  verifyPaymosWebhookSignatureAsync,
  type VerifyPaymosWebhookSignatureInput,
  verifyWebhookHttpRequest,
  type VerifyWebhookHttpRequestInput,
  type VerifyWebhookHttpRequestResult,
  verifyWebhookSignature,
  type WebhookHandlerRequestInput,
  type WebhookHandlerResponseOutput,
  type WebhookHeaderExtractionResult,
  type WebhookHeadersInput,
  type WebhookVerificationFailureReason,
  type WebhookVerificationResult,
} from "./webhook.ts";

export {
  type ApiBaseUrlOptions,
  assertKeyScopeForPath,
  assertSafeApiPath,
  buildCanonicalQuery,
  canonicalizeQuery,
  computeBodyHash,
  decodePercentFixedPoint,
  encodePathSegment,
  normalizeApiBaseUrl,
  type ParsedApiKeyPair,
  PaymosMerchantSigner,
  type PaymosMerchantSignerOptions,
  type QueryParamsInput,
  type QueryParamValue,
  type QueryScalarValue,
  rfc3986Encode,
  type SignedPaymosRequestResult,
  signPaymosRequest,
  signPaymosRequestAsync,
  type SignPaymosRequestInput,
  type SignWithMerchantSignerInput,
  validateApiKeyFormat,
  validateApiKeyPair,
  validateApiPath,
} from "./signer.ts";

export {
  assertResolvedIpAllowed,
  type AsyncDnsResolver,
  classifyIpLiteral,
  type DnsLookupRecord,
  isCanonicalLoopbackIp,
  isDisallowedIpv4BigInt,
  isDisallowedIpv6BigInt,
  isPrivateOrDisallowedIp,
  parseIpv4ToBigInt,
  parseIpv6ToBigInt,
  type PinnedHostResolution,
  resolveAndPinHost,
} from "./ssrf.ts";

export * from "./catalog.ts";
export * from "./problemDetails.ts";
export * from "./reconcile.ts";
export * from "./redactor.ts";
export type * from "./types.ts";
