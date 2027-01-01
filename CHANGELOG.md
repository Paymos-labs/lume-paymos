# Changelog

All notable changes to `lume-paymos` (`@paymos/lume`) will be documented in this file.

## [Unreleased]

## [1.0.2] - 2027-01-01

- fix(plugins): sync fusio contract routes, exclude lume CHANGELOG from deno fmt, gate reqnroll NuGet publish

## [1.0.1] - 2027-01-01

- fix(plugins): normalize LF contract SHA-256 across 38 plugins and dynamic POM JAR versions in 8 Java CIs

## [1.0.0] - 2026-12-20

### Added

- Idiomatic zero-dependency Lume v2/v3 static-site plugin (`mod.ts`):
  - Template filters: `paymosCheckoutButton`, `paymosInvoiceStatus`, `paymosNetworkBadges`,
    `paymosAssetLabel`, and fail-closed `paymosCheckoutUrl`.
  - Linear-time HTML page processor expanding `<paymos-checkout>` and `data-paymos-checkout` markers
    into XSS-safe Hosted Checkout cards/buttons.
  - Build-time `O(N)` Secret Leak Guard scanning rendered HTML pages (`failOnSecretLeak` /
    `scrubSecrets`).
  - Public frozen metadata helper registered via `site.data("paymos", ...)` separating 4 stablecoins
    (`USDT`, `USDC`, `USD1`, `DAI`) from gold-backed `XAUT`, and 13 deposit networks from 11
    withdrawal/channel networks.
- Pure Web Standards server/edge entrypoint (`./server`):
  - `createPaymosLumeMiddleware` compatible with Lume's built-in `Server` middleware signature for
    `POST /webhooks/paymos`.
  - Complete `PaymosClient` covering Paymos Merchant API v1 (`/v1/time`, `/v1/balances`,
    `/v1/invoices`, `/v1/withdrawals`, `/v1/refunds`, `/v1/payment-channels`,
    `/v1/payment-channel-deposits`, and `/v1/sandbox/...` simulators).
  - Synchronous FIPS 180-4 / RFC 2104 and async `crypto.subtle` HMAC-SHA256 signing and branchless
    constant-time webhook verification verified against all 20/20 canonical conformance vectors.
  - Monotonic 9-state invoice reconciler, binary min-heap TTL replay store, allowlist-first IPv6 /
    denylist IPv4 SSRF guard, RFC 9457 ProblemDetails parser/builder, and `O(N)` ANSI/VT500/RFC 9110
    secret redactor.
