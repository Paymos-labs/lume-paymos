# Security Policy

## Reporting a Vulnerability

Please report security vulnerabilities in `lume-paymos` (`@paymos/lume`) responsibly by emailing
**security@paymos.io** with reproduction steps, affected versions, and impact details. Do not open
public GitHub issues for undisclosed security vulnerabilities.

## Security Design Invariants

- **Static-site zero-secret boundary (`mod.ts`):** The build-time Lume plugin refuses API keys and
  webhook signing secrets in plugin options and includes an `O(N)` build-time secret leak guard
  scanning generated `.html` pages for accidentally interpolated Paymos credentials, webhook
  signatures, or authorization headers.
- **Fail-closed Hosted Checkout URLs:** Every checkout link emitted by template filters
  (`paymosCheckoutUrl`, `paymosCheckoutButton`) and declarative HTML expansion (`<paymos-checkout>`,
  `data-paymos-checkout`) is restricted strictly to
  `https://checkout.paymos.io/invoice/{invoice_id}` and `https://pay.paymos.io/i/{invoice_id}` with
  mandatory HTML escaping and `rel="noopener noreferrer"`.
- **Single-host API lock & SSRF guard (`./server`):** All Merchant API requests are locked to
  `https://api.paymos.io` (with strict opt-in loopback HTTP solely for local tests), validated
  against an allowlist-first IPv6 (`2000::/3` minus special ranges) and IPv4 SSRF denylist, with
  zero HTTP redirects, wall-clock Slowloris deadlines, and a `1 MiB` response cap.
- **Hardened webhook verification (`./server`):** Branchless constant-time dual-secret HMAC-SHA256
  verification on `X-Webhook-Signature`, deterministic `405 -> 413 -> 415 -> 400` framing order with
  `Connection: close`, strict `is_test` environment isolation (`403`) before replay deduplication,
  binary min-heap TTL replay protection, monotonic 9-state invoice reconciliation, and RFC 9457
  `ProblemDetails` error responses that never leak internal error messages or secrets.
