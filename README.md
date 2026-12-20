# lume-paymos (`@paymos/lume`)

Zero-dependency **Deno 2 / TypeScript** plugin for [Lume](https://lume.land/) v2 and v3 static sites
integrating [Paymos](https://paymos.io) custodial crypto checkout, template filters, build-time
secret-leak protection, Merchant API v1 client, and Lume `Server` webhook middleware
(`Paymos-labs/lume-paymos`).

## Highlights

- **Zero runtime dependencies** — pure Web Standards (`crypto.subtle`, `Request`, `Response`,
  `URL`), duck-typed `LumeSiteLike` / `LumePageLike` interfaces, compatible with Deno 2, Lume v2/v3,
  Node 20/22, and edge runtimes.
- **Static-site safe build plugin (`@paymos/lume` / `mod.ts`):**
  - Template filters: `paymosCheckoutUrl`, `paymosCheckoutButton`, `paymosInvoiceStatus`,
    `paymosNetworkBadges`, `paymosAssetLabel`.
  - Linear-time `O(N)` HTML processor expanding `<paymos-checkout>` and `data-paymos-checkout`
    declarative markers into strictly HTML-escaped Hosted Checkout markup
    (`rel="noopener noreferrer"`).
  - Build-time `O(N)` **Secret Leak Guard** (`failOnSecretLeak: true` by default) preventing API
    keys, signing secrets, webhook secrets, webhook signatures, or auth headers from shipping in
    generated static HTML.
  - Non-secret public catalog helper registered at `site.data("paymos", ...)` separating 4
    stablecoins (`USDT`, `USDC`, `USD1`, `DAI`, 2 decimals) from gold-backed `XAUT` (`ERC20` only, 6
    decimals), and 13 mainnet deposit networks from 11 withdrawal/Payment Channel networks.
- **Server & Edge runtime (`@paymos/lume/server` / `src/server.ts`):**
  - Lume `Server` middleware (`createPaymosLumeMiddleware`) handling verified Paymos webhooks on
    `POST /webhooks/paymos`.
  - Full `PaymosClient` covering Paymos Merchant API v1 (`/v1/time`, `/v1/balances`, `/v1/invoices`,
    `/v1/withdrawals`, `/v1/refunds`, `/v1/payment-channels`, `/v1/payment-channel-deposits`, and
    `/v1/sandbox/...` simulators) locked to `https://api.paymos.io`.
  - Branchless constant-time dual-secret HMAC-SHA256 webhook verification (`X-Webhook-Signature`),
    `405 -> 413 -> 415 -> 400` framing order, `is_test` environment isolation (`403`) before replay
    deduplication, binary min-heap TTL replay store, and monotonic 9-state invoice reconciliation.

## Installation & Lume Setup

In your Lume `_config.ts`:

```ts
import lume from "lume/mod.ts";
import paymos from "https://raw.githubusercontent.com/Paymos-labs/lume-paymos/main/mod.ts";

const site = lume();

site.use(paymos({
  // Optional overrides (defaults shown):
  dataKey: "paymos",
  extensions: [".html"],
  expandCheckoutMarkup: true,
  defaultButtonLabel: "Pay with Paymos",
  defaultTarget: "_blank",
  failOnSecretLeak: true,
}));

export default site;
```

> Never pass Paymos API keys or webhook secrets into `_config.ts`. The build-time plugin refuses
> credential keys in plugin options and only exposes public catalog metadata in
> `site.data("paymos", ...)`.

## Template Filters & Declarative HTML

### Vento / Nunjucks / Eta Filters

```vento
<!-- Fail-closed Hosted Checkout URL (only checkout.paymos.io/invoice/{id} or pay.paymos.io/i/{id}) -->
<a href="{{ invoice.payment_url |> paymosCheckoutUrl(invoice.invoice_id) }}" rel="noopener noreferrer">
  Complete Payment
</a>

<!-- Escaped Hosted Checkout button card -->
{{ {
  url: invoice.hosted_checkout_url,
  invoiceId: invoice.invoice_id,
  amount: "49.00",
  currency: "USD",
  label: "Pay $49.00",
  showBadges: true
} |> paymosCheckoutButton }}

<!-- 9 canonical lowercase Paymos invoice statuses -->
{{ "paid_over" |> paymosInvoiceStatus }}
{{ "confirming" |> paymosInvoiceStatus("label") }}

<!-- Asset classification (4 stablecoins vs gold-backed XAUT) -->
{{ "USDT" |> paymosAssetLabel }}
{{ "XAUT" |> paymosAssetLabel }}

<!-- Network badges (13 deposit networks vs 11 withdrawal/channel networks) -->
{{ "USDT" |> paymosNetworkBadges("deposit") }}
{{ "XAUT" |> paymosNetworkBadges("deposit") }}
{{ "USDT" |> paymosNetworkBadges("withdrawal") }}
```

### Declarative HTML Markers

Place `<paymos-checkout>` or `<div data-paymos-checkout>` in Markdown or HTML pages:

```html
<paymos-checkout
  url="https://checkout.paymos.io/invoice/inv_01JABC123"
  invoice-id="inv_01JABC123"
  amount="25.00"
  currency="USDT"
  network="TRC20"
  label="Pay 25.00 USDT"
  show-badges="true"
></paymos-checkout>

<div
  data-paymos-checkout
  data-paymos-url="https://pay.paymos.io/i/inv_01JXYZ999"
  data-paymos-invoice-id="inv_01JXYZ999"
  data-paymos-amount="1.250000"
  data-paymos-currency="XAUT"
  data-paymos-network="ERC20"
  data-paymos-label="Pay in XAUT (Gold-backed)"
></div>
```

During `deno task build`, `lume-paymos` validates every URL, amount, currency, and asset-network
pair, emits strictly HTML-escaped markup, and runs the `O(N)` Secret Leak Guard across all rendered
HTML output.

## Lume `Server` Webhook Middleware (`./server`)

Mount verified Paymos webhook handling directly on Lume's built-in `Server` (or `Deno.serve`):

```ts
import Server from "lume/core/server.ts";
import { createPaymosLumeMiddleware } from "https://raw.githubusercontent.com/Paymos-labs/lume-paymos/main/src/server.ts";

const server = new Server({
  port: 8000,
  root: `${Deno.cwd()}/_site`,
});

server.use(createPaymosLumeMiddleware({
  path: "/webhooks/paymos",
  environment: "live", // or "sandbox"
  webhookSecret: Deno.env.get("PAYMOS_WEBHOOK_SECRET"),
  previousWebhookSecret: Deno.env.get("PAYMOS_PREVIOUS_WEBHOOK_SECRET"),
  onInvoiceSettled: async (_event, invoice) => {
    // Fulfill order idempotently for invoice.invoice_id
    console.log("Settled invoice:", invoice.invoice_id, invoice.status);
  },
}));

server.start();
```

## Paymos Merchant API v1 Client (`./server`)

```ts
import { createPaymosClient } from "https://raw.githubusercontent.com/Paymos-labs/lume-paymos/main/src/server.ts";

const paymos = createPaymosClient({
  apiKey: Deno.env.get("PAYMOS_PAYMENT_KEY")!,
  apiSecret: Deno.env.get("PAYMOS_PAYMENT_SECRET")!,
  payoutApiKey: Deno.env.get("PAYMOS_PAYOUT_KEY"),
  payoutApiSecret: Deno.env.get("PAYMOS_PAYOUT_SECRET"),
  defaultProjectId: Deno.env.get("PAYMOS_PROJECT_ID"),
});

// Unsigned GET /v1/time
const time = await paymos.getTime();

// Signed POST /v1/invoices (Production and Sandbox share https://api.paymos.io/v1/...)
const invoice = await paymos.createInvoice({
  amount: "49.00",
  currency: "USD",
  external_order_id: "order-2026-001",
  products: [
    { title: "Static Site Pro License", quantity: 1, unit_amount: "49.00" },
  ],
});

// Payout key (rk_*) endpoints
const balances = await paymos.getBalances();
```

## Development & Verification

```bash
deno task fmt
deno task lint
deno task check
deno task test
```

## Documentation & Links

- [Paymos](https://paymos.io)
- [Paymos API Overview](https://paymos.io/docs/overview)
- [Supported Currencies & Networks](https://paymos.io/docs/supported-currencies)
- [Paymos Webhooks](https://paymos.io/docs/webhooks)
- [Webhook Verification Guide](https://paymos.io/docs/webhooks/verify)
- [Testing & Sandbox](https://paymos.io/docs/testing)
- [Error Codes](https://paymos.io/docs/errors/codes)

## License

MIT — see [LICENSE](./LICENSE).
