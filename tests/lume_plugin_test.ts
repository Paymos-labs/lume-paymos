import paymos, {
  type createPaymosLumeData,
  escapeHtml,
  expandPaymosCheckoutMarkup,
  guardHtmlSecrets,
  type LumeFilterFn,
  type LumePageLike,
  type LumeProcessorFn,
  type LumeSiteLike,
  paymosAssetLabel,
  paymosCheckoutButton,
  paymosCheckoutUrl,
  paymosInvoiceStatus,
  paymosNetworkBadges,
  PaymosSecretLeakError,
} from "../mod.ts";
import {
  buildPaymosWebhookSignatureHeader,
  createPaymosLumeMiddleware,
  type PaymosInvoiceState,
} from "../src/server.ts";
import { assertDeepEqual, assertEqual, assertOk, assertThrows } from "./_assert.ts";

const SYNTH_PK_LIVE = ["pk", "live", "abcdef0123456789"].join("_");
const SYNTH_RK_LIVE = ["rk", "live", "abcdef0123456789"].join("_");
const SYNTH_SK_LIVE = ["sk", "live", "abcdef0123456789"].join("_");
const SYNTH_WHSEC = ["whsec", "lume", "middleware", "0123456789abcdef"].join("_");

function createMockLumeSite() {
  const filters = new Map<string, LumeFilterFn>();
  const dataStore = new Map<string, unknown>();
  const processors: { extensions: string[]; fn: LumeProcessorFn }[] = [];

  const site: LumeSiteLike = {
    filter(name: string, fn: LumeFilterFn) {
      filters.set(name, fn);
      return site;
    },
    data(name: string, value: unknown) {
      dataStore.set(name, value);
      return site;
    },
    process(extensions: string[], processor: LumeProcessorFn) {
      processors.push({ extensions, fn: processor });
      return site;
    },
  };

  return { site, filters, dataStore, processors };
}

Deno.test("lume plugin: registers filters, non-secret site.data('paymos'), and HTML processor", () => {
  const mock = createMockLumeSite();
  const plugin = paymos();
  plugin(mock.site);

  for (
    const filterName of [
      "paymosCheckoutUrl",
      "paymosCheckoutButton",
      "paymosInvoiceStatus",
      "paymosNetworkBadges",
      "paymosAssetLabel",
    ]
  ) {
    assertOk(mock.filters.has(filterName), `Missing Lume filter ${filterName}`);
  }

  const meta = mock.dataStore.get("paymos") as ReturnType<typeof createPaymosLumeData>;
  assertOk(meta !== undefined);
  assertEqual(meta.model, "custodial");
  assertEqual(meta.apiBaseUrl, "https://api.paymos.io");
  assertEqual(meta.networks.length, 13);
  assertEqual(meta.depositNetworks.length, 13);
  assertEqual(meta.withdrawalNetworks.length, 11);
  assertDeepEqual([...meta.depositOnlyNetworks], ["NEAR", "SUI"]);
  assertEqual(meta.assets.length, 5);
  assertDeepEqual([...meta.stablecoins], ["USDT", "USDC", "USD1", "DAI"]);
  assertDeepEqual([...meta.goldBackedAssets], ["XAUT"]);
  assertEqual(meta.fiatCurrencies.length, 45);

  assertEqual(mock.processors.length, 1);
  assertDeepEqual(mock.processors.at(0)?.extensions, [".html"]);
});

Deno.test("lume plugin: rejects accidental API keys or webhook secrets in build-time options", () => {
  for (
    const badOpts of [
      { apiKey: SYNTH_PK_LIVE },
      { apiSecret: SYNTH_SK_LIVE },
      { webhookSecret: SYNTH_WHSEC },
      { payoutApiKey: SYNTH_RK_LIVE },
      { secret: SYNTH_SK_LIVE },
    ]
  ) {
    assertThrows(
      () => paymos(badOpts as Record<string, unknown>),
      RangeError,
      `Must reject secret option ${Object.keys(badOpts).join(",")}`,
    );
  }
});

Deno.test("lume filters: paymosAssetLabel, paymosNetworkBadges, paymosInvoiceStatus, paymosCheckoutUrl", () => {
  // XAUT explicitly gold-backed, NEVER stablecoin
  const xautLabel = paymosAssetLabel("XAUT");
  assertOk(xautLabel.toLowerCase().includes("gold-backed"));
  assertOk(!xautLabel.toLowerCase().includes("stablecoin"));
  assertOk(paymosAssetLabel("USDT").includes("Stablecoin"));
  assertOk(paymosAssetLabel("USDC").includes("Stablecoin"));
  assertOk(paymosAssetLabel("USD1").includes("Stablecoin"));
  assertOk(paymosAssetLabel("DAI").includes("Stablecoin"));
  assertOk(paymosAssetLabel("USD").includes("Fiat"));
  assertThrows(() => paymosAssetLabel("BTC"), RangeError);

  // Network badges: 13 deposit vs 11 withdrawal, XAUT ERC20 only
  const depositBadges = paymosNetworkBadges(undefined, "deposit");
  assertOk(depositBadges.includes('data-paymos-network="NEAR"'));
  assertOk(depositBadges.includes('data-paymos-network="SUI"'));
  assertOk(depositBadges.includes('data-paymos-network="PLASMA"'));

  const withdrawalBadges = paymosNetworkBadges(undefined, "withdrawal");
  assertOk(!withdrawalBadges.includes('data-paymos-network="NEAR"'));
  assertOk(!withdrawalBadges.includes('data-paymos-network="SUI"'));
  assertOk(withdrawalBadges.includes('data-paymos-network="TRC20"'));

  const xautBadges = paymosNetworkBadges("XAUT", "deposit");
  assertOk(xautBadges.includes('data-paymos-network="ERC20"'));
  assertOk(!xautBadges.includes('data-paymos-network="TRC20"'));

  assertThrows(() => paymosNetworkBadges(["NEAR"], "withdrawal"), RangeError);

  // Invoice statuses: fail-closed on XSS
  assertEqual(paymosInvoiceStatus("paid_over", "label"), "Paid (Overpaid)");
  assertEqual(paymosInvoiceStatus("paid_over", "category"), "settled");
  assertOk(paymosInvoiceStatus("confirming").includes('data-paymos-status="confirming"'));
  const xssBadge = paymosInvoiceStatus("<script>alert(1)</script>");
  assertOk(!xssBadge.includes("<script>"));
  assertOk(xssBadge.includes('data-paymos-status="unknown"'));

  // Checkout URL allowlist
  assertEqual(
    paymosCheckoutUrl("https://checkout.paymos.io/invoice/inv_lume_1", "inv_lume_1"),
    "https://checkout.paymos.io/invoice/inv_lume_1",
  );
  assertThrows(() => paymosCheckoutUrl("javascript:alert(1)"), RangeError);
  assertThrows(
    () => paymosCheckoutUrl("https://checkout.paymos.io/invoice/inv_a", "inv_b"),
    RangeError,
  );
});

Deno.test("lume HTML processor: expands <paymos-checkout> and data-paymos-checkout safely without XSS", async () => {
  const mock = createMockLumeSite();
  paymos()(mock.site);

  const page: LumePageLike = {
    outputPath: "/checkout/index.html",
    content: [
      "<!doctype html><html><body>",
      '<!-- <paymos-checkout url="javascript:alert(1)"></paymos-checkout> -->',
      '<script>const x = "<paymos-checkout url=\\"javascript:alert(1)\\">";</script>',
      '<paymos-checkout url="https://checkout.paymos.io/invoice/inv_lume_42" invoice-id="inv_lume_42" amount="19.50" currency="USDT" network="TRC20" label="Pay &lt;b&gt;Now&lt;/b&gt;" show-badges="true"></paymos-checkout>',
      '<div data-paymos-checkout data-paymos-url="https://pay.paymos.io/i/inv_lume_99" data-paymos-invoice-id="inv_lume_99" data-paymos-amount="0.500000" data-paymos-currency="XAUT" data-paymos-network="ERC20" data-paymos-label="Buy Gold"></div>',
      "</body></html>",
    ].join("\n"),
  };

  await mock.processors.at(0)?.fn([page]);
  const out = page.content as string;

  // Comment & script preserved verbatim
  assertOk(out.includes('<!-- <paymos-checkout url="javascript:alert(1)"></paymos-checkout> -->'));
  assertOk(out.includes("<script>const x ="));

  // Custom element & data marker expanded cleanly with strict escaping
  assertOk(
    out.includes(
      'href="https://checkout.paymos.io/invoice/inv_lume_42" target="_blank" rel="noopener noreferrer"',
    ),
  );
  assertOk(out.includes("Pay &lt;b&gt;Now&lt;/b&gt;"));
  assertOk(!out.includes("Pay <b>Now</b>"));
  assertOk(out.includes('href="https://pay.paymos.io/i/inv_lume_99"'));
  assertOk(out.includes("(Gold-backed)"));
  assertOk(out.includes('data-paymos-network="TRC20"'));
});

Deno.test("lume HTML security: blocks entity-smuggled javascript URLs, event handlers, raw inner HTML, and float amounts", () => {
  // Entity-encoded javascript: URL MUST fail closed
  assertThrows(
    () =>
      expandPaymosCheckoutMarkup(
        '<paymos-checkout url="javascript&#58;alert(1)"></paymos-checkout>',
      ),
    RangeError,
  );

  // Inline event handler attribute MUST fail closed
  assertThrows(
    () =>
      expandPaymosCheckoutMarkup(
        '<paymos-checkout url="https://checkout.paymos.io/invoice/inv_1" onclick="alert(1)"></paymos-checkout>',
      ),
    RangeError,
  );
  assertThrows(
    () =>
      expandPaymosCheckoutMarkup(
        '<div data-paymos-checkout data-paymos-url="https://checkout.paymos.io/invoice/inv_1" onmouseover="alert(1)"></div>',
      ),
    RangeError,
  );

  // Raw inner HTML injection inside marker MUST fail closed
  assertThrows(
    () =>
      expandPaymosCheckoutMarkup(
        '<paymos-checkout url="https://checkout.paymos.io/invoice/inv_1"><img src=x onerror=alert(1)></paymos-checkout>',
      ),
    RangeError,
  );

  // Incompatible asset-network (XAUT on TRC20) MUST fail closed
  assertThrows(
    () =>
      expandPaymosCheckoutMarkup(
        '<paymos-checkout url="https://checkout.paymos.io/invoice/inv_1" amount="1.000000" currency="XAUT" network="TRC20"></paymos-checkout>',
      ),
    RangeError,
  );

  // Numeric float amount in button helper MUST fail closed
  assertThrows(
    () =>
      paymosCheckoutButton({
        url: "https://checkout.paymos.io/invoice/inv_1",
        amount: 19.99 as unknown as string,
        currency: "USD",
      }),
    RangeError,
  );

  // escapeHtml scrubs control characters and HTML metacharacters
  assertEqual(
    escapeHtml(`<img src="x" onerror='y'>\x00`),
    "&lt;img src=&quot;x&quot; onerror=&#39;y&#39;&gt;",
  );
});

Deno.test("lume build-time Secret Leak Guard: fails build by default without echoing secrets, or scrubs when configured", async () => {
  const leakSamples = [
    `<p>Key: ${SYNTH_PK_LIVE}</p>`,
    `<p>Payout: ${SYNTH_RK_LIVE}</p>`,
    `<p>Secret: ${SYNTH_SK_LIVE}</p>`,
    `<p>Webhook: ${SYNTH_WHSEC}</p>`,
    `<pre>${["Authorization", "HMAC-SHA256 pk_live_123:abcDEF0123456789=="].join(": ")}</pre>`,
  ];

  // Default mode: failOnSecretLeak: true
  const mockStrict = createMockLumeSite();
  paymos()(mockStrict.site);

  for (const html of leakSamples) {
    const page: LumePageLike = { outputPath: "/leaked/index.html", content: html };
    const err = assertThrows(
      () => mockStrict.processors.at(0)?.fn([page]),
      PaymosSecretLeakError,
    );
    assertOk(!err.message.includes(SYNTH_PK_LIVE), "Error message must never echo leaked key");
    assertOk(!err.message.includes(SYNTH_SK_LIVE), "Error message must never echo leaked secret");
    assertOk(!err.message.includes(SYNTH_WHSEC), "Error message must never echo webhook secret");
  }

  // Uint8Array page.content is also guarded
  const bytesPage: LumePageLike = {
    outputPath: "/bytes/index.html",
    content: new TextEncoder().encode(`<p>${SYNTH_SK_LIVE}</p>`),
  };
  assertThrows(() => mockStrict.processors.at(0)?.fn([bytesPage]), PaymosSecretLeakError);

  // Scrub mode: failOnSecretLeak: false, scrubSecrets: true
  const mockScrub = createMockLumeSite();
  paymos({ failOnSecretLeak: false, scrubSecrets: true })(mockScrub.site);
  const scrubPage: LumePageLike = {
    outputPath: "/scrubbed/index.html",
    content: `<p>Leaked ${SYNTH_SK_LIVE}</p>`,
  };
  await mockScrub.processors.at(0)?.fn([scrubPage]);
  assertEqual(scrubPage.content, "<p>Leaked [REDACTED]</p>");

  // Direct guardHtmlSecrets helper passes clean HTML untouched
  const cleanHtml =
    '<main><a href="https://checkout.paymos.io/invoice/inv_safe_1">Pay with Paymos</a></main>';
  assertEqual(guardHtmlSecrets(cleanHtml), cleanHtml);
});

Deno.test("lume Server middleware: live loopback Deno.serve E2E for POST /webhooks/paymos + static passthrough", async () => {
  const fixedNow = 1_750_000_000;
  const settledInvoices: PaymosInvoiceState[] = [];

  const middleware = createPaymosLumeMiddleware({
    path: "/webhooks/paymos",
    environment: "sandbox",
    webhookSecret: SYNTH_WHSEC,
    nowSeconds: () => fixedNow,
    onInvoiceSettled: (_event, invoice) => {
      settledInvoices.push(invoice);
    },
  });

  const staticNext = (req: Request): Response => {
    const pathname = new URL(req.url).pathname;
    return new Response(`<h1>Static ${pathname}</h1>`, {
      status: 200,
      headers: { "Content-Type": "text/html; charset=utf-8" },
    });
  };

  const ac = new AbortController();
  let port = 0;
  const server = Deno.serve(
    {
      hostname: "127.0.0.1",
      port: 0,
      signal: ac.signal,
      onListen({ port: p }) {
        port = p;
      },
    },
    (req) => middleware(req, (r) => Promise.resolve(staticNext(r))),
  );

  try {
    // 1. Unmatched route delegates to static Lume next()
    const homeRes = await fetch(`http://127.0.0.1:${port}/`);
    assertEqual(homeRes.status, 200);
    assertEqual(await homeRes.text(), "<h1>Static /</h1>");

    // 2. GET /webhooks/paymos -> 405 + Allow: POST
    const getWh = await fetch(`http://127.0.0.1:${port}/webhooks/paymos`);
    assertEqual(getWh.status, 405);
    assertEqual(getWh.headers.get("allow"), "POST");
    await getWh.body?.cancel();

    // 3. Valid signed POST /webhooks/paymos -> 200 & hook fires
    const payload = JSON.stringify({
      event_id: "evt_lume_e2e_1",
      event_type: "invoice.paid",
      version: 1,
      occurred_at: fixedNow,
      data: {
        invoice_id: "inv_lume_e2e_1",
        status: "paid",
        is_final: true,
        is_test: true,
        payment_url: "https://pay.paymos.io/i/inv_lume_e2e_1",
        order: { amount: "49.00", currency: "USD", external_id: "lume-order-1" },
        payment: { network: "TRC20", currency: "USDT", chain_id: 728126428, expected: "49.00" },
      },
    });
    const sigHeader = buildPaymosWebhookSignatureHeader({
      secret: SYNTH_WHSEC,
      timestamp: fixedNow,
      rawBody: payload,
    });

    const postRes = await fetch(`http://127.0.0.1:${port}/webhooks/paymos`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json; charset=utf-8",
        "X-Webhook-Signature": sigHeader,
      },
      body: payload,
    });
    assertEqual(postRes.status, 200);
    const bodyJson = await postRes.json();
    assertEqual(bodyJson.received, true);
    assertEqual(bodyJson.applied, true);
    assertEqual(settledInvoices.length, 1);
    assertEqual(settledInvoices.at(0)?.invoice_id, "inv_lume_e2e_1");

    // 4. Duplicate replay -> 409 Conflict
    const replayRes = await fetch(`http://127.0.0.1:${port}/webhooks/paymos`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json; charset=utf-8",
        "X-Webhook-Signature": sigHeader,
      },
      body: payload,
    });
    assertEqual(replayRes.status, 409);
    await replayRes.body?.cancel();
  } finally {
    ac.abort();
    await server.finished;
  }
});

Deno.test("lume HTML regressions [H-1/H-3/M-6/L-1]: O(N) tag scanner, uppercase markers, self-closing unquoted attr, fail-closed malformed tags, blank className", () => {
  // [H-1] Quadratic O(N^2) CPU DoS regressions MUST complete in < 50ms
  const t0 = performance.now();
  assertThrows(
    () => expandPaymosCheckoutMarkup("<paymos-checkout ".repeat(10_000)),
    RangeError,
  );
  const dtPaymos = performance.now() - t0;
  assertOk(dtPaymos < 50, `<paymos-checkout repeat took ${dtPaymos.toFixed(1)}ms`);

  for (
    const adversarial of [
      "<a ".repeat(20_000) + "paymos-checkout",
      "<a x='".repeat(20_000) + "paymos-checkout",
      "</a ".repeat(20_000) + "paymos-checkout",
      "<!--".repeat(20_000) + "paymos-checkout",
    ]
  ) {
    const start = performance.now();
    const res = expandPaymosCheckoutMarkup(adversarial);
    const ms = performance.now() - start;
    assertEqual(res, adversarial);
    assertOk(ms < 100, `Adversarial HTML scan took ${ms.toFixed(1)}ms`);
  }

  // [H-3] Case-insensitive fast-path catches uppercase <PAYMOS-CHECKOUT> and DATA-PAYMOS-CHECKOUT
  assertThrows(
    () =>
      expandPaymosCheckoutMarkup(
        '<PAYMOS-CHECKOUT url="javascript:alert(1)"></PAYMOS-CHECKOUT>',
      ),
    RangeError,
  );
  const upperExpanded = expandPaymosCheckoutMarkup(
    '<PAYMOS-CHECKOUT URL="https://checkout.paymos.io/invoice/inv_up_1"></PAYMOS-CHECKOUT>',
  );
  assertOk(upperExpanded.includes('href="https://checkout.paymos.io/invoice/inv_up_1"'));

  const upperDataExpanded = expandPaymosCheckoutMarkup(
    '<DIV DATA-PAYMOS-CHECKOUT DATA-PAYMOS-URL="https://pay.paymos.io/i/inv_up_2"></DIV>',
  );
  assertOk(upperDataExpanded.includes('href="https://pay.paymos.io/i/inv_up_2"'));

  // [M-6] Unquoted self-closing attribute stops before `/>`
  const unquotedSelfClosing = expandPaymosCheckoutMarkup(
    "<paymos-checkout url=https://checkout.paymos.io/invoice/inv_sc_1/>",
  );
  assertOk(unquotedSelfClosing.includes('href="https://checkout.paymos.io/invoice/inv_sc_1"'));
  assertOk(unquotedSelfClosing.includes('data-paymos-invoice-id="inv_sc_1"'));

  // [M-6] Malformed / unclosed / unclosed-quote Paymos markers fail closed with RangeError
  for (
    const malformed of [
      '<paymos-checkout url="https://checkout.paymos.io/invoice/inv_1"',
      '<paymos-checkout url="https://checkout.paymos.io/invoice/inv_1" label="unclosed>',
      '<div data-paymos-checkout data-paymos-url="https://checkout.paymos.io/invoice/inv_1"',
      '<div data-paymos-checkout data-paymos-url="https://checkout.paymos.io/invoice/inv_1" title="unclosed>',
      "<paymos-checkout <p>hi</p>",
    ]
  ) {
    assertThrows(
      () => expandPaymosCheckoutMarkup(malformed),
      RangeError,
      `Malformed marker should fail closed: ${malformed}`,
    );
  }

  // [L-1] Empty vs blank className behave identically with zero trailing space
  const emptyCls = paymosCheckoutButton({
    url: "https://checkout.paymos.io/invoice/inv_cls_1",
    className: "",
  });
  const blankCls = paymosCheckoutButton({
    url: "https://checkout.paymos.io/invoice/inv_cls_1",
    className: "   ",
  });
  assertEqual(emptyCls, blankCls);
  assertOk(emptyCls.includes('class="paymos-checkout"'));
  assertOk(!emptyCls.includes('class="paymos-checkout "'));
  assertThrows(
    () =>
      paymosCheckoutButton({
        url: "https://checkout.paymos.io/invoice/inv_cls_1",
        className: "a".repeat(201),
      }),
    RangeError,
  );
  assertThrows(
    () =>
      paymosCheckoutButton({
        url: "https://checkout.paymos.io/invoice/inv_cls_1",
        className: "bad<class>",
      }),
    RangeError,
  );
});

Deno.test("lume Secret Leak Guard regressions [H-2]: HTML comments, HTML entities, combined obfuscation, and invalid-UTF-8 Uint8Array", async () => {
  const obfuscatedCases = [
    `<p>${"sk_"}<!-- c -->${"live_SECRET99"}</p>`,
    `<p>${"wh"}<!-- x -->${"sec_SECRET99"}</p>`,
    `<p>&#115;${"k_live_SECRET99"}</p>`,
    `<p>${"sk"}&#x5f;${"live_SECRET99"}</p>`,
    `<p>&#115${"k_live_SECRET99"}</p>`,
    `<p>&#115;<!-- c -->${"k"}&#x5f;${"live_SECRET99"}</p>`,
    `<pre>${["Authorization", "Basic &quot;SECRET99&quot;"].join(": ")}</pre>`,
    `<pre>${["Authorization", "Bearer&#x20;SECRET99"].join("&colon; ")}</pre>`,
  ];

  // Strict default mode: every obfuscated variant MUST throw PaymosSecretLeakError
  for (const sample of obfuscatedCases) {
    const err = assertThrows(
      () => guardHtmlSecrets(sample, { failOnSecretLeak: true, pagePath: "/obf.html" }),
      PaymosSecretLeakError,
      `Must catch obfuscated leak: ${sample}`,
    );
    assertOk(!err.message.includes("SECRET99"), "Error message must never echo secret");
  }

  // Scrub mode: every obfuscated variant MUST scrub SECRET99 completely
  for (const sample of obfuscatedCases) {
    const scrubbed = guardHtmlSecrets(sample, { failOnSecretLeak: false, scrubSecrets: true });
    assertOk(!scrubbed.includes("SECRET99"), `Scrubbed output still leaked secret: ${scrubbed}`);
    assertOk(scrubbed.includes("[REDACTED]"), `Scrubbed output missing [REDACTED]: ${scrubbed}`);
  }

  // Invalid UTF-8 Uint8Array prefix MUST NOT bypass processSinglePage / guardHtmlSecrets
  const payloadText = `<p>${["sk", "live", "SECRET99"].join("_")}</p>`;
  const payloadBytes = new TextEncoder().encode(payloadText);
  const invalidUtf8 = new Uint8Array(2 + payloadBytes.length);
  invalidUtf8[0] = 0xff;
  invalidUtf8[1] = 0xfe;
  invalidUtf8.set(payloadBytes, 2);

  const mockStrict = createMockLumeSite();
  paymos()(mockStrict.site);
  const badPageStrict: LumePageLike = { outputPath: "/bad-utf8.html", content: invalidUtf8 };
  assertThrows(
    () => mockStrict.processors.at(0)?.fn([badPageStrict]),
    PaymosSecretLeakError,
  );

  const mockScrub = createMockLumeSite();
  paymos({ failOnSecretLeak: false, scrubSecrets: true })(mockScrub.site);
  const badPageScrub: LumePageLike = {
    outputPath: "/bad-utf8-scrub.html",
    content: new Uint8Array(invalidUtf8),
  };
  await mockScrub.processors.at(0)?.fn([badPageScrub]);
  const decodedScrubbed = new TextDecoder().decode(badPageScrub.content as Uint8Array);
  assertOk(!decodedScrubbed.includes("SECRET99"));
  assertOk(decodedScrubbed.includes("[REDACTED]"));
});
