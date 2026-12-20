import {
  createPaymosClient,
  isCanonicalLoopbackIp,
  isPrivateOrDisallowedIp,
  normalizePaymentChannelDepositRecord,
  normalizePaymentChannelRecord,
  normalizePaymosPaymentInfo,
  normalizeRefundRecord,
  normalizeWithdrawalRecord,
  PaymosHttpError,
  PaymosStateError,
  resolveAndPinHost,
  sanitizePaymosInvoiceState,
  validateCreateInvoiceInput,
} from "../src/server.ts";
import { assertEqual, assertOk, assertRejects, assertThrows } from "./_assert.ts";

const SYNTH_PK_LIVE = ["pk", "live", "0123456789abcdef0123456789abcdef"].join("_");
const SYNTH_SK_LIVE = ["sk", "live", "0123456789abcdef0123456789abcdef"].join("_");
const SYNTH_RK_LIVE = ["rk", "live", "0123456789abcdef0123456789abcdef"].join("_");
const SYNTH_PK_TEST = ["pk", "test", "0123456789abcdef0123456789abcdef"].join("_");
const SYNTH_SK_TEST = ["sk", "test", "0123456789abcdef0123456789abcdef"].join("_");
const SYNTH_RK_TEST = ["rk", "test", "0123456789abcdef0123456789abcdef"].join("_");

Deno.test("ssrf: IPv4 denylist, allowlist-first IPv6 2000::/3 minus 9 special subranges, % zones, and bracketed IPv4", async () => {
  // Public IPs allowed
  assertEqual(isPrivateOrDisallowedIp("1.1.1.1"), false);
  assertEqual(isPrivateOrDisallowedIp("8.8.8.8"), false);
  assertEqual(isPrivateOrDisallowedIp("2606:4700:4700::1111"), false);
  assertEqual(isPrivateOrDisallowedIp("[2606:4700:4700::1111]"), false);

  // Disallowed IPv4 ranges
  for (
    const ip of [
      "0.0.0.1",
      "10.0.0.1",
      "100.64.0.1",
      "127.0.0.1",
      "169.254.169.254",
      "172.16.0.1",
      "192.0.0.1",
      "192.0.2.1",
      "192.88.99.1", // 6to4 relay anycast
      "192.168.1.1",
      "198.18.0.1",
      "198.51.100.1",
      "203.0.113.1",
      "224.0.0.1",
      "240.0.0.1",
      "255.255.255.255",
      "[1.1.1.1]", // bracketed IPv4 MUST be blocked!
      "[127.0.0.1]", // bracketed loopback IPv4 MUST be blocked!
    ]
  ) {
    assertEqual(isPrivateOrDisallowedIp(ip), true, `Expected IPv4/bracketed ${ip} to be blocked`);
  }

  // Disallowed IPv6: outside 2000::/3 AND all 9 special subranges inside 2000::/3 AND % zone IDs
  for (
    const ip6 of [
      "::",
      "::1",
      "::ffff:127.0.0.1",
      "::ffff:1.1.1.1",
      "64:ff9b::1",
      "100::1",
      "fc00::1",
      "fd12:3456::1",
      "fe80::1",
      "fec0::1",
      "ff02::1",
      "1000::1",
      "4000::1",
      // 9 special subranges inside 2000::/3:
      "2001::1", // Teredo
      "2001:2::1", // Benchmarking
      "2001:3::1", // AMT
      "2001:10::1", // ORCHID
      "2001:20::1", // ORCHIDv2
      "2001:30::1", // DRIP
      "2001:db8::1", // Documentation RFC 3849
      "2002::1", // 6to4
      "3fff::1", // Documentation RFC 9637
      // % zone identifiers:
      "fe80::1%eth0",
      "2606:4700::1%eth0",
      "[2606:4700::1%25eth0]",
    ]
  ) {
    assertEqual(isPrivateOrDisallowedIp(ip6), true, `Expected IPv6 ${ip6} to be blocked`);
  }

  // Canonical loopback check rejects bracketed IPv4 and % zone IDs
  assertEqual(isCanonicalLoopbackIp("127.0.0.1"), true);
  assertEqual(isCanonicalLoopbackIp("::1"), true);
  assertEqual(isCanonicalLoopbackIp("[::1]"), true);
  assertEqual(isCanonicalLoopbackIp("[127.0.0.1]"), false);
  assertEqual(isCanonicalLoopbackIp("::1%lo"), false);

  // DNS-pinning rejects mixed public + private DNS responses
  await assertRejects(
    () =>
      resolveAndPinHost("api.paymos.io", {
        allowLoopbackHttp: false,
        resolveAll: () =>
          Promise.resolve([
            { address: "1.1.1.1", family: 4 },
            { address: "169.254.169.254", family: 4 },
          ]),
      }),
    /SSRF guard/i,
  );

  // PaymosClient surfaces 502 ssrf_blocked when DNS resolves to private IP
  const ssrfClient = createPaymosClient({
    apiKey: SYNTH_PK_LIVE,
    apiSecret: SYNTH_SK_LIVE,
    resolveDns: () => Promise.resolve([{ address: "192.88.99.1", family: 4 }]),
    fetch: () => Promise.resolve(new Response("{}", { status: 200 })),
  });
  const err = await assertRejects(() => ssrfClient.getTime(), PaymosHttpError);
  assertEqual((err as PaymosHttpError).status, 502);
  assertEqual((err as PaymosHttpError).code, "ssrf_blocked");
});

Deno.test("transport: blocks 3xx redirects, enforces Slowloris wall-clock timeout, response cap, and retry policy", async () => {
  let getAttempts = 0;
  let post500Attempts = 0;
  let post429Attempts = 0;
  let slowTimer: ReturnType<typeof setTimeout> | undefined;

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
    (req) => {
      const url = new URL(req.url);
      if (url.pathname === "/v1/time") {
        return new Response(null, { status: 302, headers: { Location: "https://evil.example" } });
      }
      if (url.pathname === "/v1/invoices/inv_slow") {
        const body = new ReadableStream({
          start(controller) {
            controller.enqueue(new TextEncoder().encode('{"invoice_id":'));
            slowTimer = setTimeout(() => {
              try {
                controller.enqueue(new TextEncoder().encode('"inv_slow"}'));
                controller.close();
              } catch {
                // Stream already cancelled by client timeout
              }
            }, 400);
          },
          cancel() {
            if (slowTimer !== undefined) {
              clearTimeout(slowTimer);
              slowTimer = undefined;
            }
          },
        });
        return new Response(body, {
          status: 200,
          headers: { "Content-Type": "application/json" },
        });
      }
      if (url.pathname === "/v1/invoices/inv_big") {
        return new Response("x".repeat(4096), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        });
      }
      if (url.pathname === "/v1/invoices/inv_retry_get") {
        getAttempts += 1;
        if (getAttempts === 1) {
          return new Response("{}", { status: 500 });
        }
        return new Response(
          JSON.stringify({
            invoice_id: "inv_retry_get",
            status: "paid",
            is_final: true,
            is_test: false,
          }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        );
      }
      if (url.pathname === "/v1/invoices/inv_post500/cancel") {
        post500Attempts += 1;
        return new Response("{}", { status: 500 });
      }
      if (url.pathname === "/v1/invoices/inv_post429/cancel") {
        post429Attempts += 1;
        if (post429Attempts === 1) {
          return new Response("{}", { status: 429, headers: { "Retry-After": "0" } });
        }
        return new Response(
          JSON.stringify({
            invoice_id: "inv_post429",
            status: "cancelled",
            is_final: true,
            is_test: false,
          }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        );
      }
      return new Response("{}", { status: 404 });
    },
  );

  try {
    const client = createPaymosClient({
      apiKey: SYNTH_PK_LIVE,
      apiSecret: SYNTH_SK_LIVE,
      baseUrl: `http://127.0.0.1:${port}`,
      allowLoopbackHttp: true,
      timeoutMs: 120,
      maxResponseBytes: 1024,
      maxRetries: 2,
      baseDelayMs: 5,
    });

    // 3xx redirect blocked
    const redirErr = await assertRejects(() => client.getTime(), PaymosHttpError);
    assertEqual((redirErr as PaymosHttpError).code, "upstream_redirect_forbidden");

    // Slowloris streaming response body exceeds 120ms deadline -> upstream_timeout
    const slowErr = await assertRejects(() => client.getInvoice("inv_slow"), PaymosHttpError);
    assertEqual((slowErr as PaymosHttpError).code, "upstream_timeout");

    // Response size cap (> 1024 bytes) -> response_too_large
    const bigErr = await assertRejects(() => client.getInvoice("inv_big"), PaymosHttpError);
    assertEqual((bigErr as PaymosHttpError).code, "response_too_large");

    // GET retries 500 -> succeeds on attempt 2
    const retried = await client.getInvoice("inv_retry_get");
    assertEqual(retried.status, "paid");
    assertEqual(getAttempts, 2);

    // POST does NOT retry 500
    await assertRejects(
      () => client.cancelInvoice("inv_post500", "duplicate"),
      PaymosHttpError,
    );
    assertEqual(post500Attempts, 1);

    // POST retries 429 ONLY
    const cancelled = await client.cancelInvoice("inv_post429", "customer request");
    assertEqual(cancelled.status, "cancelled");
    assertEqual(post429Attempts, 2);
  } finally {
    if (slowTimer !== undefined) clearTimeout(slowTimer);
    ac.abort();
    await server.finished;
  }
});

Deno.test("wire canon: full Merchant API v1 endpoints, query bounds, confirmed_from cursor binding, and sandbox simulators", async () => {
  const seenRequests: { method: string; path: string; search: string; auth: string | null }[] = [];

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
    async (req) => {
      const url = new URL(req.url);
      seenRequests.push({
        method: req.method,
        path: url.pathname,
        search: url.search,
        auth: req.headers.get("authorization"),
      });
      await req.text();

      if (url.pathname === "/v1/time") {
        return Response.json({ server_time: 1_750_000_000 });
      }
      if (url.pathname === "/v1/balances") {
        return Response.json([
          { currency: "USDT", available: "120.50", pending: "0.00" },
          { currency: "XAUT", available: "0.250000" },
        ]);
      }
      if (url.pathname === "/v1/invoices" && req.method === "POST") {
        return Response.json({
          invoice_id: "inv_wire_1",
          project_id: "prj_wire_1",
          status: "awaiting_client",
          is_final: false,
          is_test: true,
          payment_url: "https://pay.paymos.io/i/inv_wire_1",
          order: {
            external_id: "WGT_.abc123",
            client_id: "wgt_client_1",
            amount: "49.00",
            currency: "USD",
          },
          created_at: 1_750_000_000,
          updated_at: 1_750_000_000,
        });
      }
      if (url.pathname === "/v1/invoices/inv_wire_1/confirm-payment") {
        return Response.json({
          invoice_id: "inv_wire_1",
          status: "awaiting_payment",
          is_final: false,
          is_test: true,
          payment: { network: "TRC20", currency: "USDT", chain_id: 728126428, expected: "49.00" },
        });
      }
      if (url.pathname === "/v1/withdrawals" && req.method === "POST") {
        return Response.json({
          withdrawal_id: "wdr_wire_1",
          external_order_id: "wgt_wd_1",
          status: "created",
          is_final: false,
          is_test: true,
          amount: "25.00",
          currency: "USDT",
          network: "TRC20",
          destination_address: "TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t",
          created_at: 1_750_000_000,
        });
      }
      if (url.pathname === "/v1/refunds" && req.method === "POST") {
        return Response.json({
          withdrawal_id: "wdr_ref_1",
          invoice_id: "inv_wire_1",
          mode: "full",
          amount: "49.00",
          currency: "USDT",
          network: "TRC20",
          status: "created",
          is_final: false,
          first_sender: "TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t",
          created_at: 1_750_000_000,
          type: "refund",
          project_id: "prj_wire_1",
          is_test: true,
          external_order_id: "wgt_ref_1",
        });
      }
      if (url.pathname === "/v1/payment-channels" && req.method === "POST") {
        return Response.json({
          id: "ch_wire_1",
          project_id: "prj_wire_1",
          external_id: "wgt_user_1",
          status: "provisioning",
          is_accepting_payments: false,
          is_fully_provisioned: false,
          is_test: true,
          applied_fee_percent: 1,
          customer_fee_percent: 0,
          networks: [{ network: "TRC20", tokens: [{ symbol: "USDT" }] }],
          created_at: 1_750_000_000,
          updated_at: 1_750_000_000,
        });
      }
      if (url.pathname === "/v1/payment-channel-deposits") {
        const cur = url.searchParams.get("cursor");
        return Response.json({
          items: [
            {
              id: cur ? "pcd_page2" : "pcd_page1",
              status: "confirmed",
              is_final: true,
              is_test: true,
              currency: "USDT",
              network: "TRC20",
              chain_id: 728126428,
              gross: "10.00",
            },
          ],
          next_cursor: cur ? "cur_page_3" : "cur_page_2",
          blocked: { deposit_id: "pcd_hold_1", reason: "confirming" },
        });
      }
      if (url.pathname === "/v1/sandbox/invoices/inv_wire_1/simulate-payment") {
        return Response.json({
          invoice_id: "inv_wire_1",
          status: "paid",
          is_final: true,
          is_test: true,
        });
      }
      if (url.pathname === "/v1/sandbox/withdrawals/wdr_wire_1/simulate-completion") {
        return Response.json({
          withdrawal_id: "wdr_wire_1",
          external_order_id: "wgt_wd_1",
          status: "completed",
          is_final: true,
          is_test: true,
          amount: "25.00",
          currency: "USDT",
          network: "TRC20",
          destination_address: "TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t",
          created_at: 1_750_000_000,
        });
      }
      if (url.pathname === "/v1/sandbox/refunds/wdr_ref_1/simulate") {
        return Response.json({
          withdrawal_id: "wdr_ref_1",
          invoice_id: "inv_wire_1",
          mode: "full",
          amount: "49.00",
          currency: "USDT",
          network: "TRC20",
          status: "completed",
          is_final: true,
          first_sender: "TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t",
          created_at: 1_750_000_000,
          type: "refund",
          project_id: "prj_wire_1",
          is_test: true,
        });
      }
      if (url.pathname === "/v1/sandbox/payment-channels/ch_wire_1/simulate-deposit") {
        return Response.json({
          id: "pcd_sim_1",
          status: "confirmed",
          is_final: true,
          is_test: true,
          currency: "USDT",
          network: "TRC20",
          chain_id: 728126428,
          gross: "15.00",
        });
      }
      return Response.json({ items: [], next_cursor: null });
    },
  );

  try {
    const client = createPaymosClient({
      payment: { apiKey: SYNTH_PK_TEST, apiSecret: SYNTH_SK_TEST },
      payout: { apiKey: SYNTH_RK_TEST, apiSecret: SYNTH_SK_TEST },
      defaultProjectId: "prj_wire_1",
      baseUrl: `http://127.0.0.1:${port}`,
      allowLoopbackHttp: true,
    });

    // Unsigned GET /v1/time
    const t = await client.getTime();
    assertEqual(t.server_time, 1_750_000_000);
    assertEqual(seenRequests.at(0)?.auth, null);

    // GET /v1/balances (rk_* top-level array)
    const balances = await client.getBalances();
    assertEqual(balances.length, 2);
    assertEqual(balances.at(1)?.currency, "XAUT");

    // POST /v1/invoices with WGT_.abc123, WGT_!abc123, order-wgt_123, wgt_client_1, multiline description, unit_amount "0.00" + 18dp
    for (const validExt of ["WGT_.abc123", "WGT_!abc123", "order-wgt_123"]) {
      const checked = validateCreateInvoiceInput({
        project_id: "prj_wire_1",
        amount: "49.00",
        currency: "USD",
        external_order_id: validExt,
        client_id: "wgt_client_1",
        customer_fee_percent: 50,
        products: [
          {
            title: "Plan A",
            description: "Line 1\nLine 2\r\nLine 3",
            quantity: 2_147_483_647,
            unit_amount: "0.000000000000000001",
          },
          {
            title: "Free bonus",
            description: "   ",
            quantity: 1,
            unit_amount: "0",
          },
        ],
      });
      assertEqual(checked.external_order_id, validExt);
      assertEqual(checked.client_id, "wgt_client_1");
    }

    // Lowercase ^wgt_ banned on invoice external_order_id; smuggled secret blocked on both
    assertThrows(
      () =>
        validateCreateInvoiceInput({
          project_id: "prj_wire_1",
          amount: "10.00",
          currency: "USD",
          external_order_id: "wgt_123",
        }),
      RangeError,
    );
    assertThrows(
      () =>
        validateCreateInvoiceInput({
          project_id: "prj_wire_1",
          amount: "10.00",
          currency: "USD",
          external_order_id: "wgt_foo%20sk_live_SECRET99",
        }),
      PaymosStateError,
    );
    assertThrows(
      () =>
        validateCreateInvoiceInput({
          project_id: "prj_wire_1",
          amount: "10.00",
          currency: "USD",
          external_order_id: "ord_1",
          network: "TRC20",
        }),
      RangeError,
    );

    const inv = await client.createInvoice({
      amount: "49.00",
      currency: "USD",
      external_order_id: "WGT_.abc123",
      client_id: "wgt_client_1",
    });
    assertEqual(inv.invoice_id, "inv_wire_1");

    // confirm-payment
    const confirmed = await client.confirmInvoicePayment("inv_wire_1", {
      currency: "USDT",
      network: "TRC20",
    });
    assertEqual(confirmed.status, "awaiting_payment");

    // withdrawals (5 fields, no project_id, TRON Base58Check)
    const wd = await client.createWithdrawal({
      destination_address: "TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t",
      network: "TRC20",
      currency: "USDT",
      amount: "25.00",
      external_order_id: "wgt_wd_1",
    });
    assertEqual(wd.withdrawal_id, "wdr_wire_1");

    // refunds
    const ref = await client.createRefund({
      invoice_id: "inv_wire_1",
      mode: "full",
      external_order_id: "wgt_ref_1",
    });
    assertEqual(ref.withdrawal_id, "wdr_ref_1");

    // payment channels
    const ch = await client.createPaymentChannel({ external_id: "wgt_user_1" });
    assertEqual(ch.status, "provisioning");

    // payment-channel-deposits confirmed_from auto-re-sent page 2+ and mismatch rejected
    const p1 = await client.listPaymentChannelDeposits({
      confirmed_from: 1_750_000_000,
      limit: 10,
    });
    assertEqual(p1.next_cursor, "cur_page_2");
    assertEqual(p1.blocked?.deposit_id, "pcd_hold_1");
    const p2 = await client.listPaymentChannelDeposits({ cursor: p1.next_cursor });
    assertEqual(p2.confirmed_from, 1_750_000_000);
    const page2Req = seenRequests.at(-1);
    assertOk(page2Req?.search.includes("confirmed_from=1750000000"));
    await assertRejects(
      () =>
        client.listPaymentChannelDeposits({
          cursor: p1.next_cursor,
          confirmed_from: 1_750_000_999,
        }),
      RangeError,
    );

    // Closed query params & bounds
    await assertRejects(
      () => client.listInvoices({ client_id: "c1" } as Record<string, unknown>),
      RangeError,
    );
    await assertRejects(
      () => client.listWithdrawals({ currency: "USDT" } as Record<string, unknown>),
      RangeError,
    );
    await assertRejects(
      () => client.listInvoices({ status: ["paid", "paid"] }),
      RangeError,
    );
    await assertRejects(
      () => client.listInvoices({ created_from: 100, created_to: 100 }),
      RangeError,
    );
    await assertRejects(
      () =>
        client.listRefunds({
          created_from: "2026-01-02T00:00:00Z",
          created_to: "2026-01-01T00:00:00Z",
        }),
      RangeError,
    );

    // Sandbox simulators
    const simInv = await client.simulateSandboxInvoicePayment("inv_wire_1", { stage: "paid" });
    assertEqual(simInv.status, "paid");
    const simWd = await client.simulateSandboxWithdrawalCompletion("wdr_wire_1");
    assertEqual(simWd.status, "completed");
    const simRef = await client.simulateSandboxRefund("wdr_ref_1", "completed");
    assertEqual(simRef.status, "completed");
    const simDep = await client.simulateSandboxPaymentChannelDeposit("ch_wire_1", {
      currency: "USDT",
      network: "TRC20",
      amount: "15.00",
    });
    assertEqual(simDep.id, "pcd_sim_1");
  } finally {
    ac.abort();
    await server.finished;
  }
});

Deno.test("wire canon: enforces asset-network compatibility across ALL response normalizers", () => {
  // 1. Invoice order normalizer (XAUT on TRC20 and fiat USD + TRC20 rejected)
  assertThrows(() =>
    sanitizePaymosInvoiceState({
      invoice_id: "inv_compat_1",
      status: "awaiting_client",
      is_final: false,
      is_test: false,
      order: { amount: "1.000000", currency: "XAUT", network: "TRC20" },
    })
  );
  assertThrows(() =>
    sanitizePaymosInvoiceState({
      invoice_id: "inv_compat_2",
      status: "awaiting_client",
      is_final: false,
      is_test: false,
      order: { amount: "10.00", currency: "USD", network: "TRC20" },
    })
  );

  // 2. Invoice payment normalizer (XAUT on TRC20, USDC on TRC20 rejected)
  assertThrows(() =>
    normalizePaymosPaymentInfo({ network: "TRC20", currency: "XAUT", chain_id: 728126428 }, false)
  );
  assertThrows(() =>
    normalizePaymosPaymentInfo({ network: "TRC20", currency: "USDC", chain_id: 728126428 }, false)
  );

  // 3. Withdrawal response normalizer (XAUT on TRC20 rejected)
  assertThrows(() =>
    normalizeWithdrawalRecord(
      {
        withdrawal_id: "wdr_bad_1",
        external_order_id: "ord_1",
        status: "created",
        is_final: false,
        is_test: false,
        amount: "1.000000",
        currency: "XAUT",
        network: "TRC20",
        destination_address: "TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t",
        created_at: 1_750_000_000,
      },
      false,
    )
  );

  // 4. Refund response normalizer (DAI on SOL rejected)
  assertThrows(() =>
    normalizeRefundRecord(
      {
        withdrawal_id: "wdr_ref_bad",
        invoice_id: "inv_1",
        mode: "full",
        amount: "10.00",
        currency: "DAI",
        network: "SOL",
        status: "created",
        is_final: false,
        first_sender: "11111111111111111111111111111111",
        created_at: 1_750_000_000,
        type: "refund",
        project_id: "prj_1",
        is_test: false,
      },
      false,
    )
  );

  // 5. Payment channel token normalizer (XAUT on TRC20 rejected)
  assertThrows(() =>
    normalizePaymentChannelRecord(
      {
        id: "ch_bad_1",
        project_id: "prj_1",
        external_id: "u_1",
        status: "active",
        is_accepting_payments: true,
        is_fully_provisioned: true,
        is_test: false,
        applied_fee_percent: 1,
        customer_fee_percent: 0,
        networks: [{ network: "TRC20", status: "active", tokens: [{ symbol: "XAUT" }] }],
        created_at: 1_750_000_000,
        updated_at: 1_750_000_000,
      },
      false,
    )
  );

  // 6. Payment channel deposit normalizer (USDC on TRC20 rejected)
  assertThrows(() =>
    normalizePaymentChannelDepositRecord(
      {
        id: "pcd_bad_1",
        status: "confirmed",
        is_final: true,
        is_test: false,
        currency: "USDC",
        network: "TRC20",
        chain_id: 728126428,
        gross: "10.00",
      },
      false,
    )
  );
});

Deno.test("payout key guard: live rk_live_* blocks sandbox withdrawal simulator and accepts balances", async () => {
  let calledPath = "";
  const client = createPaymosClient({
    apiKey: SYNTH_PK_LIVE,
    apiSecret: SYNTH_SK_LIVE,
    payoutApiKey: SYNTH_RK_LIVE,
    payoutApiSecret: SYNTH_SK_LIVE,
    resolveDns: () => Promise.resolve([{ address: "1.1.1.1", family: 4 }]),
    fetch: (input) => {
      calledPath = new URL(String(input)).pathname;
      return Promise.resolve(
        new Response(
          JSON.stringify([
            { currency: "USDT", available: "100.00", pending: "0.00", total: "100.00" },
          ]),
          { status: 200, headers: { "Content-Type": "application/json" } },
        ),
      );
    },
  });

  await assertRejects(
    () => client.simulateSandboxWithdrawalCompletion("wdr_live_block_1"),
    /Sandbox/i,
  );
  const balances = await client.getBalances();
  assertEqual(calledPath, "/v1/balances");
  assertEqual(balances.length, 1);
  assertEqual(balances.at(0)?.currency, "USDT");
});

Deno.test("wire canon regressions [M-3/M-4/M-5]: provisioning token address, refund is_final, and sandbox deposit stage", async () => {
  // [M-3] normalizePaymentChannelRecord rejects populated rawTok.address when provisioning
  assertThrows(
    () =>
      normalizePaymentChannelRecord(
        {
          id: "ch_prov_tok_addr",
          project_id: "prj_1",
          external_id: "u_1",
          status: "provisioning",
          is_accepting_payments: false,
          is_fully_provisioned: false,
          is_test: false,
          applied_fee_percent: 1,
          customer_fee_percent: 0,
          networks: [
            {
              network: "TRC20",
              tokens: [{ symbol: "USDT", address: "TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t" }],
            },
          ],
          created_at: 1_750_000_000,
          updated_at: 1_750_000_000,
        },
        false,
      ),
    RangeError,
  );

  // [M-4] normalizeRefundRecord requires strict boolean is_final matching terminal status
  const baseRefund = {
    withdrawal_id: "wdr_ref_m4",
    invoice_id: "inv_m4",
    mode: "full",
    amount: "10.00",
    currency: "USDT",
    network: "TRC20",
    first_sender: "TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t",
    created_at: 1_750_000_000,
    type: "refund",
    project_id: "prj_1",
    is_test: false,
  };
  // Missing is_final -> rejected
  assertThrows(
    () => normalizeRefundRecord({ ...baseRefund, status: "created" }, false),
    RangeError,
  );
  // Mismatched is_final (created with true; completed with false) -> rejected
  assertThrows(
    () => normalizeRefundRecord({ ...baseRefund, status: "created", is_final: true }, false),
    RangeError,
  );
  assertThrows(
    () => normalizeRefundRecord({ ...baseRefund, status: "completed", is_final: false }, false),
    RangeError,
  );
  // Non-boolean is_final -> rejected
  assertThrows(
    () => normalizeRefundRecord({ ...baseRefund, status: "completed", is_final: "true" }, false),
    RangeError,
  );
  // Valid non-terminal & terminal refunds pass
  const createdRef = normalizeRefundRecord(
    { ...baseRefund, status: "created", is_final: false },
    false,
  );
  assertEqual(createdRef.is_final, false);
  const completedRef = normalizeRefundRecord(
    { ...baseRefund, status: "completed", is_final: true },
    false,
  );
  assertEqual(completedRef.is_final, true);

  // [M-5] simulateSandboxPaymentChannelDeposit accepts optional stage & rejects invalid stage
  let sentBody: Record<string, unknown> = {};
  const sbxClient = createPaymosClient({
    apiKey: SYNTH_PK_TEST,
    apiSecret: SYNTH_SK_TEST,
    resolveDns: () => Promise.resolve([{ address: "1.1.1.1", family: 4 }]),
    fetch: (_input, init) => {
      sentBody = JSON.parse(String(init?.body ?? "{}")) as Record<string, unknown>;
      return Promise.resolve(
        Response.json({
          id: "pcd_stage_1",
          status: sentBody.stage ?? "confirmed",
          is_final: (sentBody.stage ?? "confirmed") === "confirmed",
          is_test: true,
          currency: "USDT",
          network: "TRC20",
          chain_id: 728126428,
          gross: "15.00",
        }),
      );
    },
  });

  const simReorged = await sbxClient.simulateSandboxPaymentChannelDeposit("ch_stage_1", {
    currency: "USDT",
    network: "TRC20",
    amount: "15.00",
    stage: "reorged",
  });
  assertEqual(sentBody.stage, "reorged");
  assertEqual(simReorged.status, "reorged");

  await assertRejects(
    () =>
      sbxClient.simulateSandboxPaymentChannelDeposit("ch_stage_1", {
        currency: "USDT",
        network: "TRC20",
        amount: "15.00",
        stage: "paid" as unknown as "confirmed",
      }),
    RangeError,
  );
});
