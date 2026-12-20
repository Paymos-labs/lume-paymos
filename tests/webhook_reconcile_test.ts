import {
  buildPaymosWebhookSignatureHeader,
  createPaymosWebhookHandler,
  InMemoryWebhookReplayStore,
  PaymosStateError,
  reconcilePaymosInvoiceEvent,
  reconcilePaymosInvoiceState,
  sanitizePaymosInvoiceState,
  verifyWebhookHttpRequest,
} from "../src/server.ts";
import { assertEqual, assertOk, assertThrows } from "./_assert.ts";

const SYNTH_WHSEC = ["whsec", "reconcile", "audit", "0123456789abcdef"].join("_");
const SYNTH_SECRET_LEAK = ["sk", "live", "SECRET999999"].join("_");

function signBody(body: string, ts: number, secret = SYNTH_WHSEC): string {
  return buildPaymosWebhookSignatureHeader({ secret, timestamp: ts, rawBody: body });
}

Deno.test("webhook framing: live loopback 405 -> 413 -> 415 -> 400 + Connection: close + Slowloris 408 + streaming 413", async () => {
  const fixedNow = 1_750_000_000;
  const handler = createPaymosWebhookHandler({
    environment: "live",
    webhookSecret: SYNTH_WHSEC,
    nowSeconds: () => fixedNow,
    maxBodyBytes: 512,
    bodyReadTimeoutMs: 120,
  });

  // Pure ordering checks: 405 -> 413 -> 415 -> 400
  const r405 = verifyWebhookHttpRequest({
    method: "GET",
    url: "/webhooks/%ZZ",
    headers: { "content-type": "text/plain", "content-length": "9999999" },
    rawBody: "{}",
    secret: SYNTH_WHSEC,
    nowSec: fixedNow,
  });
  assertEqual(r405.ok, false);
  if (!r405.ok) {
    assertEqual(r405.response.status, 405);
    assertEqual(r405.response.headers.Connection, "close");
  }

  const r413 = verifyWebhookHttpRequest({
    method: "POST",
    url: "/webhooks/%ZZ",
    headers: { "content-type": "text/plain", "content-length": "9999999" },
    rawBody: "{}",
    secret: SYNTH_WHSEC,
    nowSec: fixedNow,
  });
  assertEqual(r413.ok, false);
  if (!r413.ok) {
    assertEqual(r413.response.status, 413);
    assertEqual(r413.response.headers.Connection, "close");
  }

  const r415 = verifyWebhookHttpRequest({
    method: "POST",
    url: "/webhooks/%ZZ",
    headers: { "content-type": "text/plain" },
    rawBody: "{}",
    secret: SYNTH_WHSEC,
    nowSec: fixedNow,
  });
  assertEqual(r415.ok, false);
  if (!r415.ok) {
    assertEqual(r415.response.status, 415);
    assertEqual(r415.response.headers.Connection, "close");
  }

  for (
    const badUrl of [
      "/webhooks/%ZZ",
      "/webhooks/paymos?x=%00",
      "/webhooks/paymos?x=%1f",
      "/webhooks/paymos?x=%7F",
    ]
  ) {
    const r400 = verifyWebhookHttpRequest({
      method: "POST",
      url: badUrl,
      headers: { "content-type": "application/json" },
      rawBody: "{}",
      secret: SYNTH_WHSEC,
      nowSec: fixedNow,
    });
    assertEqual(r400.ok, false);
    if (!r400.ok) {
      assertEqual(r400.response.status, 400, `Expected 400 for ${badUrl}`);
      assertEqual(r400.response.headers.Connection, "close");
    }
  }

  // Live loopback Deno.serve streaming 413 & Slowloris 408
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
    (req) => handler.fetch(req),
  );

  try {
    // Streaming oversized body (> 512 bytes) -> 413 + Connection: close
    const oversizedStream = new ReadableStream({
      start(controller) {
        controller.enqueue(new TextEncoder().encode("a".repeat(300)));
        controller.enqueue(new TextEncoder().encode("b".repeat(300)));
        controller.close();
      },
    });
    const stream413 = await fetch(`http://127.0.0.1:${port}/webhooks/paymos`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: oversizedStream,
    });
    assertEqual(stream413.status, 413);
    assertEqual(stream413.headers.get("connection"), "close");
    await stream413.body?.cancel();

    // Slowloris body timeout -> 408 + Connection: close
    const slowStream = new ReadableStream({
      start(controller) {
        controller.enqueue(new TextEncoder().encode('{"event_id":'));
        slowTimer = setTimeout(() => {
          try {
            controller.enqueue(new TextEncoder().encode('"slow"}'));
            controller.close();
          } catch {
            // Cancelled on server timeout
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
    const slow408 = await fetch(`http://127.0.0.1:${port}/webhooks/paymos`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: slowStream,
    });
    assertEqual(slow408.status, 408);
    assertEqual(slow408.headers.get("connection"), "close");
    await slow408.body?.cancel();
  } finally {
    if (slowTimer !== undefined) clearTimeout(slowTimer);
    ac.abort();
    await server.finished;
  }
});

Deno.test("webhook security: 403 before replay store, 1-to-1 status/is_final across all 3 families, and scrubbed 503 on throwing hooks", async () => {
  const fixedNow = 1_750_000_000;
  const replayStore = new InMemoryWebhookReplayStore();

  const handler = createPaymosWebhookHandler({
    environment: "live",
    webhookSecret: SYNTH_WHSEC,
    nowSec: () => fixedNow,
    replayStore,
  });

  // 403 environment mismatch checked BEFORE replay store
  const sandboxPayload = JSON.stringify({
    event_id: "evt_env_403",
    event_type: "invoice.paid",
    version: 1,
    occurred_at: fixedNow,
    data: { invoice_id: "inv_env_1", status: "paid", is_final: true, is_test: true },
  });
  const res403 = await handler.handleRequest({
    method: "POST",
    url: "/webhooks/paymos",
    headers: {
      "content-type": "application/json",
      "x-webhook-signature": signBody(sandboxPayload, fixedNow),
    },
    body: sandboxPayload,
  });
  assertEqual(res403.status, 403);
  assertEqual(replayStore.size, 0);

  // withdrawal.processing accepts pending_review|signed|cancelling and REJECTS "processing"
  for (const okStatus of ["pending_review", "signed", "cancelling"]) {
    const p = JSON.stringify({
      event_id: `evt_wd_ok_${okStatus}`,
      event_type: "withdrawal.processing",
      version: 1,
      occurred_at: fixedNow,
      data: {
        withdrawal_id: "wdr_1",
        status: okStatus,
        is_final: false,
        is_test: false,
        currency: "USDT",
        network: "TRC20",
      },
    });
    const r = await handler.handleRequest({
      method: "POST",
      url: "/webhooks/paymos",
      headers: { "content-type": "application/json", "x-webhook-signature": signBody(p, fixedNow) },
      body: p,
    });
    assertEqual(r.status, 200, `withdrawal.processing should accept ${okStatus}`);
  }

  const badWdProcessing = JSON.stringify({
    event_id: "evt_wd_bad_proc",
    event_type: "withdrawal.processing",
    version: 1,
    occurred_at: fixedNow,
    data: { withdrawal_id: "wdr_1", status: "processing", is_final: false, is_test: false },
  });
  const rBadProc = await handler.handleRequest({
    method: "POST",
    url: "/webhooks/paymos",
    headers: {
      "content-type": "application/json",
      "x-webhook-signature": signBody(badWdProcessing, fixedNow),
    },
    body: badWdProcessing,
  });
  assertEqual(rBadProc.status, 400);

  // withdrawal.completion_rewound -> signed (is_final: false)
  const rewoundBad = JSON.stringify({
    event_id: "evt_wd_rew_bad",
    event_type: "withdrawal.completion_rewound",
    version: 1,
    occurred_at: fixedNow,
    data: { withdrawal_id: "wdr_1", status: "completed", is_final: true, is_test: false },
  });
  const rRewBad = await handler.handleRequest({
    method: "POST",
    url: "/webhooks/paymos",
    headers: {
      "content-type": "application/json",
      "x-webhook-signature": signBody(rewoundBad, fixedNow),
    },
    body: rewoundBad,
  });
  assertEqual(rRewBad.status, 400);

  const rewoundOk = JSON.stringify({
    event_id: "evt_wd_rew_ok",
    event_type: "withdrawal.completion_rewound",
    version: 1,
    occurred_at: fixedNow,
    data: { withdrawal_id: "wdr_1", status: "signed", is_final: false, is_test: false },
  });
  const rRewOk = await handler.handleRequest({
    method: "POST",
    url: "/webhooks/paymos",
    headers: {
      "content-type": "application/json",
      "x-webhook-signature": signBody(rewoundOk, fixedNow),
    },
    body: rewoundOk,
  });
  assertEqual(rRewOk.status, 200);

  // Throwing user hook (including ValidationError/PaymosStateError with secret in message) -> scrubbed 503 + Retry-After: 5
  class ValidationError extends Error {
    constructor(msg: string) {
      super(msg);
      this.name = "ValidationError";
    }
  }
  const throwingHooks = [
    () => {
      throw new ValidationError(`DB failed using ${SYNTH_SECRET_LEAK}`);
    },
    () => {
      throw new PaymosStateError(`State failure leaking ${SYNTH_SECRET_LEAK}`);
    },
  ];

  for (let i = 0; i < throwingHooks.length; i += 1) {
    const h = createPaymosWebhookHandler({
      environment: "live",
      webhookSecret: SYNTH_WHSEC,
      nowSeconds: () => fixedNow,
      onInvoiceSettled: throwingHooks[i]!,
    });
    const p = JSON.stringify({
      event_id: `evt_throw_${i}`,
      event_type: "invoice.paid",
      version: 1,
      occurred_at: fixedNow,
      data: { invoice_id: `inv_throw_${i}`, status: "paid", is_final: true, is_test: false },
    });
    const out = await h.handleRequest({
      method: "POST",
      url: "/webhooks/paymos",
      headers: { "content-type": "application/json", "x-webhook-signature": signBody(p, fixedNow) },
      body: p,
    });
    assertEqual(out.status, 503);
    assertEqual(out.headers["Retry-After"], "5");
    assertOk(!out.body.includes(SYNTH_SECRET_LEAK), "503 response leaked hook secret");
    assertOk(!out.body.includes("DB failed"), "503 response leaked internal error message");
  }
});

Deno.test("reconciler: immutable order (non-terminal & terminal blocking JPY -> USDT), reorg rewind, stale hook suppression, and invoice.paid_late", async () => {
  const t0 = 1_750_000_000;

  // Non-terminal JPY order
  const openJpy = sanitizePaymosInvoiceState({
    invoice_id: "inv_jpy_1",
    status: "awaiting_payment",
    is_final: false,
    is_test: false,
    expires_at: t0 + 900,
    updated_at: t0 + 10,
    last_occurred_at: t0 + 10,
    order: { amount: "1000", currency: "JPY", external_id: "wgt_order_jpy_1" },
  });

  // Legitimate crypto payment update WITHOUT mutating order succeeds and preserves JPY order
  const confirming = reconcilePaymosInvoiceEvent(openJpy, {
    event_id: "evt_jpy_conf",
    event_type: "invoice.confirming",
    occurred_at: t0 + 20,
    data: {
      invoice_id: "inv_jpy_1",
      status: "confirming",
      is_final: false,
      is_test: false,
      payment: { network: "TRC20", currency: "USDT", chain_id: 728126428, expected: "6.50" },
    },
  });
  assertEqual(confirming.applied, true);
  assertEqual(confirming.invoice.currency, "JPY");
  assertEqual(confirming.invoice.amount, "1000");
  assertEqual(confirming.invoice.payment?.currency, "USDT");

  // Mutating order currency JPY -> USDT on NON-TERMINAL invoice MUST fail!
  assertThrows(
    () =>
      reconcilePaymosInvoiceEvent(confirming.invoice, {
        event_id: "evt_jpy_mutate",
        event_type: "invoice.confirming",
        occurred_at: t0 + 30,
        data: {
          invoice_id: "inv_jpy_1",
          status: "confirming",
          is_final: false,
          is_test: false,
          order: { amount: "6.50", currency: "USDT" },
        },
      }),
    PaymosStateError,
  );

  // Direct reconcilePaymosInvoiceState attempting JPY -> USDT MUST fail!
  const usdtIncoming = sanitizePaymosInvoiceState({
    invoice_id: "inv_jpy_1",
    status: "confirming",
    is_final: false,
    is_test: false,
    updated_at: t0 + 30,
    last_occurred_at: t0 + 30,
    order: { amount: "6.50", currency: "USDT" },
  });
  assertThrows(
    () => reconcilePaymosInvoiceState(confirming.invoice, usdtIncoming),
    PaymosStateError,
  );

  // Non-stale reorg rewind confirming -> awaiting_payment succeeds
  const rewound = reconcilePaymosInvoiceEvent(confirming.invoice, {
    event_id: "evt_jpy_reorg",
    event_type: "invoice.awaiting_payment",
    occurred_at: t0 + 40,
    data: { invoice_id: "inv_jpy_1", status: "awaiting_payment", is_final: false, is_test: false },
  });
  assertEqual(rewound.applied, true);
  assertEqual(rewound.reorgRewound, true);
  assertEqual(rewound.invoice.status, "awaiting_payment");

  // Cancellation from awaiting_payment is blocked (cancelled ONLY from awaiting_client)
  const cancelAttempt = reconcilePaymosInvoiceEvent(rewound.invoice, {
    event_id: "evt_jpy_cancel",
    event_type: "invoice.cancelled",
    occurred_at: t0 + 50,
    data: { invoice_id: "inv_jpy_1", status: "cancelled", is_final: true, is_test: false },
  });
  assertEqual(cancelAttempt.applied, false);
  assertEqual(cancelAttempt.reason, "monotonic_status_preserved");

  // Stale data.updated_at is ignored & suppresses fulfillment hooks in webhook handler
  const store = new Map<string, ReturnType<typeof sanitizePaymosInvoiceState>>();
  const settledState = sanitizePaymosInvoiceState({
    invoice_id: "inv_stale_1",
    status: "confirming",
    is_final: false,
    is_test: false,
    updated_at: t0 + 500,
    last_occurred_at: t0 + 500,
  });
  store.set("inv_stale_1", settledState);
  let hookCalls = 0;
  const staleHandler = createPaymosWebhookHandler({
    environment: "live",
    webhookSecret: SYNTH_WHSEC,
    nowSeconds: () => t0 + 510,
    getInvoiceState: (id) => store.get(id),
    onInvoiceEvent: () => {
      hookCalls += 1;
    },
  });
  const staleBody = JSON.stringify({
    event_id: "evt_stale_upd",
    event_type: "invoice.awaiting_payment",
    version: 1,
    occurred_at: t0 + 510,
    data: {
      invoice_id: "inv_stale_1",
      status: "awaiting_payment",
      is_final: false,
      is_test: false,
      updated_at: t0 + 400, // stale updated_at < highWater (t0 + 500)!
    },
  });
  const staleRes = await staleHandler.handleRequest({
    method: "POST",
    url: "/webhooks/paymos",
    headers: {
      "content-type": "application/json",
      "x-webhook-signature": signBody(staleBody, t0 + 510),
    },
    body: staleBody,
  });
  assertEqual(staleRes.status, 200);
  assertEqual(JSON.parse(staleRes.body).applied, false);
  assertEqual(hookCalls, 0);

  // invoice.paid_late validates data.order & data.payment even when existing !== undefined, and requires is_final === true + paid_late_at >= expires_at
  const expiredState = sanitizePaymosInvoiceState({
    invoice_id: "inv_late_1",
    status: "expired",
    is_final: true,
    is_test: false,
    expires_at: t0 + 900,
    updated_at: t0 + 910,
    last_occurred_at: t0 + 910,
    order: { amount: "1000", currency: "JPY" },
  });
  // Rejects paid_late_at / occurred_at < expires_at
  assertThrows(() =>
    reconcilePaymosInvoiceEvent(expiredState, {
      event_id: "evt_late_early",
      event_type: "invoice.paid_late",
      occurred_at: t0 + 800,
      data: { invoice_id: "inv_late_1", status: "expired", is_final: true, is_test: false },
    })
  );
  // Rejects incompatible payment asset-network even when existing !== undefined
  assertThrows(() =>
    reconcilePaymosInvoiceEvent(expiredState, {
      event_id: "evt_late_bad_pay",
      event_type: "invoice.paid_late",
      occurred_at: t0 + 1000,
      data: {
        invoice_id: "inv_late_1",
        status: "expired",
        is_final: true,
        is_test: false,
        payment: { network: "TRC20", currency: "XAUT", chain_id: 728126428 },
      },
    })
  );
  // Rejects conflicting order currency JPY -> USDT on invoice.paid_late
  assertThrows(() =>
    reconcilePaymosInvoiceEvent(expiredState, {
      event_id: "evt_late_bad_order",
      event_type: "invoice.paid_late",
      occurred_at: t0 + 1000,
      data: {
        invoice_id: "inv_late_1",
        status: "expired",
        is_final: true,
        is_test: false,
        order: { amount: "10.00", currency: "USDT" },
      },
    })
  );
  // Valid paid_late succeeds and preserves terminal expired + records paid_late_at
  const lateOk = reconcilePaymosInvoiceEvent(expiredState, {
    event_id: "evt_late_ok",
    event_type: "invoice.paid_late",
    occurred_at: t0 + 1000,
    data: {
      invoice_id: "inv_late_1",
      status: "expired",
      is_final: true,
      is_test: false,
      order: { amount: "1000", currency: "JPY" },
      payment: { network: "TRC20", currency: "USDT", chain_id: 728126428 },
    },
  });
  assertEqual(lateOk.applied, true);
  assertEqual(lateOk.reason, "paid_late_recorded");
  assertEqual(lateOk.invoice.status, "expired");
  assertEqual(lateOk.invoice.paid_late_at, t0 + 1000);
});

Deno.test("replay store: binary min-heap handles out-of-order nowSeconds and nowSec alias", () => {
  let clockSec = 1_500;
  const store = new InMemoryWebhookReplayStore({
    maxEntries: 10,
    leaseTtlSeconds: 300,
    ttlSeconds: 600,
    nowSec: () => clockSec,
  });

  const a1 = store.begin("live:evt_a", 2_000);
  assertEqual(a1.status, "acquired");
  const b1 = store.begin("live:evt_b", 1_000);
  assertEqual(b1.status, "acquired");

  // At t=1500 (from nowSec clock), evt_b expired (1300) while evt_a stays in-flight (2300)
  const b2 = store.begin("live:evt_b");
  assertEqual(b2.status, "acquired");
  const a2 = store.begin("live:evt_a");
  assertEqual(a2.status, "in_flight");

  if (a1.accepted && b2.accepted) {
    // Complete evt_a first with later expiry (1600 + 600 = 2200), then evt_b with earlier expiry (1100 + 600 = 1700).
    // Both leases are still valid at 1600 (a1 expires at 2300, b2 expires at 1800), exercising out-of-order min-heap eviction.
    assertEqual(store.complete("live:evt_a", a1.leaseToken, 1_600), true);
    assertEqual(store.complete("live:evt_b", b2.leaseToken, 1_100), true);
  }

  clockSec = 1_800;
  assertEqual(store.begin("live:evt_a").status, "processed");
  assertEqual(store.begin("live:evt_b").status, "acquired");
});

Deno.test("webhook pre-body framing [H-4]: raw TCP with withheld body rejects bad headers immediately with 400 + Connection: close (never 408)", async () => {
  const fixedNow = 1_750_000_000;
  const handler = createPaymosWebhookHandler({
    environment: "live",
    webhookSecret: SYNTH_WHSEC,
    nowSeconds: () => fixedNow,
    maxBodyBytes: 4_096,
    bodyReadTimeoutMs: 3_000, // Long enough that hanging until 408 would be unmistakable
  });

  const forbiddenLegacyHeader = ["X", "Paymos", "Signature"].join("-");
  // Direct verifyWebhookHttpRequest returns Connection: close on 400 header rejections
  const aliasRes = verifyWebhookHttpRequest({
    method: "POST",
    url: "/webhooks/paymos",
    headers: {
      "Content-Type": "application/json",
      [forbiddenLegacyHeader]: "t=1750000000,v1=" + "a".repeat(64),
    },
    rawBody: "{}",
    secret: SYNTH_WHSEC,
    nowSeconds: fixedNow,
  });
  assertEqual(aliasRes.ok, false);
  if (!aliasRes.ok) {
    assertEqual(aliasRes.response.status, 400);
    assertEqual(aliasRes.response.headers["Connection"], "close");
  }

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
    (req) => handler.handleWebRequest(req),
  );

  async function sendRawWithheldBody(rawHeadersBlock: string): Promise<{
    readonly status: number;
    readonly raw: string;
    readonly elapsedMs: number;
  }> {
    const t0 = performance.now();
    const conn = await Deno.connect({ hostname: "127.0.0.1", port });
    try {
      await conn.write(new TextEncoder().encode(rawHeadersBlock));
      const chunks: Uint8Array[] = [];
      const buf = new Uint8Array(4096);
      while (true) {
        const n = await conn.read(buf);
        if (n === null) break;
        chunks.push(buf.slice(0, n));
        const textSoFar = new TextDecoder().decode(
          chunks.reduce((acc, c) => {
            const next = new Uint8Array(acc.length + c.length);
            next.set(acc, 0);
            next.set(c, acc.length);
            return next;
          }, new Uint8Array(0)),
        );
        if (textSoFar.includes("\r\n\r\n") && textSoFar.includes("}")) {
          break;
        }
      }
      const total = chunks.reduce((acc, c) => acc + c.length, 0);
      const merged = new Uint8Array(total);
      let off = 0;
      for (const c of chunks) {
        merged.set(c, off);
        off += c.length;
      }
      const raw = new TextDecoder().decode(merged);
      const statusMatch = /^HTTP\/1\.\d (\d{3})/.exec(raw);
      return {
        status: statusMatch ? Number(statusMatch[1]) : 0,
        raw,
        elapsedMs: performance.now() - t0,
      };
    } finally {
      try {
        conn.close();
      } catch {
        // already closed
      }
    }
  }

  try {
    const validSig = "t=1750000000,v1=" + "a".repeat(64);
    const cases: readonly { readonly name: string; readonly req: string }[] = [
      {
        name: "forbidden legacy signature alias",
        req: "POST /webhooks/paymos HTTP/1.1\r\n" +
          `Host: 127.0.0.1:${port}\r\n` +
          "Content-Type: application/json\r\n" +
          "Content-Length: 500\r\n" +
          `${forbiddenLegacyHeader}: ${validSig}\r\n` +
          "\r\n",
      },
      {
        name: "duplicate X-Webhook-Signature",
        req: "POST /webhooks/paymos HTTP/1.1\r\n" +
          `Host: 127.0.0.1:${port}\r\n` +
          "Content-Type: application/json\r\n" +
          "Content-Length: 500\r\n" +
          `X-Webhook-Signature: ${validSig}\r\n` +
          `X-Webhook-Signature: ${validSig}\r\n` +
          "\r\n",
      },
      {
        name: "duplicate timestamp inside X-Webhook-Signature",
        req: "POST /webhooks/paymos HTTP/1.1\r\n" +
          `Host: 127.0.0.1:${port}\r\n` +
          "Content-Type: application/json\r\n" +
          "Content-Length: 500\r\n" +
          `X-Webhook-Signature: ${validSig},${validSig}\r\n` +
          "\r\n",
      },
    ];

    for (const c of cases) {
      const res = await sendRawWithheldBody(c.req);
      assertEqual(res.status, 400, `Case "${c.name}" returned ${res.status}: ${res.raw}`);
      assertOk(
        res.raw.toLowerCase().includes("connection: close"),
        `Case "${c.name}" missing Connection: close: ${res.raw}`,
      );
      assertOk(
        res.elapsedMs < 1_500,
        `Case "${c.name}" hung for ${res.elapsedMs.toFixed(0)}ms instead of pre-body rejection`,
      );
    }

    // Verify CL+TE, invalid TE, and invalid/duplicate CL also reject pre-body via handleWebRequest
    // with a never-resolving ReadableStream body (would hang until 408 if body read ran first!).
    const hangingStream = () =>
      new ReadableStream<Uint8Array>({
        start() {
          // Intentionally never emits or closes
        },
      });
    const preBodyHeaderSets: readonly [string, Record<string, string>][] = [
      [
        "CL+TE conflict",
        {
          "Content-Type": "application/json",
          "Content-Length": "100",
          "Transfer-Encoding": "chunked",
        },
      ],
      [
        "invalid Transfer-Encoding",
        {
          "Content-Type": "application/json",
          "Transfer-Encoding": "gzip",
        },
      ],
      [
        "invalid Content-Length",
        {
          "Content-Type": "application/json",
          "Content-Length": "not-a-number",
        },
      ],
      [
        "duplicate Content-Length",
        {
          "Content-Type": "application/json",
          "Content-Length": "10, 20",
        },
      ],
    ];
    for (const [label, hdrs] of preBodyHeaderSets) {
      const t0 = performance.now();
      const resp = await handler.handleWebRequest(
        new Request("http://127.0.0.1/webhooks/paymos", {
          method: "POST",
          headers: hdrs,
          body: hangingStream(),
        }),
      );
      const elapsed = performance.now() - t0;
      assertEqual(resp.status, 400, `${label} returned ${resp.status}`);
      assertEqual(resp.headers.get("connection"), "close", `${label} missing Connection: close`);
      assertOk(elapsed < 1_000, `${label} took ${elapsed.toFixed(0)}ms (deferred body read)`);
      await resp.body?.cancel();
    }
  } finally {
    ac.abort();
    await server.finished;
  }
});

Deno.test("reconciler & webhook regressions [M-1/M-2]: stale & paid_late validation/immutability + solo withdrawal/deposit currency/network", async () => {
  const t0 = 1_750_000_000;
  const existingJpy = sanitizePaymosInvoiceState({
    invoice_id: "inv_m1_jpy",
    status: "confirming",
    is_final: false,
    is_test: false,
    currency: "JPY",
    amount: "1000",
    order: { amount: "1000", currency: "JPY" },
    expires_at: t0 + 600,
    updated_at: t0 + 100,
    last_occurred_at: t0 + 100,
    last_event_id: "evt_m1_1",
  });

  // [M-1] Stale event with contradictory order (JPY -> USDT) MUST throw (NOT stale_event_ignored!)
  assertThrows(
    () =>
      reconcilePaymosInvoiceEvent(existingJpy, {
        event_id: "evt_m1_stale_order",
        event_type: "invoice.confirming",
        occurred_at: t0 + 50,
        data: {
          invoice_id: "inv_m1_jpy",
          status: "confirming",
          is_final: false,
          is_test: false,
          order: { amount: "10.00", currency: "USDT" },
        },
      }),
    PaymosStateError,
  );

  // [M-1] Stale event with invalid XAUT on TRC20 MUST throw (NOT stale_event_ignored!)
  assertThrows(() =>
    reconcilePaymosInvoiceEvent(existingJpy, {
      event_id: "evt_m1_stale_xaut",
      event_type: "invoice.confirming",
      occurred_at: t0 + 50,
      data: {
        invoice_id: "inv_m1_jpy",
        status: "confirming",
        is_final: false,
        is_test: false,
        payment: { network: "TRC20", currency: "XAUT", chain_id: 728126428 },
      },
    })
  );

  // [M-1] Stale event mutating expires_at MUST throw
  assertThrows(
    () =>
      reconcilePaymosInvoiceEvent(existingJpy, {
        event_id: "evt_m1_stale_exp",
        event_type: "invoice.confirming",
        occurred_at: t0 + 50,
        data: {
          invoice_id: "inv_m1_jpy",
          status: "confirming",
          is_final: false,
          is_test: false,
          expires_at: t0 + 999,
        },
      }),
    PaymosStateError,
  );

  // [M-1] invoice.paid_late with status: "underpaid" contradicting existing "expired" MUST throw
  const existingExpired = sanitizePaymosInvoiceState({
    invoice_id: "inv_m1_exp",
    status: "expired",
    is_final: true,
    is_test: false,
    currency: "JPY",
    amount: "1000",
    order: { amount: "1000", currency: "JPY" },
    expires_at: t0 + 500,
    updated_at: t0 + 600,
    last_occurred_at: t0 + 600,
  });
  assertThrows(
    () =>
      reconcilePaymosInvoiceEvent(existingExpired, {
        event_id: "evt_m1_late_status_flip",
        event_type: "invoice.paid_late",
        occurred_at: t0 + 900,
        data: {
          invoice_id: "inv_m1_exp",
          status: "underpaid",
          is_final: true,
          is_test: false,
        },
      }),
    PaymosStateError,
  );
  // [M-1] Stale invoice.paid_late with bad XAUT/TRC20 MUST throw (NOT stale_event_ignored!)
  assertThrows(() =>
    reconcilePaymosInvoiceEvent(existingExpired, {
      event_id: "evt_m1_late_stale_xaut",
      event_type: "invoice.paid_late",
      occurred_at: t0 + 550,
      data: {
        invoice_id: "inv_m1_exp",
        status: "expired",
        is_final: true,
        is_test: false,
        payment: { network: "TRC20", currency: "XAUT", chain_id: 728126428 },
      },
    })
  );

  // [M-1] End-to-end webhook handler returns 400 on stale contradictory invoice event
  const liveHandler = createPaymosWebhookHandler({
    environment: "live",
    webhookSecret: SYNTH_WHSEC,
    nowSeconds: () => t0 + 900,
    getInvoiceState: (id) => id === "inv_m1_jpy" ? existingJpy : existingExpired,
  });
  const staleBadBody = JSON.stringify({
    event_id: "evt_m1_wh_stale_bad",
    event_type: "invoice.confirming",
    version: 1,
    occurred_at: t0 + 50,
    data: {
      invoice_id: "inv_m1_jpy",
      status: "confirming",
      is_final: false,
      is_test: false,
      order: { amount: "10.00", currency: "USDT" },
    },
  });
  const staleBadResp = await liveHandler.handleRequest({
    method: "POST",
    url: "/webhooks/paymos",
    headers: {
      "Content-Type": "application/json",
      "X-Webhook-Signature": signBody(staleBadBody, t0 + 900),
    },
    body: staleBadBody,
  });
  assertEqual(staleBadResp.status, 400);

  // [M-2] Solo currency / solo network validation on withdrawal.* and payment_channel.deposit.*
  const soloBadEvents = [
    {
      event_id: "evt_m2_wd_solo_cur",
      event_type: "withdrawal.created",
      data: {
        withdrawal_id: "wdr_1",
        status: "created",
        is_final: false,
        is_test: false,
        currency: "BTC",
      },
    },
    {
      event_id: "evt_m2_wd_solo_net_near",
      event_type: "withdrawal.created",
      data: {
        withdrawal_id: "wdr_2",
        status: "created",
        is_final: false,
        is_test: false,
        network: "NEAR",
      },
    },
    {
      event_id: "evt_m2_wd_solo_net_ton_test_live",
      event_type: "withdrawal.created",
      data: {
        withdrawal_id: "wdr_3",
        status: "created",
        is_final: false,
        is_test: false,
        network: "TON_TESTNET",
      },
    },
    {
      event_id: "evt_m2_dep_solo_cur",
      event_type: "payment_channel.deposit.confirmed",
      data: { id: "pcd_1", status: "confirmed", is_final: true, is_test: false, currency: "ETH" },
    },
    {
      event_id: "evt_m2_dep_solo_net_sui",
      event_type: "payment_channel.deposit.confirmed",
      data: { id: "pcd_2", status: "confirmed", is_final: true, is_test: false, network: "SUI" },
    },
  ];
  for (const ev of soloBadEvents) {
    const raw = JSON.stringify({ ...ev, version: 1, occurred_at: t0 + 900 });
    const res = await liveHandler.handleRequest({
      method: "POST",
      url: "/webhooks/paymos",
      headers: {
        "Content-Type": "application/json",
        "X-Webhook-Signature": signBody(raw, t0 + 900),
      },
      body: raw,
    });
    assertEqual(res.status, 400, `Expected 400 for ${ev.event_id}, got ${res.status}`);
  }

  // Sandbox solo TON_TESTNET is accepted
  const sandboxHandler = createPaymosWebhookHandler({
    environment: "sandbox",
    webhookSecret: SYNTH_WHSEC,
    nowSeconds: () => t0 + 900,
  });
  const sandboxSoloTon = JSON.stringify({
    event_id: "evt_m2_sbx_ton",
    event_type: "withdrawal.created",
    version: 1,
    occurred_at: t0 + 900,
    data: {
      withdrawal_id: "wdr_sbx_1",
      status: "created",
      is_final: false,
      is_test: true,
      network: "TON_TESTNET",
    },
  });
  const sbxRes = await sandboxHandler.handleRequest({
    method: "POST",
    url: "/webhooks/paymos",
    headers: {
      "Content-Type": "application/json",
      "X-Webhook-Signature": signBody(sandboxSoloTon, t0 + 900),
    },
    body: sandboxSoloTon,
  });
  assertEqual(sbxRes.status, 200);
});
