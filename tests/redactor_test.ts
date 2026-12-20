import {
  buildCanonicalQuery,
  canonicalizeQuery,
  redactObject,
  redactSecrets,
} from "../src/server.ts";
import { assertDeepEqual, assertEqual, assertOk, assertThrows } from "./_assert.ts";

const SYNTH_SHORT_SK = ["sk", "live", "SECRET999999"].join("_");
const SYNTH_WHSEC = ["whsec", "redactor", "test", "0123456789"].join("_");
const AUTH_BEARER_HEADER = ["Authorization", "Bearer SECRET99"].join(": ");

Deno.test("redactor: 20k+ nested SGR, embedded ESC M / ESC 7 / nF, and re-fused 2-byte ESC stay strictly O(N)", () => {
  // 20,000+ nested SGR flood around a secret stays O(N)
  const nestedSgr = "\x1b[31m".repeat(10_500) + SYNTH_SHORT_SK + "\x1b[0m".repeat(10_500);
  const t0 = performance.now();
  const sgrOut = redactSecrets(nestedSgr);
  const sgrMs = performance.now() - t0;
  assertOk(!sgrOut.includes("SECRET999999"), "Nested SGR flood leaked secret");
  assertOk(sgrMs < 250, `Expected linear O(N) < 250ms on 21k SGR, took ${sgrMs.toFixed(1)}ms`);

  // Embedded ESC M, ESC 7, and nF ESC (B inside SGR & ESC frames
  assertEqual(redactSecrets("sk_te\x1b[3\x1bM1mst_SECRET99"), "[REDACTED]");
  assertEqual(redactSecrets("sk_te\x1b\x1b7Mst_SECRET99"), "[REDACTED]");
  assertEqual(redactSecrets("sk_te\x1b[3\x1b(B1mst_SECRET99"), "[REDACTED]");

  // Re-fused 2-byte ESC finals with non-SGR CSI, OSC, DCS, APC, PM, SOS, nF inner
  const refuseCases = [
    "sk_te\x1b\x1b[KMst_SECRET99",
    "sk_te\x1b\x1b[2JMst_SECRET99",
    "sk_te\x1b\x1b[0 qMst_SECRET99",
    "sk_te\x1b\x1b]0;title\x07Mst_SECRET99",
    "sk_te\x1b\x1bPdcs\x1b\\Mst_SECRET99",
    "sk_te\x1b\x1b_apc\x1b\\Mst_SECRET99",
    "sk_te\x1b\x1b^pm\x1b\\Mst_SECRET99",
    "sk_te\x1b\x1bXsos\x1b\\Mst_SECRET99",
    "sk_te\x1b\x1b(BMst_SECRET99",
  ];
  for (const sample of refuseCases) {
    const out = redactSecrets(sample);
    assertOk(
      !out.includes("SECRET99"),
      `Re-fused ESC leaked (${JSON.stringify(sample)}) => ${out}`,
    );
  }
});

Deno.test("redactor: RFC 9110 AuthHeaderForwardTracker (log-prefixed + JSON-wrapped CustomScheme a}b/a]b + Zero-FP)", () => {
  // Zero-FP on mid-sentence prose, WWW-Authenticate, and JSON siblings
  const zeroFpCases = [
    'The authorization: check passed for Basic realm="Paymos".',
    'User authorization: granted for Basic realm="Paymos". Next event logged.',
    "Please read the authorization: guide for OAuth flows.",
    'WWW-Authenticate: Bearer realm="Paymos", error="invalid_token"',
    'WWW-Authenticate: Basic realm="Paymos"',
    'WWW-Authenticate: HMAC-SHA256 realm="Paymos"',
    '{"msg":"Bearer \\"ok\\"","id":"public-order-456"}',
    '{Authorization: CustomScheme x} WWW-Authenticate: Basic realm="Paymos"',
    '{Authorization: Basic x}, Basic realm="Paymos"',
    '{"msg":"Authorization: ","other":"Basic realm=\\"Paymos\\""}',
  ];
  for (const sample of zeroFpCases) {
    assertEqual(redactSecrets(sample), sample, `False positive on: ${sample}`);
  }

  // 100% redaction on ALL log-prefixed + JSON-wrapped CustomScheme a}b / a]b + Authorization headers
  const mustRedactCases: readonly [string, string][] = [
    ['[ERROR] Authorization: Basic realm="SECRET99"', "SECRET99"],
    ['[ERROR] Authorization: Basic "ok"', '"ok"'],
    ["[WARN] Authorization: Digest deadbeef1234", "deadbeef1234"],
    ["[WARN] Authorization: OAuth my_oauth_secret_99", "my_oauth_secret_99"],
    ['Request failed: Authorization: Basic realm="SECRET99"', "SECRET99"],
    ['2026-12-20T12:00:00Z Authorization: Basic realm="SECRET99"', "SECRET99"],
    ['Header - Authorization: Basic realm="SECRET99"', "SECRET99"],
    ['Authorization: CustomScheme a}b, Basic realm="SECRET99"', "SECRET99"],
    ['Authorization: CustomScheme a]b, Basic realm="SECRET99"', "SECRET99"],
    ['{"msg":"Authorization: CustomScheme a}b, Basic realm=\\"SECRET99\\""}', "SECRET99"],
    ['[{"log":"[ERROR] Authorization: CustomScheme a]b, Basic realm=\\"SECRET99\\""}]', "SECRET99"],
    [AUTH_BEARER_HEADER, "SECRET99"],
    ['HMAC-SHA256 sig="SECRET99"', "SECRET99"],
  ];
  for (const [sample, forbidden] of mustRedactCases) {
    const out = redactSecrets(sample);
    assertOk(!out.includes(forbidden), `Auth header leaked (${sample}) => ${out}`);
  }
});

Deno.test("redactor: NON_SENSITIVE_OBJECT_KEYS preserves 'tokens', diamond DAG O(V+E) & 10_000 node cap", () => {
  const payload = {
    network: "TRC20",
    tokens: ["USDT", { symbol: "USDC", minimum_deposit: "5.00" }],
    token: "secret-val-1",
    access_token: "secret-val-2",
    access_tokens: ["secret-val-3"],
  };
  const scrubbed = redactObject(payload);
  assertDeepEqual(scrubbed.tokens, ["USDT", { symbol: "USDC", minimum_deposit: "5.00" }]);
  assertEqual(scrubbed.token, "[REDACTED]");
  assertEqual(scrubbed.access_token, "[REDACTED]");
  assertEqual(scrubbed.access_tokens as unknown, "[REDACTED]");

  // Embedded secrets inside tokens array are still scrubbed
  const poisoned = redactObject({ tokens: ["USDT", SYNTH_SHORT_SK] });
  assertDeepEqual(poisoned.tokens, ["USDT", "[REDACTED]"]);

  // Diamond DAG (2^26 paths, 27 unique objects) finishes in O(V+E)
  let dag: Record<string, unknown> = { leaf: SYNTH_SHORT_SK };
  for (let i = 0; i < 26; i += 1) {
    dag = { left: dag, right: dag };
  }
  const t0 = performance.now();
  const scrubbedDag = redactObject(dag);
  const dagMs = performance.now() - t0;
  assertOk(dagMs < 50, `Diamond DAG took ${dagMs.toFixed(1)}ms`);
  assertOk(scrubbedDag !== null);

  // > 10_000 unique nodes fail closed to "[REDACTED]"
  const wide: Record<string, unknown>[] = [];
  for (let i = 0; i < 10_050; i += 1) {
    wide.push({ id: i });
  }
  const capped = redactObject(wide);
  assertEqual(capped.at(10_040) as unknown, "[REDACTED]");
});

Deno.test("query signer: allows WGT_.abc123/order-wgt_123/wgt_123 on external_order_id/external_id while blocking smuggled secrets & Bearer in cursor", () => {
  for (const cleanId of ["WGT_.abc123", "WGT_!abc123", "order-wgt_123", "wgt_123"]) {
    assertEqual(
      buildCanonicalQuery({ external_order_id: cleanId }),
      `?external_order_id=${
        encodeURIComponent(cleanId).replace(/[!'()*]/g, (c) =>
          `%${c.charCodeAt(0).toString(16).toUpperCase()}`)
      }`,
    );
    assertEqual(
      buildCanonicalQuery({ external_id: cleanId }),
      `?external_id=${
        encodeURIComponent(cleanId).replace(/[!'()*]/g, (c) =>
          `%${c.charCodeAt(0).toString(16).toUpperCase()}`)
      }`,
    );
    const qs = `?external_order_id=${encodeURIComponent(cleanId)}`;
    assertOk(canonicalizeQuery(qs).startsWith("?external_order_id="));
  }

  // Smuggled credentials on external_order_id / external_id MUST be rejected
  for (const bad of ["wgt_foo%20sk_live_SECRET99", SYNTH_SHORT_SK, SYNTH_WHSEC]) {
    assertThrows(() => buildCanonicalQuery({ external_order_id: bad }), RangeError);
    assertThrows(() => buildCanonicalQuery({ external_id: bad }), RangeError);
  }

  // Bearer SECRET99 in cursor MUST be rejected (both buildCanonicalQuery & canonicalizeQuery)
  assertThrows(() => buildCanonicalQuery({ cursor: "Bearer SECRET99" }), RangeError);
  assertThrows(() => canonicalizeQuery("?cursor=Bearer%20SECRET99"), RangeError);
});
