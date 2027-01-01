import {
  buildCanonicalQuery,
  bytesToHex,
  computeBodyHash,
  formatMinorAmount,
  getPaymosAssetClass,
  getPaymosNetworkChainId,
  isAssetCompatibleWithNetwork,
  isValidPaymosChainId,
  parseProblemDetails,
  PAYMOS_API_BASE_URL,
  PAYMOS_ASSET_DECIMALS,
  PAYMOS_CRYPTO_ASSETS,
  PAYMOS_DEPOSIT_NETWORKS,
  PAYMOS_DEPOSIT_ONLY_NETWORKS,
  PAYMOS_FIAT_CURRENCIES,
  PAYMOS_GOLD_BACKED_ASSETS,
  PAYMOS_INVOICE_STATUSES,
  PAYMOS_NETWORK_CHAIN_IDS,
  PAYMOS_PAYMENT_CHANNEL_STATUSES,
  PAYMOS_STABLECOINS,
  PAYMOS_TESTNET_CHAIN_IDS,
  PAYMOS_USER_AGENT,
  PAYMOS_WEBHOOK_EVENTS,
  PAYMOS_WITHDRAWAL_NETWORKS,
  PAYMOS_WITHDRAWAL_STATUSES,
  PaymosMerchantSigner,
  sanitizePaymosInvoiceState,
  sha256Bytes,
  signPaymosRequest,
  signPaymosRequestAsync,
  validateCreateInvoiceInput,
  validateDestinationAddress,
  validatePaymosCheckoutUrl,
  verifyPaymosWebhook,
  verifyPaymosWebhookSignature,
  verifyPaymosWebhookSignatureAsync,
} from "../src/server.ts";
import { assertDeepEqual, assertEqual, assertOk } from "./_assert.ts";

const CANONICAL_CONTRACT_SHA256 =
  "d1f162106fe7583f1843b197f37bc652bc36513d619b1eafef6dc38f5a7bf975";

const CONTRACT_URL = new URL("./fixtures/contract.json", import.meta.url);
const contractBytes = await Deno.readFile(CONTRACT_URL);
const contractText = new TextDecoder("utf-8").decode(contractBytes);
const contractNormalizedBytes = new TextEncoder().encode(contractText.replace(/\r\n/g, "\n"));
const contract = JSON.parse(contractText);

function getNestedPath(obj: Record<string, unknown>, path: readonly string[]): unknown {
  let cur: unknown = obj;
  for (const key of path) {
    if (cur === null || typeof cur !== "object") return undefined;
    cur = (cur as Record<string, unknown>)[key];
  }
  return cur;
}

Deno.test("conformance: pins contract.json SHA-256 byte-for-byte and canonical headers/UA", () => {
  const actualHash = bytesToHex(sha256Bytes(contractNormalizedBytes));
  assertEqual(actualHash, CANONICAL_CONTRACT_SHA256);
  assertEqual(PAYMOS_API_BASE_URL, contract.base_url);
  assertOk(PAYMOS_USER_AGENT.startsWith(contract.user_agent_prefix));
  assertOk(/^paymos-lume\/\d+\.\d+\.\d+$/.test(PAYMOS_USER_AGENT));
});

Deno.test("conformance [1/20]: post_signing vector matches sync & crypto.subtle async", async () => {
  const v = contract.vectors.post_signing;
  assertEqual(computeBodyHash(v.body), v.body_sha256);

  const signed = signPaymosRequest({
    apiKey: v.api_key,
    apiSecret: v.api_secret,
    method: v.method,
    path: v.path,
    body: v.body,
    timestamp: Number(v.timestamp),
  });
  assertEqual(signed.signature, "AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak=");
  assertEqual(signed.signature, v.signature);
  assertEqual(signed.authorization, v.authorization);
  assertEqual(signed.headers["X-Request-Timestamp"], v.timestamp);
  assertEqual(signed.headers.Authorization, v.authorization);

  const asyncSigned = await signPaymosRequestAsync({
    apiKey: v.api_key,
    apiSecret: v.api_secret,
    method: v.method,
    path: v.path,
    body: v.body,
    timestamp: Number(v.timestamp),
  });
  assertEqual(asyncSigned.signature, v.signature);
  assertEqual(asyncSigned.authorization, v.authorization);
});

Deno.test("conformance [2/20]: post_empty_body_signing vector matches sync & async", async () => {
  const v = contract.vectors.post_empty_body_signing;
  assertEqual(computeBodyHash(v.body), "");

  const signer = new PaymosMerchantSigner({
    apiKey: v.api_key,
    apiSecret: v.api_secret,
  });
  const signed = signer.sign({
    method: v.method,
    path: v.path,
    body: "",
    timestamp: Number(v.timestamp),
  });
  assertEqual(signed.bodyHash, "");
  assertEqual(signed.signature, "3vOr/bIyVDPQWapX33E1H5tdzAseP+orHIX0q/HNuR8=");
  assertEqual(signed.signature, v.signature);
  assertEqual(signed.authorization, v.authorization);

  const asyncSigned = await signer.signAsync({
    method: v.method,
    path: v.path,
    body: "",
    timestamp: Number(v.timestamp),
  });
  assertEqual(asyncSigned.signature, v.signature);
});

Deno.test("conformance [3/20]: get_query_signing vector with RFC 3986 sorted repeated params", async () => {
  const v = contract.vectors.get_query_signing;
  const pairs: readonly (readonly [string, string])[] = [
    ["status", "paid_over"],
    ["project_id", "prj/a"],
    ["limit", "50"],
    ["status", "paid"],
  ];
  assertEqual(buildCanonicalQuery(pairs), v.query);

  const signed = signPaymosRequest({
    apiKey: v.api_key,
    apiSecret: v.api_secret,
    method: v.method,
    path: v.path,
    query: pairs,
    timestamp: Number(v.timestamp),
  });
  assertEqual(signed.query, v.query);
  assertEqual(signed.signature, "O8M5GGSzzJAgj5w1jDViIWS4njJvohvnZi7+twuG+e0=");
  assertEqual(signed.signature, v.signature);

  const asyncSigned = await signPaymosRequestAsync({
    apiKey: v.api_key,
    apiSecret: v.api_secret,
    method: v.method,
    path: v.path,
    query: pairs,
    timestamp: Number(v.timestamp),
  });
  assertEqual(asyncSigned.signature, v.signature);
});

Deno.test("conformance [4/20]: canonical webhook multi-v1 signature vector (sync & crypto.subtle)", async () => {
  const v = contract.vectors.webhook;
  assertOk(
    v.header.includes("8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b"),
  );

  const res = verifyPaymosWebhookSignature({
    secret: v.secret,
    signatureHeader: v.header,
    rawBody: v.raw_body,
    nowSeconds: v.now,
    toleranceSeconds: v.tolerance_seconds,
  });
  assertEqual(res.valid, true);
  if (res.valid) {
    assertEqual(res.timestamp, v.timestamp);
    assertEqual(res.matchedSecretIndex, 0);
    assertEqual(res.matchedIndex, 1);
  }

  const asyncRes = await verifyPaymosWebhookSignatureAsync({
    secret: v.secret,
    signatureHeader: v.header,
    rawBody: v.raw_body,
    nowSeconds: v.now,
    toleranceSeconds: v.tolerance_seconds,
  });
  assertEqual(asyncRes.valid, true);

  const verified = verifyPaymosWebhook({
    secret: v.secret,
    signatureHeader: v.header,
    rawBody: v.raw_body,
    nowSeconds: v.now,
    toleranceSeconds: v.tolerance_seconds,
  });
  assertEqual(verified.ok, true);
  if (verified.ok) {
    assertEqual(verified.event.event_id, "evt_123");
    assertEqual(verified.event.event_type, "invoice.paid");
  }
});

Deno.test("conformance [5..20/20]: verifies all 16 synthetic TON webhook vectors (raw, friendly, v1, v2)", async () => {
  const ton = contract.vectors.ton_webhooks;
  assertEqual(ton.vectors.length, 16);

  for (const vec of ton.vectors) {
    const verified = verifyPaymosWebhook({
      secret: ton.secret,
      signatureHeader: vec.header,
      rawBody: vec.raw_body,
      nowSeconds: ton.now,
      toleranceSeconds: 300,
    });
    assertEqual(verified.ok, true, `TON vector ${vec.name} failed sync verify`);
    if (verified.ok) {
      assertEqual(verified.event.event_id, vec.event_id);
      assertEqual(verified.event.event_type, vec.event_type);
      assertEqual(verified.event.version, vec.version);
      for (const exp of vec.expect) {
        assertDeepEqual(
          getNestedPath(verified.event.data, exp.path),
          exp.value,
          `TON vector ${vec.name} field ${exp.path.join(".")}`,
        );
      }
    }

    const asyncSig = await verifyPaymosWebhookSignatureAsync({
      secret: ton.secret,
      signatureHeader: vec.header,
      rawBody: vec.raw_body,
      nowSeconds: ton.now,
      toleranceSeconds: 300,
    });
    assertEqual(asyncSig.valid, true, `TON vector ${vec.name} failed async crypto.subtle verify`);
  }
});

Deno.test("conformance: validates problem_details and invoices product wire vectors", () => {
  const flat = parseProblemDetails(JSON.stringify(contract.vectors.problem_details.flat));
  assertOk(flat !== null);
  assertEqual(flat.status, 409);
  assertEqual(flat.code, "conflict");
  assertEqual(flat.field, "client_request_id");

  const multi = parseProblemDetails(JSON.stringify(contract.vectors.problem_details.multi));
  assertOk(multi !== null);
  assertEqual(multi.status, 400);
  assertEqual(multi.code, "validation_failed");
  const firstErr = multi.errors?.at(0);
  assertOk(firstErr !== undefined);
  assertEqual(firstErr.code, "field_required");
  assertEqual(firstErr.field, "address");

  for (
    const key of [
      "create_single_product",
      "create_multi_product",
      "legacy_without_products",
      "null_products",
    ] as const
  ) {
    const vec = contract.vectors.invoices[key];
    const reqPayload = validateCreateInvoiceInput(vec.body);
    assertEqual(reqPayload.currency, "USD");
    const resp = sanitizePaymosInvoiceState(vec.response);
    assertEqual(resp.invoice_id, vec.response.invoice_id);
    assertEqual(resp.status, "awaiting_client");
  }
});

Deno.test("conformance: enforces Paymos catalog invariants, chain IDs, addresses, and Checkout URLs", () => {
  assertDeepEqual([...PAYMOS_STABLECOINS], ["USDT", "USDC", "USD1", "DAI"]);
  assertDeepEqual([...PAYMOS_GOLD_BACKED_ASSETS], ["XAUT"]);
  assertEqual(PAYMOS_CRYPTO_ASSETS.length, 5);
  assertEqual(PAYMOS_ASSET_DECIMALS.USDT, 2);
  assertEqual(PAYMOS_ASSET_DECIMALS.XAUT, 6);
  assertEqual(getPaymosAssetClass("USDT"), "stablecoin");
  assertEqual(getPaymosAssetClass("XAUT"), "gold_backed");
  assertEqual(getPaymosAssetClass("USD"), "fiat");

  assertEqual(PAYMOS_DEPOSIT_NETWORKS.length, 13);
  assertEqual(PAYMOS_WITHDRAWAL_NETWORKS.length, 11);
  assertDeepEqual([...PAYMOS_DEPOSIT_ONLY_NETWORKS], ["NEAR", "SUI"]);
  assertEqual(PAYMOS_FIAT_CURRENCIES.length, 45);
  assertEqual(PAYMOS_INVOICE_STATUSES.length, 9);
  assertEqual(PAYMOS_WITHDRAWAL_STATUSES.length, 7);
  assertEqual(PAYMOS_PAYMENT_CHANNEL_STATUSES.length, 3);
  assertEqual(PAYMOS_WEBHOOK_EVENTS.length, 18);

  assertEqual(isAssetCompatibleWithNetwork("XAUT", "ERC20", "deposit"), true);
  assertEqual(isAssetCompatibleWithNetwork("XAUT", "TRC20", "deposit"), false);
  assertEqual(isAssetCompatibleWithNetwork("USDT", "NEAR", "deposit"), true);
  assertEqual(isAssetCompatibleWithNetwork("USDT", "NEAR", "withdrawal"), false);

  assertEqual(PAYMOS_NETWORK_CHAIN_IDS.TRC20, 728126428);
  assertEqual(getPaymosNetworkChainId("SOL"), -2);
  assertEqual(getPaymosNetworkChainId("TON"), -239);
  assertEqual(getPaymosNetworkChainId("NEAR"), -15);
  assertEqual(getPaymosNetworkChainId("SUI"), -21);
  assertEqual(PAYMOS_TESTNET_CHAIN_IDS.TON_TESTNET, -3);

  assertEqual(isValidPaymosChainId(728126428, { isTest: false }), true);
  assertEqual(isValidPaymosChainId(-239, { isTest: false }), true);
  assertEqual(isValidPaymosChainId(-3, { isTest: false }), false);
  assertEqual(isValidPaymosChainId(-3, { isTest: true }), true);
  assertEqual(isValidPaymosChainId(0, { isTest: true }), false);

  assertEqual(formatMinorAmount("12345", "USD"), "123.45");
  assertEqual(formatMinorAmount("500", "JPY"), "500");
  assertEqual(formatMinorAmount("1000", "BHD"), "1.000");
  assertEqual(formatMinorAmount("1234567", "XAUT"), "1.234567");

  assertEqual(
    validateDestinationAddress("TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t", "TRC20").valid,
    true,
  );
  assertEqual(
    validateDestinationAddress("TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6u", "TRC20").valid,
    false,
  );
  assertEqual(
    validateDestinationAddress("0x742d35Cc6634C0532925a3b844Bc454e4438f44e", "ERC20").valid,
    true,
  );
  assertEqual(
    validateDestinationAddress("EQCD39VS5jcptHL8vMjEXrzGaRcCVYto7HUn4bpAOg8xqB2N", "TON").valid,
    true,
  );
  assertEqual(
    validateDestinationAddress("11111111111111111111111111111111", "SOL").valid,
    true,
  );

  assertEqual(
    validatePaymosCheckoutUrl("https://checkout.paymos.io/invoice/inv_123", "inv_123").valid,
    true,
  );
  assertEqual(
    validatePaymosCheckoutUrl("https://pay.paymos.io/i/inv_123", "inv_123").valid,
    true,
  );
  for (
    const bad of [
      "https://checkout.paymos.io/invoice/inv_other",
      "https://evil.example/invoice/inv_123",
      "http://checkout.paymos.io/invoice/inv_123",
      "javascript:alert(1)",
      "data:text/html,<script>alert(1)</script>",
      "//checkout.paymos.io/invoice/inv_123",
      "/\\evil.com/invoice/inv_123",
      "https://checkout.paymos.io:443/invoice/inv_123",
      "https://checkout.paymos.io/invoice/inv_123?next=https://evil.example",
      "https://checkout.paymos.io/invoice/inv_123#frag",
      "https://checkout.paymos.io/invoice/inv_123%2f..%2fadmin",
      "https://user@checkout.paymos.io/invoice/inv_123",
    ]
  ) {
    assertEqual(validatePaymosCheckoutUrl(bad, "inv_123").valid, false, `Must reject ${bad}`);
  }
});

Deno.test("hygiene: zero static node:* imports in mod.ts/src/ and zero forbidden indexing patterns", async () => {
  const rootUrl = new URL("..", import.meta.url);
  const srcFiles = ["mod.ts"];
  for await (const entry of Deno.readDir(new URL("src", rootUrl))) {
    if (entry.isFile && entry.name.endsWith(".ts")) {
      srcFiles.push(`src/${entry.name}`);
    }
  }
  const forbiddenIndexRe = new RegExp(["err", "ors(?:\\?\\.)?\\[0\\]"].join(""));
  const staticNodeImportRe = /^\s*import\s+.*["']node:/m;
  for (const rel of srcFiles) {
    const content = await Deno.readTextFile(new URL(rel, rootUrl));
    assertEqual(forbiddenIndexRe.test(content), false, `Forbidden indexing pattern in ${rel}`);
    assertEqual(staticNodeImportRe.test(content), false, `Static node:* import in ${rel}`);
  }
});
