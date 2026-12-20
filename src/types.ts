/**
 * Paymos Merchant API v1 wire types and duck-typed Lume v2/v3 static-site plugin interfaces
 * for `lume-paymos` (`@paymos/lume`).
 *
 * Zero third-party runtime dependencies.
 */

import type {
  PaymosCryptoAsset,
  PaymosCurrency,
  PaymosDepositNetwork,
  PaymosInvoiceStatus,
  PaymosPaymentChannelNetwork,
  PaymosPaymentChannelStatus,
  PaymosRefundMode,
  PaymosWebhookEventType,
  PaymosWithdrawalNetwork,
  PaymosWithdrawalStatus,
} from "./catalog.ts";

export type PaymosKeyScope = "payment" | "payout";
export type PaymosKeyEnvironment = "live" | "test";
export type PaymosEnvironmentInput = "live" | "sandbox" | "test";

// ---------------------------------------------------------------------------
// Duck-typed Lume v2/v3 interfaces (zero runtime import of `lume/*` required)
// ---------------------------------------------------------------------------

/** Minimal duck-typed Lume `Page` interface compatible with Lume v2 and Lume v3. */
export interface LumePageLike {
  content?: string | Uint8Array | undefined;
  readonly src?: {
    readonly path?: string | undefined;
    readonly ext?: string | undefined;
  } | undefined;
  readonly data?: Record<string, unknown> | undefined;
  readonly outputPath?: string | undefined;
}

/** Lume `site.process` callback signature (v2 & v3 pass `pages: Page[]`). */
export type LumeProcessorFn = (
  pages: LumePageLike[],
  allPages?: LumePageLike[],
) => void | Promise<void>;

/** Lume `site.filter` callback signature. */
// deno-lint-ignore no-explicit-any
export type LumeFilterFn = (...args: any[]) => unknown;

/** Minimal duck-typed Lume `Site` interface compatible with Lume v2 & v3 (`lume/mod.ts`). */
export interface LumeSiteLike {
  filter(name: string, fn: LumeFilterFn, async?: boolean): unknown;
  data(name: string, value: unknown, scope?: string): unknown;
  process(extensions: string[], processor: LumeProcessorFn): unknown;
}

/** Standard Lume plugin function returned by `paymos(options?)`. */
export type LumePlugin = (site: LumeSiteLike) => void;

/** Standard Lume `Server` request handler signature. */
export type LumeRequestHandler = (request: Request) => Promise<Response> | Response;

/** Standard Lume `Server` middleware signature (`server.use(middleware)`). */
export type LumeMiddleware = (
  request: Request,
  next: LumeRequestHandler,
) => Promise<Response>;

/** Options for the build-time Lume static-site plugin `paymos(userOptions?)`. */
export interface PaymosLumePluginOptions {
  /**
   * Key name registered via `site.data(dataKey, metadata)`.
   * Defaults to `"paymos"`.
   */
  readonly dataKey?: string | undefined;
  /**
   * File extensions processed for declarative `<paymos-checkout>` / `data-paymos-checkout`
   * expansion and secret-leak scanning. Defaults to `[".html"]`.
   */
  readonly extensions?: readonly string[] | undefined;
  /**
   * Expand `<paymos-checkout ...>` and `data-paymos-checkout` declarative markers in built HTML.
   * Defaults to `true`.
   */
  readonly expandCheckoutMarkup?: boolean | undefined;
  /**
   * Default button label used when `<paymos-checkout>` omits `label`.
   * Defaults to `"Pay with Paymos"`.
   */
  readonly defaultButtonLabel?: string | undefined;
  /**
   * Default link target for rendered checkout links (`"_blank"` or `"_self"`).
   * Defaults to `"_blank"`.
   */
  readonly defaultTarget?: "_blank" | "_self" | undefined;
  /**
   * Fail the Lume build if any rendered HTML page leaks Paymos API keys, signing secrets,
   * webhook secrets, webhook signatures, or authorization headers.
   * Defaults to `true`.
   */
  readonly failOnSecretLeak?: boolean | undefined;
  /**
   * When `failOnSecretLeak` is explicitly `false` and `scrubSecrets` is `true`,
   * redact leaked credentials in rendered HTML output using the O(N) redactor.
   * Defaults to `false`.
   */
  readonly scrubSecrets?: boolean | undefined;
}

/** Input accepted by the `paymosCheckoutButton` Lume template filter and HTML helper. */
export interface PaymosCheckoutButtonInput {
  readonly url?: string | undefined;
  readonly payment_url?: string | undefined;
  readonly hosted_checkout_url?: string | undefined;
  readonly invoiceId?: string | undefined;
  readonly invoice_id?: string | undefined;
  readonly label?: string | undefined;
  readonly amount?: string | undefined;
  readonly currency?: PaymosCurrency | undefined;
  readonly network?: PaymosDepositNetwork | undefined;
  readonly className?: string | undefined;
  readonly target?: "_blank" | "_self" | undefined;
  readonly showBadges?: boolean | undefined;
}

// ---------------------------------------------------------------------------
// Paymos Merchant API v1 wire types
// ---------------------------------------------------------------------------

/** Line item shape matching Paymos `contract.json` (`products_wire`). */
export interface PaymosInvoiceProductItem {
  readonly title: string;
  readonly description?: string | null | undefined;
  readonly quantity: number;
  readonly unit_amount: string;
}

/** Normalized public order details returned on a Paymos invoice. */
export interface PaymosInvoiceOrderInfo {
  readonly external_id?: string | undefined;
  readonly amount?: string | undefined;
  readonly currency?: PaymosCurrency | undefined;
  readonly network?: PaymosDepositNetwork | undefined;
  readonly client_id?: string | undefined;
  readonly price_id?: string | undefined;
  readonly products?: readonly PaymosInvoiceProductItem[] | undefined;
}

/** Normalized on-chain transfer entry inside `payment.transfers`. */
export interface PaymosInvoiceTransferInfo {
  readonly tx_hash: string;
  readonly amount: string;
  readonly status: string;
  readonly created_at?: number | undefined;
  readonly confirmed_at?: number | null | undefined;
  readonly required_confirmations?: number | undefined;
  readonly estimated_confirmation_at?: number | null | undefined;
  readonly explorer_url?: string | null | undefined;
}

/**
 * Normalized public on-chain payment details returned on a Paymos invoice.
 * Supports positive EVM & Tron (`728126428`) `chain_id` integers, signed negative
 * mainnet non-EVM `chain_id` identifiers (`-239` TON, `-2` SOL, `-15` NEAR, `-21` SUI),
 * and testnet-only `TON_TESTNET = -3` (strictly when `is_test === true`).
 */
export interface PaymosInvoicePaymentInfo {
  readonly network?: string | undefined;
  readonly currency?: PaymosCryptoAsset | undefined;
  readonly chain_id?: number | null | undefined;
  readonly address?: string | undefined;
  readonly contract_address?: string | undefined;
  readonly expected?: string | undefined;
  readonly paid?: string | undefined;
  readonly remaining?: string | undefined;
  readonly fee?: string | undefined;
  readonly net?: string | undefined;
  readonly exchange_rate?: string | undefined;
  readonly received?: string | undefined;
  readonly tx_hash?: string | undefined;
  readonly transfers?: readonly PaymosInvoiceTransferInfo[] | undefined;
}

/**
 * Sanitized Paymos invoice snapshot.
 * Enforces zero secrets, validated `payment_url` / `hosted_checkout_url`, string-only
 * monetary fields, and strict crypto-vs-fiat domain separation.
 */
export interface PaymosInvoiceState {
  readonly invoice_id: string;
  readonly status: PaymosInvoiceStatus;
  readonly is_final: boolean;
  readonly is_test: boolean;
  readonly hosted_checkout_url?: string | undefined;
  readonly payment_url?: string | undefined;
  readonly paid_late_at?: number | undefined;
  readonly project_id?: string | undefined;
  readonly external_order_id?: string | undefined;
  readonly amount?: string | undefined;
  readonly currency?: PaymosCurrency | undefined;
  readonly order?: PaymosInvoiceOrderInfo | undefined;
  readonly payment?: PaymosInvoicePaymentInfo | undefined;
  readonly created_at?: number | undefined;
  readonly updated_at?: number | undefined;
  readonly expires_at?: number | undefined;
  readonly completed_at?: number | undefined;
  readonly last_occurred_at?: number | undefined;
  readonly last_event_id?: string | undefined;
}

/** Input payload for `POST /v1/invoices`. */
export interface CreatePaymosInvoiceInput {
  readonly project_id?: string | undefined;
  readonly amount: string;
  readonly currency: PaymosCurrency;
  readonly external_order_id: string;
  readonly network?: PaymosDepositNetwork | undefined;
  readonly customer_fee_percent?: number | undefined;
  readonly client_id?: string | undefined;
  readonly products?: readonly PaymosInvoiceProductItem[] | null | undefined;
}

/** Closed query filters for `GET /v1/invoices` (`client_id` is NOT supported on list). */
export interface ListPaymosInvoicesQuery {
  readonly project_id?: string | undefined;
  readonly status?: PaymosInvoiceStatus | readonly PaymosInvoiceStatus[] | undefined;
  readonly external_order_id?: string | undefined;
  readonly created_from?: number | undefined;
  readonly created_to?: number | undefined;
  readonly cursor?: string | undefined;
  readonly limit?: number | undefined;
}

export interface ListPaymosInvoicesResult {
  readonly items: readonly PaymosInvoiceState[];
  readonly next_cursor?: string | null | undefined;
}

/** Input payload for `POST /v1/invoices/{id}/confirm-payment`. */
export interface ConfirmPaymosInvoicePaymentInput {
  readonly currency: PaymosCryptoAsset;
  readonly network: PaymosDepositNetwork;
}

export type PaymosSandboxInvoiceStage = "paid" | "overpaid" | "underpay" | "cancel";

export interface SimulatePaymosInvoicePaymentInput {
  readonly stage: PaymosSandboxInvoiceStage;
}

/** Input payload for `POST /v1/sandbox/payment-channels/{id}/simulate-deposit`. */
export interface SimulatePaymosPaymentChannelDepositInput {
  readonly currency: PaymosCryptoAsset;
  readonly network: PaymosPaymentChannelNetwork;
  readonly amount: string;
  readonly stage?: "confirming" | "reorged" | "confirmed" | undefined;
}

/** Input payload for `POST /v1/withdrawals` (`rk_*` Payout key ONLY; strictly 5 fields, no `project_id`). */
export interface CreatePaymosWithdrawalInput {
  readonly destination_address: string;
  readonly network: PaymosWithdrawalNetwork;
  readonly currency: PaymosCryptoAsset;
  readonly amount: string;
  readonly external_order_id: string;
}

/** Normalized Paymos withdrawal wire record returned by `/v1/withdrawals`. */
export interface PaymosWithdrawalRecord {
  readonly withdrawal_id: string;
  readonly external_order_id: string;
  readonly status: PaymosWithdrawalStatus;
  readonly is_final: boolean;
  readonly is_test: boolean;
  readonly amount: string;
  readonly fee?: string | undefined;
  readonly currency: PaymosCryptoAsset;
  readonly network: PaymosWithdrawalNetwork;
  readonly destination_address: string;
  readonly tx_hash?: string | undefined;
  readonly explorer_url?: string | null | undefined;
  readonly created_at: number;
  readonly completed_at?: number | undefined;
  readonly failed_at?: number | undefined;
  readonly cancelled_at?: number | undefined;
}

/** Closed query filters for `GET /v1/withdrawals` (`rk_*` Payout key ONLY; no `currency`/`network`/`project_id`). */
export interface ListPaymosWithdrawalsQuery {
  readonly limit?: number | undefined;
  readonly cursor?: string | undefined;
  readonly status?: PaymosWithdrawalStatus | readonly PaymosWithdrawalStatus[] | undefined;
  readonly external_order_id?: string | undefined;
  readonly created_from?: number | undefined;
  readonly created_to?: number | undefined;
}

export interface ListPaymosWithdrawalsResult {
  readonly items: readonly PaymosWithdrawalRecord[];
  readonly next_cursor: string | null;
}

/** Closed query filters for `GET /v1/refunds` (RFC 3339 timestamps for `created_from`/`created_to`). */
export interface ListPaymosRefundsQuery {
  readonly limit?: number | undefined;
  readonly cursor?: string | undefined;
  readonly invoice_id?: string | undefined;
  readonly status?: PaymosWithdrawalStatus | readonly PaymosWithdrawalStatus[] | undefined;
  readonly created_from?: string | undefined;
  readonly created_to?: string | undefined;
}

/** Closed query filters for `GET /v1/payment-channels`. */
export interface ListPaymosPaymentChannelsQuery {
  readonly limit?: number | undefined;
  readonly cursor?: string | undefined;
  readonly status?: PaymosPaymentChannelStatus | readonly PaymosPaymentChannelStatus[] | undefined;
  readonly external_id?: string | undefined;
  readonly project_id?: string | undefined;
}

/** Input payload for `POST /v1/refunds` (server-calculated; amount/address/network forbidden). */
export interface CreatePaymosRefundInput {
  readonly invoice_id: string;
  readonly mode: PaymosRefundMode;
  readonly external_order_id: string;
}

export interface PaymosRefundRecord {
  readonly withdrawal_id: string;
  readonly invoice_id: string;
  readonly mode: PaymosRefundMode;
  readonly amount: string;
  readonly currency: PaymosCryptoAsset;
  readonly network: PaymosPaymentChannelNetwork;
  readonly status: PaymosWithdrawalStatus;
  readonly first_sender: string;
  readonly created_at: number;
  readonly type: "refund";
  readonly project_id: string;
  readonly is_test: boolean;
  readonly is_final: boolean;
  readonly external_order_id?: string | undefined;
  readonly completed_at?: number | undefined;
  readonly destination_address?: string | undefined;
  readonly tx_hash?: string | undefined;
  readonly explorer_url?: string | null | undefined;
}

export interface ListPaymosRefundsResult {
  readonly items: readonly PaymosRefundRecord[];
  readonly next_cursor: string | null;
}

/** Input payload for `POST /v1/payment-channels` (strictly `{ project_id, external_id }`). */
export interface CreatePaymosPaymentChannelInput {
  readonly project_id?: string | undefined;
  readonly external_id: string;
}

export interface PaymosPaymentChannelTokenInfo {
  readonly symbol: PaymosCryptoAsset;
  readonly minimum_deposit?: string | null | undefined;
}

export interface PaymosPaymentChannelNetworkInfo {
  readonly network: PaymosPaymentChannelNetwork;
  readonly status: string;
  readonly address?: string | null | undefined;
  readonly tokens: readonly PaymosPaymentChannelTokenInfo[];
}

export interface PaymosPaymentChannelRecord {
  readonly id: string;
  readonly project_id: string;
  readonly external_id: string;
  readonly status: PaymosPaymentChannelStatus;
  readonly is_accepting_payments: boolean;
  readonly is_fully_provisioned: boolean;
  readonly is_test: boolean;
  readonly applied_fee_percent: number;
  readonly customer_fee_percent: number;
  readonly networks: readonly PaymosPaymentChannelNetworkInfo[];
  readonly created_at: number;
  readonly updated_at: number;
}

export interface ListPaymosPaymentChannelsResult {
  readonly items: readonly PaymosPaymentChannelRecord[];
  readonly next_cursor: string | null;
}

export type PaymosPaymentChannelDepositStatus = "confirming" | "reorged" | "confirmed";

export interface PaymosPaymentChannelDepositRecord {
  readonly id: string;
  readonly payment_channel_id?: string | undefined;
  readonly project_id?: string | undefined;
  readonly payment_channel_external_id?: string | undefined;
  readonly status: PaymosPaymentChannelDepositStatus;
  readonly is_final?: boolean | undefined;
  readonly is_test: boolean;
  readonly currency: PaymosCryptoAsset;
  readonly network: PaymosPaymentChannelNetwork;
  readonly chain_id?: number | undefined;
  readonly contract_address?: string | undefined;
  readonly gross: string;
  readonly fee?: string | undefined;
  readonly net?: string | undefined;
  readonly tx_hash?: string | undefined;
  readonly transfer_id?: string | undefined;
  readonly source_address?: string | undefined;
  readonly destination_address?: string | undefined;
  readonly block_height?: number | undefined;
  readonly explorer_url?: string | null | undefined;
  readonly created_at?: number | undefined;
  readonly updated_at?: number | undefined;
  readonly confirmed_at?: number | undefined;
}

export interface PaymosPaymentChannelDepositFeedBlockage {
  readonly deposit_id: string;
  readonly reason: string;
}

export interface ListPaymosPaymentChannelDepositsQuery {
  readonly limit?: number | undefined;
  readonly cursor?: string | undefined;
  readonly project_id?: string | undefined;
  readonly payment_channel_id?: string | undefined;
  readonly confirmed_from?: number | undefined;
}

export interface ListPaymosPaymentChannelDepositsResult {
  readonly items: readonly PaymosPaymentChannelDepositRecord[];
  readonly next_cursor: string;
  readonly confirmed_from?: number | undefined;
  readonly blocked?: PaymosPaymentChannelDepositFeedBlockage | undefined;
  readonly nextQuery: (overrideLimit?: number) => ListPaymosPaymentChannelDepositsQuery;
}

export interface PaymosAssetBalance {
  readonly currency: PaymosCryptoAsset;
  readonly available: string;
  readonly pending?: string | undefined;
  readonly locked?: string | undefined;
  readonly total?: string | undefined;
}

export interface PaymosSystemTimeResult {
  readonly server_time: number;
  readonly raw: Readonly<Record<string, unknown>>;
}

export interface PaymosReconcileWebhookEnvelope {
  readonly event_id: string;
  readonly event_type: PaymosWebhookEventType;
  readonly version?: number | undefined;
  readonly occurred_at: number;
  readonly data: Readonly<Record<string, unknown>>;
}

export type PaymosReconcileReason =
  | "created"
  | "updated"
  | "reorg_rewound"
  | "paid_late_recorded"
  | "stale_event_ignored"
  | "duplicate_event"
  | "monotonic_status_preserved"
  | "unchanged";

export interface PaymosReconcileInvoiceResult {
  readonly applied: boolean;
  readonly created: boolean;
  readonly reorgRewound: boolean;
  readonly key: string;
  readonly reason: PaymosReconcileReason;
  readonly invoice: PaymosInvoiceState;
}
