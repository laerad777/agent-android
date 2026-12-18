#![forbid(unsafe_code)]
//! Exact-won purchase preflight gate for Android phone restock buying.
//!
//! The crate is std-only and split into four fail-closed layers:
//!
//! * [`amount`]: exact `i128` won arithmetic, settlement-sheet corrections,
//!   card instant-discount math, and the 1-won-exact [`ExactWonGate`].
//! * [`policy`]: buyer/device/card/safe-number/quantity/option binding.
//! * [`idempotency`]: one-shot line locks keyed by
//!   `(campaign_id, buyer_id, sku_option, line_seq)`.
//! * [`ui`]: zero-copy slice scanner that classifies Android accessibility
//!   screens and halts immediately on CAPTCHA/biometric/password screens.

pub mod amount;
pub mod guard;
pub mod idempotency;
pub mod policy;
pub mod ui;

pub use amount::{
    parse_won, CardDiscount, DiscountKind, ExactWonGate, ExactWonRequest, GateCode, GateDecision,
    ModelAmount, SettlementTable,
};
pub use amount::{CODE_ALLOW, CODE_BLOCK_AMOUNT_MISMATCH, CODE_BLOCK_INVALID_AMOUNT};
pub use guard::{PreflightDecision, PreflightRequest, PurchaseGuard};
pub use idempotency::CODE_BLOCK_DUPLICATE_LINE;
pub use idempotency::{IdemError, IdempotencyLedger, LedgerEntry, LineKey, LineState};
pub use policy::{
    BuyerGateRequest, BuyerPolicy, BuyerRule, PolicyCode, PolicyDecision, DEFAULT_OWNER_CARD_LABEL,
    DEFAULT_OWNER_CARD_LAST4, DEFAULT_SUB_DEVICE_SERIAL,
};
pub use ui::{ScreenKind, TriageAction, UiClassification, UiFormat, UiScreenClassifier};
