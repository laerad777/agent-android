//! Exact-won purchase preflight gate, buyer policy, idempotency ledger,
//! UI triage, and attestation compatibility.

pub mod amount;
pub mod attestation;
pub mod guard;
pub mod idempotency;
pub mod policy;
pub mod ui;

pub use amount::{
    AmountError, CODE_ALLOW, CODE_BLOCK_AMOUNT_MISMATCH, CODE_BLOCK_INVALID_AMOUNT, CardDiscount,
    DiscountKind, ExactWonGate, ExactWonRequest, GateCode, GateDecision, ModelAmount,
    SettlementTable, parse_won,
};
pub use attestation::{
    PurchaseAttestation, PurchaseVerdict, attestation_digest, digest_hex, evaluate_purchase_payment,
};
pub use guard::{PreflightDecision, PreflightRequest, PurchaseGuard, is_policy_deny};
pub use idempotency::{
    CODE_BLOCK_DUPLICATE_LINE, IdemError, IdempotencyLedger, LedgerEntry, LineKey, LineState,
};
pub use policy::{
    BuyerGateRequest, BuyerPolicy, BuyerRule, DEFAULT_OWNER_CARD_LABEL, DEFAULT_OWNER_CARD_LAST4,
    DEFAULT_OWNER_IDS, DEFAULT_SUB_DEVICE_SERIAL, DEFAULT_SUB_IDS, PolicyCode, PolicyConfigError,
    PolicyDecision,
};
pub use ui::{ScreenKind, TriageAction, UiClassification, UiFormat, UiScreenClassifier};
