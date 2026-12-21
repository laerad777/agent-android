#![forbid(unsafe_code)]
//! Zero-external-dependency (`std`-only) execution safety kernel for `agent-android`.
//!
//! Built on [`android_core_platform`], this crate provides pure, fail-closed
//! decision helpers with no device/ADB I/O and no live execution paths:
//!
//! - [`purchase`]: exact-won `i128` settlement & discount arithmetic, buyer/device/card
//!   policy binding, one-shot idempotency ledger, zero-copy UI triage, and
//!   attestation compatibility.
//! - [`loop_breaker`]: canonical bounded action loop engine (monotonic timestamps,
//!   step budget, exact repeat, A-B-A-B oscillation) with redacted bounded audit.
//! - [`replay`]: defensive action validation, sequence/replay-window checks,
//!   delegated screen policy, redacted audit log, and integrated [`replay::guard::ActionGuard`].

pub mod loop_breaker;
pub mod purchase;
pub mod replay;

pub use loop_breaker::{
    ActionLoopBreaker, DEFAULT_AUDIT_CAPACITY, DEFAULT_MAX_STEPS, DEFAULT_OSCILLATION_CYCLES,
    DEFAULT_REPEAT_THRESHOLD, LoopAuditEntry, LoopAuditOutcome, LoopBreach, LoopBreakerConfig,
    LoopVerdict, action_fingerprint,
};
pub use purchase::{
    AmountError, BuyerGateRequest, BuyerPolicy, BuyerRule, CODE_ALLOW, CODE_BLOCK_AMOUNT_MISMATCH,
    CODE_BLOCK_DUPLICATE_LINE, CODE_BLOCK_INVALID_AMOUNT, CardDiscount, DEFAULT_OWNER_CARD_LABEL,
    DEFAULT_OWNER_CARD_LAST4, DEFAULT_OWNER_IDS, DEFAULT_SUB_DEVICE_SERIAL, DEFAULT_SUB_IDS,
    DiscountKind, ExactWonGate, ExactWonRequest, GateCode, GateDecision, IdemError,
    IdempotencyLedger, LedgerEntry, LineKey, LineState, ModelAmount, PolicyCode, PolicyConfigError,
    PolicyDecision, PreflightDecision, PreflightRequest, PurchaseAttestation, PurchaseGuard,
    PurchaseVerdict, ScreenKind, SettlementTable, TriageAction, UiClassification, UiFormat,
    UiScreenClassifier, attestation_digest, digest_hex, evaluate_purchase_payment, parse_won,
};
pub use replay::{
    ActionEvent, ActionGuard, ActionKind, ActionViolation, AuditEntry, AuditKind, AuditLog,
    BlockReason, GuardConfig, GuardDecision, GuardReason, MAX_COORDINATE, PolicyEngine,
    ScreenContext, SensitiveCategory, SequenceConfig, SequenceValidator, SequenceViolation,
    TextSource, summarize_action, validate_action, validate_sequence,
};
