//! Defensive replay sequence validation, delegated screen policy,
//! redacted audit log, and integrated action guard.

pub mod action;
pub mod audit;
pub mod guard;
pub mod policy;
pub mod sequence;

pub use action::{
    ActionEvent, ActionKind, ActionViolation, MAX_COORDINATE, ScreenContext, action_fingerprint,
    validate_action,
};
pub use audit::{AuditEntry, AuditKind, AuditLog};
pub use guard::{ActionGuard, GuardConfig, GuardDecision, GuardReason, summarize_action};
pub use policy::{
    BlockReason, PolicyDecision, PolicyEngine, SensitiveCategory, TextSource, is_financial_package,
    normalize_for_matching,
};
pub use sequence::{SequenceConfig, SequenceValidator, SequenceViolation, validate_sequence};
