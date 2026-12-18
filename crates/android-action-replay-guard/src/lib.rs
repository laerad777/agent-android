//! `android-action-replay-guard`
//!
//! Zero-dependency (`std`-only) deterministic guard for Android UI action
//! streams:
//!
//! - Sequence/replay validation (monotonic sequence and timestamps, stale gap
//!   rejection, bounded exact-replay window).
//! - Infinite-loop detection (exact repetition and A-B-A-B oscillation).
//! - Fail-closed sensitive-screen policy engine (payment, credential, OTP/2FA,
//!   biometric labels, financial packages) with Unicode homoglyph folding.
//! - Bounded ring-buffer audit log with deterministic RRN/phone/card/OTP/Auth/
//!   Cookie masking.
//!
//! # Example
//!
//! ```
//! use android_action_replay_guard::{ActionEvent, ActionGuard, ActionKind, ScreenContext};
//!
//! let mut guard = ActionGuard::default();
//! let screen = ScreenContext::new("com.example.notes").with_labels(["Save"]);
//! let event = ActionEvent::new(1, 1_000, ActionKind::Tap { x: 10, y: 20 });
//! assert!(guard.process(&event, &screen).is_allowed());
//!
//! let pay = ScreenContext::new("com.example.shop").with_labels(["Ｐ\u{200B}ay now"]);
//! let second = ActionEvent::new(2, 1_100, ActionKind::Tap { x: 10, y: 20 });
//! assert!(guard.process(&second, &pay).is_blocked());
//! ```

pub mod action;
pub mod audit;
pub mod guard;
pub mod loop_detect;
pub mod mask;
pub mod policy;
pub mod sequence;

pub use action::{
    ActionEvent, ActionKind, ActionViolation, MAX_COORDINATE, ScreenContext, action_fingerprint,
    validate_action,
};
pub use audit::{AuditEntry, AuditKind, AuditLog};
pub use guard::{ActionGuard, GuardConfig, GuardDecision, GuardReason, summarize_action};
pub use loop_detect::{LoopDetector, LoopKind, LoopPolicy};
pub use mask::{Masked, mask_sensitive, mask_sensitive_with_count};
pub use policy::{
    BlockReason, PolicyDecision, PolicyEngine, SensitiveCategory, TextSource, is_financial_package,
    normalize_for_matching,
};
pub use sequence::{SequenceConfig, SequenceValidator, SequenceViolation, validate_sequence};
