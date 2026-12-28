#![forbid(unsafe_code)]
//! Std-only foundational safety primitives for `agent-android`.
//!
//! This crate intentionally has zero external dependencies. It provides the
//! canonical fail-closed primitives shared across all safety kernel crates:
//!
//! - [`normalize`]: Unicode invisible stripping, fullwidth folding, homoglyph
//!   mapping, and matching normalization.
//! - [`redaction`]: deterministic PII and secret masking with canonical markers
//!   and strict fixed-point idempotence.
//! - [`policy`]: fail-closed sensitive-screen detection that halts for human
//!   confirmation without leaking untrusted strings in diagnostic reasons.
//! - [`audit`]: bounded, monotonic, always-redacted audit ring.

pub mod audit;
pub mod normalize;
pub mod policy;
pub mod redaction;

pub use audit::{ActionSeq, AuditEntry, AuditError, BoundedAuditRing, MonotonicMs};
pub use normalize::{fold_confusables, normalize_for_matching, rejoin_spaced_letters};
pub use policy::{
    Keyword, Reason, ScreenSafetyVerdict, SensitiveKind, SplitLabel, TextPiece,
    evaluate_screen_safety, find_split_labels, match_sensitive_text,
};
pub use redaction::{
    MASK_ACCOUNT, MASK_CARD, MASK_PHONE, MASK_RRN, REDACTION_MARKER, Redacted, Redactor,
};
