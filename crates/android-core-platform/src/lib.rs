#![forbid(unsafe_code)]
//! Std-only core platform primitives for `agent-android`.
//!
//! This crate intentionally has zero external dependencies. It provides the
//! fail-closed pieces that every future M1 runtime crate can share:
//!
//! - [`policy`]: sensitive-screen detection that halts for human confirmation.
//! - [`redaction`]: deterministic PII and secret masking with marker output.
//! - [`audit`]: bounded, monotonic, always-redacted audit ring.

pub mod audit;
pub mod policy;
pub mod redaction;

pub use audit::{ActionSeq, AuditEntry, AuditError, BoundedAuditRing, MonotonicMs};
pub use policy::{evaluate_screen_safety, Reason, ScreenSafetyVerdict};
pub use redaction::{Redacted, Redactor, REDACTION_MARKER};
