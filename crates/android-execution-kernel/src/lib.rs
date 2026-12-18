//! `android-execution-kernel`
//!
//! Zero-dependency (`std`-only) execution-safety primitives for `agent-android`:
//!
//! - [`purchase_gate`]: fail-closed exact-won purchase pre-payment gate. The
//!   amount shown on the pay button must equal the quoted target to the won;
//!   cheaper and more expensive totals are both blocked.
//! - [`adb_lock`]: exclusive per-device ADB lease manager with monotonic-clock
//!   expiry, automatic reclamation, and unauthorized-release rejection.
//! - [`loop_breaker`]: bounded action loop breaker (exact repeats, A-B-A-B
//!   oscillation, backward timestamps, max step cap) with an always-redacted,
//!   bounded audit log.
//!
//! This crate contains no `unsafe` code, no external dependencies, and no
//! filesystem, network, or process I/O.

#![forbid(unsafe_code)]

pub mod adb_lock;
pub mod loop_breaker;
pub mod purchase_gate;

pub use adb_lock::{AdbLease, AdbLockError, AdbLockManager};
pub use loop_breaker::{
    ActionLoopBreaker, DEFAULT_AUDIT_CAPACITY, DEFAULT_MAX_STEPS, DEFAULT_OSCILLATION_CYCLES,
    DEFAULT_REPEAT_THRESHOLD, LoopAuditEntry, LoopAuditOutcome, LoopBreach, LoopBreakerConfig,
    LoopVerdict, Masked, action_fingerprint, mask_sensitive, mask_sensitive_with_count,
};
pub use purchase_gate::{
    PurchaseAttestation, PurchaseVerdict, attestation_digest, digest_hex, evaluate_purchase_payment,
};
