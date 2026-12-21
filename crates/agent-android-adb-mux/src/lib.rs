#![forbid(unsafe_code)]

//! Zero-dependency std-only multiplexer for multi-device ADB automation.
//!
//! Components:
//! - [`scheduler`]: per-device fair priority scheduler with aging and one
//!   exclusive in-flight dispatch per serial.
//! - [`lease`]: atomic `O_CREAT|O_EXCL` lock files per device serial with TTL
//!   expiry, injectable PID probes, symlink rejection, clock-regression guard,
//!   and guarded stale reclaim.
//! - [`breaker`]: per-device health circuit breaker with cooldown, single
//!   half-open probe and permanent `UNAUTHORIZED` latch until manual approval.
//! - [`audit`]: deterministic JSONL action audit log and bounded in-memory ring
//!   with canonical `android-core-platform` redaction.

use std::sync::Arc;
use std::time::SystemTime;

pub mod audit;
pub mod breaker;
mod json;
pub mod lease;
pub mod scheduler;
mod util;

/// Injectable clock source used by lease and audit components.
pub type ClockSource = Arc<dyn Fn() -> SystemTime + Send + Sync>;

pub use audit::{
    AuditEntry, AuditLog, AuditResult, is_sensitive_field, read_audit_lines, sanitize_content,
    sanitize_field,
};
pub use breaker::{
    BreakerConfig, BreakerPermit, BreakerRejection, BreakerSnapshot, CircuitState, DeviceFailure,
    DeviceHealthBreaker,
};
pub use lease::{AdbLeaseManager, Lease, LeaseError, LeaseInfo, PidAliveProbe, default_pid_alive};
pub use scheduler::{
    DeviceMuxScheduler, DispatchTicket, MuxTask, Priority, SchedulerConfig, SchedulerError,
    SchedulerStats, TaskId,
};
