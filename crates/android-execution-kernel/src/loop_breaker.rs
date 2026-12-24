//! Action loop breaker with bounded, always-redacted audit logging.
//!
//! Blocks:
//! - backward timestamps (monotonic timestamp rejection),
//! - runs longer than the configured maximum step count,
//! - consecutive identical actions (`ExactRepeat`),
//! - A-B-A-B alternating oscillation (`AlternatingLoop`).
//!
//! Every observation is appended to a bounded audit ring only after passing
//! through [`android_core_platform::redaction::Redactor`].

use std::collections::VecDeque;

use android_core_platform::redaction::Redactor;

pub const DEFAULT_MAX_STEPS: usize = 64;
pub const DEFAULT_REPEAT_THRESHOLD: usize = 3;
pub const DEFAULT_OSCILLATION_CYCLES: usize = 2;
pub const DEFAULT_AUDIT_CAPACITY: usize = 256;

/// Deterministic 64-bit FNV-1a fingerprint of an action description.
pub fn action_fingerprint(action: &str) -> u64 {
    let mut hash = 0xcbf2_9ce4_8422_2325;
    for byte in action.as_bytes() {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash
}

/// Loop breaker configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoopBreakerConfig {
    /// Maximum number of executed (allowed) steps. `0` blocks every action.
    pub max_steps: usize,
    /// Consecutive identical actions that trigger a block. Clamped to >= 2.
    pub repeat_threshold: usize,
    /// Alternating A-B cycles that trigger a block. Clamped to >= 2, so the
    /// default `2` blocks on A-B-A-B.
    pub oscillation_cycles: usize,
    /// Retained audit entries. Clamped to >= 1.
    pub audit_capacity: usize,
}

impl Default for LoopBreakerConfig {
    fn default() -> Self {
        Self {
            max_steps: DEFAULT_MAX_STEPS,
            repeat_threshold: DEFAULT_REPEAT_THRESHOLD,
            oscillation_cycles: DEFAULT_OSCILLATION_CYCLES,
            audit_capacity: DEFAULT_AUDIT_CAPACITY,
        }
    }
}

impl LoopBreakerConfig {
    /// Create a config with default audit capacity.
    pub fn new(max_steps: usize, repeat_threshold: usize, oscillation_cycles: usize) -> Self {
        Self {
            max_steps,
            repeat_threshold: repeat_threshold.max(2),
            oscillation_cycles: oscillation_cycles.max(2),
            audit_capacity: DEFAULT_AUDIT_CAPACITY,
        }
    }

    /// Set the bounded audit capacity (clamped to >= 1).
    pub fn with_audit_capacity(mut self, audit_capacity: usize) -> Self {
        self.audit_capacity = audit_capacity.max(1);
        self
    }
}

/// Why an action was blocked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LoopBreach {
    /// The step budget is exhausted.
    MaxStepsExceeded {
        max_steps: usize,
        attempted_step: usize,
    },
    /// The same action repeated `count` times consecutively.
    ExactRepeat { fingerprint: u64, count: usize },
    /// Two distinct actions alternated for `cycles` A-B cycles.
    AlternatingLoop {
        first: u64,
        second: u64,
        cycles: usize,
    },
    /// The supplied timestamp moved backwards relative to the last accepted
    /// timestamp.
    BackwardTimestamp { previous_ms: u64, current_ms: u64 },
}

impl LoopBreach {
    /// Stable machine-readable reason code.
    pub fn code(&self) -> &'static str {
        match self {
            Self::MaxStepsExceeded { .. } => "MAX_STEPS_EXCEEDED",
            Self::ExactRepeat { .. } => "EXACT_REPEAT",
            Self::AlternatingLoop { .. } => "ALTERNATING_LOOP",
            Self::BackwardTimestamp { .. } => "BACKWARD_TIMESTAMP",
        }
    }

    /// Deterministic human-readable description that never contains raw action
    /// text.
    pub fn describe(&self) -> String {
        match self {
            Self::MaxStepsExceeded {
                max_steps,
                attempted_step,
            } => {
                format!("max_steps_exceeded max_steps={max_steps} attempted_step={attempted_step}")
            }
            Self::ExactRepeat { fingerprint, count } => {
                format!("exact_repeat fingerprint={fingerprint:016x} count={count}")
            }
            Self::AlternatingLoop {
                first,
                second,
                cycles,
            } => {
                format!("alternating_loop first={first:016x} second={second:016x} cycles={cycles}")
            }
            Self::BackwardTimestamp {
                previous_ms,
                current_ms,
            } => format!("backward_timestamp previous_ms={previous_ms} current_ms={current_ms}"),
        }
    }
}

/// Result of observing one action.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LoopVerdict {
    /// Action is allowed as the given 1-based step.
    Allow { step: usize },
    /// Action is blocked; the breach and the audit sequence number are
    /// included.
    Block { breach: LoopBreach, audit_seq: u64 },
}

impl LoopVerdict {
    pub fn is_allowed(&self) -> bool {
        matches!(self, Self::Allow { .. })
    }

    pub fn is_blocked(&self) -> bool {
        !self.is_allowed()
    }

    pub fn breach(&self) -> Option<&LoopBreach> {
        match self {
            Self::Block { breach, .. } => Some(breach),
            Self::Allow { .. } => None,
        }
    }

    pub fn audit_seq(&self) -> Option<u64> {
        match self {
            Self::Block { audit_seq, .. } => Some(*audit_seq),
            Self::Allow { .. } => None,
        }
    }
}

/// Audit outcome.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LoopAuditOutcome {
    Allowed,
    Blocked,
}

/// One immutable, already-masked audit record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoopAuditEntry {
    pub seq: u64,
    pub timestamp_ms: u64,
    pub step: usize,
    pub outcome: LoopAuditOutcome,
    pub message: String,
    pub redactions: usize,
}

/// Stateful action loop breaker.
#[derive(Debug, Clone)]
pub struct ActionLoopBreaker {
    config: LoopBreakerConfig,
    redactor: Redactor,
    steps: usize,
    last_timestamp_ms: Option<u64>,
    last_fingerprint: Option<u64>,
    prev_fingerprint: Option<u64>,
    repeat_count: usize,
    alternating_len: usize,
    next_audit_seq: u64,
    audit_capacity: usize,
    dropped: u64,
    audit: VecDeque<LoopAuditEntry>,
    allowed_count: u64,
    blocked_count: u64,
}

impl Default for ActionLoopBreaker {
    fn default() -> Self {
        Self::new(LoopBreakerConfig::default())
    }
}

impl ActionLoopBreaker {
    /// Create a breaker with normalized thresholds and capacity.
    pub fn new(config: LoopBreakerConfig) -> Self {
        let normalized = LoopBreakerConfig {
            max_steps: config.max_steps,
            repeat_threshold: config.repeat_threshold.max(2),
            oscillation_cycles: config.oscillation_cycles.max(2),
            audit_capacity: config.audit_capacity.max(1),
        };
        let audit_capacity = normalized.audit_capacity;
        Self {
            config: normalized,
            redactor: Redactor::new(),
            steps: 0,
            last_timestamp_ms: None,
            last_fingerprint: None,
            prev_fingerprint: None,
            repeat_count: 0,
            alternating_len: 0,
            next_audit_seq: 1,
            audit_capacity,
            dropped: 0,
            audit: VecDeque::new(),
            allowed_count: 0,
            blocked_count: 0,
        }
    }

    pub fn config(&self) -> &LoopBreakerConfig {
        &self.config
    }

    /// Number of allowed steps consumed so far.
    pub fn steps(&self) -> usize {
        self.steps
    }

    /// Remaining step budget.
    pub fn remaining_steps(&self) -> usize {
        self.config.max_steps.saturating_sub(self.steps)
    }

    pub fn allowed_count(&self) -> u64 {
        self.allowed_count
    }

    pub fn blocked_count(&self) -> u64 {
        self.blocked_count
    }

    pub fn last_timestamp_ms(&self) -> Option<u64> {
        self.last_timestamp_ms
    }

    pub fn audit_capacity(&self) -> usize {
        self.audit_capacity
    }

    pub fn audit_len(&self) -> usize {
        self.audit.len()
    }

    pub fn audit_dropped(&self) -> u64 {
        self.dropped
    }

    pub fn audit_entries(&self) -> impl Iterator<Item = &LoopAuditEntry> {
        self.audit.iter()
    }

    pub fn audit_snapshot(&self) -> Vec<LoopAuditEntry> {
        self.audit.iter().cloned().collect()
    }

    pub fn last_audit(&self) -> Option<&LoopAuditEntry> {
        self.audit.back()
    }

    /// Reset step, loop, and timestamp state. Counters, audit entries, and the
    /// audit sequence watermark are retained so the audit trail stays
    /// monotonic.
    pub fn reset(&mut self) {
        self.steps = 0;
        self.last_timestamp_ms = None;
        self.last_fingerprint = None;
        self.prev_fingerprint = None;
        self.repeat_count = 0;
        self.alternating_len = 0;
    }

    /// Forget the current run of actions: whatever comes next is not a repeat.
    pub fn interrupt(&mut self) {
        self.last_fingerprint = None;
        self.prev_fingerprint = None;
        self.repeat_count = 0;
        self.alternating_len = 0;
    }

    /// Observe an action attempt at monotonic `timestamp_ms`.
    ///
    /// Backward timestamps are rejected without mutating loop or step state.
    /// Allowed actions consume one step. Blocked actions are never counted as
    /// executed steps, but every attempt is recorded in the masked audit ring.
    pub fn observe(&mut self, timestamp_ms: u64, action: &str) -> LoopVerdict {
        self.observe_fingerprint(timestamp_ms, action_fingerprint(action), action)
    }

    /// Observe a precomputed action fingerprint with an audit summary string.
    pub fn observe_fingerprint(
        &mut self,
        timestamp_ms: u64,
        fingerprint: u64,
        action_summary: &str,
    ) -> LoopVerdict {
        if let Some(previous_ms) = self.last_timestamp_ms {
            if timestamp_ms < previous_ms {
                let breach = LoopBreach::BackwardTimestamp {
                    previous_ms,
                    current_ms: timestamp_ms,
                };
                let audit_seq = self.record(
                    timestamp_ms,
                    self.steps,
                    LoopAuditOutcome::Blocked,
                    action_summary,
                    Some(&breach),
                );
                self.blocked_count = self.blocked_count.saturating_add(1);
                return LoopVerdict::Block { breach, audit_seq };
            }
        }
        self.last_timestamp_ms = Some(timestamp_ms);

        if self.steps >= self.config.max_steps {
            let breach = LoopBreach::MaxStepsExceeded {
                max_steps: self.config.max_steps,
                attempted_step: self.steps.saturating_add(1),
            };
            let audit_seq = self.record(
                timestamp_ms,
                self.steps,
                LoopAuditOutcome::Blocked,
                action_summary,
                Some(&breach),
            );
            self.blocked_count = self.blocked_count.saturating_add(1);
            return LoopVerdict::Block { breach, audit_seq };
        }

        self.update_loop_state(fingerprint);

        if self.repeat_count >= self.config.repeat_threshold {
            let breach = LoopBreach::ExactRepeat {
                fingerprint,
                count: self.repeat_count,
            };
            let audit_seq = self.record(
                timestamp_ms,
                self.steps,
                LoopAuditOutcome::Blocked,
                action_summary,
                Some(&breach),
            );
            self.blocked_count = self.blocked_count.saturating_add(1);
            return LoopVerdict::Block { breach, audit_seq };
        }

        let required_len = self.config.oscillation_cycles.saturating_mul(2);
        if self.alternating_len >= required_len {
            if let (Some(current), Some(previous)) = (self.last_fingerprint, self.prev_fingerprint)
            {
                if current != previous {
                    let breach = LoopBreach::AlternatingLoop {
                        first: previous,
                        second: current,
                        cycles: self.alternating_len / 2,
                    };
                    let audit_seq = self.record(
                        timestamp_ms,
                        self.steps,
                        LoopAuditOutcome::Blocked,
                        action_summary,
                        Some(&breach),
                    );
                    self.blocked_count = self.blocked_count.saturating_add(1);
                    return LoopVerdict::Block { breach, audit_seq };
                }
            }
        }

        self.steps = self.steps.saturating_add(1);
        self.allowed_count = self.allowed_count.saturating_add(1);
        let step = self.steps;
        let _ = self.record(
            timestamp_ms,
            step,
            LoopAuditOutcome::Allowed,
            action_summary,
            None,
        );
        LoopVerdict::Allow { step }
    }

    fn update_loop_state(&mut self, fingerprint: u64) {
        match self.last_fingerprint {
            None => {
                self.last_fingerprint = Some(fingerprint);
                self.prev_fingerprint = None;
                self.repeat_count = 1;
                self.alternating_len = 1;
            }
            Some(last) if last == fingerprint => {
                self.repeat_count = self.repeat_count.saturating_add(1);
                self.alternating_len = 1;
                self.prev_fingerprint = Some(last);
            }
            Some(last) => {
                self.repeat_count = 1;
                if self.prev_fingerprint == Some(fingerprint) {
                    self.alternating_len = self.alternating_len.saturating_add(1);
                } else {
                    self.alternating_len = 2;
                }
                self.prev_fingerprint = Some(last);
                self.last_fingerprint = Some(fingerprint);
            }
        }
    }

    fn record(
        &mut self,
        timestamp_ms: u64,
        step: usize,
        outcome: LoopAuditOutcome,
        action: &str,
        breach: Option<&LoopBreach>,
    ) -> u64 {
        let seq = self.next_audit_seq;
        self.next_audit_seq = self.next_audit_seq.saturating_add(1);
        let raw = match outcome {
            LoopAuditOutcome::Allowed => format!("ALLOW step={step} action={action}"),
            LoopAuditOutcome::Blocked => {
                let code = breach.map(LoopBreach::code).unwrap_or("BLOCKED");
                let detail = breach
                    .map(LoopBreach::describe)
                    .unwrap_or_else(|| "blocked".to_string());
                format!("BLOCK code={code} step={step} {detail} action={action}")
            }
        };
        let redacted = self.redactor.redact(&raw);
        let redactions = count_redactions(&raw, &redacted);
        let entry = LoopAuditEntry {
            seq,
            timestamp_ms,
            step,
            outcome,
            message: redacted,
            redactions,
        };
        if self.audit.len() >= self.audit_capacity && self.audit.pop_front().is_some() {
            self.dropped = self.dropped.saturating_add(1);
        }
        self.audit.push_back(entry);
        seq
    }
}

fn count_redactions(raw: &str, redacted: &str) -> usize {
    if raw == redacted {
        return 0;
    }
    let after = redacted.matches("[REDACTED").count();
    let before = raw.matches("[REDACTED").count();
    after.saturating_sub(before).max(1)
}
