//! Deterministic sequence validator and replay window.
//!
//! Rejects backward/duplicate sequence numbers, regressing timestamps,
//! unreasonably stale gaps, structurally invalid actions, and exact replay of
//! an action already observed inside the bounded replay window.

use std::collections::{BTreeSet, VecDeque};

use crate::replay::action::{
    ActionEvent, ActionKind, ActionViolation, action_fingerprint, validate_action,
};

/// Sequence validator configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SequenceConfig {
    /// Allow equal timestamps for consecutive events. Defaults to `false`.
    pub allow_equal_timestamp: bool,
    /// Maximum allowed forward timestamp jump in milliseconds. `None` disables
    /// the gap check.
    pub max_timestamp_gap_ms: Option<u64>,
    /// Number of recent `(sequence, timestamp, fingerprint)` triples retained
    /// for exact replay detection. `0` disables replay history.
    pub replay_window: usize,
}

impl Default for SequenceConfig {
    fn default() -> Self {
        Self {
            allow_equal_timestamp: false,
            max_timestamp_gap_ms: Some(300_000),
            replay_window: 1024,
        }
    }
}

/// Why an event failed sequence validation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SequenceViolation {
    InvalidAction(ActionViolation),
    SequenceNotIncreasing {
        previous: u64,
        current: u64,
    },
    TimestampRegressed {
        previous: u64,
        current: u64,
    },
    TimestampGapExceeded {
        previous: u64,
        current: u64,
        max_gap_ms: u64,
    },
    ReplayDetected {
        sequence: u64,
        timestamp_ms: u64,
        fingerprint: u64,
    },
}

impl SequenceViolation {
    pub fn describe(&self) -> String {
        match self {
            Self::InvalidAction(v) => format!("invalid action: {}", v.describe()),
            Self::SequenceNotIncreasing { previous, current } => {
                format!("sequence not increasing: previous={previous} current={current}")
            }
            Self::TimestampRegressed { previous, current } => {
                format!("timestamp regressed: previous={previous} current={current}")
            }
            Self::TimestampGapExceeded {
                previous,
                current,
                max_gap_ms,
            } => format!(
                "timestamp gap exceeded: previous={previous} current={current} max_gap_ms={max_gap_ms}"
            ),
            Self::ReplayDetected {
                sequence,
                timestamp_ms,
                fingerprint,
            } => format!(
                "replay detected: sequence={sequence} timestamp_ms={timestamp_ms} fingerprint={fingerprint:016x}"
            ),
        }
    }
}

/// Stateful, deterministic sequence validator.
#[derive(Debug, Clone)]
pub struct SequenceValidator {
    config: SequenceConfig,
    last_sequence: Option<u64>,
    last_timestamp: Option<u64>,
    window: VecDeque<(u64, u64, u64)>,
    ring: BTreeSet<(u64, u64, u64)>,
}

impl Default for SequenceValidator {
    fn default() -> Self {
        Self::new(SequenceConfig::default())
    }
}

impl SequenceValidator {
    pub fn new(config: SequenceConfig) -> Self {
        let capacity = config.replay_window;
        Self {
            config,
            last_sequence: None,
            last_timestamp: None,
            window: VecDeque::with_capacity(capacity.min(4096)),
            ring: BTreeSet::new(),
        }
    }

    pub fn config(&self) -> &SequenceConfig {
        &self.config
    }

    pub fn last_sequence(&self) -> Option<u64> {
        self.last_sequence
    }

    pub fn last_timestamp(&self) -> Option<u64> {
        self.last_timestamp
    }

    /// Clear streaming state, keeping configuration.
    pub fn reset(&mut self) {
        self.last_sequence = None;
        self.last_timestamp = None;
        self.window.clear();
        self.ring.clear();
    }

    /// Validate and, on success, commit `event` to validator state.
    ///
    /// Returns every detected violation deterministically.
    pub fn validate(&mut self, event: &ActionEvent) -> Result<(), Vec<SequenceViolation>> {
        let mut violations = Vec::new();

        if let Err(v) = validate_action(&event.action) {
            violations.push(SequenceViolation::InvalidAction(v));
        }

        let fingerprint = action_fingerprint(&event.action);
        let triple = (event.sequence, event.timestamp_ms, fingerprint);
        if self.config.replay_window > 0 && self.ring.contains(&triple) {
            violations.push(SequenceViolation::ReplayDetected {
                sequence: event.sequence,
                timestamp_ms: event.timestamp_ms,
                fingerprint,
            });
        }

        if let Some(previous) = self.last_sequence
            && event.sequence <= previous
        {
            violations.push(SequenceViolation::SequenceNotIncreasing {
                previous,
                current: event.sequence,
            });
        }

        if let Some(previous) = self.last_timestamp {
            let regressed = if self.config.allow_equal_timestamp {
                event.timestamp_ms < previous
            } else {
                event.timestamp_ms <= previous
            };
            if regressed {
                violations.push(SequenceViolation::TimestampRegressed {
                    previous,
                    current: event.timestamp_ms,
                });
            } else if let Some(max_gap_ms) = self.config.max_timestamp_gap_ms
                && event.timestamp_ms.saturating_sub(previous) > max_gap_ms
            {
                violations.push(SequenceViolation::TimestampGapExceeded {
                    previous,
                    current: event.timestamp_ms,
                    max_gap_ms,
                });
            }
        }

        if !violations.is_empty() {
            return Err(violations);
        }

        self.last_sequence = Some(event.sequence);
        self.last_timestamp = Some(event.timestamp_ms);

        if self.config.replay_window > 0 {
            self.window.push_back(triple);
            self.ring.insert(triple);
            while self.window.len() > self.config.replay_window {
                if let Some(oldest) = self.window.pop_front() {
                    self.ring.remove(&oldest);
                }
            }
        }

        Ok(())
    }

    /// Convenience helper for environments without timestamps: assigns a
    /// deterministic synthetic timestamp (100 ms cadence) from `sequence`.
    pub fn validate_action_sequence(
        &mut self,
        action: &ActionKind,
    ) -> Result<(), Vec<SequenceViolation>> {
        let sequence = self.last_sequence.map_or(1, |s| s.saturating_add(1));
        let timestamp_ms = self.last_timestamp.map_or(0, |t| t.saturating_add(100));
        self.validate(&ActionEvent::new(sequence, timestamp_ms, action.clone()))
    }
}

/// Stateless one-shot validation of a full sequence.
pub fn validate_sequence(
    config: SequenceConfig,
    events: &[ActionEvent],
) -> Result<(), Vec<(usize, SequenceViolation)>> {
    let mut validator = SequenceValidator::new(config);
    let mut all = Vec::new();
    for (index, event) in events.iter().enumerate() {
        if let Err(violations) = validator.validate(event) {
            all.extend(violations.into_iter().map(|v| (index, v)));
        }
    }
    if all.is_empty() { Ok(()) } else { Err(all) }
}
