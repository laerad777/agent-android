//! Deterministic infinite-loop detection: consecutive identical actions and
//! A-B-A-B oscillation.

use crate::action::{ActionKind, action_fingerprint};

/// Loop thresholds. Both thresholds are clamped to at least 2.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoopPolicy {
    /// Number of consecutive identical actions that constitutes a loop.
    /// Default `3`.
    pub exact_repeat_threshold: usize,
    /// Number of A-B cycles before oscillation is flagged. Default `2`
    /// (A-B-A-B).
    pub oscillation_cycles: usize,
}

impl Default for LoopPolicy {
    fn default() -> Self {
        Self {
            exact_repeat_threshold: 3,
            oscillation_cycles: 2,
        }
    }
}

impl LoopPolicy {
    pub fn new(exact_repeat_threshold: usize, oscillation_cycles: usize) -> Self {
        Self {
            exact_repeat_threshold: exact_repeat_threshold.max(2),
            oscillation_cycles: oscillation_cycles.max(2),
        }
    }
}

/// Kind of loop that was detected.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LoopKind {
    ExactRepeat {
        fingerprint: u64,
        count: usize,
    },
    /// The latest action is `current`, alternate is `previous`.
    Oscillation {
        current: u64,
        previous: u64,
        cycles: usize,
        length: usize,
    },
}

impl LoopKind {
    pub fn describe(&self) -> String {
        match self {
            Self::ExactRepeat { fingerprint, count } => {
                format!("exact repeat: fingerprint={fingerprint:016x} count={count}")
            }
            Self::Oscillation {
                current,
                previous,
                cycles,
                length,
            } => format!(
                "oscillation: current={current:016x} previous={previous:016x} cycles={cycles} length={length}"
            ),
        }
    }
}

/// Stateful O(1)-memory loop detector.
#[derive(Debug, Clone)]
pub struct LoopDetector {
    policy: LoopPolicy,
    last: Option<u64>,
    two_back: Option<u64>,
    repeat_count: usize,
    alternating_len: usize,
}

impl Default for LoopDetector {
    fn default() -> Self {
        Self::new(LoopPolicy::default())
    }
}

impl LoopDetector {
    pub fn new(policy: LoopPolicy) -> Self {
        let policy = LoopPolicy::new(policy.exact_repeat_threshold, policy.oscillation_cycles);
        Self {
            policy,
            last: None,
            two_back: None,
            repeat_count: 0,
            alternating_len: 0,
        }
    }

    pub fn policy(&self) -> &LoopPolicy {
        &self.policy
    }

    pub fn reset(&mut self) {
        self.last = None;
        self.two_back = None;
        self.repeat_count = 0;
        self.alternating_len = 0;
    }

    /// Observe an action and return a finding when a loop threshold is hit.
    pub fn observe(&mut self, action: &ActionKind) -> Option<LoopKind> {
        self.observe_fingerprint(action_fingerprint(action))
    }

    /// Observe a precomputed fingerprint.
    pub fn observe_fingerprint(&mut self, fingerprint: u64) -> Option<LoopKind> {
        match self.last {
            None => {
                self.last = Some(fingerprint);
                self.two_back = None;
                self.repeat_count = 1;
                self.alternating_len = 1;
            }
            Some(last) if last == fingerprint => {
                self.repeat_count = self.repeat_count.saturating_add(1);
                self.alternating_len = 1;
                self.two_back = Some(last);
            }
            Some(last) => {
                self.repeat_count = 1;
                if self.two_back == Some(fingerprint) {
                    self.alternating_len = self.alternating_len.saturating_add(1);
                } else {
                    self.alternating_len = 2;
                }
                self.two_back = Some(last);
                self.last = Some(fingerprint);
            }
        }

        if self.repeat_count >= self.policy.exact_repeat_threshold {
            return Some(LoopKind::ExactRepeat {
                fingerprint,
                count: self.repeat_count,
            });
        }

        let required = self.policy.oscillation_cycles.saturating_mul(2);
        if self.alternating_len >= required
            && let (Some(current), Some(previous)) = (self.last, self.two_back)
        {
            return Some(LoopKind::Oscillation {
                current,
                previous,
                cycles: self.alternating_len / 2,
                length: self.alternating_len,
            });
        }

        None
    }
}
