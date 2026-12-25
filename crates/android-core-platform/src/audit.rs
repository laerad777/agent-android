//! Bounded, monotonic, always-redacted audit ring.
//!
//! The ring rejects sequence regressions and timestamp regressions without
//! mutating stored state. Every accepted message passes through [`Redactor`]
//! before it is stored.

use std::collections::VecDeque;
use std::fmt;

use crate::redaction::{Redacted, Redactor};

/// Monotonic action sequence number. Sequence numbers must strictly increase.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ActionSeq(pub u64);

impl ActionSeq {
    /// Construct a sequence number.
    pub const fn new(value: u64) -> Self {
        Self(value)
    }

    /// Return the underlying value.
    pub const fn get(self) -> u64 {
        self.0
    }

    /// Alias for [`ActionSeq::get`].
    pub const fn value(self) -> u64 {
        self.0
    }

    /// Return the next sequence number, or an error on `u64::MAX` overflow.
    pub fn next(self) -> Result<Self, AuditError> {
        self.0
            .checked_add(1)
            .map(Self)
            .ok_or(AuditError::SequenceOverflow)
    }

    /// Validate `candidate` against an optional previous sequence.
    ///
    /// Strictly increasing: equal or lower values are rejected fail-closed.
    pub fn ensure_after(previous: Option<Self>, candidate: Self) -> Result<Self, AuditError> {
        if let Some(prev) = previous {
            if candidate <= prev {
                return Err(AuditError::NonMonotonicSequence {
                    previous: prev.0,
                    proposed: candidate.0,
                });
            }
        }
        Ok(candidate)
    }
}

impl fmt::Display for ActionSeq {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&self.0, f)
    }
}

/// Monotonic millisecond timestamp. Timestamps must not move backwards.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct MonotonicMs(pub u64);

impl MonotonicMs {
    /// Construct a monotonic timestamp.
    pub const fn new(value: u64) -> Self {
        Self(value)
    }

    /// Return the underlying millisecond value.
    pub const fn get(self) -> u64 {
        self.0
    }

    /// Alias for [`MonotonicMs::get`].
    pub const fn value(self) -> u64 {
        self.0
    }

    /// Validate `candidate` against an optional previous timestamp.
    ///
    /// Non-decreasing: a strictly earlier timestamp is rejected fail-closed.
    pub fn ensure_after(previous: Option<Self>, candidate: Self) -> Result<Self, AuditError> {
        if let Some(prev) = previous {
            if candidate < prev {
                return Err(AuditError::NonMonotonicTimestamp {
                    previous: prev.0,
                    proposed: candidate.0,
                });
            }
        }
        Ok(candidate)
    }
}

impl fmt::Display for MonotonicMs {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&self.0, f)
    }
}

/// Errors raised by audit invariants. All are fail-closed: state is unchanged.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuditError {
    /// A sequence number was equal to or lower than the previous one.
    NonMonotonicSequence {
        /// Last accepted sequence value.
        previous: u64,
        /// Rejected candidate value.
        proposed: u64,
    },
    /// A timestamp moved strictly backwards.
    NonMonotonicTimestamp {
        /// Last accepted timestamp value.
        previous: u64,
        /// Rejected candidate value.
        proposed: u64,
    },
    /// Incrementing the sequence would overflow `u64`.
    SequenceOverflow,
}

impl fmt::Display for AuditError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NonMonotonicSequence { previous, proposed } => {
                write!(f, "non-monotonic sequence: {proposed} after {previous}")
            }
            Self::NonMonotonicTimestamp { previous, proposed } => {
                write!(f, "non-monotonic timestamp: {proposed} after {previous}")
            }
            Self::SequenceOverflow => write!(f, "action sequence overflow"),
        }
    }
}

impl std::error::Error for AuditError {}

/// One stored audit entry. The message is always redacted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditEntry {
    /// Monotonic sequence number.
    pub seq: ActionSeq,
    /// Monotonic timestamp in milliseconds.
    pub timestamp: MonotonicMs,
    /// Redacted message text.
    pub message: Redacted<String>,
}

impl AuditEntry {
    /// Borrow the redacted message.
    pub fn message(&self) -> &str {
        self.message.as_str()
    }
}

/// Fixed-capacity FIFO audit ring with monotonic watermarks.
///
/// Capacity is at least one. When full, the oldest entry is dropped on push.
/// A rejected push never mutates entries or watermarks.
#[derive(Debug, Clone)]
pub struct BoundedAuditRing {
    capacity: usize,
    entries: VecDeque<AuditEntry>,
    redactor: Redactor,
    last_seq: Option<ActionSeq>,
    last_timestamp: Option<MonotonicMs>,
}

impl BoundedAuditRing {
    /// Construct a ring with `capacity` slots (clamped to a minimum of 1).
    pub fn new(capacity: usize) -> Self {
        Self {
            capacity: capacity.max(1),
            entries: VecDeque::new(),
            redactor: Redactor::new(),
            last_seq: None,
            last_timestamp: None,
        }
    }

    /// Effective capacity.
    pub fn capacity(&self) -> usize {
        self.capacity
    }

    /// Number of stored entries.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` when no entries are stored.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Borrow stored entries in oldest-to-newest order.
    pub fn entries(&self) -> &VecDeque<AuditEntry> {
        &self.entries
    }

    /// Iterate stored entries in oldest-to-newest order.
    pub fn iter(&self) -> impl Iterator<Item = &AuditEntry> {
        self.entries.iter()
    }

    /// Last accepted sequence number, if any.
    pub fn last_seq(&self) -> Option<ActionSeq> {
        self.last_seq
    }

    /// Last accepted timestamp, if any.
    pub fn last_timestamp(&self) -> Option<MonotonicMs> {
        self.last_timestamp
    }

    /// Validate invariants, redact `message`, and store it.
    ///
    /// Fails closed when `seq` is not strictly greater than the previous
    /// sequence or when `timestamp` is earlier than the previous timestamp.
    /// A full ring evicts the oldest entry (FIFO).
    pub fn push(
        &mut self,
        seq: ActionSeq,
        timestamp: MonotonicMs,
        message: &str,
    ) -> Result<(), AuditError> {
        let seq = ActionSeq::ensure_after(self.last_seq, seq)?;
        let timestamp = MonotonicMs::ensure_after(self.last_timestamp, timestamp)?;
        let redacted = self.redactor.redact(message);
        if self.entries.len() >= self.capacity {
            self.entries.pop_front();
        }
        self.entries.push_back(AuditEntry {
            seq,
            timestamp,
            message: Redacted::new(redacted),
        });
        self.last_seq = Some(seq);
        self.last_timestamp = Some(timestamp);
        Ok(())
    }
}
