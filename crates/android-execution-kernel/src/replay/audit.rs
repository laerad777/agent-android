//! Bounded ring-buffer audit log backed by [`android_core_platform::audit::BoundedAuditRing`].

use std::collections::VecDeque;

use android_core_platform::audit::{ActionSeq, BoundedAuditRing, MonotonicMs};
use android_core_platform::redaction::Redactor;

/// Audit event classification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AuditKind {
    Allowed,
    PolicyBlock,
    LoopBlock,
    SequenceBlock,
    Info,
}

/// One immutable, already-redacted audit record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditEntry {
    pub seq: u64,
    pub timestamp_ms: u64,
    pub kind: AuditKind,
    pub message: String,
    pub redactions: usize,
}

/// Fixed-capacity ring buffer wrapping [`BoundedAuditRing`]. Oldest entries are evicted first.
#[derive(Debug, Clone)]
pub struct AuditLog {
    ring: BoundedAuditRing,
    redactor: Redactor,
    next_seq: u64,
    last_ring_ts: u64,
    dropped: u64,
    entries: VecDeque<AuditEntry>,
}

impl AuditLog {
    /// Create a log with `capacity` retained entries. A zero capacity is
    /// clamped to 1 so the log is always bounded and functional.
    pub fn new(capacity: usize) -> Self {
        Self {
            ring: BoundedAuditRing::new(capacity),
            redactor: Redactor::new(),
            next_seq: 1,
            last_ring_ts: 0,
            dropped: 0,
            entries: VecDeque::new(),
        }
    }

    pub fn capacity(&self) -> usize {
        self.ring.capacity()
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Number of entries evicted because of capacity pressure.
    pub fn dropped(&self) -> u64 {
        self.dropped
    }

    pub fn iter(&self) -> impl Iterator<Item = &AuditEntry> {
        self.entries.iter()
    }

    pub fn snapshot(&self) -> Vec<AuditEntry> {
        self.entries.iter().cloned().collect()
    }

    /// Oldest retained entry.
    pub fn oldest(&self) -> Option<&AuditEntry> {
        self.entries.front()
    }

    /// Most recent entry.
    pub fn newest(&self) -> Option<&AuditEntry> {
        self.entries.back()
    }

    /// Access the underlying canonical [`BoundedAuditRing`].
    pub fn ring(&self) -> &BoundedAuditRing {
        &self.ring
    }

    /// Record a message after redacting all sensitive content through
    /// [`BoundedAuditRing`]. Returns the monotonic audit sequence number.
    pub fn record(&mut self, timestamp_ms: u64, kind: AuditKind, message: &str) -> u64 {
        let seq = self.next_seq;
        self.next_seq = self.next_seq.saturating_add(1);
        let ring_ts = timestamp_ms.max(self.last_ring_ts);
        self.last_ring_ts = ring_ts;

        let redacted = if self
            .ring
            .push(ActionSeq::new(seq), MonotonicMs::new(ring_ts), message)
            .is_ok()
        {
            self.ring
                .entries()
                .back()
                .map(|entry| entry.message().to_string())
                .unwrap_or_else(|| self.redactor.redact(message))
        } else {
            self.redactor.redact(message)
        };

        let redactions = if redacted == message {
            0
        } else {
            let after = redacted.matches("[REDACTED").count();
            let before = message.matches("[REDACTED").count();
            after.saturating_sub(before).max(1)
        };

        let entry = AuditEntry {
            seq,
            timestamp_ms,
            kind,
            message: redacted,
            redactions,
        };
        if self.entries.len() >= self.ring.capacity() && self.entries.pop_front().is_some() {
            self.dropped = self.dropped.saturating_add(1);
        }
        self.entries.push_back(entry);
        seq
    }

    /// Drop all retained entries. Sequence numbers keep increasing so audit
    /// ordering remains monotonic across a clear.
    pub fn clear(&mut self) {
        self.entries.clear();
    }
}
