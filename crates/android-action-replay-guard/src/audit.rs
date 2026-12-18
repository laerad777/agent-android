//! Bounded ring-buffer audit log with mandatory masking.

use std::collections::VecDeque;

use crate::mask::mask_sensitive_with_count;

/// Audit event classification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AuditKind {
    Allowed,
    PolicyBlock,
    LoopBlock,
    SequenceBlock,
    Info,
}

/// One immutable, already-masked audit record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditEntry {
    pub seq: u64,
    pub timestamp_ms: u64,
    pub kind: AuditKind,
    pub message: String,
    pub redactions: usize,
}

/// Fixed-capacity ring buffer. Oldest entries are evicted first.
#[derive(Debug, Clone)]
pub struct AuditLog {
    capacity: usize,
    next_seq: u64,
    dropped: u64,
    entries: VecDeque<AuditEntry>,
}

impl AuditLog {
    /// Create a log with `capacity` retained entries. A zero capacity is
    /// clamped to 1 so the log is always bounded and functional.
    pub fn new(capacity: usize) -> Self {
        Self {
            capacity: capacity.max(1),
            next_seq: 1,
            dropped: 0,
            entries: VecDeque::new(),
        }
    }

    pub fn capacity(&self) -> usize {
        self.capacity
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

    /// Record a message after masking all sensitive content. Returns the
    /// monotonic audit sequence number.
    pub fn record(&mut self, timestamp_ms: u64, kind: AuditKind, message: &str) -> u64 {
        let seq = self.next_seq;
        self.next_seq = self.next_seq.saturating_add(1);
        let masked = mask_sensitive_with_count(message);
        let entry = AuditEntry {
            seq,
            timestamp_ms,
            kind,
            message: masked.text,
            redactions: masked.redactions,
        };
        if self.entries.len() == self.capacity
            && let Some(evicted) = self.entries.pop_front()
        {
            let _ = evicted;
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
