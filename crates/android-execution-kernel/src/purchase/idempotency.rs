//! One-shot line lock keyed by `(campaign_id, buyer_id, sku_option, line_seq)`.
//!
//! A line that is in progress or already paid can never be reserved again.
//! Only a line explicitly marked failed can be retried, and its attempt count
//! is incremented.

use std::collections::BTreeMap;
use std::fmt;

/// Public code for a duplicate/blocked line.
pub const CODE_BLOCK_DUPLICATE_LINE: &str = "BLOCK_DUPLICATE_LINE";
/// Public code for an invalid line key.
pub const CODE_BLOCK_INVALID_KEY: &str = "BLOCK_INVALID_KEY";
/// Public code for a malformed ledger persistence payload.
pub const CODE_BLOCK_MALFORMED_LEDGER: &str = "BLOCK_MALFORMED_LEDGER";

/// Composite idempotency key for one cart/order line.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LineKey {
    /// Campaign (sale/restock event) identifier.
    pub campaign_id: String,
    /// Buyer/account identifier.
    pub buyer_id: String,
    /// Selected SKU option string.
    pub sku_option: String,
    /// Line sequence number within the order.
    pub line_seq: u64,
}

fn validate_component(value: &str) -> Result<String, IdemError> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Err(IdemError::InvalidKey("key component is empty"));
    }
    if trimmed
        .chars()
        .any(|ch| matches!(ch, '\t' | '\n' | '\r' | '\0'))
    {
        return Err(IdemError::InvalidKey(
            "key component contains a control character",
        ));
    }
    Ok(trimmed.to_string())
}

impl LineKey {
    /// Build a validated key. Empty/control-character components are rejected.
    pub fn new(
        campaign_id: impl Into<String>,
        buyer_id: impl Into<String>,
        sku_option: impl Into<String>,
        line_seq: u64,
    ) -> Result<Self, IdemError> {
        Ok(Self {
            campaign_id: validate_component(&campaign_id.into())?,
            buyer_id: validate_component(&buyer_id.into())?,
            sku_option: validate_component(&sku_option.into())?,
            line_seq,
        })
    }
}

/// Lifecycle of one reserved line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LineState {
    /// Reserved and currently being processed.
    InProgress,
    /// Payment completed.
    Paid,
    /// Attempt failed; retry is allowed.
    Failed,
}

impl LineState {
    /// Stable string representation for ledger persistence.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::InProgress => "IN_PROGRESS",
            Self::Paid => "PAID",
            Self::Failed => "FAILED",
        }
    }

    /// Parse a persisted state string.
    pub fn parse(value: &str) -> Option<Self> {
        match value.trim() {
            "IN_PROGRESS" => Some(Self::InProgress),
            "PAID" => Some(Self::Paid),
            "FAILED" => Some(Self::Failed),
            _ => None,
        }
    }
}

/// Ledger entry for a line key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LedgerEntry {
    /// Current state.
    pub state: LineState,
    /// Number of reserve attempts (>= 1).
    pub attempts: u32,
}

/// Idempotency errors.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IdemError {
    /// Key validation failed.
    InvalidKey(&'static str),
    /// The line is already reserved/in progress.
    DuplicateInProgress,
    /// The line is already paid.
    AlreadyPaid,
    /// The line is not present in the ledger.
    UnknownLine,
    /// A state transition is not allowed from the current state.
    InvalidTransition {
        /// Current state.
        from: LineState,
        /// Attempted action.
        action: &'static str,
    },
    /// A persisted ledger payload is malformed.
    MalformedLedger(&'static str),
}

impl IdemError {
    /// Stable code for CLI/attestation output.
    pub fn code(&self) -> &'static str {
        match self {
            Self::InvalidKey(_) => CODE_BLOCK_INVALID_KEY,
            Self::DuplicateInProgress | Self::AlreadyPaid => CODE_BLOCK_DUPLICATE_LINE,
            Self::UnknownLine => "BLOCK_UNKNOWN_LINE",
            Self::InvalidTransition { .. } => "BLOCK_INVALID_TRANSITION",
            Self::MalformedLedger(_) => CODE_BLOCK_MALFORMED_LEDGER,
        }
    }

    /// True for duplicate-payment blocks (in progress or paid).
    pub fn is_duplicate(&self) -> bool {
        matches!(self, Self::DuplicateInProgress | Self::AlreadyPaid)
    }
}

impl fmt::Display for IdemError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidKey(reason) => write!(f, "invalid line key: {reason}"),
            Self::DuplicateInProgress => f.write_str("line is already in progress"),
            Self::AlreadyPaid => f.write_str("line is already paid"),
            Self::UnknownLine => f.write_str("line is not present in the ledger"),
            Self::InvalidTransition { from, action } => {
                write!(f, "cannot {action} a line in state {}", from.as_str())
            }
            Self::MalformedLedger(reason) => write!(f, "malformed ledger: {reason}"),
        }
    }
}

impl std::error::Error for IdemError {}

/// In-memory idempotency ledger with simple text persistence.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct IdempotencyLedger {
    entries: BTreeMap<LineKey, LedgerEntry>,
}

impl IdempotencyLedger {
    /// Create an empty ledger.
    pub fn new() -> Self {
        Self::default()
    }

    /// Reserve a line. Blocks if `InProgress` or `Paid`; a `Failed` line may
    /// be retried and its attempt counter is incremented.
    pub fn reserve(&mut self, key: &LineKey) -> Result<(), IdemError> {
        match self.entries.get_mut(key) {
            Some(entry) => match entry.state {
                LineState::InProgress => Err(IdemError::DuplicateInProgress),
                LineState::Paid => Err(IdemError::AlreadyPaid),
                LineState::Failed => {
                    entry.state = LineState::InProgress;
                    entry.attempts = entry.attempts.saturating_add(1);
                    Ok(())
                }
            },
            None => {
                self.entries.insert(
                    key.clone(),
                    LedgerEntry {
                        state: LineState::InProgress,
                        attempts: 1,
                    },
                );
                Ok(())
            }
        }
    }

    /// Mark an in-progress line as paid.
    pub fn mark_paid(&mut self, key: &LineKey) -> Result<(), IdemError> {
        let entry = self.entries.get_mut(key).ok_or(IdemError::UnknownLine)?;
        match entry.state {
            LineState::InProgress => {
                entry.state = LineState::Paid;
                Ok(())
            }
            LineState::Paid => Err(IdemError::AlreadyPaid),
            LineState::Failed => Err(IdemError::InvalidTransition {
                from: LineState::Failed,
                action: "mark paid",
            }),
        }
    }

    /// Mark an in-progress line as failed, allowing a later retry.
    pub fn mark_failed(&mut self, key: &LineKey) -> Result<(), IdemError> {
        let entry = self.entries.get_mut(key).ok_or(IdemError::UnknownLine)?;
        match entry.state {
            LineState::InProgress => {
                entry.state = LineState::Failed;
                Ok(())
            }
            other => Err(IdemError::InvalidTransition {
                from: other,
                action: "mark failed",
            }),
        }
    }

    /// Look up the entry for a key.
    pub fn entry(&self, key: &LineKey) -> Option<&LedgerEntry> {
        self.entries.get(key)
    }

    /// Look up the state for a key.
    pub fn state(&self, key: &LineKey) -> Option<LineState> {
        self.entries.get(key).map(|entry| entry.state)
    }

    /// True when the line is already in progress or paid.
    pub fn is_blocked(&self, key: &LineKey) -> bool {
        matches!(
            self.state(key),
            Some(LineState::InProgress | LineState::Paid)
        )
    }

    /// Number of tracked line keys.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// True when the ledger has no entries.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Serialize to a tab-separated line format.
    ///
    /// Columns: `campaign_id`, `buyer_id`, `sku_option`, `line_seq`, `state`,
    /// `attempts`. Entries are emitted in deterministic key order.
    pub fn to_text(&self) -> String {
        let mut out = String::new();
        for (key, entry) in &self.entries {
            use std::fmt::Write;
            let _ = writeln!(
                out,
                "{}\t{}\t{}\t{}\t{}\t{}",
                key.campaign_id,
                key.buyer_id,
                key.sku_option,
                key.line_seq,
                entry.state.as_str(),
                entry.attempts
            );
        }
        out
    }

    /// Parse a ledger from [`Self::to_text`] output.
    pub fn from_text(text: &str) -> Result<Self, IdemError> {
        let mut ledger = Self::new();
        for raw_line in text.lines() {
            let line = raw_line.trim_end_matches('\r');
            if line.is_empty() {
                continue;
            }
            let fields: Vec<&str> = line.split('\t').collect();
            if fields.len() != 6 {
                return Err(IdemError::MalformedLedger(
                    "expected 6 tab-separated fields",
                ));
            }
            let line_seq = fields[3]
                .parse::<u64>()
                .map_err(|_| IdemError::MalformedLedger("line_seq is not a u64"))?;
            let state = LineState::parse(fields[4])
                .ok_or(IdemError::MalformedLedger("unknown line state"))?;
            let attempts = fields[5]
                .parse::<u32>()
                .map_err(|_| IdemError::MalformedLedger("attempts is not a u32"))?;
            if attempts == 0 {
                return Err(IdemError::MalformedLedger("attempts must be >= 1"));
            }
            let key = LineKey::new(fields[0], fields[1], fields[2], line_seq)
                .map_err(|_| IdemError::MalformedLedger("invalid line key"))?;
            if ledger
                .entries
                .insert(key, LedgerEntry { state, attempts })
                .is_some()
            {
                return Err(IdemError::MalformedLedger("duplicate line key"));
            }
        }
        Ok(ledger)
    }
}
