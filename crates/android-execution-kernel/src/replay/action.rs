//! Action and screen data model for the replay guard.

use std::hash::{Hash, Hasher};

/// Maximum accepted touch coordinate magnitude (in pixels).
pub const MAX_COORDINATE: i32 = 100_000;

/// A single deterministic Android UI action.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum ActionKind {
    /// Raw coordinate tap.
    Tap { x: i32, y: i32 },
    /// Tap on an accessibility node, optionally carrying its visible label.
    TapNode {
        node_id: String,
        label: Option<String>,
    },
    /// Swipe between two coordinates.
    Swipe {
        from: (i32, i32),
        to: (i32, i32),
        duration_ms: u32,
    },
    /// Text entry into an optional field name.
    TextInput { field: Option<String>, text: String },
    /// Hardware/software key press.
    KeyPress { key: String },
    /// Relative scroll in pixels.
    Scroll { dx: i32, dy: i32 },
    /// Launch another package.
    OpenApp { package: String },
    /// System back.
    Back,
    /// System home.
    Home,
    /// System recents.
    Recents,
    /// Explicit idle wait.
    Wait { ms: u64 },
    /// Command or key that presses nothing (rotate, push a file, TAB, volume).
    Command { name: String },
}

/// Structural validation failure for an action.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ActionViolation {
    CoordinateOutOfRange { x: i32, y: i32 },
    EmptyNodeId,
    EmptyKey,
    InvalidPackage { package: String },
    EmptyText,
}

impl ActionViolation {
    /// Short stable description used by audit summaries.
    pub fn describe(&self) -> String {
        match self {
            Self::CoordinateOutOfRange { x, y } => {
                format!("coordinate out of range: ({x}, {y})")
            }
            Self::EmptyNodeId => "empty node id".to_string(),
            Self::EmptyKey => "empty key".to_string(),
            Self::InvalidPackage { package } => {
                format!("invalid package: {package}")
            }
            Self::EmptyText => "empty text input".to_string(),
        }
    }
}

fn coord_valid(x: i32, y: i32) -> bool {
    (0..=MAX_COORDINATE).contains(&x) && (0..=MAX_COORDINATE).contains(&y)
}

fn package_valid(package: &str) -> bool {
    !package.is_empty()
        && package.len() <= 255
        && package
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        && !package.starts_with('.')
        && !package.ends_with('.')
        && !package.contains("..")
}

/// Validate invariants that must hold for every action before policy or loop
/// evaluation. Fail closed: callers reject the event when this returns `Err`.
pub fn validate_action(action: &ActionKind) -> Result<(), ActionViolation> {
    match action {
        ActionKind::Tap { x, y } => {
            if coord_valid(*x, *y) {
                Ok(())
            } else {
                Err(ActionViolation::CoordinateOutOfRange { x: *x, y: *y })
            }
        }
        ActionKind::TapNode { node_id, .. } => {
            if node_id.trim().is_empty() {
                Err(ActionViolation::EmptyNodeId)
            } else {
                Ok(())
            }
        }
        ActionKind::Swipe {
            from,
            to,
            duration_ms: _,
        } => {
            if coord_valid(from.0, from.1) && coord_valid(to.0, to.1) {
                Ok(())
            } else {
                let (x, y) = if coord_valid(from.0, from.1) {
                    *to
                } else {
                    *from
                };
                Err(ActionViolation::CoordinateOutOfRange { x, y })
            }
        }
        ActionKind::TextInput { text, .. } => {
            if text.is_empty() {
                Err(ActionViolation::EmptyText)
            } else {
                Ok(())
            }
        }
        ActionKind::KeyPress { key } => {
            if key.trim().is_empty() {
                Err(ActionViolation::EmptyKey)
            } else {
                Ok(())
            }
        }
        ActionKind::Scroll { dx, dy } => {
            if dx.unsigned_abs() <= MAX_COORDINATE as u32
                && dy.unsigned_abs() <= MAX_COORDINATE as u32
            {
                Ok(())
            } else {
                Err(ActionViolation::CoordinateOutOfRange { x: *dx, y: *dy })
            }
        }
        ActionKind::OpenApp { package } => {
            if package_valid(package) {
                Ok(())
            } else {
                Err(ActionViolation::InvalidPackage {
                    package: package.clone(),
                })
            }
        }
        ActionKind::Back
        | ActionKind::Home
        | ActionKind::Recents
        | ActionKind::Wait { .. }
        | ActionKind::Command { .. } => Ok(()),
    }
}

/// An ordered, timestamped action record fed into the guard.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ActionEvent {
    pub sequence: u64,
    pub timestamp_ms: u64,
    pub action: ActionKind,
    /// Hash of the arguments [`ActionKind`] does not carry (hold time, mouse
    /// button, touch plan). Events with different details are not repeats.
    pub detail: u64,
    /// The screen asks for a payment, a transfer or authentication, or nobody
    /// knows what it asks for.
    pub sensitive_screen: bool,
    /// The batch this press belongs to spells out the same press more than
    /// once. It is counted, but not refused as a repeat.
    pub asked_again: bool,
}

impl ActionEvent {
    pub fn new(sequence: u64, timestamp_ms: u64, action: ActionKind) -> Self {
        Self {
            sequence,
            timestamp_ms,
            action,
            detail: 0,
            sensitive_screen: false,
            asked_again: false,
        }
    }

    pub fn with_detail(mut self, detail: u64) -> Self {
        self.detail = detail;
        self
    }

    pub fn on_sensitive_screen(mut self, sensitive: bool) -> Self {
        self.sensitive_screen = sensitive;
        self
    }

    pub fn asked_again(mut self, again: bool) -> Self {
        self.asked_again = again;
        self
    }
}

/// Visible UI context for policy evaluation.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ScreenContext {
    pub package: String,
    pub title: Option<String>,
    pub labels: Vec<String>,
}

impl ScreenContext {
    pub fn new(package: impl Into<String>) -> Self {
        Self {
            package: package.into(),
            title: None,
            labels: Vec::new(),
        }
    }

    pub fn with_title(mut self, title: impl Into<String>) -> Self {
        self.title = Some(title.into());
        self
    }

    pub fn with_labels<I, S>(mut self, labels: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.labels = labels.into_iter().map(Into::into).collect();
        self
    }
}

/// Deterministic 64-bit FNV-1a fingerprint of an action.
///
/// Used by loop detection and replay windows; stable across builds, unlike
/// `DefaultHasher`.
pub fn action_fingerprint(action: &ActionKind) -> u64 {
    struct Fnv64(u64);

    impl Hasher for Fnv64 {
        fn finish(&self) -> u64 {
            self.0
        }

        fn write(&mut self, bytes: &[u8]) {
            for byte in bytes {
                self.0 ^= u64::from(*byte);
                self.0 = self.0.wrapping_mul(0x0000_0100_0000_01b3);
            }
        }
    }

    let mut hasher = Fnv64(0xcbf2_9ce4_8422_2325);
    action.hash(&mut hasher);
    hasher.finish()
}
