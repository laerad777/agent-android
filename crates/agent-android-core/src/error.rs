//! Honest outcome contract, CLI exit codes (`0/1/2/3/4`), and structured `CoreError`.

use agent_android_protocol::ProtocolError;
use agent_android_vision::VisionError;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use thiserror::Error;

pub const EXIT_OK: i32 = 0;
pub const EXIT_FAILED: i32 = 1;
pub const EXIT_UNKNOWN: i32 = 2;
pub const EXIT_POLICY: i32 = 3;
pub const EXIT_WAIT_TIMEOUT: i32 = 4;

/// Honest delivery outcome contract for every device-facing operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    Done,
    NotSent,
    Unknown,
}

impl Outcome {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Done => "done",
            Self::NotSent => "not_sent",
            Self::Unknown => "unknown",
        }
    }
}

pub type CoreResult<T> = Result<T, CoreError>;

/// Recover a `std::sync::Mutex` guard after poisoning instead of panicking.
///
/// Poison only means a thread panicked while holding the lock; the guarded
/// value remains structurally valid in every crate_core state container, and
/// abandoning it would turn one thread's panic into a permanent process-wide
/// denial of service. This mirrors the pre-existing convention in
/// `approval`, `vlm`, and `steering`.
pub fn lock_recover<'a, T>(
    res: Result<std::sync::MutexGuard<'a, T>, std::sync::PoisonError<std::sync::MutexGuard<'a, T>>>,
) -> std::sync::MutexGuard<'a, T> {
    res.unwrap_or_else(|e| e.into_inner())
}

/// Recover a `std::sync::RwLock` read guard after poisoning (see [`lock_recover`]).
pub fn rw_read_recover<'a, T>(
    res: Result<
        std::sync::RwLockReadGuard<'a, T>,
        std::sync::PoisonError<std::sync::RwLockReadGuard<'a, T>>,
    >,
) -> std::sync::RwLockReadGuard<'a, T> {
    res.unwrap_or_else(|e| e.into_inner())
}

/// Recover a `std::sync::RwLock` write guard after poisoning (see [`lock_recover`]).
pub fn rw_write_recover<'a, T>(
    res: Result<
        std::sync::RwLockWriteGuard<'a, T>,
        std::sync::PoisonError<std::sync::RwLockWriteGuard<'a, T>>,
    >,
) -> std::sync::RwLockWriteGuard<'a, T> {
    res.unwrap_or_else(|e| e.into_inner())
}

/// Compile a statically-known regex pattern without a production `.unwrap()`.
///
/// Every call site passes an immutable literal that is covered by the edge
/// tests; on the (impossible for literals, but still handled) compile error
/// we fall back to a never-matching pattern instead of panicking the host
/// process. Callers that match user-supplied patterns must keep using
/// `Regex::new` with an explicit `Result` instead.
pub fn static_regex(pattern: &str) -> regex::Regex {
    static NEVER: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
    match regex::Regex::new(pattern) {
        Ok(re) => re,
        Err(_) => NEVER
            .get_or_init(|| match regex::Regex::new(r"a^") {
                Ok(re) => re,
                Err(_) => match regex::Regex::new("") {
                    Ok(re) => re,
                    Err(_) => {
                        // Both constant patterns are valid; unreachable in
                        // practice. Spin rather than panic to preserve the
                        // production no-panic invariant.
                        loop {
                            std::hint::spin_loop();
                        }
                    }
                },
            })
            .clone(),
    }
}

#[derive(Debug, Error)]
pub enum CoreError {
    #[error("{message}")]
    Coded {
        code: String,
        message: String,
        outcome: Outcome,
        hint: Option<String>,
        details: Option<Value>,
        is_policy: bool,
    },

    #[error("protocol error: {0}")]
    Protocol(#[from] ProtocolError),

    #[error("vision error: {0}")]
    Vision(#[from] VisionError),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
}

/// Canonical predicate for policy/safety/approval/path/`FLAG_SECURE` refusal error codes that
/// MUST exit with [`EXIT_POLICY`] (`3`).
pub fn is_policy_error_code(code: &str) -> bool {
    matches!(
        code,
        "CONTROL_DISABLED"
            | "PAUSED_BY_HUMAN"
            | "BLOCKED_SENSITIVE_APP"
            | "BLOCKED_APP_LAUNCHER_TAP"
            | "HIDDEN_KEYPAD_BLOCKED"
            | "IRREVERSIBLE_ACTION_BLOCKED"
            | "OUT_OF_SCOPE_APP"
            | "BLOCKED_URI_SCHEME"
            | "OPERATOR_ONLY"
            | "AGENT_SELF_APPROVAL_BLOCKED"
            | "RATE_LIMITED"
            | "SESSION_TAINTED"
            | "EPOCH_MISMATCH"
            | "SECRET_DENIED"
            | "SECRET_NOT_FOUND"
            | "SECRET_SCOPE_DENIED"
            | "SECRET_TRANSPORT_UNSAFE"
            | "INPUT_QUARANTINED"
            | "ESTOP_ACTIVE"
            | "FLAG_SECURE_BLOCKED"
            | "SECURE_WINDOW_ACTIVE"
            | "UNSAFE_OUTPUT_PATH"
            | "DUPLICATE_REQUEST_ID"
            | "WEBVIEW_CDP_BLOCKED"
            | "VLM_NOT_CONFIGURED"
            | "VLM_SENSITIVE_BLOCKED"
            | "VLM_FLAG_SECURE_BLOCKED"
            | "VLM_INSECURE_URL"
            | "SCRIPT_BUDGET_EXCEEDED"
            | "SCRIPT_POLICY_DENIED"
            | "SQLITE_READONLY_VIOLATION"
            | "PASSKEY_REQUIRED"
            | "PASSKEY_VERIFIER_UNCONFIGURED"
            | "PASSKEY_CHALLENGE_UNKNOWN"
            | "PASSKEY_CHALLENGE_REPLAYED"
            | "PASSKEY_CHALLENGE_EXPIRED"
            | "PASSKEY_CHALLENGE_MISMATCH"
            | "PASSKEY_CREDENTIAL_UNKNOWN"
            | "PASSKEY_RP_ID_MISMATCH"
            | "PASSKEY_ORIGIN_MISMATCH"
            | "PASSKEY_USER_NOT_PRESENT"
            | "PASSKEY_USER_NOT_VERIFIED"
            | "PASSKEY_SIGN_COUNT_ROLLBACK"
            | "PASSKEY_SIGNATURE_INVALID"
            | "PASSKEY_SIGNATURE_HIGH_S"
            | "PASSKEY_SIGNATURE_MALFORMED"
            | "PASSKEY_INVALID_CLIENT_DATA"
            | "PASSKEY_INVALID_AUTH_DATA"
    ) || (code.starts_with("APPROVAL_") && code != "APPROVAL_PERSIST_FAILED")
}

/// Returns `true` when a [`ProtocolError`] indicates an ambiguous mid-flight transport failure
/// where a sent command or HID report may already have reached the device (`Outcome::Unknown`,
/// exit code [`EXIT_UNKNOWN`] = `2`).
pub fn is_ambiguous_protocol_error(err: &ProtocolError) -> bool {
    match err {
        ProtocolError::Io(_) => true,
        ProtocolError::Coded { code, .. } => matches!(
            code.as_str(),
            "ADB_TIMEOUT"
                | "ADB_STREAM_ERROR"
                | "ADB_STREAM_TRUNCATED"
                | "ADB_CONNECTION_CLOSED"
                | "ADB_PROTOCOL_FAULT"
                | "HELPER_TIMEOUT"
                | "HELPER_EOF"
                | "HELPER_BAD_RESPONSE"
                | "FAST_MODE_TIMEOUT"
                | "FAST_MODE_POISONED"
                | "FAST_BAD_ACK"
                | "FAST_BAD_FRAME"
                | "FAST_SEQ_MISMATCH"
                | "INPUT_FAST_TIMEOUT"
                | "INPUT_FAST_BAD_FRAME"
                | "RELEASE_ALL_TIMEOUT"
                | "AOA_USB_TRANSFER_ERROR"
        ),
        ProtocolError::Json(_) => false,
    }
}

impl CoreError {
    pub fn coded(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self::Coded {
            code: code.into(),
            message: message.into(),
            outcome: Outcome::NotSent,
            hint: None,
            details: None,
            is_policy: false,
        }
    }

    pub fn policy(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self::Coded {
            code: code.into(),
            message: message.into(),
            outcome: Outcome::NotSent,
            hint: None,
            details: None,
            is_policy: true,
        }
    }

    pub fn policy_with_details(
        code: impl Into<String>,
        message: impl Into<String>,
        details: Value,
    ) -> Self {
        Self::Coded {
            code: code.into(),
            message: message.into(),
            outcome: Outcome::NotSent,
            hint: None,
            details: Some(details),
            is_policy: true,
        }
    }

    pub fn unknown(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self::Coded {
            code: code.into(),
            message: message.into(),
            outcome: Outcome::Unknown,
            hint: Some("Action may have reached the device; observe before retrying.".into()),
            details: None,
            is_policy: false,
        }
    }

    pub fn with_details(
        code: impl Into<String>,
        message: impl Into<String>,
        hint: Option<String>,
        details: Value,
    ) -> Self {
        Self::Coded {
            code: code.into(),
            message: message.into(),
            outcome: Outcome::NotSent,
            hint,
            details: Some(details),
            is_policy: false,
        }
    }

    pub fn with_hint(
        code: impl Into<String>,
        message: impl Into<String>,
        hint: impl Into<String>,
    ) -> Self {
        Self::Coded {
            code: code.into(),
            message: message.into(),
            outcome: Outcome::NotSent,
            hint: Some(hint.into()),
            details: None,
            is_policy: false,
        }
    }

    pub fn session_tainted(message: impl Into<String>, details: Option<Value>) -> Self {
        Self::Coded {
            code: "SESSION_TAINTED".into(),
            message: message.into(),
            outcome: Outcome::NotSent,
            hint: Some(
                "Session is tainted after an unknown outcome; run a fresh `observe` to clear taint before mutating."
                    .into(),
            ),
            details,
            is_policy: true,
        }
    }

    pub fn epoch_mismatch(
        expected_epoch: u64,
        actual_epoch: u64,
        message: impl Into<String>,
    ) -> Self {
        Self::Coded {
            code: "EPOCH_MISMATCH".into(),
            message: message.into(),
            outcome: Outcome::NotSent,
            hint: Some(
                "Re-acquire or inspect `control_lock` status to obtain the current control epoch."
                    .into(),
            ),
            details: Some(json!({
                "expected_epoch": expected_epoch,
                "actual_epoch": actual_epoch,
                "current_epoch": actual_epoch,
            })),
            is_policy: true,
        }
    }

    pub fn code(&self) -> &str {
        match self {
            Self::Coded { code, .. } => code.as_str(),
            Self::Protocol(p) => p.code(),
            Self::Vision(_) => "VISION_ERROR",
            Self::Io(_) => "IO_ERROR",
            Self::Json(_) => "JSON_ERROR",
        }
    }

    pub fn outcome(&self) -> Outcome {
        match self {
            Self::Coded { outcome, .. } => *outcome,
            Self::Protocol(p) if is_ambiguous_protocol_error(p) => Outcome::Unknown,
            _ => Outcome::NotSent,
        }
    }

    pub fn is_policy(&self) -> bool {
        match self {
            Self::Coded {
                code, is_policy, ..
            } => *is_policy || is_policy_error_code(code.as_str()),
            _ => false,
        }
    }

    pub fn exit_code(&self) -> i32 {
        match self {
            Self::Coded {
                code,
                outcome,
                is_policy,
                ..
            } => {
                if *is_policy || is_policy_error_code(code.as_str()) {
                    EXIT_POLICY
                } else if code == "WAIT_TIMEOUT" || code == "LOCK_WAIT_TIMEOUT" {
                    EXIT_WAIT_TIMEOUT
                } else if *outcome == Outcome::Unknown {
                    EXIT_UNKNOWN
                } else {
                    EXIT_FAILED
                }
            }
            Self::Protocol(p) => {
                if matches!(p.code(), "WAIT_TIMEOUT" | "LOCK_WAIT_TIMEOUT") {
                    EXIT_WAIT_TIMEOUT
                } else if is_ambiguous_protocol_error(p) {
                    EXIT_UNKNOWN
                } else {
                    EXIT_FAILED
                }
            }
            _ => EXIT_FAILED,
        }
    }

    pub fn to_json_envelope(&self) -> Value {
        let mut obj = json!({
            "ok": false,
            "outcome": self.outcome().as_str(),
            "error": self.code(),
            "message": self.to_string(),
        });
        if let Some(map) = obj.as_object_mut() {
            match self {
                Self::Coded { hint, details, .. } => {
                    if let Some(h) = hint {
                        map.insert("hint".into(), Value::String(h.clone()));
                    }
                    if let Some(d) = details {
                        map.insert("details".into(), d.clone());
                    }
                }
                Self::Protocol(p) => {
                    if let Some(h) = p.hint() {
                        map.insert("hint".into(), Value::String(h.to_string()));
                    }
                }
                _ => {}
            }
        }
        obj
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn policy_exit_codes_cover_taint_epoch_and_secret_errors() {
        for code in [
            "SESSION_TAINTED",
            "EPOCH_MISMATCH",
            "SECRET_DENIED",
            "SECRET_NOT_FOUND",
            "SECRET_SCOPE_DENIED",
            "INPUT_QUARANTINED",
            "ESTOP_ACTIVE",
        ] {
            let err = CoreError::coded(code, "blocked");
            assert_eq!(
                err.exit_code(),
                EXIT_POLICY,
                "expected EXIT_POLICY for {code}"
            );
        }

        let tainted = CoreError::session_tainted("tainted", Some(json!({ "seq": 7 })));
        assert_eq!(tainted.code(), "SESSION_TAINTED");
        assert_eq!(tainted.exit_code(), EXIT_POLICY);
        assert_eq!(tainted.outcome(), Outcome::NotSent);

        let epoch = CoreError::epoch_mismatch(2, 5, "stale epoch");
        assert_eq!(epoch.code(), "EPOCH_MISMATCH");
        assert_eq!(epoch.exit_code(), EXIT_POLICY);
        let env = epoch.to_json_envelope();
        assert_eq!(env["details"]["expected_epoch"], 2);
        assert_eq!(env["details"]["current_epoch"], 5);
    }

    #[test]
    fn policy_exit_codes_cover_approval_path_launcher_keypad_and_flag_secure() {
        for code in [
            "BLOCKED_APP_LAUNCHER_TAP",
            "HIDDEN_KEYPAD_BLOCKED",
            "AGENT_SELF_APPROVAL_BLOCKED",
            "SECURE_WINDOW_ACTIVE",
            "DUPLICATE_REQUEST_ID",
            "APPROVAL_RECEIPT_REQUIRED",
            "APPROVAL_DENIED_BY_POLICY",
            "APPROVAL_TOKEN_UNKNOWN",
            "APPROVAL_RECEIPT_FORGED",
            "FLAG_SECURE_BLOCKED",
            "UNSAFE_OUTPUT_PATH",
            "SECRET_TRANSPORT_UNSAFE",
            "WEBVIEW_CDP_BLOCKED",
        ] {
            let err = CoreError::coded(code, "refused");
            assert!(is_policy_error_code(code));
            assert!(err.is_policy());
            assert_eq!(
                err.exit_code(),
                EXIT_POLICY,
                "expected EXIT_POLICY for {code}"
            );
        }
        let persist_err = CoreError::coded("APPROVAL_PERSIST_FAILED", "disk full");
        assert!(!is_policy_error_code("APPROVAL_PERSIST_FAILED"));
        assert_eq!(persist_err.exit_code(), EXIT_FAILED);
    }

    #[test]
    fn ambiguous_protocol_errors_map_to_outcome_unknown_and_exit_2() {
        for code in [
            "ADB_TIMEOUT",
            "ADB_STREAM_ERROR",
            "HELPER_TIMEOUT",
            "HELPER_EOF",
            "FAST_MODE_TIMEOUT",
            "INPUT_FAST_TIMEOUT",
            "AOA_USB_TRANSFER_ERROR",
        ] {
            let err = CoreError::Protocol(ProtocolError::coded(code, "mid-flight"));
            assert_eq!(
                err.outcome(),
                Outcome::Unknown,
                "expected Outcome::Unknown for {code}"
            );
            assert_eq!(
                err.exit_code(),
                EXIT_UNKNOWN,
                "expected EXIT_UNKNOWN for {code}"
            );
        }
        let io_proto = CoreError::Protocol(ProtocolError::Io(std::io::Error::new(
            std::io::ErrorKind::BrokenPipe,
            "broken",
        )));
        assert_eq!(io_proto.outcome(), Outcome::Unknown);
        assert_eq!(io_proto.exit_code(), EXIT_UNKNOWN);

        for pre_send in [
            "DEVICE_NOT_FOUND",
            "DEVICE_OFFLINE",
            "ADB_NOT_FOUND",
            "INVALID_PARAMS",
            "UHID_UNAVAILABLE",
        ] {
            let err = CoreError::Protocol(ProtocolError::coded(pre_send, "pre-send"));
            assert_eq!(err.outcome(), Outcome::NotSent);
            assert_eq!(err.exit_code(), EXIT_FAILED);
        }
    }

    #[test]
    fn lock_recover_recovers_poisoned_mutex_instead_of_panicking() {
        let m = std::sync::Arc::new(std::sync::Mutex::new(0u32));
        let m2 = m.clone();
        let _ = std::thread::spawn(move || {
            let _g = m2.lock().unwrap_or_else(|e| e.into_inner());
            panic!("intentional poison for lock_recover test");
        })
        .join();
        // Poisoned: raw .lock().unwrap() would panic; recover must succeed.
        let mut g = lock_recover(m.lock());
        *g = 41;
        assert_eq!(*g, 41);
        drop(g);
        let rw = std::sync::Arc::new(std::sync::RwLock::new(1i64));
        let rw2 = rw.clone();
        let _ = std::thread::spawn(move || {
            let _g = rw2.write().unwrap_or_else(|e| e.into_inner());
            panic!("intentional poison for rw_write_recover test");
        })
        .join();
        assert_eq!(*rw_read_recover(rw.read()), 1);
        *rw_write_recover(rw.write()) = -7;
        assert_eq!(*rw_read_recover(rw.read()), -7);
    }

    #[test]
    fn static_regex_matches_literal_and_falls_back_without_panic_on_bad_pattern() {
        let ok = static_regex(r"^[a-z]+$");
        assert!(ok.is_match("abc"));
        assert!(!ok.is_match("ABC123"));
        // Invalid pattern must degrade gracefully (never-matching), not panic.
        let bad = static_regex("(");
        assert!(!bad.is_match("anything"));
        assert!(!bad.is_match(""));
        let empty_pat = static_regex("");
        assert!(empty_pat.is_match(""));
    }

    #[test]
    fn coded_error_envelope_exit_code_matrix_is_stable() {
        // Empty/unknown code: FAILED, not policy.
        let e = CoreError::coded("", "empty code");
        assert_eq!(e.exit_code(), EXIT_FAILED);
        assert_eq!(e.outcome(), Outcome::NotSent);
        // WAIT_TIMEOUT family wins over generic FAILED even when coded.
        let w = CoreError::coded("WAIT_TIMEOUT", "timed out");
        assert_eq!(w.exit_code(), EXIT_WAIT_TIMEOUT);
        let w2 = CoreError::coded("LOCK_WAIT_TIMEOUT", "timed out");
        assert_eq!(w2.exit_code(), EXIT_WAIT_TIMEOUT);
        // Unknown outcome -> EXIT_UNKNOWN unless policy.
        let u = CoreError::unknown("HID_WRITE_FAILED", "maybe sent");
        assert_eq!(u.exit_code(), EXIT_UNKNOWN);
        assert_eq!(u.outcome(), Outcome::Unknown);
        // Envelope shape survives unicode + control chars via JSON.
        let uni = CoreError::coded("INVALID_PARAMS", "잘못된 값 \u{1} \u{1F600}");
        let env = uni.to_json_envelope();
        let s = serde_json::to_string(&env).unwrap();
        let back: serde_json::Value = serde_json::from_str(&s).unwrap();
        assert_eq!(back["error"], "INVALID_PARAMS");
        assert_eq!(back["ok"], false);
    }
}
