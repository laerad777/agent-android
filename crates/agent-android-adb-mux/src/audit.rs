use std::collections::BTreeMap;
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, SystemTime};

use android_core_platform::audit::{
    ActionSeq, AuditEntry as RingAuditEntry, BoundedAuditRing, MonotonicMs,
};
use android_core_platform::redaction::{REDACTION_MARKER, Redactor};

use crate::ClockSource;
use crate::json;
use crate::util::{system_clock, unix_ms};

const DEFAULT_RING_CAPACITY: usize = 512;

const SENSITIVE_KEYWORDS: &[&str] = &[
    "secret",
    "pin",
    "otp",
    "password",
    "passwd",
    "passphrase",
    "token",
    "credential",
    "auth",
    "cvv",
    "ssn",
    "seed",
    "mnemonic",
    "private_key",
    "api_key",
    "apikey",
    "rrn",
    "resident",
    "resident_registration",
    "주민",
    "등록번호",
    "비밀",
    "인증번호",
    "핀번호",
];

/// Fail-closed sensitivity classifier for structured audit field names.
///
/// Matching is deliberately broad and case-insensitive: any field name that
/// looks like it could carry a secret, PIN, OTP, credential or auth material is
/// masked. Safe fields are only emitted if they do not match.
pub fn is_sensitive_field(key: &str) -> bool {
    let lower = key.to_ascii_lowercase();
    SENSITIVE_KEYWORDS
        .iter()
        .any(|keyword| lower.contains(keyword))
}

/// Fail-closed content sanitizer for arbitrary audit text.
///
/// Delegates to [`android_core_platform::redaction::Redactor`] so all kernel
/// crates share one canonical redaction truth.
pub fn sanitize_content(value: &str) -> String {
    Redactor::new().redact(value)
}

/// Return the masked or content-sanitized value for a metadata field.
pub fn sanitize_field(key: &str, value: &str) -> String {
    if is_sensitive_field(key) {
        REDACTION_MARKER.to_string()
    } else {
        sanitize_content(value)
    }
}

/// Deterministic audit result classification.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum AuditResult {
    Success,
    Failure,
    Timeout,
    Blocked,
    Rejected,
}

impl AuditResult {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Success => "success",
            Self::Failure => "failure",
            Self::Timeout => "timeout",
            Self::Blocked => "blocked",
            Self::Rejected => "rejected",
        }
    }

    pub fn parse(input: &str) -> Option<Self> {
        match input.trim().to_ascii_lowercase().as_str() {
            "success" | "ok" => Some(Self::Success),
            "failure" | "failed" | "error" => Some(Self::Failure),
            "timeout" => Some(Self::Timeout),
            "blocked" => Some(Self::Blocked),
            "rejected" => Some(Self::Rejected),
            _ => None,
        }
    }
}

impl fmt::Display for AuditResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// One action audit record.
#[derive(Clone, PartialEq, Eq)]
pub struct AuditEntry {
    pub serial: String,
    pub action: String,
    pub duration: Duration,
    pub result: AuditResult,
    pub detail: Option<String>,
    /// Structured metadata. Sensitive keys are replaced with `[REDACTED]`
    /// and all values are pre-redacted via `Redactor` during serialization.
    pub fields: BTreeMap<String, String>,
}

impl fmt::Debug for AuditEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let redactor = Redactor::new();
        let serial = redactor.redact(&self.serial);
        let action = redactor.redact(&self.action);
        let detail = self.detail.as_deref().map(|d| redactor.redact(d));
        let fields = self.sanitized_fields();
        f.debug_struct("AuditEntry")
            .field("serial", &serial)
            .field("action", &action)
            .field("duration", &self.duration)
            .field("result", &self.result)
            .field("detail", &detail)
            .field("fields", &fields)
            .finish()
    }
}

impl AuditEntry {
    pub fn new(
        serial: impl Into<String>,
        action: impl Into<String>,
        duration: Duration,
        result: AuditResult,
    ) -> Self {
        Self {
            serial: serial.into(),
            action: action.into(),
            duration,
            result,
            detail: None,
            fields: BTreeMap::new(),
        }
    }

    pub fn with_detail(mut self, detail: impl Into<String>) -> Self {
        self.detail = Some(detail.into());
        self
    }

    pub fn with_field(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.fields.insert(key.into(), value.into());
        self
    }

    pub fn with_fields<I, K, V>(mut self, fields: I) -> Self
    where
        I: IntoIterator<Item = (K, V)>,
        K: Into<String>,
        V: Into<String>,
    {
        for (key, value) in fields {
            self.fields.insert(key.into(), value.into());
        }
        self
    }

    /// Fail-closed masked copy of `fields` in deterministic key order.
    pub fn sanitized_fields(&self) -> BTreeMap<String, String> {
        self.fields
            .iter()
            .map(|(key, value)| (key.clone(), sanitize_field(key, value)))
            .collect()
    }

    /// Serialize this record as one deterministic JSONL line (including `\n`).
    ///
    /// Field order is fixed and metadata keys are emitted in sorted order.
    /// Time is supplied by the caller/logger so simulations stay deterministic.
    pub fn to_json_line(&self, seq: u64, timestamp_ms: u64) -> String {
        let duration_ms = self.duration.as_millis().min(u128::from(u64::MAX)) as u64;
        let fields = self.sanitized_fields();
        let mut out = String::with_capacity(192 + self.fields.len() * 32);
        out.push_str("{\"seq\":");
        out.push_str(&seq.to_string());
        out.push_str(",\"timestamp_ms\":");
        out.push_str(&timestamp_ms.to_string());
        out.push_str(",\"serial\":");
        json::push_quoted(&mut out, &sanitize_content(&self.serial));
        out.push_str(",\"action\":");
        json::push_quoted(&mut out, &sanitize_content(&self.action));
        out.push_str(",\"duration_ms\":");
        out.push_str(&duration_ms.to_string());
        out.push_str(",\"result\":");
        json::push_quoted(&mut out, self.result.as_str());
        out.push_str(",\"detail\":");
        match &self.detail {
            Some(detail) => json::push_quoted(&mut out, &sanitize_content(detail)),
            None => out.push_str("null"),
        }
        out.push_str(",\"fields\":{");
        for (index, (key, value)) in fields.iter().enumerate() {
            if index > 0 {
                out.push(',');
            }
            json::push_quoted(&mut out, key);
            out.push(':');
            json::push_quoted(&mut out, value);
        }
        out.push_str("}}\n");
        out
    }
}

struct AuditState {
    file: File,
    next_seq: u64,
    last_ring_ts: u64,
    ring: BoundedAuditRing,
}

/// Thread-safe JSONL audit log writer with a bounded redacted in-memory ring.
///
/// Writes are serialized behind a mutex so concurrent records never interleave
/// mid-line; sequence numbers are strictly increasing. File writes go directly
/// to the OS (unbuffered [`File`]), so records are visible immediately.
pub struct AuditLog {
    path: PathBuf,
    clock: ClockSource,
    state: Mutex<AuditState>,
}

impl fmt::Debug for AuditLog {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuditLog")
            .field("path", &self.path)
            .finish_non_exhaustive()
    }
}

impl AuditLog {
    /// Create a fresh log, truncating any existing file and starting at seq 1.
    pub fn new(path: impl Into<PathBuf>) -> io::Result<Self> {
        Self::open_internal(path.into(), false, system_clock(), DEFAULT_RING_CAPACITY)
    }

    /// Create a fresh log with an injectable clock.
    pub fn new_with_clock<F>(path: impl Into<PathBuf>, clock: F) -> io::Result<Self>
    where
        F: Fn() -> SystemTime + Send + Sync + 'static,
    {
        Self::open_internal(
            path.into(),
            false,
            std::sync::Arc::new(clock),
            DEFAULT_RING_CAPACITY,
        )
    }

    /// Append to an existing log, continuing its sequence numbering.
    pub fn open_append(path: impl Into<PathBuf>) -> io::Result<Self> {
        Self::open_internal(path.into(), true, system_clock(), DEFAULT_RING_CAPACITY)
    }

    /// Append to an existing log with an injectable clock.
    pub fn open_append_with_clock<F>(path: impl Into<PathBuf>, clock: F) -> io::Result<Self>
    where
        F: Fn() -> SystemTime + Send + Sync + 'static,
    {
        Self::open_internal(
            path.into(),
            true,
            std::sync::Arc::new(clock),
            DEFAULT_RING_CAPACITY,
        )
    }

    /// Configure the capacity of the bounded in-memory audit ring.
    pub fn with_ring_capacity(self, capacity: usize) -> io::Result<Self> {
        let mut state = self
            .state
            .lock()
            .map_err(|_| io::Error::other("audit log mutex poisoned"))?;
        state.ring = BoundedAuditRing::new(capacity.max(1));
        drop(state);
        Ok(self)
    }

    fn open_internal(
        path: PathBuf,
        append: bool,
        clock: ClockSource,
        ring_capacity: usize,
    ) -> io::Result<Self> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        match fs::symlink_metadata(&path) {
            Ok(meta) if meta.file_type().is_symlink() => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "refusing symlink audit log path",
                ));
            }
            Ok(meta) if !meta.file_type().is_file() => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "audit log path is not a regular file",
                ));
            }
            Ok(_) => {}
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(err) => return Err(err),
        }
        let next_seq = if append {
            let lines = if path.exists() {
                fs::read_to_string(&path)?
                    .lines()
                    .filter(|line| !line.trim().is_empty())
                    .count()
            } else {
                0
            };
            (lines as u64).saturating_add(1)
        } else {
            1
        };
        let mut options = OpenOptions::new();
        options.create(true).write(true);
        if append {
            options.append(true);
        } else {
            options.truncate(true);
        }
        let file = options.open(&path)?;
        Ok(Self {
            path,
            clock,
            state: Mutex::new(AuditState {
                file,
                next_seq,
                last_ring_ts: 0,
                ring: BoundedAuditRing::new(ring_capacity.max(1)),
            }),
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Append one entry, returning its assigned sequence number.
    pub fn record(&self, entry: AuditEntry) -> io::Result<u64> {
        let timestamp_ms = unix_ms((self.clock)());
        let mut state = self
            .state
            .lock()
            .map_err(|_| io::Error::other("audit log mutex poisoned"))?;
        let seq = state.next_seq;
        let line = entry.to_json_line(seq, timestamp_ms);
        state.file.write_all(line.as_bytes())?;
        let ring_ts = state.last_ring_ts.max(timestamp_ms);
        state.last_ring_ts = ring_ts;
        let summary = format!(
            "{} {} {}",
            sanitize_content(&entry.serial),
            sanitize_content(&entry.action),
            entry.result.as_str()
        );
        let _ = state
            .ring
            .push(ActionSeq(seq), MonotonicMs(ring_ts), &summary);
        state.next_seq = seq.saturating_add(1);
        Ok(seq)
    }

    /// Convenience wrapper for a minimal success/failure audit record.
    pub fn record_simple(
        &self,
        serial: &str,
        action: &str,
        duration: Duration,
        result: AuditResult,
    ) -> io::Result<u64> {
        self.record(AuditEntry::new(serial, action, duration, result))
    }

    /// Flush the underlying file to the OS.
    pub fn flush(&self) -> io::Result<()> {
        let mut state = self
            .state
            .lock()
            .map_err(|_| io::Error::other("audit log mutex poisoned"))?;
        state.file.flush()
    }

    /// Number of entries recorded by this handle (including pre-existing
    /// lines when opened in append mode).
    pub fn entry_count(&self) -> io::Result<u64> {
        let state = self
            .state
            .lock()
            .map_err(|_| io::Error::other("audit log mutex poisoned"))?;
        Ok(state.next_seq.saturating_sub(1))
    }

    /// Snapshot of bounded in-memory redacted audit entries.
    pub fn recent_entries(&self) -> io::Result<Vec<RingAuditEntry>> {
        let state = self
            .state
            .lock()
            .map_err(|_| io::Error::other("audit log mutex poisoned"))?;
        Ok(state.ring.entries().iter().cloned().collect())
    }
}

/// Read non-empty lines from an existing JSONL audit log.
pub fn read_audit_lines(path: &Path) -> io::Result<Vec<String>> {
    let text = fs::read_to_string(path)?;
    Ok(text
        .lines()
        .filter(|line| !line.trim().is_empty())
        .map(ToString::to_string)
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::thread;
    use std::time::UNIX_EPOCH;

    struct TempDir {
        path: PathBuf,
    }

    impl TempDir {
        fn new(tag: &str) -> Self {
            let path = std::env::temp_dir().join(format!(
                "adb-mux-audit-test-{tag}-{}",
                crate::util::unique_suffix()
            ));
            fs::create_dir_all(&path).unwrap();
            Self { path }
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    #[test]
    fn sensitive_fields_and_content_use_canonical_redactor() {
        assert!(is_sensitive_field("pin"));
        assert!(is_sensitive_field("OTP_code"));
        assert!(is_sensitive_field("api_key"));
        assert!(is_sensitive_field("resident_registration_number"));
        assert!(is_sensitive_field("인증번호"));
        assert!(!is_sensitive_field("device_serial"));

        assert_eq!(sanitize_field("pin", "123456"), "[REDACTED]");
        assert_eq!(
            sanitize_field("note", "rrn 900101-1234567 and otp=654321"),
            "rrn [REDACTED:RRN] and otp=[REDACTED]"
        );

        let safe_num = sanitize_content("call 0507-0000-1234");
        assert!(!safe_num.contains("0507-0000-1234"));
        assert!(safe_num.contains("[REDACTED"));

        let api_key = sanitize_content("api_key=60249-9434-7809");
        assert!(!api_key.contains("60249-9434-7809"));
        assert!(api_key.contains("[REDACTED]"));

        let url = sanitize_content("https://alice:hunter2@example.com/path");
        assert!(!url.contains("alice:hunter2"));
        assert!(url.contains("[REDACTED]"));

        let card = sanitize_content("card 4111-1111-1111-1111");
        assert!(!card.contains("4111"));
        assert!(card.contains("[REDACTED:CARD]"));
    }

    #[test]
    fn audit_log_writes_deterministic_jsonl_and_bounded_ring() {
        let dir = TempDir::new("jsonl");
        let path = dir.path.join("audit.jsonl");
        let log = AuditLog::new_with_clock(&path, || {
            UNIX_EPOCH + Duration::from_millis(1_700_000_000_000)
        })
        .unwrap()
        .with_ring_capacity(2)
        .unwrap();

        let first = log
            .record(
                AuditEntry::new(
                    "S21",
                    "sms.read",
                    Duration::from_millis(8),
                    AuditResult::Success,
                )
                .with_field("sender", "friend")
                .with_field("otp", "007007"),
            )
            .unwrap();
        let second = log
            .record_simple(
                "G7",
                "health.ping",
                Duration::from_millis(3),
                AuditResult::Failure,
            )
            .unwrap();
        let third = log
            .record_simple(
                "S8",
                "battery.poll",
                Duration::from_millis(2),
                AuditResult::Success,
            )
            .unwrap();
        assert_eq!((first, second, third), (1, 2, 3));
        assert_eq!(log.entry_count().unwrap(), 3);

        // Ring is bounded to capacity 2.
        let recent = log.recent_entries().unwrap();
        assert_eq!(recent.len(), 2);
        assert_eq!(recent[0].seq, ActionSeq(2));
        assert_eq!(recent[1].seq, ActionSeq(3));

        let lines = read_audit_lines(&path).unwrap();
        assert_eq!(lines.len(), 3);
        assert!(lines[0].contains("\"seq\":1,"));
        assert!(lines[0].contains("\"timestamp_ms\":1700000000000,"));
        assert!(lines[0].contains("\"otp\":\"[REDACTED]\""));
        assert!(!lines[0].contains("007007"));
        assert!(!lines[0].contains("[MASKED]"));
    }

    #[test]
    fn concurrent_records_do_not_interleave() {
        let dir = TempDir::new("concurrent");
        let path = dir.path.join("audit.jsonl");
        let log = Arc::new(AuditLog::new(&path).unwrap());
        let mut handles = Vec::new();
        for thread_index in 0..6u64 {
            let log = Arc::clone(&log);
            handles.push(thread::spawn(move || {
                for record_index in 0..10u64 {
                    let entry = AuditEntry::new(
                        format!("dev-{}", record_index % 3),
                        "interactive.tap",
                        Duration::from_millis(1),
                        AuditResult::Success,
                    )
                    .with_field("worker", thread_index.to_string())
                    .with_field("pin", "1234");
                    log.record(entry).unwrap();
                }
            }));
        }
        for handle in handles {
            handle.join().unwrap();
        }
        let lines = read_audit_lines(&path).unwrap();
        assert_eq!(lines.len(), 60);
        let mut seqs: Vec<u64> = lines
            .iter()
            .map(|line| {
                let start = line.find("\"seq\":").unwrap() + 6;
                let end = line[start..].find(',').unwrap() + start;
                line[start..end].parse().unwrap()
            })
            .collect();
        seqs.sort_unstable();
        assert_eq!(seqs, (1..=60).collect::<Vec<_>>());
        for line in lines {
            assert!(line.starts_with("{\"seq\":"));
            assert!(line.ends_with('}'));
            assert!(line.contains("\"pin\":\"[REDACTED]\""));
            assert!(!line.contains("1234"));
        }
    }

    #[test]
    fn control_characters_are_escaped_into_one_line() {
        let entry = AuditEntry::new(
            "dev\"ice\nname",
            "action\twith\\slash",
            Duration::from_millis(1),
            AuditResult::Rejected,
        )
        .with_detail("line1\r\nline2\u{0001}");
        let line = entry.to_json_line(1, 0);
        assert_eq!(line.matches('\n').count(), 1);
        assert!(line.ends_with('\n'));
        assert!(line.contains("\\\""));
        assert!(line.contains("\\n"));
        assert!(line.contains("\\t"));
        assert!(line.contains("\\\\"));
        assert!(line.contains("\\u0001"));
    }

    #[test]
    fn result_parse_roundtrip() {
        for result in [
            AuditResult::Success,
            AuditResult::Failure,
            AuditResult::Timeout,
            AuditResult::Blocked,
            AuditResult::Rejected,
        ] {
            assert_eq!(AuditResult::parse(result.as_str()), Some(result));
        }
        assert_eq!(AuditResult::parse("ok"), Some(AuditResult::Success));
        assert_eq!(AuditResult::parse("unknown"), None);
    }
}
