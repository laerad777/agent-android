use std::collections::BTreeMap;
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, SystemTime};

use crate::json;
use crate::util::{system_clock, unix_ms};
use crate::ClockSource;

/// Replacement value written for any sensitive metadata field.
pub const AUDIT_MASK: &str = "[MASKED]";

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

/// Return the masked or original value for a metadata field.
pub fn sanitize_field(key: &str, value: &str) -> String {
    if is_sensitive_field(key) {
        AUDIT_MASK.to_string()
    } else {
        value.to_string()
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
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuditEntry {
    pub serial: String,
    pub action: String,
    pub duration: Duration,
    pub result: AuditResult,
    pub detail: Option<String>,
    /// Structured metadata. Sensitive keys are replaced with [`AUDIT_MASK`]
    /// during serialization regardless of caller-side preparation.
    pub fields: BTreeMap<String, String>,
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
        json::push_quoted(&mut out, &self.serial);
        out.push_str(",\"action\":");
        json::push_quoted(&mut out, &self.action);
        out.push_str(",\"duration_ms\":");
        out.push_str(&duration_ms.to_string());
        out.push_str(",\"result\":");
        json::push_quoted(&mut out, self.result.as_str());
        out.push_str(",\"detail\":");
        match &self.detail {
            Some(detail) => json::push_quoted(&mut out, detail),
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
}

/// Thread-safe JSONL audit log writer.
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
        Self::open_internal(path.into(), false, system_clock())
    }

    /// Create a fresh log with an injectable clock.
    pub fn new_with_clock<F>(path: impl Into<PathBuf>, clock: F) -> io::Result<Self>
    where
        F: Fn() -> SystemTime + Send + Sync + 'static,
    {
        Self::open_internal(path.into(), false, std::sync::Arc::new(clock))
    }

    /// Append to an existing log, continuing its sequence numbering.
    pub fn open_append(path: impl Into<PathBuf>) -> io::Result<Self> {
        Self::open_internal(path.into(), true, system_clock())
    }

    /// Append to an existing log with an injectable clock.
    pub fn open_append_with_clock<F>(path: impl Into<PathBuf>, clock: F) -> io::Result<Self>
    where
        F: Fn() -> SystemTime + Send + Sync + 'static,
    {
        Self::open_internal(path.into(), true, std::sync::Arc::new(clock))
    }

    fn open_internal(path: PathBuf, append: bool, clock: ClockSource) -> io::Result<Self> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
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
            state: Mutex::new(AuditState { file, next_seq }),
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
}

/// Read a JSONL audit file into non-empty lines (trailing newline stripped).
pub fn read_audit_lines(path: impl AsRef<Path>) -> io::Result<Vec<String>> {
    let content = fs::read_to_string(path)?;
    Ok(content
        .lines()
        .filter(|line| !line.trim().is_empty())
        .map(str::to_string)
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::util::unique_suffix;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::Arc;
    use std::thread;
    use std::time::UNIX_EPOCH;

    struct TempDir {
        path: PathBuf,
    }

    impl TempDir {
        fn new(tag: &str) -> Self {
            let path =
                std::env::temp_dir().join(format!("adb-mux-audit-test-{tag}-{}", unique_suffix()));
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
    fn sensitive_field_classification_is_broad() {
        for key in [
            "pin",
            "PIN",
            "user_pin",
            "otp",
            "OTP_CODE",
            "clientSecret",
            "secret",
            "password",
            "access_token",
            "authorization",
            "cvv",
            "ssn",
            "seed_phrase",
            "api_key",
            "private_key",
            "비밀번호",
        ] {
            assert!(is_sensitive_field(key), "expected sensitive: {key}");
        }
        for key in [
            "device_model",
            "serial",
            "priority",
            "wait_ms",
            "amount_krw",
        ] {
            assert!(!is_sensitive_field(key), "expected safe: {key}");
        }
        assert_eq!(sanitize_field("pin", "1234"), AUDIT_MASK);
        assert_eq!(sanitize_field("safe", "value"), "value");
    }

    #[test]
    fn json_line_is_deterministic_sorted_and_masked() {
        let entry = AuditEntry::new(
            "S21+",
            "purchase.approve",
            Duration::from_millis(123),
            AuditResult::Success,
        )
        .with_detail("ok \"quoted\"\nline")
        .with_fields([
            ("z", "last"),
            ("secret", "card-secret-xyz"),
            ("pin", "1234"),
            ("otp", "654321"),
            ("device_model", "Galaxy S21+"),
            ("userPin", "9999"),
            ("OTP_CODE", "111222"),
            ("clientSecret", "tok-abc"),
        ]);

        let line = entry.to_json_line(7, 1_700_000_000_000);
        assert!(line.ends_with("}\n"));
        assert_eq!(line.lines().count(), 1);
        assert!(line.contains("\"seq\":7,"));
        assert!(line.contains("\"timestamp_ms\":1700000000000,"));
        assert!(line.contains("\"serial\":\"S21+\","));
        assert!(line.contains("\"action\":\"purchase.approve\","));
        assert!(line.contains("\"duration_ms\":123,"));
        assert!(line.contains("\"result\":\"success\","));
        assert!(line.contains("\"detail\":\"ok \\\"quoted\\\"\\nline\","));
        assert!(line.contains("\"device_model\":\"Galaxy S21+\""));
        for secret in [
            "card-secret-xyz",
            "1234",
            "654321",
            "9999",
            "111222",
            "tok-abc",
        ] {
            assert!(!line.contains(secret), "secret leaked: {secret}");
        }
        let masked = line.matches(AUDIT_MASK).count();
        assert_eq!(masked, 6, "exactly six sensitive fields must be masked");
        // Metadata keys are emitted in sorted BTreeMap order.
        let keys = [
            "OTP_CODE",
            "clientSecret",
            "device_model",
            "otp",
            "pin",
            "secret",
            "userPin",
            "z",
        ];
        let mut last_index = 0usize;
        for key in keys {
            let needle = format!("\"{key}\":");
            let index = line.find(&needle).expect("field present");
            assert!(index >= last_index, "fields not sorted at {key}");
            last_index = index;
        }
        assert_eq!(line, entry.to_json_line(7, 1_700_000_000_000));
    }

    #[test]
    fn null_detail_and_empty_fields_schema() {
        let entry = AuditEntry::new(
            "S8",
            "health.ping",
            Duration::from_millis(5),
            AuditResult::Timeout,
        );
        let line = entry.to_json_line(1, 42);
        assert!(line.contains("\"detail\":null,\"fields\":{}"));
        assert!(line.contains("\"result\":\"timeout\""));
    }

    #[test]
    fn audit_log_writes_sequential_deterministic_lines() {
        let dir = TempDir::new("seq");
        let path = dir.path.join("audit.jsonl");
        let clock_ms = Arc::new(AtomicU64::new(1_700_000_000_000));
        let clock_handle = Arc::clone(&clock_ms);
        let log = AuditLog::new_with_clock(&path, move || {
            UNIX_EPOCH + Duration::from_millis(clock_handle.fetch_add(10, Ordering::SeqCst))
        })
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
        assert_eq!((first, second), (1, 2));
        assert_eq!(log.entry_count().unwrap(), 2);
        assert_eq!(log.path(), path.as_path());

        let lines = read_audit_lines(&path).unwrap();
        assert_eq!(lines.len(), 2);
        assert!(lines[0].contains("\"seq\":1,"));
        assert!(lines[0].contains("\"timestamp_ms\":1700000000000,"));
        assert!(lines[0].contains("\"otp\":\"[MASKED]\""));
        assert!(!lines[0].contains("007007"));
        assert!(lines[1].contains("\"seq\":2,"));
        assert!(lines[1].contains("\"result\":\"failure\""));

        // Reopening in append mode continues sequence numbers.
        let appended = AuditLog::open_append(&path).unwrap();
        assert_eq!(appended.entry_count().unwrap(), 2);
        let third = appended
            .record_simple(
                "S8",
                "battery.poll",
                Duration::from_millis(2),
                AuditResult::Success,
            )
            .unwrap();
        assert_eq!(third, 3);
        assert_eq!(read_audit_lines(&path).unwrap().len(), 3);

        // Fresh creation truncates.
        let fresh = AuditLog::new(&path).unwrap();
        assert_eq!(fresh.entry_count().unwrap(), 0);
        assert_eq!(
            fresh
                .record_simple("S8", "op", Duration::ZERO, AuditResult::Success)
                .unwrap(),
            1
        );
        assert_eq!(read_audit_lines(&path).unwrap().len(), 1);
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
            assert!(line.contains("\"pin\":\"[MASKED]\""));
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
