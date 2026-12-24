//! In-memory 256-entry execution ring buffer and session-wide `TaintTracker`.
//!
//! Records structured metadata (`action`, `target`, `package`, `outcome`, `control_epoch`,
//! `duration_ms`, `error_code`) without EVER persisting raw typed text or secret values.
//! When an operation produces `Outcome::Unknown`, [`TaintTracker`] locks the session
//! (`SESSION_TAINTED`) and flips a lock-free `Arc<AtomicBool>` abort flag until a fresh
//! `observe` clears taint.

use std::collections::VecDeque;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::error::{CoreError, CoreResult, Outcome};
use crate::runtime_paths::{read_private_bytes, write_private_bytes};

/// Default ring-buffer capacity for [`ExecutionJournal`].
pub const DEFAULT_JOURNAL_CAPACITY: usize = 256;

fn now_epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Optional redacted trace metadata attached to a [`JournalEntry`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct JournalRecordExtras {
    pub request_id: Option<String>,
    pub args_summary: Option<String>,
    pub ax_diff_summary: Option<String>,
    pub thumbnail_b64: Option<String>,
}

/// Redacted execution event stored in [`ExecutionJournal`] (never stores raw typed text or secrets).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JournalEntry {
    pub seq: u64,
    pub timestamp_ms: u64,
    pub action: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub package: Option<String>,
    pub outcome: Outcome,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub control_epoch: Option<u64>,
    pub duration_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub args_summary: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ax_diff_summary: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub thumbnail_b64: Option<String>,
}

/// Thread-safe bounded ring buffer (default 256 entries) of recent device execution events.
#[derive(Debug)]
pub struct ExecutionJournal {
    entries: Mutex<VecDeque<JournalEntry>>,
    capacity: usize,
    next_seq: AtomicU64,
}

impl Default for ExecutionJournal {
    fn default() -> Self {
        Self::new()
    }
}

impl ExecutionJournal {
    /// Create a new journal with the default 256-entry ring buffer capacity.
    pub fn new() -> Self {
        Self::with_capacity(DEFAULT_JOURNAL_CAPACITY)
    }

    /// Create a new journal with a custom ring-buffer capacity (clamped to `>= 1`).
    pub fn with_capacity(capacity: usize) -> Self {
        let cap = capacity.max(1);
        Self {
            entries: Mutex::new(VecDeque::with_capacity(cap)),
            capacity: cap,
            next_seq: AtomicU64::new(1),
        }
    }

    /// Append an execution event to the ring buffer, evicting the oldest entry when full.
    #[allow(clippy::too_many_arguments)]
    pub fn record(
        &self,
        action: impl Into<String>,
        target: Option<String>,
        package: Option<String>,
        outcome: Outcome,
        control_epoch: Option<u64>,
        duration_ms: u64,
        error_code: Option<String>,
    ) -> JournalEntry {
        self.record_with_extras(
            action,
            target,
            package,
            outcome,
            control_epoch,
            duration_ms,
            error_code,
            JournalRecordExtras::default(),
        )
    }

    /// Append an execution event with optional redacted trace/timeline metadata.
    #[allow(clippy::too_many_arguments)]
    pub fn record_with_extras(
        &self,
        action: impl Into<String>,
        target: Option<String>,
        package: Option<String>,
        outcome: Outcome,
        control_epoch: Option<u64>,
        duration_ms: u64,
        error_code: Option<String>,
        extras: JournalRecordExtras,
    ) -> JournalEntry {
        let seq = self.next_seq.fetch_add(1, Ordering::Relaxed);
        let entry = JournalEntry {
            seq,
            timestamp_ms: now_epoch_ms(),
            action: action.into(),
            target,
            package,
            outcome,
            control_epoch,
            duration_ms,
            error_code,
            request_id: extras.request_id,
            args_summary: extras.args_summary,
            ax_diff_summary: extras.ax_diff_summary,
            thumbnail_b64: extras.thumbnail_b64,
        };
        let mut guard = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        if guard.len() >= self.capacity {
            guard.pop_front();
        }
        guard.push_back(entry.clone());
        entry
    }

    /// Return up to `limit` most recent entries in chronological order (oldest-to-newest).
    pub fn recent(&self, limit: usize) -> Vec<JournalEntry> {
        if limit == 0 {
            return Vec::new();
        }
        let guard = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        let skip = guard.len().saturating_sub(limit);
        guard.iter().skip(skip).cloned().collect()
    }

    /// Current number of entries retained in the ring buffer.
    pub fn len(&self) -> usize {
        self.entries.lock().unwrap_or_else(|e| e.into_inner()).len()
    }

    /// Whether the ring buffer currently contains zero entries.
    pub fn is_empty(&self) -> bool {
        self.entries
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .is_empty()
    }

    /// Clear all retained entries from the ring buffer.
    pub fn clear(&self) {
        self.entries
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
    }
}

/// Snapshot of the session-wide taint state.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TaintState {
    pub tainted: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub since_seq: Option<u64>,
    pub generation: u64,
}

/// Session-wide taint tracker paired with a lock-free `Arc<AtomicBool>` abort signal
/// suitable for QuickJS interrupt handlers, with optional `0600` disk persistence (`taint.json`).
#[derive(Debug)]
pub struct TaintTracker {
    state: Mutex<Tracked>,
    abort: Arc<AtomicBool>,
    path: Option<PathBuf>,
}

#[derive(Debug)]
struct Tracked {
    taint: TaintState,
    /// This process holds a taint that never reached the disk.
    unsaved: bool,
    /// The last save this process tried was written and read back.
    disk_saves: bool,
}

impl Tracked {
    fn save(&mut self, path: &Path, record: &TaintState) -> CoreResult<()> {
        let saved = serde_json::to_vec_pretty(record)
            .map_err(CoreError::from)
            .and_then(|bytes| save_verified(path, &bytes));
        self.disk_saves = saved.is_ok();
        self.unsaved = saved.is_err() && (self.unsaved || record.tainted);
        saved
    }
}

fn save_verified(path: &Path, bytes: &[u8]) -> CoreResult<()> {
    write_private_bytes(path, bytes)?;
    if read_private_bytes(path)?.as_deref() != Some(bytes) {
        return Err(std::io::Error::other("the file reads back differently").into());
    }
    Ok(())
}

/// Empty an existing record in place. That needs no free space, and an empty record reads as
/// tainted, to other processes and after a restart.
fn empty_record(path: &Path) {
    if std::fs::symlink_metadata(path).is_ok_and(|m| m.is_file()) {
        // If this fails too, only this process knows: `assert_clean` then depends on its probe.
        let _ = std::fs::OpenOptions::new()
            .write(true)
            .truncate(true)
            .open(path);
    }
}

fn not_saved(path: &Path, err: &CoreError) -> CoreError {
    CoreError::session_tainted(
        format!(
            "Cannot save the taint record {}: {err}. Nothing is sent to the device until it can be saved.",
            path.display()
        ),
        None,
    )
}

impl Default for TaintTracker {
    fn default() -> Self {
        Self::new()
    }
}

impl TaintTracker {
    /// Create a clean (untainted) in-memory [`TaintTracker`].
    pub fn new() -> Self {
        Self {
            state: Mutex::new(Tracked {
                taint: TaintState::default(),
                unsaved: false,
                disk_saves: false,
            }),
            abort: Arc::new(AtomicBool::new(false)),
            path: None,
        }
    }

    /// Create a [`TaintTracker`] backed by a persistent `0600` `taint.json` file.
    ///
    /// Loads any existing taint state from `path` on construction (failing closed to tainted
    /// if `path` exists but is unreadable/corrupt/symlinked).
    pub fn with_path(path: PathBuf) -> Self {
        let initial = match read_private_bytes(&path) {
            Ok(Some(bytes)) => match serde_json::from_slice::<TaintState>(&bytes) {
                Ok(loaded) => loaded,
                Err(e) => TaintState {
                    tainted: true,
                    reason: Some(format!("Corrupt taint state file: {e}")),
                    action: Some("taint_load".into()),
                    since_seq: None,
                    generation: 1,
                },
            },
            Ok(None) => TaintState::default(),
            Err(e) => TaintState {
                tainted: true,
                reason: Some(format!("Unsafe or unreadable taint state file: {e}")),
                action: Some("taint_load".into()),
                since_seq: None,
                generation: 1,
            },
        };
        let tainted = initial.tainted;
        Self {
            state: Mutex::new(Tracked {
                taint: initial,
                unsaved: false,
                disk_saves: false,
            }),
            abort: Arc::new(AtomicBool::new(tainted)),
            path: Some(path),
        }
    }

    /// Return a clone of the lock-free `Arc<AtomicBool>` abort flag (true while tainted).
    pub fn abort_flag(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.abort)
    }

    /// Mark the session tainted (e.g., after `Outcome::Unknown`), flipping the abort flag
    /// to `true`, incrementing `generation`, and persisting `0600` `taint.json` when backed by disk.
    pub fn mark_tainted(&self, action: &str, reason: &str, seq: Option<u64>) -> TaintState {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        st.taint.tainted = true;
        st.taint.action = Some(action.to_string());
        st.taint.reason = Some(reason.to_string());
        st.taint.since_seq = seq;
        st.taint.generation = st.taint.generation.saturating_add(1);
        self.abort.store(true, Ordering::SeqCst);
        if let Some(ref p) = self.path {
            let record = st.taint.clone();
            if st.save(p, &record).is_err() {
                empty_record(p);
            }
        }
        st.taint.clone()
    }

    /// Clear taint after a fresh device observation (`observation_id`) and reset the abort flag.
    /// When backed by disk the session stays tainted unless the clean record is saved.
    pub fn clear_on_observe(&self, observation_id: &str) -> TaintState {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if observation_id.trim().is_empty() {
            return st.taint.clone();
        }
        let clean = TaintState {
            generation: st.taint.generation,
            ..Default::default()
        };
        if let Some(ref p) = self.path {
            let record_tainted = match read_private_bytes(p) {
                Ok(Some(bytes)) => {
                    serde_json::from_slice::<TaintState>(&bytes).map_or(true, |t| t.tainted)
                }
                Ok(None) => false,
                Err(_) => true,
            };
            if (st.taint.tainted || record_tainted) && st.save(p, &clean).is_err() {
                return st.taint.clone();
            }
        }
        st.taint = clean;
        self.abort.store(false, Ordering::SeqCst);
        st.taint.clone()
    }

    /// Fail closed with `SESSION_TAINTED` (`EXIT_POLICY`) whenever the session is tainted
    /// (re-checking the backing `taint.json` file when configured), or the disk does not take a
    /// record that could hold a taint.
    pub fn assert_clean(&self) -> CoreResult<()> {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(ref p) = self.path {
            if st.unsaved {
                let record = st.taint.clone();
                st.save(p, &record).map_err(|e| not_saved(p, &e))?;
            }
            match read_private_bytes(p) {
                Ok(Some(bytes)) => match serde_json::from_slice::<TaintState>(&bytes) {
                    Ok(loaded) => {
                        self.abort.store(loaded.tainted, Ordering::SeqCst);
                        st.taint = loaded;
                    }
                    Err(e) => {
                        self.abort.store(true, Ordering::SeqCst);
                        return Err(CoreError::session_tainted(
                            format!("Corrupt taint state file {}: {e}", p.display()),
                            None,
                        ));
                    }
                },
                // Saved before anything is sent, so that there is a record to empty.
                Ok(None) => {
                    let record = st.taint.clone();
                    st.save(p, &record).map_err(|e| not_saved(p, &e))?;
                }
                Err(e) => {
                    self.abort.store(true, Ordering::SeqCst);
                    return Err(CoreError::session_tainted(
                        format!("Unsafe or unreadable taint state file {}: {e}", p.display()),
                        None,
                    ));
                }
            }
        }
        if st.taint.tainted {
            let act = st.taint.action.as_deref().unwrap_or("unknown");
            let reason = st
                .taint
                .reason
                .as_deref()
                .unwrap_or("uncertain outcome on device");
            return Err(CoreError::session_tainted(
                format!(
                    "Session is tainted after `{act}` ({reason}); run a fresh `observe` before further mutations."
                ),
                Some(json!({
                    "taint": st.taint,
                })),
            ));
        }
        // A clean record left by an earlier process may be one a failed save could not empty:
        // trust it only once this process has saved something here.
        if let Some(ref p) = self.path {
            if !st.disk_saves {
                save_verified(&p.with_extension("probe"), b"ok\n").map_err(|e| not_saved(p, &e))?;
                st.disk_saves = true;
            }
        }
        Ok(())
    }

    /// Return a snapshot of the current taint state.
    pub fn state(&self) -> TaintState {
        let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        st.taint.clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::EXIT_POLICY;

    #[test]
    fn execution_journal_rings_at_256_entries_and_returns_recent() {
        let journal = ExecutionJournal::new();
        assert!(journal.is_empty());
        for idx in 1..=300u64 {
            let entry = journal.record(
                "tap",
                Some(format!("@e{idx}")),
                Some("com.example.app".into()),
                Outcome::Done,
                Some(1),
                idx,
                None,
            );
            assert_eq!(entry.seq, idx);
        }
        assert_eq!(journal.len(), 256);
        let recent_3 = journal.recent(3);
        assert_eq!(recent_3.len(), 3);
        assert_eq!(recent_3[0].seq, 298);
        assert_eq!(recent_3[1].seq, 299);
        assert_eq!(recent_3[2].seq, 300);

        journal.clear();
        assert!(journal.is_empty());
        assert_eq!(journal.recent(10).len(), 0);
    }

    #[test]
    fn taint_tracker_locks_session_and_clears_on_fresh_observe() {
        let tracker = TaintTracker::new();
        let abort = tracker.abort_flag();
        assert!(!abort.load(Ordering::Acquire));
        tracker.assert_clean().unwrap();

        let tainted = tracker.mark_tainted("tap", "adb timeout mid-dispatch", Some(42));
        assert!(tainted.tainted);
        assert_eq!(tainted.generation, 1);
        assert_eq!(tainted.since_seq, Some(42));
        assert!(abort.load(Ordering::Acquire));

        let err = tracker.assert_clean().unwrap_err();
        assert_eq!(err.code(), "SESSION_TAINTED");
        assert_eq!(err.exit_code(), EXIT_POLICY);

        // Blank observation_id must not clear taint
        let still = tracker.clear_on_observe("   ");
        assert!(still.tainted);
        assert!(abort.load(Ordering::Acquire));

        let cleared = tracker.clear_on_observe("obs_43_abcd1234");
        assert!(!cleared.tainted);
        assert_eq!(cleared.generation, 1);
        assert!(!abort.load(Ordering::Acquire));
        tracker.assert_clean().unwrap();
    }

    #[test]
    fn journal_entry_supports_extras_and_deserializes_legacy_json() {
        let legacy = r#"{"seq":7,"timestamp_ms":1700000000000,"action":"tap","outcome":"done","duration_ms":15}"#;
        let parsed: JournalEntry = serde_json::from_str(legacy).unwrap();
        assert_eq!(parsed.seq, 7);
        assert!(parsed.request_id.is_none());
        assert!(parsed.args_summary.is_none());
        assert!(parsed.ax_diff_summary.is_none());
        assert!(parsed.thumbnail_b64.is_none());

        let journal = ExecutionJournal::new();
        let entry = journal.record_with_extras(
            "tap",
            Some("@e1".into()),
            Some("com.android.settings".into()),
            Outcome::Done,
            Some(3),
            42,
            None,
            JournalRecordExtras {
                request_id: Some("req-42".into()),
                args_summary: Some("ref=@e1".into()),
                ax_diff_summary: Some("+1/-0".into()),
                thumbnail_b64: None,
            },
        );
        assert_eq!(entry.request_id.as_deref(), Some("req-42"));
        assert_eq!(entry.args_summary.as_deref(), Some("ref=@e1"));
        assert_eq!(entry.ax_diff_summary.as_deref(), Some("+1/-0"));
    }

    #[test]
    fn taint_tracker_with_path_persists_0600_across_restarts_and_clears_on_observe() {
        let tmp = tempfile::tempdir().unwrap();
        let taint_path = tmp.path().join("taint.json");

        let t1 = TaintTracker::with_path(taint_path.clone());
        t1.assert_clean().unwrap();
        t1.mark_tainted("tap", "adb socket EOF", Some(99));
        assert!(taint_path.exists());

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&taint_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        // Fresh process / TaintTracker instance sees persisted taint
        let t2 = TaintTracker::with_path(taint_path.clone());
        assert!(t2.abort_flag().load(Ordering::Acquire));
        let err = t2.assert_clean().unwrap_err();
        assert_eq!(err.code(), "SESSION_TAINTED");

        // Clearing via t2 saves a clean record and t1 re-checking assert_clean() sees clean state
        t2.clear_on_observe("obs_fresh_1");
        t2.assert_clean().unwrap();
        t1.assert_clean().unwrap();
    }
}
