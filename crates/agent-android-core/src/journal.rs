//! In-memory 256-entry execution ring buffer and session-wide `TaintTracker`.
//!
//! Records structured metadata (`action`, `target`, `package`, `outcome`, `control_epoch`,
//! `duration_ms`, `error_code`) without EVER persisting raw typed text or secret values.
//! When an operation produces `Outcome::Unknown`, [`TaintTracker`] locks the session
//! (`SESSION_TAINTED`) and flips a lock-free `Arc<AtomicBool>` abort flag until a fresh
//! `observe` clears taint.

use std::collections::VecDeque;
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use fs2::FileExt;
use serde::{Deserialize, Serialize};
use serde_json::json;
use uuid::Uuid;

use crate::error::{CoreError, CoreResult, Outcome};
use crate::runtime_paths::{ensure_private_dir, read_private_bytes, write_private_bytes};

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

/// Directory beside `taint.json` with one locked, empty file per mutation in flight.
pub(crate) const PENDING_DIR: &str = "agent-android-pending";

/// Extension of the file beside a dispatch record that says what was sent and at what.
const TARGET_EXT: &str = "target";

/// Written before a mutation is sent: its outcome is still owed. Unless
/// [`TaintTracker::end_dispatch`] removes it, it outlives this value unlocked and every process
/// using the runtime directory is tainted, however the sender went away.
#[derive(Debug)]
pub struct Dispatch {
    path: PathBuf,
    /// Locked for as long as the sender is at work.
    file: File,
    /// Serial hash of the quarantine that losing this outcome owes.
    quarantine: Option<String>,
    /// This program's turn at the device, held until the outcome has been recorded.
    turn: Option<File>,
}

impl Dispatch {
    /// Keep `turn` for as long as this mutation is under way.
    pub(crate) fn hold(mut self, turn: Option<File>) -> Self {
        self.turn = turn;
        self
    }

    /// Note on the record, before HID input is sent, that losing its outcome owes a quarantine:
    /// see [`crate::quarantine::HIDInputQuarantine::settle`].
    pub(crate) fn owe_quarantine(
        &mut self,
        serial_hash: &str,
        action: &str,
    ) -> std::io::Result<()> {
        self.file
            .write_all(format!("{serial_hash}\n{action}").as_bytes())?;
        self.file.sync_all()?;
        self.quarantine = Some(serial_hash.to_string());
        Ok(())
    }

    /// Note what is being sent and at what, for whoever finds it unfinished.
    pub(crate) fn describe(&self, action: &str, target: &str) {
        // Only the message needs it: without it the record blocks just the same.
        let _ = write_private_bytes(
            &self.path.with_extension(TARGET_EXT),
            format!("{action}\n{target}").as_bytes(),
        );
    }

    pub(crate) fn owes_quarantine(&self) -> Option<&str> {
        self.quarantine.as_deref()
    }
}

fn create_dispatch(dir: &Path) -> CoreResult<Dispatch> {
    ensure_private_dir(dir)?;
    let id = Uuid::new_v4().simple().to_string();
    let path = dir.join(&id);
    // Locked before it gets the name that others look at.
    let unnamed = dir.join(format!(".{id}"));
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let file = options.open(&unnamed)?;
    let named = file
        .lock_exclusive()
        .and_then(|()| file.sync_all())
        .and_then(|()| std::fs::rename(&unnamed, &path));
    if let Err(err) = named {
        let _ = std::fs::remove_file(&unnamed);
        return Err(err.into());
    }
    // Not every platform can sync a directory.
    if let Ok(dir) = File::open(dir) {
        let _ = dir.sync_all();
    }
    Ok(Dispatch {
        path,
        file,
        quarantine: None,
        turn: None,
    })
}

/// How long a program waits for another one to finish acting on the same device.
pub(crate) const TURN_WAIT: Duration = Duration::from_secs(30);

/// The dispatch records beside `taint` that nobody holds: their sender died, was cancelled or
/// could not save the taint.
pub(crate) fn orphaned_dispatches(taint: &Path) -> std::io::Result<Vec<PathBuf>> {
    let gone = |err: &std::io::Error| err.kind() == std::io::ErrorKind::NotFound;
    let entries = match std::fs::read_dir(taint.with_file_name(PENDING_DIR)) {
        Ok(entries) => entries,
        Err(err) if gone(&err) => return Ok(Vec::new()),
        Err(err) => return Err(err),
    };
    let mut orphaned = Vec::new();
    for entry in entries {
        let path = entry?.path();
        // Only names this program gives: not one still being created, nor a file of the user's.
        let ours = path
            .file_name()
            .and_then(|name| name.to_str())
            .is_some_and(|name| Uuid::try_parse(name).is_ok() && name.len() == 32);
        if !ours {
            continue;
        }
        let file = match File::open(&path) {
            Ok(file) => file,
            Err(err) if gone(&err) => continue,
            Err(err) => return Err(err),
        };
        // The second look is for a sender that removed it and let go since it was listed.
        if FileExt::try_lock_shared(&file).is_ok() && path.try_exists()? {
            orphaned.push(path);
        }
    }
    Ok(orphaned)
}

/// Drop a dispatch record, and first what it says, so that what is left by a failure still blocks.
fn remove_record(record: &Path) {
    let _ = std::fs::remove_file(record.with_extension(TARGET_EXT));
    let _ = std::fs::remove_file(record);
}

/// Whether `state` is on disk, read back, so that it will outlive this process.
fn saved(path: &Path, state: &TaintState) -> bool {
    serde_json::to_vec_pretty(state).is_ok_and(|bytes| {
        write_private_bytes(path, &bytes).is_ok()
            && matches!(read_private_bytes(path), Ok(Some(read)) if read == bytes)
    })
}

/// Session-wide taint tracker paired with a lock-free `Arc<AtomicBool>` abort signal
/// suitable for QuickJS interrupt handlers, with optional `0600` disk persistence (`taint.json`).
#[derive(Debug)]
pub struct TaintTracker {
    state: Mutex<TaintState>,
    abort: Arc<AtomicBool>,
    path: Option<PathBuf>,
    /// The taint in memory never reached the disk, so what the disk says does not count.
    unsaved: AtomicBool,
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
            state: Mutex::new(TaintState::default()),
            abort: Arc::new(AtomicBool::new(false)),
            path: None,
            unsaved: AtomicBool::new(false),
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
        let tracker = Self {
            abort: Arc::new(AtomicBool::new(initial.tainted)),
            state: Mutex::new(initial),
            path: Some(path),
            unsaved: AtomicBool::new(false),
        };
        // Sets the flags if a mutation was left without an outcome; `assert_clean` reports it.
        let _ = tracker.assert_clean();
        tracker
    }

    /// Wait until no other program is acting on the device `serial_hash`, so that whoever looks
    /// at the screen next sees what the one before did. Held from before the look until the
    /// outcome is recorded. It is a lock of the OS, which lets go of a dead owner's. `None`
    /// without a disk.
    pub(crate) async fn wait_turn(
        &self,
        serial_hash: &str,
        limit: Duration,
    ) -> CoreResult<Option<File>> {
        let Some(path) = &self.path else {
            return Ok(None);
        };
        let dir = path.with_file_name(PENDING_DIR);
        ensure_private_dir(&dir)?;
        let mut options = OpenOptions::new();
        options.write(true).create(true).truncate(false);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        // No dispatch record has such a name.
        let file = options.open(dir.join(format!("turn-{serial_hash}.lock")))?;
        let started = Instant::now();
        loop {
            match FileExt::try_lock_exclusive(&file) {
                Ok(()) => return Ok(Some(file)),
                Err(err) if err.kind() == fs2::lock_contended_error().kind() => {}
                Err(err) => return Err(err.into()),
            }
            if started.elapsed() >= limit {
                return Err(CoreError::coded(
                    "LOCK_WAIT_TIMEOUT",
                    format!(
                        "Nothing was sent: another agent-android program has been acting on this device for {} s. Run the action again once it has finished, or stop that program.",
                        limit.as_secs()
                    ),
                ));
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    /// Write ahead that a mutation is about to be sent. Refused when that cannot be written: an
    /// unknown outcome could then be forgotten with the process. `None` without a disk.
    pub fn begin_dispatch(&self) -> CoreResult<Option<Dispatch>> {
        let Some(path) = &self.path else {
            return Ok(None);
        };
        create_dispatch(&path.with_file_name(PENDING_DIR))
            .map(Some)
            .map_err(|err| {
                CoreError::session_tainted(
                    format!("Nothing was sent: the action could not be recorded first: {err}"),
                    None,
                )
            })
    }

    /// The outcome is known, and recorded if it was unknown: drop the write-ahead record. It stays
    /// if the taint could not be saved, and blocks every process.
    pub fn end_dispatch(&self, dispatch: Option<Dispatch>) {
        if let Some(dispatch) = dispatch
            && !self.unsaved.load(Ordering::SeqCst)
        {
            // A record that cannot be removed only blocks until the next observation.
            remove_record(&dispatch.path);
        }
    }

    fn taint_for_orphan(&self, state: &mut TaintState, record: &Path) {
        let note = std::fs::read_to_string(record.with_extension(TARGET_EXT)).ok();
        let (action, target) = match note.as_deref().and_then(|note| note.split_once('\n')) {
            Some((action, target)) => (action, format!("on {target} ")),
            None => ("dispatch", String::new()),
        };
        state.tainted = true;
        state.action = Some(action.to_string());
        state.reason = Some(format!(
            "an action {target}was sent and its outcome was never recorded"
        ));
        self.abort.store(true, Ordering::SeqCst);
    }

    /// Return a clone of the lock-free `Arc<AtomicBool>` abort flag (true while tainted).
    pub fn abort_flag(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.abort)
    }

    /// Mark the session tainted (e.g., after `Outcome::Unknown`), flipping the abort flag
    /// to `true`, incrementing `generation`, and persisting `0600` `taint.json` when backed by disk.
    pub fn mark_tainted(&self, action: &str, reason: &str, seq: Option<u64>) -> TaintState {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        st.tainted = true;
        st.action = Some(action.to_string());
        st.reason = Some(reason.to_string());
        st.since_seq = seq;
        st.generation = st.generation.saturating_add(1);
        self.abort.store(true, Ordering::SeqCst);
        if let Some(p) = &self.path {
            self.unsaved.store(!saved(p, &st), Ordering::SeqCst);
        }
        st.clone()
    }

    /// Clear taint after a fresh device observation (`observation_id`), reset the abort flag,
    /// and remove the persisted `taint.json` file when backed by disk. A taint that never reached
    /// the disk is first saved and read back; while that fails, or the file cannot be removed, the
    /// session stays tainted.
    pub fn clear_on_observe(&self, observation_id: &str) -> TaintState {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if observation_id.trim().is_empty() {
            return st.clone();
        }
        if let Some(p) = &self.path {
            let Ok(orphaned) = orphaned_dispatches(p) else {
                return st.clone();
            };
            if let Some(record) = orphaned.first()
                && !st.tainted
            {
                self.taint_for_orphan(&mut st, record);
            }
            // A record with a note still owes a quarantine and must not be removed here.
            if orphaned
                .iter()
                .any(|record| !std::fs::metadata(record).is_ok_and(|meta| meta.len() == 0))
            {
                return st.clone();
            }
            if (self.unsaved.load(Ordering::SeqCst) || !orphaned.is_empty()) && !saved(p, &st) {
                return st.clone();
            }
            self.unsaved.store(false, Ordering::SeqCst);
            // A symlink is not ours to remove.
            let removed = match std::fs::symlink_metadata(p) {
                Ok(meta) => !meta.file_type().is_symlink() && std::fs::remove_file(p).is_ok(),
                Err(err) => err.kind() == std::io::ErrorKind::NotFound,
            };
            if !removed {
                return st.clone();
            }
            for record in orphaned {
                // One that stays taints the session again at the next check.
                remove_record(&record);
            }
        }
        st.tainted = false;
        st.reason = None;
        st.action = None;
        st.since_seq = None;
        self.abort.store(false, Ordering::SeqCst);
        st.clone()
    }

    /// Fail closed with `SESSION_TAINTED` (`EXIT_POLICY`) whenever the session is tainted
    /// (re-checking the backing `taint.json` file and dispatch records when configured).
    pub fn assert_clean(&self) -> CoreResult<()> {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(ref p) = self.path {
            if self.unsaved.load(Ordering::SeqCst) {
                // Memory is ahead of the disk: try again, and take nothing from it meanwhile.
                self.unsaved.store(!saved(p, &st), Ordering::SeqCst);
            } else {
                match read_private_bytes(p) {
                    Ok(Some(bytes)) => match serde_json::from_slice::<TaintState>(&bytes) {
                        Ok(loaded) => {
                            self.abort.store(loaded.tainted, Ordering::SeqCst);
                            *st = loaded;
                        }
                        Err(e) => {
                            self.abort.store(true, Ordering::SeqCst);
                            return Err(CoreError::session_tainted(
                                format!("Corrupt taint state file {}: {e}", p.display()),
                                None,
                            ));
                        }
                    },
                    // Another process lifted it.
                    Ok(None) => {
                        if st.tainted {
                            st.tainted = false;
                            st.reason = None;
                            st.action = None;
                            st.since_seq = None;
                            self.abort.store(false, Ordering::SeqCst);
                        }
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
            if !st.tainted {
                match orphaned_dispatches(p) {
                    Ok(orphaned) => {
                        if let Some(record) = orphaned.first() {
                            self.taint_for_orphan(&mut st, record);
                        }
                    }
                    Err(e) => {
                        self.abort.store(true, Ordering::SeqCst);
                        return Err(CoreError::session_tainted(
                            format!("Unreadable dispatch records beside {}: {e}", p.display()),
                            None,
                        ));
                    }
                }
            }
        }
        if st.tainted {
            let act = st.action.as_deref().unwrap_or("unknown");
            let reason = st
                .reason
                .as_deref()
                .unwrap_or("uncertain outcome on device");
            return Err(CoreError::session_tainted(
                format!(
                    "Session is tainted after `{act}` ({reason}); run an `observe` that shows the screen before further mutations; one that comes back blocked or empty does not clear this."
                ),
                Some(json!({
                    "taint": *st,
                })),
            ));
        }
        Ok(())
    }

    /// Return a snapshot of the current taint state.
    pub fn state(&self) -> TaintState {
        self.state.lock().unwrap_or_else(|e| e.into_inner()).clone()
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

    #[tokio::test]
    async fn waiting_for_a_device_ends_with_a_clear_error() {
        let dir = tempfile::tempdir().unwrap();
        let taint = || TaintTracker::with_path(dir.path().join("taint.json"));
        let limit = Duration::from_millis(200);
        let held = taint().wait_turn("one", limit).await.unwrap();
        // Another device is nobody's business.
        assert!(taint().wait_turn("two", limit).await.unwrap().is_some());
        let err = taint().wait_turn("one", limit).await.unwrap_err();
        assert_eq!(err.code(), "LOCK_WAIT_TIMEOUT");
        assert!(err.to_string().contains("Nothing was sent"), "{err}");
        drop(held);
        assert!(taint().wait_turn("one", limit).await.unwrap().is_some());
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

        // Clearing via t2 removes taint.json and t1 re-checking assert_clean() sees clean state
        t2.clear_on_observe("obs_fresh_1");
        assert!(!taint_path.exists());
        t2.assert_clean().unwrap();
        t1.assert_clean().unwrap();
    }
}
