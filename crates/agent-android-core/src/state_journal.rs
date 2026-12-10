//! Crash-safe `0600` atomic fsync journals for human pause state and reversible device settings.
//!
//! Ensures:
//! 1. `pause.json`: human takeover pauses survive daemon restarts and are enforced even by
//!    `--no-daemon` CLI invocations (fail-closed; only local operator `resume` removes it).
//! 2. `state_journal.json`: original device settings (`stay_on_while_plugged_in`,
//!    `screen_off_timeout`, `zen_mode`, `accelerometer_rotation`, `user_rotation`,
//!    `default_input_method`) are recorded BEFORE mutation and recovered automatically after a
//!    `SIGKILL`/crash or session sleep.

use std::collections::BTreeMap;
use std::fs::{File, OpenOptions};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use chrono::Utc;
use fs2::FileExt;
use serde::{Deserialize, Serialize};

use crate::error::{CoreError, CoreResult};
use crate::runtime_paths::{ensure_private_dir, read_private_bytes, write_private_bytes};

/// Persistent human-takeover pause record stored at `<runtime_dir>/pause.json` (`0600`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PauseRecord {
    pub paused: bool,
    pub reason: Option<String>,
    pub paused_at: String,
}

/// Read persisted pause state from `<runtime_dir>/pause.json` (fails closed if malformed).
pub fn load_pause_record(runtime_dir: &Path) -> Option<PauseRecord> {
    let path = runtime_dir.join("pause.json");
    let bytes = match read_private_bytes(&path) {
        Ok(Some(b)) => b,
        Ok(None) => return None,
        Err(_) => {
            // Symlink or unreadable pause file -> fail closed as paused
            return Some(PauseRecord {
                paused: true,
                reason: Some("Unsafe or unreadable pause.json; failing closed.".into()),
                paused_at: Utc::now().to_rfc3339(),
            });
        }
    };
    match serde_json::from_slice::<PauseRecord>(&bytes) {
        Ok(rec) if rec.paused => Some(rec),
        Ok(_) => None,
        Err(_) => Some(PauseRecord {
            paused: true,
            reason: Some("Corrupted pause.json; failing closed until operator resume.".into()),
            paused_at: Utc::now().to_rfc3339(),
        }),
    }
}

/// Atomically persist an active human-takeover pause to `<runtime_dir>/pause.json` (`0600`).
pub fn save_pause_record(runtime_dir: &Path, reason: Option<String>) -> CoreResult<PauseRecord> {
    let rec = PauseRecord {
        paused: true,
        reason: reason.or_else(|| Some("Paused for human takeover.".into())),
        paused_at: Utc::now().to_rfc3339(),
    };
    let path = runtime_dir.join("pause.json");
    let bytes = serde_json::to_vec_pretty(&rec)?;
    write_private_bytes(&path, &bytes)?;
    Ok(rec)
}

/// Remove `<runtime_dir>/pause.json` (operator-only `resume`).
pub fn clear_pause_record(runtime_dir: &Path) -> CoreResult<()> {
    let path = runtime_dir.join("pause.json");
    match std::fs::remove_file(&path) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err.into()),
    }
}

/// Original device settings snapshot for one Android serial before `agent-android` mutates them.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct DeviceSettingsSnapshot {
    /// Original `global/stay_on_while_plugged_in` value (`Some(None)` means key was absent).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stay_on_while_plugged_in: Option<Option<String>>,
    /// Original `system/screen_off_timeout` value.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub screen_off_timeout: Option<Option<String>>,
    /// Original `global/zen_mode` value (`"0"`, `"1"`, `"2"`, `"3"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub zen_mode: Option<String>,
    /// Original `system/accelerometer_rotation` value.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub accelerometer_rotation: Option<Option<String>>,
    /// Original `system/user_rotation` value.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_rotation: Option<Option<String>>,
    /// Original `secure/default_input_method` value.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_input_method: Option<String>,
    /// Original `global/heads_up_notifications_enabled` value (`Some(None)` means key was absent).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub heads_up_notifications_enabled: Option<Option<String>>,
    /// Display IDs whose power was turned OFF (`POWER_MODE_OFF`) and must be restored to ON (`2`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_power_off: Option<Vec<u32>>,
    /// Timestamp of first mutation recorded in this snapshot.
    #[serde(default)]
    pub updated_at: String,
}

impl DeviceSettingsSnapshot {
    pub fn is_empty(&self) -> bool {
        self.stay_on_while_plugged_in.is_none()
            && self.screen_off_timeout.is_none()
            && self.zen_mode.is_none()
            && self.accelerometer_rotation.is_none()
            && self.user_rotation.is_none()
            && self.default_input_method.is_none()
            && self.heads_up_notifications_enabled.is_none()
            && self
                .display_power_off
                .as_ref()
                .is_none_or(|ids| ids.is_empty())
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct JournalFile {
    version: u32,
    devices: BTreeMap<String, DeviceSettingsSnapshot>,
}

/// Crash-safe on-disk journal (`<runtime_dir>/state_journal.json`, `0600`) for reversible device
/// settings across daemon crashes / `SIGKILL`, serialized across threads and processes via an
/// advisory `0600` lockfile (`state_journal.json.lock`).
#[derive(Debug)]
pub struct SettingsJournal {
    runtime_dir: PathBuf,
    path: PathBuf,
    lock_path: PathBuf,
    guard: Mutex<()>,
}

struct JournalFileLock(File);

impl Drop for JournalFileLock {
    fn drop(&mut self) {
        let _ = FileExt::unlock(&self.0);
    }
}

impl SettingsJournal {
    pub fn new(runtime_dir: &Path) -> Self {
        Self {
            runtime_dir: runtime_dir.to_path_buf(),
            path: runtime_dir.join("state_journal.json"),
            lock_path: runtime_dir.join("state_journal.json.lock"),
            guard: Mutex::new(()),
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    fn acquire_file_lock(&self) -> CoreResult<JournalFileLock> {
        ensure_private_dir(&self.runtime_dir)?;
        if let Ok(meta) = std::fs::symlink_metadata(&self.lock_path)
            && meta.file_type().is_symlink()
        {
            return Err(CoreError::policy(
                "UNSAFE_OUTPUT_PATH",
                format!(
                    "Refusing symlink state journal lock file: {}",
                    self.lock_path.display()
                ),
            ));
        }
        let mut opts = OpenOptions::new();
        opts.create(true).read(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let file = opts.open(&self.lock_path)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&self.lock_path, std::fs::Permissions::from_mode(0o600))?;
        }
        file.lock_exclusive()?;
        Ok(JournalFileLock(file))
    }

    fn load_locked(&self) -> CoreResult<JournalFile> {
        match read_private_bytes(&self.path)? {
            Some(bytes) => Ok(serde_json::from_slice(&bytes)?),
            None => Ok(JournalFile {
                version: 1,
                devices: BTreeMap::new(),
            }),
        }
    }

    fn save_locked(&self, mut file: JournalFile) -> CoreResult<()> {
        file.version = 1;
        file.devices.retain(|_, snap| !snap.is_empty());
        if file.devices.is_empty() {
            match std::fs::remove_file(&self.path) {
                Ok(()) => return Ok(()),
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
                Err(err) => return Err(err.into()),
            }
        }
        let bytes = serde_json::to_vec_pretty(&file)?;
        write_private_bytes(&self.path, &bytes)
    }

    /// Record original keep-awake settings if not already snapshotted for `serial`.
    pub fn record_keep_awake(
        &self,
        serial: &str,
        orig_stay: Option<String>,
        orig_timeout: Option<String>,
    ) -> CoreResult<()> {
        let _g = self.guard.lock().unwrap_or_else(|e| e.into_inner());
        let _fl = self.acquire_file_lock()?;
        let mut jf = self.load_locked()?;
        let entry = jf.devices.entry(serial.to_string()).or_default();
        if entry.stay_on_while_plugged_in.is_none() {
            entry.stay_on_while_plugged_in = Some(orig_stay);
        }
        if entry.screen_off_timeout.is_none() {
            entry.screen_off_timeout = Some(orig_timeout);
        }
        entry.updated_at = Utc::now().to_rfc3339();
        self.save_locked(jf)
    }

    /// Clear keep-awake entries after restoring them cleanly.
    pub fn clear_keep_awake(&self, serial: &str) -> CoreResult<()> {
        let _g = self.guard.lock().unwrap_or_else(|e| e.into_inner());
        let _fl = self.acquire_file_lock()?;
        let mut jf = self.load_locked()?;
        if let Some(entry) = jf.devices.get_mut(serial) {
            entry.stay_on_while_plugged_in = None;
            entry.screen_off_timeout = None;
        }
        self.save_locked(jf)
    }

    /// Clear only `stay_on_while_plugged_in` after restoring it cleanly.
    pub fn clear_stay_on_while_plugged_in(&self, serial: &str) -> CoreResult<()> {
        let _g = self.guard.lock().unwrap_or_else(|e| e.into_inner());
        let _fl = self.acquire_file_lock()?;
        let mut jf = self.load_locked()?;
        if let Some(entry) = jf.devices.get_mut(serial) {
            entry.stay_on_while_plugged_in = None;
        }
        self.save_locked(jf)
    }

    /// Clear only `screen_off_timeout` after restoring it cleanly.
    pub fn clear_screen_off_timeout(&self, serial: &str) -> CoreResult<()> {
        let _g = self.guard.lock().unwrap_or_else(|e| e.into_inner());
        let _fl = self.acquire_file_lock()?;
        let mut jf = self.load_locked()?;
        if let Some(entry) = jf.devices.get_mut(serial) {
            entry.screen_off_timeout = None;
        }
        self.save_locked(jf)
    }

    /// Record original `zen_mode` value if not already snapshotted for `serial`.
    pub fn record_zen_mode(&self, serial: &str, orig_zen: String) -> CoreResult<()> {
        let _g = self.guard.lock().unwrap_or_else(|e| e.into_inner());
        let _fl = self.acquire_file_lock()?;
        let mut jf = self.load_locked()?;
        let entry = jf.devices.entry(serial.to_string()).or_default();
        if entry.zen_mode.is_none() {
            entry.zen_mode = Some(orig_zen);
            entry.updated_at = Utc::now().to_rfc3339();
        }
        self.save_locked(jf)
    }

    /// Clear `zen_mode` snapshot after restoring DND cleanly.
    pub fn clear_zen_mode(&self, serial: &str) -> CoreResult<()> {
        let _g = self.guard.lock().unwrap_or_else(|e| e.into_inner());
        let _fl = self.acquire_file_lock()?;
        let mut jf = self.load_locked()?;
        if let Some(entry) = jf.devices.get_mut(serial) {
            entry.zen_mode = None;
        }
        self.save_locked(jf)
    }

    /// Record original rotation settings if not already snapshotted for `serial`.
    pub fn record_rotation(
        &self,
        serial: &str,
        orig_accel: Option<String>,
        orig_user_rot: Option<String>,
    ) -> CoreResult<()> {
        let _g = self.guard.lock().unwrap_or_else(|e| e.into_inner());
        let _fl = self.acquire_file_lock()?;
        let mut jf = self.load_locked()?;
        let entry = jf.devices.entry(serial.to_string()).or_default();
        if entry.accelerometer_rotation.is_none() {
            entry.accelerometer_rotation = Some(orig_accel);
        }
        if entry.user_rotation.is_none() {
            entry.user_rotation = Some(orig_user_rot);
        }
        entry.updated_at = Utc::now().to_rfc3339();
        self.save_locked(jf)
    }

    /// Clear rotation entries after restoring them cleanly.
    pub fn clear_rotation(&self, serial: &str) -> CoreResult<()> {
        let _g = self.guard.lock().unwrap_or_else(|e| e.into_inner());
        let _fl = self.acquire_file_lock()?;
        let mut jf = self.load_locked()?;
        if let Some(entry) = jf.devices.get_mut(serial) {
            entry.accelerometer_rotation = None;
            entry.user_rotation = None;
        }
        self.save_locked(jf)
    }

    /// Clear only `accelerometer_rotation` after restoring it cleanly.
    pub fn clear_accelerometer_rotation(&self, serial: &str) -> CoreResult<()> {
        let _g = self.guard.lock().unwrap_or_else(|e| e.into_inner());
        let _fl = self.acquire_file_lock()?;
        let mut jf = self.load_locked()?;
        if let Some(entry) = jf.devices.get_mut(serial) {
            entry.accelerometer_rotation = None;
        }
        self.save_locked(jf)
    }

    /// Clear only `user_rotation` after restoring it cleanly.
    pub fn clear_user_rotation(&self, serial: &str) -> CoreResult<()> {
        let _g = self.guard.lock().unwrap_or_else(|e| e.into_inner());
        let _fl = self.acquire_file_lock()?;
        let mut jf = self.load_locked()?;
        if let Some(entry) = jf.devices.get_mut(serial) {
            entry.user_rotation = None;
        }
        self.save_locked(jf)
    }

    /// Record original `secure/default_input_method` if not already snapshotted for `serial`.
    pub fn record_default_input_method(&self, serial: &str, orig_ime: String) -> CoreResult<()> {
        let _g = self.guard.lock().unwrap_or_else(|e| e.into_inner());
        let _fl = self.acquire_file_lock()?;
        let mut jf = self.load_locked()?;
        let entry = jf.devices.entry(serial.to_string()).or_default();
        if entry.default_input_method.is_none() {
            entry.default_input_method = Some(orig_ime);
            entry.updated_at = Utc::now().to_rfc3339();
        }
        self.save_locked(jf)
    }

    /// Clear `default_input_method` entry after restoring it cleanly.
    pub fn clear_default_input_method(&self, serial: &str) -> CoreResult<()> {
        let _g = self.guard.lock().unwrap_or_else(|e| e.into_inner());
        let _fl = self.acquire_file_lock()?;
        let mut jf = self.load_locked()?;
        if let Some(entry) = jf.devices.get_mut(serial) {
            entry.default_input_method = None;
        }
        self.save_locked(jf)
    }

    /// Record original `global/heads_up_notifications_enabled` if not already snapshotted.
    pub fn record_heads_up_notifications(
        &self,
        serial: &str,
        orig_heads_up: Option<String>,
    ) -> CoreResult<()> {
        let _g = self.guard.lock().unwrap_or_else(|e| e.into_inner());
        let _fl = self.acquire_file_lock()?;
        let mut jf = self.load_locked()?;
        let entry = jf.devices.entry(serial.to_string()).or_default();
        if entry.heads_up_notifications_enabled.is_none() {
            entry.heads_up_notifications_enabled = Some(orig_heads_up);
            entry.updated_at = Utc::now().to_rfc3339();
        }
        self.save_locked(jf)
    }

    /// Clear `heads_up_notifications_enabled` entry after restoring it cleanly.
    pub fn clear_heads_up_notifications(&self, serial: &str) -> CoreResult<()> {
        let _g = self.guard.lock().unwrap_or_else(|e| e.into_inner());
        let _fl = self.acquire_file_lock()?;
        let mut jf = self.load_locked()?;
        if let Some(entry) = jf.devices.get_mut(serial) {
            entry.heads_up_notifications_enabled = None;
        }
        self.save_locked(jf)
    }

    /// Record that `display_id` power was turned OFF so `sleep_session`/`recover_orphaned_settings`
    /// always restores it to `power_on = true` (`POWER_MODE_NORMAL`).
    pub fn record_display_power(&self, serial: &str, display_id: u32) -> CoreResult<()> {
        let _g = self.guard.lock().unwrap_or_else(|e| e.into_inner());
        let _fl = self.acquire_file_lock()?;
        let mut jf = self.load_locked()?;
        let entry = jf.devices.entry(serial.to_string()).or_default();
        let list = entry.display_power_off.get_or_insert_with(Vec::new);
        if !list.contains(&display_id) {
            list.push(display_id);
        }
        entry.updated_at = Utc::now().to_rfc3339();
        self.save_locked(jf)
    }

    /// Clear `display_id` (or all display IDs if `None`) from `display_power_off` once restored.
    pub fn clear_display_power(&self, serial: &str, display_id: Option<u32>) -> CoreResult<()> {
        let _g = self.guard.lock().unwrap_or_else(|e| e.into_inner());
        let _fl = self.acquire_file_lock()?;
        let mut jf = self.load_locked()?;
        if let Some(entry) = jf.devices.get_mut(serial) {
            match display_id {
                Some(id) => {
                    if let Some(list) = entry.display_power_off.as_mut() {
                        list.retain(|&x| x != id);
                        if list.is_empty() {
                            entry.display_power_off = None;
                        }
                    }
                }
                None => {
                    entry.display_power_off = None;
                }
            }
        }
        self.save_locked(jf)
    }

    /// Take all orphaned snapshots from disk (used on crash recovery or `sleep_session`).
    /// Never wipes the on-disk file if loading/parsing fails.
    pub fn take_all(&self) -> Vec<(String, DeviceSettingsSnapshot)> {
        let _g = self.guard.lock().unwrap_or_else(|e| e.into_inner());
        let Ok(_fl) = self.acquire_file_lock() else {
            return Vec::new();
        };
        let Ok(jf) = self.load_locked() else {
            return Vec::new();
        };
        let items: Vec<_> = jf.devices.into_iter().collect();
        let _ = self.save_locked(JournalFile {
            version: 1,
            devices: BTreeMap::new(),
        });
        items
    }

    /// Peek pending snapshots without clearing (for diagnostics / `doctor` / crash recovery).
    pub fn pending(&self) -> BTreeMap<String, DeviceSettingsSnapshot> {
        self.try_pending().unwrap_or_default()
    }

    /// Peek pending snapshots without clearing, propagating I/O or JSON parse errors.
    pub fn try_pending(&self) -> CoreResult<BTreeMap<String, DeviceSettingsSnapshot>> {
        let _g = self.guard.lock().unwrap_or_else(|e| e.into_inner());
        let _fl = self.acquire_file_lock()?;
        Ok(self.load_locked()?.devices)
    }
}

/// Convert raw Android `zen_mode` numeric string (`"0"`, `"1"`, `"2"`, `"3"`) to `set_dnd` mode name.
pub fn zen_mode_to_dnd_name(raw: &str) -> &'static str {
    match raw.trim() {
        "1" => "priority",
        "2" => "none",
        "3" => "alarms",
        _ => "off",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pause_record_persists_and_clears_atomically() {
        let tmp = tempfile::tempdir().unwrap();
        assert!(load_pause_record(tmp.path()).is_none());
        let saved = save_pause_record(tmp.path(), Some("manual OTP".into())).unwrap();
        assert!(saved.paused);
        let loaded = load_pause_record(tmp.path()).unwrap();
        assert_eq!(loaded.reason.as_deref(), Some("manual OTP"));
        clear_pause_record(tmp.path()).unwrap();
        assert!(load_pause_record(tmp.path()).is_none());
    }

    #[test]
    fn corrupted_pause_record_fails_closed() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::write(tmp.path().join("pause.json"), b"{bad json").unwrap();
        let loaded = load_pause_record(tmp.path()).unwrap();
        assert!(loaded.paused);
    }

    #[test]
    fn settings_journal_preserves_first_snapshot_and_recovers_after_restart() {
        let tmp = tempfile::tempdir().unwrap();
        let j1 = SettingsJournal::new(tmp.path());
        j1.record_keep_awake("dev-1", Some("0".into()), Some("60000".into()))
            .unwrap();
        // Second call must NOT overwrite original value "0"
        j1.record_keep_awake("dev-1", Some("3".into()), Some("999999".into()))
            .unwrap();
        j1.record_zen_mode("dev-1", "1".into()).unwrap();
        j1.record_zen_mode("dev-1", "2".into()).unwrap();
        j1.record_display_power("dev-1", 0).unwrap();
        j1.record_display_power("dev-1", 2).unwrap();
        j1.clear_display_power("dev-1", Some(2)).unwrap();

        // Simulate fresh process after SIGKILL
        let j2 = SettingsJournal::new(tmp.path());
        let recovered = j2.take_all();
        assert_eq!(recovered.len(), 1);
        assert_eq!(recovered[0].0, "dev-1");
        assert_eq!(
            recovered[0].1.stay_on_while_plugged_in,
            Some(Some("0".into()))
        );
        assert_eq!(recovered[0].1.zen_mode.as_deref(), Some("1"));
        assert_eq!(recovered[0].1.display_power_off.as_deref(), Some(&[0][..]));
        assert!(j2.pending().is_empty());
        assert!(!j2.path().exists());
    }

    #[test]
    fn corrupted_journal_propagates_error_without_overwriting_file() {
        let tmp = tempfile::tempdir().unwrap();
        let j = SettingsJournal::new(tmp.path());
        std::fs::write(j.path(), b"{corrupt json").unwrap();

        assert!(j.try_pending().is_err());
        assert!(
            j.record_keep_awake("dev-1", Some("0".into()), None)
                .is_err()
        );
        assert!(j.take_all().is_empty());
        // Original corrupted file must NOT have been wiped or overwritten
        assert_eq!(std::fs::read(j.path()).unwrap(), b"{corrupt json");
    }

    #[test]
    fn granular_per_field_clear_preserves_unrestored_fields() {
        let tmp = tempfile::tempdir().unwrap();
        let j = SettingsJournal::new(tmp.path());
        j.record_keep_awake("dev-1", Some("0".into()), Some("30000".into()))
            .unwrap();
        j.record_rotation("dev-1", Some("1".into()), Some("0".into()))
            .unwrap();
        j.record_display_power("dev-1", 0).unwrap();
        j.record_display_power("dev-1", 2).unwrap();

        j.clear_stay_on_while_plugged_in("dev-1").unwrap();
        j.clear_accelerometer_rotation("dev-1").unwrap();
        j.clear_display_power("dev-1", Some(0)).unwrap();

        let pending = j.try_pending().unwrap();
        let snap = pending.get("dev-1").unwrap();
        assert!(snap.stay_on_while_plugged_in.is_none());
        assert_eq!(snap.screen_off_timeout, Some(Some("30000".into())));
        assert!(snap.accelerometer_rotation.is_none());
        assert_eq!(snap.user_rotation, Some(Some("0".into())));
        assert_eq!(snap.display_power_off.as_deref(), Some(&[2][..]));
    }

    #[cfg(unix)]
    #[test]
    fn advisory_lockfile_refuses_symlink() {
        let tmp = tempfile::tempdir().unwrap();
        let j = SettingsJournal::new(tmp.path());
        std::os::unix::fs::symlink(
            tmp.path().join("other"),
            tmp.path().join("state_journal.json.lock"),
        )
        .unwrap();
        let err = j
            .record_keep_awake("dev-1", Some("0".into()), None)
            .unwrap_err();
        assert_eq!(err.code(), "UNSAFE_OUTPUT_PATH");
        assert_eq!(err.exit_code(), crate::error::EXIT_POLICY);
    }
}
