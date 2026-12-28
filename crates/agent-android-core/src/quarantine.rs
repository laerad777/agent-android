//! Persistent cross-process HID input quarantine (`AGENTS.md` safety fail-closed gate).
//!
//! When an anomalous / unsafe HID input state occurs for a device serial, [`HIDInputQuarantine`]
//! atomically persists a `0600` quarantine record under
//! `<runtime_dir>/quarantine/<sha256_prefix(serial)>.quarantine.json` so subsequent CLI
//! invocations and restarted daemons fail closed with `INPUT_QUARANTINED` (`EXIT_POLICY` = 3)
//! until a human operator clears it from a non-agent terminal via [`HIDInputQuarantine::clear_operator_only`].

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use chrono::Utc;
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};

use crate::anti_self_approval::verify_current_process_not_agent_descendant_in_dir;
use crate::error::{CoreError, CoreResult};
use crate::journal::orphaned_dispatches;
use crate::runtime_paths::{ensure_private_dir, read_private_bytes, write_private_bytes};

const QUARANTINE_DIR_NAME: &str = "quarantine";
const SERIAL_HASH_PREFIX_HEX_LEN: usize = 16;

/// Persistent per-device HID quarantine record stored on disk (`0600`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuarantineRecord {
    pub quarantined: bool,
    pub serial_hash: String,
    pub action: String,
    pub reason: String,
    pub tripped_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tripped_epoch: Option<u64>,
}

/// Cross-process persistent HID input quarantine manager.
#[derive(Debug, Clone)]
pub struct HIDInputQuarantine {
    runtime_dir: PathBuf,
    /// Serial hashes whose quarantine this process tried and failed to save.
    unsaved: Arc<Mutex<HashSet<String>>>,
    #[cfg(test)]
    skip_lineage_check_for_test: bool,
}

impl HIDInputQuarantine {
    /// Create a quarantine manager backed by `<runtime_dir>/quarantine/`.
    pub fn new(runtime_dir: PathBuf) -> Self {
        Self {
            runtime_dir,
            unsaved: Arc::default(),
            #[cfg(test)]
            skip_lineage_check_for_test: false,
        }
    }

    #[cfg(test)]
    pub(crate) fn with_skip_lineage_check_for_test(mut self, skip: bool) -> Self {
        self.skip_lineage_check_for_test = skip;
        self
    }

    /// Compute the 16-hex-character SHA-256 prefix for `serial` (never logs raw serials).
    pub fn serial_hash_prefix(serial: &str) -> String {
        let normalized = serial.trim();
        let digest = Sha256::digest(normalized.as_bytes());
        let mut hex = String::with_capacity(SERIAL_HASH_PREFIX_HEX_LEN);
        for byte in digest.iter().take(SERIAL_HASH_PREFIX_HEX_LEN / 2) {
            use std::fmt::Write as _;
            let _ = write!(hex, "{byte:02x}");
        }
        hex
    }

    /// Return the quarantine record file path for `serial`.
    pub fn record_path(&self, serial: &str) -> PathBuf {
        self.path_for_hash(&Self::serial_hash_prefix(serial))
    }

    fn path_for_hash(&self, prefix: &str) -> PathBuf {
        self.runtime_dir
            .join(QUARANTINE_DIR_NAME)
            .join(format!("{prefix}.quarantine.json"))
    }

    /// Return the quarantine directory path (`<runtime_dir>/quarantine`).
    pub fn quarantine_dir(&self) -> PathBuf {
        self.runtime_dir.join(QUARANTINE_DIR_NAME)
    }

    /// Trip the HID quarantine for `serial`, persisting an atomic `0600` record to disk.
    pub fn trip(
        &self,
        serial: &str,
        action: &str,
        reason: &str,
        epoch: Option<u64>,
    ) -> CoreResult<QuarantineRecord> {
        let record = QuarantineRecord {
            quarantined: true,
            serial_hash: Self::serial_hash_prefix(serial),
            action: action.trim().to_string(),
            reason: reason.trim().to_string(),
            tripped_at: Utc::now().to_rfc3339(),
            tripped_epoch: epoch,
        };
        let saved = self.save(&record);
        let mut unsaved = self.unsaved.lock().unwrap_or_else(|e| e.into_inner());
        match saved {
            Ok(()) => {
                unsaved.remove(&record.serial_hash);
                Ok(record)
            }
            Err(err) => {
                unsaved.insert(record.serial_hash);
                Err(err)
            }
        }
    }

    /// Write `record` and read it back.
    fn save(&self, record: &QuarantineRecord) -> CoreResult<()> {
        ensure_private_dir(&self.runtime_dir)?;
        ensure_private_dir(&self.quarantine_dir())?;
        let path = self.path_for_hash(&record.serial_hash);
        let bytes = serde_json::to_vec_pretty(record)?;
        write_private_bytes(&path, &bytes)?;
        if read_private_bytes(&path)? != Some(bytes) {
            return Err(
                std::io::Error::other("the quarantine record reads back differently").into(),
            );
        }
        Ok(())
    }

    /// Whether this process failed to save the quarantine of `serial_hash`.
    pub(crate) fn is_unsaved(&self, serial_hash: &str) -> bool {
        let unsaved = self.unsaved.lock().unwrap_or_else(|e| e.into_inner());
        unsaved.contains(serial_hash)
    }

    /// Save the quarantine owed by each HID input whose outcome was never recorded, because it
    /// could not be saved then or its sender went away, and mark the write-ahead record paid.
    /// Returns what still cannot be saved.
    pub(crate) fn settle(&self) -> CoreResult<Vec<QuarantineRecord>> {
        let mut owed = Vec::new();
        for path in orphaned_dispatches(&self.runtime_dir.join("taint.json"))? {
            let note = match std::fs::read_to_string(&path) {
                Ok(note) => note,
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
                Err(err) => return Err(err.into()),
            };
            // Empty: not a HID input, or paid.
            if note.is_empty() {
                continue;
            }
            // A torn note is from a sender that died before it sent anything.
            if let Some((serial_hash, action)) = note
                .split_once('\n')
                .filter(|(hash, _)| hash.len() == SERIAL_HASH_PREFIX_HEX_LEN)
            {
                let record = QuarantineRecord {
                    quarantined: true,
                    serial_hash: serial_hash.to_string(),
                    action: action.to_string(),
                    reason: "HID input was sent and its outcome was never recorded".into(),
                    tripped_at: Utc::now().to_rfc3339(),
                    tripped_epoch: None,
                };
                if self.save(&record).is_err() {
                    owed.push(record);
                    continue;
                }
                let mut unsaved = self.unsaved.lock().unwrap_or_else(|e| e.into_inner());
                unsaved.remove(serial_hash);
            }
            std::fs::OpenOptions::new()
                .write(true)
                .truncate(true)
                .open(&path)?;
        }
        Ok(owed)
    }

    /// Inspect persisted quarantine state for `serial`.
    ///
    /// Fails closed (returns an active quarantine record) if the quarantine file is a symlink
    /// or contains corrupted JSON.
    pub fn status(&self, serial: &str) -> CoreResult<Option<QuarantineRecord>> {
        self.status_of(Self::serial_hash_prefix(serial))
    }

    /// Every quarantine in force, of whichever device.
    pub fn records(&self) -> CoreResult<Vec<QuarantineRecord>> {
        let mut records = self.settle()?;
        let entries = match std::fs::read_dir(self.quarantine_dir()) {
            Ok(entries) => entries,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(records),
            Err(err) => return Err(err.into()),
        };
        for entry in entries {
            let name = entry?.file_name();
            let Some(hash) = name
                .to_str()
                .and_then(|n| n.strip_suffix(".quarantine.json"))
            else {
                continue;
            };
            if records.iter().any(|r| r.serial_hash == hash) {
                continue;
            }
            records.extend(self.status_of(hash.to_string())?);
        }
        Ok(records)
    }

    fn status_of(&self, serial_hash: String) -> CoreResult<Option<QuarantineRecord>> {
        let path = self.path_for_hash(&serial_hash);
        // What cannot be saved yet quarantines all the same.
        if let Some(record) = self
            .settle()?
            .into_iter()
            .find(|r| r.serial_hash == serial_hash)
        {
            return Ok(Some(record));
        }
        match read_private_bytes(&path) {
            Ok(None) => Ok(None),
            Ok(Some(bytes)) => match serde_json::from_slice::<QuarantineRecord>(&bytes) {
                Ok(rec) if rec.quarantined => Ok(Some(rec)),
                Ok(_) => Ok(None),
                Err(_) => Ok(Some(QuarantineRecord {
                    quarantined: true,
                    serial_hash,
                    action: "unknown".into(),
                    reason: "Corrupted quarantine record; failing closed until operator clear."
                        .into(),
                    tripped_at: Utc::now().to_rfc3339(),
                    tripped_epoch: None,
                })),
            },
            Err(_) => Ok(Some(QuarantineRecord {
                quarantined: true,
                serial_hash,
                action: "unknown".into(),
                reason:
                    "Unsafe or unreadable quarantine file; failing closed until operator clear."
                        .into(),
                tripped_at: Utc::now().to_rfc3339(),
                tripped_epoch: None,
            })),
        }
    }

    /// Fail closed with `INPUT_QUARANTINED` (`EXIT_POLICY` = 3) if `serial` is quarantined.
    pub fn assert_not_quarantined(&self, serial: &str) -> CoreResult<()> {
        if let Some(rec) = self.status(serial)?
            && rec.quarantined
        {
            return Err(CoreError::policy_with_details(
                "INPUT_QUARANTINED",
                format!(
                    "HID input is quarantined for device ({}) after '{}': {}",
                    rec.serial_hash, rec.action, rec.reason
                ),
                json!({
                    "quarantined": true,
                    "serial_hash": rec.serial_hash,
                    "action": rec.action,
                    "reason": rec.reason,
                    "tripped_at": rec.tripped_at,
                    "tripped_epoch": rec.tripped_epoch,
                }),
            ));
        }
        Ok(())
    }

    /// Clear quarantine for `serial` after verifying the caller is NOT an AI agent descendant.
    ///
    /// Returns `Ok(true)` if an existing quarantine file was removed, or `Ok(false)` if none
    /// was present.
    pub fn clear_operator_only(&self, serial: &str) -> CoreResult<bool> {
        #[cfg(test)]
        let skip_lineage = self.skip_lineage_check_for_test;
        #[cfg(not(test))]
        let skip_lineage = false;

        if !skip_lineage {
            verify_current_process_not_agent_descendant_in_dir(None, Some(&self.runtime_dir))?;
        }

        // Paid first, or it would quarantine the device again right after this.
        if !self.settle()?.is_empty() {
            return Err(CoreError::policy(
                "INPUT_QUARANTINED",
                "A quarantine cannot be saved yet; free disk space or fix the runtime directory, then clear it.",
            ));
        }
        let path = self.record_path(serial);
        remove_private_file(&path)
    }
}

fn remove_private_file(path: &Path) -> CoreResult<bool> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(CoreError::coded(
                    "UNSAFE_OUTPUT_PATH",
                    format!("Refusing symlink quarantine file: {}", path.display()),
                ));
            }
            std::fs::remove_file(path)?;
            #[cfg(unix)]
            if let Some(parent) = path.parent()
                && let Ok(dir_file) = std::fs::File::open(parent)
            {
                let _ = dir_file.sync_all();
            }
            Ok(true)
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(err) => Err(err.into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::EXIT_POLICY;

    #[test]
    fn quarantine_persists_across_instances_and_blocks_fail_closed() {
        let tmp = tempfile::tempdir().unwrap();
        let q1 = HIDInputQuarantine::new(tmp.path().to_path_buf());
        assert!(q1.status("R58M12345").unwrap().is_none());
        q1.assert_not_quarantined("R58M12345").unwrap();

        let rec = q1
            .trip("R58M12345", "uhid_mouse", "drift guard tripped", Some(7))
            .unwrap();
        assert!(rec.quarantined);
        assert_eq!(rec.action, "uhid_mouse");
        assert_eq!(rec.tripped_epoch, Some(7));
        assert!(!rec.serial_hash.contains("R58M12345"));

        let path = q1.record_path("R58M12345");
        assert!(path.is_file());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
            let dir_mode = std::fs::metadata(q1.quarantine_dir())
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(dir_mode, 0o700);
        }

        // Fresh instance simulates process restart.
        let q2 = HIDInputQuarantine::new(tmp.path().to_path_buf())
            .with_skip_lineage_check_for_test(true);
        let loaded = q2.status("R58M12345").unwrap().unwrap();
        assert_eq!(loaded, rec);

        // Other serials remain unaffected.
        q2.assert_not_quarantined("OTHER_SERIAL").unwrap();

        let err = q2.assert_not_quarantined("R58M12345").unwrap_err();
        assert_eq!(err.code(), "INPUT_QUARANTINED");
        assert_eq!(err.exit_code(), EXIT_POLICY);

        assert!(q2.clear_operator_only("R58M12345").unwrap());
        assert!(!q2.clear_operator_only("R58M12345").unwrap());
        q2.assert_not_quarantined("R58M12345").unwrap();
    }

    #[test]
    fn quarantine_corrupted_file_fails_closed_and_clear_enforces_lineage() {
        let tmp = tempfile::tempdir().unwrap();
        let q = HIDInputQuarantine::new(tmp.path().to_path_buf());
        let path = q.record_path("DEV-CORRUPT");
        write_private_bytes(&path, b"{not valid json").unwrap();

        let err = q.assert_not_quarantined("DEV-CORRUPT").unwrap_err();
        assert_eq!(err.code(), "INPUT_QUARANTINED");
        assert_eq!(err.exit_code(), EXIT_POLICY);

        // Verify lineage enforcement aligns with anti_self_approval check.
        match verify_current_process_not_agent_descendant_in_dir(None, Some(tmp.path())) {
            Ok(_) => {
                assert!(q.clear_operator_only("DEV-CORRUPT").unwrap());
            }
            Err(_) => {
                let clear_err = q.clear_operator_only("DEV-CORRUPT").unwrap_err();
                assert_eq!(clear_err.code(), "AGENT_SELF_APPROVAL_BLOCKED");
                assert_eq!(clear_err.exit_code(), EXIT_POLICY);
            }
        }
    }

    #[test]
    fn quarantine_clear_checks_runtime_dir_active_agent_pids() {
        let tmp = tempfile::tempdir().unwrap();
        let q = HIDInputQuarantine::new(tmp.path().to_path_buf());
        q.trip("DEV-PID", "uhid_mouse", "drift", Some(1)).unwrap();
        crate::anti_self_approval::register_active_agent_pids_in_dir(
            tmp.path(),
            std::process::id(),
        )
        .unwrap();
        let err = q.clear_operator_only("DEV-PID").unwrap_err();
        assert_eq!(err.code(), "AGENT_SELF_APPROVAL_BLOCKED");
        assert_eq!(err.exit_code(), EXIT_POLICY);
    }
}
