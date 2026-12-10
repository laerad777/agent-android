//! Emergency stop (`estop.json`) + hardware kill-switch file (`AGENT_ANDROID_KILL_SWITCH_FILE`).
//!
//! Provides a fast, fail-closed [`EstopController::check_fast`] check that rejects mutating
//! operations with `ESTOP_ACTIVE` (`EXIT_POLICY` = 3) whenever either `<runtime_dir>/estop.json`
//! is active or the `AGENT_ANDROID_KILL_SWITCH_FILE` path exists on disk. Clearing E-STOP
//! requires both removing any kill-switch file AND passing [`verify_current_process_not_agent_descendant`].

use std::path::{Path, PathBuf};

use chrono::Utc;
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::anti_self_approval::verify_current_process_not_agent_descendant_in_dir;
use crate::error::{CoreError, CoreResult};
use crate::runtime_paths::{ensure_private_dir, read_private_bytes, write_private_bytes};

/// Environment variable naming an operator-controlled hardware/filesystem kill-switch file.
pub const ESTOP_KILL_SWITCH_ENV: &str = "AGENT_ANDROID_KILL_SWITCH_FILE";
const ESTOP_FILENAME: &str = "estop.json";

/// Persistent emergency stop state record stored at `<runtime_dir>/estop.json` (`0600`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EstopRecord {
    pub active: bool,
    pub reason: String,
    pub triggered_by: String,
    pub triggered_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kill_switch_file: Option<String>,
}

/// Cross-process Emergency Stop + hardware kill-switch controller.
#[derive(Debug, Clone)]
pub struct EstopController {
    runtime_dir: PathBuf,
    kill_switch_override: Option<PathBuf>,
    #[cfg(test)]
    skip_lineage_check_for_test: bool,
}

impl EstopController {
    /// Create an E-STOP controller storing state at `<runtime_dir>/estop.json`.
    pub fn new(runtime_dir: PathBuf) -> Self {
        Self {
            runtime_dir,
            kill_switch_override: None,
            #[cfg(test)]
            skip_lineage_check_for_test: false,
        }
    }

    /// Override the hardware kill-switch file path (primarily for deterministic offline tests).
    pub fn with_kill_switch_file(mut self, path: Option<PathBuf>) -> Self {
        self.kill_switch_override = path;
        self
    }

    #[cfg(test)]
    pub(crate) fn with_skip_lineage_check_for_test(mut self, skip: bool) -> Self {
        self.skip_lineage_check_for_test = skip;
        self
    }

    /// Return the path to `<runtime_dir>/estop.json`.
    pub fn estop_path(&self) -> PathBuf {
        self.runtime_dir.join(ESTOP_FILENAME)
    }

    fn configured_kill_switch_path(&self) -> Option<PathBuf> {
        if let Some(ref p) = self.kill_switch_override {
            return Some(p.clone());
        }
        std::env::var_os(ESTOP_KILL_SWITCH_ENV)
            .map(|raw| raw.to_string_lossy().trim().to_string())
            .filter(|s| !s.is_empty())
            .map(PathBuf::from)
    }

    fn kill_switch_present(&self) -> Option<PathBuf> {
        let path = self.configured_kill_switch_path()?;
        if std::fs::symlink_metadata(&path).is_ok() {
            Some(path)
        } else {
            None
        }
    }

    /// Trigger E-STOP and atomically persist `estop.json` (`0600`).
    pub fn trigger(&self, reason: &str, triggered_by: &str) -> CoreResult<EstopRecord> {
        ensure_private_dir(&self.runtime_dir)?;
        let kill_switch_file = self.kill_switch_present().map(|p| p.display().to_string());
        let record = EstopRecord {
            active: true,
            reason: if reason.trim().is_empty() {
                "Emergency stop triggered.".to_string()
            } else {
                reason.trim().to_string()
            },
            triggered_by: if triggered_by.trim().is_empty() {
                "operator".to_string()
            } else {
                triggered_by.trim().to_string()
            },
            triggered_at: Utc::now().to_rfc3339(),
            kill_switch_file,
        };
        let bytes = serde_json::to_vec_pretty(&record)?;
        write_private_bytes(&self.estop_path(), &bytes)?;
        Ok(record)
    }

    /// Fast fail-closed check against BOTH `estop.json` and `AGENT_ANDROID_KILL_SWITCH_FILE`.
    ///
    /// Returns `Err(CoreError::policy_with_details("ESTOP_ACTIVE", ...))` (`EXIT_POLICY` = 3)
    /// when E-STOP is active, the kill-switch file exists, or `estop.json` is unreadable/corrupt.
    pub fn check_fast(&self) -> CoreResult<()> {
        if let Some(ks_path) = self.kill_switch_present() {
            return Err(CoreError::policy_with_details(
                "ESTOP_ACTIVE",
                format!(
                    "Emergency stop active: kill-switch file exists at '{}'.",
                    ks_path.display()
                ),
                json!({
                    "active": true,
                    "source": "kill_switch_file",
                    "kill_switch_file": ks_path.display().to_string(),
                }),
            ));
        }

        let path = self.estop_path();
        match std::fs::symlink_metadata(&path) {
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(err) => Err(CoreError::policy_with_details(
                "ESTOP_ACTIVE",
                format!("Emergency stop check failed closed: {err}"),
                json!({ "active": true, "source": "estop_metadata_error" }),
            )),
            Ok(_) => {
                let rec = self.read_estop_file_fail_closed(&path)?;
                if rec.active {
                    Err(CoreError::policy_with_details(
                        "ESTOP_ACTIVE",
                        format!(
                            "Emergency stop is active (triggered by '{}'): {}",
                            rec.triggered_by, rec.reason
                        ),
                        serde_json::to_value(&rec).unwrap_or_else(|_| json!({ "active": true })),
                    ))
                } else {
                    Ok(())
                }
            }
        }
    }

    fn read_estop_file_fail_closed(&self, path: &Path) -> CoreResult<EstopRecord> {
        match read_private_bytes(path) {
            Ok(None) => Ok(EstopRecord {
                active: false,
                reason: String::new(),
                triggered_by: String::new(),
                triggered_at: String::new(),
                kill_switch_file: None,
            }),
            Ok(Some(bytes)) => match serde_json::from_slice::<EstopRecord>(&bytes) {
                Ok(rec) => Ok(rec),
                Err(_) => Ok(EstopRecord {
                    active: true,
                    reason: "Corrupted estop.json; failing closed until operator clear.".into(),
                    triggered_by: "fail_closed".into(),
                    triggered_at: Utc::now().to_rfc3339(),
                    kill_switch_file: None,
                }),
            },
            Err(_) => Ok(EstopRecord {
                active: true,
                reason: "Unsafe or unreadable estop.json; failing closed until operator clear."
                    .into(),
                triggered_by: "fail_closed".into(),
                triggered_at: Utc::now().to_rfc3339(),
                kill_switch_file: None,
            }),
        }
    }

    /// Return current [`EstopRecord`] status reflecting both `estop.json` and the kill-switch file.
    pub fn status(&self) -> CoreResult<EstopRecord> {
        let ks_present = self.kill_switch_present();
        let file_rec = self.read_estop_file_fail_closed(&self.estop_path())?;
        if let Some(ks_path) = ks_present {
            let ks_str = Some(ks_path.display().to_string());
            if file_rec.active {
                return Ok(EstopRecord {
                    kill_switch_file: file_rec.kill_switch_file.or(ks_str),
                    ..file_rec
                });
            }
            return Ok(EstopRecord {
                active: true,
                reason: format!(
                    "Hardware kill-switch file present at '{}'.",
                    ks_path.display()
                ),
                triggered_by: "hardware_kill_switch".into(),
                triggered_at: Utc::now().to_rfc3339(),
                kill_switch_file: ks_str,
            });
        }
        Ok(file_rec)
    }

    /// Clear E-STOP (`estop.json`) if and only if:
    /// 1. The process is NOT an AI agent descendant (`verify_current_process_not_agent_descendant`), and
    /// 2. `AGENT_ANDROID_KILL_SWITCH_FILE` does NOT still exist on disk.
    ///
    /// Returns `Ok(true)` if `estop.json` was removed, `Ok(false)` if it was not present.
    pub fn clear_operator_only(&self) -> CoreResult<bool> {
        #[cfg(test)]
        let skip_lineage = self.skip_lineage_check_for_test;
        #[cfg(not(test))]
        let skip_lineage = false;

        if !skip_lineage {
            verify_current_process_not_agent_descendant_in_dir(None, Some(&self.runtime_dir))?;
        }

        if let Some(ks_path) = self.kill_switch_present() {
            return Err(CoreError::policy_with_details(
                "ESTOP_ACTIVE",
                format!(
                    "Cannot clear E-STOP while kill-switch file still exists at '{}'.",
                    ks_path.display()
                ),
                json!({
                    "active": true,
                    "kill_switch_file": ks_path.display().to_string(),
                }),
            ));
        }

        let path = self.estop_path();
        match std::fs::symlink_metadata(&path) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(CoreError::coded(
                        "UNSAFE_OUTPUT_PATH",
                        format!("Refusing symlink estop.json: {}", path.display()),
                    ));
                }
                std::fs::remove_file(&path)?;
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
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::EXIT_POLICY;

    #[test]
    fn estop_triggers_checks_fast_and_clears_across_restarts() {
        let tmp = tempfile::tempdir().unwrap();
        let ctrl1 = EstopController::new(tmp.path().to_path_buf())
            .with_kill_switch_file(Some(tmp.path().join("nonexistent.kill")));
        ctrl1.check_fast().unwrap();
        assert!(!ctrl1.status().unwrap().active);

        let rec = ctrl1.trigger("runaway swipe", "operator").unwrap();
        assert!(rec.active);
        assert_eq!(rec.reason, "runaway swipe");
        assert_eq!(rec.triggered_by, "operator");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(ctrl1.estop_path())
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);
        }

        let ctrl2 = EstopController::new(tmp.path().to_path_buf())
            .with_kill_switch_file(Some(tmp.path().join("nonexistent.kill")))
            .with_skip_lineage_check_for_test(true);
        let err = ctrl2.check_fast().unwrap_err();
        assert_eq!(err.code(), "ESTOP_ACTIVE");
        assert_eq!(err.exit_code(), EXIT_POLICY);
        assert!(ctrl2.status().unwrap().active);

        assert!(ctrl2.clear_operator_only().unwrap());
        assert!(!ctrl2.clear_operator_only().unwrap());
        ctrl2.check_fast().unwrap();
    }

    #[test]
    fn estop_kill_switch_file_blocks_fast_and_blocks_operator_clear() {
        let tmp = tempfile::tempdir().unwrap();
        let ks_path = tmp.path().join("hardware.estop");
        std::fs::write(&ks_path, b"1").unwrap();

        let ctrl = EstopController::new(tmp.path().to_path_buf())
            .with_kill_switch_file(Some(ks_path.clone()))
            .with_skip_lineage_check_for_test(true);

        let err = ctrl.check_fast().unwrap_err();
        assert_eq!(err.code(), "ESTOP_ACTIVE");
        assert_eq!(err.exit_code(), EXIT_POLICY);

        let st = ctrl.status().unwrap();
        assert!(st.active);
        assert_eq!(st.triggered_by, "hardware_kill_switch");
        assert!(st.kill_switch_file.is_some());

        // Refuses clear while kill-switch file remains on disk.
        let clear_err = ctrl.clear_operator_only().unwrap_err();
        assert_eq!(clear_err.code(), "ESTOP_ACTIVE");
        assert_eq!(clear_err.exit_code(), EXIT_POLICY);

        // Removing the hardware kill-switch file restores normal operation.
        std::fs::remove_file(&ks_path).unwrap();
        ctrl.check_fast().unwrap();
        assert!(!ctrl.status().unwrap().active);
    }

    #[test]
    fn estop_clear_enforces_lineage_when_not_skipped() {
        let tmp = tempfile::tempdir().unwrap();
        let ctrl = EstopController::new(tmp.path().to_path_buf())
            .with_kill_switch_file(Some(tmp.path().join("no.kill")));
        ctrl.trigger("test", "operator").unwrap();

        match verify_current_process_not_agent_descendant_in_dir(None, Some(tmp.path())) {
            Ok(_) => {
                assert!(ctrl.clear_operator_only().unwrap());
            }
            Err(_) => {
                let err = ctrl.clear_operator_only().unwrap_err();
                assert_eq!(err.code(), "AGENT_SELF_APPROVAL_BLOCKED");
                assert_eq!(err.exit_code(), EXIT_POLICY);
            }
        }
    }

    #[test]
    fn estop_clear_checks_runtime_dir_active_agent_pids() {
        let tmp = tempfile::tempdir().unwrap();
        let ctrl = EstopController::new(tmp.path().to_path_buf())
            .with_kill_switch_file(Some(tmp.path().join("no.kill")));
        ctrl.trigger("test", "operator").unwrap();
        crate::anti_self_approval::register_active_agent_pids_in_dir(
            tmp.path(),
            std::process::id(),
        )
        .unwrap();
        let err = ctrl.clear_operator_only().unwrap_err();
        assert_eq!(err.code(), "AGENT_SELF_APPROVAL_BLOCKED");
        assert_eq!(err.exit_code(), EXIT_POLICY);
    }
}
