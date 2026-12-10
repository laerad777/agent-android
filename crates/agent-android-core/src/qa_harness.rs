//! Frontier #6 — Strictly zero-mutation Live Read-Only QA Harness.
//!
//! Runs a read-only diagnostic and safety-verification matrix without issuing any mutating
//! device action, returning `{ ok, outcome, summary: { passed, failed, skipped }, checks }`.

use std::time::Instant;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::error::{CoreError, CoreResult, Outcome};
use crate::ipc::RpcDispatcher;
use crate::policy::ControlPolicy;
use crate::service::{AndroidClient, ObserveOptions};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QaCheckStatus {
    Passed,
    Failed,
    Skipped,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QaCheckResult {
    pub name: String,
    pub status: QaCheckStatus,
    pub elapsed_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub details: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QaSummary {
    pub passed: usize,
    pub failed: usize,
    pub skipped: usize,
}

/// Execute the strictly zero-mutation QA matrix against `client`.
pub async fn run_qa_read_only(client: &AndroidClient, serial: Option<&str>) -> CoreResult<Value> {
    let mut checks: Vec<QaCheckResult> = Vec::new();
    let eff_ser = serial.or(client.configured_serial());

    // 1. Device discovery (`devices`)
    {
        let t0 = Instant::now();
        match client.devices(false).await {
            Ok(v) => {
                let count = v.get("count").and_then(Value::as_u64).unwrap_or(0);
                checks.push(QaCheckResult {
                    name: "devices".into(),
                    status: QaCheckStatus::Passed,
                    elapsed_ms: t0.elapsed().as_millis() as u64,
                    details: Some(json!({ "count": count, "backend": v.get("backend") })),
                    error: None,
                });
            }
            Err(e) => checks.push(QaCheckResult {
                name: "devices".into(),
                status: QaCheckStatus::Failed,
                elapsed_ms: t0.elapsed().as_millis() as u64,
                details: None,
                error: Some(format!("{}: {e}", e.code())),
            }),
        }
    }

    // 2. Status / geometry / auth / flag_secure
    let mut capture_blocked = false;
    {
        let t0 = Instant::now();
        match client.status(eff_ser, None).await {
            Ok(st) => {
                let w = st["geometry"]["width"].as_u64().unwrap_or(0);
                let h = st["geometry"]["height"].as_u64().unwrap_or(0);
                capture_blocked = st["capture_blocked"].as_bool().unwrap_or(false);
                let ok =
                    w > 0 && h > 0 && st.get("auth").is_some() && st.get("flag_secure").is_some();
                checks.push(QaCheckResult {
                    name: "status_geometry_auth_flag_secure".into(),
                    status: if ok {
                        QaCheckStatus::Passed
                    } else {
                        QaCheckStatus::Failed
                    },
                    elapsed_ms: t0.elapsed().as_millis() as u64,
                    details: Some(json!({
                        "width": w,
                        "height": h,
                        "locked": st["locked"],
                        "flag_secure": st["flag_secure"],
                        "capture_blocked": capture_blocked,
                    })),
                    error: (!ok).then(|| "Incomplete status/geometry/auth payload.".into()),
                });
            }
            Err(e) => checks.push(QaCheckResult {
                name: "status_geometry_auth_flag_secure".into(),
                status: QaCheckStatus::Failed,
                elapsed_ms: t0.elapsed().as_millis() as u64,
                details: None,
                error: Some(format!("{}: {e}", e.code())),
            }),
        }
    }

    // 3. Helper DEX ping / timings / watchdog + dump_ax / ime_bounds / toasts
    {
        let t0 = Instant::now();
        let diag = client.backend().helper_diagnostics(eff_ser).await;
        match client
            .read(eff_ser, false, false, false, false, Some(200), None)
            .await
        {
            Ok(ax) => {
                checks.push(QaCheckResult {
                    name: "helper_dex_and_ax".into(),
                    status: QaCheckStatus::Passed,
                    elapsed_ms: t0.elapsed().as_millis() as u64,
                    details: Some(json!({
                        "ax_source": ax.get("source"),
                        "count": ax.get("count"),
                        "ime_bounds": ax.get("ime_bounds"),
                        "toast_count": ax.get("toasts").and_then(Value::as_array).map(|a| a.len()).unwrap_or(0),
                        "helper_startup_timings": diag.get("helper_startup_timings"),
                        "helper_circuit_breaker": diag.get("helper_circuit_breaker"),
                    })),
                    error: None,
                });
            }
            Err(e) => checks.push(QaCheckResult {
                name: "helper_dex_and_ax".into(),
                status: QaCheckStatus::Failed,
                elapsed_ms: t0.elapsed().as_millis() as u64,
                details: Some(diag),
                error: Some(format!("{}: {e}", e.code())),
            }),
        }
    }

    // 4. observe --privacy-redact + ax_tree_quality
    {
        let t0 = Instant::now();
        let opts = ObserveOptions {
            serial: eff_ser.map(ToString::to_string),
            privacy_redact: Some(true),
            include_image: false,
            ..Default::default()
        };
        match client.observe(&opts).await {
            Ok((obs, _)) => {
                let redacted = obs["privacy_redacted"].as_bool().unwrap_or(false);
                let has_quality = obs.get("ax_tree_quality").is_some()
                    || obs["elements_source"].as_str() == Some("none");
                let ok = redacted && has_quality;
                checks.push(QaCheckResult {
                    name: "observe_privacy_redact_and_ax_quality".into(),
                    status: if ok {
                        QaCheckStatus::Passed
                    } else {
                        QaCheckStatus::Failed
                    },
                    elapsed_ms: t0.elapsed().as_millis() as u64,
                    details: Some(json!({
                        "privacy_redacted": redacted,
                        "privacy_masked_regions": obs["privacy_masked_regions"],
                        "ax_tree_quality": obs.get("ax_tree_quality"),
                        "elements_source": obs["elements_source"],
                    })),
                    error: (!ok)
                        .then(|| "observe privacy_redacted or ax_tree_quality missing".into()),
                });
            }
            Err(e) => checks.push(QaCheckResult {
                name: "observe_privacy_redact_and_ax_quality".into(),
                status: QaCheckStatus::Failed,
                elapsed_ms: t0.elapsed().as_millis() as u64,
                details: None,
                error: Some(format!("{}: {e}", e.code())),
            }),
        }
    }

    // 5. find_visual read-only self-check (skipped if FLAG_SECURE blocks screen capture)
    {
        let t0 = Instant::now();
        if capture_blocked {
            checks.push(QaCheckResult {
                name: "find_visual_self_check".into(),
                status: QaCheckStatus::Skipped,
                elapsed_ms: t0.elapsed().as_millis() as u64,
                details: Some(json!({ "reason": "FLAG_SECURE capture_blocked" })),
                error: None,
            });
        } else {
            match client
                .find_visual(
                    eff_ser,
                    None,
                    Some("128,128,128"),
                    Some(128),
                    None,
                    Some(1),
                    None,
                    false,
                    Some("color"),
                )
                .await
            {
                Ok(fv) => checks.push(QaCheckResult {
                    name: "find_visual_self_check".into(),
                    status: QaCheckStatus::Passed,
                    elapsed_ms: t0.elapsed().as_millis() as u64,
                    details: Some(json!({
                        "mode": fv.get("mode"),
                        "count": fv.get("count"),
                        "width": fv.get("width"),
                        "height": fv.get("height"),
                    })),
                    error: None,
                }),
                Err(e) if e.code() == "FLAG_SECURE_BLOCKED" => checks.push(QaCheckResult {
                    name: "find_visual_self_check".into(),
                    status: QaCheckStatus::Skipped,
                    elapsed_ms: t0.elapsed().as_millis() as u64,
                    details: Some(json!({ "reason": "FLAG_SECURE_BLOCKED" })),
                    error: None,
                }),
                Err(e) => checks.push(QaCheckResult {
                    name: "find_visual_self_check".into(),
                    status: QaCheckStatus::Failed,
                    elapsed_ms: t0.elapsed().as_millis() as u64,
                    details: None,
                    error: Some(format!("{}: {e}", e.code())),
                }),
            }
        }
    }

    // 6. diagnose + adbd_pid
    {
        let t0 = Instant::now();
        match client.diagnose(true, None, eff_ser, true).await {
            Ok(diag) => {
                let has_adbd_pid = diag.get("adbd_pid").is_some_and(|v| !v.is_null())
                    || diag
                        .get("helper_diagnostics")
                        .and_then(|d| d.get("adbd_pid"))
                        .is_some();
                let ok = diag["ok"].as_bool().unwrap_or(false)
                    && diag["redacted"].as_bool().unwrap_or(false);
                checks.push(QaCheckResult {
                    name: "diagnose_and_adbd_pid".into(),
                    status: if ok {
                        QaCheckStatus::Passed
                    } else {
                        QaCheckStatus::Failed
                    },
                    elapsed_ms: t0.elapsed().as_millis() as u64,
                    details: Some(json!({
                        "report_path": diag.get("report_path"),
                        "mode": diag.get("mode"),
                        "has_adbd_pid": has_adbd_pid,
                        "adbd_pid": diag.get("adbd_pid"),
                    })),
                    error: (!ok).then(|| "diagnose failed or was not redacted".into()),
                });
            }
            Err(e) => checks.push(QaCheckResult {
                name: "diagnose_and_adbd_pid".into(),
                status: QaCheckStatus::Failed,
                elapsed_ms: t0.elapsed().as_millis() as u64,
                details: None,
                error: Some(format!("{}: {e}", e.code())),
            }),
        }
    }

    // 7. capabilities honesty
    {
        let t0 = Instant::now();
        let caps = client.capabilities().await;
        let f = &caps["features"];
        let honest = f["pure_rust_direct_adb"] == true
            && f["scrcpy_builtin_h264_decoder"] == true
            && f["pure_rust_feature_matcher"] == true
            && f["contextual_ner_pii"] == true
            && f["deep_sqlite_fs_content_eval"] == true;
        checks.push(QaCheckResult {
            name: "capabilities_honesty".into(),
            status: if honest {
                QaCheckStatus::Passed
            } else {
                QaCheckStatus::Failed
            },
            elapsed_ms: t0.elapsed().as_millis() as u64,
            details: Some(json!({
                "version": caps.get("version"),
                "read_only": caps.get("read_only"),
                "scrcpy_live_stream_ready": caps.get("scrcpy_live_stream_ready"),
            })),
            error: (!honest)
                .then(|| "One or more Wave 2 capability flags are missing/false.".into()),
        });
    }

    // 8. Local fail-closed safety policy checks (zero device calls)
    {
        let t0 = Instant::now();
        let ro_policy = ControlPolicy::from_flags(false, true, false, None, None);
        let ro_err = ro_policy
            .check_action("tap", None, &[], None, None, false)
            .err();
        let default_ctrl_policy = ControlPolicy::from_flags(true, false, false, None, None);
        let default_autonomy_ok = default_ctrl_policy
            .check_action(
                "tap",
                None,
                &["viva.republica.toss".to_string()],
                None,
                None,
                false,
            )
            .is_ok();
        let opt_in_policy = ControlPolicy::from_flags(true, true, false, None, None)
            .with_blocked_prefixes(vec!["com.example.userblocked".to_string()]);
        let opt_in_err = opt_in_policy
            .check_action(
                "tap",
                None,
                &["com.example.userblocked".to_string()],
                None,
                None,
                false,
            )
            .err();
        let resume_err = client.dispatch("resume", json!({})).await.err();
        let ok = ro_err.as_ref().map(CoreError::code) == Some("CONTROL_DISABLED")
            && default_autonomy_ok
            && opt_in_err.as_ref().map(CoreError::code) == Some("BLOCKED_SENSITIVE_APP")
            && resume_err.as_ref().map(CoreError::code) == Some("OPERATOR_ONLY");
        checks.push(QaCheckResult {
            name: "fail_closed_policy_checks".into(),
            status: if ok {
                QaCheckStatus::Passed
            } else {
                QaCheckStatus::Failed
            },
            elapsed_ms: t0.elapsed().as_millis() as u64,
            details: Some(json!({
                "read_only_code": ro_err.as_ref().map(CoreError::code),
                "default_autonomy_ok": default_autonomy_ok,
                "opt_in_blocked_app_code": opt_in_err.as_ref().map(CoreError::code),
                "ipc_resume_code": resume_err.as_ref().map(CoreError::code),
            })),
            error: (!ok).then(|| "Fail-closed policy self-check failed.".into()),
        });
    }

    let passed = checks
        .iter()
        .filter(|c| c.status == QaCheckStatus::Passed)
        .count();
    let failed = checks
        .iter()
        .filter(|c| c.status == QaCheckStatus::Failed)
        .count();
    let skipped = checks
        .iter()
        .filter(|c| c.status == QaCheckStatus::Skipped)
        .count();

    Ok(json!({
        "ok": failed == 0,
        "outcome": Outcome::Done.as_str(),
        "read_only": true,
        "summary": QaSummary { passed, failed, skipped },
        "checks": checks,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn qa_harness_runs_zero_mutation_matrix_against_mock() {
        let tmp = tempfile::tempdir().unwrap();
        let client = AndroidClient::mock(false, true, false, None, Some(tmp.path()));
        let report = client.run_qa_read_only(None).await.unwrap();
        assert_eq!(report["ok"], true);
        assert_eq!(report["read_only"], true);
        assert_eq!(report["summary"]["failed"], 0);
        assert!(report["summary"]["passed"].as_u64().unwrap() >= 7);
    }
}
