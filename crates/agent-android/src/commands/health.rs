//! `agent-android health` — non-invasive read-only preflight entry point.
//! Delegates probing to `agent_android_core::health` (pure parsers + ADB shell reads).

use agent_android_core::CoreResult;
use serde_json::{Value, json};
use std::sync::Arc;

use agent_android_core::fleet_config::{FleetConfigFile, external_lock_path_for};
use agent_android_core::health::{probe_health, resolve_candidate};
use agent_android_core::AndroidClient;
use agent_android_protocol::AdbClient;

/// Run health for one target (alias or literal serial) or all live devices.
pub async fn run_health(
    _client: &Arc<AndroidClient>,
    adb: &AdbClient,
    config: &FleetConfigFile,
    serial: Option<&str>,
    all: bool,
    check_sms: bool,
) -> CoreResult<Value> {
    if all {
        let devices = adb.devices().await?;
        let mut results = Vec::new();
        let mut ok = true;
        for d in devices.iter().filter(|d| d.is_online()) {
            let v = probe_health(adb, &d.serial, check_sms, None, None).await?;
            if v["ok"].as_bool() != Some(true) {
                ok = false;
            }
            results.push(v);
        }
        return Ok(json!({
            "ok": ok, "outcome": "done", "count": results.len(), "devices": results,
            "read_only": true,
        }));
    }
    let candidate = serial.unwrap_or("").trim().to_string();
    if candidate.is_empty() {
        // No target: resolve single online device via ro.serialno collapse in adb layer.
        let resolved = adb.resolve_serial(None).await.map_err(agent_android_core::CoreError::from)?;
        let v = probe_health(adb, &resolved, check_sms, None, None).await?;
        return Ok(v);
    }
    let (live, alias_json) = resolve_candidate(adb, config, &candidate).await?;
    let configured = config
        .profile(&candidate)
        .map(|p| p.serial.clone());
    let lock_path = config
        .profile(&candidate)
        .and_then(external_lock_path_for);
    let mut v = probe_health(adb, &live, check_sms, configured.as_deref(), lock_path).await?;
    if let Some(a) = alias_json.as_object() {
        if let Some(obj) = v.as_object_mut() {
            obj.insert("alias".into(), Value::String(a["alias"].as_str().unwrap_or("").into()));
            obj.insert(
                "configured_serial".into(),
                Value::String(a["configured_serial"].as_str().unwrap_or("").into()),
            );
            obj.insert("preferred_transport".into(), a["preferred_transport"].clone());
        }
    }
    Ok(v)
}
