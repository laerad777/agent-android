//! `agent-android health` — non-invasive read-only preflight entry point.
//! Delegates probing to `agent_android_core::health` (pure parsers + ADB shell reads).

use agent_android_core::CoreResult;
use serde_json::{Value, json};
use std::sync::Arc;

use agent_android_core::fleet_config::{FleetConfigFile, external_lock_path_for, reverse_alias_for_live};
use agent_android_core::health::{live_targets, probe_health_with_alias, resolve_candidate};
use agent_android_core::AndroidClient;
use agent_android_protocol::AdbClient;

/// Run health for one target (alias or literal serial) or all live devices.
pub async fn run_health(
    client: &Arc<AndroidClient>,
    adb: &AdbClient,
    config: &FleetConfigFile,
    serial: Option<&str>,
    all: bool,
    check_sms: bool,
) -> CoreResult<Value> {
    if all {
        // Reverse-map each live endpoint (by ro.serialno) to its fleet alias so
        // `health --all` reports alias/configured_serial/external_lock per device.
        let live = live_targets(adb).await?;
        let mut results = Vec::new();
        let mut ok = true;
        for target in &live {
            let reverse = reverse_alias_for_live(config, target);
            let (alias, configured, lock_path) = match &reverse {
                Some(r) => {
                    let prof = config.profile(&r.alias);
                    (
                        Some(r.alias.clone()),
                        Some(r.configured_serial.clone()),
                        prof.and_then(external_lock_path_for),
                    )
                }
                None => (None, None, None),
            };
            let mut v = probe_health_with_alias(
                adb,
                &target.serial,
                check_sms,
                alias.as_deref(),
                configured.as_deref(),
                lock_path,
            )
            .await?;
            if let Some(r) = &reverse {
                if let Some(obj) = v.as_object_mut() {
                    // Fill configured_serial from the profile when the probe
                    // payload left it null (live_match keeps alias semantics).
                    obj.insert(
                        "configured_serial".into(),
                        Value::String(r.configured_serial.clone()),
                    );
                    obj.insert(
                        "preferred_transport".into(),
                        Value::String(r.preferred_transport.as_str().to_string()),
                    );
                    if let Some(role) = &r.role {
                        obj.insert("role".into(), Value::String(role.clone()));
                    }
                }
            }
            add_quarantine(client, &mut v, &target.serial)?;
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
        let resolved = adb.resolve_serial(None).await.map_err(agent_android_core::CoreError::from)?;
        // Reverse-map the single resolved device too, when a fleet profile matches.
        let live = live_targets(adb).await?;
        let matched = live.iter().find(|t| t.serial == resolved);
        let reverse = matched.and_then(|t| reverse_alias_for_live(config, t));
        let (alias, configured, lock_path) = match &reverse {
            Some(r) => (
                Some(r.alias.clone()),
                Some(r.configured_serial.clone()),
                config.profile(&r.alias).and_then(external_lock_path_for),
            ),
            None => (None, None, None),
        };
        let mut v = probe_health_with_alias(
            adb,
            &resolved,
            check_sms,
            alias.as_deref(),
            configured.as_deref(),
            lock_path,
        )
        .await?;
        add_quarantine(client, &mut v, &resolved)?;
        return Ok(v);
    }
    let (live_serial, alias_json) = resolve_candidate(adb, config, &candidate).await?;
    let configured = config
        .profile(&candidate)
        .map(|p| p.serial.clone());
    let alias_name = config.profile(&candidate).map(|p| p.alias.clone());
    let lock_path = config
        .profile(&candidate)
        .and_then(external_lock_path_for);
    let mut v = probe_health_with_alias(adb, &live_serial, check_sms, alias_name.as_deref(), configured.as_deref(), lock_path).await?;
    add_quarantine(client, &mut v, &live_serial)?;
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

/// Say in a device's report whether its input is quarantined.
fn add_quarantine(client: &AndroidClient, report: &mut Value, serial: &str) -> CoreResult<()> {
    let status = client.quarantine_status(Some(serial))?;
    if let Some(report) = report.as_object_mut() {
        report.insert(
            "quarantine".into(),
            json!({ "quarantined": status["quarantined"], "record": status["record"] }),
        );
    }
    Ok(())
}
