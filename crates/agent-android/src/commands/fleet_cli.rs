//! `fleet` CLI handler extracted from `main.rs` (status|qa|flow across devices).

use std::collections::HashMap;
use std::path::Path;
use std::sync::Arc;

use agent_android_core::fleet_config::{
    FleetConfigFile, LiveTarget, load_fleet_config, resolve_fleet_targets,
};
use agent_android_core::health::live_targets;
use agent_android_core::{
    AndroidClient, AndroidDriver, CoreError, CoreResult, DeviceDriver, DriverRegistry,
    FleetConfig, FlowParseOptions, FlowRunOptions, fleet_report_to_junit_xml, parse_flow_file,
    run_fleet_with_registry, write_private_bytes,
};
use agent_android_protocol::AdbClient;
use serde_json::Value;

#[allow(clippy::too_many_arguments)]
pub async fn run_fleet_command(
    client: &Arc<AndroidClient>,
    session_key: Option<&str>,
    action: &str,
    serials: &[String],
    all_devices: bool,
    max_concurrency: usize,
    fail_fast: bool,
    file: Option<&Path>,
    vars: &[String],
    junit_out: Option<&Path>,
    control_epoch: Option<u64>,
) -> CoreResult<Value> {
    let mut targets: Vec<String> = serials
        .iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    if targets.is_empty() && all_devices {
        let devs = client.devices(false).await?;
        if let Some(arr) = devs.get("devices").and_then(Value::as_array) {
            for d in arr {
                if let Some(s) = d.get("serial").and_then(Value::as_str) {
                    let st = s.trim();
                    if !st.is_empty() && !targets.iter().any(|x| x == st) {
                        targets.push(st.to_string());
                    }
                }
            }
        }
    }
    if targets.is_empty() {
        return Err(CoreError::coded(
            "INVALID_PARAMS",
            "fleet requires --serials <s1,s2> or --all-devices with at least one connected device.",
        ));
    }

    // Resolve every --serials entry through fleet.toml + live ro.serialno,
    // failing closed (never ok:true with null/missing data for a bad target).
    // Mock/offline mode bypasses ADB enumeration: literal serials pass through,
    // but a configured alias must still match a live ro.serialno target.
    let fleet_cfg = load_fleet_config(None).unwrap_or_default();
    let explicit_serials: Vec<String> = serials
        .iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    if !explicit_serials.is_empty() {
        targets = resolve_explicit_fleet_targets(client, &fleet_cfg, &explicit_serials).await?;
    }

    let act = action.trim().to_ascii_lowercase();
    let parsed_spec = if act == "flow" {
        let flow_file = file.ok_or_else(|| {
            CoreError::coded("INVALID_PARAMS", "fleet flow requires --file <FLOW>.")
        })?;
        let env_map = crate::parse_var_pairs(vars)?;
        Some(Arc::new(parse_flow_file(
            flow_file,
            &FlowParseOptions {
                env: env_map,
                ..Default::default()
            },
        )?))
    } else if !matches!(act.as_str(), "status" | "qa") {
        return Err(CoreError::coded(
            "INVALID_PARAMS",
            format!("Unsupported fleet action '{action}' (expected status|qa|flow)."),
        ));
    } else {
        None
    };

    let mut registry = DriverRegistry::new();
    let mut dev_clients: HashMap<String, Arc<AndroidClient>> = HashMap::new();
    for target in &targets {
        let dev_client = Arc::new(AndroidClient::with_backend(
            Arc::clone(client.backend()),
            Some(target.clone()),
            client.policy().allow_control,
            client.policy().strict_block,
            client.policy().dry_run,
            client.policy().lock_package.clone(),
            client.runtime_dir().to_path_buf(),
        ));
        dev_clients.insert(target.clone(), Arc::clone(&dev_client));
        registry.register(Arc::new(AndroidDriver::new(dev_client)))?;
    }

    let cfg = FleetConfig {
        serials: targets,
        max_concurrency: max_concurrency.max(1),
        fail_fast,
    };
    let dev_clients = Arc::new(dev_clients);
    let fallback_client = Arc::clone(client);
    let sess_owned = session_key.map(ToString::to_string);
    let act_c = act.clone();
    let report = run_fleet_with_registry(&registry, cfg, move |driver: Arc<dyn DeviceDriver>| {
        let dev_clients_ref = Arc::clone(&dev_clients);
        let fallback_ref = Arc::clone(&fallback_client);
        let sess = sess_owned.clone();
        let op = act_c.clone();
        let spec_opt = parsed_spec.clone();
        async move {
            let cli_ref = driver
                .serial()
                .and_then(|s| dev_clients_ref.get(s))
                .cloned()
                .unwrap_or(fallback_ref);
            match op.as_str() {
                "status" => driver.status().await,
                "qa" => cli_ref.run_qa_read_only(driver.serial()).await,
                "flow" => {
                    // `parsed_spec` is built above exactly when `act == "flow"`. Keep the
                    // closure total anyway: a missing spec is an explicit error, never a panic.
                    let Some(spec) = &spec_opt else {
                        return Err(CoreError::coded(
                            "INVALID_PARAMS",
                            "fleet flow requires --file <FLOW>.",
                        ));
                    };
                    let rep = cli_ref
                        .run_flow(
                            spec,
                            FlowRunOptions {
                                serial: driver.serial().map(ToString::to_string),
                                session_key: sess,
                                control_epoch,
                                confirm_risky: false,
                            },
                        )
                        .await?;
                    if rep.ok {
                        Ok(serde_json::to_value(rep)?)
                    } else {
                        let first_err = rep
                            .steps
                            .iter()
                            .find_map(|s| s.error.clone())
                            .unwrap_or_else(|| "flow step failed".into());
                        Err(CoreError::coded("FLOW_FAILED", first_err))
                    }
                }
                other => Err(CoreError::coded(
                    "INVALID_PARAMS",
                    format!("Unsupported fleet action '{other}' (expected status|qa|flow)."),
                )),
            }
        }
    })
    .await;

    if let Some(jpath) = junit_out {
        let xml = fleet_report_to_junit_xml(&report, &format!("fleet_{act}"));
        write_private_bytes(jpath, xml.as_bytes())?;
    }
    let mut val = serde_json::to_value(&report)?;
    if let Some(obj) = val.as_object_mut() {
        obj.insert("outcome".into(), Value::String("done".into()));
        obj.insert("action".into(), Value::String(act));
        obj.insert("drivers".into(), registry.inventory_json());
        if let Some(jpath) = junit_out {
            obj.insert(
                "junit_path".into(),
                Value::String(jpath.display().to_string()),
            );
        }
    }
    Ok(val)
}

/// Resolve explicit `--serials` entries (aliases or literal serials) to live
/// transport serials. Real ADB mode enumerates live targets via `ro.serialno`
/// and fails closed on any miss. Mock mode keeps literal serials (existing
/// offline tests use synthetic serials) but still resolves configured aliases
/// against the mock device list and fails closed when an alias has no target.
async fn resolve_explicit_fleet_targets(
    client: &Arc<AndroidClient>,
    config: &FleetConfigFile,
    candidates: &[String],
) -> CoreResult<Vec<String>> {
    if client.is_mock() {
        let devs = client.devices(false).await?;
        let mut live: Vec<LiveTarget> = Vec::new();
        if let Some(arr) = devs.get("devices").and_then(Value::as_array) {
            for d in arr {
                if let Some(s) = d.get("serial").and_then(Value::as_str) {
                    live.push(LiveTarget {
                        serial: s.trim().to_string(),
                        transport: d
                            .get("transport")
                            .and_then(Value::as_str)
                            .unwrap_or("mock")
                            .to_string(),
                        physical_serial: Some(s.trim().to_string()),
                    });
                }
            }
        }
        // A known alias must resolve via ro.serialno; an unknown alias/serial
        // in mock mode is a literal synthetic target (existing offline tests).
        let mut out: Vec<String> = Vec::new();
        for cand in candidates {
            let c = cand.trim();
            if c.is_empty() {
                continue;
            }
            if config.is_alias(c) {
                let resolved = resolve_fleet_targets(config, &[c.to_string()], &live)?;
                out.extend(resolved);
            } else if !out.iter().any(|s| s == c) {
                out.push(c.to_string());
            }
        }
        if out.is_empty() {
            return Err(CoreError::coded("INVALID_PARAMS", "fleet requires at least one --serials target."));
        }
        return Ok(out);
    }
    let adb = AdbClient::default();
    let live = live_targets(&adb).await?;
    resolve_fleet_targets(config, candidates, &live)
}

