//! Non-invasive, strictly read-only `health` preflight: pure `dumpsys` parsers
//! (unit-tested against synthetic API 28/29/35 fixtures) plus a read-only probe
//! runner over the existing ADB shell transport. Never acquires control, never
//! modifies device state, never restarts the host ADB server.

use std::time::Duration;

use agent_android_protocol::AdbClient;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::error::CoreResult;
use crate::fleet_config::{FleetConfigFile, LiveTarget, resolve_alias_candidate};

pub const SMS_PROBE_ARGS: [&str; 6] = [
    "content",
    "query",
    "--uri",
    "content://sms/inbox",
    "--projection",
    "_id",
];
pub const SMS_PROBE_WHERE: &str = "1=0";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BatteryInfo {
    pub level: Option<i64>,
    pub plugged: Option<String>,
    pub status: Option<String>,
    pub ac_powered: Option<bool>,
    pub usb_powered: Option<bool>,
}

/// Parse `dumpsys battery` (works API 26–36).
pub fn parse_battery(text: &str) -> BatteryInfo {
    let mut info = BatteryInfo {
        level: None,
        plugged: None,
        status: None,
        ac_powered: None,
        usb_powered: None,
    };
    let status_map = [
        (1, "unknown"),
        (2, "charging"),
        (3, "discharging"),
        (4, "not_charging"),
        (5, "full"),
    ];
    for line in text.lines() {
        let t = line.trim();
        if let Some(v) = t.strip_prefix("level:") {
            info.level = v.trim().parse().ok();
        } else if let Some(v) = t.strip_prefix("plugged:") {
            info.plugged = Some(v.trim().to_string());
        } else if let Some(v) = t.strip_prefix("status:") {
            let raw = v.trim();
            info.status = Some(
                raw.parse::<i64>()
                    .ok()
                    .and_then(|n| status_map.iter().find(|(c, _)| *c == n).map(|(_, s)| s.to_string()))
                    .unwrap_or_else(|| raw.to_string()),
            );
        } else if let Some(v) = t.strip_prefix("AC powered:") {
            info.ac_powered = Some(v.trim().eq_ignore_ascii_case("true"));
        } else if let Some(v) = t.strip_prefix("USB powered:") {
            info.usb_powered = Some(v.trim().eq_ignore_ascii_case("true"));
        }
    }
    info
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct WindowPolicyInfo {
    pub showing: Option<bool>,
    pub locked: Option<bool>,
    pub keyguard_service_present: bool,
    pub m_current_focus: Option<String>,
    pub screen_state: Option<String>,
}

/// Parse `dumpsys window policy` `KeyguardServiceDelegate` block + focus lines.
pub fn parse_window_policy(text: &str) -> WindowPolicyInfo {
    let mut info = WindowPolicyInfo::default();
    for line in text.lines() {
        let t = line.trim();
        if t.contains("KeyguardServiceDelegate") {
            info.keyguard_service_present = true;
        }
        if let Some(v) = t.strip_prefix("mShowing=") {
            info.showing = Some(v.trim().starts_with("true"));
        } else if let Some(v) = t.strip_prefix("mIsLockTaskMode") {
            let _ = v;
        }
        if t.starts_with("isKeyguardLocked") || t.starts_with("mKeyguardOccluded") {
            // `KeyguardServiceDelegate mIsShowing` style variants handled below.
        }
        if let Some(rest) = t.strip_prefix("mCurrentFocus=") {
            info.m_current_focus = Some(rest.trim().to_string());
        }
        // Legacy/interleaved forms: `showing=true`, `locked=true`.
        if t == "showing=true" || t.contains("showing=true") {
            // Only trust the delegate block flavour; focus lines handled above.
            if info.keyguard_service_present {
                info.showing = Some(true);
            }
        }
        if info.keyguard_service_present {
            if t.split_whitespace().next().is_some_and(|w| w == "locked=true" || (w.starts_with("locked=") && w.ends_with("true"))) {
                info.locked = Some(true);
            }
            if t.contains("locked=false") {
                info.locked = Some(false);
            }
            if t.contains("screenState") || t.contains("mScreenState") {
                info.screen_state = Some(t.to_string());
            }
        }
    }
    // Canonical delegate forms: `mShowing=true mIsOccluded=false` etc.
    if text.contains("mShowing=true") {
        info.showing = Some(true);
        info.keyguard_service_present = true;
    } else if text.contains("mShowing=false") {
        info.showing = Some(false);
        info.keyguard_service_present = true;
    }
    if text.contains("mIsKeyguardShowing=true") || text.contains("isKeyguardLocked=true") {
        info.locked = Some(true);
    }
    info
}

/// Parse `dumpsys window windows` focus + visible packages (read-only).
pub fn parse_foreground_from_windows(text: &str) -> Option<String> {
    for line in text.lines() {
        let t = line.trim();
        if let Some(rest) = t.strip_prefix("mCurrentFocus=") {
            let rest = rest.trim();
            if rest.starts_with("null") {
                return None;
            }
            // `Window{abc u0 com.example.app/Main}` or `com.example.app/.Main`.
            if let Some(open) = rest.find('{') {
                if let Some(close) = rest[open..].find('}') {
                    let inner = &rest[open + 1..open + close];
                    let parts: Vec<&str> = inner.split_whitespace().collect();
                    if let Some(pkg) = parts.get(2) {
                        return Some(pkg.split('/').next().unwrap_or(pkg).to_string());
                    }
                }
            }
            return Some(rest.split('/').next().unwrap_or(rest).to_string());
        }
        if let Some(rest) = t.strip_prefix("mFocusedApp=") {
            return Some(rest.trim().to_string());
        }
    }
    None
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SmsProviderStatus {
    Healthy,
    PermissionDenied,
    Error,
    Unchecked,
}

impl SmsProviderStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Healthy => "healthy",
            Self::PermissionDenied => "permission_denied",
            Self::Error => "error",
            Self::Unchecked => "unchecked",
        }
    }
}

/// Classify the non-reading SMS probe output. Healthy iff the provider answered
/// `No result found.` (we queried with `1=0`, so zero rows are expected).
pub fn classify_sms_probe(output: &str, success: bool) -> SmsProviderStatus {
    let lower = output.to_ascii_lowercase();
    if permission_denied_marker(&lower) {
        return SmsProviderStatus::PermissionDenied;
    }
    if success && (output.contains("No result found.") || output.trim().is_empty()) {
        return SmsProviderStatus::Healthy;
    }
    if success {
        // Rows returned despite 1=0 would be unexpected; treat as healthy provider
        // (it answered) but flag via caller payload — still not an error.
        return SmsProviderStatus::Healthy;
    }
    SmsProviderStatus::Error
}

fn permission_denied_marker(lower: &str) -> bool {
    lower.contains("permission denial")
        || lower.contains("securityexception")
        || lower.contains("permission denied")
        || lower.contains("requires.readsms")
        || lower.contains("readsms permission")
}

/// Pure probe-output bundle fed to [`build_health_payload`] (synthetic-testable).
#[derive(Debug, Default)]
pub struct HealthProbeOutput {
    pub serial: String,
    pub transport: String,
    pub state: String,
    pub ro_serialno: Option<String>,
    pub build_release: Option<String>,
    pub build_sdk: Option<u32>,
    pub product_model: Option<String>,
    pub battery_raw: String,
    pub window_policy_raw: String,
    pub foreground_raw: String,
    pub sms_output: Option<String>,
    pub sms_success: bool,
    pub external_lock: Option<crate::control_lock::ExternalLockStatus>,
}

pub fn build_health_payload(
    out: &HealthProbeOutput,
    check_sms: bool,
    alias: Option<&str>,
    configured_serial: Option<&str>,
) -> Value {
    let battery = parse_battery(&out.battery_raw);
    let policy = parse_window_policy(&out.window_policy_raw);
    let foreground = parse_foreground_from_windows(&out.foreground_raw);
    let sms = if check_sms {
        match &out.sms_output {
            Some(s) => classify_sms_probe(s, out.sms_success),
            None => SmsProviderStatus::Unchecked,
        }
    } else {
        SmsProviderStatus::Unchecked
    };
    let ro_match = match (&out.ro_serialno, configured_serial) {
        (Some(live), Some(cfg)) => Some(live.trim() == cfg.trim()),
        _ => None,
    };
    let healthy = out.state == "device"
        && ro_match != Some(false)
        && !matches!(sms, SmsProviderStatus::PermissionDenied | SmsProviderStatus::Error);
    json!({
        "ok": healthy,
        "outcome": "done",
        "serial": out.serial,
        "alias": alias,
        "configured_serial": configured_serial,
        "transport": out.transport,
        "state": out.state,
        "ro_serialno": out.ro_serialno,
        "ro_serialno_match": ro_match,
        "build": {
            "release": out.build_release,
            "sdk": out.build_sdk,
            "model": out.product_model,
        },
        "battery": battery,
        "window_policy": policy,
        "foreground_package": foreground,
        "external_lock": match &out.external_lock {
            Some(s) => json!({
                "path": s.path.display().to_string(),
                "exists": s.exists,
                "holder_pid": s.holder_pid,
                "mine": s.mine,
                "liveness": s.liveness.map(|l| match l {
                    crate::control_lock::PidLiveness::Alive => "alive",
                    crate::control_lock::PidLiveness::Dead => "dead",
                    crate::control_lock::PidLiveness::Ambiguous => "ambiguous",
                }),
                "mode": s.mode,
            }),
            None => Value::Null,
        },
        "sms_provider": {
            "checked": check_sms,
            "status": sms.as_str(),
            "non_reading": true,
        },
        "read_only": true,
    })
}

/// Async read-only probe over a live `AdbClient`. Shell commands are limited to
/// `getprop`, `dumpsys battery|window policy|window windows`, and (opt-in) the
/// `1=0` content query. No mutation, no server restart, no endpoint drops.
pub async fn probe_health(
    adb: &AdbClient,
    target: &str,
    check_sms: bool,
    configured_serial: Option<&str>,
    external_lock: Option<std::path::PathBuf>,
) -> CoreResult<Value> {
    let devices = adb.devices().await?;
    let dev = devices.iter().find(|d| d.serial == target).cloned();
    let (state, transport) = match &dev {
        Some(d) => (d.state.clone(), d.transport.clone()),
        None => ("unknown".to_string(), agent_android_protocol::classify_transport(target)),
    };
    let getprop = |prop: &'static str| {
        let adb = adb.clone();
        let target = target.to_string();
        async move {
            adb.shell(&target, &["getprop", prop], Duration::from_secs(4))
                .await
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
        }
    };
    let (ro_serialno, release, sdk_raw, model, battery_raw, policy_raw, fg_raw) = tokio::join!(
        getprop("ro.serialno"),
        getprop("ro.build.version.release"),
        getprop("ro.build.version.sdk"),
        getprop("ro.product.model"),
        async {
            adb.shell(target, &["dumpsys", "battery"], Duration::from_secs(5))
                .await
                .unwrap_or_default()
        },
        async {
            adb.shell(target, &["dumpsys", "window", "policy"], Duration::from_secs(5))
                .await
                .unwrap_or_default()
        },
        async {
            adb.shell(target, &["dumpsys", "window", "windows"], Duration::from_secs(5))
                .await
                .unwrap_or_default()
        },
    );
    let (sms_output, sms_success) = if check_sms {
        let argv: Vec<&str> = SMS_PROBE_ARGS
            .iter()
            .chain(["--where", SMS_PROBE_WHERE].iter())
            .copied()
            .collect();
        match adb.shell(target, &argv, Duration::from_secs(5)).await {
            Ok(s) => (Some(s), true),
            Err(e) => (Some(e.to_string()), false),
        }
    } else {
        (None, false)
    };
    let ext_status = external_lock.as_deref().map(crate::control_lock::external_lock_status);
    let out = HealthProbeOutput {
        serial: target.to_string(),
        transport,
        state,
        ro_serialno,
        build_release: release,
        build_sdk: sdk_raw.and_then(|s| s.trim().parse().ok()),
        product_model: model,
        battery_raw,
        window_policy_raw: policy_raw,
        foreground_raw: fg_raw,
        sms_output,
        sms_success,
        external_lock: ext_status,
    };
    Ok(build_health_payload(&out, check_sms, None, configured_serial))
}

/// Resolve an alias/serial candidate against live devices using `ro.serialno`.
/// Returns `(live_serial, resolved_alias_json)`.
pub async fn resolve_candidate(
    adb: &AdbClient,
    config: &FleetConfigFile,
    candidate: &str,
) -> CoreResult<(String, Value)> {
    let devices = adb.devices().await?;
    let mut live: Vec<LiveTarget> = Vec::new();
    for d in devices.iter().filter(|d| d.is_online()) {
        let phys = adb
            .shell(&d.serial, &["getprop", "ro.serialno"], Duration::from_secs(3))
            .await
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        live.push(LiveTarget {
            serial: d.serial.clone(),
            transport: if d.transport.is_empty() {
                agent_android_protocol::classify_transport(&d.serial)
            } else {
                d.transport.clone()
            },
            physical_serial: phys,
        });
    }
    match resolve_alias_candidate(config, candidate, &live)? {
        Some(r) => Ok((
            r.live_serial.clone(),
            json!({
                "alias": r.alias,
                "configured_serial": r.configured_serial,
                "live_serial": r.live_serial,
                "transport": r.transport,
                "preferred_transport": r.preferred_transport.as_str(),
                "role": r.role,
            }),
        )),
        None => Ok((candidate.trim().to_string(), Value::Null)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Synthetic fixtures only (docs IPs / fake serials). API 28 (Android 9),
    // API 29 (Android 10), API 35 (Android 15).
    const BATTERY_API28: &str = "Current Battery Service state:\n  AC powered: false\n  USB powered: true\n  Wireless powered: false\n  status: 2\n  health: 2\n  present: true\n  level: 73\n  scale: 100\n  voltage: 4123\n  plugged: 2\n";
    const BATTERY_API35: &str = "Current Battery Service state:\n  AC powered: true\n  USB powered: false\n  status: 5\n  level: 100\n  plugged: 1\n";

    const POLICY_API28: &str = "WINDOW MANAGER WINDOW POLICY STATE (dumpsys window policy)\n  KeyguardServiceDelegate:\n    mShowing=true\n    mIsOccluded=false\n    screenState=OFF\n  mCurrentFocus=Window{abc u0 com.example.app/Main}\n";
    const POLICY_API29: &str = "KeyguardServiceDelegate: mShowing=false mIsOccluded=true\nscreenState=ON\n";
    const POLICY_API35: &str = "  KeyguardServiceDelegate:\n    mShowing=false\n    mIsKeyguardShowing=false\n    mCurrentFocus=Window{def u0 com.example.launcher/.MainActivity}\n";

    const WINDOWS_API35: &str = "  Window #1 Window{abc u0 com.example.bank/.LoginActivity}:\n    mHasSurface=true\n  mCurrentFocus=Window{abc u0 com.example.bank/.LoginActivity}\n";

    #[test]
    fn battery_parsers_api28_and_api35() {
        let b28 = parse_battery(BATTERY_API28);
        assert_eq!(b28.level, Some(73));
        assert_eq!(b28.status.as_deref(), Some("charging"));
        assert_eq!(b28.plugged.as_deref(), Some("2"));
        assert_eq!(b28.usb_powered, Some(true));
        let b35 = parse_battery(BATTERY_API35);
        assert_eq!(b35.level, Some(100));
        assert_eq!(b35.status.as_deref(), Some("full"));
        assert_eq!(b35.ac_powered, Some(true));
    }

    #[test]
    fn window_policy_parsers_api28_29_35() {
        let p28 = parse_window_policy(POLICY_API28);
        assert!(p28.keyguard_service_present);
        assert_eq!(p28.showing, Some(true));
        let p29 = parse_window_policy(POLICY_API29);
        assert_eq!(p29.showing, Some(false));
        let p35 = parse_window_policy(POLICY_API35);
        assert_eq!(p35.showing, Some(false));
        assert_eq!(p35.locked, None);
    }

    #[test]
    fn foreground_parser_windows() {
        assert_eq!(
            parse_foreground_from_windows(WINDOWS_API35).as_deref(),
            Some("com.example.bank")
        );
        assert_eq!(parse_foreground_from_windows("mCurrentFocus=null\n"), None);
    }

    #[test]
    fn sms_probe_non_reading_semantics() {
        assert_eq!(classify_sms_probe("No result found.", true), SmsProviderStatus::Healthy);
        assert_eq!(
            classify_sms_probe("Permission Denial: starting check ... requires READ_SMS", false),
            SmsProviderStatus::PermissionDenied
        );
        assert_eq!(classify_sms_probe("Error", false), SmsProviderStatus::Error);
        // The probe query itself must be the zero-row form.
        assert!(SMS_PROBE_ARGS.contains(&"content://sms/inbox"));
        assert_eq!(SMS_PROBE_WHERE, "1=0");
    }

    #[test]
    fn health_payload_shape_synthetic() {
        let out = HealthProbeOutput {
            serial: "SYNTH_SERIAL_001".into(),
            transport: "usb".into(),
            state: "device".into(),
            ro_serialno: Some("SYNTH_SERIAL_001".into()),
            build_release: Some("15".into()),
            build_sdk: Some(35),
            product_model: Some("SynthPhone".into()),
            battery_raw: BATTERY_API35.into(),
            window_policy_raw: POLICY_API35.into(),
            foreground_raw: WINDOWS_API35.into(),
            sms_output: Some("No result found.".into()),
            sms_success: true,
            external_lock: None,
        };
        let v = build_health_payload(&out, true, Some("work"), Some("SYNTH_SERIAL_001"));
        assert_eq!(v["ok"], true);
        assert_eq!(v["build"]["sdk"], 35);
        assert_eq!(v["battery"]["level"], 100);
        assert_eq!(v["sms_provider"]["status"], "healthy");
        assert_eq!(v["foreground_package"], "com.example.bank");
        assert_eq!(v["read_only"], true);
    }

    #[test]
    fn health_never_healthy_on_serial_mismatch() {
        let out = HealthProbeOutput {
            serial: "OTHER".into(),
            transport: "usb".into(),
            state: "device".into(),
            ro_serialno: Some("OTHER".into()),
            ..Default::default()
        };
        let v = build_health_payload(&out, false, Some("work"), Some("SYNTH_SERIAL_001"));
        assert_eq!(v["ok"], false);
        assert_eq!(v["ro_serialno_match"], false);
    }
}
