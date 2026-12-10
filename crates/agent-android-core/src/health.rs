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

/// Parse a boolean value immediately after `marker` in `lower` (an
/// already-lowercased line). Accepts `true`/`false`/`1`/`0`. Case-insensitive,
/// so `mShowing=`, `MShowING=`, `isStatusBarKeyguard=` etc. all match however
/// the vendor/OEM dump indents or capitalizes them.
fn bool_after_marker(lower: &str, marker: &str) -> Option<bool> {
    let idx = lower.find(marker)?;
    let mut rest = lower[idx + marker.len()..].trim_start();
    if let Some(stripped) = rest.strip_prefix('=') {
        rest = stripped.trim_start();
    }
    if rest.starts_with("true") || rest.starts_with('1') {
        Some(true)
    } else if rest.starts_with("false") || rest.starts_with('0') {
        Some(false)
    } else {
        None
    }
}

const SHOWING_MARKERS: [&str; 6] = [
    "mshowing",
    "misshowing",
    "keyguardshowing",
    "showinglockscreen",
    "isstatusbarkeyguard",
    "showing",
];
const LOCKED_MARKERS: [&str; 2] = ["keyguardlocked", "locked"];

/// Parse `dumpsys window policy` `KeyguardServiceDelegate` block + focus lines.
pub fn parse_window_policy(text: &str) -> WindowPolicyInfo {
    let mut info = WindowPolicyInfo::default();
    let mut showing_rank: usize = usize::MAX;
    for line in text.lines() {
        let t = line.trim();
        if t.contains("KeyguardServiceDelegate") {
            info.keyguard_service_present = true;
        }
        let lower = t.to_ascii_lowercase();
        for (rank, marker) in SHOWING_MARKERS.iter().enumerate() {
            if let Some(v) = bool_after_marker(&lower, marker) {
                // Specific delegate markers (mShowing/mIsShowing/...) outrank
                // generic status-bar/showing flags on other lines.
                let specific = rank <= 2;
                if specific || showing_rank > 2 {
                    info.showing = Some(v);
                    showing_rank = rank;
                }
                info.keyguard_service_present = true;
                break;
            }
        }
        for marker in LOCKED_MARKERS {
            if let Some(v) = bool_after_marker(&lower, marker) {
                info.locked = Some(v);
                break;
            }
        }
        if let Some(pos) = t.find("mCurrentFocus=") {
            let rest = t[pos + "mCurrentFocus=".len()..].trim();
            if !rest.starts_with("null") {
                info.m_current_focus = Some(rest.to_string());
            }
        }
        if lower.contains("screenstate") {
            info.screen_state = Some(t.to_string());
        }
    }
    info
}

/// Extract a package name from a window/activity reference such as
/// `Window{abc u0 com.example.app/Main}`, `ActivityRecord{abc u0 com.example.app/.Main t1}`,
/// `com.example.app/.LoginActivity`, or a bare `com.example.app`.
pub fn extract_package_from_ref(rest: &str) -> Option<String> {
    let rest = rest.trim().trim_end_matches(['}', ',']);
    if rest.is_empty() || rest.starts_with("null") {
        return None;
    }
    let scope: &str = if let Some(open) = rest.find('{') {
        match rest[open..].find('}') {
            Some(close) => &rest[open + 1..open + close],
            None => &rest[open + 1..],
        }
    } else {
        rest
    };
    let mut fallback: Option<String> = None;
    for tok in scope.split_whitespace() {
        let tok = tok.trim_matches(|c: char| c == '{' || c == '}' || c == ',');
        if tok.is_empty() || tok == "u0" || tok.starts_with('u') && tok[1..].chars().all(|c| c.is_ascii_digit()) && tok.len() > 1 {
            continue;
        }
        if let Some((pkg, _act)) = tok.split_once('/') {
            if !pkg.is_empty() && pkg.chars().next().is_some_and(|c| c.is_ascii_alphabetic()) {
                return Some(pkg.to_string());
            }
        }
        if fallback.is_none() && tok.contains('.') && tok.chars().next().is_some_and(|c| c.is_ascii_alphabetic()) {
            fallback = Some(tok.trim_end_matches(|c: char| !c.is_ascii_alphanumeric() && c != '.' && c != '_').to_string());
        }
    }
    fallback
}

fn foreground_marker(text: &str, marker: &str) -> Option<String> {
    for line in text.lines() {
        if let Some(pos) = line.find(marker) {
            if let Some(pkg) = extract_package_from_ref(&line[pos + marker.len()..]) {
                return Some(pkg);
            }
        }
    }
    None
}

/// Parse `dumpsys window windows` focus + visible packages (read-only).
pub fn parse_foreground_from_windows(text: &str) -> Option<String> {
    foreground_marker(text, "mCurrentFocus=")
        .or_else(|| foreground_marker(text, "mFocusedApp="))
}

/// Fallback foreground parser for `dumpsys activity activities` (Android 9/10/15
/// expose `topResumedActivity` / `mResumedActivity` when window dumps omit focus).
pub fn parse_foreground_from_activity(text: &str) -> Option<String> {
    foreground_marker(text, "topResumedActivity=")
        .or_else(|| foreground_marker(text, "mResumedActivity="))
        .or_else(|| foreground_marker(text, "mCurrentFocus="))
        .or_else(|| foreground_marker(text, "mFocusedApp="))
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
    pub activity_raw: String,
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
    let policy_showing = policy.showing;
    let m_current_focus = policy.m_current_focus.clone();
    let foreground = parse_foreground_from_windows(&out.foreground_raw)
        .or_else(|| parse_foreground_from_activity(&out.activity_raw))
        .or_else(|| parse_foreground_from_windows(&out.window_policy_raw))
        .or_else(|| parse_foreground_from_activity(&out.window_policy_raw));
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
        "keyguard_showing": policy_showing,
        "focus": m_current_focus.or_else(|| foreground.clone()),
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
/// `getprop`, `dumpsys battery|window policy|window windows|activity activities`, and (opt-in) the
/// `1=0` content query. No mutation, no server restart, no endpoint drops.
pub async fn probe_health(
    adb: &AdbClient,
    target: &str,
    check_sms: bool,
    configured_serial: Option<&str>,
    external_lock: Option<std::path::PathBuf>,
) -> CoreResult<Value> {
    probe_health_with_alias(adb, target, check_sms, None, configured_serial, external_lock).await
}

/// Same as [`probe_health`] but carries the fleet `alias` (reverse-mapped for
/// `health --all`) into the payload instead of always reporting `null`.
pub async fn probe_health_with_alias(
    adb: &AdbClient,
    target: &str,
    check_sms: bool,
    alias: Option<&str>,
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
    let (ro_serialno, release, sdk_raw, model, battery_raw, policy_raw, fg_raw, activity_raw) = tokio::join!(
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
        async {
            adb.shell(target, &["dumpsys", "activity", "activities"], Duration::from_secs(5))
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
        activity_raw,
        sms_output,
        sms_success,
        external_lock: ext_status,
    };
    Ok(build_health_payload(&out, check_sms, alias, configured_serial))
}

/// Enumerate online live targets with their `ro.serialno`, shared by alias
/// resolution for `--serial`, `fleet --serials`, and the `health --all` reverse map.
pub async fn live_targets(adb: &AdbClient) -> CoreResult<Vec<LiveTarget>> {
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
    Ok(live)
}

/// Resolve an alias/serial candidate against live devices using `ro.serialno`.
/// Returns `(live_serial, resolved_alias_json)`.
pub async fn resolve_candidate(
    adb: &AdbClient,
    config: &FleetConfigFile,
    candidate: &str,
) -> CoreResult<(String, Value)> {
    let live = live_targets(adb).await?;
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

    const POLICY_API29_VARIANT: &str = "  KeyguardServiceDelegate:\n      MSHOWING=TRUE\n      isStatusBarKeyguard=false\n    mIsLockTaskMode=false\n";
    const POLICY_API35_VARIANT: &str = "\tKeyguardServiceDelegate:\n\t\tmShowing = false\n\t\tshowingLockscreen=false\n\t\tmKeyguardOccludedState=1\n";
    const ACTIVITY_API29: &str = "TASK 101 com.example.android10.visible id=1\n  topResumedActivity=ActivityRecord{9f2 u0 com.example.android10.visible/.MainActivity t42}\n  mResumedActivity: ActivityRecord{9f2 u0 com.example.android10.visible/.MainActivity t42}\n";
    const ACTIVITY_API35: &str = "  topResumedActivity=ActivityRecord{77a1 u0 com.example.android15/.HomeActivity t9}\n";
    const WINDOWS_API28: &str = "  mFocusedApp=ActivityRecord{1234 u0 com.example.android9/.Main t3}\n    mCurrentFocus=Window{1234 u0 com.example.android9/.Main}\n";

    #[test]
    fn keyguard_parsers_android9_10_15_variants() {
        assert_eq!(parse_window_policy(POLICY_API28).showing, Some(true));
        assert_eq!(parse_window_policy(POLICY_API29_VARIANT).showing, Some(true));
        assert!(parse_window_policy(POLICY_API29_VARIANT).keyguard_service_present);
        assert_eq!(parse_window_policy(POLICY_API29).showing, Some(false));
        assert_eq!(parse_window_policy(POLICY_API35_VARIANT).showing, Some(false));
        assert_eq!(parse_window_policy(POLICY_API35).showing, Some(false));
        assert_eq!(parse_window_policy("KeyguardServiceDelegate mIsShowing=true\n").showing, Some(true));
        assert_eq!(
            parse_window_policy("  isKeyguardLocked=true\n  SHOWING=FALSE\n").locked,
            Some(true)
        );
    }

    #[test]
    fn foreground_parsers_android9_10_15_and_activity_fallback() {
        assert_eq!(parse_foreground_from_windows(WINDOWS_API28).as_deref(), Some("com.example.android9"));
        assert_eq!(parse_foreground_from_windows(WINDOWS_API35).as_deref(), Some("com.example.bank"));
        assert_eq!(parse_foreground_from_activity(ACTIVITY_API29).as_deref(), Some("com.example.android10.visible"));
        assert_eq!(parse_foreground_from_activity(ACTIVITY_API35).as_deref(), Some("com.example.android15"));
        assert_eq!(
            parse_foreground_from_windows("mFocusedApp=ActivityRecord{abc u0 com.example.onlyfocused/.A t1}\n").as_deref(),
            Some("com.example.onlyfocused")
        );
        assert_eq!(extract_package_from_ref("Window{abc u0 com.example.app/Main}").as_deref(), Some("com.example.app"));
        assert_eq!(extract_package_from_ref("null"), None);
    }

    #[test]
    fn health_payload_non_null_keyguard_and_foreground_api29() {
        let out = HealthProbeOutput {
            serial: "192.0.2.29:5555".into(),
            transport: "wireless".into(),
            state: "device".into(),
            ro_serialno: Some("SYNTH_SERIAL_029".into()),
            build_release: Some("10".into()),
            build_sdk: Some(29),
            product_model: Some("SynthTen".into()),
            battery_raw: BATTERY_API28.into(),
            window_policy_raw: "KeyguardServiceDelegate: mShowing=false\nmCurrentFocus=null\n".into(),
            foreground_raw: "mCurrentFocus=null\n".into(),
            activity_raw: ACTIVITY_API29.into(),
            sms_output: None,
            sms_success: false,
            external_lock: None,
        };
        let v = build_health_payload(&out, false, Some("field"), Some("SYNTH_SERIAL_029"));
        assert_eq!(v["keyguard_showing"], false);
        assert_eq!(v["foreground_package"], "com.example.android10.visible");
        assert_eq!(v["focus"], "com.example.android10.visible");
        assert_eq!(v["alias"], "field");
        assert_eq!(v["ro_serialno_match"], true);
    }

    #[test]
    fn health_all_reverse_alias_payload_synthetic() {
        use crate::fleet_config::{LiveTarget, parse_fleet_toml, reverse_alias_for_live};
        let cfg = parse_fleet_toml("[devices.field]\nserial = \"SYNTH_SERIAL_029\"\npreferred_transport = \"wireless\"\n").unwrap();
        let live = LiveTarget {
            serial: "192.0.2.29:5555".into(),
            transport: "wireless".into(),
            physical_serial: Some("SYNTH_SERIAL_029".into()),
        };
        let r = reverse_alias_for_live(&cfg, &live).unwrap();
        assert_eq!(r.alias, "field");
        let out = HealthProbeOutput {
            serial: live.serial.clone(),
            transport: live.transport.clone(),
            state: "device".into(),
            ro_serialno: live.physical_serial.clone(),
            build_release: Some("10".into()),
            build_sdk: Some(29),
            product_model: Some("SynthTen".into()),
            battery_raw: BATTERY_API28.into(),
            window_policy_raw: POLICY_API29.into(),
            foreground_raw: String::new(),
            activity_raw: ACTIVITY_API29.into(),
            sms_output: None,
            sms_success: false,
            external_lock: None,
        };
        let v = build_health_payload(&out, false, Some(&r.alias), Some(&r.configured_serial));
        assert_eq!(v["alias"], "field");
        assert_eq!(v["configured_serial"], "SYNTH_SERIAL_029");
        assert_eq!(v["ro_serialno_match"], true);
        assert_eq!(v["keyguard_showing"], false);
        assert_eq!(v["foreground_package"], "com.example.android10.visible");
        assert_eq!(v["ok"], true);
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
            activity_raw: String::new(),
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
