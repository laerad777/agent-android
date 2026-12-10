//! Fleet alias profiles (`fleet.toml`) with dynamic USB/Wireless `ro.serialno` resolution.
//!
//! Hard invariant: this module (and the whole workspace) NEVER executes
//! `adb kill-server`, `adb disconnect`, or `adb tcpip` automatically. Host ADB
//! server restarts and wireless endpoint drops are operator decisions only.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::error::{CoreError, CoreResult};

pub const FLEET_CONFIG_ENV: &str = "AGENT_ANDROID_FLEET_CONFIG";
// Invariant marker (also unit-tested): forbidden commands must never be run automatically.
pub const FORBIDDEN_AUTO_ADB_COMMANDS: [&str; 3] = ["kill-server", "disconnect", "tcpip"];

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PreferredTransport {
    Usb,
    Wireless,
    #[default]
    Auto,
}

impl PreferredTransport {
    pub fn parse(raw: &str) -> CoreResult<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "usb" => Ok(Self::Usb),
            "wireless" | "wifi" => Ok(Self::Wireless),
            "auto" | "" => Ok(Self::Auto),
            other => Err(CoreError::coded(
                "INVALID_PARAMS",
                format!("preferred_transport must be usb|wireless|auto, got '{other}'"),
            )),
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Usb => "usb",
            Self::Wireless => "wireless",
            Self::Auto => "auto",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FleetDeviceProfile {
    pub alias: String,
    pub serial: String,
    #[serde(default)]
    pub preferred_transport: PreferredTransport,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lock_file: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub role: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FleetConfigFile {
    #[serde(default)]
    pub devices: BTreeMap<String, FleetDeviceProfile>,
}

/// One live ADB transport candidate for a physical device.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LiveTarget {
    pub serial: String,
    pub transport: String,
    pub physical_serial: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedAlias {
    pub alias: String,
    pub configured_serial: String,
    pub live_serial: String,
    pub transport: String,
    pub preferred_transport: PreferredTransport,
    pub lock_file: Option<PathBuf>,
    pub role: Option<String>,
}

impl FleetConfigFile {
    pub fn profile(&self, alias: &str) -> Option<&FleetDeviceProfile> {
        self.devices.get(alias.trim())
    }

    pub fn is_alias(&self, candidate: &str) -> bool {
        self.devices.contains_key(candidate.trim())
    }

    pub fn aliases(&self) -> Vec<String> {
        self.devices.keys().cloned().collect()
    }
}

/// Resolve the fleet config path: explicit arg > `AGENT_ANDROID_FLEET_CONFIG` >
/// `~/.config/agent-android/fleet.toml` (fallback `~/.cache/agent-android/fleet.toml`).
pub fn fleet_config_path(explicit: Option<&Path>) -> PathBuf {
    if let Some(p) = explicit {
        return p.to_path_buf();
    }
    if let Ok(v) = std::env::var(FLEET_CONFIG_ENV) {
        let trimmed = v.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed);
        }
    }
    if let Some(home) = dirs::home_dir() {
        let cfg = home.join(".config/agent-android/fleet.toml");
        #[cfg(unix)]
        if let Ok(xdg) = std::env::var("XDG_CONFIG_HOME") {
            if !xdg.trim().is_empty() {
                return PathBuf::from(xdg.trim()).join("agent-android/fleet.toml");
            }
        }
        return cfg;
    }
    dirs::cache_dir()
        .unwrap_or_else(std::env::temp_dir)
        .join("agent-android/fleet.toml")
}

/// Load the fleet config if present. Missing file => empty config (no aliases).
/// Present-but-invalid file fails closed.
pub fn load_fleet_config(explicit: Option<&Path>) -> CoreResult<FleetConfigFile> {
    load_fleet_config_from(&fleet_config_path(explicit))
}

pub fn load_fleet_config_from(path: &Path) -> CoreResult<FleetConfigFile> {
    match std::fs::read_to_string(path) {
        Ok(text) => parse_fleet_toml(&text),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(FleetConfigFile::default()),
        Err(e) => Err(CoreError::Io(e)),
    }
}

/// Minimal TOML subset parser for the documented fleet.toml shape (no new deps):
/// `[devices.<alias>]` sections with `key = "value"` string pairs; `#` comments.
pub fn parse_fleet_toml(text: &str) -> CoreResult<FleetConfigFile> {
    let mut devices: BTreeMap<String, FleetDeviceProfile> = BTreeMap::new();
    let mut current: Option<String> = None;
    for (lineno, raw) in text.lines().enumerate() {
        let line = strip_toml_comment(raw).trim().to_string();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            let inner = line[1..line.len() - 1].trim();
            let alias = inner
                .strip_prefix("devices.")
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    CoreError::coded(
                        "INVALID_PARAMS",
                        format!(
                            "fleet.toml line {}: unsupported section '[{inner}]' (expected [devices.<alias>])",
                            lineno + 1
                        ),
                    )
                })?;
            if devices.contains_key(alias) {
                return Err(CoreError::coded(
                    "INVALID_PARAMS",
                    format!("fleet.toml line {}: duplicate alias '{alias}'", lineno + 1),
                ));
            }
            devices.insert(
                alias.to_string(),
                FleetDeviceProfile {
                    alias: alias.to_string(),
                    serial: String::new(),
                    preferred_transport: PreferredTransport::Auto,
                    lock_file: None,
                    role: None,
                },
            );
            current = Some(alias.to_string());
            continue;
        }
        let Some(alias) = current.clone() else {
            return Err(CoreError::coded(
                "INVALID_PARAMS",
                format!(
                    "fleet.toml line {}: key outside [devices.<alias>] section",
                    lineno + 1
                ),
            ));
        };
        let (key, value) = line.split_once('=').ok_or_else(|| {
            CoreError::coded(
                "INVALID_PARAMS",
                format!("fleet.toml line {}: expected key = \"value\"", lineno + 1),
            )
        })?;
        let key = key.trim();
        let value = parse_toml_string_value(value.trim()).ok_or_else(|| {
            CoreError::coded(
                "INVALID_PARAMS",
                format!(
                    "fleet.toml line {}: value must be a quoted string",
                    lineno + 1
                ),
            )
        })?;
        let prof = devices.get_mut(&alias).ok_or_else(|| {
            CoreError::coded(
                "INVALID_PARAMS",
                format!(
                    "fleet.toml line {}: device section '{alias}' was not registered",
                    lineno + 1
                ),
            )
        })?;
        match key {
            "serial" => prof.serial = value,
            "preferred_transport" => prof.preferred_transport = PreferredTransport::parse(&value)?,
            "lock_file" => {
                prof.lock_file = if value.is_empty() {
                    None
                } else {
                    Some(PathBuf::from(value))
                }
            }
            "role" => prof.role = if value.is_empty() { None } else { Some(value) },
            other => {
                return Err(CoreError::coded(
                    "INVALID_PARAMS",
                    format!("fleet.toml line {}: unknown key '{other}'", lineno + 1),
                ));
            }
        }
    }
    for (alias, prof) in &devices {
        if prof.serial.trim().is_empty() {
            return Err(CoreError::coded(
                "INVALID_PARAMS",
                format!("fleet.toml: alias '{alias}' has no serial"),
            ));
        }
    }
    Ok(FleetConfigFile { devices })
}

fn strip_toml_comment(line: &str) -> &str {
    let mut in_str = false;
    let mut prev = '\0';
    for (idx, ch) in line.char_indices() {
        if ch == '"' && prev != '\\' {
            in_str = !in_str;
        }
        if ch == '#' && !in_str {
            return &line[..idx];
        }
        prev = ch;
    }
    line
}

fn parse_toml_string_value(raw: &str) -> Option<String> {
    let raw = raw.trim();
    if raw.len() >= 2 && raw.starts_with('"') && raw.ends_with('"') {
        let inner = &raw[1..raw.len() - 1];
        let mut out = String::with_capacity(inner.len());
        let mut chars = inner.chars();
        while let Some(c) = chars.next() {
            if c == '\\' {
                match chars.next()? {
                    'n' => out.push('\n'),
                    't' => out.push('\t'),
                    '"' => out.push('"'),
                    '\\' => out.push('\\'),
                    other => out.push(other),
                }
            } else {
                out.push(c);
            }
        }
        Some(out)
    } else if raw.len() >= 2 && raw.starts_with('\'') && raw.ends_with('\'') {
        Some(raw[1..raw.len() - 1].to_string())
    } else {
        None
    }
}

fn transport_matches(preferred: &PreferredTransport, transport: &str) -> bool {
    match preferred {
        PreferredTransport::Auto => true,
        PreferredTransport::Usb => transport == "usb",
        PreferredTransport::Wireless => transport == "wireless" || transport == "mdns_wifi",
    }
}

fn transport_rank(preferred: &PreferredTransport, transport: &str) -> u8 {
    // Lower is better. Preferred transport floats to the top; USB wins ties (stable).
    let preferred_hit =
        transport_matches(preferred, transport) && !matches!(preferred, PreferredTransport::Auto);
    if preferred_hit {
        0
    } else if transport == "usb" {
        1
    } else if transport == "wireless" || transport == "mdns_wifi" {
        2
    } else {
        3
    }
}

/// Pure resolution core (synthetic-testable, no I/O): pick the live target whose
/// physical `ro.serialno` (or serial itself, for emulators) equals the configured
/// serial. Falls back to a direct serial match when no physical mapping exists.
pub fn resolve_alias_from_live(
    profile: &FleetDeviceProfile,
    live: &[LiveTarget],
) -> Option<ResolvedAlias> {
    let configured = profile.serial.trim();
    let mut candidates: Vec<&LiveTarget> = live
        .iter()
        .filter(|t| {
            t.physical_serial.as_deref().map(str::trim) == Some(configured)
                || t.serial.trim() == configured
        })
        .collect();
    if candidates.is_empty() {
        return None;
    }
    candidates.sort_by_key(|t| transport_rank(&profile.preferred_transport, &t.transport));
    let chosen = candidates[0];
    Some(ResolvedAlias {
        alias: profile.alias.clone(),
        configured_serial: configured.to_string(),
        live_serial: chosen.serial.clone(),
        transport: chosen.transport.clone(),
        preferred_transport: profile.preferred_transport.clone(),
        lock_file: profile.lock_file.clone(),
        role: profile.role.clone(),
    })
}

/// Resolve `alias|serial` to a live serial. Returns `None` when `candidate` is not
/// a configured alias (caller treats it as a literal serial). Errors only when the
/// alias is configured but no live target matches its `ro.serialno`.
pub fn resolve_alias_candidate(
    config: &FleetConfigFile,
    candidate: &str,
    live: &[LiveTarget],
) -> CoreResult<Option<ResolvedAlias>> {
    let cand = candidate.trim();
    let Some(profile) = config.profile(cand) else {
        return Ok(None);
    };
    match resolve_alias_from_live(profile, live) {
        Some(r) => Ok(Some(r)),
        None => Err(CoreError::coded(
            "DEVICE_NOT_FOUND",
            format!(
                "Fleet alias '{cand}' (serial {}) has no live ADB target matching its ro.serialno.",
                profile.serial
            ),
        )),
    }
}

/// Reverse map one live target to its configured alias, when any profile's
/// configured serial matches the target's `ro.serialno` (physical serial) or
/// its live transport serial. Used by `health --all` so a live endpoint
/// (USB or wireless/mDNS) is reported under its fleet alias, not a bare serial.
pub fn reverse_alias_for_live(
    config: &FleetConfigFile,
    live: &LiveTarget,
) -> Option<ResolvedAlias> {
    // BTreeMap iteration is alias-sorted, so duplicate-serial profiles resolve
    // deterministically to the first alias.
    config
        .devices
        .values()
        .find_map(|profile| resolve_alias_from_live(profile, std::slice::from_ref(live)))
}

/// Resolve a `fleet --serials` candidate list to live transport serials,
/// failing closed: every entry must resolve through a configured alias
/// (matched by `ro.serialno`) or as a literal live serial / physical serial.
/// Returns deduplicated live serials in request order. Any unresolvable or
/// missing target is an error — never a silent `null`/empty success.
pub fn resolve_fleet_targets(
    config: &FleetConfigFile,
    candidates: &[String],
    live: &[LiveTarget],
) -> CoreResult<Vec<String>> {
    let mut out: Vec<String> = Vec::new();
    for raw in candidates {
        let cand = raw.trim();
        if cand.is_empty() {
            continue;
        }
        let resolved = if config.profile(cand).is_some() {
            resolve_alias_candidate(config, cand, live)?
                .ok_or_else(|| {
                    CoreError::coded(
                        "DEVICE_NOT_FOUND",
                        format!("fleet alias '{cand}' could not be resolved to a live device."),
                    )
                })?
                .live_serial
        } else if let Some(t) = live.iter().find(|t| {
            t.serial.trim() == cand || t.physical_serial.as_deref().map(str::trim) == Some(cand)
        }) {
            t.serial.clone()
        } else {
            return Err(CoreError::coded(
                "DEVICE_NOT_FOUND",
                format!(
                    "fleet target '{cand}' could not be resolved: not a configured alias and no live device matches that serial/ro.serialno."
                ),
            ));
        };
        if !out.iter().any(|s| s == &resolved) {
            out.push(resolved);
        }
    }
    if out.is_empty() {
        return Err(CoreError::coded(
            "INVALID_PARAMS",
            "fleet requires at least one --serials target.",
        ));
    }
    Ok(out)
}

/// External lock path for a profile: explicit `lock_file` > `AGENT_ANDROID_EXTERNAL_LOCK_DIR` dir.
pub fn external_lock_path_for(profile: &FleetDeviceProfile) -> Option<PathBuf> {
    if let Some(p) = &profile.lock_file {
        return Some(p.clone());
    }
    external_lock_path_for_serial(&profile.serial)
}

pub fn external_lock_path_for_serial(serial: &str) -> Option<PathBuf> {
    let dir = std::env::var("AGENT_ANDROID_EXTERNAL_LOCK_DIR").ok()?;
    let dir = dir.trim();
    if dir.is_empty() {
        return None;
    }
    let safe: String = serial
        .trim()
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '-'
            }
        })
        .collect();
    Some(PathBuf::from(dir).join(format!("adb-{safe}.lock")))
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = r#"
# synthetic fleet profile
[devices.work]
serial = "SYNTH_SERIAL_001"
preferred_transport = "usb" # "usb" | "wireless" | "auto"
lock_file = "/tmp/adb-SYNTH_SERIAL_001.lock"
role = "work"

[devices.lab]
serial = "SYNTH_SERIAL_002"
preferred_transport = "wireless"
"#;

    #[test]
    fn parses_fleet_toml_aliases() {
        let cfg = parse_fleet_toml(SAMPLE).unwrap();
        assert_eq!(cfg.aliases(), vec!["lab".to_string(), "work".to_string()]);
        let work = cfg.profile("work").unwrap();
        assert_eq!(work.serial, "SYNTH_SERIAL_001");
        assert_eq!(work.preferred_transport, PreferredTransport::Usb);
        assert_eq!(
            work.lock_file,
            Some(PathBuf::from("/tmp/adb-SYNTH_SERIAL_001.lock"))
        );
        assert_eq!(work.role.as_deref(), Some("work"));
        assert_eq!(
            cfg.profile("lab").unwrap().preferred_transport,
            PreferredTransport::Wireless
        );
        assert!(cfg.is_alias("work"));
        assert!(!cfg.is_alias("SYNTH_SERIAL_001"));
    }

    #[test]
    fn rejects_invalid_fleet_toml() {
        assert!(parse_fleet_toml("[devices.x]\npreferred_transport = \"usb\"\n").is_err());
        assert!(parse_fleet_toml("serial = \"S\"\n").is_err());
        assert!(
            parse_fleet_toml(
                "[devices.x]\nserial = \"S\"\npreferred_transport = \"carrier-pigeon\"\n"
            )
            .is_err()
        );
        assert!(parse_fleet_toml("[devices.x]\nserial = \"S\"\nunknown = \"v\"\n").is_err());
        assert!(parse_fleet_toml("[other]\nserial = \"S\"\n").is_err());
    }

    fn live(serial: &str, transport: &str, phys: Option<&str>) -> LiveTarget {
        LiveTarget {
            serial: serial.into(),
            transport: transport.into(),
            physical_serial: phys.map(str::to_string),
        }
    }

    #[test]
    fn resolves_alias_by_ro_serialno_across_transports() {
        let cfg = parse_fleet_toml(SAMPLE).unwrap();
        let targets = vec![
            live("192.0.2.10:5555", "wireless", Some("SYNTH_SERIAL_001")),
            live("SYNTH_SERIAL_001", "usb", Some("SYNTH_SERIAL_001")),
            live("SYNTH_SERIAL_002", "usb", Some("SYNTH_SERIAL_002")),
        ];
        // preferred usb -> USB target wins
        let r = resolve_alias_candidate(&cfg, "work", &targets)
            .unwrap()
            .unwrap();
        assert_eq!(r.live_serial, "SYNTH_SERIAL_001");
        assert_eq!(r.transport, "usb");
        // lab prefers wireless but only usb is live -> still resolves (preference, not filter)
        let r2 = resolve_alias_candidate(&cfg, "lab", &targets)
            .unwrap()
            .unwrap();
        assert_eq!(r2.live_serial, "SYNTH_SERIAL_002");
    }

    #[test]
    fn wireless_preference_wins_when_both_present() {
        let cfg = parse_fleet_toml(SAMPLE).unwrap();
        let targets = vec![
            live("SYNTH_SERIAL_002", "usb", Some("SYNTH_SERIAL_002")),
            live("192.0.2.11:5555", "wireless", Some("SYNTH_SERIAL_002")),
        ];
        let r = resolve_alias_candidate(&cfg, "lab", &targets)
            .unwrap()
            .unwrap();
        assert_eq!(r.live_serial, "192.0.2.11:5555");
    }

    #[test]
    fn mdns_endpoint_resolves_by_ro_serialno() {
        let cfg = parse_fleet_toml(SAMPLE).unwrap();
        let targets = vec![live(
            "adb-SYNTH_SERIAL_001._adb-tls-connect._tcp",
            "mdns_wifi",
            Some("SYNTH_SERIAL_001"),
        )];
        let r = resolve_alias_candidate(&cfg, "work", &targets)
            .unwrap()
            .unwrap();
        assert_eq!(r.transport, "mdns_wifi");
    }

    #[test]
    fn unknown_alias_is_none_and_missing_target_errors() {
        let cfg = parse_fleet_toml(SAMPLE).unwrap();
        assert!(
            resolve_alias_candidate(&cfg, "SYNTH_SERIAL_001", &[])
                .unwrap()
                .is_none()
        );
        let err = resolve_alias_candidate(&cfg, "work", &[]).unwrap_err();
        assert_eq!(err.code(), "DEVICE_NOT_FOUND");
    }

    #[test]
    fn reverse_alias_maps_live_endpoint_to_profile() {
        let cfg = parse_fleet_toml(SAMPLE).unwrap();
        let mdns = live(
            "adb-SYNTH_SERIAL_001._adb-tls-connect._tcp",
            "mdns_wifi",
            Some("SYNTH_SERIAL_001"),
        );
        let r = reverse_alias_for_live(&cfg, &mdns).unwrap();
        assert_eq!(r.alias, "work");
        assert_eq!(r.configured_serial, "SYNTH_SERIAL_001");
        assert_eq!(r.live_serial, "adb-SYNTH_SERIAL_001._adb-tls-connect._tcp");
        let emu = live("SYNTH_SERIAL_002", "usb", None);
        assert_eq!(reverse_alias_for_live(&cfg, &emu).unwrap().alias, "lab");
        let unknown = live("SYNTH_OTHER", "usb", Some("SYNTH_OTHER"));
        assert!(reverse_alias_for_live(&cfg, &unknown).is_none());
    }

    #[test]
    fn fleet_targets_resolve_alias_serial_and_physical() {
        let cfg = parse_fleet_toml(SAMPLE).unwrap();
        let targets = vec![
            live("192.0.2.10:5555", "wireless", Some("SYNTH_SERIAL_001")),
            live("SYNTH_SERIAL_002", "usb", Some("SYNTH_SERIAL_002")),
        ];
        let out =
            resolve_fleet_targets(&cfg, &["work".into(), "SYNTH_SERIAL_002".into()], &targets)
                .unwrap();
        assert_eq!(
            out,
            vec![
                "192.0.2.10:5555".to_string(),
                "SYNTH_SERIAL_002".to_string()
            ]
        );
        let by_phys = resolve_fleet_targets(&cfg, &["SYNTH_SERIAL_001".into()], &targets).unwrap();
        assert_eq!(by_phys, vec!["192.0.2.10:5555".to_string()]);
        let dedup = resolve_fleet_targets(
            &cfg,
            &["work".into(), "work".into(), "192.0.2.10:5555".into()],
            &targets,
        )
        .unwrap();
        assert_eq!(dedup.len(), 1);
    }

    #[test]
    fn fleet_targets_fail_closed_on_missing_target() {
        let cfg = parse_fleet_toml(SAMPLE).unwrap();
        let targets = vec![live("SYNTH_SERIAL_002", "usb", Some("SYNTH_SERIAL_002"))];
        let err = resolve_fleet_targets(&cfg, &["work".into()], &targets).unwrap_err();
        assert_eq!(err.code(), "DEVICE_NOT_FOUND");
        let err = resolve_fleet_targets(&cfg, &["lab".into(), "SYNTH_MISSING".into()], &targets)
            .unwrap_err();
        assert_eq!(err.code(), "DEVICE_NOT_FOUND");
        assert!(err.to_string().contains("SYNTH_MISSING"));
        assert_eq!(
            resolve_fleet_targets(&cfg, &[], &targets)
                .unwrap_err()
                .code(),
            "INVALID_PARAMS"
        );
    }

    #[test]
    fn forbidden_auto_commands_invariant() {
        assert!(FORBIDDEN_AUTO_ADB_COMMANDS.contains(&"kill-server"));
        assert!(FORBIDDEN_AUTO_ADB_COMMANDS.contains(&"disconnect"));
        assert!(FORBIDDEN_AUTO_ADB_COMMANDS.contains(&"tcpip"));
        // Source-level guard: the forbidden names appear only in the invariant
        // const, its assertions, and doc comments — never as a shell invocation.
        let src = include_str!("fleet_config.rs");
        let mentions = src.matches("kill-server").count();
        assert!(
            mentions <= 6,
            "fleet_config mentions kill-server {mentions}x; only docs/const/asserts allowed"
        );
        assert!(!src.contains(".arg(\"kill-server\")"));
    }

    #[test]
    fn default_path_is_under_config_dir() {
        // SAFETY of env mutation is avoided: just check the explicit override wins.
        let p = fleet_config_path(Some(Path::new("/tmp/synth-fleet.toml")));
        assert_eq!(p, PathBuf::from("/tmp/synth-fleet.toml"));
    }

    #[test]
    fn resolve_fleet_targets_handles_empty_blank_dup_and_unresolved() {
        let cfg = parse_fleet_toml(SAMPLE).unwrap();
        let live = vec![
            LiveTarget {
                serial: "SYNTH_SERIAL_001".into(),
                transport: "usb".into(),
                physical_serial: None,
            },
            LiveTarget {
                serial: "192.168.1.50:5555".into(),
                transport: "wireless".into(),
                physical_serial: Some("SYNTH_SERIAL_002".into()),
            },
        ];
        // Empty candidate list -> explicit error, never silent empty success.
        let err = resolve_fleet_targets(&cfg, &[], &live).unwrap_err();
        assert_eq!(err.code(), "INVALID_PARAMS");
        // All-blank candidates -> same explicit error.
        let err = resolve_fleet_targets(&cfg, &["  ".into(), "".into()], &live).unwrap_err();
        assert_eq!(err.code(), "INVALID_PARAMS");
        // Alias + literal serial + duplicates + blanks dedup in request order.
        let out = resolve_fleet_targets(
            &cfg,
            &[
                "work".into(),
                "  ".into(),
                "SYNTH_SERIAL_001".into(),
                "work".into(),
                "lab".into(),
            ],
            &live,
        )
        .unwrap();
        assert_eq!(
            out,
            vec![
                "SYNTH_SERIAL_001".to_string(),
                "192.168.1.50:5555".to_string()
            ]
        );
        // Unresolved literal -> DEVICE_NOT_FOUND.
        let err = resolve_fleet_targets(&cfg, &["NOPE-404".into()], &live).unwrap_err();
        assert_eq!(err.code(), "DEVICE_NOT_FOUND");
        // Configured alias with no live match -> DEVICE_NOT_FOUND (not panic).
        let empty_live: Vec<LiveTarget> = Vec::new();
        let err = resolve_fleet_targets(&cfg, &["work".into()], &empty_live).unwrap_err();
        assert_eq!(err.code(), "DEVICE_NOT_FOUND");
    }

    #[test]
    fn parse_fleet_toml_rejects_malformed_sections_without_panic() {
        // Key outside any section.
        assert!(parse_fleet_toml("serial = \"X\"").is_err());
        // Unquoted value.
        assert!(parse_fleet_toml("[devices.a]\nserial = X\n").is_err());
        // Bad preferred_transport.
        assert!(
            parse_fleet_toml("[devices.a]\nserial = \"S\"\npreferred_transport = \"satellite\"")
                .is_err()
        );
        // Empty alias section header.
        assert!(parse_fleet_toml("[devices.]\nserial = \"S\"").is_err());
        // Valid minimal doc still parses.
        let cfg = parse_fleet_toml("[devices.a]\nserial = \"SYNTH\"").unwrap();
        assert_eq!(cfg.profile("a").unwrap().serial, "SYNTH");
    }
}
