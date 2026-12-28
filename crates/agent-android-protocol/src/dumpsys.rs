//! Battle-tested Android 9–16 `dumpsys` parsers for foreground apps, `FLAG_SECURE`,
//! Keyguard/BiometricPrompt, multi-SIM/VoIP calls, heads-up banners, display geometry,
//! and external `UiAutomation` conflict detection.

use std::collections::BTreeMap;
use std::sync::{LazyLock, OnceLock};

use regex::Regex;

use crate::types::{
    AuthState, BannerState, CallState, DisplayState, FlagSecureState, ForegroundState,
    NotificationEntry, ScreenGeometry, SurfaceFlingerDisplay, UiAutomationOwner,
};

fn push_unique(vec: &mut Vec<String>, item: String) {
    if !item.is_empty() && !vec.contains(&item) {
        vec.push(item);
    }
}

fn extract_package_from_component(comp: &str) -> Option<String> {
    let trimmed = comp.trim();
    if trimmed.is_empty() {
        return None;
    }
    let pkg = trimmed.split('/').next().unwrap_or("").trim();
    if pkg.contains('.')
        && pkg
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '_')
    {
        Some(pkg.to_string())
    } else {
        None
    }
}

/// Compile `pattern` once into a shared [`OnceLock<Option<Regex>>`]; a pattern that
/// fails to compile degrades to "no match" for that parser instead of panicking.
fn cached_regex(cell: &'static OnceLock<Option<Regex>>, pattern: &str) -> Option<&'static Regex> {
    cell.get_or_init(|| Regex::new(pattern).ok()).as_ref()
}

fn iter_window_blocks(windows_out: &str) -> Vec<(String, Vec<&str>)> {
    static WIN_HEADER_RE: OnceLock<Option<Regex>> = OnceLock::new();
    let Some(re) = cached_regex(
        &WIN_HEADER_RE,
        r"Window\s+#\d+\s+Window\{[0-9a-fA-F]+\s+u\d+\s+([^}]+)\}",
    ) else {
        return Vec::new();
    };
    let mut blocks = Vec::new();
    let mut cur_title: Option<String> = None;
    let mut cur_lines: Vec<&str> = Vec::new();

    for line in windows_out.lines() {
        if let Some(caps) = re.captures(line) {
            if let Some(t) = cur_title.take() {
                blocks.push((t, std::mem::take(&mut cur_lines)));
            }
            cur_title = Some(caps[1].trim().to_string());
            cur_lines.push(line);
        } else if cur_title.is_some() {
            cur_lines.push(line);
        }
    }
    if let Some(t) = cur_title {
        blocks.push((t, cur_lines));
    }
    blocks
}

fn is_window_block_visible(block: &str) -> bool {
    if block.contains("mViewVisibility=0x8") || block.contains("mViewVisibility=0x4") {
        return false;
    }
    if block.contains("isOnScreen=false") || block.contains("isVisible=false") {
        return false;
    }
    if block.contains("mHasSurface=false") && !block.contains("mHasSurface=true") {
        return false;
    }
    block.contains("isOnScreen=true")
        || block.contains("isVisible=true")
        || block.contains("mHasSurface=true")
        || block.contains("mViewVisibility=0x0")
        || (!block.contains("mHasSurface=") && !block.contains("isOnScreen="))
}

/// Parse foreground package, activity, and visible multi-window packages from `dumpsys`.
pub fn parse_foreground_state(activities_out: &str, windows_out: &str) -> ForegroundState {
    static RESUMED_RE: OnceLock<Option<Regex>> = OnceLock::new();
    static CURRENT_FOCUS_RE: OnceLock<Option<Regex>> = OnceLock::new();
    static FOCUSED_APP_RE: OnceLock<Option<Regex>> = OnceLock::new();

    let Some(resumed_re) = cached_regex(
        &RESUMED_RE,
        r"(?:topResumedActivity|mResumedActivity|ResumedActivity)\s*[:=]\s*ActivityRecord\{[^\n]*?\su\d+\s+([A-Za-z0-9_.$]+/[A-Za-z0-9_.$/]+)",
    ) else {
        return ForegroundState::default();
    };
    let Some(current_focus_re) = cached_regex(
        &CURRENT_FOCUS_RE,
        r"mCurrentFocus=Window\{[0-9a-fA-F]+\s+u\d+\s+([^}\n]+)\}",
    ) else {
        return ForegroundState::default();
    };
    let Some(focused_app_re) = cached_regex(
        &FOCUSED_APP_RE,
        r"mFocusedApp=(?:AppWindowToken|ActivityRecord)\{[^\n]*?\su\d+\s+([A-Za-z0-9_.$]+/[A-Za-z0-9_.$/]+)",
    ) else {
        return ForegroundState::default();
    };

    let mut primary_activity: Option<String> = None;
    let mut primary_package: Option<String> = None;
    let mut visible_packages: Vec<String> = Vec::new();

    for caps in resumed_re.captures_iter(activities_out) {
        let comp = caps[1].trim().to_string();
        if let Some(pkg) = extract_package_from_component(&comp) {
            if primary_activity.is_none() {
                primary_activity = Some(comp);
                primary_package = Some(pkg.clone());
            }
            push_unique(&mut visible_packages, pkg);
        }
    }

    // Compute has_act BEFORE merging windows_out so source attribution is exact.
    let has_act = primary_package.is_some() || !visible_packages.is_empty();

    let mut focused_window: Option<String> = None;
    let mut focused_package: Option<String> = None;
    let mut has_win = false;

    for caps in current_focus_re.captures_iter(windows_out) {
        let title = caps[1].trim();
        if title.eq_ignore_ascii_case("null") {
            continue;
        }
        has_win = true;
        focused_window = Some(title.to_string());
        if let Some(pkg) = extract_package_from_component(title) {
            focused_package = Some(pkg.clone());
            push_unique(&mut visible_packages, pkg);
        }
    }

    for caps in focused_app_re.captures_iter(windows_out) {
        let comp = caps[1].trim();
        has_win = true;
        if let Some(pkg) = extract_package_from_component(comp) {
            if focused_package.is_none() {
                focused_package = Some(pkg.clone());
            }
            if primary_activity.is_none() {
                primary_activity = Some(comp.to_string());
            }
            push_unique(&mut visible_packages, pkg);
        }
    }

    if primary_package.is_none() {
        primary_package = focused_package.clone();
    }

    let source = match (has_act, has_win) {
        (true, true) => "activities+windows",
        (true, false) => "activities",
        (false, true) => "windows",
        (false, false) => "none",
    }
    .to_string();

    ForegroundState {
        primary_package,
        primary_activity,
        visible_packages,
        focused_window,
        focused_package,
        source,
    }
}

/// Detect `FLAG_SECURE` windows from `dumpsys window windows` and optional `SurfaceFlinger`.
pub fn parse_flag_secure(windows_out: &str, surfaceflinger_out: &str) -> FlagSecureState {
    let mut secure_windows = Vec::new();
    for (title, lines) in iter_window_blocks(windows_out) {
        let block = lines.join("\n");
        if !is_window_block_visible(&block) {
            continue;
        }
        if block.contains("mSecure=true") || block.contains("FLAG_SECURE") {
            push_unique(&mut secure_windows, title);
        }
    }

    let mut secure_layers = Vec::new();
    let mut current_layer: Option<String> = None;
    for line in surfaceflinger_out.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("+ Layer") || trimmed.starts_with("Layer ") {
            if let Some(open) = trimmed.find('(') {
                if let Some(close) = trimmed.rfind(')') {
                    if close > open + 1 {
                        current_layer = Some(trimmed[open + 1..close].trim().to_string());
                    }
                }
            }
        }
        let is_flags_prop = trimmed.starts_with("layerFlags=") || trimmed.starts_with("flags=");
        if trimmed.contains("SECURE") {
            if is_flags_prop {
                if let Some(ref layer) = current_layer {
                    push_unique(&mut secure_layers, layer.clone());
                } else {
                    push_unique(&mut secure_layers, trimmed.to_string());
                }
            } else if trimmed.contains('|') {
                let first_col = trimmed.split('|').next().unwrap_or("").trim();
                if !first_col.is_empty() {
                    push_unique(&mut secure_layers, first_col.to_string());
                }
            } else if let Some(ref layer) = current_layer {
                push_unique(&mut secure_layers, layer.clone());
            }
        }
    }

    let sf_secure = !secure_layers.is_empty();
    let flag_secure = !secure_windows.is_empty() || sf_secure;
    FlagSecureState {
        flag_secure,
        capture_blocked: flag_secure,
        secure_windows,
        surfaceflinger_secure: sf_secure,
        secure_layers,
    }
}

const BIOMETRIC_MARKERS: &[&str] = &[
    "biometricprompt",
    "authcontainerview",
    "confirmdevicecredential",
    "com.samsung.android.biometrics",
    "samsungpass",
    "com.samsung.android.authfw",
    "keyguardbouncer",
];

/// Detect lockscreen / Keyguard and AOSP or Samsung One UI BiometricPrompt overlays.
pub fn parse_auth_state(
    policy_out: &str,
    trust_out: &str,
    windows_out: &str,
    biometric_out: &str,
    activities_out: &str,
) -> AuthState {
    let mut lock_reasons = Vec::new();
    let mut biometric_reasons = Vec::new();

    for (needle, reason) in [
        ("isStatusBarKeyguard=true", "policy:isStatusBarKeyguard"),
        ("mShowingLockscreen=true", "policy:mShowingLockscreen"),
        ("mDreamingLockscreen=true", "policy:mDreamingLockscreen"),
        ("isKeyguardLocked=true", "policy:isKeyguardLocked"),
    ] {
        if policy_out.contains(needle) {
            push_unique(&mut lock_reasons, reason.into());
        }
    }

    // Samsung One UI 8.5 / Android 16 prints `KeyguardServiceDelegate` / `KeyguardStateMonitor`
    // with `mIsShowing=true` or `showing=true` instead of `mShowingLockscreen=true`.
    if has_keyguard_showing_block(policy_out) {
        push_unique(&mut lock_reasons, "policy:KeyguardStateMonitor".into());
    }
    if has_keyguard_showing_block(windows_out) {
        push_unique(&mut lock_reasons, "windows:KeyguardStateMonitor".into());
    }

    if trust_out.contains("isDeviceLocked=true")
        || trust_out.contains("deviceLocked=true")
        || trust_out.contains("deviceLocked=1")
    {
        push_unique(&mut lock_reasons, "trust:deviceLocked".into());
    }

    if activities_out.contains("mKeyguardShowing=true")
        || activities_out.contains("mShowingLockscreen=true")
    {
        push_unique(&mut lock_reasons, "activities:KeyguardController".into());
    }

    let fg = parse_foreground_state(activities_out, windows_out);
    for candidate in fg
        .primary_activity
        .iter()
        .chain(fg.primary_package.iter())
        .chain(fg.visible_packages.iter())
    {
        let lowered = candidate.to_ascii_lowercase();
        if BIOMETRIC_MARKERS.iter().any(|m| lowered.contains(m)) {
            push_unique(&mut biometric_reasons, format!("activity:{candidate}"));
        }
    }

    if windows_out.contains("mShowingLockscreen=true") {
        push_unique(&mut lock_reasons, "windows:mShowingLockscreen".into());
    }
    if windows_out.contains("isStatusBarKeyguard=true") {
        push_unique(&mut lock_reasons, "windows:isStatusBarKeyguard".into());
    }
    for (title, lines) in iter_window_blocks(windows_out) {
        let block = lines.join("\n");
        if !is_window_block_visible(&block) {
            continue;
        }
        let lowered = title.to_ascii_lowercase();
        if BIOMETRIC_MARKERS.iter().any(|m| lowered.contains(m)) {
            push_unique(&mut biometric_reasons, format!("window:{title}"));
        }
    }

    if biometric_out.contains("isAuthenticating=true")
        || biometric_out
            .to_ascii_lowercase()
            .contains("state=authenticating")
    {
        push_unique(&mut biometric_reasons, "biometric:authenticating".into());
    }

    let locked = !lock_reasons.is_empty();
    let biometric_prompt = !biometric_reasons.is_empty();
    AuthState {
        locked,
        biometric_prompt,
        auth_required: locked || biometric_prompt,
        lock_reasons,
        biometric_reasons,
        credential_type: None,
    }
}

/// Detect active or ringing cellular / VoIP calls across multi-SIM telephony & telecom.
pub fn parse_call_state(telephony_out: &str, telecom_out: &str) -> CallState {
    static PHONE_ID_RE: OnceLock<Option<Regex>> = OnceLock::new();
    static CALL_STATE_RE: OnceLock<Option<Regex>> = OnceLock::new();
    static TELECOM_STATE_RE: OnceLock<Option<Regex>> = OnceLock::new();

    let Some(phone_re) = cached_regex(&PHONE_ID_RE, r"Phone Id\s*=\s*(\d+)") else {
        return CallState::default();
    };
    let Some(state_re) = cached_regex(&CALL_STATE_RE, r"\bmCallState\s*=\s*(\d+)") else {
        return CallState::default();
    };
    let Some(tc_re) = cached_regex(
        &TELECOM_STATE_RE,
        r"\b(RINGING|ACTIVE|DIALING|CONNECTING)\b",
    ) else {
        return CallState::default();
    };

    let mut phone_states = BTreeMap::new();
    let mut cur_phone = "0".to_string();
    let mut ringing = false;
    let mut offhook = false;

    for line in telephony_out.lines() {
        if let Some(c) = phone_re.captures(line) {
            cur_phone = c[1].to_string();
        }
        if let Some(c) = state_re.captures(line) {
            let val: i32 = c[1].parse().unwrap_or(0);
            phone_states.insert(cur_phone.clone(), val);
            if val == 1 {
                ringing = true;
            } else if val == 2 {
                offhook = true;
            }
        }
    }

    let mut telecom_calls = Vec::new();
    let mut is_voip = false;
    let mut in_calls_section = false;
    for line in telecom_out.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("mCalls:") {
            in_calls_section = true;
            continue;
        }
        if in_calls_section {
            if trimmed.is_empty() || (!line.starts_with(' ') && !line.starts_with('\t')) {
                in_calls_section = false;
                continue;
            }
            if let Some(c) = tc_re.captures(trimmed) {
                let st = c[1].to_string();
                if st == "RINGING" {
                    ringing = true;
                } else {
                    offhook = true;
                }
                if trimmed.to_ascii_lowercase().contains("voip")
                    || trimmed.to_ascii_lowercase().contains("self_managed")
                {
                    is_voip = true;
                }
                push_unique(&mut telecom_calls, format!("{st}: {trimmed}"));
            }
        }
    }

    let in_call = ringing || offhook;
    let state = if ringing {
        "ringing"
    } else if offhook {
        "offhook"
    } else {
        "idle"
    }
    .to_string();

    CallState {
        in_call,
        state,
        ringing,
        offhook,
        phone_states,
        telecom_calls,
        is_voip,
    }
}

/// Detect floating heads-up notifications & notification shade from `dumpsys`.
pub fn parse_banner_state(notification_out: &str, windows_out: &str) -> BannerState {
    let mut reasons = Vec::new();
    let mut banner_windows = Vec::new();

    let has_pinned_heads_up = notification_out.contains("hasPinnedHeadsUp=true")
        || notification_out.contains("mHasPinnedNotification=true");
    if has_pinned_heads_up {
        push_unique(&mut reasons, "notification:hasPinnedHeadsUp".into());
    }

    let mut shade_expanded = false;
    for (title, lines) in iter_window_blocks(windows_out) {
        let block = lines.join("\n");
        if !is_window_block_visible(&block) {
            continue;
        }
        let lowered = title.to_ascii_lowercase();
        if lowered.contains("headsup") || lowered.contains("briefpopup") {
            push_unique(&mut banner_windows, title.clone());
            push_unique(&mut reasons, format!("window:{title}"));
        } else if lowered.contains("notificationshade")
            && (block.contains("mViewVisibility=0x0") && block.contains("isFocused=true"))
        {
            shade_expanded = true;
            push_unique(&mut banner_windows, title.clone());
            push_unique(&mut reasons, format!("shade:{title}"));
        }
    }

    let has_banner = has_pinned_heads_up || !banner_windows.is_empty();
    BannerState {
        has_banner,
        has_pinned_heads_up,
        shade_expanded,
        banner_windows,
        reasons,
    }
}

fn viewport_re() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    cached_regex(&RE, r"DisplayViewport\{([^{}]*)\}")
}

fn viewport_field<'a>(body: &'a str, key: &str) -> Option<&'a str> {
    body.split(',').find_map(|part| {
        let (k, v) = part.split_once('=')?;
        (k.trim() == key).then(|| v.trim().trim_matches('\''))
    })
}

/// Pick `orientation=N` from the active primary (or `target_display`) `DisplayViewport{...}`,
/// skipping `isActive=false`, `valid=false` and negative-`physicalWidth` placeholders.
/// Returns the rotation and `display_out` with every viewport block removed.
fn active_viewport_rotation(
    display_out: &str,
    target_display: Option<u32>,
) -> (Option<u32>, String) {
    let Some(re) = viewport_re() else {
        return (None, display_out.to_string());
    };
    let wanted = target_display.unwrap_or(0);
    let mut by_id: Option<u32> = None;
    let mut internal: Option<u32> = None;
    let mut any: Option<u32> = None;
    for caps in re.captures_iter(display_out) {
        let body = &caps[1];
        let field = |k: &str| viewport_field(body, k);
        if field("isActive") == Some("false") || field("valid") == Some("false") {
            continue;
        }
        let negative = [
            "physicalWidth",
            "physicalHeight",
            "deviceWidth",
            "deviceHeight",
        ]
        .iter()
        .any(|k| field(k).is_some_and(|v| v.starts_with('-')));
        if negative {
            continue;
        }
        let Some(orientation) = field("orientation")
            .and_then(|v| v.parse::<u32>().ok())
            .filter(|o| *o <= 3)
        else {
            continue;
        };
        let display_id = field("displayId").and_then(|v| v.parse::<u32>().ok());
        if by_id.is_none() && display_id == Some(wanted) {
            by_id = Some(orientation);
        }
        if internal.is_none() && field("type") == Some("INTERNAL") {
            internal = Some(orientation);
        }
        if any.is_none() {
            any = Some(orientation);
        }
    }
    let rotation = if target_display.is_some() {
        by_id
    } else {
        by_id.or(internal).or(any)
    };
    (rotation, re.replace_all(display_out, "").into_owned())
}

/// Vivo / iQOO (OriginOS) prints `Viewport INTERNAL ... orientation=N` instead of
/// `DisplayViewport{...}`.
fn vivo_viewport_rotation(display_out: &str) -> Option<u32> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    let re = cached_regex(
        &RE,
        r"Viewport\s+INTERNAL\b[^\n]*?\borientation\s*[=:]\s*([0-3])\b",
    )?;
    re.captures(display_out)
        .and_then(|c| c[1].parse::<u32>().ok())
}

/// Parse physical/override resolution, density, and rotation from `wm` & `dumpsys display`.
pub fn parse_display_state(wm_size: &str, wm_density: &str, display_out: &str) -> DisplayState {
    parse_display_state_for(wm_size, wm_density, display_out, None)
}

/// [`parse_display_state`] scoped to a logical display id (`None` = primary display 0 /
/// active internal viewport). Unscoped `wm` output describes only the primary display.
pub fn parse_display_state_for(
    wm_size: &str,
    wm_density: &str,
    display_out: &str,
    target_display: Option<u32>,
) -> DisplayState {
    if let Some(id) = target_display.filter(|&id| id != 0) {
        let Some((width, height, density, rotation)) = logical_display_geometry(display_out, id)
        else {
            return DisplayState::default();
        };
        return DisplayState {
            width: Some(width),
            height: Some(height),
            density: Some(density),
            rotation,
            rotation_degrees: rotation * 90,
            orientation: if width > height { "landscape" } else { "portrait" }.into(),
            ..DisplayState::default()
        };
    }
    primary_display_state(wm_size, wm_density, display_out, target_display).0
}

/// Geometry suitable for deciding where a press will land: no guessed dimensions, DPI or rotation.
pub fn parse_reported_display_geometry(
    wm_size: &str,
    wm_density: &str,
    display_out: &str,
    target_display: Option<u32>,
) -> Option<ScreenGeometry> {
    let (w, h, dpi, rotation) = if let Some(id) = target_display.filter(|&id| id != 0) {
        logical_display_geometry(display_out, id)?
    } else if let Some(geometry) = logical_display_geometry(display_out, 0) {
        geometry
    } else {
        let (state, rotation) = primary_display_state(wm_size, wm_density, display_out, target_display);
        (state.width?, state.height?, state.density?, rotation?)
    };
    (w > 0 && h > 0 && dpi > 0).then(|| ScreenGeometry::new(w, h, dpi, rotation * 90))
}

/// AOSP LogicalDisplay.dumpLocked prints the ID and both DisplayInfo records inside
/// `Logical Displays` / `Display N:`. The WM override, when present, supplies all four
/// fields (logicalWidth/Height, logicalDensityDpi and rotation); never mix the records.
fn logical_display_geometry(out: &str, id: u32) -> Option<(u32, u32, u32, u32)> {
    static INFO: LazyLock<Option<Regex>> = LazyLock::new(|| {
        Regex::new(r#"^DisplayInfo\{".*?", displayId (\d+), (?:.*?, )?real (\d+) x (\d+), .*?, rotation ([0-3]), .*?, density (\d+) \("#).ok()
    });
    let info = INFO.as_ref()?;
    let mut lines = out.lines();
    let section = lines.find(|line| line.trim_start().starts_with("Logical Displays: size="))?;
    let indent = |line: &str| line.len() - line.trim_start().len();
    let mut displays = lines.filter(|line| !line.trim().is_empty())
        .take_while(|line| indent(line) > indent(section))
        .peekable();
    let mut geometry = None;
    let mut seen = false;
    while let Some(header) = displays.next() {
        let block = std::iter::from_fn(|| {
            displays.next_if(|line| indent(line) > indent(header))
        });
        if header.trim().strip_prefix("Display ").and_then(|s| s.strip_suffix(':'))
            .and_then(|s| s.parse::<u32>().ok()) != Some(id) {
            block.for_each(drop);
            continue;
        }
        if seen {
            return None;
        }
        seen = true;
        let mut block_id = None;
        let mut base = None;
        let mut override_info = None;
        for line in block.map(str::trim) {
            if let Some(value) = line.strip_prefix("mDisplayId=") {
                block_id = value.parse::<u32>().ok();
            } else if let Some(value) = line.strip_prefix("mBaseDisplayInfo=") {
                base = Some(value);
            } else if let Some(value) = line.strip_prefix("mOverrideDisplayInfo=") {
                override_info = Some(value);
            }
        }
        if block_id != Some(id) {
            return None;
        }
        let fields = info.captures(match override_info? { "null" => base?, value => value })?;
        if fields[1].parse::<u32>().ok()? != id {
            return None;
        }
        let w = fields[2].parse::<u32>().ok()?;
        let h = fields[3].parse::<u32>().ok()?;
        let dpi = fields[5].parse::<u32>().ok()?;
        let rotation = fields[4].parse::<u32>().ok()?;
        geometry = (w > 0 && h > 0 && dpi > 0).then_some((w, h, dpi, rotation));
    }
    geometry
}

fn primary_display_state(
    wm_size: &str,
    wm_density: &str,
    display_out: &str,
    target_display: Option<u32>,
) -> (DisplayState, Option<u32>) {
    static PHYS_SIZE_RE: OnceLock<Option<Regex>> = OnceLock::new();
    static OVR_SIZE_RE: OnceLock<Option<Regex>> = OnceLock::new();
    static PHYS_DEN_RE: OnceLock<Option<Regex>> = OnceLock::new();
    static OVR_DEN_RE: OnceLock<Option<Regex>> = OnceLock::new();
    static SURF_ROT_RE: OnceLock<Option<Regex>> = OnceLock::new();
    static ROT_NAMED_RE: OnceLock<Option<Regex>> = OnceLock::new();

    let Some(phys_size_re) = cached_regex(&PHYS_SIZE_RE, r"Physical size:\s*(\d+)x(\d+)") else {
        return (DisplayState::default(), None);
    };
    let Some(ovr_size_re) = cached_regex(&OVR_SIZE_RE, r"Override size:\s*(\d+)x(\d+)") else {
        return (DisplayState::default(), None);
    };
    let Some(phys_den_re) = cached_regex(&PHYS_DEN_RE, r"Physical density:\s*(\d+)") else {
        return (DisplayState::default(), None);
    };
    let Some(ovr_den_re) = cached_regex(&OVR_DEN_RE, r"Override density:\s*(\d+)") else {
        return (DisplayState::default(), None);
    };
    let Some(surf_rot_re) = cached_regex(
        &SURF_ROT_RE,
        r"(?:SurfaceOrientation|mCurrentOrientation|orientation)\s*[:=]\s*([0-3])\b",
    ) else {
        return (DisplayState::default(), None);
    };
    let Some(rot_named_re) = cached_regex(
        &ROT_NAMED_RE,
        r"(?:ROTATION_|Rotation)(0|90|180|270)\b",
    ) else {
        return (DisplayState::default(), None);
    };

    let physical = phys_size_re.captures(wm_size).map(|c| {
        (
            c[1].parse::<u32>().unwrap_or(0),
            c[2].parse::<u32>().unwrap_or(0),
        )
    });
    let ovr = ovr_size_re.captures(wm_size).map(|c| {
        (
            c[1].parse::<u32>().unwrap_or(0),
            c[2].parse::<u32>().unwrap_or(0),
        )
    });
    let physical_density = phys_den_re
        .captures(wm_density)
        .and_then(|c| c[1].parse::<u32>().ok());
    let override_density = ovr_den_re
        .captures(wm_density)
        .and_then(|c| c[1].parse::<u32>().ok());

    // Viewports are authoritative but only the active primary/target one counts; strip all
    // viewport blocks before the generic fallbacks so inactive (folded/off) panels never leak.
    let (viewport_rotation, display_rest) = active_viewport_rotation(display_out, target_display);
    let reported_rotation = viewport_rotation
        .or_else(|| vivo_viewport_rotation(&display_rest))
        .or_else(|| {
            rot_named_re.captures(&display_rest).map(|c| match &c[1] {
                "90" => 1,
                "180" => 2,
                "270" => 3,
                _ => 0,
            })
        })
        .or_else(|| surf_rot_re.captures(&display_rest)?.get(1)?.as_str().parse().ok());
    let rotation = reported_rotation.unwrap_or(0);
    let rotation_degrees = match rotation {
        1 => 90,
        2 => 180,
        3 => 270,
        _ => 0,
    };

    let base = ovr.or(physical);
    let (width, height) = match base {
        Some((bw, bh)) if rotation == 1 || rotation == 3 => (Some(bh), Some(bw)),
        Some((bw, bh)) => (Some(bw), Some(bh)),
        None => (None, None),
    };
    let orientation = match (width, height) {
        (Some(w), Some(h)) if w > h => "landscape",
        (Some(_), Some(_)) => "portrait",
        _ if rotation == 1 || rotation == 3 => "landscape",
        _ => "portrait",
    }
    .to_string();

    (DisplayState {
        physical_width: physical.map(|p| p.0),
        physical_height: physical.map(|p| p.1),
        override_width: ovr.map(|p| p.0),
        override_height: ovr.map(|p| p.1),
        width,
        height,
        physical_density,
        override_density,
        density: override_density.or(physical_density),
        rotation,
        rotation_degrees,
        orientation,
    }, reported_rotation)
}

/// Detect whether another Android `UiAutomation` client is already registered on the device.
pub fn parse_active_uiautomation(
    processes_out: &str,
    accessibility_out: &str,
) -> UiAutomationOwner {
    static ACTIVE_INSTR_RE: OnceLock<Option<Regex>> = OnceLock::new();
    static COMP_RE: OnceLock<Option<Regex>> = OnceLock::new();

    let Some(active_re) = cached_regex(
        &ACTIVE_INSTR_RE,
        r"ActiveInstrumentation\{[^}]*\{([A-Za-z0-9_.]+)/([A-Za-z0-9_.$]+)\}",
    ) else {
        return UiAutomationOwner::default();
    };
    let Some(comp_re) = cached_regex(
        &COMP_RE,
        r"mClass=ComponentInfo\{([A-Za-z0-9_.]+)/([A-Za-z0-9_.$]+)\}",
    ) else {
        return UiAutomationOwner::default();
    };

    let mut pkg = None;
    let mut comp = None;
    if let Some(caps) = active_re
        .captures(processes_out)
        .or_else(|| comp_re.captures(processes_out))
    {
        pkg = Some(caps[1].to_string());
        comp = Some(format!("{}/{}", &caps[1], &caps[2]));
    }
    let has_conn = processes_out.contains("mUiAutomationConnection=")
        && !processes_out.contains("mUiAutomationConnection=null");
    if comp.is_some() && has_conn {
        return UiAutomationOwner {
            active: true,
            package: pkg,
            component: comp,
            source: "activity_processes".into(),
        };
    }

    if accessibility_out.contains("Ui Automation[") {
        let source = if comp.is_some() {
            "accessibility+processes"
        } else {
            "accessibility"
        }
        .to_string();
        return UiAutomationOwner {
            active: true,
            package: pkg,
            component: comp,
            source,
        };
    }

    UiAutomationOwner {
        active: false,
        package: pkg,
        component: comp,
        source: "none".into(),
    }
}

/// Detect `KeyguardStateMonitor` / `KeyguardServiceDelegate` `mIsShowing=true` or `showing=true`
/// in `dumpsys window policy` or `dumpsys window windows` (Samsung One UI 8.5 / Android 16).
fn has_keyguard_showing_block(dump: &str) -> bool {
    let mut in_keyguard_block = false;
    let mut block_indent: usize = 0;

    for line in dump.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let indent = line.len() - line.trim_start().len();
        if trimmed.starts_with("KeyguardStateMonitor")
            || trimmed.starts_with("KeyguardServiceDelegate")
        {
            in_keyguard_block = true;
            block_indent = indent;
            if trimmed.contains("mIsShowing=true") || trimmed.contains("showing=true") {
                return true;
            }
            continue;
        }
        if in_keyguard_block {
            if indent <= block_indent {
                in_keyguard_block = false;
                continue;
            }
            if trimmed.contains("mIsShowing=true") || trimmed.contains("showing=true") {
                return true;
            }
        }
    }
    false
}

/// Detect whether the soft keyboard (IME) is currently visible from `dumpsys input_method`.
///
/// Matches both AOSP `mInputShown=true` and OEM `isInputShown=true` variants so swipe/scroll
/// actions can dismiss Samsung Honeyboard / Gboard before gesturing instead of swipe-typing.
pub fn parse_ime_shown(input_method_out: &str) -> bool {
    input_method_out.contains("mInputShown=true") || input_method_out.contains("isInputShown=true")
}

#[derive(Default)]
struct SfDisplayBuilder {
    display: SurfaceFlingerDisplay,
    state_seen: bool,
}

fn upsert_sf_display<'a>(
    builders: &'a mut Vec<SfDisplayBuilder>,
    sf_id: &str,
) -> &'a mut SfDisplayBuilder {
    let pos = match builders.iter().position(|b| b.display.sf_id == sf_id) {
        Some(pos) => pos,
        None => {
            builders.push(SfDisplayBuilder {
                display: SurfaceFlingerDisplay {
                    sf_id: sf_id.to_string(),
                    ..SurfaceFlingerDisplay::default()
                },
                state_seen: false,
            });
            builders.len() - 1
        }
    };
    &mut builders[pos]
}

/// Parse SurfaceFlinger physical display ids (`dumpsys SurfaceFlinger --display-id`) and join
/// them with logical ids / names / power state from `cmd display get-displays` and
/// `dumpsys display` (`uniqueId="local:<sf_id>"`). 64-bit ids are kept as strings.
pub fn parse_surfaceflinger_display_ids(
    sf_display_id_out: &str,
    cmd_display_out: &str,
    dumpsys_display_out: &str,
) -> Vec<SurfaceFlingerDisplay> {
    static SF_RE: OnceLock<Option<Regex>> = OnceLock::new();
    static SF_NAME_RE: OnceLock<Option<Regex>> = OnceLock::new();
    static UNIQUE_RE: OnceLock<Option<Regex>> = OnceLock::new();
    static INFO_NAME_RE: OnceLock<Option<Regex>> = OnceLock::new();
    static INFO_ID_RE: OnceLock<Option<Regex>> = OnceLock::new();
    static MDISPLAY_RE: OnceLock<Option<Regex>> = OnceLock::new();
    static STATE_RE: OnceLock<Option<Regex>> = OnceLock::new();

    let Some(sf_re) = cached_regex(
        &SF_RE,
        r"^\s*Display\s+(\d+)\s*(?:\(HWC display (\d+)\))?\s*:?(.*)$",
    ) else {
        return Vec::new();
    };
    let Some(sf_name_re) = cached_regex(&SF_NAME_RE, r#"displayName="([^"]*)""#) else {
        return Vec::new();
    };
    let Some(unique_re) =
        cached_regex(&UNIQUE_RE, r#"uniqueId[=:\s]+["']?local:(\d+)"#)
    else {
        return Vec::new();
    };
    let Some(info_name_re) = cached_regex(
        &INFO_NAME_RE,
        r#"(?:DisplayDeviceInfo|DisplayInfo)\{"([^"]*)""#,
    ) else {
        return Vec::new();
    };
    let Some(info_id_re) = cached_regex(&INFO_ID_RE, r"\bdisplayId[ =](\d+)") else {
        return Vec::new();
    };
    let Some(mdisplay_re) = cached_regex(&MDISPLAY_RE, r"\bmDisplayId=(\d+)") else {
        return Vec::new();
    };
    let Some(state_re) = cached_regex(
        &STATE_RE,
        r"\bstate[ =](ON|OFF|DOZE_SUSPEND|DOZE|ON_SUSPEND|VR|UNKNOWN)\b",
    ) else {
        return Vec::new();
    };

    let mut builders: Vec<SfDisplayBuilder> = Vec::new();

    for line in sf_display_id_out.lines() {
        let Some(caps) = sf_re.captures(line) else {
            continue;
        };
        let rest = caps.get(3).map_or("", |m| m.as_str());
        let hwc = caps.get(2).and_then(|m| m.as_str().parse::<u32>().ok());
        if hwc.is_none() && !rest.contains("displayName=") && !rest.contains("port=") {
            continue;
        }
        let entry = upsert_sf_display(&mut builders, &caps[1]);
        if let Some(name) = sf_name_re.captures(rest) {
            if entry.display.name.is_empty() {
                entry.display.name = name[1].to_string();
            }
        }
        if hwc == Some(0) {
            entry.display.is_internal = true;
        }
    }

    for text in [cmd_display_out, dumpsys_display_out] {
        let mut ctx_logical: Option<u32> = None;
        for line in text.lines() {
            if !line.trim().is_empty() && !line.starts_with([' ', '\t']) {
                ctx_logical = None;
            }
            if let Some(c) = mdisplay_re.captures(line) {
                ctx_logical = c[1].parse::<u32>().ok();
            }
            let Some(uc) = unique_re.captures(line) else {
                continue;
            };
            let is_device_info = line.contains("DisplayDeviceInfo{");
            let logical = if is_device_info {
                None
            } else {
                info_id_re
                    .captures(line)
                    .and_then(|c| c[1].parse::<u32>().ok())
                    .or(ctx_logical)
            };
            let internal = line.contains("type INTERNAL")
                || line.contains("type=INTERNAL")
                || line.contains("FLAG_DEFAULT_DISPLAY");
            let state = state_re.captures(line).map(|c| c[1].to_string());
            let name = info_name_re.captures(line).map(|c| c[1].to_string());

            let entry = upsert_sf_display(&mut builders, &uc[1]);
            if entry.display.logical_id.is_none() {
                entry.display.logical_id = logical;
            }
            if let Some(name) = name {
                if entry.display.name.is_empty() {
                    entry.display.name = name;
                }
            }
            entry.display.is_internal |= internal;
            if let Some(state) = state {
                entry.state_seen = true;
                entry.display.active |= state == "ON";
            }
        }
    }

    let mut displays: Vec<SurfaceFlingerDisplay> = builders
        .into_iter()
        .map(|b| {
            let mut d = b.display;
            if !b.state_seen {
                d.active = d.logical_id.is_some();
            }
            d
        })
        .collect();
    displays.sort_by_key(|d| (d.logical_id.is_none(), d.logical_id.unwrap_or(u32::MAX)));
    displays
}

/// Map a logical display id to its SurfaceFlinger physical id. `None` auto-selects the active
/// internal panel (on foldables the one whose state is `ON`).
pub fn resolve_sf_display_id(
    displays: &[SurfaceFlingerDisplay],
    logical: Option<u32>,
) -> Option<String> {
    if let Some(id) = logical {
        if let Some(d) = displays.iter().find(|d| d.logical_id == Some(id)) {
            return Some(d.sf_id.clone());
        }
        if id != 0 {
            return None;
        }
    }
    displays
        .iter()
        .find(|d| d.is_internal && d.active)
        .or_else(|| {
            displays
                .iter()
                .find(|d| d.active && d.logical_id == Some(0))
        })
        .or_else(|| displays.iter().find(|d| d.logical_id == Some(0)))
        .or_else(|| displays.iter().find(|d| d.is_internal))
        .or_else(|| displays.first())
        .map(|d| d.sf_id.clone())
}

fn notification_extra(block: &[&str], key: &str) -> String {
    let prefix = format!("{key}=");
    let Some(rest) = block
        .iter()
        .find_map(|line| line.trim().strip_prefix(prefix.as_str()))
    else {
        return String::new();
    };
    let rest = rest.trim();
    if rest == "null" {
        return String::new();
    }
    // `String (value)` / `SpannableString (value)` -> `value`
    if let Some(open) = rest.find(" (") {
        let type_name = &rest[..open];
        if rest.ends_with(')') && type_name.chars().all(|c| c.is_ascii_alphanumeric()) {
            return rest[open + 2..rest.len() - 1].to_string();
        }
    }
    rest.to_string()
}

/// Parse posted notifications from `dumpsys notification --noredact`.
///
/// Each `NotificationRecord(...)` block yields package, key, `android.title`/`android.text`
/// extras (falling back to `android.bigText`), post time, ongoing flag and category. Records
/// repeated across dump sections are de-duplicated by key.
pub fn parse_notifications(dumpsys_notification_noredact: &str) -> Vec<NotificationEntry> {
    static PKG_RE: OnceLock<Option<Regex>> = OnceLock::new();
    static KEY_RE: OnceLock<Option<Regex>> = OnceLock::new();
    static FLAGS_RE: OnceLock<Option<Regex>> = OnceLock::new();
    static CATEGORY_RE: OnceLock<Option<Regex>> = OnceLock::new();
    static TIME_RE: OnceLock<Option<Regex>> = OnceLock::new();

    let Some(pkg_re) = cached_regex(&PKG_RE, r"\bpkg=([A-Za-z0-9_.]+)") else {
        return Vec::new();
    };
    let Some(key_re) = cached_regex(&KEY_RE, r"\bkey=(\S+)") else {
        return Vec::new();
    };
    let Some(flags_re) = cached_regex(&FLAGS_RE, r"\bflags=0x([0-9a-fA-F]+)") else {
        return Vec::new();
    };
    let Some(category_re) = cached_regex(&CATEGORY_RE, r"\bcategory=([A-Za-z_]+)") else {
        return Vec::new();
    };
    let Some(time_re) = cached_regex(
        &TIME_RE,
        r"\b(postTime|when|mCreationTimeMs|mRankingTimeMs)=(\d{10,})",
    ) else {
        return Vec::new();
    };

    let lines: Vec<&str> = dumpsys_notification_noredact.lines().collect();
    let mut entries: Vec<NotificationEntry> = Vec::new();
    let mut idx = 0;
    while idx < lines.len() {
        let header = lines[idx];
        if !header.contains("NotificationRecord(") {
            idx += 1;
            continue;
        }
        let header_indent = header.len() - header.trim_start().len();
        let mut end = idx + 1;
        while end < lines.len() {
            let line = lines[end];
            if line.contains("NotificationRecord(") {
                break;
            }
            let indent = line.len() - line.trim_start().len();
            if !line.trim().is_empty() && indent <= header_indent {
                break;
            }
            end += 1;
        }
        let block = &lines[idx..end];
        idx = end;

        let package = pkg_re
            .captures(header)
            .map(|c| c[1].to_string())
            .unwrap_or_default();
        let key = block[1..]
            .iter()
            .find_map(|l| l.trim().strip_prefix("key="))
            .map(|k| k.trim().to_string())
            .or_else(|| {
                key_re
                    .captures(header)
                    .map(|c| c[1].trim_end_matches(':').to_string())
            })
            .unwrap_or_default();
        let title = notification_extra(block, "android.title");
        let mut text = notification_extra(block, "android.text");
        if text.is_empty() {
            text = notification_extra(block, "android.bigText");
        }
        let joined = block.join("\n");
        let posted_at_ms = ["postTime", "when", "mCreationTimeMs", "mRankingTimeMs"]
            .iter()
            .find_map(|wanted| {
                time_re
                    .captures_iter(&joined)
                    .find(|c| &c[1] == *wanted)
                    .and_then(|c| c[2].parse::<i64>().ok())
                    .filter(|v| *v > 0)
            });
        let flags = flags_re
            .captures(&joined)
            .and_then(|c| u64::from_str_radix(&c[1], 16).ok())
            .unwrap_or(0);
        let ongoing = (flags & 0x2) != 0 || joined.contains("ONGOING_EVENT");
        let category = category_re
            .captures(&joined)
            .map(|c| c[1].to_string())
            .filter(|c| c != "null")
            .unwrap_or_default();

        let duplicate = entries.iter().any(|e| {
            if key.is_empty() {
                e.package == package && e.title == title && e.text == text
            } else {
                e.key == key
            }
        });
        if duplicate {
            continue;
        }
        entries.push(NotificationEntry {
            package,
            key,
            title,
            text,
            posted_at_ms,
            ongoing,
            category,
        });
    }
    entries
}

/// Parse `dumpsys power` wakefulness: `Some(true)` for `mWakefulness=Awake`, `Some(false)` for
/// `Asleep`/`Dozing`/`Dreaming`, `None` when absent.
pub fn parse_wakefulness_awake(power_out: &str) -> Option<bool> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    let re = cached_regex(
        &RE,
        r"\b(?:mWakefulness(?:Raw)?|getWakefulnessLocked\(\))\s*=\s*([A-Za-z]+)",
    )?;
    re.captures(power_out)
        .map(|c| c[1].eq_ignore_ascii_case("awake"))
}

/// Parse the lockscreen credential kind from `dumpsys lock_settings`
/// (`CredentialType: PIN|PASSWORD|PATTERN|NONE`, legacy numeric types, or `quality=`).
/// Returns `PIN`, `PASSWORD`, `PATTERN`, or `NONE`.
pub fn parse_credential_type(lock_settings_out: &str) -> Option<String> {
    static TYPE_RE: OnceLock<Option<Regex>> = OnceLock::new();
    static QUALITY_RE: OnceLock<Option<Regex>> = OnceLock::new();
    let type_re = cached_regex(&TYPE_RE, r"(?i)\bCredential\s*Type\s*[:=]\s*(-?\d+|[A-Za-z_]+)");
    let quality_re = cached_regex(&QUALITY_RE, r"(?i)\bquality\s*[:=]\s*(\d+)");

    if let Some(c) = type_re.and_then(|re| re.captures(lock_settings_out)) {
        let raw = c[1].to_ascii_uppercase();
        let mapped = match raw.as_str() {
            "PIN" | "3" => Some("PIN"),
            "PASSWORD" | "PASSWORD_OR_PIN" | "2" | "4" => Some("PASSWORD"),
            "PATTERN" | "1" => Some("PATTERN"),
            "NONE" | "-1" => Some("NONE"),
            _ => None,
        };
        if let Some(kind) = mapped {
            return Some(kind.to_string());
        }
    }
    let quality = quality_re
        .and_then(|re| re.captures(lock_settings_out))
        .and_then(|c| c[1].parse::<u64>().ok())?;
    let kind = match quality {
        0 => "NONE",
        0x10000 => "PATTERN",
        0x20000 | 0x30000 => "PIN",
        0x40000 | 0x50000 | 0x60000 => "PASSWORD",
        _ => return None,
    };
    Some(kind.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn android15_displays_merge_and_has_act_attribution() {
        let act = "  topResumedActivity=ActivityRecord{1 u0 com.android.settings/.Settings t1}\n";
        let win = "  mCurrentFocus=Window{def u0 com.google.android.settings.intelligence/com.google.android.settings.intelligence.SearchActivity}\n";
        let fg = parse_foreground_state(act, win);
        assert_eq!(fg.primary_package.as_deref(), Some("com.android.settings"));
        assert_eq!(
            fg.focused_package.as_deref(),
            Some("com.google.android.settings.intelligence")
        );
        assert_eq!(fg.source, "activities+windows");
    }

    #[test]
    fn surfaceflinger_layer_flags_secure_extracts_layer_name() {
        let sf = "+ Layer (com.toss.bank/AuthActivity#0)\n  layerFlags=OPAQUE | SECURE\n";
        let st = parse_flag_secure("", sf);
        assert!(st.flag_secure);
        assert!(st.surfaceflinger_secure);
        assert_eq!(st.secure_layers, vec!["com.toss.bank/AuthActivity#0"]);
    }

    #[test]
    fn detects_external_uiautomation_conflict_owner() {
        let proc_out = "ActiveInstrumentation{6ee {com.example.helper/com.example.helper.Inst} 1 procs}\nmUiAutomationConnection=Proxy@123\n";
        let owner = parse_active_uiautomation(proc_out, "");
        assert!(owner.active);
        assert_eq!(owner.package.as_deref(), Some("com.example.helper"));
    }

    #[test]
    fn detects_samsung_one_ui_85_keyguard_state_monitor_lock_and_unlock() {
        let locked_policy = "\
KeyguardServiceDelegate
  deviceHasKeyguard=true
  KeyguardStateMonitor
    mIsShowing=true
    mSimSecure=false
    mTrusted=false
";
        let st_locked = parse_auth_state(locked_policy, "deviceLocked=1", "", "", "");
        assert!(st_locked.locked);
        assert!(
            st_locked
                .lock_reasons
                .iter()
                .any(|r| r == "policy:KeyguardStateMonitor")
        );

        let unlocked_policy = "\
KeyguardServiceDelegate
  deviceHasKeyguard=true
  KeyguardStateMonitor
    mIsShowing=false
    mSimSecure=false
    mTrusted=true
";
        let st_unlocked = parse_auth_state(unlocked_policy, "deviceLocked=0", "", "", "");
        assert!(!st_unlocked.locked);
    }

    #[test]
    fn parses_soft_keyboard_visibility_from_dumpsys_input_method() {
        assert!(parse_ime_shown(
            "  mInputShown=true mIsInputViewShown=true\n"
        ));
        assert!(parse_ime_shown("  isInputShown=true\n"));
        assert!(!parse_ime_shown(
            "  mInputShown=false mShowRequested=false\n"
        ));
        assert!(!parse_ime_shown(""));
    }

    const WM_SIZE: &str = "Physical size: 1080x2400\n";
    const WM_DENSITY: &str = "Physical density: 420\n";

    #[test]
    fn display_rotation_accepts_android15_camel_case() {
        let st = parse_display_state(WM_SIZE, WM_DENSITY, "  mRotation=Rotation90\n");
        assert_eq!(st.rotation, 1);
        assert_eq!(st.rotation_degrees, 90);
        assert_eq!((st.width, st.height), (Some(2400), Some(1080)));
        assert_eq!(st.orientation, "landscape");
        let st = parse_display_state(WM_SIZE, WM_DENSITY, "  rotation=ROTATION_270\n");
        assert_eq!(st.rotation, 3);
    }

    #[test]
    fn display_rotation_accepts_vivo_viewport_internal() {
        let out =
            "  Viewport INTERNAL: displayId=0, uniqueId=local:0, orientation=2, deviceWidth=1080\n";
        let st = parse_display_state(WM_SIZE, WM_DENSITY, out);
        assert_eq!(st.rotation, 2);
        assert_eq!(st.orientation, "portrait");
    }

    #[test]
    fn display_rotation_scoped_to_active_primary_viewport() {
        let out = "\
  mViewports=[DisplayViewport{type=INTERNAL, valid=true, isActive=false, displayId=0, uniqueId='local:111', physicalPort=1, orientation=1, logicalFrame=Rect(0, 0 - 2208, 1840), physicalFrame=Rect(0, 0 - 2208, 1840), deviceWidth=2208, deviceHeight=1840}, DisplayViewport{type=INTERNAL, valid=true, isActive=true, displayId=0, uniqueId='local:222', physicalPort=0, orientation=0, logicalFrame=Rect(0, 0 - 1080, 2400), physicalFrame=Rect(0, 0 - 1080, 2400), deviceWidth=1080, deviceHeight=2400}, DisplayViewport{type=VIRTUAL, valid=true, isActive=true, displayId=7, uniqueId='virtual:x', orientation=3, physicalWidth=-1, deviceWidth=720, deviceHeight=1280}]
  mCurrentOrientation=1
";
        let st = parse_display_state(WM_SIZE, WM_DENSITY, out);
        assert_eq!(
            st.rotation, 0,
            "inactive folded panel must not leak rotation"
        );
        assert_eq!(st.orientation, "portrait");
        // A viewport is not a DisplayInfo record and cannot supply its logical density.
        let st7 = parse_display_state_for(WM_SIZE, WM_DENSITY, out, Some(7));
        assert_eq!(st7, DisplayState::default());
    }

    #[test]
    fn display_rotation_all_viewports_inactive_falls_back_outside_blocks() {
        let out = "DisplayViewport{valid=true, isActive=false, displayId=0, orientation=3}\n";
        let st = parse_display_state(WM_SIZE, WM_DENSITY, out);
        assert_eq!(st.rotation, 0);
    }

    const SF_IDS: &str = "\
Display 4619827259835644672 (HWC display 0): port=0 pnpId=QCM displayName=\"Inner Panel\"
Display 4619827551948147201 (HWC display 1): port=1 pnpId=QCM displayName=\"Cover Panel\"
";

    #[test]
    fn surfaceflinger_ids_join_logical_displays_and_pick_active_foldable_panel() {
        let dumpsys_display = "\
Display Devices: size=2
  DisplayDeviceInfo{\"Built-in Screen\": uniqueId=\"local:4619827259835644672\", 2208 x 1840, modeId 1, type INTERNAL, address {port=0}, state OFF, FLAG_ALLOWED_TO_BE_DEFAULT_DISPLAY, FLAG_SECURE}
  DisplayDeviceInfo{\"Built-in Screen\": uniqueId=\"local:4619827551948147201\", 1080 x 2400, modeId 2, type INTERNAL, address {port=1}, state ON, FLAG_DEFAULT_DISPLAY, FLAG_SECURE}
Logical Displays: size=1
  Display 0:
    mDisplayId=0
    mPrimaryDisplayDevice=Built-in Screen
    mBaseDisplayInfo=DisplayInfo{\"Built-in Screen\", displayId 0, displayGroupId 0, FLAG_SECURE, real 1080 x 2400, modes [{id=2, width=1080}], rotation 0, state ON, committedState ON, type INTERNAL, uniqueId \"local:4619827551948147201\", address {port=1}}
";
        let displays = parse_surfaceflinger_display_ids(SF_IDS, "", dumpsys_display);
        assert_eq!(displays.len(), 2);
        assert_eq!(displays[0].sf_id, "4619827551948147201");
        assert_eq!(displays[0].logical_id, Some(0));
        assert_eq!(displays[0].name, "Cover Panel");
        assert!(displays[0].is_internal && displays[0].active);
        assert_eq!(displays[1].sf_id, "4619827259835644672");
        assert_eq!(displays[1].logical_id, None);
        assert!(displays[1].is_internal);
        assert!(!displays[1].active);

        assert_eq!(
            resolve_sf_display_id(&displays, None).as_deref(),
            Some("4619827551948147201")
        );
        assert_eq!(
            resolve_sf_display_id(&displays, Some(0)).as_deref(),
            Some("4619827551948147201")
        );
        assert_eq!(resolve_sf_display_id(&displays, Some(5)), None);
    }

    #[test]
    fn surfaceflinger_ids_from_cmd_display_and_mdisplayid_lines() {
        let cmd = "\
Displays:
Display id 0: DisplayInfo{\"Built-in Screen\", displayId 0, displayGroupId 0, real 1080 x 2400, state ON, type INTERNAL, uniqueId \"local:4619827259835644672\"}
Display id 2: DisplayInfo{\"HDMI Screen\", displayId 2, displayGroupId 1, real 1920 x 1080, state ON, type EXTERNAL, uniqueId \"local:4619827551948147201\"}
";
        let displays = parse_surfaceflinger_display_ids(SF_IDS, cmd, "");
        assert_eq!(displays[0].logical_id, Some(0));
        assert_eq!(displays[1].logical_id, Some(2));
        assert!(!displays[1].is_internal);
        assert_eq!(
            resolve_sf_display_id(&displays, Some(2)).as_deref(),
            Some("4619827551948147201")
        );

        let legacy = "  mDisplayId=3 mLayerStack=3 uniqueId=\"local:99887766554433\"\n";
        let displays = parse_surfaceflinger_display_ids("", "", legacy);
        assert_eq!(displays.len(), 1);
        assert_eq!(displays[0].logical_id, Some(3));
        assert!(displays[0].active, "no state info -> active when mapped");
        assert_eq!(
            resolve_sf_display_id(&displays, None).as_deref(),
            Some("99887766554433")
        );
        assert!(parse_surfaceflinger_display_ids("", "", "").is_empty());
        assert_eq!(resolve_sf_display_id(&[], None), None);
    }

    #[test]
    fn parses_notification_records_and_dedupes_by_key() {
        let out = "\
Current Notification Manager state:
  Notification List:
    NotificationRecord(0x0a1b2c3d: pkg=com.kakao.talk user=UserHandle{0} id=2 tag=null importance=4 key=0|com.kakao.talk|2|null|10123: Notification(channel=msg pri=1 flags=0x10 color=0x00000000 category=msg vis=PRIVATE))
      uid=10123 userId=0
      opPkg=com.kakao.talk
      key=0|com.kakao.talk|2|null|10123
      notification=
        when=1765180000123
        extras={
          android.title=String (Alice (work))
          android.text=SpannableString (see you at 7)
          android.subText=null
        }
      mCreationTimeMs=1765180000000
    NotificationRecord(0x0e0f0a0b: pkg=com.spotify.music user=UserHandle{0} id=7 tag=null importance=2 key=0|com.spotify.music|7|null|10200: Notification(channel=playback pri=0 flags=0x62 category=transport vis=PUBLIC))
      key=0|com.spotify.music|7|null|10200
      extras={
        android.title=String (Song)
        android.text=null
        android.bigText=String (Artist - Album)
      }
  Snoozed notifications:
    NotificationRecord(0x0a1b2c3d: pkg=com.kakao.talk user=UserHandle{0} id=2 tag=null importance=4 key=0|com.kakao.talk|2|null|10123: Notification(channel=msg))
";
        let list = parse_notifications(out);
        assert_eq!(list.len(), 2);
        assert_eq!(list[0].package, "com.kakao.talk");
        assert_eq!(list[0].key, "0|com.kakao.talk|2|null|10123");
        assert_eq!(list[0].title, "Alice (work)");
        assert_eq!(list[0].text, "see you at 7");
        assert_eq!(list[0].posted_at_ms, Some(1_765_180_000_123));
        assert!(!list[0].ongoing);
        assert_eq!(list[0].category, "msg");
        assert_eq!(list[1].package, "com.spotify.music");
        assert_eq!(list[1].text, "Artist - Album");
        assert!(list[1].ongoing);
        assert_eq!(list[1].category, "transport");
        assert_eq!(list[1].posted_at_ms, None);
        assert!(parse_notifications("").is_empty());
    }

    #[test]
    fn parses_wakefulness() {
        assert_eq!(
            parse_wakefulness_awake("  mWakefulness=Awake\n  mWakefulnessChanging=false\n"),
            Some(true)
        );
        assert_eq!(
            parse_wakefulness_awake("mWakefulness=Asleep\n"),
            Some(false)
        );
        assert_eq!(
            parse_wakefulness_awake("mWakefulnessRaw=Dozing\n"),
            Some(false)
        );
        assert_eq!(
            parse_wakefulness_awake("getWakefulnessLocked()=Dreaming\n"),
            Some(false)
        );
        assert_eq!(parse_wakefulness_awake("mWakefulnessChanging=true\n"), None);
    }

    #[test]
    fn parses_credential_type_names_numbers_and_quality() {
        let modern = "User State:\n  User 0\n    Quality: 131072\n    CredentialType: PIN\n";
        assert_eq!(parse_credential_type(modern).as_deref(), Some("PIN"));
        assert_eq!(
            parse_credential_type("CredentialType: Password\n").as_deref(),
            Some("PASSWORD")
        );
        assert_eq!(
            parse_credential_type("CredentialType: 1\n").as_deref(),
            Some("PATTERN")
        );
        assert_eq!(
            parse_credential_type("CredentialType: -1\n").as_deref(),
            Some("NONE")
        );
        assert_eq!(
            parse_credential_type("  quality=262144\n").as_deref(),
            Some("PASSWORD")
        );
        assert_eq!(
            parse_credential_type("Quality: 65536\n").as_deref(),
            Some("PATTERN")
        );
        assert_eq!(parse_credential_type("nothing here\n"), None);
        let auth = parse_auth_state("", "", "", "", "");
        assert_eq!(auth.credential_type, None);
    }
}
