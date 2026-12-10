//! Android keycode tables, modifier combos, directional swipes, decelerating drags, and pinch plans.

use serde::{Deserialize, Serialize};

use crate::error::{ProtocolError, ProtocolResult};
use crate::types::{KeyStroke, ScreenGeometry};

// Core Android KeyEvent constants
pub const KEYCODE_HOME: i32 = 3;
pub const KEYCODE_BACK: i32 = 4;
pub const KEYCODE_VOLUME_UP: i32 = 24;
pub const KEYCODE_VOLUME_DOWN: i32 = 25;
pub const KEYCODE_POWER: i32 = 26;
pub const KEYCODE_TAB: i32 = 61;
pub const KEYCODE_SPACE: i32 = 62;
pub const KEYCODE_ENTER: i32 = 66;
pub const KEYCODE_DEL: i32 = 67;
pub const KEYCODE_FORWARD_DEL: i32 = 112;
pub const KEYCODE_ESCAPE: i32 = 111;
pub const KEYCODE_CTRL_LEFT: i32 = 113;
pub const KEYCODE_SHIFT_LEFT: i32 = 59;
pub const KEYCODE_ALT_LEFT: i32 = 57;
pub const KEYCODE_META_LEFT: i32 = 117;
pub const KEYCODE_VOLUME_MUTE: i32 = 164;
pub const KEYCODE_APP_SWITCH: i32 = 187;
pub const KEYCODE_ASSIST: i32 = 219;
pub const KEYCODE_WAKEUP: i32 = 224;
pub const KEYCODE_SLEEP: i32 = 223;
pub const KEYCODE_PASTE: i32 = 279;

pub const META_ALT_ON: i32 = 0x02;
pub const META_ALT_LEFT_ON: i32 = 0x10;
pub const META_SHIFT_ON: i32 = 0x01;
pub const META_SHIFT_LEFT_ON: i32 = 0x40;
pub const META_CTRL_ON: i32 = 0x1000;
pub const META_CTRL_LEFT_ON: i32 = 0x2000;
pub const META_META_ON: i32 = 0x10000;
pub const META_META_LEFT_ON: i32 = 0x20000;

/// Resolve a hardware/navigation button name into an Android `KEYCODE_*`.
pub fn resolve_button_keycode(button: &str) -> ProtocolResult<i32> {
    match button.trim().to_ascii_lowercase().as_str() {
        "home" => Ok(KEYCODE_HOME),
        "back" => Ok(KEYCODE_BACK),
        "recents" | "app_switch" | "overview" => Ok(KEYCODE_APP_SWITCH),
        "power" | "lock" => Ok(KEYCODE_POWER),
        "sleep" => Ok(KEYCODE_SLEEP),
        "wakeup" | "wake" => Ok(KEYCODE_WAKEUP),
        "volume_up" | "vol_up" => Ok(KEYCODE_VOLUME_UP),
        "volume_down" | "vol_down" => Ok(KEYCODE_VOLUME_DOWN),
        "mute" | "volume_mute" => Ok(KEYCODE_VOLUME_MUTE),
        "assistant" | "assist" => Ok(KEYCODE_ASSIST),
        other => Err(ProtocolError::coded(
            "INVALID_PARAMS",
            format!("Unsupported button '{other}'"),
        )),
    }
}

fn named_keycode(token: &str) -> Option<i32> {
    if let Ok(num) = token.parse::<i32>() {
        if num > 0 {
            return Some(num);
        }
    }
    let lower = token.to_ascii_lowercase();
    let stripped = lower.strip_prefix("keycode_").unwrap_or(&lower);
    if stripped.len() == 1 {
        let ch = stripped.chars().next()?;
        if ch.is_ascii_lowercase() {
            return Some(29 + (ch as i32 - 'a' as i32));
        }
        if ch.is_ascii_digit() {
            return Some(7 + (ch as i32 - '0' as i32));
        }
    }
    match stripped {
        "enter" | "return" => Some(KEYCODE_ENTER),
        "tab" => Some(KEYCODE_TAB),
        "space" => Some(KEYCODE_SPACE),
        "backspace" | "del" | "delete" => Some(KEYCODE_DEL),
        "forward_del" | "forward_delete" => Some(KEYCODE_FORWARD_DEL),
        "esc" | "escape" => Some(KEYCODE_ESCAPE),
        "up" | "dpad_up" => Some(19),
        "down" | "dpad_down" => Some(20),
        "left" | "dpad_left" => Some(21),
        "right" | "dpad_right" => Some(22),
        "center" | "dpad_center" => Some(23),
        "home" => Some(KEYCODE_HOME),
        "back" => Some(KEYCODE_BACK),
        "recents" | "app_switch" => Some(KEYCODE_APP_SWITCH),
        "power" | "lock" => Some(KEYCODE_POWER),
        "volume_up" => Some(KEYCODE_VOLUME_UP),
        "volume_down" => Some(KEYCODE_VOLUME_DOWN),
        "mute" | "volume_mute" => Some(KEYCODE_VOLUME_MUTE),
        "paste" => Some(KEYCODE_PASTE),
        "copy" => Some(278),
        "cut" => Some(277),
        "page_up" => Some(92),
        "page_down" => Some(93),
        "move_home" => Some(122),
        "move_end" => Some(123),
        "search" => Some(84),
        "menu" => Some(82),
        _ => None,
    }
}

/// Resolve a key name or modifier combo (e.g. `"enter"`, `"ctrl+a"`, `"cmd+v"`, `"shift+tab"`).
pub fn resolve_key_spec(spec: &str) -> ProtocolResult<KeyStroke> {
    let raw = spec.trim();
    if raw.is_empty() {
        return Err(ProtocolError::coded(
            "INVALID_PARAMS",
            "Key spec cannot be empty.",
        ));
    }
    let parts: Vec<String> = raw
        .split('+')
        .map(|p| p.trim().to_ascii_lowercase())
        .filter(|p| !p.is_empty())
        .collect();
    if parts.is_empty() {
        return Err(ProtocolError::coded(
            "INVALID_PARAMS",
            "Key spec cannot be empty.",
        ));
    }

    let mut metastate = 0i32;
    let mut mod_keycodes = Vec::new();
    let mut mod_names = Vec::new();

    for mod_part in &parts[..parts.len() - 1] {
        match mod_part.as_str() {
            // Map `cmd`/`command` -> CTRL for ergonomic cross-platform parity with agent-iphone
            "ctrl" | "control" | "cmd" | "command" => {
                metastate |= META_CTRL_ON | META_CTRL_LEFT_ON;
                if !mod_keycodes.contains(&KEYCODE_CTRL_LEFT) {
                    mod_keycodes.push(KEYCODE_CTRL_LEFT);
                    mod_names.push("ctrl");
                }
            }
            "shift" => {
                metastate |= META_SHIFT_ON | META_SHIFT_LEFT_ON;
                if !mod_keycodes.contains(&KEYCODE_SHIFT_LEFT) {
                    mod_keycodes.push(KEYCODE_SHIFT_LEFT);
                    mod_names.push("shift");
                }
            }
            "alt" | "option" => {
                metastate |= META_ALT_ON | META_ALT_LEFT_ON;
                if !mod_keycodes.contains(&KEYCODE_ALT_LEFT) {
                    mod_keycodes.push(KEYCODE_ALT_LEFT);
                    mod_names.push("alt");
                }
            }
            "meta" | "super" | "win" => {
                metastate |= META_META_ON | META_META_LEFT_ON;
                if !mod_keycodes.contains(&KEYCODE_META_LEFT) {
                    mod_keycodes.push(KEYCODE_META_LEFT);
                    mod_names.push("meta");
                }
            }
            other => {
                return Err(ProtocolError::coded(
                    "INVALID_PARAMS",
                    format!("Unknown key modifier '{other}' in '{spec}'"),
                ));
            }
        }
    }

    let Some(key_token) = parts.last() else {
        return Err(ProtocolError::coded(
            "INVALID_PARAMS",
            "Key spec cannot be empty.",
        ));
    };
    let keycode = named_keycode(key_token).ok_or_else(|| {
        ProtocolError::coded(
            "INVALID_PARAMS",
            format!("Unsupported key '{key_token}' in '{spec}'"),
        )
    })?;

    let canonical = if mod_names.is_empty() {
        key_token.clone()
    } else {
        format!("{}+{key_token}", mod_names.join("+"))
    };

    Ok(KeyStroke {
        keycode,
        metastate,
        modifier_keycodes: mod_keycodes,
        canonical,
    })
}

/// Compute `(x1, y1, x2, y2)` pixel endpoints for a named swipe direction.
pub fn directional_swipe_coords(
    direction: &str,
    geometry: ScreenGeometry,
) -> ProtocolResult<(i32, i32, i32, i32)> {
    let w = geometry.width as f64;
    let h = geometry.height as f64;
    let cx = (w * 0.50).round() as i32;
    let cy = (h * 0.50).round() as i32;
    match direction.trim().to_ascii_lowercase().as_str() {
        // Scroll / swipe semantics aligned with natural touchscreen motion:
        // "up" moves finger up (scrolls content down)
        "up" => Ok((cx, (h * 0.72).round() as i32, cx, (h * 0.28).round() as i32)),
        "down" => Ok((cx, (h * 0.28).round() as i32, cx, (h * 0.72).round() as i32)),
        "left" => Ok(((w * 0.80).round() as i32, cy, (w * 0.20).round() as i32, cy)),
        "right" => Ok(((w * 0.20).round() as i32, cy, (w * 0.80).round() as i32, cy)),
        "back" => Ok(((w * 0.02).round() as i32, cy, (w * 0.45).round() as i32, cy)),
        "home_bar" => Ok((
            cx,
            (h * 0.985).round() as i32,
            cx,
            (h * 0.65).round() as i32,
        )),
        other => Err(ProtocolError::coded(
            "INVALID_PARAMS",
            format!(
                "Unsupported swipe direction '{other}' (expected up|down|left|right|back|home_bar)"
            ),
        )),
    }
}

/// Compute `(x1, y1, x2, y2)` for natural `scroll <direction>` (e.g. `scroll down` swipes finger up).
pub fn scroll_swipe_coords(
    direction: &str,
    geometry: ScreenGeometry,
) -> ProtocolResult<(i32, i32, i32, i32)> {
    match direction.trim().to_ascii_lowercase().as_str() {
        "down" => directional_swipe_coords("up", geometry),
        "up" => directional_swipe_coords("down", geometry),
        "right" => directional_swipe_coords("left", geometry),
        "left" => directional_swipe_coords("right", geometry),
        other => Err(ProtocolError::coded(
            "INVALID_PARAMS",
            format!("Unsupported scroll direction '{other}' (expected up|down|left|right)"),
        )),
    }
}

/// Generate cubic-eased decelerating drag points `(x, y, progress_t)` preventing accidental fling.
pub fn drag_samples(x1: i32, y1: i32, x2: i32, y2: i32, steps: usize) -> Vec<(i32, i32, f64)> {
    let n = steps.clamp(2, 120);
    let mut out = Vec::with_capacity(n + 1);
    for i in 0..=n {
        let t = i as f64 / n as f64;
        // Cubic ease-out: 1 - (1 - t)^3
        let eased = 1.0 - (1.0 - t).powi(3);
        let x = (f64::from(x1) + f64::from(x2 - x1) * eased).round() as i32;
        let y = (f64::from(y1) + f64::from(y2 - y1) * eased).round() as i32;
        out.push((x, y, t));
    }
    out
}

/// A two-finger pinch/rotate waypoint pair: `(finger1_x, finger1_y, finger2_x, finger2_y, t)`.
pub fn pinch_plan(
    cx: i32,
    cy: i32,
    scale: f64,
    rotate_deg: f64,
    geometry: ScreenGeometry,
    steps: usize,
) -> Vec<(i32, i32, i32, i32, f64)> {
    let min_dim = geometry.width.min(geometry.height) as f64;
    let base_r = (min_dim * 0.16).max(40.0);
    let clamped_scale = scale.clamp(0.25, 3.5);
    let start_r = if clamped_scale >= 1.0 {
        base_r * 0.55
    } else {
        base_r
    };
    let end_r = (start_r * clamped_scale).clamp(24.0, min_dim * 0.44);
    let rad_total = rotate_deg.to_radians();
    let n = steps.clamp(4, 90);
    let mut out = Vec::with_capacity(n + 1);
    for i in 0..=n {
        let t = i as f64 / n as f64;
        let r = start_r + (end_r - start_r) * t;
        let angle = rad_total * t;
        let dx = (r * angle.cos()).round() as i32;
        let dy = (r * angle.sin()).round() as i32;
        out.push((
            (cx - dx).clamp(1, geometry.width as i32 - 2),
            (cy - dy).clamp(1, geometry.height as i32 - 2),
            (cx + dx).clamp(1, geometry.width as i32 - 2),
            (cy + dy).clamp(1, geometry.height as i32 - 2),
            t,
        ));
    }
    out
}

/// Escape printable ASCII text for `adb shell input text` into `%s`-safe segments.
///
/// Spaces become `%s`, and a literal `%` immediately preceding `s` or whitespace is split across
/// separate `input text` invocations so Android never converts literal `%s` into a space.
///
/// Shell metacharacters are **not** backslash-escaped here: every `AdbClient::shell` argv
/// element is POSIX single-quoted before reaching the device shell (TCP-5037 and CLI fallback
/// alike), so manual escaping would type literal backslashes.
pub fn escape_adb_input_text_segments(text: &str) -> ProtocolResult<Vec<String>> {
    if !text.chars().all(|c| (' '..='~').contains(&c)) {
        return Err(ProtocolError::coded(
            "UNICODE_INPUT_UNAVAILABLE",
            "adb shell input text supports printable ASCII only; use clipboard paste or ACTION_SET_TEXT for Korean/Unicode.",
        ));
    }
    let chars: Vec<char> = text.chars().collect();
    let mut segments = Vec::new();
    let mut cur = String::with_capacity(text.len() * 2);
    for (i, &ch) in chars.iter().enumerate() {
        match ch {
            ' ' => cur.push_str("%s"),
            '%' => {
                cur.push('%');
                if matches!(chars.get(i + 1), Some('s' | ' ')) {
                    segments.push(std::mem::take(&mut cur));
                }
            }
            _ => cur.push(ch),
        }
    }
    if !cur.is_empty() || segments.is_empty() {
        segments.push(cur);
    }
    Ok(segments)
}

/// Escape printable ASCII text for single-invocation `adb shell input text`.
pub fn escape_adb_input_text(text: &str) -> ProtocolResult<String> {
    let segs = escape_adb_input_text_segments(text)?;
    Ok(segs.concat())
}

/// Chunk Unicode text into slices of at most `max_utf16_units` UTF-16 code units without
/// ever splitting a UTF-16 surrogate pair (safe for Korean, CJK, and 4-byte emoji).
pub fn chunk_utf16_surrogate_safe(text: &str, max_utf16_units: usize) -> Vec<String> {
    let cap = max_utf16_units.max(2);
    let mut chunks = Vec::new();
    let mut current = String::new();
    let mut current_units = 0usize;
    for ch in text.chars() {
        let units = ch.len_utf16();
        if current_units + units > cap && !current.is_empty() {
            chunks.push(std::mem::take(&mut current));
            current_units = 0;
        }
        current.push(ch);
        current_units += units;
    }
    if !current.is_empty() {
        chunks.push(current);
    }
    chunks
}

/// Detect Android `input` subcommands (`draganddrop`, `keycombination`, `motionevent`) that print
/// `"Unknown command"` to stderr/stdout while still exiting with status `0` on older API levels.
pub fn is_adb_unknown_command(output: &str) -> bool {
    let lower = output.to_ascii_lowercase();
    lower.contains("unknown command") || lower.contains("error: unknown")
}

/// Build a single shell command for non-fling `input motionevent` scroll (`DOWN -> N*MOVE -> sleep 0.2 -> UP`).
///
/// Every `input` invocation redirects `2>&1` so exit-0 `Error: Unknown command` diagnostics on
/// older Android builds reach stdout and are caught by [`is_adb_unknown_command`].
pub fn build_motionevent_scroll_shell(x1: i32, y1: i32, x2: i32, y2: i32, steps: usize) -> String {
    let samples = drag_samples(x1, y1, x2, y2, steps.clamp(4, 24));
    let mut cmds = Vec::with_capacity(samples.len() + 2);
    if let Some(&(sx, sy, _)) = samples.first() {
        cmds.push(format!("input motionevent DOWN {sx} {sy} 2>&1"));
    }
    for &(mx, my, _) in samples.iter().skip(1) {
        cmds.push(format!("input motionevent MOVE {mx} {my} 2>&1"));
    }
    // 200ms zero-velocity hold before UP prevents Android velocity tracker from flinging past rows.
    cmds.push("sleep 0.2".to_string());
    if let Some(&(ex, ey, _)) = samples.last() {
        cmds.push(format!("input motionevent UP {ex} {ey} 2>&1"));
    }
    cmds.join(" && ")
}

/// Default maximum characters per Tier-3 `input text` chunk (short chunks survive slow IMEs).
pub const INPUT_TEXT_CHUNK_CHARS: usize = 12;

/// One Tier-3 text-entry step: an ASCII `input text` chunk, a hardware key, or a run of
/// characters that `input text` cannot type (route via clipboard / `ACTION_SET_TEXT`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "value", rename_all = "snake_case")]
pub enum InputAtom {
    Text(String),
    Key(i32),
    Unicode(String),
}

impl InputAtom {
    /// Device shell argv lists for this atom (`input text <seg>` per `%s`-safe segment, or
    /// `input keyevent <code>`). `Unicode` atoms fail closed with `UNICODE_INPUT_UNAVAILABLE`.
    pub fn shell_commands(&self) -> ProtocolResult<Vec<Vec<String>>> {
        match self {
            Self::Text(t) => Ok(escape_adb_input_text_segments(t)?
                .into_iter()
                .map(|seg| vec!["input".to_string(), "text".to_string(), seg])
                .collect()),
            Self::Key(code) => Ok(vec![vec![
                "input".to_string(),
                "keyevent".to_string(),
                code.to_string(),
            ]]),
            Self::Unicode(_) => Err(ProtocolError::coded(
                "UNICODE_INPUT_UNAVAILABLE",
                "Non-ASCII text cannot be typed with `input text`; use clipboard paste or ACTION_SET_TEXT.",
            )),
        }
    }
}

/// Options for [`plan_input_atoms`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InputAtomOptions {
    /// Max characters per `Text` atom (clamped to `1..=16`).
    pub max_chunk_chars: usize,
    /// Fold Latin letters with diacritics (`é`, `ñ`, `ü`, ...) to their ASCII base letter
    /// (lossy dead-key-free fallback) instead of emitting `Unicode` atoms.
    pub fold_latin_diacritics: bool,
}

impl Default for InputAtomOptions {
    fn default() -> Self {
        Self {
            max_chunk_chars: INPUT_TEXT_CHUNK_CHARS,
            fold_latin_diacritics: false,
        }
    }
}

/// Map a Latin letter with diacritics to its ASCII base letter (`é` -> `e`, `Ø` -> `O`).
pub fn fold_latin_diacritic(ch: char) -> Option<char> {
    let base = match ch {
        'à' | 'á' | 'â' | 'ã' | 'ä' | 'å' | 'ā' | 'ă' | 'ą' => 'a',
        'À' | 'Á' | 'Â' | 'Ã' | 'Ä' | 'Å' | 'Ā' | 'Ă' | 'Ą' => 'A',
        'ç' | 'ć' | 'ĉ' | 'ċ' | 'č' => 'c',
        'Ç' | 'Ć' | 'Ĉ' | 'Ċ' | 'Č' => 'C',
        'ď' | 'đ' => 'd',
        'Ď' | 'Đ' => 'D',
        'è' | 'é' | 'ê' | 'ë' | 'ē' | 'ĕ' | 'ė' | 'ę' | 'ě' => 'e',
        'È' | 'É' | 'Ê' | 'Ë' | 'Ē' | 'Ĕ' | 'Ė' | 'Ę' | 'Ě' => 'E',
        'ĝ' | 'ğ' | 'ġ' | 'ģ' => 'g',
        'Ĝ' | 'Ğ' | 'Ġ' | 'Ģ' => 'G',
        'ì' | 'í' | 'î' | 'ï' | 'ĩ' | 'ī' | 'ĭ' | 'į' | 'ı' => 'i',
        'Ì' | 'Í' | 'Î' | 'Ï' | 'Ĩ' | 'Ī' | 'Ĭ' | 'Į' | 'İ' => 'I',
        'ł' | 'ĺ' | 'ļ' | 'ľ' => 'l',
        'Ł' | 'Ĺ' | 'Ļ' | 'Ľ' => 'L',
        'ñ' | 'ń' | 'ņ' | 'ň' => 'n',
        'Ñ' | 'Ń' | 'Ņ' | 'Ň' => 'N',
        'ò' | 'ó' | 'ô' | 'õ' | 'ö' | 'ø' | 'ō' | 'ŏ' | 'ő' => 'o',
        'Ò' | 'Ó' | 'Ô' | 'Õ' | 'Ö' | 'Ø' | 'Ō' | 'Ŏ' | 'Ő' => 'O',
        'ŕ' | 'ŗ' | 'ř' => 'r',
        'Ŕ' | 'Ŗ' | 'Ř' => 'R',
        'ś' | 'ŝ' | 'ş' | 'š' => 's',
        'Ś' | 'Ŝ' | 'Ş' | 'Š' => 'S',
        'ţ' | 'ť' => 't',
        'Ţ' | 'Ť' => 'T',
        'ù' | 'ú' | 'û' | 'ü' | 'ũ' | 'ū' | 'ŭ' | 'ů' | 'ű' | 'ų' => 'u',
        'Ù' | 'Ú' | 'Û' | 'Ü' | 'Ũ' | 'Ū' | 'Ŭ' | 'Ů' | 'Ű' | 'Ų' => 'U',
        'ý' | 'ÿ' => 'y',
        'Ý' | 'Ÿ' => 'Y',
        'ź' | 'ż' | 'ž' => 'z',
        'Ź' | 'Ż' | 'Ž' => 'Z',
        _ => return None,
    };
    Some(base)
}

/// Split text into Tier-3 [`InputAtom`]s: `\r\n`/`\n`/`\r` -> `KEYCODE_ENTER`, `\t` ->
/// `KEYCODE_TAB`, printable ASCII runs chunked to `max_chunk_chars`, and non-ASCII runs as
/// `Unicode` atoms (or folded to ASCII when `fold_latin_diacritics` is set).
pub fn plan_input_atoms(text: &str, opts: InputAtomOptions) -> Vec<InputAtom> {
    let max_chunk = opts.max_chunk_chars.clamp(1, 16);
    let mut atoms = Vec::new();
    let mut ascii = String::new();
    let mut unicode = String::new();

    fn flush_ascii(atoms: &mut Vec<InputAtom>, buf: &mut String, max_chunk: usize) {
        if buf.is_empty() {
            return;
        }
        let chars: Vec<char> = buf.chars().collect();
        for chunk in chars.chunks(max_chunk) {
            atoms.push(InputAtom::Text(chunk.iter().collect()));
        }
        buf.clear();
    }
    fn flush_unicode(atoms: &mut Vec<InputAtom>, buf: &mut String) {
        if !buf.is_empty() {
            atoms.push(InputAtom::Unicode(std::mem::take(buf)));
        }
    }

    let mut chars = text.chars().peekable();
    while let Some(ch) = chars.next() {
        match ch {
            '\r' | '\n' => {
                flush_ascii(&mut atoms, &mut ascii, max_chunk);
                flush_unicode(&mut atoms, &mut unicode);
                if ch == '\r' && chars.peek() == Some(&'\n') {
                    chars.next();
                }
                atoms.push(InputAtom::Key(KEYCODE_ENTER));
            }
            '\t' => {
                flush_ascii(&mut atoms, &mut ascii, max_chunk);
                flush_unicode(&mut atoms, &mut unicode);
                atoms.push(InputAtom::Key(KEYCODE_TAB));
            }
            c if (' '..='~').contains(&c) => {
                flush_unicode(&mut atoms, &mut unicode);
                ascii.push(c);
            }
            c => match fold_latin_diacritic(c).filter(|_| opts.fold_latin_diacritics) {
                Some(base) => {
                    flush_unicode(&mut atoms, &mut unicode);
                    ascii.push(base);
                }
                None => {
                    flush_ascii(&mut atoms, &mut ascii, max_chunk);
                    unicode.push(c);
                }
            },
        }
    }
    flush_ascii(&mut atoms, &mut ascii, max_chunk);
    flush_unicode(&mut atoms, &mut unicode);
    atoms
}

// ---------------------------------------------------------------------------
// Multi-pointer touch plans (timed Down/Move/Up streams for N pointers)
// ---------------------------------------------------------------------------

/// Maximum simultaneous pointers supported by a [`TouchPlan`] (Android `MotionEvent` practical limit).
pub const MAX_POINTERS: usize = 10;

/// Approximate sampling interval (ms) used by the plan builders (~60 Hz).
const PLAN_SAMPLE_MS: u32 = 16;
/// Upper bound on generated samples per path so plans stay bounded.
const PLAN_MAX_SAMPLES: usize = 240;

/// Touch phase of one [`TouchPlanStep`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TouchAction {
    Down,
    Move,
    Up,
}

impl TouchAction {
    /// Short lowercase wire name (`down`/`move`/`up`).
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Down => "down",
            Self::Move => "move",
            Self::Up => "up",
        }
    }
}

/// One timed touch event. `t_ms` is absolute milliseconds from plan start.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TouchPlanStep {
    pub t_ms: u32,
    pub pointer_id: u8,
    pub action: TouchAction,
    pub x: i32,
    pub y: i32,
}

/// A timed multi-pointer touch gesture.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TouchPlan {
    pub steps: Vec<TouchPlanStep>,
    #[serde(default)]
    pub display_id: Option<u32>,
}

impl TouchPlan {
    /// Number of distinct pointer ids used by the plan.
    pub fn pointer_count(&self) -> usize {
        let mut seen = [false; 256];
        for s in &self.steps {
            seen[usize::from(s.pointer_id)] = true;
        }
        seen.iter().filter(|b| **b).count()
    }

    /// Total plan duration in ms (largest `t_ms`).
    pub fn duration_ms(&self) -> u32 {
        self.steps.iter().map(|s| s.t_ms).max().unwrap_or(0)
    }

    /// Check structural invariants: non-empty, time-sorted, `pointer_id < MAX_POINTERS`,
    /// each pointer Down before Move/Up (and not Down twice), non-negative coordinates,
    /// and every pointer released by the end.
    pub fn validate(&self) -> Result<(), String> {
        if self.steps.is_empty() {
            return Err("touch plan has no steps".to_string());
        }
        let mut down = [false; MAX_POINTERS];
        let mut prev_t = 0u32;
        for (i, s) in self.steps.iter().enumerate() {
            if s.t_ms < prev_t {
                return Err(format!(
                    "step {i}: t_ms {} is earlier than previous {prev_t} (steps must be sorted)",
                    s.t_ms
                ));
            }
            prev_t = s.t_ms;
            let pid = usize::from(s.pointer_id);
            if pid >= MAX_POINTERS {
                return Err(format!(
                    "step {i}: pointer_id {pid} exceeds maximum of {MAX_POINTERS} pointers"
                ));
            }
            if s.x < 0 || s.y < 0 {
                return Err(format!("step {i}: negative coordinate ({}, {})", s.x, s.y));
            }
            match s.action {
                TouchAction::Down => {
                    if down[pid] {
                        return Err(format!("step {i}: pointer {pid} is already down"));
                    }
                    down[pid] = true;
                }
                TouchAction::Move => {
                    if !down[pid] {
                        return Err(format!("step {i}: move for pointer {pid} before down"));
                    }
                }
                TouchAction::Up => {
                    if !down[pid] {
                        return Err(format!("step {i}: up for pointer {pid} before down"));
                    }
                    down[pid] = false;
                }
            }
        }
        if let Some(pid) = down.iter().position(|d| *d) {
            return Err(format!("pointer {pid} is never released (missing up)"));
        }
        Ok(())
    }

    /// Compact JSON payload: `{"display":N|null,"steps":[{"t":..,"p":..,"a":"down","x":..,"y":..}]}`.
    pub fn to_json_payload(&self) -> String {
        let mut out = String::with_capacity(32 + self.steps.len() * 40);
        out.push_str("{\"display\":");
        match self.display_id {
            Some(d) => out.push_str(&d.to_string()),
            None => out.push_str("null"),
        }
        out.push_str(",\"steps\":[");
        for (i, s) in self.steps.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            out.push_str(&format!(
                "{{\"t\":{},\"p\":{},\"a\":\"{}\",\"x\":{},\"y\":{}}}",
                s.t_ms,
                s.pointer_id,
                s.action.as_str(),
                s.x,
                s.y
            ));
        }
        out.push_str("]}");
        out
    }
}

fn plan_sample_count(duration_ms: u32) -> usize {
    ((duration_ms.div_ceil(PLAN_SAMPLE_MS)) as usize).clamp(2, PLAN_MAX_SAMPLES)
}

fn round_coord(v: f64) -> Result<i32, String> {
    if !v.is_finite() || v.abs() > f64::from(i32::MAX) / 2.0 {
        return Err(format!("coordinate {v} is not a usable finite value"));
    }
    Ok(v.round() as i32)
}

fn finish_plan(steps: Vec<TouchPlanStep>) -> Result<TouchPlan, String> {
    let plan = TouchPlan {
        steps,
        display_id: None,
    };
    plan.validate()?;
    Ok(plan)
}

fn smoothstep(t: f64) -> f64 {
    t * t * (3.0 - 2.0 * t)
}

/// Single-finger drag with smoothstep (ease-in-out) easing, ~16 ms samples.
///
/// Pointer goes Down at t=0, holds still for `hold_before_move_ms`, then moves over
/// `duration_ms` and lifts at `hold_before_move_ms + duration_ms`.
pub fn build_ease_in_out_drag(
    x1: i32,
    y1: i32,
    x2: i32,
    y2: i32,
    duration_ms: u32,
    hold_before_move_ms: u32,
) -> Result<TouchPlan, String> {
    if duration_ms == 0 {
        return Err("duration_ms must be > 0".to_string());
    }
    let n = plan_sample_count(duration_ms);
    let step = |t_ms, action, x, y| TouchPlanStep {
        t_ms,
        pointer_id: 0,
        action,
        x,
        y,
    };
    let mut steps = Vec::with_capacity(n + 2);
    steps.push(step(0, TouchAction::Down, x1, y1));
    for i in 1..=n {
        let frac = i as f64 / n as f64;
        let e = smoothstep(frac);
        let x = round_coord(f64::from(x1) + f64::from(x2 - x1) * e)?;
        let y = round_coord(f64::from(y1) + f64::from(y2 - y1) * e)?;
        let t = hold_before_move_ms + (f64::from(duration_ms) * frac).round() as u32;
        steps.push(step(t, TouchAction::Move, x, y));
    }
    steps.push(step(
        hold_before_move_ms + duration_ms,
        TouchAction::Up,
        x2,
        y2,
    ));
    finish_plan(steps)
}

/// Single-finger drag along a cubic Bezier curve (`p0..p3` control points, pixels).
pub fn build_cubic_bezier_drag(
    p0: (f64, f64),
    p1: (f64, f64),
    p2: (f64, f64),
    p3: (f64, f64),
    duration_ms: u32,
) -> Result<TouchPlan, String> {
    if duration_ms == 0 {
        return Err("duration_ms must be > 0".to_string());
    }
    let n = plan_sample_count(duration_ms);
    let at = |t: f64| -> (f64, f64) {
        let u = 1.0 - t;
        let (a, b, c, d) = (u * u * u, 3.0 * u * u * t, 3.0 * u * t * t, t * t * t);
        (
            a * p0.0 + b * p1.0 + c * p2.0 + d * p3.0,
            a * p0.1 + b * p1.1 + c * p2.1 + d * p3.1,
        )
    };
    let mut steps = Vec::with_capacity(n + 2);
    steps.push(TouchPlanStep {
        t_ms: 0,
        pointer_id: 0,
        action: TouchAction::Down,
        x: round_coord(p0.0)?,
        y: round_coord(p0.1)?,
    });
    for i in 1..=n {
        let frac = i as f64 / n as f64;
        let (x, y) = at(frac);
        steps.push(TouchPlanStep {
            t_ms: (f64::from(duration_ms) * frac).round() as u32,
            pointer_id: 0,
            action: TouchAction::Move,
            x: round_coord(x)?,
            y: round_coord(y)?,
        });
    }
    steps.push(TouchPlanStep {
        t_ms: duration_ms,
        pointer_id: 0,
        action: TouchAction::Up,
        x: round_coord(p3.0)?,
        y: round_coord(p3.1)?,
    });
    finish_plan(steps)
}

/// N-finger pinch/spread centred on `(cx, cy)`.
///
/// Fingers are spread evenly on a circle whose *diameter* goes linearly from
/// `start_dist` to `end_dist`; finger 0 lies on the axis (`axis_deg`, default `0.0` =
/// horizontal so vertical scrollers do not hijack the gesture). With 2 fingers they sit at
/// opposite ends of the axis.
#[allow(clippy::too_many_arguments)]
pub fn build_multi_finger_pinch(
    cx: i32,
    cy: i32,
    start_dist: f64,
    end_dist: f64,
    fingers: usize,
    duration_ms: u32,
    axis_deg: Option<f64>,
) -> Result<TouchPlan, String> {
    if !(2..=MAX_POINTERS).contains(&fingers) {
        return Err(format!(
            "fingers must be within 2..={MAX_POINTERS}, got {fingers}"
        ));
    }
    if duration_ms == 0 {
        return Err("duration_ms must be > 0".to_string());
    }
    if !start_dist.is_finite() || !end_dist.is_finite() || start_dist < 0.0 || end_dist < 0.0 {
        return Err("start_dist and end_dist must be finite and >= 0".to_string());
    }
    let axis = axis_deg.unwrap_or(0.0);
    if !axis.is_finite() {
        return Err("axis_deg must be finite".to_string());
    }
    let axis_rad = axis.to_radians();
    let n = plan_sample_count(duration_ms);
    let position = |finger: usize, dist: f64| -> Result<(i32, i32), String> {
        let ang = axis_rad + std::f64::consts::TAU * finger as f64 / fingers as f64;
        let r = dist / 2.0;
        Ok((
            round_coord(f64::from(cx) + r * ang.cos())?,
            round_coord(f64::from(cy) + r * ang.sin())?,
        ))
    };
    let mut steps = Vec::with_capacity((n + 2) * fingers);
    for f in 0..fingers {
        let (x, y) = position(f, start_dist)?;
        steps.push(TouchPlanStep {
            t_ms: 0,
            pointer_id: f as u8,
            action: TouchAction::Down,
            x,
            y,
        });
    }
    for i in 1..=n {
        let frac = i as f64 / n as f64;
        let dist = start_dist + (end_dist - start_dist) * frac;
        let t_ms = (f64::from(duration_ms) * frac).round() as u32;
        for f in 0..fingers {
            let (x, y) = position(f, dist)?;
            steps.push(TouchPlanStep {
                t_ms,
                pointer_id: f as u8,
                action: TouchAction::Move,
                x,
                y,
            });
        }
    }
    for f in 0..fingers {
        let (x, y) = position(f, end_dist)?;
        steps.push(TouchPlanStep {
            t_ms: duration_ms,
            pointer_id: f as u8,
            action: TouchAction::Up,
            x,
            y,
        });
    }
    finish_plan(steps)
}

/// Generic N-pointer plan: pointer `i` follows `paths[i]`, one waypoint every `step_ms`.
///
/// Pointer Down at the first waypoint (t=0), Move at each further waypoint, Up at the last
/// waypoint (one-point paths lift after `step_ms`). More than [`MAX_POINTERS`] paths is an error.
pub fn build_multi_finger_plan(
    paths: &[Vec<(i32, i32)>],
    step_ms: u32,
) -> Result<TouchPlan, String> {
    if paths.is_empty() {
        return Err("at least one path is required".to_string());
    }
    if paths.len() > MAX_POINTERS {
        return Err(format!(
            "{} paths exceed the maximum of {MAX_POINTERS} pointers",
            paths.len()
        ));
    }
    if step_ms == 0 {
        return Err("step_ms must be > 0".to_string());
    }
    let mut steps = Vec::new();
    for (pid, path) in paths.iter().enumerate() {
        let Some(&(x0, y0)) = path.first() else {
            return Err(format!("path {pid} is empty"));
        };
        let pointer_id = pid as u8;
        steps.push(TouchPlanStep {
            t_ms: 0,
            pointer_id,
            action: TouchAction::Down,
            x: x0,
            y: y0,
        });
        for (k, &(x, y)) in path.iter().enumerate().skip(1) {
            steps.push(TouchPlanStep {
                t_ms: step_ms.saturating_mul(k as u32),
                pointer_id,
                action: TouchAction::Move,
                x,
                y,
            });
        }
        let &(xl, yl) = path.last().unwrap_or(&(x0, y0));
        steps.push(TouchPlanStep {
            t_ms: step_ms.saturating_mul(path.len().saturating_sub(1).max(1) as u32),
            pointer_id,
            action: TouchAction::Up,
            x: xl,
            y: yl,
        });
    }
    // Stable sort keeps each pointer's Down < Move < Up order within equal timestamps.
    steps.sort_by_key(|s| s.t_ms);
    finish_plan(steps)
}

#[cfg(test)]
mod touch_plan_tests {
    use super::*;

    fn monotonic(plan: &TouchPlan) -> bool {
        plan.steps.windows(2).all(|w| w[0].t_ms <= w[1].t_ms)
    }

    #[test]
    fn touch_action_serializes_lowercase() {
        assert_eq!(
            serde_json::to_string(&TouchAction::Down).unwrap(),
            "\"down\""
        );
        assert_eq!(
            serde_json::to_string(&TouchAction::Move).unwrap(),
            "\"move\""
        );
        let a: TouchAction = serde_json::from_str("\"up\"").unwrap();
        assert_eq!(a, TouchAction::Up);
    }

    #[test]
    fn ease_in_out_shape_and_timing() {
        let plan = build_ease_in_out_drag(100, 800, 100, 200, 320, 50).unwrap();
        plan.validate().unwrap();
        assert_eq!(plan.pointer_count(), 1);
        assert_eq!(plan.duration_ms(), 370);
        assert!(monotonic(&plan));
        let first = &plan.steps[0];
        assert_eq!(
            (first.action, first.t_ms, first.x, first.y),
            (TouchAction::Down, 0, 100, 800)
        );
        let last = plan.steps.last().unwrap();
        assert_eq!(
            (last.action, last.t_ms, last.x, last.y),
            (TouchAction::Up, 370, 100, 200)
        );
        // Hold: first move is after the hold interval.
        assert!(plan.steps[1].t_ms >= 50);
        // ~16ms sampling: 320/16 = 20 moves.
        let moves = plan
            .steps
            .iter()
            .filter(|s| s.action == TouchAction::Move)
            .count();
        assert_eq!(moves, 20);
        // Monotonic y (moving up), and ease-in: first step covers less than the middle step.
        let ys: Vec<i32> = plan.steps.iter().map(|s| s.y).collect();
        assert!(ys.windows(2).all(|w| w[1] <= w[0]));
        let d_first = ys[0] - ys[1];
        let d_mid = ys[10] - ys[11];
        assert!(d_first < d_mid, "ease-in expected: {d_first} !< {d_mid}");
    }

    #[test]
    fn ease_in_out_rejects_bad_input() {
        assert!(build_ease_in_out_drag(0, 0, 10, 10, 0, 0).is_err());
        assert!(build_ease_in_out_drag(-1, 0, 10, 10, 100, 0).is_err());
        assert!(build_ease_in_out_drag(0, 0, 10, -10, 100, 0).is_err());
    }

    #[test]
    fn bezier_hits_endpoints_and_curves() {
        let plan = build_cubic_bezier_drag(
            (100.0, 100.0),
            (100.0, 500.0),
            (500.0, 500.0),
            (500.0, 100.0),
            480,
        )
        .unwrap();
        assert!(monotonic(&plan));
        assert_eq!(plan.pointer_count(), 1);
        assert_eq!((plan.steps[0].x, plan.steps[0].y), (100, 100));
        let last = plan.steps.last().unwrap();
        assert_eq!((last.x, last.y, last.t_ms), (500, 100, 480));
        // Curve bulges: some sample is well below the endpoints' y.
        assert!(plan.steps.iter().any(|s| s.y > 300));
        // Control points outside the screen produce negative coords -> validation error.
        assert!(
            build_cubic_bezier_drag(
                (10.0, 10.0),
                (-400.0, 10.0),
                (-400.0, 50.0),
                (10.0, 50.0),
                200
            )
            .is_err()
        );
        assert!(
            build_cubic_bezier_drag((0.0, 0.0), (1.0, 1.0), (2.0, 2.0), (f64::NAN, 3.0), 100)
                .is_err()
        );
        assert!(
            build_cubic_bezier_drag((0.0, 0.0), (1.0, 1.0), (2.0, 2.0), (3.0, 3.0), 0).is_err()
        );
    }

    #[test]
    fn pinch_two_fingers_default_axis_is_horizontal() {
        let plan = build_multi_finger_pinch(500, 500, 100.0, 400.0, 2, 300, None).unwrap();
        plan.validate().unwrap();
        assert_eq!(plan.pointer_count(), 2);
        assert!(monotonic(&plan));
        let downs: Vec<_> = plan
            .steps
            .iter()
            .filter(|s| s.action == TouchAction::Down)
            .collect();
        assert_eq!(downs.len(), 2);
        // Horizontal: same y, opposite x ends at start_dist/2.
        assert_eq!((downs[0].x, downs[0].y), (550, 500));
        assert_eq!((downs[1].x, downs[1].y), (450, 500));
        let ups: Vec<_> = plan
            .steps
            .iter()
            .filter(|s| s.action == TouchAction::Up)
            .collect();
        assert_eq!((ups[0].x, ups[1].x), (700, 300));
        assert!(plan.steps.iter().all(|s| s.y == 500));
        // Spread: distance grows monotonically.
        let mut last_dist = 0;
        for chunk in plan.steps.chunks(2) {
            let d = (chunk[0].x - chunk[1].x).abs();
            assert!(d >= last_dist);
            last_dist = d;
        }
    }

    #[test]
    fn pinch_axis_and_pinch_in() {
        let plan = build_multi_finger_pinch(500, 500, 400.0, 100.0, 2, 200, Some(90.0)).unwrap();
        let downs: Vec<_> = plan
            .steps
            .iter()
            .filter(|s| s.action == TouchAction::Down)
            .collect();
        assert_eq!((downs[0].x, downs[0].y), (500, 700));
        assert_eq!((downs[1].x, downs[1].y), (500, 300));
        let ups: Vec<_> = plan
            .steps
            .iter()
            .filter(|s| s.action == TouchAction::Up)
            .collect();
        assert_eq!((ups[0].y, ups[1].y), (550, 450));
    }

    #[test]
    fn pinch_many_fingers_and_limits() {
        let plan = build_multi_finger_pinch(500, 500, 200.0, 300.0, 5, 160, None).unwrap();
        assert_eq!(plan.pointer_count(), 5);
        assert_eq!(
            plan.steps
                .iter()
                .filter(|s| s.action == TouchAction::Down)
                .count(),
            5
        );
        assert_eq!(
            plan.steps
                .iter()
                .filter(|s| s.action == TouchAction::Up)
                .count(),
            5
        );
        let p10 = build_multi_finger_pinch(500, 500, 200.0, 300.0, 10, 160, None).unwrap();
        assert_eq!(p10.pointer_count(), 10);
        assert!(build_multi_finger_pinch(500, 500, 200.0, 300.0, 11, 160, None).is_err());
        assert!(build_multi_finger_pinch(500, 500, 200.0, 300.0, 1, 160, None).is_err());
        assert!(build_multi_finger_pinch(500, 500, -1.0, 300.0, 2, 160, None).is_err());
        assert!(build_multi_finger_pinch(500, 500, 10.0, 300.0, 2, 0, None).is_err());
        // Plan that would leave the screen is rejected by validation.
        assert!(build_multi_finger_pinch(50, 50, 10.0, 400.0, 2, 160, None).is_err());
    }

    #[test]
    fn multi_finger_plan_basic() {
        let paths = vec![
            vec![(10, 10), (20, 20), (30, 30)],
            vec![(100, 100), (90, 90)],
        ];
        let plan = build_multi_finger_plan(&paths, 16).unwrap();
        plan.validate().unwrap();
        assert!(monotonic(&plan));
        assert_eq!(plan.pointer_count(), 2);
        assert_eq!(plan.duration_ms(), 32);
        let p1_up = plan
            .steps
            .iter()
            .find(|s| s.pointer_id == 1 && s.action == TouchAction::Up)
            .unwrap();
        assert_eq!((p1_up.t_ms, p1_up.x, p1_up.y), (16, 90, 90));
    }

    #[test]
    fn multi_finger_plan_single_point_tap_and_errors() {
        let plan = build_multi_finger_plan(&[vec![(5, 6)]], 20).unwrap();
        assert_eq!(plan.steps.len(), 2);
        assert_eq!(plan.steps[1].t_ms, 20);
        let ten: Vec<Vec<(i32, i32)>> = (0..10).map(|i| vec![(i, i), (i + 1, i + 1)]).collect();
        assert!(build_multi_finger_plan(&ten, 10).is_ok());
        let eleven: Vec<Vec<(i32, i32)>> = (0..11).map(|i| vec![(i, i)]).collect();
        assert!(
            build_multi_finger_plan(&eleven, 10)
                .unwrap_err()
                .contains("maximum")
        );
        assert!(build_multi_finger_plan(&[], 10).is_err());
        assert!(build_multi_finger_plan(&[vec![]], 10).is_err());
        assert!(build_multi_finger_plan(&[vec![(1, 1)]], 0).is_err());
        assert!(build_multi_finger_plan(&[vec![(1, -1)]], 10).is_err());
    }

    fn st(t: u32, p: u8, a: TouchAction, x: i32, y: i32) -> TouchPlanStep {
        TouchPlanStep {
            t_ms: t,
            pointer_id: p,
            action: a,
            x,
            y,
        }
    }

    #[test]
    fn validate_failures() {
        use TouchAction::*;
        let plan = |steps| TouchPlan {
            steps,
            display_id: None,
        };
        assert!(plan(vec![]).validate().is_err());
        // Unsorted
        assert!(
            plan(vec![st(10, 0, Down, 1, 1), st(5, 0, Up, 1, 1)])
                .validate()
                .unwrap_err()
                .contains("sorted")
        );
        // Move before down
        assert!(
            plan(vec![st(0, 0, Move, 1, 1)])
                .validate()
                .unwrap_err()
                .contains("before down")
        );
        // Up before down
        assert!(plan(vec![st(0, 0, Up, 1, 1)]).validate().is_err());
        // Double down
        assert!(
            plan(vec![st(0, 0, Down, 1, 1), st(1, 0, Down, 1, 1)])
                .validate()
                .is_err()
        );
        // Never released
        assert!(
            plan(vec![st(0, 0, Down, 1, 1), st(5, 0, Move, 2, 2)])
                .validate()
                .unwrap_err()
                .contains("never released")
        );
        // Negative coords
        assert!(
            plan(vec![st(0, 0, Down, -1, 1), st(5, 0, Up, 1, 1)])
                .validate()
                .unwrap_err()
                .contains("negative")
        );
        // Pointer id out of range
        assert!(
            plan(vec![st(0, 10, Down, 1, 1), st(5, 10, Up, 1, 1)])
                .validate()
                .unwrap_err()
                .contains("pointer_id")
        );
        // Valid minimal tap
        assert!(
            plan(vec![st(0, 0, Down, 1, 1), st(5, 0, Up, 1, 1)])
                .validate()
                .is_ok()
        );
    }

    #[test]
    fn json_payload_is_compact() {
        let plan = TouchPlan {
            steps: vec![
                st(0, 0, TouchAction::Down, 1, 2),
                st(16, 0, TouchAction::Up, 3, 4),
            ],
            display_id: None,
        };
        assert_eq!(
            plan.to_json_payload(),
            r#"{"display":null,"steps":[{"t":0,"p":0,"a":"down","x":1,"y":2},{"t":16,"p":0,"a":"up","x":3,"y":4}]}"#
        );
        let with_display = TouchPlan {
            display_id: Some(2),
            ..plan
        };
        assert!(
            with_display
                .to_json_payload()
                .starts_with("{\"display\":2,")
        );
        let v: serde_json::Value = serde_json::from_str(&with_display.to_json_payload()).unwrap();
        assert_eq!(v["steps"].as_array().unwrap().len(), 2);
    }

    #[test]
    fn serde_roundtrip() {
        let plan = build_multi_finger_plan(&[vec![(1, 1), (2, 2)]], 10).unwrap();
        let s = serde_json::to_string(&plan).unwrap();
        let back: TouchPlan = serde_json::from_str(&s).unwrap();
        assert_eq!(plan, back);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_cmd_as_ctrl_modifier_combo() {
        let k = resolve_key_spec("cmd+a").unwrap();
        assert_eq!(k.canonical, "ctrl+a");
        assert_eq!(k.keycode, 29);
        assert_eq!(k.metastate, META_CTRL_ON | META_CTRL_LEFT_ON);
        assert_eq!(k.modifier_keycodes, vec![KEYCODE_CTRL_LEFT]);
    }

    #[test]
    fn ascii_escape_rejects_korean_fail_closed() {
        // No manual backslash escaping: argv is POSIX-quoted by `AdbClient::shell`.
        assert_eq!(
            escape_adb_input_text("hello world!").unwrap(),
            "hello%sworld!"
        );
        assert_eq!(escape_adb_input_text("a&b;c$(d)").unwrap(), "a&b;c$(d)");
        assert_eq!(
            crate::adb::join_shell_args(&["input", "text", "a&b;c$(d)"]),
            "input text 'a&b;c$(d)'"
        );
        let err = escape_adb_input_text("안녕하세요").unwrap_err();
        assert_eq!(err.code(), "UNICODE_INPUT_UNAVAILABLE");
    }

    #[test]
    fn plans_input_atoms_with_enter_tab_chunks_and_unicode_runs() {
        let atoms = plan_input_atoms(
            "user@example.com\tpw 1\r\nok\n안녕x",
            InputAtomOptions {
                max_chunk_chars: 8,
                fold_latin_diacritics: false,
            },
        );
        assert_eq!(
            atoms,
            vec![
                InputAtom::Text("user@exa".into()),
                InputAtom::Text("mple.com".into()),
                InputAtom::Key(KEYCODE_TAB),
                InputAtom::Text("pw 1".into()),
                InputAtom::Key(KEYCODE_ENTER),
                InputAtom::Text("ok".into()),
                InputAtom::Key(KEYCODE_ENTER),
                InputAtom::Unicode("안녕".into()),
                InputAtom::Text("x".into()),
            ]
        );
        let folded = plan_input_atoms(
            "Café Ñoño",
            InputAtomOptions {
                max_chunk_chars: 64,
                fold_latin_diacritics: true,
            },
        );
        // max_chunk clamps to 16.
        assert_eq!(folded, vec![InputAtom::Text("Cafe Nono".into())]);
        assert_eq!(
            plan_input_atoms("é", InputAtomOptions::default()),
            vec![InputAtom::Unicode("é".into())]
        );
        assert_eq!(
            InputAtom::Text("pw 1".into()).shell_commands().unwrap(),
            vec![vec!["input", "text", "pw%s1"]]
        );
        assert_eq!(
            InputAtom::Key(KEYCODE_ENTER).shell_commands().unwrap(),
            vec![vec!["input", "keyevent", "66"]]
        );
        assert!(InputAtom::Unicode("안".into()).shell_commands().is_err());
        assert!(plan_input_atoms("", InputAtomOptions::default()).is_empty());
    }

    #[test]
    fn drag_and_pinch_generate_monotonic_paths() {
        let pts = drag_samples(100, 800, 100, 200, 10);
        assert_eq!(pts.first().unwrap().1, 800);
        assert_eq!(pts.last().unwrap().1, 200);
        let geom = ScreenGeometry::new(1080, 2400, 420, 0);
        let pinch = pinch_plan(540, 1200, 1.8, 15.0, geom, 8);
        assert_eq!(pinch.len(), 9);
    }

    #[test]
    fn splits_percent_s_safely_and_chunks_utf16_surrogates() {
        let segs = escape_adb_input_text_segments("100%s off").unwrap();
        assert_eq!(segs, vec!["100%", "s%soff"]);
        let chunks = chunk_utf16_surrogate_safe("안녕🚀세상😀", 4);
        assert_eq!(chunks.concat(), "안녕🚀세상😀");
        assert!(chunks.iter().all(|c| c.encode_utf16().count() <= 4));
        assert!(is_adb_unknown_command(
            "Error: Unknown command 'draganddrop'"
        ));
        let me = build_motionevent_scroll_shell(500, 1800, 500, 600, 6);
        assert!(me.contains("input motionevent DOWN"));
        assert!(me.contains("2>&1"));
        assert!(me.contains("sleep 0.2"));
        assert!(me.contains("input motionevent UP"));
    }
}
