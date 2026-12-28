//! Pure helper functions shared by `AndroidClient` submodules.

use std::borrow::Cow;
use std::path::Path;
use std::sync::LazyLock;

use agent_android_protocol::{
    AxBounds, AxNode, KEYCODE_BACK, KEYCODE_HOME, ScreenGeometry, resolve_button_keycode,
    resolve_key_spec,
};
use agent_android_vision::{
    BBox, CoordinateSpace, ScreenDimensions, UiElement, logical_to_physical_point,
    physical_to_logical_point,
};
use base64::Engine;
use base64::engine::general_purpose::STANDARD_NO_PAD;
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};

use super::*;
use crate::error::{CoreError, CoreResult};
use crate::policy::{inspect_tap_risk, is_text_input_node};
use crate::press_gate;

pub(super) fn ax_node_to_ui_element(idx: usize, n: AxNode, source: &str) -> UiElement {
    UiElement {
        element_ref: n.element_ref.unwrap_or_else(|| format!("@e{}", idx + 1)),
        label: n.label,
        role: n.role,
        source: source.to_string(),
        center: n.bounds.center(),
        bounds: BBox::new(n.bounds.x, n.bounds.y, n.bounds.width, n.bounds.height),
        resource_id: if n.resource_id.is_empty() {
            None
        } else {
            Some(n.resource_id)
        },
        package: if n.package.is_empty() {
            None
        } else {
            Some(n.package)
        },
        clickable: n.clickable,
        enabled: n.enabled,
        focused: n.focused,
        selected: n.selected,
        checked: n.checked,
        confidence: None,
    }
}

/// Hardware keycodes requiring explicit `confirm_risky = true` (`P0-CO-06`):
/// CALL(5), ENDCALL(6), POWER(26), CAMERA(27), HEADSETHOOK(79), SEARCH(84),
/// ASSIST(219), VOICE_ASSIST(231), SLEEP/CUT(276).
pub(super) const DANGEROUS_HARDWARE_KEYCODES: &[i32] = &[5, 6, 26, 27, 79, 84, 219, 231, 276];

pub(super) const MESSENGER_PACKAGE_PREFIXES: &[&str] = &[
    "com.kakao.talk",
    "com.whatsapp",
    "org.telegram.messenger",
    "com.facebook.orca",
    "com.instagram.android",
    "jp.naver.line.android",
    "com.discord",
    "com.slack",
    "com.google.android.apps.messaging",
    "com.samsung.android.messaging",
    "org.thoughtcrime.securesms",
    "com.viber.voip",
    "com.tencent.mm",
    "com.nhn.android.band",
];

pub(super) fn is_messenger_package(pkg: &str) -> bool {
    let lower = pkg.trim().to_ascii_lowercase();
    MESSENGER_PACKAGE_PREFIXES
        .iter()
        .any(|p| lower == *p || lower.starts_with(&format!("{p}.")))
}

/// ENTER, SPACE, D-pad center and numpad ENTER press whatever holds the focus. So do the keys that
/// Android turns into D-pad center or SPACE when the app does not handle them (AOSP `Virtual.kcm`
/// and `Generic.kcm`): numpad 5 and the gamepad buttons A, C, X, Y, Z, THUMBL, THUMBR, START, 1-16.
pub(crate) fn is_press_keycode(keycode: i32) -> bool {
    matches!(
        keycode,
        66 | 62 | 23 | 160 | 149 | 96 | 98..=101 | 106..=108 | 188..=203
    )
}

/// Digits, letters, punctuation and their numpad twins.
fn is_character_keycode(keycode: i32) -> bool {
    matches!(
        keycode,
        7..=18 | 29..=56 | 68..=77 | 81 | 144..=148 | 150..=159 | 161..=163
    )
}

/// Keys that move the focus, the cursor or the page, delete, or change volume and brightness.
/// Unlisted keys are treated as presses.
fn is_harmless_keycode(keycode: i32) -> bool {
    matches!(
        keycode,
        19..=22 // arrows
            | 24 | 25 | 164 // volume
            | 57..=61 // ALT, SHIFT, TAB
            | 67 | 112 // delete
            | 82 | 109 // menu
            | 92 | 93 | 122 | 123 // page and line ends
            | 97 | 110 // gamepad B and MODE, which fall back to BACK and HOME
            | 111 // ESCAPE
            | 113..=119 // CTRL, locks, META, FN
            | 187 // recents
            | 220 | 221 // brightness
            | 268..=271 // diagonals
    )
}

/// How the repeat guard sees a key. Typing is never a repeat: an amount or a passcode with a digit
/// left out is worse than one digit too many.
pub(super) fn key_action(
    keycode: i32,
    name: String,
) -> android_execution_kernel::replay::ActionKind {
    use android_execution_kernel::replay::ActionKind;
    match keycode {
        KEYCODE_HOME => ActionKind::Home,
        KEYCODE_BACK => ActionKind::Back,
        _ if is_harmless_keycode(keycode) || is_character_keycode(keycode) => {
            ActionKind::Command { name }
        }
        _ => ActionKind::KeyPress { key: name },
    }
}

/// Whether a key name, or text sent as keystrokes, presses the focused control.
pub(super) fn keys_press_focus(keys: &str) -> bool {
    keys.contains(['\n', '\r'])
        || (!keys.is_empty() && keys.trim().is_empty())
        || resolve_key_spec(keys).is_ok_and(|stroke| is_press_keycode(stroke.keycode))
}

/// Whether the action can press the focused control instead of a named target.
pub(super) fn presses_focused_control(act_name: &str, req: &AndroidAction) -> bool {
    match act_name {
        "press_key" | "uhid_key" => req.key.as_deref().is_some_and(keys_press_focus),
        "type_text" | "fill" => {
            req.submit
                || req.text.as_deref().is_some_and(|t| {
                    t.contains(['\n', '\r']) || (!t.is_empty() && t.trim().is_empty())
                })
        }
        _ => false,
    }
}

pub(super) fn check_dangerous_key_or_messenger_submit(
    act_name: &str,
    req: &AndroidAction,
    effective_fg_pkgs: &[String],
) -> Option<CoreError> {
    let in_messenger = effective_fg_pkgs
        .iter()
        .find(|p| is_messenger_package(p))
        .cloned();
    match act_name {
        "press_key" | "uhid_key" => {
            if let Some(key_spec) = req.key.as_deref() {
                if let Ok(stroke) = resolve_key_spec(key_spec) {
                    if DANGEROUS_HARDWARE_KEYCODES.contains(&stroke.keycode) {
                        return Some(CoreError::policy_with_details(
                            "APPROVAL_REQUIRED",
                            format!(
                                "Dangerous hardware key '{}' (keycode {}) requires --confirm-risky.",
                                stroke.canonical, stroke.keycode
                            ),
                            json!({
                                "risk_kind": "dangerous_hardware_key",
                                "key": stroke.canonical,
                                "keycode": stroke.keycode,
                            }),
                        ));
                    }
                    // Every press key but SPACE(62) may send the message in a messenger app.
                    if stroke.keycode != 62 && is_press_keycode(stroke.keycode) {
                        if let Some(pkg) = in_messenger {
                            return Some(CoreError::policy_with_details(
                                "APPROVAL_REQUIRED",
                                format!(
                                    "Key '{}' (keycode {}) inside messenger package '{pkg}' may send a message; pass --confirm-risky to proceed.",
                                    stroke.canonical, stroke.keycode
                                ),
                                json!({
                                    "risk_kind": "messenger_send_key",
                                    "key": stroke.canonical,
                                    "keycode": stroke.keycode,
                                    "package": pkg,
                                }),
                            ));
                        }
                    }
                }
            }
        }
        "press_button" => {
            if let Some(btn) = req.button.as_deref() {
                if let Ok(kc) = resolve_button_keycode(btn) {
                    if DANGEROUS_HARDWARE_KEYCODES.contains(&kc) {
                        return Some(CoreError::policy_with_details(
                            "APPROVAL_REQUIRED",
                            format!(
                                "Dangerous hardware button '{btn}' (keycode {kc}) requires --confirm-risky."
                            ),
                            json!({
                                "risk_kind": "dangerous_hardware_key",
                                "button": btn,
                                "keycode": kc,
                            }),
                        ));
                    }
                }
            }
        }
        "type_text" | "fill" if req.submit => {
            if let Some(pkg) = in_messenger {
                return Some(CoreError::policy_with_details(
                    "APPROVAL_REQUIRED",
                    format!(
                        "Action '{act_name}' with submit=true inside messenger package '{pkg}' may send a message; pass --confirm-risky to proceed."
                    ),
                    json!({
                        "risk_kind": "messenger_submit",
                        "package": pkg,
                    }),
                ));
            }
        }
        _ => {}
    }
    None
}

pub(super) fn hashed_action_args(req: &AndroidAction) -> Vec<u8> {
    let mut val = serde_json::to_value(req).unwrap_or(Value::Null);
    if let Some(obj) = val.as_object_mut() {
        obj.remove("request_id");
    }
    serde_json::to_vec(&val).unwrap_or_default()
}

pub(super) fn point_in_ax_bounds(x: i32, y: i32, b: AxBounds) -> bool {
    b.width > 0 && b.height > 0 && x >= b.x && x < b.x + b.width && y >= b.y && y < b.y + b.height
}

/// P2-CO-08: Detect an empty 0-child WebView shell (web page still loading -> not yet settled).
pub(super) fn has_empty_webview_shell(nodes: &[AxNode]) -> bool {
    nodes.iter().any(|n| {
        n.class_name.contains("WebView")
            && n.child_count == 0
            && n.text.trim().is_empty()
            && n.content_desc.trim().is_empty()
            && n.bounds.area() >= 100_000
            && !nodes.iter().any(|other| {
                !std::ptr::eq(other, n)
                    && n.bounds.contains(&other.bounds, 2)
                    && (!other.text.trim().is_empty() || !other.label.trim().is_empty())
            })
    })
}

/// Text that changes by itself while a screen stands still: clocks and playback positions, how long
/// ago something was, countdowns, and how many are watching.
static TICKING_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r"(?i)(?:(?:오전|오후|上午|下午|午前|午後)\s*)?\b\d{1,2}(?::\d{2}){1,2}(?:\s*[ap]\.?m\b\.?)?",
        r"|(?:\b(?:ends|expires|resets|starts)\s+in\s+)?(?:\d+\s*(?:s|secs?|seconds?|m|mins?|minutes?|h|hrs?|hours?|d|days?|w|weeks?|mo|months?|y|years?)\b\.?\s*)+(?:ago|left|remaining)\b",
        r"|\b(?:ends|expires|resets|starts)\s+in\s+(?:\d+\s*(?:s|secs?|seconds?|m|mins?|minutes?|h|hrs?|hours?|d|days?)\b\s*)+",
        r"|\b(?:hace|vor|il y a)\s+\d+\s*(?:s|seg|sek|min|h|std|segundos?|sekunden|secondes?|minutos?|minuten|minutes?|horas?|stunden?|heures?|días?|tagen?|jours?)\b",
        r"|\bjust now\b|방금(?:\s*전)?|たった今|刚刚",
        r"|(?:\d+\s*(?:초|분|시간|일|주|개월|달|년)\s*)+(?:전|남음|남았\p{L}*|후)",
        r"|(?:残り|剩余|还剩|還剩)\s*(?:\d+\s*(?:秒|分钟|分鐘|分|時間|小时|小時|日|天)\s*)+",
        r"|(?:\d+\s*(?:秒|分钟|分鐘|分|時間|小时|小時|日|天)\s*)+(?:前|後|后)",
    ))
    .expect("ticking text regex")
});

/// Only explicit relative times in seconds and minutes tick for approval. Bare durations can be
/// names or options; longer units change infrequently enough to ask again.
static SHOWN_TICKING_RE: LazyLock<Regex> = LazyLock::new(|| {
    // Match the entire annotation, never a prefix of '전화', '후원', or 'left turn'.
    const EN_UNIT: &str = r"(?:s|secs?|seconds?|m|mins?|minutes?)";
    let duration = format!(
        r"(?:(?:[0-9]+|a|an|one)\s*{EN_UNIT}\.?(?:\s+(?:[0-9]+|a|an|one)\s*{EN_UNIT}\.?)*)"
    );
    Regex::new(&format!(
        concat!(
            r"(?i)^(?:{0}\s+(?:ago|left|remaining)|(?:ends|expires|resets|starts)\s+in\s+{0}|just now",
            r"|(?:[0-9]+\s*(?:초|분)\s*)+(?:전|남음|남았어요|남았습니다)|방금(?:\s*전)?",
            r"|[0-9]{{1,2}}:[0-5][0-9]\s*(?:left|remaining|남음|남았어요|남았습니다)",
            r"|たった今|刚刚|(?:[0-9]+\s*(?:秒|分钟|分鐘|分)\s*)+前",
            r"|(?:残り|剩余|还剩|還剩)\s*(?:[0-9]+\s*(?:秒|分钟|分鐘|分)\s*)+",
            r")\s*[.…‥]*$",
        ),
        duration
    ))
    .expect("approval ticking annotation regex")
});

/// The exact text rules used by the screen comparison. `Some` also identifies the
/// normalized form itself (e.g. "Loading" after "Loading…") for picture evidence.
pub(super) fn ticking_approval_text(text: &str, n: &AxNode, target: bool) -> Option<String> {
    let text = text.trim();
    // Text on any actionable control or in System UI may identify what the person acts on.
    if target
        || n.clickable
        || n.long_clickable
        || n.role == "input"
        || n.focused
        || n.is_ime
        || n.package == "com.android.systemui"
    {
        return None;
    }
    if SHOWN_TICKING_RE.is_match(text) {
        return Some(String::new());
    }
    // A vertical bar can separate values in a record (including a chat quotation or
    // a chosen delivery/transfer delay). Keep those fields, and countdown suffixes,
    // unless we have the conventional age annotation after a typography separator.
    if let Some((label, age)) = text.rsplit_once(['·', '•'])
        && SHOWN_TICKING_RE.is_match(age.trim())
        && is_relative_age(age.trim())
    {
        return Some(label.trim_end().to_string());
    }
    // Only typed AX seek/progress widgets, never a generic text node. Preserve the total
    // and require a full elapsed/total pair; a bare clock or price never qualifies.
    if matches!(
        n.class_name.as_str(),
        "android.widget.SeekBar" | "android.widget.ProgressBar"
    ) && let Some((at, total)) = text.split_once('/')
        && let Some(at) = playback_seconds(at.trim())
        && let Some(length) = playback_seconds(total.trim())
        && at <= length
        && length > 0
    {
        return Some(format!("playback / {}", total.trim()));
    }
    let label = text.trim_end_matches(['.', '…', '‥']).trim_end();
    if matches!(
        label.to_ascii_lowercase().as_str(),
        "searching" | "loading" | "검색 중" | "불러오는 중"
    ) {
        return Some(label.to_string());
    }
    None
}

fn approval_text(text: &str, n: &AxNode, target: bool) -> String {
    ticking_approval_text(text, n, target).unwrap_or_else(|| text.trim().to_string())
}

fn is_relative_age(text: &str) -> bool {
    let age = text.trim_end_matches(['.', '…', '‥']).trim_end();
    let lower = age.to_ascii_lowercase();
    lower.ends_with(" ago")
        || lower == "just now"
        || age.ends_with(['전', '前'])
        || matches!(age, "방금" | "たった今" | "刚刚")
}

fn playback_seconds(text: &str) -> Option<u32> {
    let mut parts = text.split(':');
    let first = parts.next()?;
    if first.is_empty() || first.len() > 3 || !first.bytes().all(|c| c.is_ascii_digit()) {
        return None;
    }
    let mut seconds = first.parse::<u32>().ok()?;
    let part = |s: &str| {
        (s.len() == 2 && s.bytes().all(|c| c.is_ascii_digit()))
            .then(|| s.parse::<u32>().ok().filter(|&n| n < 60))
            .flatten()
    };
    seconds = seconds * 60 + part(parts.next()?)?;
    if let Some(last) = parts.next() {
        if parts.next().is_some() {
            return None;
        }
        seconds = seconds * 60 + part(last)?;
    }
    Some(seconds)
}

/// Countdowns to the second. These and the viewer counts read like other things too ("30초 광고",
/// "¥19秒杀", "2명 관람권"), so they tick only as `uncounted` says.
static COUNTDOWN_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        // A bare "59s" only where it stands by itself: "iPhone 5s", "80s".
        r"(?:\d+\s*(?:시간|분)\s*)*\d+\s*초",
        r"|(?:\d+\s*(?:小时|小時|時間|分钟|分鐘|分)\s*)*\d+\s*秒",
        r"|(?i:\b\d+\s*(?:secs?|seconds?)\b)",
        // Lowercase only, and not after ":" or "(": "Size: 4S", "Model: 5s", "(5s)".
        r"|(?:^|[·•|\[\-–—]\s*|\b(?i:in)\s+)(?:\d+\s*[hm]\s*)*\b[0-5]?\d\s*s\b",
    ))
    .expect("countdown regex")
});

/// How many are watching or have watched. "조회" and "view" are also verbs before a sum, so they
/// take "수", "회" or a colon here, and "views" after a number has to stand by itself.
static VIEWERS_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r"(?i)(?:조회\s*수|시청자(?:\s*수)?|보는\s*사람|\b(?:viewers|views)\s*:)\s*[:：]?\s*\d[\d.,]*\s*[천만억]?(?:\s*[회명])?",
        // By itself only: "신용 조회 2회" counts something else.
        r"|(?:^|[·•|,]\s*)조회\s*\d[\d.,]*\s*[천만억]?\s*회",
        r"|\d[\d.,]*(?:\s*[천만万萬])*\+?\s*[명人](?:이|が)?\s*(?:(?:실시간|함께|正在|同时)\s*)?",
        r"(?:(?:보는|시청|관람|접속)\s*중|(?:보고|시청하고|관람하고)\s*있(?:어요|습니다|음|다)",
        r"|在看|在观看|在觀看|观看中|觀看中|視聴中|閲覧中|見ています|見てます|見ている|見てる)",
        r"|\d[\d.,]*\s*[km]?\+?\s*(?:(?:people\s+(?:are\s+)?)(?:watching|viewing)|watching|viewers)\b",
        r"|(?:^|[·•|(\-–—]\s*)\d[\d.,]*\s*[km]?\+?\s*(?:viewing|views)\b",
    ))
    .expect("viewer count regex")
});

/// What may be written after a count without making it part of something else.
static AFTER_COUNT_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)^(?:남(?:음|았\p{L}*)|[후뒤](?:에)?\b|안(?:에)?\b|이내|내\b|간\b|동안|后|後|内|以内|剩|(?:left|remaining|now|this|live|in\s+stock)\b)",
    )
    .expect("after-count regex")
});

/// `text` with every count that `counts` finds in it replaced by `mark`, so that the number may
/// change but the count not come, go or turn into another kind of count. One written like a sum
/// stays written like one. A count that runs into a sum of money, or into a word that is not about
/// it, is something else and stays as it is.
fn uncounted<'a>(text: &'a str, counts: &Regex, mark: &str, not_before: &[char]) -> Cow<'a, str> {
    counts.replace_all(text, |found: &regex::Captures<'_>| {
        let found = found.get(0).expect("the match");
        let after = &text[found.start() + found.as_str().trim_end().len()..];
        let next = after.trim_start();
        let runs_on = next.starts_with(not_before)
            || next.starts_with(char::is_alphanumeric) && !AFTER_COUNT_RE.is_match(next);
        let in_a_sum = SUM_RE
            .find_iter(text)
            .any(|sum| sum.start() < found.end() && found.start() < sum.end());
        if runs_on || in_a_sum {
            found.as_str().to_string()
        } else if AMOUNT_RE.is_match(found.as_str()) {
            format!("0,000{mark}")
        } else {
            mark.to_string()
        }
    })
}

/// A sum of money, or a number grouped like one, with all of its parts: sign, currency, digits
/// grouped by spaces ("1 000 €") and Korean or Chinese units ("1억 5,000만원").
static SUM_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(&format!("(?i){}", sum_pattern())).expect("sum regex"));

static AMOUNT_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(&format!(
        r"(?i){}|[-−+]?\b\d{{1,3}}(?:,\d{{3}})+(?:\.\d+)?",
        sum_pattern()
    ))
    .expect("amount regex")
});

/// A sum written with its currency.
fn sum_pattern() -> String {
    let number = concat!(
        r"(?:\b\d{1,3}(?:[ \x{a0}\x{2009}\x{202f}]\d{3}\b)+(?:[.,]\d+)?|\d+(?:[.,'’]\d+)*)",
        r"(?:\s*[십백천만억조十百千万萬億兆]+(?:\s*\d+(?:,\d{3})*)?)*(?:[kmb]\b)?",
    );
    let before = r"(?:[$€£¥₩₹₽₫₺฿₴₦₱₪]|\b(?:USD|EUR|KRW|JPY|GBP|CNY|CHF|INR|VND|Rp|Rs\.?))";
    let after = r"(?:원|[$€£¥₩₹₽₫₺฿₴₦₱₪円元]|(?:USD|EUR|KRW|JPY|GBP|CNY|CHF|VND|zł|đ|руб|TL)\b)";
    format!(r"[-−+]?{before}\s*[-−+]?{number}(?:\s*{after})?|[-−+]?{number}\s*{after}")
}

/// The text, content description and hidden-text digest of each node beside an element.
type Row<'a> = Vec<(&'a str, &'a str, u64)>;

/// What a node says about the line it stands on: the texts of the app drawn across the same
/// height, which tell one "Open" of a list from the next. Only the nodes that are `wanted`.
fn row_context<'a>(
    target: &AxNode,
    nodes: &'a [AxNode],
    wanted: impl Fn(&AxNode) -> bool,
) -> Row<'a> {
    let b = target.bounds;
    let mut context: Vec<_> = nodes
        .iter()
        .filter(|n| {
            let (_, y) = n.center();
            wanted(n)
                && !n.is_ime
                && n.package == target.package
                && n.bounds != b
                && y >= b.y
                && y < b.y.saturating_add(b.height)
                && n.bounds.height <= b.height.saturating_mul(3)
                && !(n.text.is_empty() && n.content_desc.is_empty())
        })
        .map(|n| (n.text.as_str(), n.content_desc.as_str(), n.masked_identity))
        .collect();
    context.sort_unstable();
    context
}

/// A row without what ticks in it, the dots of "Searching..." included.
fn kept_with(ticking: &Regex, text: &str) -> String {
    let rest = ticking.replace_all(text, "");
    // "30초 (광고)" is the length of a slot, not a countdown.
    let rest = uncounted(&rest, &COUNTDOWN_RE, "⟨초⟩", &['(', '[', '（']);
    // "1,234 / month" is a rate.
    let rest = uncounted(&rest, &VIEWERS_RE, "⟨명⟩", &['/']);
    if rest.chars().any(char::is_alphanumeric) {
        rest.trim()
            .trim_end_matches(['.', '…', '‥'])
            .trim_end()
            .to_string()
    } else {
        String::new()
    }
}

fn lasting(row: &Row<'_>) -> Vec<(String, String, u64)> {
    let kept = |text: &str| kept_with(&TICKING_RE, text);
    let mut row: Vec<_> = row
        .iter()
        .map(|&(text, desc, hidden)| (kept(text), kept(desc), hidden))
        .filter(|(text, desc, hidden)| !text.is_empty() || !desc.is_empty() || *hidden != 0)
        .collect();
    row.sort_unstable();
    row
}

/// The texts of a row that hold a sum of money, whole: what is written beside a sum says who is
/// paid, into which account and how many times. Only a count of what is left in stock may change.
/// Hidden text may be a sum, so its digest counts as one.
fn amounts(row: &[(String, String, u64)]) -> (Vec<Cow<'_, str>>, Vec<u64>) {
    let mut sums: Vec<_> = row
        .iter()
        .flat_map(|(text, desc, _)| [text.as_str(), desc.as_str()])
        .filter(|text| AMOUNT_RE.is_match(text))
        .map(|text| uncounted(text, &STOCK_RE, "⟨개⟩", &[]))
        .collect();
    sums.sort_unstable();
    sums.dedup();
    let hidden = row.iter().map(|r| r.2).filter(|&h| h != 0).collect();
    (sums, hidden)
}

/// The texts of `lines` a person can read, so an error can say what changed.
pub(super) fn screen_lines(lines: &[String]) -> String {
    let readable: Vec<String> = lines
        .iter()
        .filter_map(|line| {
            let mut parts = line.split('\u{1f}');
            let text = parts.next().unwrap_or("").trim();
            let desc = parts.next().unwrap_or("").trim();
            let state = parts.nth(2).unwrap_or("").trim();
            let name = if text.is_empty() { desc } else { text };
            match (name.is_empty(), state.is_empty()) {
                (true, true) => None,
                (false, true) => Some(name.to_string()),
                (true, false) => Some(format!("(no text) [{state}]")),
                (false, false) => Some(format!("{name} [{state}]")),
            }
        })
        .collect();
    if readable.is_empty() {
        "nothing".to_string()
    } else {
        readable.join(", ")
    }
}

/// What an approval of a press was given for: the target's name and every text of the screen as it
/// is drawn, ticks left out, each with its app and its state, and which one the press lands on. A
/// sum need not name its currency, a recipient holds no number, two rows may trade places and a
/// choice may move without a word changing. The banners and bars of the system are not the
/// screen's, unless the press or the focus is there.
pub fn shown(nodes: &[AxNode], target: Option<usize>) -> Vec<String> {
    shown_at(nodes, target, target, None)
}

/// [`shown`] of a press that lands on `target`: the node the request names (`named`), or the one a
/// gesture starts on. With it goes whatever of the system lies over `point`.
pub(super) fn shown_at(
    nodes: &[AxNode],
    named: Option<usize>,
    target: Option<usize>,
    point: Option<(i32, i32)>,
) -> Vec<String> {
    shown_at_on_display(nodes, named, target, point, None)
}

/// Only identified, passive system chrome can be ignored. `window_bounds`, when it
/// describes an edge strip on this display, is the measured bar extent. Some dump
/// transports expose no window bounds; allow known chrome within a conservative
/// density-scaled edge band in that case. Never infer a bar from its height alone.
pub(super) fn is_passive_system_bar(n: &AxNode, g: ScreenGeometry) -> bool {
    if n.package != "com.android.systemui"
        || n.clickable
        || n.long_clickable
        || n.focused
        || n.checkable
        || n.scrollable
        || n.is_ime
        || n.bounds.width <= 0
        || n.bounds.height <= 0
    {
        return false;
    }
    let Some(id) = n.resource_id.strip_prefix("com.android.systemui:id/") else {
        return false;
    };
    let (w, h) = (g.width as i32, g.height as i32);
    let dp = |value: i32| (f64::from(value) * f64::from(g.density_dpi) / 160.0).round() as i32;
    let b = n.bounds;
    let contains = |a: AxBounds| a.x <= b.x && a.y <= b.y && a.x2() >= b.x2() && a.y2() >= b.y2();
    let on_display = b.x >= 0 && b.y >= 0 && b.x2() <= w && b.y2() <= h;
    if !on_display {
        return false;
    }
    let window = n
        .window_bounds
        .filter(|a| a.width > 0 && a.height > 0 && a.width <= w && a.height <= h && contains(*a));
    let at_top = || {
        n.window_bounds.map_or_else(
            || b.y2() <= dp(48).min(h / 4),
            |_| window.is_some_and(|a| a.y == 0 && a.width >= w / 2 && a.height < h / 4),
        )
    };
    match id {
        "battery" => {
            n.text
                .trim()
                .strip_suffix('%')
                .and_then(|s| s.parse::<u8>().ok())
                .is_some_and(|v| v <= 100)
                && (n.content_desc.trim().is_empty() || n.content_desc.trim() == n.text.trim())
                && n.state_desc.trim().is_empty()
                && n.hint.trim().is_empty()
                && n.error.trim().is_empty()
                && at_top()
        }
        "clock" | "status_bar_clock" => {
            // A notice/action in a clock node is not passive, however familiar its ID.
            static CLOCK: LazyLock<Regex> = LazyLock::new(|| {
                Regex::new(r"(?i)^(?:(?:오전|오후)\s*)?\d{1,2}:\d{2}(?::\d{2})?(?:\s*(?:am|pm))?$")
                    .unwrap()
            });
            (n.class_name == "android.widget.TextView"
                || n.class_name == "com.android.systemui.statusbar.policy.Clock")
                && CLOCK.is_match(n.text.trim())
                && (n.content_desc.trim().is_empty() || CLOCK.is_match(n.content_desc.trim()))
                && n.state_desc.trim().is_empty()
                && n.hint.trim().is_empty()
                && n.error.trim().is_empty()
                && at_top()
        }
        "navigation_bar" | "navigation_bar_frame" | "navigation_handle" | "home_handle" => {
            // A passive gesture handle can also be on a side in landscape.
            n.text.trim().is_empty()
                && n.content_desc.trim().is_empty()
                && (window.is_some_and(|a| {
                    (a.y2() == h && a.width >= w / 2 && a.height < h / 4)
                        || ((a.x == 0 || a.x2() == w) && a.height >= h / 2 && a.width < w / 4)
                }) || b.y >= h - dp(64).min(h / 4)
                    || (w > h && (b.x2() <= dp(64).min(w / 4) || b.x >= w - dp(64).min(w / 4))))
        }
        _ => false,
    }
}

fn shown_at_on_display(
    nodes: &[AxNode],
    named: Option<usize>,
    target: Option<usize>,
    point: Option<(i32, i32)>,
    geometry: Option<ScreenGeometry>,
) -> Vec<String> {
    let steady = |text: &str, desc: &str, hidden: u64, node: &AxNode, target: bool| {
        let text = approval_text(text, node, target);
        let desc = approval_text(desc, node, target);
        if text.is_empty() && desc.is_empty() && hidden == 0 {
            None
        } else {
            Some((text, desc, hidden))
        }
    };
    let is_bar = |n: &AxNode| geometry.is_some_and(|g| is_passive_system_bar(n, g));
    let label = named.and_then(|i| nodes.get(i)).filter(|n| !n.password).map(|n| n.label.clone());
    let texts = nodes.iter().enumerate().filter_map(|(i, n)| {
        let here = target == Some(i);
        if !here && !point.is_some_and(|(x, y)| point_in_ax_bounds(x, y, n.bounds)) && is_bar(n) {
            return None;
        }
        // A window on top of the press point, scrollable/clickable or the system's own, counts even
        // when it has no words. A system window that is not one of the two bars counts wherever it
        // is: a dialog on top can take a key or focus too.
        let over = !n.is_ime
            && !here
            && point.is_some_and(|(x, y)| point_in_ax_bounds(x, y, n.bounds))
            && (n.package == "com.android.systemui" || n.clickable || n.long_clickable);
        let system_dialog = !n.is_ime
            && n.package == "com.android.systemui"
            && !is_bar(n)
            && (n.clickable
                || n.long_clickable
                || !n.text.trim().is_empty()
                || !n.content_desc.trim().is_empty());
        if !(here
            || over
            || system_dialog
            || n.focused
            || (!n.is_ime && n.package != "com.android.systemui"))
        {
            return None;
        }
        let mut state: Vec<String> = Vec::new();
        if over {
            state.push("over".to_string());
        }
        for (on, name) in [
            (here, "target"),
            (n.focused, "focused"),
            (n.checked, "checked"),
            (n.selected, "selected"),
            (!n.enabled, "disabled"),
        ] {
            if on {
                state.push(name.to_string());
            }
        }
        // An icon with no words is known by the app's own name for it.
        if here && n.text.is_empty() && n.content_desc.is_empty() && !n.resource_id.is_empty() {
            state.push(n.resource_id.clone());
        }
        if n.password {
            state.push("password field".to_string());
        }
        let shown_text = if n.text.trim().is_empty() {
            &n.hint
        } else {
            &n.text
        };
        let said = steady(shown_text, &n.content_desc, n.masked_identity, n, here || over);
        for (kind, text) in [
            ("state", &n.state_desc),
            ("error", &n.error),
            ("url", &n.target_url),
        ] {
            if !text.trim().is_empty() {
                state.push(format!("{kind}: {text}"));
            }
        }
        if said.is_none()
            && !(here || over || n.focused || n.checked || n.password || !state.is_empty())
        {
            return None;
        }
        let (text, desc, hidden) = said.unwrap_or_default();
        // What else tells one node from its twin: role, class, where it lies, which window and
        // display it belongs to. A different geometry is a different screen, a scrolled one too.
        let place = format!(
            "{}|{}|{}|{}x{}@{},{}|d={:?}w={:?}l={:?}o={:?}",
            n.role,
            n.class_name,
            n.package,
            n.bounds.width,
            n.bounds.height,
            n.bounds.x,
            n.bounds.y,
            n.display_id,
            n.window_id,
            n.window_layer,
            n.drawing_order,
        );
        Some(format!(
            "{text}\u{1f}{desc}\u{1f}{hidden}\u{1f}{}\u{1f}{}\u{1f}{place}",
            n.package,
            state.join(" ")
        ))
    });
    label.into_iter().chain(texts).collect()
}

/// [`shown_at`] with the context a press is judged in: the apps in front and the soft keyboard,
/// which the nodes alone need not carry. A screen with a keyboard open is not one without.
#[allow(clippy::too_many_arguments)]
pub(super) fn shown_for_press(
    nodes: &[AxNode],
    named: Option<usize>,
    target: Option<usize>,
    point: Option<(i32, i32)>,
    foreground: &[String],
    ime: Option<AxBounds>,
    geometry: Option<ScreenGeometry>,
    display_id: Option<u32>,
) -> Vec<String> {
    let mut lines = shown_at_on_display(nodes, named, target, point, geometry);
    if let Some(g) = geometry {
        lines.push(format!(
            "\u{1f}\u{1f}0\u{1f}\u{1f}display {}x{} dpi={} rotation={}",
            g.width, g.height, g.density_dpi, g.rotation
        ));
    }
    if let Some(b) = ime {
        // Where the soft keyboard is, when it is not the action's own dismissal.
        lines.push(format!(
            "\u{1f}\u{1f}0\u{1f}{}\u{1f}ime {}x{}@{},{}",
            "", b.width, b.height, b.x, b.y
        ));
    }
    // The keyboard is a window on the screen like any other: its keys and where it lies are part
    // of what is up, so a screen with it is not one without.
    let mut keyboard: Vec<String> = nodes
        .iter()
        .filter(|n| n.is_ime)
        .map(|n| {
            let said = n.text.trim();
            let desc = n.content_desc.trim();
            let state = if n.password { "password field" } else { "" };
            format!(
                "{said}\u{1f}{desc}\u{1f}0\u{1f}{}\u{1f}{state}\u{1f}keyboard|{}x{}@{},{}",
                n.package,
                n.bounds.width,
                n.bounds.height,
                n.bounds.x,
                n.bounds.y
            )
        })
        .collect();
    if !keyboard.is_empty() {
        keyboard.sort_unstable();
        keyboard.dedup();
        lines.extend(keyboard);
    }
    let mut lead = Vec::new();
    let mut fg: Vec<String> = foreground
        .iter()
        .map(|p| p.trim().to_ascii_lowercase())
        .filter(|p| !p.is_empty())
        .collect();
    fg.sort_unstable();
    fg.dedup();
    if !fg.is_empty() {
        lead.push(format!(
            "\u{1f}\u{1f}0\u{1f}{}\u{1f}foreground",
            fg.join(",")
        ));
    }
    if let Some(display) = display_id {
        lead.push(format!("\u{1f}\u{1f}0\u{1f}{}\u{1f}display {display}", ""));
    }
    lead.extend(lines);
    lead
}

/// How many are left in stock, which counts down by itself.
static STOCK_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\d+\s*개\s*남(?:음|았\p{L}*)|\b\d+\s+left\b(?:\s+in\s+stock\b)?")
        .expect("stock regex")
});

/// Whether each name or sentence of `before` is still on the row, if need be with more words after
/// it ("Mina is typing..."). Texts with numbers may count on by themselves; those with a sum are
/// compared by `amounts`.
fn names_stay(before: &[(String, String, u64)], now: &[(String, String, u64)]) -> bool {
    let stays = |said: &str| {
        said.is_empty()
            || said.chars().any(char::is_numeric)
            || now
                .iter()
                .flat_map(|(text, desc, _)| [text, desc])
                .any(|t| {
                    t.strip_prefix(said).is_some_and(|rest| {
                        rest.is_empty() || rest.starts_with(char::is_whitespace)
                    })
                })
    };
    before
        .iter()
        .all(|(text, desc, _)| stays(text) && stays(desc))
}

/// Of the input fields on a row only the one with the focus may read differently: it is the one
/// typed into. Another that changed did so by itself.
fn other_fields_stay(
    (observed, seen): (&AxNode, &[AxNode]),
    (node, live): (&AxNode, &[AxNode]),
) -> Result<(), Stale> {
    let mut before = lasting(&row_context(observed, seen, is_text_input_node));
    let others = lasting(&row_context(node, live, |n| {
        is_text_input_node(n) && !n.focused
    }));
    let focused = row_context(node, live, |n| is_text_input_node(n) && n.focused).len();
    let all_there = others.iter().all(|field| {
        let found = before.iter().position(|b| b == field);
        found.map(|i| before.swap_remove(i)).is_some()
    });
    if all_there && before.len() <= focused {
        return Ok(());
    }
    Err(Stale {
        cause: "row_changed",
        what: "an input field beside it that nothing was typed into changed".to_string(),
    })
}

/// A text without the separators that group thousands, so that "50000" reads as "50,000" does,
/// while "1.50", "5억" and "€500" stay apart from "150", "5만" and "$500".
fn ungrouped(text: &str) -> String {
    let chars: Vec<char> = text.trim().chars().collect();
    let digit = |i: usize| chars.get(i).is_some_and(char::is_ascii_digit);
    chars
        .iter()
        .enumerate()
        .filter(|&(i, &c)| {
            !((c == ',' || c.is_whitespace())
                && i > 0
                && digit(i - 1)
                && (i + 1..i + 4).all(digit)
                && !digit(i + 4))
        })
        .map(|(_, c)| c)
        .collect()
}

/// What is typed into a field is left out of the row, but a button that moves money or does
/// something as risky is not pressed once a sum typed beside it has changed. One that moves money
/// is held to every number there, since an amount field need not name its currency.
fn typed_sums_stay(
    name: &str,
    (observed, seen): (&AxNode, &[AxNode]),
    (node, live): (&AxNode, &[AxNode]),
) -> Result<(), Stale> {
    // The digits of a password are no sum.
    let field = |n: &AxNode| is_text_input_node(n) && !n.password;
    let before = row_context(observed, seen, field);
    let now = row_context(node, live, field);
    if before == now {
        return Ok(());
    }
    let (x, y) = node.center();
    let risk = inspect_tap_risk(live, x, y, Some(node));
    let money = risk.as_ref().is_some_and(|r| r.payment) || press_gate::asks_for_money(live);
    if !money && !risk.is_some_and(|r| r.is_control()) {
        return Ok(());
    }
    let sums = |row: &Row<'_>| {
        let mut sums = Vec::new();
        for text in row.iter().flat_map(|&(text, desc, _)| [text, desc]) {
            if money {
                if text.chars().any(char::is_numeric) {
                    sums.push(ungrouped(text));
                }
            } else {
                sums.extend(AMOUNT_RE.find_iter(text).map(|m| m.as_str().to_string()));
            }
        }
        sums.sort_unstable();
        let hidden: Vec<_> = row.iter().map(|r| r.2).filter(|&h| h != 0).collect();
        (sums, hidden)
    };
    if sums(&before) == sums(&now) {
        return Ok(());
    }
    Err(Stale {
        cause: "row_changed",
        what: format!("the amount typed beside {name} changed"),
    })
}

/// Whether the node scrolls with a list, so that its place may be taken by the next entry.
fn in_list(node: &AxNode, nodes: &[AxNode]) -> bool {
    nodes.iter().any(|list| {
        ((list.scrollable && !list.class_name.ends_with("ViewPager"))
            || list.class_name.ends_with("RecyclerView")
            || list.class_name.ends_with("ListView"))
            && list.bounds != node.bounds
            && list.bounds.contains(&node.bounds, 2)
    })
}

/// Which child a node is, and of what. Dumps leave empty containers out, so the kind of the
/// container is not always told.
fn place_in_container<'a>(
    node: &'a AxNode,
    nodes: &'a [AxNode],
) -> (&'a str, Option<(&'a str, &'a str)>) {
    let Some((parent, child)) = node.index_path.rsplit_once('.') else {
        return (&node.index_path, None);
    };
    let container = nodes
        .iter()
        .find(|n| n.index_path == parent && n.window_id == node.window_id)
        .map(|n| (n.class_name.as_str(), n.resource_id.as_str()));
    (child, container)
}

/// Why a ref cannot be followed to a node of the screen as it is now.
#[derive(Debug)]
pub(super) struct Stale {
    pub cause: &'static str,
    pub what: String,
}

pub(super) fn quoted(text: &str) -> String {
    let mut short: String = text.chars().take(40).collect();
    if short.len() < text.len() {
        short.push('…');
    }
    format!("'{short}'")
}

/// What is on one side only, for an error.
fn differences(before: &[&str], now: &[&str]) -> String {
    let only = |these: &[&str], those: &[&str]| {
        let texts: Vec<String> = these
            .iter()
            .filter(|t| !those.contains(t))
            .take(3)
            .map(|t| quoted(t))
            .collect();
        if texts.is_empty() {
            "nothing".to_string()
        } else {
            texts.join(", ")
        }
    };
    format!("{} -> {}", only(before, now), only(now, before))
}

fn row_changed<'a>(
    name: &str,
    before: impl IntoIterator<Item = (&'a str, &'a str)>,
    now: impl IntoIterator<Item = (&'a str, &'a str)>,
) -> Stale {
    fn said<'a>(row: impl IntoIterator<Item = (&'a str, &'a str)>) -> Vec<&'a str> {
        row.into_iter()
            .map(|(text, desc)| match (text.is_empty(), desc.is_empty()) {
                (false, _) => text,
                (true, false) => desc,
                (true, true) => "(hidden text)",
            })
            .collect()
    }
    let (before, now) = (said(before), said(now));
    let changed =
        if before.iter().all(|t| now.contains(t)) && now.iter().all(|t| before.contains(t)) {
            "hidden text".to_string()
        } else {
            differences(&before, &now)
        };
    Stale {
        cause: "row_changed",
        what: format!("the text beside {name} changed: {changed}"),
    }
}

fn pairs<'r, 'a: 'r>(
    row: &'r [(&'a str, &'a str, u64)],
) -> impl Iterator<Item = (&'a str, &'a str)> + 'r {
    row.iter().map(|&(text, desc, _)| (text, desc))
}

fn owned_pairs(row: &[(String, String, u64)]) -> impl Iterator<Item = (&str, &str)> {
    row.iter()
        .map(|(text, desc, _)| (text.as_str(), desc.as_str()))
}

/// The node of `live` that is the element `el` of the observation `seen`. Its name has to read
/// the same, hidden text included, and be in the same app and role.
///
/// The only element of its name has to be the same child of its container, beside the same names
/// and sums of money, and in a list beside the same text. Several elements of one name are told
/// apart by the text of their rows; where that does not tell, none of them may have moved. What
/// ticks by itself is left out wherever the rest still tells, and so is what is typed into a field,
/// except for a sum typed beside a risky button.
pub(super) fn find_matching_live_node(
    el: &UiElement,
    seen: &[AxNode],
    live: &[AxNode],
) -> Result<usize, Stale> {
    let named = |n: &AxNode| {
        let rid_ok = match el.resource_id.as_deref() {
            Some(r) if !r.is_empty() => n.resource_id == r,
            _ => true,
        };
        let pkg_ok = match el.package.as_deref() {
            Some(p) if !p.is_empty() => n.package == p,
            _ => true,
        };
        rid_ok && pkg_ok && n.role == el.role && n.label == el.label
    };
    let at = |n: &AxNode| {
        let b = n.bounds;
        (b.x, b.y, b.width, b.height)
    };
    let here = (el.bounds.x, el.bounds.y, el.bounds.width, el.bounds.height);
    let name = quoted(&el.label);
    let gone = || Stale {
        cause: "element_disappeared",
        what: format!(
            "no {} named {name} of that app is on the screen now",
            el.role
        ),
    };
    let observed = seen
        .iter()
        .find(|n| at(n) == here && named(n))
        .ok_or_else(gone)?;
    let alike = |n: &AxNode| named(n) && n.masked_identity == observed.masked_identity;
    let Some(found) = live.iter().position(alike) else {
        return Err(if live.iter().any(named) {
            Stale {
                cause: "element_changed",
                what: format!("the hidden text of {name} changed"),
            }
        } else {
            gone()
        });
    };
    let not_typed = |n: &AxNode| !is_text_input_node(n);
    let count = |nodes: &[AxNode]| nodes.iter().filter(|n| named(n)).count();
    if count(seen) == 1 && count(live) == 1 {
        let node = &live[found];
        if place_in_container(node, live) != place_in_container(observed, seen) {
            return Err(Stale {
                cause: "element_moved",
                what: format!("{name} is at another place inside its container"),
            });
        }
        let before = lasting(&row_context(observed, seen, not_typed));
        let now = lasting(&row_context(node, live, not_typed));
        if in_list(observed, seen) || in_list(node, live) {
            if before != now {
                return Err(row_changed(&name, owned_pairs(&before), owned_pairs(&now)));
            }
        } else {
            let (sums, sums_now) = (amounts(&before), amounts(&now));
            if sums != sums_now {
                return Err(Stale {
                    cause: "row_changed",
                    what: format!(
                        "the amount beside {name} changed: {}",
                        differences(
                            &sums.0.iter().map(|s| &**s).collect::<Vec<_>>(),
                            &sums_now.0.iter().map(|s| &**s).collect::<Vec<_>>(),
                        )
                    ),
                });
            }
            if !names_stay(&before, &now) {
                return Err(row_changed(&name, owned_pairs(&before), owned_pairs(&now)));
            }
        }
        other_fields_stay((observed, seen), (node, live))?;
        typed_sums_stay(&name, (observed, seen), (node, live))?;
        return Ok(found);
    }
    let whole = |n: &AxNode, nodes| row_context(n, nodes, |_| true);
    let row = whole(observed, seen);
    let places = |nodes: &[AxNode]| {
        let mut places: Vec<_> = nodes.iter().filter(|n| named(n)).map(at).collect();
        places.sort_unstable();
        places
    };
    // Rows that differ only by what ticks are told apart by it.
    let steady = lasting(&row);
    let tells = !steady.is_empty()
        && seen
            .iter()
            .filter(|n| alike(n) && lasting(&whole(n, seen)) == steady)
            .count()
            == 1;
    // Typing changes a row, and may leave another one reading as it did, but not which element
    // stands where: where none moved and the field typed into is on the row of the one at the old
    // place, the rest of that row says whether it is still the same.
    let typed_into = live
        .iter()
        .position(|n| alike(n) && at(n) == here)
        .filter(|&i| {
            let node = &live[i];
            let focused = |n: &AxNode| is_text_input_node(n) && n.focused;
            places(seen) == places(live)
                && !row_context(node, live, focused).is_empty()
                && row_context(node, live, is_text_input_node)
                    != row_context(observed, seen, is_text_input_node)
                && lasting(&row_context(node, live, not_typed))
                    == lasting(&row_context(observed, seen, not_typed))
                // Typing changes one entry only: had another changed too, entries have moved.
                && live.iter().filter(|n| alike(n) && at(n) != here).all(|n| {
                    let now = lasting(&whole(n, live));
                    seen.iter()
                        .any(|m| alike(m) && at(m) == at(n) && lasting(&whole(m, seen)) == now)
                })
        });
    if let Some(i) = typed_into {
        other_fields_stay((observed, seen), (&live[i], live))?;
        typed_sums_stay(&name, (observed, seen), (&live[i], live))?;
        return Ok(i);
    }
    let same = |n: &AxNode| {
        let now = whole(n, live);
        if tells {
            lasting(&now) == steady
        } else {
            now == row
        }
    };
    let mut same_row = live.iter().enumerate().filter(|(_, n)| alike(n) && same(n));
    let Some((first, _)) = same_row.next() else {
        // Said against the one nearest to where the element was.
        let nearest = live
            .iter()
            .filter(|n| alike(n))
            .min_by_key(|n| n.bounds.y.abs_diff(here.1))
            .map(|n| whole(n, live))
            .unwrap_or_default();
        return Err(row_changed(&name, pairs(&row), pairs(&nearest)));
    };
    if same_row.next().is_none() && !row.is_empty() {
        return Ok(first);
    }
    let ambiguous = || Stale {
        cause: "ambiguous",
        what: format!(
            "several elements are named {name}, the text beside them does not tell them apart, and they moved"
        ),
    };
    if places(seen) != places(live) {
        return Err(ambiguous());
    }
    live.iter()
        .position(|n| alike(n) && at(n) == here)
        .ok_or_else(ambiguous)
}

/// P1-CO-03: Occlusion-aware tap point calculation. If `(cx, cy)` of `nodes[target_idx]` is
/// covered by an overlapping higher-z-order clickable sibling in the same window, sample interior
/// grid points inside `target.bounds` to pick an unoccluded tap coordinate.
pub fn pick_unoccluded_tap_point(nodes: &[AxNode], target_idx: usize) -> (i32, i32) {
    let target = &nodes[target_idx];
    let center = target.center();
    let b = target.bounds;
    if b.width <= 4 || b.height <= 4 {
        return center;
    }
    let occluders: Vec<AxBounds> = nodes
        .iter()
        .enumerate()
        .filter(|&(i, n)| {
            if i == target_idx || !n.clickable || n.bounds.area() <= 0 {
                return false;
            }
            // Ignore ancestors that fully contain the target (parent clickable container)
            if n.bounds.contains(&b, 2) {
                return false;
            }
            let same_win = target.window_id.is_none()
                || n.window_id.is_none()
                || n.window_id == target.window_id;
            if !same_win {
                return n.window_layer.unwrap_or(0) > target.window_layer.unwrap_or(0);
            }
            let higher_z = match (n.drawing_order, target.drawing_order) {
                (Some(nd), Some(td)) => nd > td,
                _ => i > target_idx,
            };
            higher_z
                && n.bounds.x < b.x + b.width
                && n.bounds.x + n.bounds.width > b.x
                && n.bounds.y < b.y + b.height
                && n.bounds.y + n.bounds.height > b.y
        })
        .map(|(_, n)| n.bounds)
        .collect();

    if occluders.is_empty()
        || !occluders
            .iter()
            .any(|o| point_in_ax_bounds(center.0, center.1, *o))
    {
        return center;
    }

    // Sample a 5x5 interior grid sorted closest to the center
    let mut candidates: Vec<(i32, i32, i64)> = Vec::with_capacity(25);
    for gy in [0.20, 0.35, 0.50, 0.65, 0.80] {
        for gx in [0.20, 0.35, 0.50, 0.65, 0.80] {
            let px = b.x + ((b.width as f64) * gx).round() as i32;
            let py = b.y + ((b.height as f64) * gy).round() as i32;
            if !occluders.iter().any(|o| point_in_ax_bounds(px, py, *o)) {
                let dx = i64::from(px - center.0);
                let dy = i64::from(py - center.1);
                candidates.push((px, py, dx * dx + dy * dy));
            }
        }
    }
    candidates.sort_by_key(|c| c.2);
    candidates
        .first()
        .map(|&(px, py, _)| (px, py))
        .unwrap_or(center)
}

/// P1-CO-11: Compute swipe/scroll endpoints strictly inside `bounds`, clamped to `[6%..94%]`.
pub(super) fn scoped_container_swipe_coords(
    direction: &str,
    bounds: AxBounds,
    invert_for_scroll: bool,
) -> CoreResult<(i32, i32, i32, i32)> {
    let dir = direction.trim().to_ascii_lowercase();
    let eff_dir = if invert_for_scroll {
        match dir.as_str() {
            "down" => "up",
            "up" => "down",
            "left" => "right",
            "right" => "left",
            other => other,
        }
    } else {
        dir.as_str()
    };
    let x_min = bounds.x + ((bounds.width as f64) * 0.06).round() as i32;
    let x_max = bounds.x + ((bounds.width as f64) * 0.94).round() as i32;
    let y_min = bounds.y + ((bounds.height as f64) * 0.06).round() as i32;
    let y_max = bounds.y + ((bounds.height as f64) * 0.94).round() as i32;
    let cx = bounds.x + bounds.width / 2;
    let cy = bounds.y + bounds.height / 2;
    let y_top = (bounds.y + ((bounds.height as f64) * 0.22).round() as i32).clamp(y_min, y_max);
    let y_bot = (bounds.y + ((bounds.height as f64) * 0.78).round() as i32).clamp(y_min, y_max);
    let x_left = (bounds.x + ((bounds.width as f64) * 0.20).round() as i32).clamp(x_min, x_max);
    let x_right = (bounds.x + ((bounds.width as f64) * 0.80).round() as i32).clamp(x_min, x_max);
    match eff_dir {
        "up" => Ok((cx, y_bot, cx, y_top)),
        "down" => Ok((cx, y_top, cx, y_bot)),
        "left" => Ok((x_right, cy, x_left, cy)),
        "right" => Ok((x_left, cy, x_right, cy)),
        other => Err(CoreError::coded(
            "INVALID_PARAMS",
            format!("Unsupported scroll/swipe direction '{other}'."),
        )),
    }
}

/// P2-CO-10: Distance-adaptive default swipe duration (`0.20s..0.65s`).
pub fn adaptive_swipe_duration(x1: i32, y1: i32, x2: i32, y2: i32, geom: ScreenGeometry) -> f64 {
    let dist = (((x2 - x1) as f64).powi(2) + ((y2 - y1) as f64).powi(2)).sqrt();
    let diag = (((geom.width as f64).powi(2) + (geom.height as f64).powi(2)).sqrt()).max(1.0);
    let frac = (dist / diag).clamp(0.0, 1.0);
    ((0.20 + frac * 0.45) * 1000.0).round() / 1000.0
}

pub(super) fn ax_tree_scroll_fingerprint(nodes: &[AxNode]) -> String {
    let mut h = Sha256::new();
    for n in nodes {
        h.update(n.role.as_bytes());
        h.update(b"|");
        h.update(n.label.as_bytes());
        h.update(b"|");
        h.update(n.resource_id.as_bytes());
        h.update(b"|");
        h.update(n.bounds.x.to_le_bytes());
        h.update(n.bounds.y.to_le_bytes());
        h.update(n.bounds.width.to_le_bytes());
        h.update(n.bounds.height.to_le_bytes());
        h.update(b"\n");
    }
    format!("{:x}", h.finalize())
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WifiDeviceRecord {
    pub address: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub physical_serial: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub boot_count: Option<u64>,
    #[serde(default)]
    pub last_connected: String,
}

/// Parse `getprop service.adb.tls.port` output into a valid TCP port (`1024..=65535`).
pub fn parse_adb_tls_port(prop_out: &str) -> Option<u16> {
    let port: u16 = prop_out.trim().parse().ok()?;
    (port >= 1024).then_some(port)
}

/// Evict stale ephemeral Wireless Debugging records (`port != 5555`) whose stored `boot_count`
/// differs from `live_boot_count` for the matching `physical_serial` or `host`.
pub fn evict_stale_wifi_records_by_boot_count(
    records: &mut Vec<WifiDeviceRecord>,
    physical_serial: Option<&str>,
    host: Option<&str>,
    live_boot_count: u64,
) -> usize {
    let before = records.len();
    records.retain(|rec| {
        let port = rec
            .address
            .rsplit_once(':')
            .and_then(|(_, p)| p.parse::<u16>().ok());
        // Keep persistent tcpip:5555 records
        if port == Some(5555) {
            return true;
        }
        let matches_serial =
            physical_serial.is_some() && rec.physical_serial.as_deref() == physical_serial;
        let matches_host = host.is_some_and(|h| rec.address.starts_with(&format!("{h}:")));
        if !matches_serial && !matches_host {
            return true;
        }
        match rec.boot_count {
            Some(bc) => bc == live_boot_count,
            // Legacy record without boot_count for an ephemeral port -> keep only if address matches?
            // If boot_count is missing on an ephemeral port when we have a live boot_count, evict stale entry.
            None => false,
        }
    });
    before.saturating_sub(records.len())
}

pub(super) fn load_wifi_device_records(path: &Path) -> Vec<WifiDeviceRecord> {
    let Ok(raw) = std::fs::read_to_string(path) else {
        return Vec::new();
    };
    if let Ok(recs) = serde_json::from_str::<Vec<WifiDeviceRecord>>(&raw) {
        return recs;
    }
    if let Ok(legacy) = serde_json::from_str::<Vec<String>>(&raw) {
        return legacy
            .into_iter()
            .map(|addr| WifiDeviceRecord {
                address: addr,
                physical_serial: None,
                boot_count: None,
                last_connected: String::new(),
            })
            .collect();
    }
    Vec::new()
}

pub(super) fn parse_wlan_ip(output: &str) -> Option<String> {
    let re = Regex::new(r"\b(?:src|inet)\s+(\d{1,3}(?:\.\d{1,3}){3})\b").ok()?;
    for cap in re.captures_iter(output) {
        if let Some(m) = cap.get(1) {
            let ip = m.as_str();
            if !ip.starts_with("127.") {
                return Some(ip.to_string());
            }
        }
    }
    None
}

/// Resolve an input coordinate `(rx, ry)` in `space` into logical display pixels AND
/// physical portrait coordinates via `logical_to_physical_point` / `physical_to_logical_point`.
pub(super) fn resolve_rotated_point(
    rx: f64,
    ry: f64,
    space: CoordinateSpace,
    geom: ScreenGeometry,
) -> CoreResult<((i32, i32), (i32, i32))> {
    let rot = (geom.rotation % 360) as u16;
    let (phys_w, phys_h) = if matches!(rot, 1 | 3 | 90 | 270) {
        (geom.width.min(geom.height), geom.width.max(geom.height))
    } else {
        (geom.width, geom.height)
    };
    if space == CoordinateSpace::Hid && rot != 0 {
        let phys_dims = ScreenDimensions::new(phys_w, phys_h, geom.density_dpi);
        let (px, py) = phys_dims.to_pixel(rx, ry, space)?;
        let logical = physical_to_logical_point(px, py, phys_w, phys_h, rot);
        let verified_phys = logical_to_physical_point(logical.0, logical.1, phys_w, phys_h, rot);
        return Ok((logical, verified_phys));
    }
    let dims = ScreenDimensions::new(geom.width, geom.height, geom.density_dpi);
    let logical = dims.to_pixel(rx, ry, space)?;
    let physical = logical_to_physical_point(logical.0, logical.1, phys_w, phys_h, rot);
    Ok((logical, physical))
}

pub(super) fn parse_generation_pinned_ref(raw: &str) -> (&str, Option<u64>) {
    if let Some((base, gen_str)) = raw.rsplit_once("-s") {
        if base.starts_with("@e") && !gen_str.is_empty() {
            if let Ok(gen_num) = gen_str.parse::<u64>() {
                return (base, Some(gen_num));
            }
        }
    }
    (raw, None)
}

pub(super) fn normalize_action_name(raw: &str) -> String {
    match raw.trim().to_ascii_lowercase().as_str() {
        "type" => "type_text".into(),
        "key" => "press_key".into(),
        "button" => "press_button".into(),
        "launch" | "open" => "launch_app".into(),
        "terminate" | "stop" | "close" | "force_stop" => "terminate_app".into(),
        "push" => "push_file".into(),
        "slider" => "set_slider".into(),
        "multitouch" => "multi_touch".into(),
        "uhid_keyboard" => "uhid_key".into(),
        other => other.to_string(),
    }
}

/// Build a redacted summary string of action arguments (keys/lengths only; NEVER raw `text` or secrets).
pub(super) fn summarize_action_args(req: &AndroidAction) -> String {
    let mut parts: Vec<String> = Vec::new();
    if let Some(ref r) = req.element_ref {
        parts.push(format!("ref={r}"));
    }
    if req.selector.is_some() {
        parts.push("selector=1".into());
    }
    if let (Some(x), Some(y)) = (req.x, req.y) {
        parts.push(format!("xy=({x},{y})"));
    }
    if let (Some(x2), Some(y2)) = (req.x2, req.y2) {
        parts.push(format!("xy2=({x2},{y2})"));
    }
    if let Some(ref dir) = req.direction {
        parts.push(format!("dir={dir}"));
    }
    if req.text.is_some() {
        parts.push("text=1".into());
    }
    if let Some(ref key) = req.key {
        parts.push(format!("key={key}"));
    }
    if let Some(ref btn) = req.button {
        parts.push(format!("button={btn}"));
    }
    if let Some(ref pkg) = req.package {
        parts.push(format!("package={pkg}"));
    }
    if let Some(pct) = req.percent {
        parts.push(format!("percent={pct:.1}"));
    } else if let Some(val) = req.value {
        parts.push(format!("value={val:.2}"));
    }
    if let Some(ref plan) = req.touch_plan {
        parts.push(format!("touch_steps={}", plan.steps.len()));
    }
    if let Some(did) = req.display_id {
        parts.push(format!("display_id={did}"));
    }
    if req.submit {
        parts.push("submit=true".into());
    }
    parts.join(", ")
}

pub(super) fn expand_templates(val: &Value, args: Option<&Map<String, Value>>) -> Value {
    let Some(map) = args else {
        return val.clone();
    };
    match val {
        Value::String(s) => {
            let mut out = s.clone();
            for (k, v) in map {
                let placeholder = format!("{{{{{k}}}}}");
                if out == placeholder {
                    return v.clone();
                }
                if out.contains(&placeholder) {
                    let rep = v
                        .as_str()
                        .map(ToString::to_string)
                        .unwrap_or_else(|| v.to_string());
                    out = out.replace(&placeholder, &rep);
                }
            }
            Value::String(out)
        }
        Value::Array(arr) => Value::Array(arr.iter().map(|v| expand_templates(v, args)).collect()),
        Value::Object(obj) => {
            let mut out = Map::new();
            for (k, v) in obj {
                out.insert(k.clone(), expand_templates(v, args));
            }
            Value::Object(out)
        }
        other => other.clone(),
    }
}

pub(super) fn redact_diagnose_text(raw: &str, serial: Option<&str>) -> String {
    let mut s = raw.to_string();
    if let Some(ser) = serial {
        if ser.len() >= 4 && !ser.starts_with("MOCK-") {
            s = s.replace(ser, "<REDACTED_SERIAL>");
        }
    }
    if let Some(home) = dirs::home_dir() {
        let h = home.display().to_string();
        if !h.is_empty() && h != "/" {
            s = s.replace(&h, "~");
        }
    }
    static IP_RE: std::sync::OnceLock<Regex> = std::sync::OnceLock::new();
    let ip_re = IP_RE.get_or_init(|| {
        crate::error::static_regex(
            r"\b(?:192\.168|10\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01]))\.\d{1,3}\.\d{1,3}\b",
        )
    });
    s = ip_re.replace_all(&s, "<REDACTED_IP>").into_owned();
    crate::privacy::redact_text(&s, false, crate::privacy::RedactionMode::Irreversible, None).0
}

/// Recursively redact every JSON string leaf via [`redact_diagnose_text`] without
/// altering JSON structure, schema keys, or numeric timestamps.
pub(super) fn redact_diagnose_value(val: &mut Value, serial: Option<&str>) {
    match val {
        Value::String(s) => {
            *s = redact_diagnose_text(s, serial);
        }
        Value::Array(items) => {
            for item in items {
                redact_diagnose_value(item, serial);
            }
        }
        Value::Object(map) => {
            for v in map.values_mut() {
                redact_diagnose_value(v, serial);
            }
        }
        Value::Null | Value::Bool(_) | Value::Number(_) => {}
    }
}

/// Concise human-readable output formatter (`--human --lang ko|en`).
pub fn format_human(command: &str, payload: &Value, lang: &str) -> String {
    let ko = lang.eq_ignore_ascii_case("ko");
    let ok = payload.get("ok").and_then(Value::as_bool).unwrap_or(false);
    let tag = if ok {
        if ko { "[성공]" } else { "[OK]" }
    } else if ko {
        "[실패]"
    } else {
        "[ERR]"
    };
    if !ok {
        let err = payload
            .get("error")
            .and_then(Value::as_str)
            .unwrap_or("ERROR");
        let msg = payload.get("message").and_then(Value::as_str).unwrap_or("");
        let hint = payload
            .get("hint")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|h| !h.is_empty());
        return match hint {
            Some(h) if ko => format!("{tag} {err}: {msg} (힌트: {h})"),
            Some(h) => format!("{tag} {err}: {msg} (hint: {h})"),
            None => format!("{tag} {err}: {msg}"),
        };
    }
    let cmd = command.trim().to_ascii_lowercase();
    match cmd.as_str() {
        "status" => {
            let ser = payload.get("serial").and_then(Value::as_str).unwrap_or("-");
            let model = payload.get("model").and_then(Value::as_str).unwrap_or("-");
            let ver = payload
                .get("android_version")
                .and_then(Value::as_str)
                .unwrap_or("-");
            let api = payload
                .get("api_level")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let fg = payload
                .get("foreground_package")
                .and_then(Value::as_str)
                .unwrap_or("-");
            if ko {
                format!(
                    "{tag} {ser} | 모델: {model} | 안드로이드: {ver} (API {api}) | 포그라운드: {fg}"
                )
            } else {
                format!(
                    "{tag} {ser} | Model: {model} | Android: {ver} (API {api}) | Foreground: {fg}"
                )
            }
        }
        "observe" => {
            let fg = payload
                .get("foreground_package")
                .and_then(Value::as_str)
                .unwrap_or("-");
            let w = payload.get("width").and_then(Value::as_u64).unwrap_or(0);
            let h = payload.get("height").and_then(Value::as_u64).unwrap_or(0);
            let elems = payload
                .get("elements")
                .and_then(Value::as_array)
                .map(Vec::len)
                .or_else(|| {
                    payload
                        .get("element_count")
                        .and_then(Value::as_u64)
                        .map(|n| n as usize)
                })
                .unwrap_or(0);
            let secure = payload
                .get("flag_secure")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let img = payload
                .get("image_path")
                .and_then(Value::as_str)
                .unwrap_or("-");
            if ko {
                format!(
                    "{tag} observe | 포그라운드: {fg} | 해상도: {w}x{h} | 요소: {elems} | 보안화면: {secure} | 이미지: {img}"
                )
            } else {
                format!(
                    "{tag} observe | Foreground: {fg} | Size: {w}x{h} | Elements: {elems} | FLAG_SECURE: {secure} | Image: {img}"
                )
            }
        }
        "doctor" => {
            let checks = payload.get("checks").and_then(Value::as_object);
            let (passed, total) = checks.map_or((0usize, 0usize), |m| {
                let mut p = 0usize;
                let mut t = 0usize;
                for v in m.values() {
                    if let Some(b) = v.as_bool() {
                        t += 1;
                        if b {
                            p += 1;
                        }
                    }
                }
                (p, t)
            });
            let ser = checks
                .and_then(|c| c.get("serial"))
                .and_then(Value::as_str)
                .or_else(|| payload.get("serial").and_then(Value::as_str))
                .unwrap_or("-");
            let hints = payload
                .get("hints")
                .and_then(Value::as_array)
                .map(Vec::len)
                .unwrap_or(0);
            if ko {
                format!("{tag} doctor | 기기: {ser} | 점검: {passed}/{total} 통과 | 힌트: {hints}")
            } else {
                format!(
                    "{tag} doctor | Device: {ser} | Checks: {passed}/{total} passed | Hints: {hints}"
                )
            }
        }
        "devices" => {
            let devs = payload.get("devices").and_then(Value::as_array);
            let count = devs.map_or(0, Vec::len);
            let list = devs
                .map(|arr| {
                    arr.iter()
                        .filter_map(|d| {
                            let s = d.get("serial").and_then(Value::as_str)?;
                            let st = d.get("state").and_then(Value::as_str).unwrap_or("unknown");
                            Some(format!("{s}({st})"))
                        })
                        .collect::<Vec<_>>()
                        .join(", ")
                })
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "-".to_string());
            if ko {
                format!("{tag} devices | {count}대: {list}")
            } else {
                format!("{tag} devices | {count}: {list}")
            }
        }
        "act" => {
            let act = payload
                .get("action")
                .and_then(Value::as_str)
                .unwrap_or("act");
            let outcome = payload
                .get("outcome")
                .and_then(Value::as_str)
                .unwrap_or("done");
            let transport = payload
                .get("transport")
                .and_then(Value::as_str)
                .or_else(|| payload.get("method").and_then(Value::as_str))
                .unwrap_or("-");
            if ko {
                format!("{tag} act | 동작: {act} | 결과: {outcome} | 경로: {transport}")
            } else {
                format!("{tag} act | Action: {act} | Outcome: {outcome} | Transport: {transport}")
            }
        }
        "wait" | "wait_ready" | "wait-ready" | "wait_auth" | "wait-auth" => {
            let matched = payload
                .get("matched")
                .or_else(|| payload.get("ready"))
                .or_else(|| payload.get("authenticated"))
                .and_then(Value::as_bool)
                .unwrap_or(true);
            let elapsed = payload
                .get("elapsed_ms")
                .and_then(Value::as_u64)
                .map(|ms| format!("{ms}ms"))
                .unwrap_or_else(|| "-".to_string());
            if ko {
                format!("{tag} {command} | 충족: {matched} | 소요: {elapsed}")
            } else {
                format!("{tag} {command} | Matched: {matched} | Elapsed: {elapsed}")
            }
        }
        "flow" => {
            let total = payload
                .get("total_steps")
                .and_then(Value::as_u64)
                .or_else(|| {
                    payload
                        .get("steps")
                        .and_then(Value::as_array)
                        .map(|a| a.len() as u64)
                })
                .unwrap_or(0);
            let passed = payload
                .get("passed_steps")
                .and_then(Value::as_u64)
                .unwrap_or(total);
            let failed = payload
                .get("failed_steps")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            if ko {
                format!("{tag} flow | 단계: {passed}/{total} 성공, {failed} 실패")
            } else {
                format!("{tag} flow | Steps: {passed}/{total} passed, {failed} failed")
            }
        }
        "diagnose" => {
            let path = payload
                .get("output_path")
                .or_else(|| payload.get("bundle_path"))
                .or_else(|| payload.get("path"))
                .and_then(Value::as_str)
                .unwrap_or("-");
            if ko {
                format!("{tag} diagnose | 번들: {path}")
            } else {
                format!("{tag} diagnose | Bundle: {path}")
            }
        }
        _ => format!(
            "{tag} {command}: {}",
            serde_json::to_string(payload).unwrap_or_default()
        ),
    }
}

/// Strip any occurrence of the raw secret (any >=4-char chunk thereof, or its base64 form)
/// from an error before it can reach logs or responses.
pub(super) fn scrub_secret_from_error(err: CoreError, secret: &str) -> CoreError {
    // `require_secret_field` words its refusal without the value, so a password that shares a few
    // letters with it, such as "password", must not hide what to do instead.
    if secret.is_empty() || err.code() == "SECRET_FIELD_REQUIRED" {
        return err;
    }
    let debug_str = format!("{err:?}");
    // Unpadded, so the helper's argv form matches with or without its `=` tail.
    let mut leaked =
        debug_str.contains(secret) || debug_str.contains(&STANDARD_NO_PAD.encode(secret));
    if !leaked {
        let chars: Vec<char> = secret.chars().collect();
        if chars.len() >= 4 {
            leaked = chars.windows(4).any(|w| {
                let chunk: String = w.iter().collect();
                debug_str.contains(&chunk)
            });
        }
    }
    if !leaked {
        return err;
    }
    let code = err.code().to_string();
    let msg = "Secret injection failed (error details withheld to protect secret material).";
    if err.outcome() == Outcome::Unknown {
        CoreError::unknown(code, msg)
    } else if err.exit_code() == crate::error::EXIT_POLICY {
        CoreError::policy(code, msg)
    } else {
        CoreError::coded(code, msg)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scrub_secret_from_error_catches_the_base64_form() {
        // What the helper's `--once` argv would have carried for this synthetic value.
        let err = CoreError::coded(
            "ADB_ERROR",
            "shell failed: --once set_text WnE5LVNZTlRIRVRJQy1wdyE0Mg==",
        );
        let scrubbed = scrub_secret_from_error(err, "Zq9-SYNTHETIC-pw!42");
        assert!(
            !format!("{scrubbed:?}").contains("WnE5LVNZ"),
            "{scrubbed:?}"
        );
        assert_eq!(scrubbed.code(), "ADB_ERROR");
    }

    #[test]
    fn normalize_action_name_aliases_force_stop() {
        assert_eq!(normalize_action_name("force_stop"), "terminate_app");
        assert_eq!(normalize_action_name("FORCE_STOP"), "terminate_app");
    }

    #[test]
    fn format_human_formats_core_commands_and_error_hint() {
        let err_payload = json!({
            "ok": false,
            "error": "CONTROL_DISABLED",
            "message": "Read-only mode",
            "hint": "Pass --allow-control"
        });
        assert!(format_human("act", &err_payload, "en").contains("(hint: Pass --allow-control)"));
        assert!(format_human("act", &err_payload, "ko").contains("(힌트: Pass --allow-control)"));

        let obs = json!({
            "ok": true,
            "foreground_package": "com.android.settings",
            "width": 1080,
            "height": 2400,
            "elements": [{}, {}],
            "flag_secure": false,
            "image_path": "/tmp/screen.png"
        });
        let obs_en = format_human("observe", &obs, "en");
        assert!(obs_en.contains("com.android.settings"));
        assert!(obs_en.contains("1080x2400"));
        assert!(obs_en.contains("Elements: 2"));
        assert!(!obs_en.contains("{\""));

        let doc = json!({
            "ok": true,
            "checks": { "serial": "DEV1", "adb_found": true, "binder_ready": false },
            "hints": ["check adb"]
        });
        assert!(format_human("doctor", &doc, "en").contains("1/2 passed"));

        let devs = json!({
            "ok": true,
            "devices": [{ "serial": "DEV1", "state": "device" }]
        });
        assert!(format_human("devices", &devs, "en").contains("DEV1(device)"));

        let act = json!({
            "ok": true,
            "action": "tap",
            "outcome": "done",
            "transport": "helper_dex_input"
        });
        assert!(format_human("act", &act, "en").contains("helper_dex_input"));

        let wait = json!({ "ok": true, "matched": true, "elapsed_ms": 250 });
        assert!(format_human("wait", &wait, "en").contains("250ms"));

        let flow = json!({ "ok": true, "total_steps": 5, "passed_steps": 4, "failed_steps": 1 });
        assert!(format_human("flow", &flow, "en").contains("4/5 passed, 1 failed"));

        let diag = json!({ "ok": true, "output_path": "/rt/diag.zip" });
        assert!(format_human("diagnose", &diag, "en").contains("/rt/diag.zip"));
    }

    #[test]
    fn redact_diagnose_text_redacts_pii_tokens_serial_and_ips() {
        let raw = "device=ABC123456 ip=192.168.1.42 email=alice@example.com phone=010-1234-5678 auth=Bearer sk-secret-token-value-12345";
        let out = redact_diagnose_text(raw, Some("ABC123456"));
        assert!(!out.contains("ABC123456"));
        assert!(!out.contains("192.168.1.42"));
        assert!(!out.contains("alice@example.com"));
        assert!(!out.contains("010-1234-5678"));
    }

    #[test]
    fn redact_diagnose_value_preserves_luhn_timestamps_while_redacting_leaves() {
        // 1765270800127 is a 13-digit epoch ms timestamp that passes Luhn;
        // redacting raw JSON strings would corrupt it into invalid JSON `[REDACTED:CARD]`.
        let mut val = json!([{
            "seq": 1,
            "timestamp_ms": 1765270800127u64,
            "action": "act",
            "args_summary": "email=alice@example.com phone=010-1234-5678 ip=192.168.1.42 ser=DEV998877"
        }]);
        redact_diagnose_value(&mut val, Some("DEV998877"));
        assert_eq!(val[0]["timestamp_ms"], 1765270800127u64);
        let summary = val[0]["args_summary"].as_str().unwrap();
        assert!(!summary.contains("alice@example.com"));
        assert!(!summary.contains("010-1234-5678"));
        assert!(!summary.contains("192.168.1.42"));
        assert!(!summary.contains("DEV998877"));
    }
}
