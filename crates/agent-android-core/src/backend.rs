//! Android device backend trait, live `AdbBackend` (ADB + embedded MIT Helper DEX + scrcpy),
//! and deterministic stateful `MockAndroidBackend`.

use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};
use std::hash::{BuildHasher, RandomState};
use std::io::Cursor;
use std::path::{Path, PathBuf};
use std::sync::{Arc, LazyLock, Mutex, OnceLock};
use std::time::{Duration, Instant};

use agent_android_protocol::helper_dex::{
    AxFramework, FastOp, HelperFastClient, HelperNodeSemantics, align_node_semantics,
};
use agent_android_protocol::{
    AUDIO_CHANNELS, AUDIO_SAMPLE_RATE, AdbClient, AdbDevice, AppInfo, AudioFormat, AxBounds,
    AxDumpResult, AxNode, CameraInfo, CameraStreamOptions, DeviceStatus, FlagSecureState,
    ForegroundState, HardwareDecoderPreference, HelperAudioClient, HelperDexClient,
    HelperStartupTimings, HelperVideoClient, InputAtom, InputAtomOptions, InputFastClient,
    InputFastEvent, KEYCODE_BACK, KEYCODE_DEL, KEYCODE_ENTER, KEYCODE_PASTE, KeyStroke,
    MdnsService, NotificationEntry, ProtocolError, PullResult, SCRCPY_REMOTE_SERVER_JAR,
    SCRCPY_SERVER_SHA256, SCRCPY_SERVER_VERSION, ScrcpyStreamClient, ScrcpyStreamOptions,
    ScreenCapture, ScreenGeometry, TouchPlan, UiAutomationOwner, VideoCodec,
    android_key_to_hid_usage, build_ease_in_out_drag, build_keyboard_report, build_mouse_report,
    build_multi_finger_pinch, cached_scrcpy_jar_path, chunk_utf16_surrogate_safe,
    classify_transport, complete_png, discover_usb_aoa_devices, find_ffmpeg_bin, find_in_path,
    find_scrcpy_server_jar, is_adb_unknown_command, parse_active_uiautomation, parse_auth_state,
    parse_banner_state, parse_call_state, parse_camera_list_output, parse_display_state_for,
    parse_dumpsys_media_camera, parse_flag_secure, parse_foreground_state, parse_ime_shown,
    parse_notifications, parse_ps_pids, parse_reported_display_geometry, parse_uiautomator_dump,
    parse_wakefulness_awake,
    pinch_plan, plan_input_atoms, resolve_button_keycode, resolve_cached_scrcpy_jar_in_dir,
    resolve_key_spec, role_from_hint,
};
use agent_android_vision::{BBox, is_blank_rgb24, is_blank_screenshot, mask_png_regions};
use async_trait::async_trait;
use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use image::{DynamicImage, GenericImageView, ImageFormat, Rgba, RgbaImage};
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::sync::Mutex as AsyncMutex;

use crate::error::{CoreError, CoreResult};
use crate::eval::{DeviceFileProbe, validate_content_provider_uri, validate_device_eval_path};
use crate::policy::{
    is_high_severity_payment_or_irreversible, match_financial_action_label, match_risky_label,
};
use crate::privacy::{PseudonymStore, RedactionMode, redact_ax_nodes};
use crate::secrets::ZeroizingSecret;
use crate::service::recorded_secret_fields;

const DISABLE_SCRCPY_ENV: &str = "AGENT_ANDROID_DISABLE_SCRCPY";
const WEBVIEW_CDP_ENV: &str = "AGENT_ANDROID_WEBVIEW_CDP";
const SCRCPY_RETRY_COOLDOWN: Duration = Duration::from_secs(5);
const SCRCPY_CRASH_COOLDOWN: Duration = Duration::from_secs(300);
const KEYCODE_MOVE_END: i32 = 123;
const KEYCODE_FORWARD_DEL: i32 = 112;
const KEYCODE_UNKNOWN: i32 = 0;

/// `state_desc` of a node that was masked although the app does not mark it as a password field.
pub(crate) const MASKED_STATE: &str = "masked";

/// A value shorter than this is never compared with screen text: whether a node gets blanked
/// would tell a caller, who can put guesses on the screen, that one of them was right.
const MIN_MATCHED_SECRET_CHARS: usize = 8;

/// How long a short secret's rules cover every screen of its app, whether its field is there or not.
pub(crate) const SECRET_FRESH_SECS: u64 = 600;

/// Put in place of a log line or notification text that may repeat a secret.
const WITHHELD: &str = "<withheld: may repeat a filled secret>";

/// A field a secret was typed into. Holds nothing about the value but its shape.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct SecretField {
    pub(crate) package: String,
    pub(crate) resource_id: String,
    /// The value was all digits and too short to be compared.
    pub(crate) pin: bool,
    /// Set for a value too short to be compared that is not all digits: digests of the texts on
    /// screen before it was typed. Any other text of the app may repeat it.
    pub(crate) before: Option<BTreeSet<String>>,
    /// Unix time of the last fill.
    #[serde(default)]
    pub(crate) at: u64,
}

impl SecretField {
    /// Whether the field, or a dump too long to tell, is on this screen.
    fn is_on(&self, dump: &AxDumpResult) -> bool {
        dump.nodes.iter().any(|n| {
            n.package == self.package
                && (dump.truncated
                    || if self.resource_id.is_empty() {
                        is_entry(n)
                    } else {
                        n.resource_id == self.resource_id
                    })
        })
    }
}

fn is_entry(node: &AxNode) -> bool {
    node.role == "input" || node.password
}

/// Every string of a node that the device chose.
fn node_texts(node: &mut AxNode) -> [(&'static str, &mut String); 9] {
    [
        ("text", &mut node.text),
        ("label", &mut node.label),
        ("state_desc", &mut node.state_desc),
        ("content_desc", &mut node.content_desc),
        ("hint", &mut node.hint),
        ("role_desc", &mut node.role_desc),
        ("error", &mut node.error),
        ("labeled_by", &mut node.labeled_by),
        ("target_url", &mut node.target_url),
    ]
}

/// The action words of a hidden label, so that hiding it does not hide from the press gates what
/// the control does. They are words of the gates' own lists, taken after `values` are cut out.
fn action_words(text: &str, values: &[ZeroizingSecret]) -> String {
    let mut rest = text.to_string();
    for value in values {
        rest = rest.replace(value.expose(), " ");
    }
    // Each list has words the others lack, so every match is kept, the longest phrases first: a
    // gate that wants "구매하기" is not served by "구매".
    let mut words: Vec<String> = Vec::new();
    for word in [
        is_high_severity_payment_or_irreversible(&rest),
        match_risky_label(&rest),
        match_financial_action_label(&rest),
    ]
    .into_iter()
    .flatten()
    {
        if !words.iter().any(|kept| kept.contains(&word)) {
            words.push(word);
        }
    }
    words.join(" ")
}

/// Keys [`AxNode::masked_identity`], so that the digest says nothing outside this process.
static IDENTITY_KEY: LazyLock<RandomState> = LazyLock::new(RandomState::new);

fn masked_identity(node: &AxNode) -> u64 {
    // What is typed into a field changes and does not say which field it is.
    let value = (!is_entry(node)).then_some((&node.text, &node.label));
    IDENTITY_KEY.hash_one((value, &node.content_desc, &node.hint)) | 1
}

/// [`redact_ax_nodes`], keeping nodes whose text it changed apart by what they said, as masking
/// a secret does: two addresses that both read as `<EMAIL>` are not the same row.
pub(crate) fn redact_telling_apart(
    nodes: &mut [AxNode],
    mode: RedactionMode,
    store: Option<&mut PseudonymStore>,
) -> Vec<BBox> {
    let said: Vec<u64> = nodes.iter().map(masked_identity).collect();
    let flagged = redact_ax_nodes(nodes, mode, store);
    for (node, said) in nodes.iter_mut().zip(said) {
        if node.masked_identity == 0 && masked_identity(node) != said {
            node.masked_identity = said;
            // Hidden for output only: the press gate judges the node as before.
            node.masked_on_sensitive = true;
        }
    }
    flagged
}

/// The strings that show what is in an entry field, as opposed to the app's name for it.
fn is_value_text(name: &str) -> bool {
    matches!(name, "text" | "label" | "state_desc")
}

fn text_digest(text: &str) -> String {
    format!("{:x}", Sha256::digest(text.as_bytes()))
}

/// What may be kept about `secret` to mask it without ever comparing it: [`SecretField::pin`] and
/// [`SecretField::before`], the latter taken from the screen it is about to be typed on.
pub(crate) fn short_secret_shape(
    secret: &str,
    screen: &mut [AxNode],
) -> (bool, Option<BTreeSet<String>>) {
    if secret.chars().count() >= MIN_MATCHED_SECRET_CHARS {
        return (false, None);
    }
    if secret.bytes().all(|b| b.is_ascii_digit()) {
        return (true, None);
    }
    let mut before = BTreeSet::new();
    for node in screen {
        let entry = is_entry(node);
        for (name, text) in node_texts(node) {
            if !(text.is_empty() || (entry && is_value_text(name))) {
                before.insert(text_digest(text));
            }
        }
    }
    (false, Some(before))
}

/// Keeps a filled secret out of what a backend reads from the device.
#[derive(Debug, Clone, Default)]
struct TypedSecrets {
    /// Values long enough to be looked for in other text; only in the process that typed them.
    values: Arc<Mutex<Vec<ZeroizingSecret>>>,
    /// Where the [`SecretField`] lists are.
    runtime_dir: Arc<OnceLock<PathBuf>>,
    /// Holds the key of the runtime directory, under which hidden text is told apart.
    keys: Arc<OnceLock<crate::approval::ApprovalBroker>>,
}

impl TypedSecrets {
    fn bind(&self, runtime_dir: &Path) {
        let _ = self.runtime_dir.set(runtime_dir.to_path_buf());
    }

    /// [`masked_identity`] that every program on this runtime directory computes alike: an
    /// approval asked by one is pressed by another.
    fn identity(&self, node: &AxNode) -> u64 {
        let Some(dir) = self.runtime_dir.get() else {
            return masked_identity(node);
        };
        let value = (!is_entry(node)).then_some((&node.text, &node.label));
        let said = serde_json::to_vec(&(value, &node.content_desc, &node.hint)).unwrap_or_default();
        let keys = self.keys.get_or_init(|| {
            crate::approval::ApprovalBroker::default()
                .with_disk_path(dir.join(crate::approval::APPROVALS_FILENAME))
        });
        let digest = keys.keyed_digest(&said);
        u64::from_str_radix(&digest[..16], 16).unwrap_or(0) | 1
    }

    fn remember(&self, value: &str) {
        if value.chars().count() < MIN_MATCHED_SECRET_CHARS {
            return;
        }
        let mut values = self.values.lock().unwrap_or_else(|e| e.into_inner());
        if !values.iter().any(|s| s.expose() == value) {
            values.push(ZeroizingSecret::new(value));
        }
    }

    /// Every recorded field, and whether it was filled within [`SECRET_FRESH_SECS`].
    fn fields(&self) -> CoreResult<Vec<(SecretField, bool)>> {
        match self.runtime_dir.get() {
            Some(dir) => recorded_secret_fields(dir),
            None => Ok(Vec::new()),
        }
    }

    /// Whether a screenshot with `package` in front may show a recorded field.
    fn may_show(&self, package: Option<&str>) -> CoreResult<bool> {
        Ok(self
            .fields()?
            .iter()
            .any(|(f, _)| package.is_none_or(|p| f.package == p)))
    }

    /// Mask while a recorded field is on the screen or was filled recently, whatever it shows, so
    /// that neither the text nor its length nor whether it was blanked says anything about the
    /// value:
    /// every input and password field of its app is blanked; after a PIN, any text of the app with
    /// three digits in a row; after another short value, any text of the app that was not there
    /// before the value was typed. Elsewhere only text that repeats a long value is blanked. A
    /// blanked label outside an entry field keeps its action words, see [`action_words`]. A
    /// short value's fresh record also covers toasts. A blanked node is marked as a password
    /// field, which also blacks it out in screenshots.
    fn masked(
        &self,
        mut dump: AxDumpResult,
        mut toasts: Vec<String>,
    ) -> CoreResult<(AxDumpResult, Vec<String>)> {
        let fields = self.fields()?;
        let values = self.values.lock().unwrap_or_else(|e| e.into_inner());
        let known: Vec<&SecretField> = fields
            .iter()
            .filter(|(field, fresh)| *fresh || field.is_on(&dump))
            .map(|(field, _)| field)
            .collect();
        if known.is_empty() && values.is_empty() {
            return Ok((dump, toasts));
        }
        let repeats = |text: &str| values.iter().any(|s| text.contains(s.expose()));
        let any_pin = known.iter().any(|f| f.pin);
        // Judged on the screen as it is: hiding text must neither open it nor close it.
        // A password field of the app's own settles it without the walk over the screen.
        let sensitive = dump.nodes.iter().any(|n| !n.is_ime && n.password)
            || crate::press_gate::is_sensitive_screen(&dump.nodes);
        // A code of this kind has fewer digits than that, so more are the keys of a keypad.
        let boxes = dump
            .nodes
            .iter()
            .filter(|n| !n.clickable && is_digit_box(&n.text))
            .count()
            < MIN_MATCHED_SECRET_CHARS;
        // Most nodes say the same thing twice, and finding the words is the costly part.
        let mut words: HashMap<String, String> = HashMap::new();
        for node in &mut dump.nodes {
            let in_app = known.iter().any(|f| f.package == node.package);
            // A keyboard may offer what was typed as a suggestion.
            let pin = (node.is_ime && any_pin)
                || known.iter().any(|f| f.pin && f.package == node.package);
            let ime_short = node.is_ime && known.iter().any(|f| f.before.is_some());
            let before: Vec<&BTreeSet<String>> = known
                .iter()
                .filter(|f| f.package == node.package)
                .filter_map(|f| f.before.as_ref())
                .collect();
            let field = in_app
                && (is_entry(node)
                    || known.iter().any(|f| {
                        !f.resource_id.is_empty()
                            && f.package == node.package
                            && f.resource_id == node.resource_id
                    }));
            let identity = self.identity(node);
            let clickable = node.clickable;
            let mut echo = false;
            let mut relabel = field;
            for (name, text) in node_texts(node) {
                let hidden = !text.is_empty()
                    && (ime_short
                        || (pin && has_digit_run(text))
                        || (pin && boxes && !clickable && is_digit_box(text))
                        || repeats(text)
                        || (!before.is_empty() && {
                            let digest = text_digest(text);
                            before.iter().any(|b| !b.contains(&digest))
                        }));
                echo |= hidden;
                if field && (hidden || is_value_text(name)) {
                    text.clear();
                } else if hidden {
                    *text = words
                        .entry(std::mem::take(text))
                        .or_insert_with_key(|hidden| action_words(hidden, &values))
                        .clone();
                    relabel |= name == "label" && text.is_empty();
                }
            }
            if !field && !echo {
                continue;
            }
            node.masked_identity = identity;
            // Also for the app's own password fields: one left unset reads as hidden on an
            // ordinary screen, and the press gate then looks past it.
            node.masked_on_sensitive = sensitive;
            // The app's own name for the field still selects it.
            if relabel {
                node.label = if node.content_desc.is_empty() {
                    node.hint.clone()
                } else {
                    node.content_desc.clone()
                };
            }
            if !node.password {
                node.state_desc.clear();
                node.state_desc.push_str(MASKED_STATE);
                node.password = true;
            }
        }
        // A toast says no app and no screen.
        let any_short = known.iter().any(|f| f.before.is_some());
        toasts.retain(|t| !(any_short || (any_pin && has_digit_run(t)) || repeats(t)));
        // The XML carries the same text entity-escaped, so it cannot be matched reliably.
        dump.raw_xml = None;
        Ok((dump, toasts))
    }

    /// Withhold, in device text that says nothing about the screen (log lines, notifications),
    /// what may repeat a value: one this process typed, or a short one filled recently.
    /// Returns whether there is any such value.
    fn withhold(&self, texts: Vec<&mut String>) -> CoreResult<bool> {
        let fields = self.fields()?;
        let values = self.values.lock().unwrap_or_else(|e| e.into_inner());
        let recent = || fields.iter().filter(|(_, fresh)| *fresh).map(|(f, _)| f);
        let any_pin = recent().any(|f| f.pin);
        let any_short = recent().any(|f| f.before.is_some());
        for text in texts {
            if any_short
                || (any_pin && has_digit_run(text))
                || values.iter().any(|s| text.contains(s.expose()))
            {
                text.clear();
                text.push_str(WITHHELD);
            }
        }
        Ok(any_pin || any_short || !values.is_empty())
    }
}

/// Black out, in a screenshot of an app a secret was typed into, the fields masked now.
async fn cover_secret_fields<B: AndroidBackend>(
    backend: &B,
    secrets: &TypedSecrets,
    mut capture: ScreenCapture,
    serial: Option<&str>,
    display_id: Option<u32>,
) -> CoreResult<ScreenCapture> {
    if capture.capture_blocked
        || capture.png_bytes.is_empty()
        || !secrets.may_show(capture.foreground_package.as_deref())?
    {
        return Ok(capture);
    }
    let unread = |why: &str| {
        CoreError::policy(
            "SECRET_ON_SCREEN",
            format!(
                "Screenshot refused: a secret was typed into this app and its field cannot be located ({why})."
            ),
        )
    };
    let (ax, _) = backend
        .dump_ax_tree(
            serial,
            false,
            true,
            display_id,
            Some(Duration::from_secs(10)),
        )
        .await
        .map_err(|err| unread(err.code()))?;
    if ax.truncated {
        return Err(unread("the screen has too many elements"));
    }
    let scale = |v: i32, from: u32, to: u32| {
        if from == 0 || from == to {
            v
        } else {
            (f64::from(v) * f64::from(to) / f64::from(from)).round() as i32
        }
    };
    // Bounds are in display pixels; a video frame may be smaller.
    let (width, height) = image::ImageReader::new(Cursor::new(&capture.png_bytes))
        .with_guessed_format()?
        .into_dimensions()
        .map_err(|_| unread("the frame cannot be decoded"))?;
    let screen = &capture.geometry;
    let boxes: Vec<BBox> = ax
        .nodes
        .iter()
        .filter(|n| n.password && n.bounds.width > 0 && n.bounds.height > 0)
        .map(|n| {
            let b = n.bounds;
            BBox::new(
                scale(b.x, screen.width, width),
                scale(b.y, screen.height, height),
                scale(b.width, screen.width, width),
                scale(b.height, screen.height, height),
            )
        })
        .collect();
    capture.png_bytes = mask_png_regions(&capture.png_bytes, &boxes)?;
    Ok(capture)
}

/// Three digits, also when grouped by spaces or hyphens.
fn has_digit_run(text: &str) -> bool {
    let mut run = 0;
    text.bytes().any(|b| {
        match b {
            b'0'..=b'9' => run += 1,
            b' ' | b'-' => {}
            _ => run = 0,
        }
        run >= 3
    })
}

/// One box of a code shown digit by digit.
fn is_digit_box(text: &str) -> bool {
    matches!(text.trim().as_bytes(), [b'0'..=b'9'])
}

fn scrcpy_disabled_by_env() -> bool {
    std::env::var(DISABLE_SCRCPY_ENV)
        .map(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
        .unwrap_or(false)
}

fn webview_cdp_enabled_by_env() -> bool {
    std::env::var(WEBVIEW_CDP_ENV)
        .map(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
        .unwrap_or(false)
}

/// Classify ADB / helper transport failures cleanly: host/connection refusals before the event
/// could have reached the device map to `Outcome::NotSent`; mid-flight timeouts/drops map to
/// `Outcome::Unknown`.
pub fn classify_transport_error(action: &str, err: ProtocolError) -> CoreError {
    if matches!(
        err.code(),
        "DEVICE_UNAUTHORIZED"
            | "DEVICE_OFFLINE"
            | "DEVICE_NOT_FOUND"
            | "MULTIPLE_DEVICES"
            | "ADB_NOT_FOUND"
            | "ADB_CONNECTION_REFUSED"
            | "INJECT_EVENTS_DENIED"
            | "DISPLAY_NOT_INTERACTIVE"
            | "INVALID_PARAMS"
    ) {
        CoreError::Protocol(err)
    } else {
        CoreError::unknown(
            "INPUT_TRANSPORT_ERROR",
            format!("{action} failed mid-flight: {err}"),
        )
    }
}

/// Returns `true` ONLY when `err` proves a mutating helper/scrcpy call failed BEFORE the event
/// could have been injected on the device (so falling back to an alternate transport cannot
/// double-execute the mutation).
fn mutating_error_allows_fallback(err: &ProtocolError) -> bool {
    matches!(
        err.code(),
        "HELPER_UNAVAILABLE"
            | "HELPER_START_TIMEOUT"
            | "HELPER_CONNECT_FAILED"
            | "HELPER_CONNECT_TIMEOUT"
            | "HELPER_AUTH_FAILED"
            | "HELPER_AUTH_TIMEOUT"
            | "FAST_MODE_UNSUPPORTED"
            | "IME_PASTE_UNSUPPORTED"
            | "UHID_UNAVAILABLE"
            | "SCRCPY_CONTROL_DISABLED"
            | "SCRCPY_UNAVAILABLE"
            | "UNSUPPORTED"
            | "NOT_SUPPORTED"
            | "UNKNOWN_CMD"
    )
}

fn scrcpy_slot_key(serial: &str, is_camera: bool) -> String {
    if is_camera {
        format!("{serial}#camera")
    } else {
        serial.to_string()
    }
}

fn video_codec_from_meta_name(name: &str) -> VideoCodec {
    match name.trim().to_ascii_lowercase().as_str() {
        "h265" | "hevc" => VideoCodec::H265,
        "av1" => VideoCodec::Av1,
        _ => VideoCodec::H264,
    }
}

/// Normalize the scheme prefix of a URI to lowercase (`HTTPS://example.com` -> `https://example.com`).
pub fn normalize_uri_scheme(raw: &str) -> String {
    let trimmed = raw.trim();
    if let Some((scheme, rest)) = trimmed.split_once(':') {
        if !scheme.is_empty()
            && scheme
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
        {
            return format!("{}:{rest}", scheme.to_ascii_lowercase());
        }
    }
    trimmed.to_string()
}

/// Validate a resolved Android component name (`pkg/cls` without whitespace or error text).
pub fn is_valid_android_component(candidate: &str) -> bool {
    static COMP_RE: OnceLock<Regex> = OnceLock::new();
    let re =
        COMP_RE.get_or_init(|| crate::error::static_regex(r"^[A-Za-z0-9_.$]+/[A-Za-z0-9_.$]+$"));
    re.is_match(candidate.trim())
}

/// Detect exit-0 semantic failure messages from `am start -W` output.
pub fn detect_am_start_error(output: &str) -> Option<String> {
    for line in output.lines() {
        let trimmed = line.trim();
        let lower = trimmed.to_ascii_lowercase();
        if lower.starts_with("error:")
            || lower.starts_with("error type")
            || lower.contains("unable to resolve intent")
            || lower.contains("activity class") && lower.contains("does not exist")
            || lower.contains("permission denial")
            || lower.contains("securityexception")
        {
            return Some(trimmed.to_string());
        }
    }
    None
}

/// Resolve common multilingual app aliases (Korean/English/Japanese/Chinese) to standard Android
/// package names when caller passes a friendly app name rather than a dotted package ID.
pub fn resolve_app_alias(name: &str) -> Option<&'static str> {
    let norm = name.trim().to_ascii_lowercase();
    match norm.as_str() {
        "settings" | "설정" | "設定" | "设置" => Some("com.android.settings"),
        "chrome" | "크롬" => Some("com.android.chrome"),
        "youtube" | "유튜브" => Some("com.google.android.youtube"),
        "kakaotalk" | "카카오톡" | "카톡" => Some("com.kakao.talk"),
        "camera" | "카메라" | "カメラ" | "相机" => Some("com.android.camera2"),
        "clock" | "시계" | "時計" | "时钟" => Some("com.google.android.deskclock"),
        "calendar" | "달력" | "캘린더" | "カレンダー" => {
            Some("com.google.android.calendar")
        }
        "calculator" | "계산기" | "電卓" => Some("com.google.android.calculator"),
        "messages" | "메시지" | "문자" => Some("com.google.android.apps.messaging"),
        "phone" | "dialer" | "전화" => Some("com.google.android.dialer"),
        "gmail" | "지메일" => Some("com.google.android.gm"),
        "maps" | "구글 지도" | "지도" => Some("com.google.android.apps.maps"),
        "play store" | "플레이 스토어" => Some("com.android.vending"),
        _ => None,
    }
}

/// Normalize text for type_text readback verification: strip zero-width chars (`\u{200B}`, `\u{FEFF}`)
/// and fold `\r\n`/`\n`/`\r` into spaces.
pub fn normalize_readback_text(raw: &str) -> String {
    raw.chars()
        .filter(|&c| !matches!(c, '\u{200B}' | '\u{FEFF}'))
        .map(|c| if matches!(c, '\r' | '\n') { ' ' } else { c })
        .collect()
}

/// Check whether `readback` verifies `expected`, respecting zero-width/newline normalization and
/// optional `max_text_length` truncation reported by `AgentHelper`.
pub fn readback_matches_expected(
    readback: &str,
    expected: &str,
    max_text_length: Option<usize>,
) -> bool {
    let norm_rb = normalize_readback_text(readback);
    let norm_exp = normalize_readback_text(expected);
    if norm_exp.is_empty() {
        return true;
    }
    if norm_rb.contains(&norm_exp) {
        return true;
    }
    if let Some(limit) = max_text_length {
        if limit > 0 {
            let prefix: String = norm_exp.chars().take(limit).collect();
            if !prefix.is_empty() && norm_rb.contains(&prefix) {
                return true;
            }
        }
    }
    false
}

/// Parse a WebView CDP `/json` target list payload (HTTP body after `\r\n\r\n`) into synthetic
/// accessibility nodes for foreground WebView augmentation when AX children are missing.
pub fn parse_webview_cdp_targets_json(http_response: &str, package: &str) -> Vec<AxNode> {
    let body = http_response
        .split_once("\r\n\r\n")
        .map(|(_, b)| b)
        .unwrap_or(http_response)
        .trim();
    let Ok(Value::Array(items)) = serde_json::from_str::<Value>(body) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for (idx, item) in items.iter().enumerate() {
        let title = item
            .get("title")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim();
        let url = item.get("url").and_then(Value::as_str).unwrap_or("").trim();
        if title.is_empty() && url.is_empty() {
            continue;
        }
        out.push(AxNode {
            index: idx as i32,
            package: package.to_string(),
            class_name: "android.webkit.WebView".into(),
            role: "web_area".into(),
            text: title.to_string(),
            label: if !title.is_empty() {
                title.to_string()
            } else {
                url.to_string()
            },
            web_role: "document".into(),
            target_url: url.to_string(),
            enabled: true,
            ..Default::default()
        });
    }
    out
}

/// Extract the first inspectable WebView CDP WebSocket path (e.g. `/devtools/page/<ID>`)
/// from a `/json` target list HTTP response.
pub fn extract_webview_cdp_ws_path(http_response: &str) -> Option<String> {
    let body = http_response
        .split_once("\r\n\r\n")
        .map(|(_, b)| b)
        .unwrap_or(http_response)
        .trim();
    let Value::Array(items) = serde_json::from_str::<Value>(body).ok()? else {
        return None;
    };
    let preferred = items
        .iter()
        .find(|item| {
            matches!(
                item.get("type").and_then(Value::as_str),
                Some("page" | "webview")
            )
        })
        .or_else(|| items.first())?;
    if let Some(ws_url) = preferred
        .get("webSocketDebuggerUrl")
        .and_then(Value::as_str)
    {
        if let Some(after_scheme) = ws_url
            .strip_prefix("ws://")
            .or_else(|| ws_url.strip_prefix("wss://"))
        {
            if let Some(slash_idx) = after_scheme.find('/') {
                let path = &after_scheme[slash_idx..];
                if !path.is_empty() {
                    return Some(path.to_string());
                }
            }
        }
    }
    preferred
        .get("id")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|id| format!("/devtools/page/{id}"))
}

/// Parse a CDP `Runtime.evaluate` JSON response (or raw DOM-element JSON array) into
/// interactive [`AxNode`] entries, offsetting viewport coordinates by `webview_bounds` when given.
pub fn parse_webview_cdp_dom_eval_json(
    eval_response_json: &str,
    package: &str,
    webview_bounds: Option<AxBounds>,
) -> Vec<AxNode> {
    let Ok(root) = serde_json::from_str::<Value>(eval_response_json.trim()) else {
        return Vec::new();
    };
    let items_opt = root
        .as_array()
        .or_else(|| {
            root.get("result")
                .and_then(|r| r.get("result"))
                .and_then(|r| r.get("value"))
                .and_then(Value::as_array)
        })
        .or_else(|| {
            root.get("result")
                .and_then(|r| r.get("value"))
                .and_then(Value::as_array)
        });
    let Some(items) = items_opt else {
        return Vec::new();
    };
    let (ox, oy) = webview_bounds.map_or((0, 0), |b| (b.x, b.y));
    let mut out = Vec::with_capacity(items.len());
    for (idx, item) in items.iter().enumerate() {
        let tag = item
            .get("tag")
            .and_then(Value::as_str)
            .unwrap_or("div")
            .trim()
            .to_ascii_lowercase();
        let raw_role = item
            .get("role")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim();
        let label = item
            .get("label")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim();
        let href = item
            .get("href")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim();
        let w = item.get("width").and_then(Value::as_i64).unwrap_or(0) as i32;
        let h = item.get("height").and_then(Value::as_i64).unwrap_or(0) as i32;
        if w <= 0 || h <= 0 {
            continue;
        }
        let x = ox.saturating_add(item.get("x").and_then(Value::as_i64).unwrap_or(0) as i32);
        let y = oy.saturating_add(item.get("y").and_then(Value::as_i64).unwrap_or(0) as i32);
        let disabled = item
            .get("disabled")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let role = role_from_hint(raw_role)
            .unwrap_or(match tag.as_str() {
                "a" => "link",
                "button" => "button",
                "input" | "textarea" => "input",
                "select" => "spinner",
                _ => "button",
            })
            .to_string();
        let input_type = item
            .get("type")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        let is_password = input_type == "password"
            || (tag == "input" && crate::privacy::is_credential_context(label));
        let eff_label = if is_password {
            "[REDACTED:CREDENTIAL]".to_string()
        } else {
            let raw_lbl = if !label.is_empty() {
                label.to_string()
            } else if !href.is_empty() {
                href.to_string()
            } else {
                tag.clone()
            };
            crate::privacy::redact_text(
                &raw_lbl,
                false,
                crate::privacy::RedactionMode::Irreversible,
                None,
            )
            .0
        };
        out.push(AxNode {
            index: idx as i32,
            package: package.to_string(),
            class_name: format!("android.webkit.WebView#{tag}"),
            role,
            text: eff_label.clone(),
            label: eff_label,
            password: is_password,
            web_role: if raw_role.is_empty() {
                tag
            } else {
                raw_role.to_string()
            },
            target_url: href.to_string(),
            bounds: AxBounds::new(x, y, w, h),
            clickable: !disabled,
            enabled: !disabled,
            tappable: !disabled,
            ..Default::default()
        });
    }
    out
}

fn encode_ws_client_text_frame(payload: &[u8]) -> Vec<u8> {
    let mask = [0x37u8, 0xfa, 0x21, 0x3d];
    let mut frame = Vec::with_capacity(14 + payload.len());
    frame.push(0x81); // FIN + text opcode
    if payload.len() <= 125 {
        frame.push(0x80 | (payload.len() as u8));
    } else if payload.len() <= u16::MAX as usize {
        frame.push(0x80 | 126);
        frame.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    } else {
        frame.push(0x80 | 127);
        frame.extend_from_slice(&(payload.len() as u64).to_be_bytes());
    }
    frame.extend_from_slice(&mask);
    for (i, &b) in payload.iter().enumerate() {
        frame.push(b ^ mask[i & 3]);
    }
    frame
}

fn try_decode_ws_server_text_frame(buf: &mut Vec<u8>) -> Option<String> {
    loop {
        if buf.len() < 2 {
            return None;
        }
        let b0 = buf[0];
        let b1 = buf[1];
        let opcode = b0 & 0x0F;
        let masked = (b1 & 0x80) != 0;
        let mut idx = 2usize;
        let len: usize = match b1 & 0x7F {
            126 => {
                if buf.len() < idx + 2 {
                    return None;
                }
                let l = u16::from_be_bytes([buf[idx], buf[idx + 1]]) as usize;
                idx += 2;
                l
            }
            127 => {
                if buf.len() < idx + 8 {
                    return None;
                }
                let l = u64::from_be_bytes(buf[idx..idx + 8].try_into().ok()?) as usize;
                idx += 8;
                l
            }
            n => usize::from(n),
        };
        let mask = if masked {
            if buf.len() < idx + 4 {
                return None;
            }
            let m = [buf[idx], buf[idx + 1], buf[idx + 2], buf[idx + 3]];
            idx += 4;
            Some(m)
        } else {
            None
        };
        if len > 256 * 1024 || buf.len() < idx + len {
            return None;
        }
        let mut payload = buf[idx..idx + len].to_vec();
        buf.drain(..idx + len);
        if let Some(m) = mask {
            for (i, b) in payload.iter_mut().enumerate() {
                *b ^= m[i & 3];
            }
        }
        if opcode == 0x08 {
            return None; // close
        }
        if opcode == 0x01 || opcode == 0x00 {
            return Some(String::from_utf8_lossy(&payload).to_string());
        }
        // Skip ping/pong/binary frames and continue
    }
}

pub const MOCK_DEVICE_SERIAL: &str = "MOCK-ANDROID-0001";

const MOCK_SETTINGS_XML: &str = r#"<?xml version='1.0' encoding='UTF-8' standalone='yes'?>
<hierarchy rotation="0">
  <node index="0" text="" resource-id="" class="android.widget.FrameLayout" package="com.android.settings" content-desc="" clickable="false" enabled="true" bounds="[0,0][1080,2400]">
    <node index="0" text="Settings" resource-id="com.android.settings:id/toolbar_title" class="android.widget.TextView" package="com.android.settings" content-desc="" clickable="false" enabled="true" bounds="[48,120][400,200]" />
    <node index="1" text="Search settings" resource-id="com.android.settings:id/search_bar" class="android.widget.EditText" package="com.android.settings" content-desc="Search settings" hint="Search settings" clickable="true" enabled="true" focused="true" bounds="[48,240][1032,360]" />
    <node index="2" text="Network &amp; internet" resource-id="com.android.settings:id/network_row" class="android.widget.TextView" package="com.android.settings" content-desc="Network and internet" clickable="true" enabled="true" bounds="[48,420][800,520]" />
    <node index="3" text="Wi-Fi" resource-id="com.android.settings:id/wifi_switch" class="android.widget.Switch" package="com.android.settings" content-desc="Wi-Fi toggle" clickable="true" enabled="true" checked="true" bounds="[860,420][1020,520]" />
    <node index="4" text="Bluetooth" resource-id="com.android.settings:id/bluetooth_row" class="android.widget.TextView" package="com.android.settings" content-desc="Bluetooth" clickable="true" enabled="true" bounds="[48,580][800,680]" />
    <node index="5" text="System" resource-id="com.android.settings:id/system_row" class="android.widget.TextView" package="com.android.settings" content-desc="System" clickable="true" enabled="true" bounds="[48,740][800,840]" />
  </node>
</hierarchy>"#;

/// Returns `true` when `err` indicates `AgentHelper` exited via watchdog codes `12` (unacked
/// heartbeat stall) or `13` (repeated Binder liveness failure).
pub fn is_watchdog_exit_error(err: &ProtocolError) -> bool {
    let msg = err.to_string().to_ascii_lowercase();
    msg.contains("exit(12)")
        || msg.contains("exit(13)")
        || msg.contains("exit status: 12")
        || msg.contains("exit status: 13")
        || msg.contains("code: 12")
        || msg.contains("code: 13")
        || msg.contains("code: some(12)")
        || msg.contains("code: some(13)")
}

/// Returns `true` when a helper protocol error should count toward tripping [`HelperCircuitBreaker`].
pub fn is_helper_trippable_error(err: &ProtocolError) -> bool {
    is_watchdog_exit_error(err)
        || matches!(
            err.code(),
            "HELPER_START_FAILED"
                | "HELPER_START_TIMEOUT"
                | "HELPER_TIMEOUT"
                | "AX_TIMEOUT"
                | "AX_IDLE_TIMEOUT"
                | "HELPER_EOF"
                | "IO_ERROR"
                | "ADB_TIMEOUT"
        )
}

/// The helper socket closed or broke during a request. The helper client has already discarded
/// that session, and another request may have opened the next one.
fn is_dropped_session(err: &ProtocolError) -> bool {
    matches!(err.code(), "HELPER_EOF" | "IO_ERROR")
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BreakerState {
    Closed,
    Open {
        opened_at: Instant,
        cooldown: Duration,
    },
    HalfOpen,
}

/// Host-side circuit breaker with exponential backoff + half-open recovery for `HelperDexClient`
/// across watchdog exits (`12`/`13`) and repeated `AX_TIMEOUT` / startup failures.
#[derive(Debug, Clone)]
pub struct HelperCircuitBreaker {
    state: BreakerState,
    consecutive_failures: u32,
    total_trips: u64,
    base_cooldown: Duration,
    max_cooldown: Duration,
    last_error_code: Option<String>,
    last_trip_reason: Option<String>,
}

impl Default for HelperCircuitBreaker {
    fn default() -> Self {
        Self::new(Duration::from_secs(2), Duration::from_secs(60))
    }
}

impl HelperCircuitBreaker {
    pub fn new(base_cooldown: Duration, max_cooldown: Duration) -> Self {
        Self {
            state: BreakerState::Closed,
            consecutive_failures: 0,
            total_trips: 0,
            base_cooldown: base_cooldown.max(Duration::from_millis(5)),
            max_cooldown: max_cooldown.max(base_cooldown),
            last_error_code: None,
            last_trip_reason: None,
        }
    }

    pub fn allow_attempt(&mut self) -> bool {
        match self.state {
            BreakerState::Closed | BreakerState::HalfOpen => true,
            BreakerState::Open {
                opened_at,
                cooldown,
            } => {
                if opened_at.elapsed() >= cooldown {
                    self.state = BreakerState::HalfOpen;
                    true
                } else {
                    false
                }
            }
        }
    }

    pub fn record_success(&mut self) {
        self.consecutive_failures = 0;
        self.state = BreakerState::Closed;
    }

    pub fn record_failure(&mut self, code: &str, watchdog_exit: bool, reason: &str) {
        self.consecutive_failures = self.consecutive_failures.saturating_add(1);
        self.last_error_code = Some(code.to_string());
        self.last_trip_reason = Some(reason.to_string());
        let was_half_open = matches!(self.state, BreakerState::HalfOpen);
        if watchdog_exit || was_half_open || self.consecutive_failures >= 2 {
            let exp_shift = self.consecutive_failures.saturating_sub(1).min(6);
            let mult = 1u32 << exp_shift;
            let cooldown = self
                .base_cooldown
                .saturating_mul(mult)
                .min(self.max_cooldown);
            self.state = BreakerState::Open {
                opened_at: Instant::now(),
                cooldown,
            };
            self.total_trips = self.total_trips.saturating_add(1);
        }
    }

    pub fn is_open(&self) -> bool {
        matches!(self.state, BreakerState::Open { .. })
    }

    pub fn state_label(&self) -> &'static str {
        match self.state {
            BreakerState::Closed => "closed",
            BreakerState::Open { .. } => "open",
            BreakerState::HalfOpen => "half_open",
        }
    }

    pub fn total_trips(&self) -> u64 {
        self.total_trips
    }

    pub fn consecutive_failures(&self) -> u32 {
        self.consecutive_failures
    }

    pub fn snapshot(&self) -> Value {
        let remaining_ms = match self.state {
            BreakerState::Open {
                opened_at,
                cooldown,
            } => cooldown.saturating_sub(opened_at.elapsed()).as_millis() as u64,
            _ => 0,
        };
        json!({
            "state": self.state_label(),
            "consecutive_failures": self.consecutive_failures,
            "total_trips": self.total_trips,
            "remaining_cooldown_ms": remaining_ms,
            "last_error_code": self.last_error_code,
            "last_trip_reason": self.last_trip_reason,
        })
    }
}

#[derive(Debug, Clone, Default)]
struct AdbdPidTracker {
    current_pid: Option<String>,
    previous_pid: Option<String>,
    transitions: u64,
    history: Vec<String>,
}

impl AdbdPidTracker {
    fn observe(&mut self, pid: Option<String>) -> Value {
        let mut restarted = false;
        if let Some(ref new_pid) = pid {
            if let Some(ref cur) = self.current_pid {
                if cur != new_pid {
                    self.previous_pid = Some(cur.clone());
                    self.current_pid = Some(new_pid.clone());
                    self.transitions = self.transitions.saturating_add(1);
                    restarted = true;
                    if self.history.len() >= 16 {
                        self.history.remove(0);
                    }
                    self.history.push(new_pid.clone());
                }
            } else {
                self.current_pid = Some(new_pid.clone());
                self.history.push(new_pid.clone());
            }
        }
        json!({
            "current_pid": self.current_pid,
            "previous_pid": self.previous_pid,
            "restarted": restarted,
            "transitions": self.transitions,
            "history": self.history,
        })
    }
}

/// Zero-PNG RGB24 fast-capture payload returned by [`AndroidBackend::capture_screen_fast`]
/// when a live video stream (`scrcpy` or Helper DEX Channel B) already has a decoded frame.
#[derive(Debug, Clone)]
pub struct FastRgbCapture {
    pub rgb24: Vec<u8>,
    pub width: u32,
    pub height: u32,
    pub capture_format: String,
    pub flag_secure: bool,
    pub capture_blocked: bool,
}

#[async_trait]
pub trait AndroidBackend: Send + Sync {
    fn backend_name(&self) -> &'static str;
    fn is_mock(&self) -> bool {
        false
    }
    fn adb_client(&self) -> Option<&AdbClient> {
        None
    }

    async fn list_devices(&self) -> CoreResult<Vec<AdbDevice>>;
    async fn list_mdns_services(&self) -> CoreResult<Vec<MdnsService>>;
    async fn resolve_serial(&self, explicit: Option<&str>) -> CoreResult<String>;
    async fn get_geometry(
        &self,
        serial: Option<&str>,
        display_id: Option<u32>,
    ) -> CoreResult<ScreenGeometry>;
    /// Geometry that was actually reported by the display, without cosmetic defaults.
    async fn get_verified_geometry(
        &self,
        serial: Option<&str>,
        display_id: Option<u32>,
    ) -> CoreResult<ScreenGeometry> {
        self.get_geometry(serial, display_id).await
    }
    async fn get_foreground_state(&self, serial: Option<&str>) -> CoreResult<ForegroundState>;
    async fn get_flag_secure_state(&self, serial: Option<&str>) -> CoreResult<FlagSecureState>;
    async fn get_status(&self, serial: Option<&str>) -> CoreResult<DeviceStatus>;
    async fn list_apps(
        &self,
        serial: Option<&str>,
        query: Option<&str>,
        include_system: bool,
    ) -> CoreResult<Vec<AppInfo>>;
    async fn capture_screen(
        &self,
        serial: Option<&str>,
        prefer_raw: bool,
        display_id: Option<u32>,
        timeout: Option<Duration>,
    ) -> CoreResult<ScreenCapture>;
    /// A current display capture, not the last cached video frame. Nothing is returned to the agent.
    async fn capture_approval_screen(
        &self,
        serial: Option<&str>,
        display_id: Option<u32>,
    ) -> CoreResult<ScreenCapture> {
        self.capture_screen(serial, true, display_id, Some(Duration::from_secs(5))).await
    }

    async fn capture_screen_with_options(
        &self,
        serial: Option<&str>,
        prefer_raw: bool,
        display_id: Option<u32>,
        timeout: Option<Duration>,
        scrcpy_opts: Option<&ScrcpyStreamOptions>,
    ) -> CoreResult<ScreenCapture> {
        let _ = scrcpy_opts;
        self.capture_screen(serial, prefer_raw, display_id, timeout)
            .await
    }
    /// Optional zero-PNG fast RGB24 capture for `screenshot --fast`: always checks live
    /// `FLAG_SECURE`, skips redundant `wm`/`dumpsys activity` queries, and reads decoded RGB24
    /// directly from a live `scrcpy` / Helper DEX Channel B video stream when available.
    async fn capture_screen_fast(
        &self,
        _serial: Option<&str>,
        _timeout: Option<Duration>,
    ) -> CoreResult<Option<FastRgbCapture>> {
        Ok(None)
    }
    async fn list_cameras(&self, _serial: Option<&str>) -> CoreResult<Vec<CameraInfo>> {
        Ok(Vec::new())
    }
    async fn release_all_inputs(&self, _serial: Option<&str>) -> CoreResult<()> {
        Ok(())
    }
    async fn dump_ax_tree(
        &self,
        serial: Option<&str>,
        interactive_only: bool,
        include_empty: bool,
        display_id: Option<u32>,
        timeout: Option<Duration>,
    ) -> CoreResult<(AxDumpResult, Vec<String>)>;
    async fn pull_file(
        &self,
        remote_path: &str,
        local_path: &Path,
        serial: Option<&str>,
        overwrite: bool,
    ) -> CoreResult<PullResult>;
    async fn push_file(
        &self,
        local_path: &Path,
        remote_path: &str,
        serial: Option<&str>,
    ) -> CoreResult<Value>;

    // Control primitives (called ONLY after ControlPolicy gate in AndroidClient)
    #[allow(clippy::too_many_arguments)]
    async fn tap(
        &self,
        x: i32,
        y: i32,
        serial: Option<&str>,
        double_tap: bool,
        hold_s: f64,
        display_id: Option<u32>,
    ) -> CoreResult<Value>;
    #[allow(clippy::too_many_arguments)]
    async fn swipe(
        &self,
        x1: i32,
        y1: i32,
        x2: i32,
        y2: i32,
        serial: Option<&str>,
        duration_s: f64,
        display_id: Option<u32>,
    ) -> CoreResult<Value>;
    #[allow(clippy::too_many_arguments)]
    async fn smooth_drag(
        &self,
        x1: i32,
        y1: i32,
        x2: i32,
        y2: i32,
        steps: usize,
        duration_s: f64,
        hold_before_up_ms: u32,
        display_id: Option<u32>,
        serial: Option<&str>,
    ) -> CoreResult<Value> {
        let _ = (steps, hold_before_up_ms);
        self.swipe(x1, y1, x2, y2, serial, duration_s, display_id)
            .await
    }
    #[allow(clippy::too_many_arguments)]
    async fn pinch(
        &self,
        cx: i32,
        cy: i32,
        scale: f64,
        rotate_deg: f64,
        steps: usize,
        duration_s: f64,
        display_id: Option<u32>,
        serial: Option<&str>,
    ) -> CoreResult<Value>;
    async fn set_progress(
        &self,
        coords: Option<(i32, i32)>,
        value: f32,
        display_id: Option<u32>,
        serial: Option<&str>,
    ) -> CoreResult<Value>;
    async fn inject_touch_plan(&self, plan: &TouchPlan, serial: Option<&str>) -> CoreResult<Value>;
    async fn send_input_fast_events(
        &self,
        events: &[InputFastEvent],
        serial: Option<&str>,
    ) -> CoreResult<()> {
        let _ = (events, serial);
        Err(CoreError::coded(
            "INPUT_FAST_UNSUPPORTED",
            "InputFast binary channel is not supported by this backend.",
        ))
    }
    async fn probe_helper_capabilities(&self, _serial: Option<&str>) -> Option<Value> {
        None
    }

    async fn uhid_key(
        &self,
        stroke: &KeyStroke,
        count: u32,
        hold_s: f64,
        display_id: Option<u32>,
        serial: Option<&str>,
    ) -> CoreResult<Value>;
    #[allow(clippy::too_many_arguments)]
    async fn uhid_mouse(
        &self,
        buttons: u8,
        dx: i8,
        dy: i8,
        wheel: i8,
        pan: i8,
        display_id: Option<u32>,
        serial: Option<&str>,
    ) -> CoreResult<Value>;
    async fn audio_listen(
        &self,
        duration_ms: u64,
        sample_rate: u32,
        channels: u16,
        serial: Option<&str>,
    ) -> CoreResult<(Vec<u8>, AudioFormat, u32)>;
    async fn audio_listen_with_source(
        &self,
        duration_ms: u64,
        sample_rate: u32,
        channels: u16,
        _source: Option<&str>,
        serial: Option<&str>,
    ) -> CoreResult<(Vec<u8>, AudioFormat, u32)> {
        self.audio_listen(duration_ms, sample_rate, channels, serial)
            .await
    }
    async fn capture_audio_with_source(
        &self,
        duration_ms: u64,
        source: Option<&str>,
        serial: Option<&str>,
    ) -> CoreResult<CapturedAudio> {
        let (pcm, format, api_level) = self
            .audio_listen_with_source(
                duration_ms,
                AUDIO_SAMPLE_RATE,
                AUDIO_CHANNELS,
                source,
                serial,
            )
            .await?;
        Ok(CapturedAudio {
            pcm,
            format,
            api_level,
        })
    }
    async fn vdisplay_op(
        &self,
        action: &str,
        display_id: Option<u32>,
        width: u32,
        height: u32,
        dpi: u32,
        serial: Option<&str>,
    ) -> CoreResult<Value>;
    async fn press_key(
        &self,
        stroke: &KeyStroke,
        serial: Option<&str>,
        count: u32,
        hold_s: f64,
        display_id: Option<u32>,
    ) -> CoreResult<Value>;
    async fn press_button(
        &self,
        button: &str,
        serial: Option<&str>,
        hold_s: f64,
        display_id: Option<u32>,
    ) -> CoreResult<Value>;
    async fn rotate_screen(&self, direction: &str, serial: Option<&str>) -> CoreResult<Value>;
    async fn type_text(
        &self,
        text: &str,
        serial: Option<&str>,
        type_method: &str,
        clear: bool,
        submit: bool,
        verify: bool,
    ) -> CoreResult<Value>;
    async fn type_text_with_options(
        &self,
        text: &str,
        submit: bool,
        method: &str,
        _display_id: Option<u32>,
        _no_clipboard_no_argv: bool,
        serial: Option<&str>,
    ) -> CoreResult<Value> {
        self.type_text(text, serial, method, false, submit, true)
            .await
    }
    #[allow(clippy::too_many_arguments)]
    async fn launch_app(
        &self,
        package: Option<&str>,
        component: Option<&str>,
        uri: Option<&str>,
        kill_existing: bool,
        clear_task: bool,
        display_id: Option<u32>,
        serial: Option<&str>,
    ) -> CoreResult<Value>;
    async fn is_keyboard_shown(&self, _serial: Option<&str>) -> CoreResult<bool> {
        Ok(false)
    }
    async fn arm_post_action_frame_barrier(&self, _serial: Option<&str>) {}
    async fn collapse_statusbar(&self, _serial: Option<&str>) -> CoreResult<()> {
        Ok(())
    }
    async fn open_notifications(&self, _serial: Option<&str>) -> CoreResult<Value> {
        Ok(json!({ "action": "open_notifications", "opened": true }))
    }
    async fn check_binder_ready(&self, _serial: Option<&str>) -> CoreResult<bool> {
        Ok(true)
    }
    async fn send_keep_awake_heartbeat(&self, _serial: Option<&str>) -> CoreResult<bool> {
        Ok(false)
    }
    async fn terminate_app(&self, package: &str, serial: Option<&str>) -> CoreResult<Value>;
    async fn get_dnd(&self, serial: Option<&str>) -> CoreResult<Value>;
    async fn set_dnd(&self, mode: &str, serial: Option<&str>) -> CoreResult<Value>;
    async fn get_setting(
        &self,
        namespace: &str,
        key: &str,
        serial: Option<&str>,
    ) -> CoreResult<Option<String>>;
    async fn put_setting(
        &self,
        namespace: &str,
        key: &str,
        value: &str,
        serial: Option<&str>,
    ) -> CoreResult<()>;
    async fn put_setting_verified(
        &self,
        namespace: &str,
        key: &str,
        value: &str,
        serial: Option<&str>,
    ) -> CoreResult<bool> {
        self.put_setting(namespace, key, value, serial).await?;
        let rb = self
            .get_setting(namespace, key, serial)
            .await
            .ok()
            .flatten();
        if rb.as_deref().map(str::trim) == Some(value.trim()) {
            return Ok(true);
        }
        self.put_setting(namespace, key, value, serial).await?;
        let rb2 = self
            .get_setting(namespace, key, serial)
            .await
            .ok()
            .flatten();
        Ok(rb2.as_deref().map(str::trim) == Some(value.trim()))
    }
    async fn set_display_power(
        &self,
        power_on: bool,
        display_id: Option<u32>,
        serial: Option<&str>,
    ) -> CoreResult<Value>;
    async fn helper_diagnostics(&self, _serial: Option<&str>) -> Value {
        json!({})
    }
    async fn query_content_provider(
        &self,
        _uri: &str,
        _projection: &[String],
        _where_clause: Option<&str>,
        _serial: Option<&str>,
    ) -> CoreResult<Vec<String>> {
        Ok(Vec::new())
    }
    async fn inspect_device_file(
        &self,
        _path: &str,
        _need_body: bool,
        _serial: Option<&str>,
    ) -> CoreResult<Option<DeviceFileProbe>> {
        Ok(None)
    }
    async fn query_notifications(
        &self,
        _serial: Option<&str>,
    ) -> CoreResult<Vec<NotificationEntry>> {
        Ok(Vec::new())
    }
    async fn delete_setting(
        &self,
        namespace: &str,
        key: &str,
        serial: Option<&str>,
    ) -> CoreResult<()>;
    async fn doctor_device(&self, serial: Option<&str>) -> CoreResult<Value>;
    async fn video_mpa_channel(
        &self,
        _serial: Option<&str>,
        _codec: VideoCodec,
    ) -> Option<Arc<agent_android_protocol::mpa_pipe::MpaChannel>> {
        None
    }
    fn capabilities(&self) -> Value;
    async fn close(&self);
    /// Told once which runtime directory holds the lists of fields to mask in AX dumps.
    fn bind_runtime_dir(&self, _runtime_dir: &Path) {}
    /// Withhold, in device text that is not a screen (log lines, notifications), what may repeat
    /// a filled secret. Returns whether a secret is known that such text could repeat.
    fn withhold_secrets(&self, _texts: Vec<&mut String>) -> CoreResult<bool> {
        Ok(false)
    }
}

type RotationSnapshots = AsyncMutex<HashMap<String, (Option<String>, Option<String>)>>;

#[derive(Debug, Clone)]
pub struct CapturedAudio {
    pub pcm: Vec<u8>,
    pub format: AudioFormat,
    pub api_level: u32,
}

type ScrcpyStreamConfigKey = (
    VideoCodec,
    HardwareDecoderPreference,
    Option<CameraStreamOptions>,
);

/// Live Android backend using `AdbClient` + embedded MIT `HelperDexClient` + live `scrcpy`.
pub struct AdbBackend {
    pub adb: AdbClient,
    runtime_dir: PathBuf,
    enable_helper_dex: bool,
    allow_control: bool,
    direct_mode: bool,
    helpers: AsyncMutex<HashMap<String, HelperDexClient>>,
    helper_breakers: Mutex<HashMap<String, HelperCircuitBreaker>>,
    helper_timings_cache: Mutex<HashMap<String, HelperStartupTimings>>,
    adbd_pids: Mutex<HashMap<String, AdbdPidTracker>>,
    scrcpy_streams: Mutex<HashMap<String, Arc<ScrcpyStreamClient>>>,
    scrcpy_stream_configs: Mutex<HashMap<String, ScrcpyStreamConfigKey>>,
    scrcpy_attached: Mutex<HashSet<String>>,
    scrcpy_failed: Mutex<HashMap<String, (Instant, Duration)>>,
    scrcpy_frame_barriers: Mutex<HashMap<String, u64>>,
    scrcpy_start_locks: Mutex<HashMap<String, Arc<AsyncMutex<()>>>>,
    helper_videos: AsyncMutex<HashMap<String, Arc<HelperVideoClient>>>,
    helper_video_failed: Mutex<HashMap<String, Instant>>,
    helper_video_barriers: Mutex<HashMap<String, u64>>,
    helper_video_start_locks: Mutex<HashMap<String, Arc<AsyncMutex<()>>>>,
    input_fast_clients: AsyncMutex<HashMap<String, InputFastClient>>,
    helper_fast_clients: AsyncMutex<HashMap<String, FastSlot>>,
    helper_fast_unsupported: Mutex<HashSet<String>>,
    uhid_created: Mutex<HashSet<(String, u32)>>,
    helper_capabilities_cache: Mutex<HashMap<String, Value>>,
    window_windows_silent: Mutex<HashSet<String>>,
    rotation_snapshots: RotationSnapshots,
    typed_secrets: TypedSecrets,
    dump_gate: AsyncMutex<()>,
}

impl AdbBackend {
    pub fn new(adb: AdbClient, runtime_dir: PathBuf, enable_helper_dex: bool) -> Self {
        Self::new_with_control(adb, runtime_dir, enable_helper_dex, false)
    }

    pub fn new_with_control(
        adb: AdbClient,
        runtime_dir: PathBuf,
        enable_helper_dex: bool,
        allow_control: bool,
    ) -> Self {
        Self {
            adb,
            runtime_dir,
            enable_helper_dex,
            allow_control,
            direct_mode: false,
            helpers: AsyncMutex::new(HashMap::new()),
            helper_breakers: Mutex::new(HashMap::new()),
            helper_timings_cache: Mutex::new(HashMap::new()),
            adbd_pids: Mutex::new(HashMap::new()),
            scrcpy_streams: Mutex::new(HashMap::new()),
            scrcpy_stream_configs: Mutex::new(HashMap::new()),
            scrcpy_attached: Mutex::new(HashSet::new()),
            scrcpy_failed: Mutex::new(HashMap::new()),
            scrcpy_frame_barriers: Mutex::new(HashMap::new()),
            scrcpy_start_locks: Mutex::new(HashMap::new()),
            helper_videos: AsyncMutex::new(HashMap::new()),
            helper_video_failed: Mutex::new(HashMap::new()),
            helper_video_barriers: Mutex::new(HashMap::new()),
            helper_video_start_locks: Mutex::new(HashMap::new()),
            input_fast_clients: AsyncMutex::new(HashMap::new()),
            helper_fast_clients: AsyncMutex::new(HashMap::new()),
            helper_fast_unsupported: Mutex::new(HashSet::new()),
            uhid_created: Mutex::new(HashSet::new()),
            helper_capabilities_cache: Mutex::new(HashMap::new()),
            window_windows_silent: Mutex::new(HashSet::new()),
            rotation_snapshots: AsyncMutex::new(HashMap::new()),
            typed_secrets: TypedSecrets::default(),
            dump_gate: AsyncMutex::new(()),
        }
    }

    pub fn new_with_options(
        adb: AdbClient,
        runtime_dir: PathBuf,
        enable_helper_dex: bool,
        allow_control: bool,
        direct_adb: bool,
    ) -> Self {
        let adb = if direct_adb {
            adb.with_direct_mode(true)
        } else {
            adb
        };
        let mut me = Self::new_with_control(adb, runtime_dir, enable_helper_dex, allow_control);
        me.direct_mode = direct_adb;
        me
    }

    pub fn with_direct_mode(mut self, enabled: bool) -> Self {
        self.adb = self.adb.with_direct_mode(enabled);
        self.direct_mode = enabled;
        self
    }

    /// Attach an already-connected `ScrcpyStreamClient` for `serial` (also enables offline
    /// loopback tests without a physical Android device or `scrcpy-server.jar`).
    pub fn attach_scrcpy_stream(&self, serial: impl Into<String>, client: Arc<ScrcpyStreamClient>) {
        let key = serial.into();
        let codec = video_codec_from_meta_name(&client.meta().codec);
        self.scrcpy_failed
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&key);
        self.scrcpy_frame_barriers
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&key);
        self.scrcpy_attached
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(key.clone());
        self.scrcpy_stream_configs
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(key.clone(), (codec, HardwareDecoderPreference::Auto, None));
        self.scrcpy_streams
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(key, client);
    }

    /// Attach an already-connected `HelperVideoClient` (Channel B) for `serial`.
    pub async fn attach_helper_video_stream(
        &self,
        serial: impl Into<String>,
        client: Arc<HelperVideoClient>,
    ) {
        let key = serial.into();
        self.helper_video_failed
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&key);
        self.helper_video_barriers
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&key);
        let displaced = { self.helper_videos.lock().await.insert(key, client) };
        if let Some(old) = displaced {
            old.close().await;
        }
    }

    /// Send 30B binary `InputFast` events to the default target device.
    pub async fn send_input_fast_events(&self, events: &[InputFastEvent]) -> CoreResult<()> {
        <Self as AndroidBackend>::send_input_fast_events(self, events, None).await
    }

    fn cache_helper_ping_capabilities(&self, serial: &str, ping_val: &Value) {
        let api = ping_val.get("api").and_then(Value::as_u64).unwrap_or(0);
        let uhid_available = ping_val.get("uhid_available").and_then(Value::as_bool);
        let audio_capture_supported = ping_val
            .get("audio_capture_supported")
            .and_then(Value::as_bool)
            .map(|b| b && (api == 0 || api >= 30))
            .or_else(|| (api > 0).then_some(api >= 30));
        let video_channel_supported = ping_val
            .get("video_channel_supported")
            .and_then(Value::as_bool);
        let entry = json!({
            "api": if api > 0 { json!(api) } else { Value::Null },
            "uhid_available": uhid_available,
            "audio_capture_supported": audio_capture_supported,
            "video_channel_supported": video_channel_supported,
        });
        self.helper_capabilities_cache
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(serial.to_string(), entry);
    }

    /// Ensure a live helper Channel B `HelperVideoClient` (`localabstract:<sock>_video`) is
    /// running for `serial` when helper DEX v4 reports `video_channel_supported` and no external
    /// `scrcpy-server.jar` stream is active.
    pub async fn ensure_helper_video_stream(&self, serial: &str) -> Option<Arc<HelperVideoClient>> {
        let start_lock = {
            let mut locks = self
                .helper_video_start_locks
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            Arc::clone(
                locks
                    .entry(serial.to_string())
                    .or_insert_with(|| Arc::new(AsyncMutex::new(()))),
            )
        };
        let _serial_guard = start_lock.lock().await;

        let existing = { self.helper_videos.lock().await.get(serial).cloned() };
        if let Some(existing) = existing {
            if existing.stats().running {
                return Some(existing);
            }
            let removed = { self.helper_videos.lock().await.remove(serial) };
            self.helper_video_barriers
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(serial);
            if let Some(dead) = removed {
                dead.close().await;
            }
        }
        {
            let mut failed = self
                .helper_video_failed
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if let Some(&failed_at) = failed.get(serial) {
                if failed_at.elapsed() < SCRCPY_RETRY_COOLDOWN {
                    return None;
                }
                failed.remove(serial);
            }
        }
        let helper = self.helper_for(serial).await?;
        if let Ok(ping_val) = helper.ping(Duration::from_secs(3)).await {
            self.record_helper_success(serial, &helper);
            self.cache_helper_ping_capabilities(serial, &ping_val);
            if ping_val
                .get("video_channel_supported")
                .and_then(Value::as_bool)
                == Some(false)
            {
                self.helper_video_failed
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .insert(serial.to_string(), Instant::now());
                return None;
            }
        }
        let Ok(start_resp) = helper
            .video_stream_start(
                1280,
                4_000_000,
                30,
                None,
                "baseline",
                Duration::from_secs(6),
            )
            .await
        else {
            self.helper_video_failed
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .insert(serial.to_string(), Instant::now());
            return None;
        };
        let sock_name = start_resp
            .get("socket")
            .and_then(Value::as_str)
            .map(ToString::to_string)
            .or_else(|| helper.active_socket_name().map(|s| format!("{s}_video")));
        let secret = helper.active_secret_bytes();
        let (Some(sock_name), Some(secret)) = (sock_name, secret) else {
            let _ = helper.video_stream_stop(Duration::from_secs(2)).await;
            self.helper_video_failed
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .insert(serial.to_string(), Instant::now());
            return None;
        };
        let service = if sock_name.starts_with("localabstract:") {
            sock_name
        } else {
            format!("localabstract:{sock_name}")
        };
        let Ok(stream) = self
            .adb
            .open_service_stream(serial, &service, Duration::from_secs(5))
            .await
        else {
            let _ = helper.video_stream_stop(Duration::from_secs(2)).await;
            self.helper_video_failed
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .insert(serial.to_string(), Instant::now());
            return None;
        };
        match HelperVideoClient::from_stream(stream, &secret, Duration::from_secs(5)).await {
            Ok(client) => {
                let arc = Arc::new(client.with_control(helper));
                self.helper_video_barriers
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .remove(serial);
                let displaced = {
                    self.helper_videos
                        .lock()
                        .await
                        .insert(serial.to_string(), Arc::clone(&arc))
                };
                if let Some(old) = displaced {
                    old.close().await;
                }
                Some(arc)
            }
            Err(_) => {
                let _ = helper.video_stream_stop(Duration::from_secs(2)).await;
                self.helper_video_failed
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .insert(serial.to_string(), Instant::now());
                None
            }
        }
    }

    fn scrcpy_cache_dir(&self) -> PathBuf {
        self.runtime_dir.join("cache")
    }

    async fn resolve_scrcpy_jar(&self) -> Option<PathBuf> {
        if let Some(jar) = find_scrcpy_server_jar() {
            return Some(jar);
        }
        resolve_cached_scrcpy_jar_in_dir(&self.scrcpy_cache_dir(), SCRCPY_SERVER_SHA256, false)
            .await
            .ok()
            .map(|status| status.path)
    }

    /// Ensure a live `ScrcpyStreamClient` is running for `serial` when `scrcpy-server.jar`
    /// is available (host or verified runtime cache) and `AGENT_ANDROID_DISABLE_SCRCPY` is not set.
    /// Runs even without `ffmpeg` via `proto-v3`'s pure-Rust `BuiltInVideoDecoder`.
    pub async fn ensure_scrcpy_stream(&self, serial: &str) -> Option<Arc<ScrcpyStreamClient>> {
        self.ensure_scrcpy_stream_with_options(serial, None).await
    }

    /// Ensure a live `ScrcpyStreamClient` honoring explicit [`ScrcpyStreamOptions`] (e.g.
    /// H.265/AV1 `video_codec`, `decoder_preference`, or `camera` mirroring).
    pub async fn ensure_scrcpy_stream_with_options(
        &self,
        serial: &str,
        requested_opts: Option<&ScrcpyStreamOptions>,
    ) -> Option<Arc<ScrcpyStreamClient>> {
        let is_camera = requested_opts.is_some_and(|o| {
            o.camera
                .as_ref()
                .is_some_and(|c| c.facing.is_some() || c.camera_id.is_some())
        });
        let slot_key = scrcpy_slot_key(serial, is_camera);
        let start_lock = {
            let mut locks = self
                .scrcpy_start_locks
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            Arc::clone(
                locks
                    .entry(slot_key.clone())
                    .or_insert_with(|| Arc::new(AsyncMutex::new(()))),
            )
        };
        let _serial_guard = start_lock.lock().await;

        let want_key =
            requested_opts.map(|o| (o.effective_codec(), o.decoder_preference, o.camera.clone()));
        let existing_candidate = {
            let mut streams = self
                .scrcpy_streams
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let mut configs = self
                .scrcpy_stream_configs
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if let Some(existing) = streams.get(&slot_key).cloned() {
                let matches = match (&want_key, configs.get(&slot_key)) {
                    (None, Some((_, _, cam))) => cam.is_none() != is_camera,
                    (None, None) => !is_camera,
                    (Some(want), Some(cur)) => cur == want,
                    (Some(_), None) => false,
                };
                if matches {
                    (Some(existing), None)
                } else {
                    configs.remove(&slot_key);
                    self.scrcpy_frame_barriers
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .remove(&slot_key);
                    (None, streams.remove(&slot_key))
                }
            } else {
                (None, None)
            }
        };
        let (matched_stream, mut stale_stream) = existing_candidate;
        let mut dead_without_frames = false;
        if let Some(existing) = matched_stream {
            let is_attached = self
                .scrcpy_attached
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .contains(&slot_key);
            let stream_closed = existing.nalu_metrics().closed;
            let st = if !is_attached {
                Some(existing.stats().await)
            } else {
                None
            };
            let is_dead = !is_attached
                && (stream_closed
                    || st.as_ref().is_some_and(|s| {
                        s.frames_decoded > 0 && !s.ffmpeg_active && !s.builtin_decoder_active
                    }));
            if !is_dead {
                return Some(existing);
            }
            dead_without_frames = st.as_ref().is_some_and(|s| s.frames_decoded == 0);
            let removed = {
                let mut streams = self
                    .scrcpy_streams
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                let mut configs = self
                    .scrcpy_stream_configs
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                configs.remove(&slot_key);
                self.scrcpy_frame_barriers
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .remove(&slot_key);
                streams.remove(&slot_key)
            };
            stale_stream = removed.or(Some(existing));
        }
        if let Some(old) = stale_stream
            && let Ok(owned) = Arc::try_unwrap(old)
        {
            owned.close().await;
        }
        if dead_without_frames && want_key.is_none() {
            // The server exited immediately after handshake without decoding a single frame
            // (e.g. OEM MediaCodec configure SIGSEGV). Apply a long cooldown instead of
            // relaunching and crashing the OEM encoder on every capture call.
            self.scrcpy_failed
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .insert(slot_key, (Instant::now(), SCRCPY_CRASH_COOLDOWN));
            return None;
        }
        if scrcpy_disabled_by_env() {
            return None;
        }
        if want_key.is_none() {
            let mut failed = self.scrcpy_failed.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(&(failed_at, cooldown)) = failed.get(&slot_key) {
                if failed_at.elapsed() < cooldown {
                    return None;
                }
                failed.remove(&slot_key);
            }
        }
        let jar = self.resolve_scrcpy_jar().await?;
        let ffmpeg = find_ffmpeg_bin();
        let mut opts = requested_opts.cloned().unwrap_or_default();
        opts.control = self.allow_control;
        opts.power_on = false;
        opts.clipboard_autosync = false;
        let eff_codec = opts.effective_codec();
        opts.codec = eff_codec;
        opts.video_codec = eff_codec.as_scrcpy_arg().to_string();
        let active_key = (eff_codec, opts.decoder_preference, opts.camera.clone());
        match ScrcpyStreamClient::start(self.adb.clone(), serial, &jar, ffmpeg, opts).await {
            Ok(client) => {
                let arc = Arc::new(client);
                let displaced = {
                    let mut streams = self
                        .scrcpy_streams
                        .lock()
                        .unwrap_or_else(|e| e.into_inner());
                    let mut configs = self
                        .scrcpy_stream_configs
                        .lock()
                        .unwrap_or_else(|e| e.into_inner());
                    self.scrcpy_frame_barriers
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .remove(&slot_key);
                    configs.insert(slot_key.clone(), active_key);
                    streams.insert(slot_key, Arc::clone(&arc))
                };
                if let Some(old) = displaced
                    && let Ok(owned) = Arc::try_unwrap(old)
                {
                    owned.close().await;
                }
                Some(arc)
            }
            Err(_) => {
                self.scrcpy_failed
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .insert(slot_key, (Instant::now(), SCRCPY_RETRY_COOLDOWN));
                None
            }
        }
    }

    /// Evict a dead `scrcpy` stream from the active map and optionally place `slot_key` into
    /// retry cooldown so subsequent captures immediately use Helper Channel B without thrashing.
    fn evict_dead_scrcpy_stream(&self, slot_key: &str, record_cooldown: bool) {
        let mut streams = self
            .scrcpy_streams
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let mut configs = self
            .scrcpy_stream_configs
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        configs.remove(slot_key);
        self.scrcpy_frame_barriers
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(slot_key);
        streams.remove(slot_key);
        drop(configs);
        drop(streams);
        if record_cooldown {
            self.scrcpy_failed
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .insert(
                    slot_key.to_string(),
                    (Instant::now(), SCRCPY_CRASH_COOLDOWN),
                );
        }
    }

    /// Close all active `scrcpy` streams, helper DEX sessions, and restore rotation snapshots.
    pub async fn sleep_session(&self) {
        self.close().await;
    }

    async fn helper_for(&self, serial: &str) -> Option<HelperDexClient> {
        if !self.enable_helper_dex {
            return None;
        }
        {
            let mut breakers = self
                .helper_breakers
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let cb = breakers.entry(serial.to_string()).or_default();
            if !cb.allow_attempt() {
                return None;
            }
        }
        Some(self.helper_client(serial).await)
    }

    async fn send_input_fast_batch(
        &self,
        target: &str,
        events: &[InputFastEvent],
    ) -> CoreResult<()> {
        // Always drop `input_fast_clients` lock BEFORE any `.await` to prevent AB-BA deadlocks
        // with `teardown_helper_session` / `helper_for`, and never auto-replay after `send_batch`
        // wrote events onto the wire.
        let cached = { self.input_fast_clients.lock().await.remove(target) };
        if let Some(mut client) = cached {
            match client.send_batch(events, Duration::from_secs(4)).await {
                Ok(()) => {
                    let displaced = {
                        self.input_fast_clients
                            .lock()
                            .await
                            .insert(target.to_string(), client)
                    };
                    if let Some(old) = displaced {
                        old.close().await;
                    }
                    return Ok(());
                }
                Err(err) => {
                    client.close().await;
                    return Err(classify_transport_error("InputFast", err));
                }
            }
        }
        let helper = self.helper_for(target).await.ok_or_else(|| {
            CoreError::coded(
                "HELPER_UNAVAILABLE",
                "InputFast binary channel requires embedded helper DEX.",
            )
        })?;
        let start_resp = helper.input_fast_start(Duration::from_secs(5)).await?;
        let sock_name = start_resp
            .get("socket")
            .and_then(Value::as_str)
            .map(ToString::to_string)
            .or_else(|| helper.active_socket_name().map(|s| format!("{s}_input")))
            .ok_or_else(|| {
                CoreError::coded(
                    "INPUT_FAST_FAILED",
                    "Helper input_fast_start did not return a socket name.",
                )
            })?;
        let Some(secret) = helper.active_secret_bytes() else {
            let _ = helper.input_fast_stop(Duration::from_secs(2)).await;
            return Err(CoreError::coded(
                "INPUT_FAST_HANDSHAKE_FAILED",
                "Helper InputFast channel requires active binary handshake secret.",
            ));
        };
        let mut client = match InputFastClient::connect_localabstract(
            &self.adb,
            target,
            &sock_name,
            &secret,
            Duration::from_secs(5),
        )
        .await
        {
            Ok(c) => c,
            Err(err) => {
                let _ = helper.input_fast_stop(Duration::from_secs(2)).await;
                return Err(CoreError::Protocol(err));
            }
        };
        if let Err(err) = client.send_batch(events, Duration::from_secs(4)).await {
            client.close().await;
            let _ = helper.input_fast_stop(Duration::from_secs(2)).await;
            return Err(classify_transport_error("InputFast", err));
        }
        let displaced = {
            self.input_fast_clients
                .lock()
                .await
                .insert(target.to_string(), client)
        };
        if let Some(old) = displaced {
            old.close().await;
        }
        Ok(())
    }

    async fn helper_client(&self, serial: &str) -> HelperDexClient {
        let mut map = self.helpers.lock().await;
        map.entry(serial.to_string())
            .or_insert_with(|| {
                HelperDexClient::new(self.adb.clone(), serial, self.runtime_dir.clone())
            })
            .clone()
    }

    fn record_helper_success(&self, serial: &str, helper: &HelperDexClient) {
        {
            let mut breakers = self
                .helper_breakers
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if let Some(cb) = breakers.get_mut(serial) {
                cb.record_success();
            }
        }
        self.helper_timings_cache
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(serial.to_string(), helper.startup_timings());
    }

    /// Unified lock-safe helper session teardown: removes all helper-dependent state under short
    /// non-nested lock scopes before awaiting any `.close()` (preventing AB-BA deadlocks and
    /// stale cached fast/video/UHID handles).
    async fn teardown_helper_session(&self, serial: &str) {
        let broken = { self.helpers.lock().await.remove(serial) };
        if let Some(ref h) = broken {
            self.helper_timings_cache
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .insert(serial.to_string(), h.startup_timings());
        }
        let video = { self.helper_videos.lock().await.remove(serial) };
        let ifs = { self.input_fast_clients.lock().await.remove(serial) };
        let fast_slot = { self.helper_fast_clients.lock().await.remove(serial) };
        self.helper_video_barriers
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(serial);
        self.helper_fast_unsupported
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(serial);
        self.helper_capabilities_cache
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(serial);
        self.uhid_created
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .retain(|(s, _)| s != serial);

        if let Some(video) = video {
            video.close().await;
        }
        if let Some(ifs) = ifs {
            ifs.close().await;
        }
        if let Some(slot) = fast_slot {
            slot.client.close().await;
        }
        if let Some(broken) = broken {
            broken.close().await;
        }
    }

    async fn record_helper_failure(&self, serial: &str, err: &ProtocolError) {
        let watchdog = is_watchdog_exit_error(err);
        let trippable = is_helper_trippable_error(err);
        if trippable {
            {
                let mut breakers = self
                    .helper_breakers
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                let cb = breakers.entry(serial.to_string()).or_default();
                cb.record_failure(err.code(), watchdog, &err.to_string());
            }
            if !is_dropped_session(err) {
                self.teardown_helper_session(serial).await;
            }
        }
    }

    async fn probe_adbd_pid(&self, serial: &str) -> Value {
        let raw = self.shell_optional(serial, &["pidof", "adbd"], 4).await;
        let mut pid = raw
            .split_whitespace()
            .find(|tok| !tok.is_empty() && tok.chars().all(|c| c.is_ascii_digit()))
            .map(ToString::to_string);
        if pid.is_none() {
            let ps_out = self
                .shell_optional(serial, &["ps", "-A", "-o", "PID,NAME"], 4)
                .await;
            let pids = parse_ps_pids(&ps_out, "adbd");
            if let Some(first) = pids.first() {
                pid = Some(first.to_string());
            }
        }
        let mut trackers = self.adbd_pids.lock().unwrap_or_else(|e| e.into_inner());
        trackers.entry(serial.to_string()).or_default().observe(pid)
    }

    async fn shell_optional(&self, serial: &str, args: &[&str], timeout_secs: u64) -> String {
        self.adb
            .shell(serial, args, Duration::from_secs(timeout_secs))
            .await
            .unwrap_or_default()
    }

    /// Fetch `dumpsys window windows` + Android 14–16 `dumpsys window displays` when `mCurrentFocus=`
    /// is absent, always preserving `dumpsys window windows` so `FLAG_SECURE` / `mSecure=true`
    /// window flags are never lost on Android 14–16.
    async fn windows_and_displays_dumpsys(&self, serial: &str) -> String {
        let known_silent = self
            .window_windows_silent
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .contains(serial);
        if known_silent {
            let (windows_out, displays_out) = tokio::join!(
                self.shell_optional(serial, &["dumpsys", "window", "windows"], 6),
                self.shell_optional(serial, &["dumpsys", "window", "displays"], 6),
            );
            if displays_out.is_empty() {
                return windows_out;
            }
            if windows_out.is_empty() {
                return displays_out;
            }
            return format!("{windows_out}\n{displays_out}");
        }
        let windows_out = self
            .shell_optional(serial, &["dumpsys", "window", "windows"], 6)
            .await;
        if !windows_out.contains("mCurrentFocus=") {
            let displays_out = self
                .shell_optional(serial, &["dumpsys", "window", "displays"], 6)
                .await;
            if !displays_out.is_empty() {
                if displays_out.contains("mCurrentFocus=") {
                    self.window_windows_silent
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .insert(serial.to_string());
                }
                return format!("{windows_out}\n{displays_out}");
            }
        }
        windows_out
    }

    /// Fetch live `WindowManagerService` (and optionally `ActivityManagerService`) state,
    /// preferring the warm Helper DEX rev 8+ `window_state` in-process Binder RPC (~5–15 ms,
    /// zero `adb shell` fork) and failing closed back to `adb shell dumpsys` whenever the helper
    /// is not yet active or returns an error/empty window dump.
    async fn fetch_window_and_activity_state(
        &self,
        serial: &str,
        include_activities: bool,
    ) -> (String, String) {
        let helper_active =
            self.enable_helper_dex && self.helpers.lock().await.contains_key(serial);
        if helper_active
            && let Some(helper) = self.helper_for(serial).await
            && let Ok((windows, activities)) = helper
                .window_state(include_activities, Duration::from_secs(2))
                .await
            && !windows.trim().is_empty()
        {
            return (windows, activities);
        }
        if include_activities {
            tokio::join!(
                self.windows_and_displays_dumpsys(serial),
                self.shell_optional(serial, &["dumpsys", "activity", "activities"], 6),
            )
        } else {
            (
                self.windows_and_displays_dumpsys(serial).await,
                String::new(),
            )
        }
    }

    async fn detect_uiautomation_conflict(&self, serial: &str) -> UiAutomationOwner {
        let (proc_out, acc_out) = tokio::join!(
            self.shell_optional(serial, &["dumpsys", "activity", "processes"], 4),
            self.shell_optional(serial, &["dumpsys", "accessibility"], 4),
        );
        parse_active_uiautomation(&proc_out, &acc_out)
    }

    async fn probe_webview_cdp_nodes(
        &self,
        serial: &str,
        fg_pkg: &str,
        flag_secure: bool,
        webview_bounds: Option<AxBounds>,
    ) -> Vec<AxNode> {
        if fg_pkg.is_empty() {
            return Vec::new();
        }
        let cdp_policy = crate::webview_cdp::WebViewCdpPolicy::default();
        let base_ctx = crate::webview_cdp::WebViewCdpContext {
            package: fg_pkg.to_string(),
            url: String::new(),
            flag_secure,
            viewport_offset: webview_bounds.map_or((0, 0), |b| (b.x, b.y)),
        };
        if cdp_policy.evaluate_context(&base_ctx).is_err() {
            return Vec::new();
        }
        let pid_out = self.shell_optional(serial, &["pidof", fg_pkg], 3).await;
        let Some(pid) = pid_out
            .split_whitespace()
            .find(|tok| tok.chars().all(|c| c.is_ascii_digit()))
        else {
            return Vec::new();
        };
        let service = format!("localabstract:webview_devtools_remote_{pid}");
        let Ok(mut stream) = self
            .adb
            .open_service_stream(serial, &service, Duration::from_secs(2))
            .await
        else {
            return Vec::new();
        };
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let req = b"GET /json HTTP/1.1\r\nHost: localhost:9222\r\nConnection: close\r\n\r\n";
        if !matches!(
            tokio::time::timeout(Duration::from_secs(2), stream.write_all(req)).await,
            Ok(Ok(()))
        ) {
            return Vec::new();
        }
        let mut buf = Vec::new();
        let _ = tokio::time::timeout(Duration::from_secs(2), async {
            let mut chunk = [0u8; 4096];
            while buf.len() < 128 * 1024 {
                match stream.read(&mut chunk).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => buf.extend_from_slice(&chunk[..n]),
                }
            }
        })
        .await;
        let raw = String::from_utf8_lossy(&buf).to_string();
        let allowed_targets = match crate::webview_cdp::parse_cdp_targets(&raw) {
            Ok(targets) => match cdp_policy.filter_allowed_targets(&targets, &base_ctx) {
                Ok(ok) => ok,
                Err(_) => return Vec::new(),
            },
            Err(_) => return Vec::new(),
        };
        if allowed_targets.is_empty() {
            return Vec::new();
        }
        let fallback_nodes: Vec<AxNode> = allowed_targets
            .iter()
            .enumerate()
            .map(|(idx, t)| {
                let raw_lbl = if !t.title.trim().is_empty() {
                    t.title.trim()
                } else {
                    t.url.trim()
                };
                let label = crate::privacy::redact_text(
                    raw_lbl,
                    false,
                    crate::privacy::RedactionMode::Irreversible,
                    None,
                )
                .0;
                AxNode {
                    index: idx as i32,
                    package: fg_pkg.to_string(),
                    class_name: "android.webkit.WebView#target".to_string(),
                    role: "webview".to_string(),
                    text: label.clone(),
                    label,
                    target_url: sanitize_cdp_target_url(&t.url),
                    clickable: false,
                    enabled: true,
                    ..Default::default()
                }
            })
            .collect();

        let ws_path = allowed_targets.iter().find_map(|t| {
            let ws_url = t.web_socket_debugger_url.as_deref()?;
            sanitize_cdp_ws_path(ws_url)
        });

        // If WebView debugging exposes an allowed CDP WebSocket debugger URL, evaluate interactive DOM nodes.
        if let Some(ws_path) = ws_path {
            if let Ok(mut ws_stream) = self
                .adb
                .open_service_stream(serial, &service, Duration::from_secs(2))
                .await
            {
                let upgrade = format!(
                    "GET {ws_path} HTTP/1.1\r\nHost: localhost:9222\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n"
                );
                if matches!(
                    tokio::time::timeout(
                        Duration::from_secs(2),
                        ws_stream.write_all(upgrade.as_bytes()),
                    )
                    .await,
                    Ok(Ok(()))
                ) {
                    let mut ws_buf = Vec::new();
                    let handshake_ok = tokio::time::timeout(Duration::from_secs(2), async {
                        let mut chunk = [0u8; 2048];
                        loop {
                            match ws_stream.read(&mut chunk).await {
                                Ok(0) | Err(_) => return false,
                                Ok(n) => {
                                    ws_buf.extend_from_slice(&chunk[..n]);
                                    if let Some(pos) =
                                        ws_buf.windows(4).position(|w| w == b"\r\n\r\n")
                                    {
                                        let head = String::from_utf8_lossy(&ws_buf[..pos]);
                                        let ok = head.contains(" 101 ");
                                        ws_buf.drain(..pos + 4);
                                        return ok;
                                    }
                                    if ws_buf.len() > 16 * 1024 {
                                        return false;
                                    }
                                }
                            }
                        }
                    })
                    .await
                    .unwrap_or(false);

                    if handshake_ok {
                        let eval_cmd = json!({
                            "id": 1,
                            "method": "Runtime.evaluate",
                            "params": {
                                "returnByValue": true,
                                "expression": "(() => { const dpr = window.devicePixelRatio || 1; const els = document.querySelectorAll('a,button,input,select,textarea,[role=button],[role=link],[role=checkbox],[role=switch],[role=tab],[onclick]'); const out = []; for (let i = 0; i < els.length && out.length < 120; i++) { const el = els[i]; const r = el.getBoundingClientRect(); if (r.width <= 0 || r.height <= 0) continue; const tp = (el.type || '').toLowerCase(); const isPw = tp === 'password'; const lbl = isPw ? '' : (el.innerText || el.getAttribute('aria-label') || el.getAttribute('placeholder') || el.value || '').trim().slice(0, 120); out.push({ tag: el.tagName.toLowerCase(), type: tp, role: el.getAttribute('role') || '', label: lbl, x: Math.round(r.left * dpr), y: Math.round(r.top * dpr), width: Math.round(r.width * dpr), height: Math.round(r.height * dpr), disabled: !!el.disabled, href: el.getAttribute('href') || '' }); } return out; })()"
                            }
                        });
                        let frame = encode_ws_client_text_frame(eval_cmd.to_string().as_bytes());
                        if matches!(
                            tokio::time::timeout(
                                Duration::from_secs(2),
                                ws_stream.write_all(&frame),
                            )
                            .await,
                            Ok(Ok(()))
                        ) {
                            let dom_nodes = tokio::time::timeout(Duration::from_secs(2), async {
                                let mut chunk = [0u8; 4096];
                                loop {
                                    while let Some(msg) =
                                        try_decode_ws_server_text_frame(&mut ws_buf)
                                    {
                                        if let Ok(v) = serde_json::from_str::<Value>(&msg) {
                                            if v.get("id").and_then(Value::as_u64) == Some(1) {
                                                return parse_webview_cdp_dom_eval_json(
                                                    &msg,
                                                    fg_pkg,
                                                    webview_bounds,
                                                );
                                            }
                                        }
                                    }
                                    match ws_stream.read(&mut chunk).await {
                                        Ok(0) | Err(_) => return Vec::new(),
                                        Ok(n) => {
                                            if ws_buf.len() + n > 256 * 1024 {
                                                return Vec::new();
                                            }
                                            ws_buf.extend_from_slice(&chunk[..n]);
                                        }
                                    }
                                }
                            })
                            .await
                            .unwrap_or_default();
                            if !dom_nodes.is_empty() {
                                return dom_nodes;
                            }
                        }
                    }
                }
            }
        }

        fallback_nodes
    }

    async fn poll_verify_focused_text(
        &self,
        serial: &str,
        expected: &str,
        max_text_length: Option<usize>,
        attempts: usize,
    ) -> bool {
        for i in 0..attempts {
            if let Ok((dump, _)) = self
                .dump_ax_tree(
                    Some(serial),
                    false,
                    false,
                    None,
                    Some(Duration::from_secs(5)),
                )
                .await
            {
                // Prefer focused `role == "input"` over focused container nodes in multi-window trees
                let focused_input = dump
                    .nodes
                    .iter()
                    .find(|n| n.focused && n.role == "input" && !n.password)
                    .or_else(|| dump.nodes.iter().find(|n| n.focused && !n.password));
                if let Some(node) = focused_input {
                    if readback_matches_expected(&node.text, expected, max_text_length)
                        || readback_matches_expected(&node.label, expected, max_text_length)
                    {
                        return true;
                    }
                }
            }
            if i + 1 < attempts {
                tokio::time::sleep(Duration::from_millis(220)).await;
            }
        }
        false
    }

    async fn focused_input_is_empty(&self, serial: &str) -> Option<bool> {
        let (dump, _) = self
            .dump_ax_tree(
                Some(serial),
                false,
                false,
                None,
                Some(Duration::from_secs(4)),
            )
            .await
            .ok()?;
        let node = dump
            .nodes
            .iter()
            .find(|n| n.focused && n.role == "input" && !n.password)
            .or_else(|| dump.nodes.iter().find(|n| n.focused && !n.password))?;
        let t = normalize_readback_text(&node.text);
        Some(t.trim().is_empty() || (!node.hint.is_empty() && t.trim() == node.hint.trim()))
    }

    #[allow(clippy::too_many_arguments)]
    async fn uhid_mouse_fallback(
        &self,
        buttons: u8,
        dx: i8,
        dy: i8,
        wheel: i8,
        pan: i8,
        display_id: Option<u32>,
        target: &str,
        reason: &str,
    ) -> CoreResult<Value> {
        // Pure mouse motion does not turn into a touch and needs no screen geometry.
        if crate::press_gate::mouse_has_touch_fallback(buttons, dx, dy, wheel, pan) {
            let geom = self.get_verified_geometry(Some(target), display_id).await?;
            // The press gate judges this same touch.
            let Some((from, to, duration)) =
                crate::press_gate::mouse_fallback_touch(buttons, dx, dy, wheel, pan, geom)
            else {
                return Err(CoreError::coded("INPUT_FALLBACK_ERROR", "Mouse touch could not be resolved."));
            };
            if from == to {
                self.tap(from.0, from.1, Some(target), false, duration, display_id)
                    .await?;
            } else {
                self.swipe(
                    from.0,
                    from.1,
                    to.0,
                    to.1,
                    Some(target),
                    duration,
                    display_id,
                )
                .await?;
            }
        }
        Ok(json!({
            "transport": "adb_touch_fallback",
            "uhid_fallback": true,
            "fallback_reason": reason,
            "display_id": display_id.unwrap_or(0),
            "buttons": buttons,
            "dx": dx,
            "dy": dy,
            "wheel": wheel,
            "pan": pan,
        }))
    }

    #[allow(clippy::too_many_arguments)]
    async fn type_text_inner(
        &self,
        text: &str,
        serial: Option<&str>,
        type_method: &str,
        clear: bool,
        submit: bool,
        verify: bool,
        display_id: Option<u32>,
        no_clipboard_no_argv: bool,
    ) -> CoreResult<Value> {
        let target = self.resolve_serial(serial).await?;
        let method = type_method.trim().to_ascii_lowercase();

        // 3-stage OEM-safe field clear:
        // (1) Helper DEX ACTION_SET_TEXT("") if available
        // (2) `ctrl+a` (checking exit-0 `is_adb_unknown_command` on Android <12) + `KEYCODE_DEL`
        // (3) Fallback `KEYCODE_MOVE_END` + burst `KEYCODE_DEL` / `KEYCODE_FORWARD_DEL`
        if clear {
            let mut cleared_via_helper = false;
            if let Some(helper) = self.helper_for(&target).await {
                let clear_res = if display_id.is_some() {
                    helper
                        .set_text_ex("", None, display_id, true, None, Duration::from_secs(4))
                        .await
                } else {
                    helper.set_text("", Duration::from_secs(4)).await
                };
                if let Ok(resp) = clear_res {
                    if resp.get("applied").and_then(Value::as_bool) == Some(true) {
                        cleared_via_helper = true;
                    }
                }
            }
            if !cleared_via_helper {
                let mut keycombo_ok = false;
                let ctrl_a = resolve_key_spec("ctrl+a")?;
                if let Some(helper) = self.helper_for(&target).await {
                    if helper
                        .inject_key_on_display(
                            ctrl_a.keycode,
                            ctrl_a.metastate,
                            20,
                            display_id,
                            Duration::from_secs(4),
                        )
                        .await
                        .is_ok()
                    {
                        keycombo_ok = true;
                    }
                }
                if !keycombo_ok {
                    let mut kc_args: Vec<String> = vec!["input".into()];
                    if let Some(d) = display_id {
                        kc_args.push("-d".into());
                        kc_args.push(d.to_string());
                    }
                    kc_args.extend(["keycombination".into(), "113".into(), "29".into()]);
                    let kc_refs: Vec<&str> = kc_args.iter().map(String::as_str).collect();
                    match self
                        .adb
                        .shell_merged(&target, &kc_refs, Duration::from_secs(5))
                        .await
                    {
                        Ok(out) => {
                            keycombo_ok = !is_adb_unknown_command(&out);
                        }
                        Err(_) => {
                            keycombo_ok = false;
                        }
                    }
                }
                if keycombo_ok {
                    let del = KeyStroke {
                        keycode: KEYCODE_DEL,
                        metastate: 0,
                        modifier_keycodes: Vec::new(),
                        canonical: "backspace".into(),
                    };
                    let _ = self
                        .press_key(&del, Some(&target), 1, 0.03, display_id)
                        .await;
                } else {
                    // Stage 3 fallback for OEMs / Android <12 lacking `keycombination`
                    let move_end = KeyStroke {
                        keycode: KEYCODE_MOVE_END,
                        metastate: 0,
                        modifier_keycodes: Vec::new(),
                        canonical: "move_end".into(),
                    };
                    let _ = self
                        .press_key(&move_end, Some(&target), 1, 0.03, display_id)
                        .await;
                    let del = KeyStroke {
                        keycode: KEYCODE_DEL,
                        metastate: 0,
                        modifier_keycodes: Vec::new(),
                        canonical: "backspace".into(),
                    };
                    let _ = self
                        .press_key(&del, Some(&target), 24, 0.02, display_id)
                        .await;
                    let fwd = KeyStroke {
                        keycode: KEYCODE_FORWARD_DEL,
                        metastate: 0,
                        modifier_keycodes: Vec::new(),
                        canonical: "forward_delete".into(),
                    };
                    let _ = self
                        .press_key(&fwd, Some(&target), 8, 0.02, display_id)
                        .await;
                }
            }
            tokio::time::sleep(Duration::from_millis(80)).await;
        }

        // Surrogate-safe UTF-16 chunking for long Unicode strings (> 512 UTF-16 code units)
        let chunks: Vec<String> = if text.encode_utf16().count() > 512 {
            chunk_utf16_surrogate_safe(text, 512)
        } else {
            vec![text.to_string()]
        };

        let mut used_method: Option<&'static str> = None;
        let mut verified: Option<bool> = None;
        let mut clipboard_restored = false;

        if no_clipboard_no_argv && matches!(method.as_str(), "pasteboard" | "clipboard" | "argv") {
            return Err(CoreError::coded(
                "SECRET_TRANSPORT_UNSAFE",
                format!(
                    "Secret input refuses `{method}` transport; only ACTION_SET_TEXT or UHID is allowed."
                ),
            ));
        }

        // Tier 0: Live scrcpy `SET_CLIPBOARD(paste=true)` fast path when a stream is active (display 0 only)
        if !no_clipboard_no_argv
            && display_id.is_none()
            && matches!(method.as_str(), "auto" | "pasteboard")
        {
            let active_stream = self
                .scrcpy_streams
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .get(&target)
                .cloned();
            if let Some(stream) = active_stream {
                if stream.control_enabled() {
                    let prev_clip = stream.latest_clipboard().await;
                    let mut clipboard_mutated = false;
                    let mut all_ok = true;
                    let mut mid_flight_err: Option<CoreError> = None;
                    for chunk in &chunks {
                        if let Err(err) = stream.set_clipboard(chunk, true).await {
                            all_ok = false;
                            if clipboard_mutated || !mutating_error_allows_fallback(&err) {
                                mid_flight_err = Some(classify_transport_error(
                                    "Type text (scrcpy clipboard paste)",
                                    err,
                                ));
                            }
                            break;
                        }
                        clipboard_mutated = true;
                        if chunks.len() > 1 {
                            tokio::time::sleep(Duration::from_millis(60)).await;
                        }
                    }
                    // Restore previous clipboard only when we have a prior value; never overwrite with "".
                    if clipboard_mutated {
                        if let Some(ref prev) = prev_clip {
                            clipboard_restored = stream.set_clipboard(prev, false).await.is_ok();
                        }
                    }
                    if let Some(err) = mid_flight_err {
                        return Err(err);
                    }
                    if all_ok {
                        used_method = Some("scrcpy_clipboard_paste");
                        tokio::time::sleep(Duration::from_millis(180)).await;
                        if verify {
                            verified =
                                Some(self.poll_verify_focused_text(&target, text, None, 4).await);
                        }
                    }
                }
            }
        }

        // Tier 1a (helper rev 7): one-roundtrip IME-safe paste over the persistent fast channel.
        // The helper snapshots the clipboard, pastes (ACTION_PASTE, then KEYCODE_PASTE) and
        // restores the snapshot in a `finally` block, so a crash mid-paste cannot leak `text`.
        let mut skip_legacy_paste = false;
        if !no_clipboard_no_argv
            && used_method.is_none()
            && matches!(method.as_str(), "auto" | "pasteboard")
            && self.helper_for(&target).await.is_some()
        {
            let mut pasted_chunks = 0usize;
            let mut restored_all = true;
            let mut helper_verified = true;
            for chunk in &chunks {
                let op = FastOp::ImePaste {
                    text: chunk.clone(),
                    point: None,
                    display_id,
                };
                let batch = match self.helper_fast_batch(Some(&target), &[op]).await {
                    Ok(b) => b,
                    // Never fall through to another paste tier when the outcome is unknown.
                    Err(e) if e.outcome() == crate::error::Outcome::Unknown => return Err(e),
                    Err(_) => break,
                };
                let first = batch
                    .get("results")
                    .and_then(Value::as_array)
                    .and_then(|r| r.first())
                    .cloned()
                    .unwrap_or(Value::Null);
                let detail = first.get("detail").cloned().unwrap_or(Value::Null);
                if detail.get("clipboard_restored").and_then(Value::as_bool) != Some(true) {
                    restored_all = false;
                }
                if first.get("ok").and_then(Value::as_bool) != Some(true) {
                    // The helper already tried ACTION_PASTE and KEYCODE_PASTE on this target.
                    skip_legacy_paste |=
                        first.get("error").and_then(Value::as_str) == Some("PASTE_FAILED");
                    break;
                }
                if detail.get("verified").and_then(Value::as_bool) != Some(true) {
                    helper_verified = false;
                }
                pasted_chunks += 1;
                if chunks.len() > 1 {
                    tokio::time::sleep(Duration::from_millis(60)).await;
                }
            }
            if pasted_chunks > 0 {
                used_method = Some("helper_ime_paste");
                clipboard_restored = restored_all;
                verified = if pasted_chunks < chunks.len() {
                    // Partial multi-chunk paste: report unverified rather than re-inserting.
                    Some(false)
                } else if !verify {
                    None
                } else if helper_verified && chunks.len() == 1 {
                    Some(true)
                } else {
                    Some(self.poll_verify_focused_text(&target, text, None, 4).await)
                };
            }
        }

        // Tier 1: Zero-APK Helper DEX IClipboard (+ Samsung semclipboard) save -> paste -> verify -> restore
        if !no_clipboard_no_argv
            && used_method.is_none()
            && !skip_legacy_paste
            && matches!(method.as_str(), "auto" | "pasteboard")
        {
            if let Some(helper) = self.helper_for(&target).await {
                let prev_clip = helper.get_clipboard(Duration::from_secs(4)).await.ok();
                let paste = KeyStroke {
                    keycode: KEYCODE_PASTE,
                    metastate: 0,
                    modifier_keycodes: Vec::new(),
                    canonical: "paste".into(),
                };
                let mut clipboard_mutated = false;
                let mut all_ok = true;
                let mut mid_flight_err: Option<CoreError> = None;
                for (ci, chunk) in chunks.iter().enumerate() {
                    // Skip redundant set_clipboard when clipboard already holds the target chunk
                    let need_set = !(ci == 0 && prev_clip.as_deref() == Some(chunk.as_str()));
                    if need_set {
                        if let Err(err) = helper.set_clipboard(chunk, Duration::from_secs(4)).await
                        {
                            all_ok = false;
                            if ci > 0 {
                                mid_flight_err = Some(CoreError::unknown(
                                    "INPUT_TRANSPORT_ERROR",
                                    format!(
                                        "Type text failed setting clipboard on chunk {}: {err}",
                                        ci + 1
                                    ),
                                ));
                            }
                            break;
                        }
                        clipboard_mutated = true;
                    }
                    if let Err(err) = self
                        .press_key(&paste, Some(&target), 1, 0.03, display_id)
                        .await
                    {
                        all_ok = false;
                        if ci > 0 || err.outcome() == crate::error::Outcome::Unknown {
                            mid_flight_err =
                                Some(if err.outcome() == crate::error::Outcome::Unknown {
                                    err
                                } else {
                                    CoreError::unknown(
                                        "INPUT_TRANSPORT_ERROR",
                                        format!(
                                            "Type text paste failed on chunk {}: {err}",
                                            ci + 1
                                        ),
                                    )
                                });
                        }
                        break;
                    }
                    if chunks.len() > 1 {
                        tokio::time::sleep(Duration::from_millis(80)).await;
                    }
                }
                // Unconditionally restore previous clipboard whenever mutated (even on error!)
                if clipboard_mutated {
                    if let Some(ref prev) = prev_clip {
                        clipboard_restored = helper
                            .set_clipboard(prev, Duration::from_secs(4))
                            .await
                            .is_ok();
                    } else {
                        let _ = helper.set_clipboard("", Duration::from_secs(4)).await;
                    }
                }
                if let Some(err) = mid_flight_err {
                    return Err(err);
                }
                if all_ok {
                    used_method = Some("helper_clipboard_paste");
                    tokio::time::sleep(Duration::from_millis(250)).await;
                    if verify {
                        verified =
                            Some(self.poll_verify_focused_text(&target, text, None, 4).await);
                    }
                }
            }
        }

        // Tier 2: Zero-APK Accessibility ACTION_SET_TEXT (for paste-blocked native fields).
        // When falling through from Tier 0/1 after `verified == Some(false)`, check emptiness first
        // so we don't double-insert text if paste actually succeeded into a masked/truncated field.
        let should_try_tier2 = (used_method.is_none()
            && matches!(method.as_str(), "auto" | "set_text"))
            || (!no_clipboard_no_argv
                && method == "auto"
                && verified == Some(false)
                && self.focused_input_is_empty(&target).await.unwrap_or(false));
        if should_try_tier2 {
            if let Some(helper) = self.helper_for(&target).await {
                let set_res = if display_id.is_some() {
                    helper
                        .set_text_ex(text, None, display_id, false, None, Duration::from_secs(5))
                        .await
                } else {
                    helper.set_text(text, Duration::from_secs(5)).await
                };
                if let Ok(resp) = set_res {
                    if resp.get("applied").and_then(Value::as_bool) == Some(true) {
                        used_method = Some("helper_action_set_text");
                        if resp.get("password").and_then(Value::as_bool) == Some(true) {
                            verified = None;
                        } else {
                            let rb = resp
                                .get("readback_text")
                                .or_else(|| resp.get("text"))
                                .and_then(Value::as_str)
                                .unwrap_or("");
                            let truncated = resp
                                .get("truncated")
                                .and_then(Value::as_bool)
                                .unwrap_or(false);
                            let max_len = if truncated {
                                Some(rb.chars().count())
                            } else {
                                None
                            };
                            verified = Some(
                                resp.get("verified").and_then(Value::as_bool) == Some(true)
                                    || readback_matches_expected(rb, text, max_len)
                                    || self
                                        .poll_verify_focused_text(&target, text, max_len, 2)
                                        .await,
                            );
                        }
                    }
                }
            }
        }

        // Tier 3: Printable ASCII-only fallback (`adb shell input text`) via `plan_input_atoms`
        // (`\n` -> KEYCODE_ENTER, `\t` -> KEYCODE_TAB, short <=8..16 char chunks), fail-closed on Unicode.
        // Refused when `no_clipboard_no_argv` is true (secret input must never leak into argv).
        if used_method.is_none() && matches!(method.as_str(), "auto" | "hid" | "uhid") {
            if no_clipboard_no_argv {
                return Err(CoreError::coded(
                    "SECRET_TRANSPORT_UNSAFE",
                    "Secret input refuses system clipboard and `adb shell input text`; Helper DEX ACTION_SET_TEXT or UHID is required.",
                ));
            }
            for chunk in &chunks {
                let atoms = plan_input_atoms(chunk, InputAtomOptions::default());
                if atoms.iter().any(|a| matches!(a, InputAtom::Unicode(_))) {
                    return Err(CoreError::coded(
                        "UNICODE_INPUT_UNAVAILABLE",
                        "Tier-3 `adb shell input text` only supports printable ASCII; Unicode requires scrcpy or helper DEX.",
                    ));
                }
                for atom in atoms {
                    match atom {
                        InputAtom::Text(seg) => {
                            let disp_str = display_id.map(|d| d.to_string());
                            let mut args: Vec<&str> = vec!["input"];
                            if let Some(ref d) = disp_str {
                                args.push("-d");
                                args.push(d.as_str());
                            }
                            args.extend_from_slice(&["text", &seg]);
                            self.adb
                                .shell(&target, &args, Duration::from_secs(10))
                                .await
                                .map_err(|e| classify_transport_error("Type text", e))?;
                        }
                        InputAtom::Key(kc) => {
                            let ks = KeyStroke {
                                keycode: kc,
                                metastate: 0,
                                modifier_keycodes: Vec::new(),
                                canonical: format!("keycode_{kc}"),
                            };
                            self.press_key(&ks, Some(&target), 1, 0.03, display_id)
                                .await?;
                        }
                        InputAtom::Unicode(_) => unreachable!(),
                    }
                }
            }
            used_method = Some("adb_input_ascii");
            if verify {
                verified = Some(self.poll_verify_focused_text(&target, text, None, 3).await);
            }
        }

        let Some(final_method) = used_method else {
            if no_clipboard_no_argv {
                return Err(CoreError::coded(
                    "SECRET_TRANSPORT_UNSAFE",
                    "Secret input refuses system clipboard and `adb shell input text`; Helper DEX ACTION_SET_TEXT or UHID is required.",
                ));
            }
            return Err(CoreError::coded(
                "UNICODE_INPUT_UNAVAILABLE",
                "Failed to inject Unicode/Korean text via scrcpy clipboard, helper clipboard, or ACTION_SET_TEXT.",
            ));
        };

        let mut submitted = false;
        if submit && verified != Some(false) {
            // Prefer zero-APK Helper DEX `ACTION_IME_ENTER` (API 30+) before `KEYCODE_ENTER`.
            // Never fall through to `KEYCODE_ENTER` after an ambiguous mid-flight timeout/EOF!
            let mut ime_submitted = false;
            if let Some(helper) = self.helper_for(&target).await {
                match helper.ime_enter(display_id, Duration::from_secs(4)).await {
                    Ok(resp) => {
                        if resp.get("applied").and_then(Value::as_bool) != Some(false) {
                            ime_submitted = true;
                        }
                    }
                    Err(err) => {
                        self.record_helper_failure(&target, &err).await;
                        let safe_to_fallback = mutating_error_allows_fallback(&err)
                            || matches!(
                                err.code(),
                                "IME_ENTER_UNSUPPORTED"
                                    | "ACTION_NOT_SUPPORTED"
                                    | "NO_FOCUSED_NODE"
                                    | "NOT_APPLIED"
                            );
                        if !safe_to_fallback {
                            return Err(classify_transport_error("Submit (ime_enter)", err));
                        }
                    }
                }
            }
            if !ime_submitted {
                let enter = KeyStroke {
                    keycode: KEYCODE_ENTER,
                    metastate: 0,
                    modifier_keycodes: Vec::new(),
                    canonical: "enter".into(),
                };
                self.press_key(&enter, Some(&target), 1, 0.03, display_id)
                    .await?;
            }
            submitted = true;
        }

        Ok(json!({
            "action": "type_text",
            "method": final_method,
            "length": text.chars().count(),
            "chunks": chunks.len(),
            "cleared": clear,
            "submitted": submitted,
            "verified": verified,
            "clipboard_restored": clipboard_restored,
            "display_id": display_id.unwrap_or(0),
        }))
    }
}

/// Normalized AX element enriched with Helper DEX rev-7 semantics.
///
/// Built from any AX source: rev-7 helper dumps carry explicit `framework`, `input_type` and
/// `supports_set_text` / `supports_paste`; v6 helper and `uiautomator` dumps fall back to
/// inferred framework hints and `None` for the action capabilities.
#[derive(Debug, Clone, Default, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct AxSemanticElement {
    #[serde(rename = "ref", skip_serializing_if = "Option::is_none")]
    pub element_ref: Option<String>,
    pub label: String,
    pub role: String,
    pub class_name: String,
    pub package: String,
    pub bounds: AxBounds,
    pub center: (i32, i32),
    pub clickable: bool,
    pub enabled: bool,
    pub editable: bool,
    pub password: bool,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub hint_text: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub state_description: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub role_description: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pane_title: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tooltip_text: Option<String>,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub error: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub input_type: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub input_kind: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub supports_set_text: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub supports_paste: Option<bool>,
    pub framework: AxFramework,
    pub webview: bool,
    pub flutter: bool,
    pub compose: bool,
    /// `true` when semantics came from helper rev-7 fields (not inferred).
    pub semantics_from_helper: bool,
}

/// Merge `nodes` with aligned rev-7 `semantics` (inferring them when `semantics` is shorter).
pub fn build_ax_semantic_elements(
    nodes: &[AxNode],
    semantics: &[HelperNodeSemantics],
) -> Vec<AxSemanticElement> {
    let inferred;
    let semantics = if semantics.len() == nodes.len() {
        semantics
    } else {
        inferred = align_node_semantics(nodes, &HashMap::new());
        &inferred[..]
    };
    nodes
        .iter()
        .zip(semantics)
        .map(|(n, s)| {
            let editable = n.role == "input"
                || s.input_type.is_some()
                || s.supports_set_text == Some(true) && n.class_name.contains("Edit");
            let center = (
                n.bounds.x + n.bounds.width / 2,
                n.bounds.y + n.bounds.height / 2,
            );
            AxSemanticElement {
                element_ref: n.element_ref.clone(),
                label: n.label.clone(),
                role: n.role.clone(),
                class_name: n.class_name.clone(),
                package: n.package.clone(),
                bounds: n.bounds,
                center,
                clickable: n.is_click_target(),
                enabled: n.enabled,
                editable,
                password: n.password || s.input_type_is_password(),
                hint_text: n.hint.clone(),
                state_description: n.state_desc.clone(),
                role_description: n.role_desc.clone(),
                pane_title: n.pane_title.clone(),
                tooltip_text: n.tooltip_text.clone(),
                error: if n.password {
                    String::new()
                } else {
                    n.error.clone()
                },
                input_type: s.input_type,
                input_kind: s.input_kind().map(str::to_string),
                supports_set_text: s.supports_set_text,
                supports_paste: s.supports_paste,
                framework: s.framework,
                webview: s.framework == AxFramework::Webview,
                flutter: s.framework == AxFramework::Flutter,
                compose: s.framework == AxFramework::Compose,
                semantics_from_helper: s.from_helper,
            }
        })
        .collect()
}

/// Cached persistent `fast_mode` connection plus its last-use time (for liveness probing).
struct FastSlot {
    client: HelperFastClient,
    last_used: Instant,
}

/// A cached fast channel idle longer than this is pinged before mutating frames are sent, so a
/// dead socket is detected (and transparently reconnected) without risking a double action.
const FAST_IDLE_PROBE: Duration = Duration::from_secs(2);

enum FastAttempt {
    Done(agent_android_protocol::helper_dex::FastBatchOutcome),
    /// Fast channel not usable; nothing was sent, safe to fall back.
    Unavailable(String),
    /// Frames may have reached the helper; never retry, observe first.
    Unknown(ProtocolError),
    /// Rejected locally before anything was sent (e.g. oversized frame).
    Rejected(ProtocolError),
}

fn fast_op_name(op: &FastOp) -> &'static str {
    match op {
        FastOp::Tap { .. } => "tap",
        FastOp::Swipe { .. } => "swipe",
        FastOp::Key { .. } => "key",
        FastOp::SetText { .. } => "set_text",
        FastOp::ImePaste { .. } => "ime_paste",
        FastOp::Ping => "ping",
        FastOp::ReleaseAll => "release_all",
    }
}

/// Client-side batch timeout: helper AX ops are bounded at 8 s, gestures by their duration.
fn fast_batch_timeout(ops: &[FastOp]) -> Duration {
    let mut ms: u64 = 3_000;
    for op in ops {
        ms += match op {
            FastOp::Tap { hold_ms, .. } | FastOp::Key { hold_ms, .. } => {
                1_000 + u64::from(*hold_ms)
            }
            FastOp::Swipe { duration_ms, .. } => 1_000 + u64::from(*duration_ms),
            FastOp::SetText { .. } | FastOp::ImePaste { .. } => 9_000,
            FastOp::Ping | FastOp::ReleaseAll => 1_000,
        };
    }
    Duration::from_millis(ms.min(60_000))
}

/// Remove any text-bearing keys from a helper result before it leaves the backend.
fn redact_fast_detail(mut detail: Value) -> Value {
    if let Some(obj) = detail.as_object_mut() {
        obj.remove("text");
        obj.remove("readback_text");
    }
    detail
}

fn helper_value_ok(v: &Value) -> bool {
    v.get("ok").and_then(Value::as_bool).unwrap_or(false)
}

impl AdbBackend {
    /// Register an already-connected [`HelperDexClient`] for `serial` (direct-socket setups and
    /// offline loopback tests without a physical device).
    pub async fn attach_helper_client(&self, serial: impl Into<String>, client: HelperDexClient) {
        let key = serial.into();
        self.helper_fast_unsupported
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&key);
        self.helper_fast_clients.lock().await.remove(&key);
        self.helpers.lock().await.insert(key, client);
    }

    /// Whether a persistent `fast_mode` channel is currently cached for `serial`.
    pub async fn has_helper_fast_channel(&self, serial: &str) -> bool {
        self.helper_fast_clients.lock().await.contains_key(serial)
    }

    async fn try_fast_pipeline(&self, target: &str, ops: &[FastOp]) -> FastAttempt {
        let Some(helper) = self.helper_for(target).await else {
            return FastAttempt::Unavailable("helper_unavailable".into());
        };
        if self
            .helper_fast_unsupported
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .contains(target)
        {
            return FastAttempt::Unavailable("FAST_MODE_UNSUPPORTED".into());
        }
        // Take slot out and drop `helper_fast_clients` lock BEFORE any `.await` (prevents deadlocks
        // and avoids blocking other devices during 60s pipelines).
        let mut slot = {
            self.helper_fast_clients
                .lock()
                .await
                .remove(target)
                .filter(|s| !s.client.is_poisoned())
        };
        // Liveness probe for idle cached channels: a failed Ping proves nothing mutating was sent.
        if let Some(s) = slot.as_mut() {
            if s.last_used.elapsed() >= FAST_IDLE_PROBE
                && s.client
                    .send(&FastOp::Ping, Duration::from_millis(1500))
                    .await
                    .is_err()
            {
                if let Some(dead) = slot.take() {
                    dead.client.close().await;
                }
            }
        }
        let mut slot = match slot {
            Some(s) => s,
            None => match helper.open_fast_channel(Duration::from_secs(3)).await {
                Ok(client) => FastSlot {
                    client,
                    last_used: Instant::now(),
                },
                Err(err) => {
                    if err.code() == "FAST_MODE_UNSUPPORTED" {
                        self.helper_fast_unsupported
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .insert(target.to_string());
                    }
                    return FastAttempt::Unavailable(err.code().to_string());
                }
            },
        };
        match slot.client.pipeline(ops, fast_batch_timeout(ops)).await {
            Ok(out) => {
                slot.last_used = Instant::now();
                let displaced = {
                    self.helper_fast_clients
                        .lock()
                        .await
                        .insert(target.to_string(), slot)
                };
                if let Some(old) = displaced {
                    old.client.close().await;
                }
                FastAttempt::Done(out)
            }
            Err(err) if slot.client.is_poisoned() => {
                slot.client.close().await;
                FastAttempt::Unknown(err)
            }
            Err(err) => {
                let displaced = {
                    self.helper_fast_clients
                        .lock()
                        .await
                        .insert(target.to_string(), slot)
                };
                if let Some(old) = displaced {
                    old.client.close().await;
                }
                FastAttempt::Rejected(err)
            }
        }
    }

    async fn run_fast_op_line(
        &self,
        target: &str,
        helper: Option<&HelperDexClient>,
        op: &FastOp,
    ) -> CoreResult<(bool, &'static str, Value)> {
        let to = Duration::from_secs(10);
        let disp = |d: u32| (d > 0).then_some(d);
        let is_mutating = !matches!(op, FastOp::Ping);
        if let Some(h) = helper {
            let helper_res: Result<(bool, Value), ProtocolError> = match op {
                FastOp::Tap {
                    x,
                    y,
                    hold_ms,
                    display_id,
                } => h
                    .inject_tap_with_hold(*x, *y, *hold_ms, disp(*display_id), to)
                    .await
                    .map(|v| (helper_value_ok(&v), redact_fast_detail(v))),
                FastOp::Swipe {
                    x1,
                    y1,
                    x2,
                    y2,
                    duration_ms,
                    steps,
                    display_id,
                } => h
                    .inject_drag(
                        *x1,
                        *y1,
                        *x2,
                        *y2,
                        (*steps).max(1) as usize,
                        *duration_ms,
                        0,
                        disp(*display_id),
                        to + Duration::from_millis(u64::from(*duration_ms)),
                    )
                    .await
                    .map(|v| (helper_value_ok(&v), redact_fast_detail(v))),
                FastOp::Key {
                    keycode,
                    meta,
                    hold_ms,
                    display_id,
                } => h
                    .inject_key_on_display(*keycode, *meta, *hold_ms, disp(*display_id), to)
                    .await
                    .map(|v| (helper_value_ok(&v), redact_fast_detail(v))),
                FastOp::SetText {
                    text,
                    clear,
                    point,
                    display_id,
                } => h
                    .set_text_ex(text, *point, *display_id, *clear, None, to)
                    .await
                    .map(|v| (helper_value_ok(&v), redact_fast_detail(v))),
                FastOp::ImePaste {
                    text,
                    point,
                    display_id,
                } => h
                    .ime_paste(text, *point, *display_id, None, to)
                    .await
                    .map(|o| {
                        (
                            o.pasted,
                            serde_json::to_value(&o).unwrap_or_else(|_| json!({})),
                        )
                    }),
                FastOp::Ping => h
                    .ping(to)
                    .await
                    .map(|v| (helper_value_ok(&v), redact_fast_detail(v))),
                FastOp::ReleaseAll => h
                    .release_all()
                    .await
                    .map(|v| (helper_value_ok(&v), redact_fast_detail(v))),
            };
            match helper_res {
                Ok((ok, detail)) => {
                    if ok || op.carries_text() {
                        return Ok((ok, "helper_line", detail));
                    }
                }
                Err(e) => {
                    self.record_helper_failure(target, &e).await;
                    if is_mutating && !mutating_error_allows_fallback(&e) {
                        return Err(classify_transport_error("Fast op", e));
                    }
                    if op.carries_text() {
                        return Ok((
                            false,
                            "helper_line",
                            json!({"ok": false, "error": e.code(), "message": e.to_string()}),
                        ));
                    }
                }
            }
        }
        // ADB shell fallback (ASCII-safe gestures/keys only; text ops require the helper).
        let mut args: Vec<String> = vec!["input".into()];
        let push_disp = |args: &mut Vec<String>, d: u32| {
            if d > 0 {
                args.push("-d".into());
                args.push(d.to_string());
            }
        };
        match op {
            FastOp::Tap {
                x,
                y,
                hold_ms,
                display_id,
            } => {
                push_disp(&mut args, *display_id);
                if *hold_ms >= 250 {
                    args.extend(["swipe".into(), x.to_string(), y.to_string()]);
                    args.extend([x.to_string(), y.to_string(), hold_ms.to_string()]);
                } else {
                    args.extend(["tap".into(), x.to_string(), y.to_string()]);
                }
            }
            FastOp::Swipe {
                x1,
                y1,
                x2,
                y2,
                duration_ms,
                display_id,
                ..
            } => {
                push_disp(&mut args, *display_id);
                args.extend(["swipe".into(), x1.to_string(), y1.to_string()]);
                args.extend([x2.to_string(), y2.to_string(), duration_ms.to_string()]);
            }
            FastOp::Key {
                keycode,
                display_id,
                ..
            } => {
                push_disp(&mut args, *display_id);
                args.extend(["keyevent".into(), keycode.to_string()]);
            }
            FastOp::Ping => return Ok((true, "none", json!({"ok": true}))),
            FastOp::SetText { .. } | FastOp::ImePaste { .. } | FastOp::ReleaseAll => {
                return Ok((
                    false,
                    "none",
                    json!({
                        "ok": false,
                        "error": "HELPER_UNAVAILABLE",
                        "message": "This fast op requires the Helper DEX (no ADB shell equivalent).",
                    }),
                ));
            }
        }
        let refs: Vec<&str> = args.iter().map(String::as_str).collect();
        match self.adb.shell(target, &refs, Duration::from_secs(10)).await {
            Ok(_) => Ok((true, "adb_input", json!({"ok": true}))),
            Err(e) => {
                if is_mutating && crate::error::is_ambiguous_protocol_error(&e) {
                    return Err(classify_transport_error("Fast op", e));
                }
                Ok((
                    false,
                    "adb_input",
                    json!({"ok": false, "error": e.code(), "message": e.to_string()}),
                ))
            }
        }
    }

    /// Execute compact input ops over the persistent Helper DEX `fast_mode` hot path
    /// (pipelined, monotonic sequence ids, microsecond helper timings), reconnecting
    /// automatically and falling back to per-op helper line commands / `adb shell input`.
    ///
    /// Mid-batch transport loss returns `FAST_OUTCOME_UNKNOWN` (outcome `unknown`) and is never
    /// retried: observe the device first. Results never contain typed text.
    pub async fn helper_fast_batch(
        &self,
        serial: Option<&str>,
        ops: &[FastOp],
    ) -> CoreResult<Value> {
        let target = self.resolve_serial(serial).await?;
        if ops.is_empty() {
            return Ok(json!({
                "action": "fast_batch", "transport": "none", "ok": true, "ops": 0, "results": [],
            }));
        }
        let t0 = Instant::now();
        let fallback_reason = match self.try_fast_pipeline(&target, ops).await {
            FastAttempt::Done(out) => {
                let helper_us: u64 = out.acks.iter().map(|a| u64::from(a.elapsed_us)).sum();
                let results: Vec<Value> = ops
                    .iter()
                    .zip(&out.acks)
                    .map(|(op, ack)| {
                        json!({
                            "op": fast_op_name(op),
                            "seq": ack.seq,
                            "ok": ack.is_ok(),
                            "elapsed_us": ack.elapsed_us,
                            "error": ack.error_code(),
                            "detail": redact_fast_detail(ack.detail.clone()),
                        })
                    })
                    .collect();
                return Ok(json!({
                    "action": "fast_batch",
                    "transport": "helper_fast",
                    "ok": out.all_ok(),
                    "ops": ops.len(),
                    "rtt_us": out.rtt_us,
                    "helper_elapsed_us": helper_us,
                    "results": results,
                }));
            }
            FastAttempt::Unknown(err) => {
                return Err(CoreError::unknown(
                    "FAST_OUTCOME_UNKNOWN",
                    format!(
                        "Helper fast_mode connection failed mid-batch ({}); some of {} op(s) may have run.",
                        err.code(),
                        ops.len()
                    ),
                ));
            }
            FastAttempt::Rejected(err) => return Err(CoreError::Protocol(err)),
            FastAttempt::Unavailable(reason) => reason,
        };

        let helper = self.helper_for(&target).await;
        let mut results = Vec::with_capacity(ops.len());
        let mut all_ok = true;
        let mut transports = HashSet::new();
        for op in ops {
            if !all_ok {
                results.push(json!({"op": fast_op_name(op), "ok": false, "error": "NOT_SENT"}));
                continue;
            }
            let op_t0 = Instant::now();
            let (ok, transport, detail) =
                self.run_fast_op_line(&target, helper.as_ref(), op).await?;
            transports.insert(transport);
            all_ok &= ok;
            results.push(json!({
                "op": fast_op_name(op),
                "ok": ok,
                "transport": transport,
                "elapsed_us": op_t0.elapsed().as_micros() as u64,
                "error": if ok { Value::Null } else { detail.get("error").cloned().unwrap_or(Value::Null) },
                "detail": detail,
            }));
        }
        let transport = if transports.len() == 1 {
            transports.into_iter().next().unwrap_or("none")
        } else {
            "mixed"
        };
        Ok(json!({
            "action": "fast_batch",
            "transport": transport,
            "ok": all_ok,
            "ops": ops.len(),
            "rtt_us": t0.elapsed().as_micros() as u64,
            "fallback_reason": fallback_reason,
            "results": results,
        }))
    }

    /// IME-safe paste of Unicode / Korean / emoji `text` into the focused (or `point`) field:
    /// the helper snapshots the clipboard, pastes, and restores it in a `finally` block.
    pub async fn ime_paste_text(
        &self,
        serial: Option<&str>,
        text: &str,
        point: Option<(i32, i32)>,
        display_id: Option<u32>,
    ) -> CoreResult<Value> {
        if text.is_empty() {
            return Err(CoreError::coded("INVALID_ARGS", "ime_paste requires text."));
        }
        let batch = self
            .helper_fast_batch(
                serial,
                &[FastOp::ImePaste {
                    text: text.to_string(),
                    point,
                    display_id,
                }],
            )
            .await?;
        Ok(text_op_summary("ime_paste", text, &batch))
    }

    /// Direct Accessibility `ACTION_SET_TEXT` (no soft keyboard, CJK/emoji-safe) over the fast path.
    pub async fn fast_set_text(
        &self,
        serial: Option<&str>,
        text: &str,
        clear: bool,
        point: Option<(i32, i32)>,
        display_id: Option<u32>,
    ) -> CoreResult<Value> {
        let batch = self
            .helper_fast_batch(
                serial,
                &[FastOp::SetText {
                    text: text.to_string(),
                    clear,
                    point,
                    display_id,
                }],
            )
            .await?;
        Ok(text_op_summary("set_text", text, &batch))
    }

    /// Dump the AX tree as [`AxSemanticElement`]s: helper rev-7 semantics when available,
    /// otherwise a v6-helper or `uiautomator` dump with inferred framework hints.
    pub async fn dump_ax_semantic(
        &self,
        serial: Option<&str>,
        display_id: Option<u32>,
        interactive_only: bool,
    ) -> CoreResult<Value> {
        let target = self.resolve_serial(serial).await?;
        if let Some(helper) = self.helper_for(&target).await {
            match helper
                .dump_ax_v7(
                    false,
                    display_id,
                    interactive_only,
                    false,
                    Duration::from_secs(10),
                )
                .await
            {
                Ok(v7) => {
                    self.record_helper_success(&target, &helper);
                    let elements = build_ax_semantic_elements(&v7.dump.nodes, &v7.semantics);
                    return Ok(json!({
                        "source": if v7.helper_v7 { "helper_v7" } else { "helper_legacy" },
                        "truncated": v7.dump.truncated,
                        "elements": elements,
                    }));
                }
                Err(err) => self.record_helper_failure(&target, &err).await,
            }
        }
        let (dump, _toasts) = self
            .dump_ax_tree(Some(&target), interactive_only, false, display_id, None)
            .await?;
        let elements = build_ax_semantic_elements(&dump.nodes, &[]);
        Ok(json!({
            "source": dump.source,
            "truncated": dump.truncated,
            "elements": elements,
        }))
    }
}

/// Summarize a single text op batch without ever echoing `text` (length only).
fn text_op_summary(action: &str, text: &str, batch: &Value) -> Value {
    let first = batch
        .get("results")
        .and_then(Value::as_array)
        .and_then(|r| r.first())
        .cloned()
        .unwrap_or(Value::Null);
    let detail = first.get("detail").cloned().unwrap_or(Value::Null);
    let b = |k: &str| detail.get(k).and_then(Value::as_bool);
    json!({
        "action": action,
        "transport": batch.get("transport").cloned().unwrap_or(Value::Null),
        "ok": first.get("ok").and_then(Value::as_bool).unwrap_or(false),
        "error": first.get("error").cloned().unwrap_or(Value::Null),
        "length": text.chars().count(),
        "applied": b("applied").or(b("pasted")),
        "verified": b("verified"),
        "clipboard_restored": b("clipboard_restored"),
        "method": detail.get("method").cloned().unwrap_or(Value::Null),
        "elapsed_us": first.get("elapsed_us").cloned().unwrap_or(Value::Null),
        "rtt_us": batch.get("rtt_us").cloned().unwrap_or(Value::Null),
        "fallback_reason": batch.get("fallback_reason").cloned().unwrap_or(Value::Null),
    })
}

/// Reconcile a downscaled video stream frame size (`scrcpy` / Helper Channel B `max_size`)
/// against the true physical display [`ScreenGeometry`]. Keeps the physical display pixel
/// dimensions (which match touch injection and Accessibility bounds), only swapping axes when
/// the stream rotated relative to `geometry` or falling back if `geometry` was unknown.
pub(crate) fn reconcile_scaled_stream_geometry(
    geometry: ScreenGeometry,
    frame_w: u32,
    frame_h: u32,
) -> ScreenGeometry {
    if geometry.width == 0 || geometry.height == 0 {
        return ScreenGeometry::new(frame_w, frame_h, geometry.density_dpi, geometry.rotation);
    }
    if frame_w > 0
        && frame_h > 0
        && frame_w != frame_h
        && geometry.width != geometry.height
        && (frame_w > frame_h) != (geometry.width > geometry.height)
    {
        return ScreenGeometry::new(
            geometry.height,
            geometry.width,
            geometry.density_dpi,
            geometry.rotation,
        );
    }
    geometry
}

impl AdbBackend {
    async fn capture_uncovered(
        &self,
        serial: Option<&str>,
        prefer_raw: bool,
        display_id: Option<u32>,
        timeout: Option<Duration>,
        scrcpy_opts: Option<&ScrcpyStreamOptions>,
    ) -> CoreResult<ScreenCapture> {
        let target = self.resolve_serial(serial).await?;
        let (geometry_res, (windows_out, activities_out)) = tokio::join!(
            self.get_geometry(Some(&target), display_id),
            self.fetch_window_and_activity_state(&target, true),
        );
        let geometry = geometry_res?;
        let foreground = parse_foreground_state(&activities_out, &windows_out);
        let secure_state = parse_flag_secure(&windows_out, "");
        let cap_timeout = timeout.unwrap_or(Duration::from_secs(10));

        // 1. VirtualDisplay / non-default display capture path (`display_id = Some(id)`)
        if let Some(id) = display_id {
            if let Some(helper) = self.helper_for(&target).await {
                if let Ok(resp) = helper.vdisplay_capture(id, cap_timeout).await {
                    if let Some(b64) = resp.get("png_base64").and_then(Value::as_str) {
                        if let Ok(png_bytes) = B64.decode(b64) {
                            if !png_bytes.is_empty() {
                                let (w, h) = match image::load_from_memory(&png_bytes) {
                                    Ok(img) => img.dimensions(),
                                    Err(_) => (
                                        resp.get("width")
                                            .and_then(Value::as_u64)
                                            .map(|v| v as u32)
                                            .unwrap_or(geometry.width),
                                        resp.get("height")
                                            .and_then(Value::as_u64)
                                            .map(|v| v as u32)
                                            .unwrap_or(geometry.height),
                                    ),
                                };
                                let eff_geom = ScreenGeometry::new(w, h, geometry.density_dpi, 0);
                                return Ok(ScreenCapture {
                                    png_bytes,
                                    width: w,
                                    height: h,
                                    capture_format: "vdisplay_png".into(),
                                    geometry: eff_geom,
                                    flag_secure: false,
                                    capture_blocked: false,
                                    foreground_package: foreground.primary_package,
                                    secure_windows: Vec::new(),
                                });
                            }
                        }
                    }
                }
            }
            // Use SurfaceFlinger 64-bit physical/virtual display ID mapping when available
            let sf_id = self
                .adb
                .screencap_display_id(&target, Some(id))
                .await
                .unwrap_or_else(|| id.to_string());
            if let Ok((png_bytes, w, h, fmt)) = self
                .adb
                .screencap_png_sf(&target, Some(&sf_id), prefer_raw, cap_timeout)
                .await
            {
                let eff_geom = ScreenGeometry::new(w, h, geometry.density_dpi, 0);
                return Ok(ScreenCapture {
                    png_bytes,
                    width: w,
                    height: h,
                    capture_format: format!("screencap_display_{fmt}"),
                    geometry: eff_geom,
                    flag_secure: secure_state.flag_secure,
                    capture_blocked: false,
                    foreground_package: foreground.primary_package,
                    secure_windows: secure_state.secure_windows,
                });
            }
            let raw = self
                .adb
                .exec_out(&target, &["screencap", "-d", &sf_id, "-p"], cap_timeout)
                .await?;
            let png_bytes = complete_png(&raw)?
                .ok_or_else(|| {
                    CoreError::coded(
                        "VDISPLAY_CAPTURE_FAILED",
                        format!("screencap -d {sf_id} did not return a valid PNG frame."),
                    )
                })?
                .to_vec();
            let img = image::load_from_memory(&png_bytes).map_err(|e| {
                CoreError::coded("PNG_DECODE_ERROR", format!("Invalid display {id} PNG: {e}"))
            })?;
            let (w, h) = img.dimensions();
            let eff_geom = ScreenGeometry::new(w, h, geometry.density_dpi, 0);
            return Ok(ScreenCapture {
                png_bytes,
                width: w,
                height: h,
                capture_format: "screencap_display_png".into(),
                geometry: eff_geom,
                flag_secure: secure_state.flag_secure,
                capture_blocked: false,
                foreground_package: foreground.primary_package,
                secure_windows: secure_state.secure_windows,
            });
        }

        let is_camera_request = scrcpy_opts.is_some_and(|o| {
            o.camera
                .as_ref()
                .is_some_and(|c| c.facing.is_some() || c.camera_id.is_some())
        });

        // 2. Primary display live `scrcpy` H.264/H.265/AV1 stream fast path (with post-action freshness barrier)
        if !secure_state.capture_blocked {
            if let Some(stream) = self
                .ensure_scrcpy_stream_with_options(&target, scrcpy_opts)
                .await
            {
                let slot_key = scrcpy_slot_key(&target, is_camera_request);
                let barrier = self
                    .scrcpy_frame_barriers
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .remove(&slot_key);
                let frame = if let Some(min_seq) = barrier {
                    let first = stream
                        .latest_frame_after(min_seq, Duration::from_millis(350))
                        .await;
                    if first.is_some() {
                        first
                    } else {
                        // Static screen after action: request keyframe via TYPE_RESET_VIDEO
                        let _ = stream.reset_video().await;
                        stream
                            .latest_frame_after(min_seq, Duration::from_millis(450))
                            .await
                    }
                } else {
                    match stream.latest_frame_png().await {
                        Some(f) => Some(f),
                        None => {
                            stream
                                .latest_frame_after(0, Duration::from_millis(250))
                                .await
                        }
                    }
                };
                if frame.is_none() && stream.nalu_metrics().closed {
                    self.evict_dead_scrcpy_stream(
                        &slot_key,
                        scrcpy_opts.is_none() && !is_camera_request,
                    );
                }
                if let Some(f) = frame {
                    if !f.png.is_empty() && !is_blank_screenshot(&f.png) {
                        let w = if f.width > 0 { f.width } else { geometry.width };
                        let h = if f.height > 0 {
                            f.height
                        } else {
                            geometry.height
                        };
                        let eff_geom = reconcile_scaled_stream_geometry(geometry, w, h);
                        let codec_tag = scrcpy_opts
                            .map(|o| o.effective_codec().as_scrcpy_arg())
                            .unwrap_or("h264");
                        return Ok(ScreenCapture {
                            png_bytes: f.png.to_vec(),
                            width: w,
                            height: h,
                            capture_format: format!("scrcpy_live_{codec_tag}"),
                            geometry: eff_geom,
                            flag_secure: secure_state.flag_secure,
                            capture_blocked: false,
                            foreground_package: foreground.primary_package,
                            secure_windows: secure_state.secure_windows,
                        });
                    }
                }
            }
        }

        if is_camera_request {
            return Err(CoreError::coded(
                "CAMERA_STREAM_UNAVAILABLE",
                "Camera stream capture failed; refusing to fall back to display screen capture.",
            ));
        }

        // 2b. Helper DEX v4 Channel B live H.264 stream fallback (zero external scrcpy JAR required)
        if !secure_state.capture_blocked {
            if let Some(video) = self.ensure_helper_video_stream(&target).await {
                let barrier = self
                    .helper_video_barriers
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .remove(&target);
                let frame = if let Some(min_seq) = barrier {
                    let first = video
                        .latest_frame_after(min_seq, Duration::from_millis(350))
                        .await;
                    if first.is_some() {
                        first
                    } else {
                        let _ = video.request_sync(Duration::from_secs(2)).await;
                        video
                            .latest_frame_after(min_seq, Duration::from_millis(450))
                            .await
                    }
                } else {
                    match video.latest_frame_png() {
                        Some(f) => Some(f),
                        None => {
                            video
                                .latest_frame_after(0, Duration::from_millis(250))
                                .await
                        }
                    }
                };
                if let Some(f) = frame {
                    if !f.png.is_empty() && !is_blank_screenshot(&f.png) {
                        let (dw, dh) = video.current_dimensions();
                        let w = if f.width > 0 {
                            f.width
                        } else if dw > 0 {
                            dw
                        } else {
                            geometry.width
                        };
                        let h = if f.height > 0 {
                            f.height
                        } else if dh > 0 {
                            dh
                        } else {
                            geometry.height
                        };
                        let eff_geom = reconcile_scaled_stream_geometry(geometry, w, h);
                        return Ok(ScreenCapture {
                            png_bytes: f.png.to_vec(),
                            width: w,
                            height: h,
                            capture_format: "helper_video_channel_b".into(),
                            geometry: eff_geom,
                            flag_secure: secure_state.flag_secure,
                            capture_blocked: false,
                            foreground_package: foreground.primary_package,
                            secure_windows: secure_state.secure_windows,
                        });
                    }
                }
            }
        }

        // 3. Seamless fallback to Zero-Fork raw RGBA `exec:screencap` (+ 2x read-only recapture on blank non-secure frames)
        let mut last_capture: Option<ScreenCapture> = None;
        for attempt in 0..3 {
            match self
                .adb
                .screencap_png(&target, prefer_raw, cap_timeout)
                .await
            {
                Ok((png_bytes, w, h, fmt)) => {
                    let eff_geom = if w != geometry.width || h != geometry.height {
                        ScreenGeometry::new(w, h, geometry.density_dpi, geometry.rotation)
                    } else {
                        geometry
                    };
                    let blank = !secure_state.capture_blocked
                        && !png_bytes.is_empty()
                        && is_blank_screenshot(&png_bytes);
                    let cap = ScreenCapture {
                        png_bytes,
                        width: w,
                        height: h,
                        capture_format: fmt,
                        geometry: eff_geom,
                        flag_secure: secure_state.flag_secure,
                        capture_blocked: secure_state.capture_blocked,
                        foreground_package: foreground.primary_package.clone(),
                        secure_windows: secure_state.secure_windows.clone(),
                    };
                    if !blank || attempt == 2 {
                        return Ok(cap);
                    }
                    last_capture = Some(cap);
                    tokio::time::sleep(Duration::from_millis(150)).await;
                }
                Err(err) if secure_state.flag_secure || err.code() == "SCREENCAP_BLOCKED" => {
                    return Ok(ScreenCapture {
                        png_bytes: Vec::new(),
                        width: geometry.width,
                        height: geometry.height,
                        capture_format: "blocked".into(),
                        geometry,
                        flag_secure: true,
                        capture_blocked: true,
                        foreground_package: foreground.primary_package,
                        secure_windows: secure_state.secure_windows,
                    });
                }
                Err(err) => return Err(CoreError::Protocol(err)),
            }
        }
        match last_capture {
            Some(cap) => Ok(cap),
            None => Err(CoreError::coded(
                "SCREENCAP_UNAVAILABLE",
                "Screen capture produced no frame after retry attempts.",
            )),
        }
    }
}

fn geometry_unavailable(display_id: Option<u32>) -> CoreError {
    CoreError::coded(
        "GEOMETRY_UNAVAILABLE",
        format!("Live size, density and rotation are unavailable for display {}.", display_id.unwrap_or(0)),
    )
}

impl AdbBackend {
    async fn display_geometry(
        &self,
        serial: Option<&str>,
        display_id: Option<u32>,
        verified: bool,
    ) -> CoreResult<ScreenGeometry> {
        let target = self.resolve_serial(serial).await?;
        let id = display_id.unwrap_or(0);
        let strict = verified || id != 0;
        // Avoid three shell calls if Helper already has live primary geometry. Try Helper even
        // without a warm session for an explicitly addressed display.
        let use_helper = display_id.is_some()
            || (self.enable_helper_dex && self.helpers.lock().await.contains_key(&target));
        if use_helper
            && let Some(helper) = self.helper_for(&target).await
            && let Ok(info) = helper.display_info(id, Duration::from_secs(2)).await
        {
            let field = |name| info.get(name).and_then(Value::as_u64).and_then(|v| u32::try_from(v).ok());
            let w = field("width").unwrap_or(0);
            let h = field("height").unwrap_or(0);
            let dpi = field("density_dpi");
            let rot = field("rotation");
            if w > 0 && h > 0 && (!strict || (
                field("display_id") == Some(id)
                    && dpi.is_some_and(|value| value > 0)
                    && matches!(rot, Some(0..=3 | 90 | 180 | 270))
            )) {
                let rotation = match rot.unwrap_or(0) {
                    v @ 1..=3 => v * 90,
                    v => v,
                };
                return Ok(ScreenGeometry::new(w, h, dpi.unwrap_or(320), rotation));
            }
        }
        if id != 0 {
            // `wm -d` is deliberately not used: older Android can ignore it and print display 0.
            let output = self.shell_optional(&target, &["dumpsys", "display"], 6).await;
            return parse_reported_display_geometry("", "", &output, display_id)
                .ok_or_else(|| geometry_unavailable(display_id));
        }
        let (wm_size, wm_density, display_out) = tokio::join!(
            self.shell_optional(&target, &["wm", "size"], 5),
            self.shell_optional(&target, &["wm", "density"], 5),
            self.shell_optional(&target, &["dumpsys", "display"], 6),
        );
        if verified {
            return parse_reported_display_geometry(&wm_size, &wm_density, &display_out, display_id)
                .ok_or_else(|| geometry_unavailable(display_id));
        }
        let ds = parse_display_state_for(&wm_size, &wm_density, &display_out, display_id);
        Ok(ScreenGeometry::new(
            ds.width.or(ds.physical_width).unwrap_or(1080),
            ds.height.or(ds.physical_height).unwrap_or(2400),
            ds.density.or(ds.physical_density).unwrap_or(420),
            ds.rotation_degrees,
        ))
    }
}

#[async_trait]
impl AndroidBackend for AdbBackend {
    fn bind_runtime_dir(&self, runtime_dir: &Path) {
        self.typed_secrets.bind(runtime_dir);
    }
    fn withhold_secrets(&self, texts: Vec<&mut String>) -> CoreResult<bool> {
        self.typed_secrets.withhold(texts)
    }
    fn backend_name(&self) -> &'static str {
        "adb"
    }

    fn adb_client(&self) -> Option<&AdbClient> {
        Some(&self.adb)
    }

    async fn list_devices(&self) -> CoreResult<Vec<AdbDevice>> {
        Ok(self.adb.devices().await?)
    }

    async fn list_mdns_services(&self) -> CoreResult<Vec<MdnsService>> {
        Ok(self.adb.mdns_services().await.unwrap_or_default())
    }

    async fn resolve_serial(&self, explicit: Option<&str>) -> CoreResult<String> {
        Ok(self.adb.resolve_serial(explicit).await?)
    }

    async fn get_geometry(
        &self,
        serial: Option<&str>,
        display_id: Option<u32>,
    ) -> CoreResult<ScreenGeometry> {
        self.display_geometry(serial, display_id, false).await
    }

    async fn get_verified_geometry(
        &self,
        serial: Option<&str>,
        display_id: Option<u32>,
    ) -> CoreResult<ScreenGeometry> {
        self.display_geometry(serial, display_id, true).await
    }

    async fn get_foreground_state(&self, serial: Option<&str>) -> CoreResult<ForegroundState> {
        let target = self.resolve_serial(serial).await?;
        let (windows_out, activities_out) =
            self.fetch_window_and_activity_state(&target, true).await;
        Ok(parse_foreground_state(&activities_out, &windows_out))
    }

    async fn get_flag_secure_state(&self, serial: Option<&str>) -> CoreResult<FlagSecureState> {
        let target = self.resolve_serial(serial).await?;
        let (windows_out, _) = self.fetch_window_and_activity_state(&target, false).await;
        Ok(parse_flag_secure(&windows_out, ""))
    }

    async fn get_status(&self, serial: Option<&str>) -> CoreResult<DeviceStatus> {
        let target = self.resolve_serial(serial).await?;
        let (model, manufacturer, android_version, raw_sdk, physical_serial) = tokio::join!(
            self.shell_optional(&target, &["getprop", "ro.product.model"], 4),
            self.shell_optional(&target, &["getprop", "ro.product.manufacturer"], 4),
            self.shell_optional(&target, &["getprop", "ro.build.version.release"], 4),
            self.shell_optional(&target, &["getprop", "ro.build.version.sdk"], 4),
            self.shell_optional(&target, &["getprop", "ro.serialno"], 4),
        );
        let (
            geometry,
            windows_out,
            activities_out,
            policy_out,
            power_out,
            trust_out,
            bio_out,
            tel_out,
            telecom_out,
            notif_out,
        ) = tokio::join!(
            self.get_geometry(Some(&target), None),
            self.windows_and_displays_dumpsys(&target),
            self.shell_optional(&target, &["dumpsys", "activity", "activities"], 6),
            self.shell_optional(&target, &["dumpsys", "window", "policy"], 5),
            self.shell_optional(&target, &["dumpsys", "power"], 5),
            self.shell_optional(&target, &["dumpsys", "trust"], 5),
            self.shell_optional(&target, &["dumpsys", "biometric"], 5),
            self.shell_optional(&target, &["dumpsys", "telephony.registry"], 5),
            self.shell_optional(&target, &["dumpsys", "telecom"], 5),
            self.shell_optional(&target, &["dumpsys", "notification", "--noredact"], 5),
        );

        let geometry = geometry?;
        let foreground = parse_foreground_state(&activities_out, &windows_out);
        let flag_secure_details = parse_flag_secure(&windows_out, "");
        let auth = parse_auth_state(
            &policy_out,
            &trust_out,
            &windows_out,
            &bio_out,
            &activities_out,
        );
        let awake = parse_wakefulness_awake(&power_out).unwrap_or(!auth.locked);
        let call = parse_call_state(&tel_out, &telecom_out);
        let banner = parse_banner_state(&notif_out, &windows_out);

        let trim_opt = |s: String| {
            let t = s.trim();
            if t.is_empty() {
                None
            } else {
                Some(t.to_string())
            }
        };

        Ok(DeviceStatus {
            transport: classify_transport(&target),
            serial: target,
            physical_serial: trim_opt(physical_serial),
            state: "device".into(),
            model: trim_opt(model),
            manufacturer: trim_opt(manufacturer),
            android_version: trim_opt(android_version),
            api_level: raw_sdk.trim().parse::<u32>().ok(),
            awake,
            locked: auth.locked,
            biometric_prompt: auth.biometric_prompt,
            auth_required: auth.auth_required,
            flag_secure: flag_secure_details.flag_secure,
            capture_blocked: flag_secure_details.capture_blocked,
            foreground_package: foreground.primary_package.clone(),
            visible_packages: foreground.visible_packages.clone(),
            in_call: call.in_call,
            has_banner: banner.has_banner,
            geometry,
            foreground,
            flag_secure_details,
            auth,
            call,
            banner,
        })
    }

    async fn list_apps(
        &self,
        serial: Option<&str>,
        query: Option<&str>,
        include_system: bool,
    ) -> CoreResult<Vec<AppInfo>> {
        let target = self.resolve_serial(serial).await?;
        Ok(self.adb.list_apps(&target, query, include_system).await?)
    }

    async fn capture_screen(
        &self,
        serial: Option<&str>,
        prefer_raw: bool,
        display_id: Option<u32>,
        timeout: Option<Duration>,
    ) -> CoreResult<ScreenCapture> {
        self.capture_screen_with_options(serial, prefer_raw, display_id, timeout, None)
            .await
    }

    async fn capture_screen_with_options(
        &self,
        serial: Option<&str>,
        prefer_raw: bool,
        display_id: Option<u32>,
        timeout: Option<Duration>,
        scrcpy_opts: Option<&ScrcpyStreamOptions>,
    ) -> CoreResult<ScreenCapture> {
        let capture = self
            .capture_uncovered(serial, prefer_raw, display_id, timeout, scrcpy_opts)
            .await?;
        cover_secret_fields(self, &self.typed_secrets, capture, serial, display_id).await
    }

    async fn capture_approval_screen(
        &self,
        serial: Option<&str>,
        display_id: Option<u32>,
    ) -> CoreResult<ScreenCapture> {
        // A direct memory-only PNG: no potentially stale/lossy video, no on-device temp file.
        let target = self.resolve_serial(serial).await?;
        let timeout = Duration::from_secs(5);
        let secure = self.get_flag_secure_state(Some(&target)).await?;
        let geometry = self.get_verified_geometry(Some(&target), display_id).await?;
        let mut png_bytes = Vec::new();
        if !secure.flag_secure && !secure.capture_blocked {
            if let Some(id) = display_id.filter(|&id| id != 0) {
                if let Some(helper) = self.helper_for(&target).await
                    && let Ok(reply) = helper.vdisplay_capture(id, timeout).await
                    && let Some(png) = reply.get("png_base64").and_then(Value::as_str)
                    && let Ok(decoded) = B64.decode(png)
                {
                    png_bytes = decoded;
                } else {
                    let sf_id = self.adb.screencap_display_id(&target, Some(id)).await
                        .unwrap_or_else(|| id.to_string());
                    png_bytes = self.adb.exec_out(&target, &["screencap", "-d", &sf_id, "-p"], timeout).await?;
                }
            } else {
                png_bytes = self.adb.exec_out(&target, &["screencap", "-p"], timeout).await?;
            }
            match complete_png(&png_bytes)? {
                Some(png) if png.len() == png_bytes.len() => {}
                Some(png) => png_bytes = png.to_vec(),
                None => png_bytes.clear(),
            }
        }
        Ok(ScreenCapture {
            png_bytes,
            width: geometry.width,
            height: geometry.height,
            capture_format: "approval_png".into(),
            geometry,
            flag_secure: secure.flag_secure,
            capture_blocked: secure.capture_blocked,
            foreground_package: None,
            secure_windows: Vec::new(),
        })
    }

    async fn capture_screen_fast(
        &self,
        serial: Option<&str>,
        _timeout: Option<Duration>,
    ) -> CoreResult<Option<FastRgbCapture>> {
        // A video frame cannot be covered: after a fill, take the covered PNG path instead.
        if self.typed_secrets.may_show(None)? {
            return Ok(None);
        }
        let target = self.resolve_serial(serial).await?;
        // Always perform a live `FLAG_SECURE` check before reading any video frame.
        let (windows_out, _) = self.fetch_window_and_activity_state(&target, false).await;
        let secure_state = parse_flag_secure(&windows_out, "");
        if secure_state.capture_blocked || secure_state.flag_secure {
            return Ok(Some(FastRgbCapture {
                rgb24: Vec::new(),
                width: 0,
                height: 0,
                capture_format: "blocked".into(),
                flag_secure: secure_state.flag_secure,
                capture_blocked: secure_state.capture_blocked,
            }));
        }

        // 1. Live `scrcpy` H.264 stream zero-PNG RGB24 fast path
        if let Some(stream) = self.ensure_scrcpy_stream_with_options(&target, None).await {
            let slot_key = scrcpy_slot_key(&target, false);
            let barrier = self
                .scrcpy_frame_barriers
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(&slot_key);
            let frame = if let Some(min_seq) = barrier {
                let first = stream
                    .latest_frame_rgb_after(min_seq, Duration::from_millis(350))
                    .await;
                if first.is_some() {
                    first
                } else {
                    let _ = stream.reset_video().await;
                    stream
                        .latest_frame_rgb_after(min_seq, Duration::from_millis(450))
                        .await
                }
            } else {
                match stream.latest_frame_rgb().await {
                    Some(f) => Some(f),
                    None => {
                        stream
                            .latest_frame_rgb_after(0, Duration::from_millis(250))
                            .await
                    }
                }
            };
            if frame.is_none() && stream.nalu_metrics().closed {
                self.evict_dead_scrcpy_stream(&slot_key, true);
            }
            if let Some(f) = frame
                && !f.rgb.is_empty()
                && f.width > 0
                && f.height > 0
                && !is_blank_rgb24(&f.rgb, f.width, f.height)
            {
                return Ok(Some(FastRgbCapture {
                    rgb24: f.rgb,
                    width: f.width,
                    height: f.height,
                    capture_format: "scrcpy_live_h264".into(),
                    flag_secure: false,
                    capture_blocked: false,
                }));
            }
        }

        // 2. Helper DEX Channel B zero-PNG RGB24 fast path
        if let Some(video) = self.ensure_helper_video_stream(&target).await {
            let barrier = self
                .helper_video_barriers
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(&target);
            let frame = if let Some(min_seq) = barrier {
                let first = video
                    .latest_frame_rgb_after(min_seq, Duration::from_millis(350))
                    .await;
                if first.is_some() {
                    first
                } else {
                    let _ = video.request_sync(Duration::from_secs(2)).await;
                    video
                        .latest_frame_rgb_after(min_seq, Duration::from_millis(450))
                        .await
                }
            } else {
                match video.latest_frame_rgb() {
                    Some(f) => Some(f),
                    None => {
                        video
                            .latest_frame_rgb_after(0, Duration::from_millis(250))
                            .await
                    }
                }
            };
            if let Some(f) = frame
                && !f.rgb.is_empty()
                && f.width > 0
                && f.height > 0
                && !is_blank_rgb24(&f.rgb, f.width, f.height)
            {
                return Ok(Some(FastRgbCapture {
                    rgb24: f.rgb,
                    width: f.width,
                    height: f.height,
                    capture_format: "helper_video_channel_b".into(),
                    flag_secure: false,
                    capture_blocked: false,
                }));
            }
        }

        // No live video stream frame available: let caller fall back to `capture_screen`.
        Ok(None)
    }

    async fn dump_ax_tree(
        &self,
        serial: Option<&str>,
        interactive_only: bool,
        include_empty: bool,
        display_id: Option<u32>,
        timeout: Option<Duration>,
    ) -> CoreResult<(AxDumpResult, Vec<String>)> {
        // One dump at a time: `uiautomator` fails when a second one starts, and covering a
        // screenshot takes a dump while `observe` takes its own.
        let _one_dump = self.dump_gate.lock().await;
        let target = self.resolve_serial(serial).await?;
        let dur = timeout.unwrap_or(Duration::from_secs(10));

        // 1. Prefer zero-APK Helper DEX (`waitForIdle=0`, event-driven cache clear, multi-display, toasts, Compose testTag).
        //    Run `dump_ax_full` before `fetch_window_and_activity_state` so the helper session is
        //    already warm and `window_state` runs over in-process Binder IPC (~8 ms) instead of
        //    spawning two `adb shell dumpsys` processes (~150-215 ms).
        let cdp_enabled = webview_cdp_enabled_by_env();
        let dump_interactive_only = if cdp_enabled { false } else { interactive_only };
        let helper = self.helper_for(&target).await;
        if let (None, Some(id @ 1..)) = (&helper, display_id) {
            // `uiautomator dump` below only sees the default display.
            return Err(CoreError::coded(
                "HELPER_UNAVAILABLE",
                format!(
                    "Reading display {id} requires the embedded helper DEX, which is not available."
                ),
            ));
        }
        if let Some(helper) = helper {
            let dropped_before = helper.dropped_sessions();
            match helper
                .dump_ax_full(false, display_id, dump_interactive_only, include_empty, dur)
                .await
            {
                Ok((mut dump, toasts)) if !dump.nodes.is_empty() || display_id.is_some() => {
                    self.record_helper_success(&target, &helper);
                    let (windows_out, activities_out) =
                        self.fetch_window_and_activity_state(&target, true).await;
                    let foreground = parse_foreground_state(&activities_out, &windows_out);
                    let secure_state = parse_flag_secure(&windows_out, "");
                    let empty_webview_bounds = if cdp_enabled {
                        dump.nodes
                            .iter()
                            .find(|n| n.class_name.contains("WebView") && n.child_count == 0)
                            .map(|n| n.bounds)
                    } else {
                        None
                    };
                    if interactive_only && cdp_enabled {
                        dump.nodes.retain(|n| n.is_interactive() || n.tappable);
                    }
                    if let Some(wb) = empty_webview_bounds {
                        if let Some(ref fg) = foreground.primary_package {
                            let cdp_nodes = self
                                .probe_webview_cdp_nodes(
                                    &target,
                                    fg,
                                    secure_state.flag_secure,
                                    Some(wb),
                                )
                                .await;
                            dump.nodes.extend(cdp_nodes);
                        }
                    }
                    return self.typed_secrets.masked(
                        AxDumpResult {
                            nodes: dump.nodes,
                            source: "helper_dex".into(),
                            raw_xml: None,
                            foreground_package: foreground.primary_package,
                            flag_secure: secure_state.flag_secure,
                            ime_bounds: dump.ime_bounds,
                            truncated: dump.truncated,
                        },
                        toasts,
                    );
                }
                Err(err) if err.code() == "UIAUTOMATION_CONFLICT" => {
                    self.teardown_helper_session(&target).await;
                    helper.close().await;
                    let owner = self.detect_uiautomation_conflict(&target).await;
                    let label = if owner.active {
                        owner.label().to_string()
                    } else {
                        "another UiAutomation client".to_string()
                    };
                    return Err(CoreError::with_hint(
                        "UIAUTOMATION_CONFLICT",
                        format!(
                            "Another UiAutomation client is already active on this device ({label})."
                        ),
                        "Stop the conflicting instrumentation or use `observe --elements ocr` / `vision`.",
                    ));
                }
                Err(err) if display_id.is_some() => {
                    // Never tear down the persistent helper JVM for a non-default VirtualDisplay
                    // AX error — doing so would destroy every active VirtualDisplay owned by that
                    // helper process, and display-0 `uiautomator dump` cannot inspect virtual displays.
                    return Err(CoreError::Protocol(err));
                }
                Err(err) => {
                    self.record_helper_failure(&target, &err).await;
                    // Disconnect helper's UiAutomation AND invalidate dependent cached channels
                    // BEFORE falling back to uiautomator so they never collide or desync!
                    // A dropped session holds neither, and closing the client then would end
                    // whatever session another request has opened since.
                    if helper.dropped_sessions() == dropped_before {
                        self.teardown_helper_session(&target).await;
                        helper.close().await;
                    }
                }
                Ok(_) => {
                    self.record_helper_success(&target, &helper);
                    self.teardown_helper_session(&target).await;
                    helper.close().await;
                }
            }
        }

        // 2. Fallback to `uiautomator dump [--compressed] /dev/tty`, with 3x retry on `null root node`
        //    and Android 14-16 non-PTY `/data/local/tmp` fallback.
        let (windows_out, activities_out) =
            self.fetch_window_and_activity_state(&target, true).await;
        let foreground = parse_foreground_state(&activities_out, &windows_out);
        let secure_state = parse_flag_secure(&windows_out, "");
        let mut raw_xml = String::new();
        let mut tty_err = None;
        for attempt in 0..3 {
            let dump_args: &[&str] = if include_empty {
                &["uiautomator", "dump", "/dev/tty"]
            } else {
                &["uiautomator", "dump", "--compressed", "/dev/tty"]
            };
            match self.adb.shell(&target, dump_args, dur).await {
                Ok(out) => {
                    raw_xml = out;
                    tty_err = None;
                }
                Err(e) => tty_err = Some(e),
            }
            let lower = raw_xml.to_ascii_lowercase();
            if raw_xml.contains("<hierarchy") {
                break;
            }
            if lower.contains("null root node") && attempt < 2 {
                tokio::time::sleep(Duration::from_millis(200)).await;
                continue;
            }
            break;
        }

        if !raw_xml.contains("<hierarchy")
            && !raw_xml
                .to_ascii_lowercase()
                .contains("could not get idle state")
        {
            let tmp_xml = format!(
                "/data/local/tmp/agent-android-ax-{}-{}.xml",
                std::process::id(),
                uuid::Uuid::new_v4().simple()
            );
            let mut fallback_ok = false;
            for attempt in 0..3 {
                let dump_args: Vec<&str> = if include_empty {
                    vec!["uiautomator", "dump", &tmp_xml]
                } else {
                    vec!["uiautomator", "dump", "--compressed", &tmp_xml]
                };
                let fallback_res: Result<String, agent_android_protocol::ProtocolError> = async {
                    let dump_out = self.adb.shell(&target, &dump_args, dur).await?;
                    let low = dump_out.to_ascii_lowercase();
                    if low.contains("could not get idle state") || low.contains("null root node") {
                        return Ok(dump_out);
                    }
                    self.adb.shell(&target, &["cat", &tmp_xml], dur).await
                }
                .await;
                let _ = self
                    .shell_optional(&target, &["rm", "-f", &tmp_xml], 4)
                    .await;

                match fallback_res {
                    Ok(xml) if xml.contains("<hierarchy") => {
                        raw_xml = xml;
                        fallback_ok = true;
                        break;
                    }
                    Ok(xml)
                        if xml.to_ascii_lowercase().contains("null root node") && attempt < 2 =>
                    {
                        raw_xml = xml;
                        tokio::time::sleep(Duration::from_millis(200)).await;
                        continue;
                    }
                    Ok(xml)
                        if xml
                            .to_ascii_lowercase()
                            .contains("could not get idle state") =>
                    {
                        raw_xml = xml;
                        fallback_ok = true;
                        break;
                    }
                    Err(err) => {
                        let owner = self.detect_uiautomation_conflict(&target).await;
                        if owner.active {
                            return Err(CoreError::with_hint(
                                "UIAUTOMATION_CONFLICT",
                                format!(
                                    "Another UiAutomation client is already active on this device ({}).",
                                    owner.label()
                                ),
                                "Stop the conflicting instrumentation or use `observe --elements ocr` / `vision`.",
                            ));
                        }
                        return Err(CoreError::Protocol(tty_err.unwrap_or(err)));
                    }
                    _ => break,
                }
            }
            if !fallback_ok && !raw_xml.contains("<hierarchy") {
                if let Some(err) = tty_err {
                    return Err(CoreError::Protocol(err));
                }
            }
        }

        let mut parsed = parse_uiautomator_dump(&raw_xml, dump_interactive_only, include_empty)?;
        let empty_webview_bounds = if cdp_enabled {
            parsed
                .nodes
                .iter()
                .find(|n| n.class_name.contains("WebView") && n.child_count == 0)
                .map(|n| n.bounds)
        } else {
            None
        };
        if interactive_only && cdp_enabled {
            parsed.nodes.retain(|n| n.is_interactive() || n.tappable);
        }
        if let Some(wb) = empty_webview_bounds {
            if let Some(ref fg) = foreground.primary_package {
                let cdp_nodes = self
                    .probe_webview_cdp_nodes(&target, fg, secure_state.flag_secure, Some(wb))
                    .await;
                parsed.nodes.extend(cdp_nodes);
            }
        }
        self.typed_secrets.masked(
            AxDumpResult {
                nodes: parsed.nodes,
                source: "uiautomator".into(),
                raw_xml: Some(raw_xml),
                foreground_package: foreground.primary_package,
                flag_secure: secure_state.flag_secure,
                ime_bounds: parsed.ime_bounds,
                truncated: parsed.truncated,
            },
            Vec::new(),
        )
    }

    async fn pull_file(
        &self,
        remote_path: &str,
        local_path: &Path,
        serial: Option<&str>,
        overwrite: bool,
    ) -> CoreResult<PullResult> {
        let target = self.resolve_serial(serial).await?;
        let size = self
            .adb
            .pull_file(
                &target,
                remote_path,
                local_path,
                overwrite,
                Duration::from_secs(30),
            )
            .await?;
        Ok(PullResult {
            remote_path: remote_path.to_string(),
            local_path: local_path.display().to_string(),
            size_bytes: size,
            mode: "0600".into(),
        })
    }

    async fn push_file(
        &self,
        local_path: &Path,
        remote_path: &str,
        serial: Option<&str>,
    ) -> CoreResult<Value> {
        let target = self.resolve_serial(serial).await?;
        let size = self
            .adb
            .push_file(&target, local_path, remote_path, Duration::from_secs(60))
            .await
            .map_err(|e| classify_transport_error("Push file", e))?;
        Ok(json!({
            "action": "push_file",
            "local_path": local_path.display().to_string(),
            "remote_path": remote_path,
            "size_bytes": size,
        }))
    }

    async fn tap(
        &self,
        x: i32,
        y: i32,
        serial: Option<&str>,
        double_tap: bool,
        hold_s: f64,
        display_id: Option<u32>,
    ) -> CoreResult<Value> {
        let target = self.resolve_serial(serial).await?;

        // Prefer Helper DEX `inject_tap` for both display-0 and VirtualDisplay targets,
        // falling back to `adb shell input` ONLY if the helper failed BEFORE injecting input.
        if let Some(helper) = self.helper_for(&target).await {
            let hold_ms = ((hold_s * 1000.0).round() as u32).max(40);
            let helper_res: Result<Value, (bool, ProtocolError)> = if double_tap {
                match helper
                    .inject_tap(x, y, display_id, Duration::from_secs(8))
                    .await
                {
                    Ok(_) => {
                        tokio::time::sleep(Duration::from_millis(80)).await;
                        helper
                            .inject_tap(x, y, display_id, Duration::from_secs(8))
                            .await
                            .map_err(|e| (true, e))
                    }
                    Err(e) => Err((false, e)),
                }
            } else if hold_s >= 0.25 {
                helper
                    .inject_tap_with_hold(x, y, hold_ms, display_id, Duration::from_secs(10))
                    .await
                    .map_err(|e| (false, e))
            } else {
                helper
                    .inject_tap(x, y, display_id, Duration::from_secs(8))
                    .await
                    .map_err(|e| (false, e))
            };
            match helper_res {
                Ok(resp) => {
                    self.record_helper_success(&target, &helper);
                    return Ok(json!({
                        "transport": "helper_dex_input",
                        "x": x,
                        "y": y,
                        "double_tap": double_tap,
                        "hold_s": hold_s,
                        "display_id": display_id.unwrap_or(0),
                        "helper": resp,
                    }));
                }
                Err((first_tap_landed, err)) => {
                    self.record_helper_failure(&target, &err).await;
                    if first_tap_landed {
                        return Err(CoreError::unknown(
                            "INPUT_TRANSPORT_ERROR",
                            format!(
                                "Double tap failed on second tap after first tap landed: {err}"
                            ),
                        ));
                    }
                    if !mutating_error_allows_fallback(&err) {
                        return Err(classify_transport_error("Tap", err));
                    }
                }
            }
        }

        let xs = x.to_string();
        let ys = y.to_string();
        let disp_str = display_id.map(|d| d.to_string());
        let build_args = |tail: &[&str]| -> Vec<String> {
            let mut v = vec!["input".to_string()];
            if let Some(ref d) = disp_str {
                v.push("-d".to_string());
                v.push(d.clone());
            }
            v.extend(tail.iter().map(|s| (*s).to_string()));
            v
        };
        if hold_s >= 0.25 {
            let ms = (hold_s * 1000.0).round() as u64;
            let ms_s = ms.to_string();
            let args = build_args(&["swipe", &xs, &ys, &xs, &ys, &ms_s]);
            let refs: Vec<&str> = args.iter().map(String::as_str).collect();
            self.adb
                .shell(&target, &refs, Duration::from_secs(10))
                .await
                .map_err(|err| classify_transport_error("Tap", err))?;
        } else if double_tap {
            let args = build_args(&["tap", &xs, &ys]);
            let refs: Vec<&str> = args.iter().map(String::as_str).collect();
            self.adb
                .shell(&target, &refs, Duration::from_secs(8))
                .await
                .map_err(|err| classify_transport_error("Tap", err))?;
            tokio::time::sleep(Duration::from_millis(80)).await;
            self.adb
                .shell(&target, &refs, Duration::from_secs(8))
                .await
                .map_err(|err| {
                    CoreError::unknown(
                        "INPUT_TRANSPORT_ERROR",
                        format!("Double tap failed on second tap after first tap landed: {err}"),
                    )
                })?;
        } else {
            let args = build_args(&["tap", &xs, &ys]);
            let refs: Vec<&str> = args.iter().map(String::as_str).collect();
            self.adb
                .shell(&target, &refs, Duration::from_secs(8))
                .await
                .map_err(|err| classify_transport_error("Tap", err))?;
        }
        Ok(json!({
            "transport": "adb_input",
            "x": x,
            "y": y,
            "double_tap": double_tap,
            "hold_s": hold_s,
            "display_id": display_id.unwrap_or(0),
        }))
    }

    async fn swipe(
        &self,
        x1: i32,
        y1: i32,
        x2: i32,
        y2: i32,
        serial: Option<&str>,
        duration_s: f64,
        display_id: Option<u32>,
    ) -> CoreResult<Value> {
        let target = self.resolve_serial(serial).await?;
        let ms = (duration_s.clamp(0.05, 5.0) * 1000.0).round() as u64;
        if let Some(helper) = self.helper_for(&target).await {
            let steps = ((ms / 16).clamp(6, 60)) as usize;
            match helper
                .inject_drag(
                    x1,
                    y1,
                    x2,
                    y2,
                    steps,
                    ms as u32,
                    0,
                    display_id,
                    Duration::from_secs(12),
                )
                .await
            {
                Ok(resp) => {
                    self.record_helper_success(&target, &helper);
                    return Ok(json!({
                        "transport": "helper_dex_input",
                        "x1": x1,
                        "y1": y1,
                        "x2": x2,
                        "y2": y2,
                        "duration_ms": ms,
                        "display_id": display_id.unwrap_or(0),
                        "helper": resp,
                    }));
                }
                Err(err) => {
                    self.record_helper_failure(&target, &err).await;
                    if !mutating_error_allows_fallback(&err) {
                        return Err(classify_transport_error("Swipe", err));
                    }
                }
            }
        }
        let (a, b, c, d, m) = (
            x1.to_string(),
            y1.to_string(),
            x2.to_string(),
            y2.to_string(),
            ms.to_string(),
        );
        let disp_str = display_id.map(|id| id.to_string());
        let mut args: Vec<&str> = vec!["input"];
        if let Some(ref disp) = disp_str {
            args.push("-d");
            args.push(disp.as_str());
        }
        args.extend_from_slice(&["swipe", &a, &b, &c, &d, &m]);
        if let Err(err) = self
            .adb
            .shell(&target, &args, Duration::from_secs(12))
            .await
        {
            return Err(classify_transport_error("Swipe", err));
        }
        Ok(json!({
            "transport": "adb_input",
            "x1": x1,
            "y1": y1,
            "x2": x2,
            "y2": y2,
            "duration_ms": ms,
            "display_id": display_id.unwrap_or(0),
        }))
    }

    async fn smooth_drag(
        &self,
        x1: i32,
        y1: i32,
        x2: i32,
        y2: i32,
        steps: usize,
        duration_s: f64,
        hold_before_up_ms: u32,
        display_id: Option<u32>,
        serial: Option<&str>,
    ) -> CoreResult<Value> {
        let target = self.resolve_serial(serial).await?;
        let ms = (duration_s.clamp(0.05, 8.0) * 1000.0).round() as u32;
        if self.enable_helper_dex {
            if let Some(helper) = self.helper_for(&target).await {
                if let Ok(mut plan) = build_ease_in_out_drag(x1, y1, x2, y2, ms, hold_before_up_ms)
                {
                    plan.display_id = display_id;
                    match helper
                        .inject_touch_plan(&plan, Duration::from_secs(12))
                        .await
                    {
                        Ok(resp) => {
                            self.record_helper_success(&target, &helper);
                            return Ok(json!({
                                "transport": "helper_dex_touch_plan",
                                "x1": x1,
                                "y1": y1,
                                "x2": x2,
                                "y2": y2,
                                "steps": plan.steps.len(),
                                "duration_ms": ms,
                                "hold_before_up_ms": hold_before_up_ms,
                                "display_id": display_id.unwrap_or(0),
                                "helper": resp,
                            }));
                        }
                        Err(err) => {
                            self.record_helper_failure(&target, &err).await;
                            if !mutating_error_allows_fallback(&err) {
                                return Err(classify_transport_error("Smooth drag", err));
                            }
                        }
                    }
                }
                match helper
                    .inject_drag(
                        x1,
                        y1,
                        x2,
                        y2,
                        steps.clamp(4, 90),
                        ms,
                        hold_before_up_ms,
                        display_id,
                        Duration::from_secs(12),
                    )
                    .await
                {
                    Ok(resp) => {
                        self.record_helper_success(&target, &helper);
                        return Ok(json!({
                            "transport": "helper_dex_multitouch",
                            "x1": x1,
                            "y1": y1,
                            "x2": x2,
                            "y2": y2,
                            "steps": steps,
                            "duration_ms": ms,
                            "hold_before_up_ms": hold_before_up_ms,
                            "display_id": display_id.unwrap_or(0),
                            "helper": resp,
                        }));
                    }
                    Err(err) => {
                        self.record_helper_failure(&target, &err).await;
                        if !mutating_error_allows_fallback(&err) {
                            return Err(classify_transport_error("Smooth drag", err));
                        }
                    }
                }
            }
        }
        // Fallback: non-fling pure-ADB `input motionevent` sequence (checking exit-0 "Unknown command").
        if hold_before_up_ms > 0 && display_id.is_none() {
            let me_cmd = agent_android_protocol::build_motionevent_scroll_shell(
                x1,
                y1,
                x2,
                y2,
                steps.clamp(4, 16),
            );
            match self
                .adb
                .shell(&target, &[&me_cmd], Duration::from_secs(12))
                .await
            {
                Ok(out) => {
                    if !agent_android_protocol::is_adb_unknown_command(&out) {
                        return Ok(json!({
                            "transport": "adb_motionevent",
                            "x1": x1,
                            "y1": y1,
                            "x2": x2,
                            "y2": y2,
                            "duration_ms": ms,
                            "non_fling": true,
                            "display_id": 0,
                        }));
                    }
                }
                Err(err) => {
                    return Err(classify_transport_error("Smooth drag", err));
                }
            }
        }
        self.swipe(x1, y1, x2, y2, Some(&target), duration_s, display_id)
            .await
    }

    async fn pinch(
        &self,
        cx: i32,
        cy: i32,
        scale: f64,
        rotate_deg: f64,
        steps: usize,
        duration_s: f64,
        display_id: Option<u32>,
        serial: Option<&str>,
    ) -> CoreResult<Value> {
        let target = self.resolve_serial(serial).await?;
        let geom = self.get_verified_geometry(Some(&target), display_id).await?;
        let min_dim = geom.width.min(geom.height) as f64;
        let base_r = (min_dim * 0.16).max(40.0);
        let clamped_scale = scale.clamp(0.25, 3.5);
        let start_r = if clamped_scale >= 1.0 {
            base_r * 0.55
        } else {
            base_r
        };
        let end_r = (start_r * clamped_scale).clamp(24.0, min_dim * 0.44);
        let ms = (duration_s.clamp(0.08, 8.0) * 1000.0).round() as u32;
        let clamped_steps = steps.clamp(4, 60);

        // Primary fast path: live scrcpy multi-touch control socket when active on default display
        if display_id.is_none() {
            if let Some(stream) = self.ensure_scrcpy_stream(&target).await {
                if stream.control_enabled() {
                    let waypoints =
                        pinch_plan(cx, cy, clamped_scale, rotate_deg, geom, clamped_steps);
                    let step_delay =
                        Duration::from_millis((u64::from(ms) / clamped_steps as u64).max(5));
                    match stream.send_pinch(&waypoints, step_delay).await {
                        Ok(()) => {
                            return Ok(json!({
                                "transport": "scrcpy_multitouch",
                                "cx": cx,
                                "cy": cy,
                                "scale": clamped_scale,
                                "rotate_deg": rotate_deg,
                                "steps": clamped_steps,
                                "duration_ms": ms,
                                "display_id": 0,
                            }));
                        }
                        Err(err) => {
                            if !mutating_error_allows_fallback(&err) {
                                return Err(classify_transport_error("Pinch", err));
                            }
                        }
                    }
                }
            }
        }

        let helper = self.helper_for(&target).await.ok_or_else(|| {
            CoreError::coded(
                "HELPER_UNAVAILABLE",
                "Multi-touch pinch requires embedded helper DEX or live scrcpy stream.",
            )
        })?;
        if let Ok(mut plan) =
            build_multi_finger_pinch(cx, cy, start_r * 2.0, end_r * 2.0, 2, ms, Some(rotate_deg))
        {
            plan.display_id = display_id;
            match helper
                .inject_touch_plan(&plan, Duration::from_secs(12))
                .await
            {
                Ok(resp) => {
                    self.record_helper_success(&target, &helper);
                    return Ok(json!({
                        "transport": "helper_dex_touch_plan",
                        "cx": cx,
                        "cy": cy,
                        "scale": clamped_scale,
                        "rotate_deg": rotate_deg,
                        "steps": clamped_steps,
                        "duration_ms": ms,
                        "display_id": display_id.unwrap_or(0),
                        "helper": resp,
                    }));
                }
                Err(err) => {
                    self.record_helper_failure(&target, &err).await;
                    if !mutating_error_allows_fallback(&err) {
                        return Err(classify_transport_error("Pinch", err));
                    }
                }
            }
        }
        let resp = helper
            .inject_pinch(
                cx,
                cy,
                start_r,
                end_r,
                rotate_deg,
                clamped_steps,
                ms,
                display_id,
                Duration::from_secs(12),
            )
            .await
            .map_err(|e| classify_transport_error("Pinch", e))?;
        Ok(json!({
            "transport": "helper_dex_multitouch",
            "cx": cx,
            "cy": cy,
            "scale": clamped_scale,
            "rotate_deg": rotate_deg,
            "steps": clamped_steps,
            "duration_ms": ms,
            "display_id": display_id.unwrap_or(0),
            "helper": resp,
        }))
    }

    async fn set_progress(
        &self,
        coords: Option<(i32, i32)>,
        value: f32,
        display_id: Option<u32>,
        serial: Option<&str>,
    ) -> CoreResult<Value> {
        let target = self.resolve_serial(serial).await?;
        let helper = self.helper_for(&target).await.ok_or_else(|| {
            CoreError::coded(
                "HELPER_UNAVAILABLE",
                "Direct SeekBar ACTION_SET_PROGRESS requires embedded helper DEX.",
            )
        })?;
        let resp = helper
            .set_progress(coords, value, display_id, Duration::from_secs(8))
            .await
            .map_err(|e| classify_transport_error("Set progress", e))?;
        Ok(json!({
            "transport": "helper_set_progress",
            "value": resp.get("value").cloned().unwrap_or(json!(value)),
            "requested": value,
            "display_id": display_id.unwrap_or(0),
            "helper": resp,
        }))
    }

    async fn inject_touch_plan(&self, plan: &TouchPlan, serial: Option<&str>) -> CoreResult<Value> {
        plan.validate()
            .map_err(|msg| CoreError::coded("TOUCH_PLAN_INVALID", msg))?;
        let target = self.resolve_serial(serial).await?;
        let helper = self.helper_for(&target).await.ok_or_else(|| {
            CoreError::coded(
                "HELPER_UNAVAILABLE",
                "multi_touch TouchPlan injection requires embedded helper DEX v4.",
            )
        })?;
        let resp = helper
            .inject_touch_plan(plan, Duration::from_secs(15))
            .await
            .map_err(|e| classify_transport_error("Touch plan", e))?;
        Ok(json!({
            "transport": "helper_dex_touch_plan",
            "step_count": plan.steps.len(),
            "pointers": plan.pointer_count(),
            "duration_ms": plan.duration_ms(),
            "display_id": plan.display_id.unwrap_or(0),
            "helper": resp,
        }))
    }

    async fn uhid_key(
        &self,
        stroke: &KeyStroke,
        count: u32,
        hold_s: f64,
        display_id: Option<u32>,
        serial: Option<&str>,
    ) -> CoreResult<Value> {
        let usage = android_key_to_hid_usage(stroke.keycode).ok_or_else(|| {
            CoreError::coded(
                "UHID_UNSUPPORTED_KEY",
                format!(
                    "Key '{}' (keycode {}) has no USB HID keyboard usage mapping.",
                    stroke.canonical, stroke.keycode
                ),
            )
        })?;
        let mut mod_mask = 0u8;
        if (stroke.metastate & 0x1000) != 0 {
            mod_mask |= agent_android_protocol::HID_MOD_LEFT_CTRL;
        }
        if (stroke.metastate & 0x01) != 0 {
            mod_mask |= agent_android_protocol::HID_MOD_LEFT_SHIFT;
        }
        if (stroke.metastate & 0x02) != 0 {
            mod_mask |= agent_android_protocol::HID_MOD_LEFT_ALT;
        }
        if (stroke.metastate & 0x10000) != 0 {
            mod_mask |= agent_android_protocol::HID_MOD_LEFT_GUI;
        }

        let target = self.resolve_serial(serial).await?;
        let Some(helper) = self.helper_for(&target).await else {
            let mut res = self
                .press_key(stroke, Some(&target), count, hold_s, display_id)
                .await?;
            if let Some(m) = res.as_object_mut() {
                m.insert("uhid_fallback".into(), Value::Bool(true));
                m.insert(
                    "fallback_reason".into(),
                    Value::String("HELPER_UNAVAILABLE".into()),
                );
            }
            return Ok(res);
        };

        let uhid_id = 1u32;
        let already_created = self
            .uhid_created
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .contains(&(target.clone(), uhid_id));
        if !already_created {
            if let Err(err) = helper
                .uhid_create_on_display(
                    uhid_id,
                    "keyboard",
                    "agent-android-kbd",
                    display_id,
                    Duration::from_secs(5),
                )
                .await
            {
                if err.code() == "UHID_UNAVAILABLE" {
                    let mut res = self
                        .press_key(stroke, Some(&target), count, hold_s, display_id)
                        .await?;
                    if let Some(m) = res.as_object_mut() {
                        m.insert("uhid_fallback".into(), Value::Bool(true));
                        m.insert(
                            "fallback_reason".into(),
                            Value::String("UHID_UNAVAILABLE".into()),
                        );
                    }
                    return Ok(res);
                }
                return Err(CoreError::Protocol(err));
            }
            self.uhid_created
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .insert((target.clone(), uhid_id));
        }

        let hold_dur = Duration::from_secs_f64(hold_s.clamp(0.01, 2.0));
        let n = count.clamp(1, 50);
        let down = build_keyboard_report(mod_mask, &[usage]);
        let up = build_keyboard_report(0, &[]);
        let mut send_res: CoreResult<()> = Ok(());
        let mut any_pressed = false;
        for i in 0..n {
            if let Err(e) = helper
                .uhid_input(uhid_id, &down, Duration::from_secs(4))
                .await
            {
                send_res = if i > 0 || any_pressed {
                    Err(CoreError::unknown(
                        "UHID_INPUT_ERROR",
                        format!("UHID key press failed mid-sequence: {e}"),
                    ))
                } else {
                    Err(classify_transport_error("UHID key", e))
                };
                break;
            }
            any_pressed = true;
            tokio::time::sleep(hold_dur).await;
            if let Err(e) = helper
                .uhid_input(uhid_id, &up, Duration::from_secs(4))
                .await
            {
                send_res = Err(CoreError::unknown(
                    "UHID_INPUT_ERROR",
                    format!("UHID key release failed after key down: {e}"),
                ));
                break;
            }
        }
        if send_res.is_err() {
            // Best-effort release + destroy kernel UHID device BEFORE removing from `uhid_created`
            // so a key can never remain stuck down and invisible to `release_all_inputs()`/`close()`.
            let _ = helper
                .uhid_input(uhid_id, &up, Duration::from_secs(2))
                .await;
            let _ = helper.uhid_destroy(uhid_id, Duration::from_secs(3)).await;
            self.uhid_created
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(&(target.clone(), uhid_id));
        }
        send_res?;
        Ok(json!({
            "transport": "helper_uhid_keyboard",
            "key": stroke.canonical,
            "keycode": stroke.keycode,
            "hid_usage": usage,
            "count": n,
            "display_id": display_id.unwrap_or(0),
            "uhid_fallback": false,
        }))
    }

    async fn uhid_mouse(
        &self,
        buttons: u8,
        dx: i8,
        dy: i8,
        wheel: i8,
        pan: i8,
        display_id: Option<u32>,
        serial: Option<&str>,
    ) -> CoreResult<Value> {
        let target = self.resolve_serial(serial).await?;
        let Some(helper) = self.helper_for(&target).await else {
            return self
                .uhid_mouse_fallback(
                    buttons,
                    dx,
                    dy,
                    wheel,
                    pan,
                    display_id,
                    &target,
                    "HELPER_UNAVAILABLE",
                )
                .await;
        };
        let uhid_id = 2u32;
        let already_created = self
            .uhid_created
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .contains(&(target.clone(), uhid_id));
        if !already_created {
            if let Err(err) = helper
                .uhid_create_on_display(
                    uhid_id,
                    "mouse",
                    "agent-android-mouse",
                    display_id,
                    Duration::from_secs(5),
                )
                .await
            {
                if err.code() == "UHID_UNAVAILABLE" {
                    return self
                        .uhid_mouse_fallback(
                            buttons,
                            dx,
                            dy,
                            wheel,
                            pan,
                            display_id,
                            &target,
                            "UHID_UNAVAILABLE",
                        )
                        .await;
                }
                return Err(CoreError::Protocol(err));
            }
            self.uhid_created
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .insert((target.clone(), uhid_id));
        }
        let report = build_mouse_report(buttons, dx, dy, wheel, pan);
        let release = build_mouse_report(0, 0, 0, 0, 0);
        let mut send_res: CoreResult<()> = helper
            .uhid_input(uhid_id, &report, Duration::from_secs(4))
            .await
            .map(|_| ())
            .map_err(|e| classify_transport_error("UHID mouse", e));
        if send_res.is_ok() && buttons != 0 {
            send_res = helper
                .uhid_input(uhid_id, &release, Duration::from_secs(4))
                .await
                .map(|_| ())
                .map_err(|e| {
                    CoreError::unknown(
                        "UHID_INPUT_ERROR",
                        format!("UHID mouse button release failed after press: {e}"),
                    )
                });
        }
        if send_res.is_err() {
            // Best-effort release + destroy kernel UHID device BEFORE removing from `uhid_created`.
            let _ = helper
                .uhid_input(uhid_id, &release, Duration::from_secs(2))
                .await;
            let _ = helper.uhid_destroy(uhid_id, Duration::from_secs(3)).await;
            self.uhid_created
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(&(target.clone(), uhid_id));
        }
        send_res?;
        Ok(json!({
            "transport": "helper_uhid_mouse",
            "buttons": buttons,
            "dx": dx,
            "dy": dy,
            "wheel": wheel,
            "pan": pan,
            "display_id": display_id.unwrap_or(0),
            "uhid_fallback": false,
        }))
    }

    async fn send_input_fast_events(
        &self,
        events: &[InputFastEvent],
        serial: Option<&str>,
    ) -> CoreResult<()> {
        if events.is_empty() {
            return Ok(());
        }
        let target = self.resolve_serial(serial).await?;
        let sent = self.send_input_fast_batch(&target, events).await;
        if sent.is_err() && events.iter().all(InputFastEvent::is_release) {
            // A finger must not stay down because its channel is gone. This releases everything
            // over the command channel, past an open circuit breaker.
            return self.release_all_inputs(Some(&target)).await;
        }
        sent
    }

    async fn audio_listen(
        &self,
        duration_ms: u64,
        sample_rate: u32,
        channels: u16,
        serial: Option<&str>,
    ) -> CoreResult<(Vec<u8>, AudioFormat, u32)> {
        self.audio_listen_with_source(duration_ms, sample_rate, channels, None, serial)
            .await
    }

    async fn audio_listen_with_source(
        &self,
        duration_ms: u64,
        sample_rate: u32,
        channels: u16,
        source: Option<&str>,
        serial: Option<&str>,
    ) -> CoreResult<(Vec<u8>, AudioFormat, u32)> {
        let target = self.resolve_serial(serial).await?;
        let sdk_raw = self
            .shell_optional(&target, &["getprop", "ro.build.version.sdk"], 4)
            .await;
        let api_level = sdk_raw.trim().parse::<u32>().unwrap_or(0);
        if api_level > 0 && api_level < 30 {
            return Err(CoreError::coded(
                "AUDIO_UNSUPPORTED",
                format!(
                    "Device audio capture requires Android 11+ (API 30+), found API {api_level}."
                ),
            ));
        }
        let helper = self.helper_for(&target).await.ok_or_else(|| {
            CoreError::coded(
                "HELPER_UNAVAILABLE",
                "Audio capture requires embedded helper DEX.",
            )
        })?;
        let start_resp = helper
            .audio_stream_start_with_source(
                sample_rate,
                channels.min(u8::MAX as u16) as u8,
                source,
                Duration::from_secs(6),
            )
            .await?;
        let stream_res: CoreResult<(Vec<u8>, AudioFormat)> = async {
            let secret = helper.active_secret_bytes().ok_or_else(|| {
                CoreError::coded(
                    "AUDIO_HANDSHAKE_FAILED",
                    "Helper audio channel requires active binary handshake secret.",
                )
            })?;
            let sock_name = start_resp
                .get("socket")
                .and_then(Value::as_str)
                .ok_or_else(|| {
                    CoreError::coded(
                        "AUDIO_STREAM_FAILED",
                        "Helper audio_stream_start did not return a socket name.",
                    )
                })?;
            let service = if sock_name.starts_with("localabstract:") {
                sock_name.to_string()
            } else {
                format!("localabstract:{sock_name}")
            };
            let stream = self
                .adb
                .open_service_stream(&target, &service, Duration::from_secs(5))
                .await?;
            let cap_ms = duration_ms.clamp(100, 30_000);
            let audio = HelperAudioClient::from_stream_with_capacity(
                stream,
                &secret,
                Duration::from_secs(5),
                (cap_ms as u32).saturating_add(1000),
            )
            .await?;
            tokio::time::sleep(Duration::from_millis(cap_ms)).await;
            let pcm = audio.snapshot_pcm(Some(cap_ms as u32));
            let fmt = audio.format();
            audio.close();
            Ok((pcm, fmt))
        }
        .await;
        // Always stop the helper's AudioRecord session even if socket open/handshake fails.
        let _ = helper.audio_stream_stop(Duration::from_secs(3)).await;
        let (pcm, fmt) = stream_res?;
        Ok((pcm, fmt, api_level))
    }

    async fn vdisplay_op(
        &self,
        action: &str,
        display_id: Option<u32>,
        width: u32,
        height: u32,
        dpi: u32,
        serial: Option<&str>,
    ) -> CoreResult<Value> {
        let target = self.resolve_serial(serial).await?;
        let helper = self.helper_for(&target).await.ok_or_else(|| {
            CoreError::coded(
                "HELPER_UNAVAILABLE",
                "Headless VirtualDisplay requires embedded helper DEX.",
            )
        })?;
        match action.trim().to_ascii_lowercase().as_str() {
            "create" => helper
                .vdisplay_create(width, height, dpi, Duration::from_secs(10))
                .await
                .map_err(|e| classify_transport_error("VirtualDisplay create", e)),
            "capture" => {
                let id = display_id.ok_or_else(|| {
                    CoreError::coded("INVALID_PARAMS", "vdisplay capture requires display_id.")
                })?;
                Ok(helper.vdisplay_capture(id, Duration::from_secs(10)).await?)
            }
            "handoff" => {
                let id = display_id.ok_or_else(|| {
                    CoreError::coded("INVALID_PARAMS", "vdisplay handoff requires display_id.")
                })?;
                helper
                    .vdisplay_handoff(id, Duration::from_secs(10))
                    .await
                    .map_err(|e| classify_transport_error("VirtualDisplay handoff", e))
            }
            "park" => {
                let id = display_id.ok_or_else(|| {
                    CoreError::coded("INVALID_PARAMS", "vdisplay park requires display_id.")
                })?;
                helper
                    .vdisplay_park(id, true, Duration::from_secs(10))
                    .await
                    .map_err(|e| classify_transport_error("VirtualDisplay park", e))
            }
            "unpark" => {
                let id = display_id.ok_or_else(|| {
                    CoreError::coded("INVALID_PARAMS", "vdisplay unpark requires display_id.")
                })?;
                helper
                    .vdisplay_park(id, false, Duration::from_secs(10))
                    .await
                    .map_err(|e| classify_transport_error("VirtualDisplay unpark", e))
            }
            "destroy" => {
                let id = display_id.ok_or_else(|| {
                    CoreError::coded("INVALID_PARAMS", "vdisplay destroy requires display_id.")
                })?;
                helper
                    .vdisplay_destroy(id, Duration::from_secs(10))
                    .await
                    .map_err(|e| classify_transport_error("VirtualDisplay destroy", e))
            }
            "list" => Ok(helper.vdisplay_list(Duration::from_secs(10)).await?),
            other => Err(CoreError::coded(
                "INVALID_PARAMS",
                format!(
                    "Unsupported vdisplay action '{other}' (expected create|capture|handoff|park|unpark|destroy|list)."
                ),
            )),
        }
    }

    async fn press_key(
        &self,
        stroke: &KeyStroke,
        serial: Option<&str>,
        count: u32,
        hold_s: f64,
        display_id: Option<u32>,
    ) -> CoreResult<Value> {
        let target = self.resolve_serial(serial).await?;
        let n = count.clamp(1, 50);

        // Prefer Helper DEX `InputManager.injectInputEvent` for both display-0 and
        // VirtualDisplay-targeted keys (single keys and modifier combos), falling back to
        // `adb shell input` ONLY if the first key failed BEFORE injection could occur.
        if let Some(helper) = self.helper_for(&target).await {
            let hold_ms = ((hold_s * 1000.0).round() as u32).max(15);
            let mut helper_err: Option<(u32, ProtocolError)> = None;
            for i in 0..n {
                if let Err(err) = helper
                    .inject_key_on_display(
                        stroke.keycode,
                        stroke.metastate,
                        hold_ms,
                        display_id,
                        Duration::from_secs(5),
                    )
                    .await
                {
                    helper_err = Some((i, err));
                    break;
                }
            }
            match helper_err {
                None => {
                    self.record_helper_success(&target, &helper);
                    return Ok(json!({
                        "transport": "helper_input",
                        "key": stroke.canonical,
                        "keycode": stroke.keycode,
                        "count": n,
                        "display_id": display_id.unwrap_or(0),
                    }));
                }
                Some((sent_count, err)) => {
                    self.record_helper_failure(&target, &err).await;
                    if sent_count > 0 {
                        return Err(CoreError::unknown(
                            "INPUT_TRANSPORT_ERROR",
                            format!(
                                "Key event failed after {sent_count}/{n} press(es) landed: {err}"
                            ),
                        ));
                    }
                    if !mutating_error_allows_fallback(&err) {
                        return Err(classify_transport_error("Key event", err));
                    }
                }
            }
        }

        let kc = stroke.keycode.to_string();
        let disp_str = display_id.map(|id| id.to_string());
        for i in 0..n {
            let res = if !stroke.modifier_keycodes.is_empty() {
                let mut combo: Vec<String> = stroke
                    .modifier_keycodes
                    .iter()
                    .map(|m| m.to_string())
                    .collect();
                combo.push(kc.clone());
                let mut refs: Vec<&str> = vec!["input"];
                if let Some(ref disp) = disp_str {
                    refs.push("-d");
                    refs.push(disp.as_str());
                }
                refs.push("keycombination");
                for item in &combo {
                    refs.push(item.as_str());
                }
                self.adb.shell(&target, &refs, Duration::from_secs(8)).await
            } else if hold_s >= 0.35 {
                let mut refs: Vec<&str> = vec!["input"];
                if let Some(ref disp) = disp_str {
                    refs.push("-d");
                    refs.push(disp.as_str());
                }
                refs.extend_from_slice(&["keyevent", "--longpress", &kc]);
                self.adb.shell(&target, &refs, Duration::from_secs(8)).await
            } else {
                let mut refs: Vec<&str> = vec!["input"];
                if let Some(ref disp) = disp_str {
                    refs.push("-d");
                    refs.push(disp.as_str());
                }
                refs.extend_from_slice(&["keyevent", &kc]);
                self.adb.shell(&target, &refs, Duration::from_secs(8)).await
            };
            if let Err(err) = res {
                if i > 0 {
                    return Err(CoreError::unknown(
                        "INPUT_TRANSPORT_ERROR",
                        format!("Key event failed after {i}/{n} press(es) landed: {err}"),
                    ));
                }
                return Err(classify_transport_error("Key event", err));
            }
        }
        Ok(json!({
            "transport": "adb_input",
            "key": stroke.canonical,
            "keycode": stroke.keycode,
            "count": n,
            "display_id": display_id.unwrap_or(0),
        }))
    }

    async fn press_button(
        &self,
        button: &str,
        serial: Option<&str>,
        hold_s: f64,
        display_id: Option<u32>,
    ) -> CoreResult<Value> {
        let kc = resolve_button_keycode(button)?;
        let stroke = KeyStroke {
            keycode: kc,
            metastate: 0,
            modifier_keycodes: Vec::new(),
            canonical: button.trim().to_ascii_lowercase(),
        };
        let mut res = self
            .press_key(&stroke, serial, 1, hold_s, display_id)
            .await?;
        if let Some(obj) = res.as_object_mut() {
            obj.insert("button".into(), Value::String(stroke.canonical));
        }
        Ok(res)
    }

    async fn rotate_screen(&self, direction: &str, serial: Option<&str>) -> CoreResult<Value> {
        let target = self.resolve_serial(serial).await?;
        let d = direction.trim().to_ascii_lowercase();
        let rot_val = match d.as_str() {
            "portrait" | "0" => "0",
            "landscape" | "left" | "90" => "1",
            "portrait_reversed" | "reverse_portrait" | "upside_down" | "180" => "2",
            "right" | "landscape_reversed" | "270" => "3",
            other => {
                return Err(CoreError::coded(
                    "INVALID_PARAMS",
                    format!(
                        "Unsupported rotate direction '{other}' (expected portrait|portrait_reversed|landscape|left|right|0|90|180|270)"
                    ),
                ));
            }
        };

        let has_snap = { self.rotation_snapshots.lock().await.contains_key(&target) };
        if !has_snap {
            // Release `rotation_snapshots` lock during ADB reads and propagate read errors so
            // transient failures never record `None` and delete real user rotation settings on close().
            let orig_accel = self
                .adb
                .get_setting(&target, "system", "accelerometer_rotation")
                .await
                .map_err(|e| classify_transport_error("Read rotation setting", e))?;
            let orig_rot = self
                .adb
                .get_setting(&target, "system", "user_rotation")
                .await
                .map_err(|e| classify_transport_error("Read rotation setting", e))?;
            self.rotation_snapshots
                .lock()
                .await
                .entry(target.clone())
                .or_insert((orig_accel, orig_rot));
        }
        let accel_verified = self
            .put_setting_verified("system", "accelerometer_rotation", "0", Some(&target))
            .await?;
        let rot_verified = self
            .put_setting_verified("system", "user_rotation", rot_val, Some(&target))
            .await?;
        Ok(json!({
            "direction": d,
            "user_rotation": rot_val,
            "verified": accel_verified && rot_verified,
        }))
    }

    async fn type_text(
        &self,
        text: &str,
        serial: Option<&str>,
        type_method: &str,
        clear: bool,
        submit: bool,
        verify: bool,
    ) -> CoreResult<Value> {
        self.type_text_inner(
            text,
            serial,
            type_method,
            clear,
            submit,
            verify,
            None,
            false,
        )
        .await
    }

    async fn type_text_with_options(
        &self,
        text: &str,
        submit: bool,
        method: &str,
        display_id: Option<u32>,
        no_clipboard_no_argv: bool,
        serial: Option<&str>,
    ) -> CoreResult<Value> {
        if no_clipboard_no_argv {
            self.typed_secrets.remember(text);
        }
        self.type_text_inner(
            text,
            serial,
            method,
            false,
            submit,
            true,
            display_id,
            no_clipboard_no_argv,
        )
        .await
    }

    async fn is_keyboard_shown(&self, serial: Option<&str>) -> CoreResult<bool> {
        let target = self.resolve_serial(serial).await?;
        let out = self
            .shell_optional(&target, &["dumpsys", "input_method"], 4)
            .await;
        Ok(parse_ime_shown(&out))
    }

    async fn arm_post_action_frame_barrier(&self, serial: Option<&str>) {
        let Ok(target) = self.resolve_serial(serial).await else {
            return;
        };
        if let Some(stream) = self
            .scrcpy_streams
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&target)
            .cloned()
        {
            let seq = stream.latest_frame_seq();
            self.scrcpy_frame_barriers
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .insert(target.clone(), seq);
        }
        if let Some(video) = self.helper_videos.lock().await.get(&target).cloned() {
            let seq = video.latest_frame_seq();
            self.helper_video_barriers
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .insert(target, seq);
        }
    }

    async fn collapse_statusbar(&self, serial: Option<&str>) -> CoreResult<()> {
        let target = self.resolve_serial(serial).await?;
        let _ = self
            .adb
            .shell(
                &target,
                &["cmd", "statusbar", "collapse"],
                Duration::from_secs(5),
            )
            .await;
        Ok(())
    }

    async fn open_notifications(&self, serial: Option<&str>) -> CoreResult<Value> {
        let target = self.resolve_serial(serial).await?;
        self.adb
            .shell(
                &target,
                &["cmd", "statusbar", "expand-notifications"],
                Duration::from_secs(6),
            )
            .await
            .map_err(|e| classify_transport_error("Open notifications", e))?;
        Ok(json!({
            "action": "open_notifications",
            "opened": true,
        }))
    }

    async fn check_binder_ready(&self, serial: Option<&str>) -> CoreResult<bool> {
        let target = self.resolve_serial(serial).await?;
        let (boot, win, pkg, inp, disp) = tokio::join!(
            self.shell_optional(&target, &["getprop", "sys.boot_completed"], 4),
            self.shell_optional(&target, &["service", "check", "window"], 4),
            self.shell_optional(&target, &["service", "check", "package"], 4),
            self.shell_optional(&target, &["service", "check", "input"], 4),
            self.shell_optional(&target, &["service", "check", "display"], 4),
        );
        let booted = boot.trim() == "1";
        let services_ok = [&win, &pkg, &inp, &disp]
            .iter()
            .all(|s| !s.to_ascii_lowercase().contains("not found") && !s.trim().is_empty());
        Ok(booted && services_ok)
    }

    async fn send_keep_awake_heartbeat(&self, serial: Option<&str>) -> CoreResult<bool> {
        let target = self.resolve_serial(serial).await?;
        let st = self.get_status(Some(&target)).await?;
        if st.locked {
            return Ok(false);
        }
        let stroke = KeyStroke {
            keycode: KEYCODE_UNKNOWN,
            metastate: 0,
            modifier_keycodes: Vec::new(),
            canonical: "unknown".into(),
        };
        self.press_key(&stroke, Some(&target), 1, 0.02, None)
            .await?;
        Ok(true)
    }

    async fn launch_app(
        &self,
        package: Option<&str>,
        component: Option<&str>,
        uri: Option<&str>,
        kill_existing: bool,
        clear_task: bool,
        display_id: Option<u32>,
        serial: Option<&str>,
    ) -> CoreResult<Value> {
        let target = self.resolve_serial(serial).await?;
        let disp_str = display_id.map(|id| id.to_string());
        if let Some(u) = uri {
            let normalized_uri = normalize_uri_scheme(u);
            let mut args: Vec<&str> = vec!["am", "start", "-W"];
            if let Some(ref disp) = disp_str {
                args.push("--display");
                args.push(disp.as_str());
            }
            args.extend_from_slice(&["-a", "android.intent.action.VIEW", "-d", &normalized_uri]);
            let out = self
                .adb
                .shell_merged(&target, &args, Duration::from_secs(12))
                .await
                .map_err(|e| classify_transport_error("Launch app", e))?;
            if let Some(err_line) = detect_am_start_error(&out) {
                return Err(CoreError::coded(
                    "APP_LAUNCH_FAILED",
                    format!("Failed to launch URI '{normalized_uri}': {err_line}"),
                ));
            }
            return Ok(json!({
                "action": "launch_app",
                "launched": "uri",
                "uri": normalized_uri,
                "display_id": display_id,
            }));
        }

        // Resolve multilingual app-name aliases (e.g. "설정"/"Settings" -> "com.android.settings")
        let resolved_pkg_owned: Option<String> = package.map(|p| {
            let trimmed = p.trim();
            if !trimmed.contains('.') {
                resolve_app_alias(trimmed)
                    .map(ToString::to_string)
                    .unwrap_or_else(|| trimmed.to_string())
            } else {
                trimmed.to_string()
            }
        });
        let eff_pkg = resolved_pkg_owned.as_deref();

        if let Some(pkg) = eff_pkg {
            if kill_existing {
                let _ = self
                    .adb
                    .shell(&target, &["am", "force-stop", pkg], Duration::from_secs(6))
                    .await;
            }
        }

        let resolved_comp = if let Some(c) = component {
            Some(c.to_string())
        } else if let Some(pkg) = eff_pkg {
            let out = self
                .shell_optional(
                    &target,
                    &[
                        "cmd",
                        "package",
                        "resolve-activity",
                        "--brief",
                        "-a",
                        "android.intent.action.MAIN",
                        "-c",
                        "android.intent.category.LAUNCHER",
                        pkg,
                    ],
                    6,
                )
                .await;
            out.lines()
                .rev()
                .map(str::trim)
                .find(|l| is_valid_android_component(l))
                .map(ToString::to_string)
        } else {
            None
        };

        if let Some(comp) = resolved_comp {
            let mut args: Vec<&str> = vec!["am", "start", "-W"];
            if kill_existing {
                args.push("-S");
                args.push("-f");
                args.push("0x10008000");
            } else if clear_task {
                args.push("-f");
                args.push("0x10008000");
            }
            if let Some(ref disp) = disp_str {
                args.push("--display");
                args.push(disp.as_str());
            }
            args.push("-n");
            args.push(&comp);
            let out = self
                .adb
                .shell_merged(&target, &args, Duration::from_secs(12))
                .await
                .map_err(|e| classify_transport_error("Launch app", e))?;
            if let Some(err_line) = detect_am_start_error(&out) {
                return Err(CoreError::coded(
                    "APP_LAUNCH_FAILED",
                    format!("Failed to launch component '{comp}': {err_line}"),
                ));
            }
            return Ok(json!({
                "action": "launch_app",
                "launched": "activity",
                "package": eff_pkg,
                "component": comp,
                "clear_task": clear_task || kill_existing,
                "display_id": display_id,
            }));
        }

        if let Some(pkg) = eff_pkg {
            let out = self
                .adb
                .shell_merged(
                    &target,
                    &[
                        "monkey",
                        "-p",
                        pkg,
                        "-c",
                        "android.intent.category.LAUNCHER",
                        "1",
                    ],
                    Duration::from_secs(12),
                )
                .await
                .map_err(|e| classify_transport_error("Launch app", e))?;
            if out.to_ascii_lowercase().contains("no activities found") {
                return Err(CoreError::coded(
                    "APP_LAUNCH_FAILED",
                    format!("No launchable activity found for package '{pkg}'."),
                ));
            }
            return Ok(json!({
                "action": "launch_app",
                "launched": "monkey",
                "package": pkg,
                "display_id": display_id,
            }));
        }

        Err(CoreError::coded(
            "INVALID_PARAMS",
            "launch_app requires package, component, or uri.",
        ))
    }

    async fn terminate_app(&self, package: &str, serial: Option<&str>) -> CoreResult<Value> {
        let target = self.resolve_serial(serial).await?;
        self.adb
            .shell(
                &target,
                &["am", "force-stop", package],
                Duration::from_secs(8),
            )
            .await
            .map_err(|e| classify_transport_error("Terminate app", e))?;
        Ok(json!({ "action": "terminate_app", "package": package, "stopped": true }))
    }

    async fn get_dnd(&self, serial: Option<&str>) -> CoreResult<Value> {
        let target = self.resolve_serial(serial).await?;
        let zen = self
            .adb
            .get_setting(&target, "global", "zen_mode")
            .await?
            .unwrap_or_else(|| "0".into());
        let mode = match zen.as_str() {
            "0" => "off",
            "1" => "priority",
            "2" => "none",
            "3" => "alarms",
            _ => "on",
        };
        Ok(json!({
            "enabled": zen != "0",
            "zen_mode": zen,
            "mode": mode,
        }))
    }

    async fn set_dnd(&self, mode: &str, serial: Option<&str>) -> CoreResult<Value> {
        let target = self.resolve_serial(serial).await?;
        let cleaned = mode.trim().to_ascii_lowercase();
        let expected_zen = match cleaned.as_str() {
            "off" => "0",
            "on" | "priority" => "1",
            "none" => "2",
            "alarms" => "3",
            other => {
                return Err(CoreError::coded(
                    "INVALID_PARAMS",
                    format!("Invalid DND mode '{other}'; expected on|off|priority|alarms|none."),
                ));
            }
        };

        let mut method = "cmd_notification";
        let mut verified = true;
        if self
            .adb
            .shell(
                &target,
                &["cmd", "notification", "set_dnd", &cleaned],
                Duration::from_secs(8),
            )
            .await
            .is_err()
        {
            verified = self
                .put_setting_verified("global", "zen_mode", expected_zen, Some(&target))
                .await?;
            method = "settings_zen_mode";
        }
        let mut state = self.get_dnd(Some(&target)).await?;
        if method == "settings_zen_mode"
            && state.get("zen_mode").and_then(Value::as_str) != Some(expected_zen)
        {
            return Err(CoreError::with_hint(
                "DND_UNSUPPORTED",
                "Device does not support shell DND switching (`cmd notification set_dnd` requires Android 10+ / API 29, and `settings put global zen_mode` was reverted by NotificationManagerService).",
                "Switch Do Not Disturb via Quick Settings on Android 8-9 devices.",
            ));
        }
        if let Some(obj) = state.as_object_mut() {
            obj.insert("method".into(), Value::String(method.into()));
            obj.insert("verified".into(), Value::Bool(verified));
        }
        Ok(state)
    }

    async fn get_setting(
        &self,
        namespace: &str,
        key: &str,
        serial: Option<&str>,
    ) -> CoreResult<Option<String>> {
        let target = self.resolve_serial(serial).await?;
        Ok(self.adb.get_setting(&target, namespace, key).await?)
    }

    async fn put_setting(
        &self,
        namespace: &str,
        key: &str,
        value: &str,
        serial: Option<&str>,
    ) -> CoreResult<()> {
        let target = self.resolve_serial(serial).await?;
        self.adb
            .put_setting(&target, namespace, key, value)
            .await
            .map_err(|e| classify_transport_error("Put setting", e))
    }

    async fn set_display_power(
        &self,
        power_on: bool,
        display_id: Option<u32>,
        serial: Option<&str>,
    ) -> CoreResult<Value> {
        let target = self.resolve_serial(serial).await?;
        let mode = if power_on { 2 } else { 0 };
        let disp = display_id.unwrap_or(0);

        if let Some(helper) = self.helper_for(&target).await {
            match helper
                .set_display_power(power_on, display_id, Duration::from_secs(6))
                .await
            {
                Ok(resp) => {
                    self.record_helper_success(&target, &helper);
                    return Ok(json!({
                        "action": "display_power",
                        "transport": "helper_dex",
                        "power_on": power_on,
                        "mode": mode,
                        "display_id": disp,
                        "helper": resp,
                    }));
                }
                Err(err) => {
                    self.record_helper_failure(&target, &err).await;
                    if err.code() == "INVALID_PARAMS" {
                        return Err(CoreError::Protocol(err));
                    }
                    if !mutating_error_allows_fallback(&err)
                        && err.code() != "DISPLAY_POWER_UNSUPPORTED"
                    {
                        return Err(classify_transport_error("Set display power", err));
                    }
                    if disp != 0 {
                        return Err(CoreError::Protocol(err));
                    }
                }
            }
        }

        if disp == 0 {
            if let Some(stream) = self.ensure_scrcpy_stream(&target).await {
                if stream.control_enabled() {
                    match stream.set_display_power(power_on).await {
                        Ok(()) => {
                            return Ok(json!({
                                "action": "display_power",
                                "transport": "scrcpy_control",
                                "power_on": power_on,
                                "mode": mode,
                                "display_id": 0,
                            }));
                        }
                        Err(err) => {
                            if !mutating_error_allows_fallback(&err) {
                                return Err(classify_transport_error("Set display power", err));
                            }
                        }
                    }
                }
            }
        }

        Err(CoreError::with_hint(
            "DISPLAY_POWER_UNSUPPORTED",
            format!(
                "Unable to set display power (power_on={power_on}, display_id={disp}) via helper DEX or scrcpy control."
            ),
            "Ensure helper DEX is available or scrcpy control stream is active for display 0.",
        ))
    }

    async fn probe_helper_capabilities(&self, serial: Option<&str>) -> Option<Value> {
        let target = self.resolve_serial(serial).await.ok()?;
        if let Some(cached) = self
            .helper_capabilities_cache
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&target)
            .cloned()
        {
            return Some(cached);
        }
        let helper = self.helper_for(&target).await?;
        match helper.ping(Duration::from_secs(3)).await {
            Ok(val) => {
                self.record_helper_success(&target, &helper);
                self.cache_helper_ping_capabilities(&target, &val);
                self.helper_capabilities_cache
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .get(&target)
                    .cloned()
            }
            Err(err) => {
                self.record_helper_failure(&target, &err).await;
                None
            }
        }
    }

    async fn helper_diagnostics(&self, serial: Option<&str>) -> Value {
        let Ok(target) = self.resolve_serial(serial).await else {
            return json!({});
        };
        if let Some(helper) = self.helper_for(&target).await {
            match helper.ping(Duration::from_secs(3)).await {
                Ok(val) => {
                    self.record_helper_success(&target, &helper);
                    self.cache_helper_ping_capabilities(&target, &val);
                }
                Err(err) => self.record_helper_failure(&target, &err).await,
            }
        }
        let timings = self
            .helper_timings_cache
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&target)
            .cloned();
        let breaker = self
            .helper_breakers
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&target)
            .map(HelperCircuitBreaker::snapshot)
            .unwrap_or_else(|| HelperCircuitBreaker::default().snapshot());
        let adbd_continuity = self.probe_adbd_pid(&target).await;
        json!({
            "helper_startup_timings": timings,
            "helper_circuit_breaker": breaker,
            "adbd_pid": adbd_continuity.get("current_pid").cloned().unwrap_or(Value::Null),
            "adbd_pid_continuity": adbd_continuity,
        })
    }

    async fn query_content_provider(
        &self,
        uri: &str,
        projection: &[String],
        where_clause: Option<&str>,
        serial: Option<&str>,
    ) -> CoreResult<Vec<String>> {
        let clean_uri = validate_content_provider_uri(uri)?;
        let target = self.resolve_serial(serial).await?;
        let mut args: Vec<String> =
            vec!["content".into(), "query".into(), "--uri".into(), clean_uri];
        if !projection.is_empty() {
            args.push("--projection".into());
            args.push(projection.join(":"));
        }
        if let Some(w) = where_clause.map(str::trim).filter(|s| !s.is_empty()) {
            args.push("--where".into());
            args.push(w.to_string());
        }
        let refs: Vec<&str> = args.iter().map(String::as_str).collect();
        let out = self
            .adb
            .shell(&target, &refs, Duration::from_secs(10))
            .await?;
        let rows: Vec<String> = out
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty() && !l.eq_ignore_ascii_case("no result found."))
            .map(ToString::to_string)
            .collect();
        Ok(rows)
    }

    async fn inspect_device_file(
        &self,
        path: &str,
        need_body: bool,
        serial: Option<&str>,
    ) -> CoreResult<Option<DeviceFileProbe>> {
        let clean_path = validate_device_eval_path(path)?;
        let target = self.resolve_serial(serial).await?;
        let stat_out = self
            .shell_optional(&target, &["stat", "-c", "%s", &clean_path], 6)
            .await;
        let Ok(size_bytes) = stat_out.trim().parse::<u64>() else {
            return Ok(None);
        };
        if !need_body {
            return Ok(Some(DeviceFileProbe {
                size_bytes,
                sha256: None,
                text_lossy: None,
            }));
        }
        let tmp_path = tempfile::Builder::new()
            .prefix("eval_file_")
            .tempfile_in(&self.runtime_dir)?
            .into_temp_path();
        self.adb
            .pull_file(
                &target,
                &clean_path,
                &tmp_path,
                true,
                Duration::from_secs(20),
            )
            .await?;
        let bytes = tokio::fs::read(&tmp_path).await?;
        let mut h = Sha256::new();
        h.update(&bytes);
        let sha_hex = format!("{:x}", h.finalize());
        Ok(Some(DeviceFileProbe {
            size_bytes: bytes.len() as u64,
            sha256: Some(sha_hex),
            text_lossy: Some(String::from_utf8_lossy(&bytes).to_string()),
        }))
    }

    async fn query_notifications(
        &self,
        serial: Option<&str>,
    ) -> CoreResult<Vec<NotificationEntry>> {
        let target = self.resolve_serial(serial).await?;
        let raw = self
            .shell_optional(&target, &["dumpsys", "notification", "--noredact"], 6)
            .await;
        Ok(parse_notifications(&raw))
    }

    async fn delete_setting(
        &self,
        namespace: &str,
        key: &str,
        serial: Option<&str>,
    ) -> CoreResult<()> {
        let target = self.resolve_serial(serial).await?;
        self.adb
            .delete_setting(&target, namespace, key)
            .await
            .map_err(|e| classify_transport_error("Delete setting", e))
    }

    async fn doctor_device(&self, serial: Option<&str>) -> CoreResult<Value> {
        let mut checks = serde_json::Map::new();
        let mut hints: Vec<String> = Vec::new();
        match self.adb.resolve_adb_path() {
            Ok(bin) => {
                checks.insert("adb_found".into(), Value::Bool(true));
                checks.insert("adb_path".into(), Value::String(bin.display().to_string()));
                if let Ok(v) = self.adb.adb_version().await {
                    checks.insert("adb_version".into(), Value::String(v));
                }
            }
            Err(err) => {
                checks.insert("adb_found".into(), Value::Bool(false));
                hints.push(err.hint().unwrap_or(&err.to_string()).to_string());
                return Ok(json!({ "ok": false, "checks": checks, "hints": hints }));
            }
        }

        let devices = match self.list_devices().await {
            Ok(d) => d,
            Err(err) => {
                checks.insert("adb_devices_ok".into(), Value::Bool(false));
                hints.push(err.to_string());
                return Ok(json!({ "ok": false, "checks": checks, "hints": hints }));
            }
        };
        checks.insert("adb_devices_ok".into(), Value::Bool(true));
        checks.insert("device_count".into(), Value::Number(devices.len().into()));

        let target = match self.resolve_serial(serial).await {
            Ok(t) => t,
            Err(err) => {
                checks.insert("device_resolved".into(), Value::Bool(false));
                hints.push(err.to_string());
                return Ok(
                    json!({ "ok": false, "checks": checks, "devices": devices, "hints": hints }),
                );
            }
        };

        checks.insert("device_resolved".into(), Value::Bool(true));
        checks.insert("serial".into(), Value::String(target.clone()));
        checks.insert("helper_dex_bundled".into(), Value::Bool(true));
        let has_scrcpy_jar = find_scrcpy_server_jar().is_some()
            || cached_scrcpy_jar_path(&self.scrcpy_cache_dir()).is_file();
        checks.insert("scrcpy_server_found".into(), Value::Bool(has_scrcpy_jar));

        let status = self.get_status(Some(&target)).await?;
        checks.insert("model".into(), json!(status.model));
        checks.insert("manufacturer".into(), json!(status.manufacturer));
        checks.insert("android_version".into(), json!(status.android_version));
        checks.insert("api_level".into(), json!(status.api_level));
        checks.insert("awake".into(), Value::Bool(status.awake));
        checks.insert("unlocked".into(), Value::Bool(!status.locked));
        checks.insert("flag_secure".into(), Value::Bool(status.flag_secure));
        checks.insert("geometry".into(), serde_json::to_value(status.geometry)?);

        // Binder readiness (`sys.boot_completed` + core services) & Xiaomi/ColorOS input-security check
        let (binder_ready, adbinput_prop) = tokio::join!(
            self.check_binder_ready(Some(&target)),
            self.shell_optional(&target, &["getprop", "persist.security.adbinput"], 4),
        );
        let binder_ok = binder_ready.unwrap_or(false);
        checks.insert("binder_ready".into(), Value::Bool(binder_ok));
        if !binder_ok {
            hints.push(
                "Android system binder services are not fully booted yet (sys.boot_completed != 1 or window/package/input/display service missing).".into(),
            );
        }
        let mfg_lower = status
            .manufacturer
            .as_deref()
            .unwrap_or("")
            .to_ascii_lowercase();
        let is_xiaomi_or_coloros = mfg_lower.contains("xiaomi")
            || mfg_lower.contains("redmi")
            || mfg_lower.contains("poco")
            || mfg_lower.contains("oppo")
            || mfg_lower.contains("oneplus")
            || mfg_lower.contains("realme");
        let adbinput_val = adbinput_prop.trim();
        if !adbinput_val.is_empty() {
            checks.insert(
                "persist_security_adbinput".into(),
                Value::String(adbinput_val.to_string()),
            );
        }
        if is_xiaomi_or_coloros && adbinput_val != "1" {
            checks.insert("oem_input_permission_warning".into(), Value::Bool(true));
            hints.push(
                "Xiaomi/HyperOS/ColorOS detected with persist.security.adbinput != 1: enable 'USB debugging (Security settings)' or 'Disable permission monitoring' in Developer Options if input injection fails with INJECT_EVENTS_DENIED.".into(),
            );
        }

        match self
            .dump_ax_tree(
                Some(&target),
                false,
                false,
                None,
                Some(Duration::from_secs(8)),
            )
            .await
        {
            Ok((ax_res, _toasts)) => {
                checks.insert("uiautomator_ax_ok".into(), Value::Bool(true));
                checks.insert("ax_source".into(), Value::String(ax_res.source));
                checks.insert(
                    "ax_node_count".into(),
                    Value::Number(ax_res.nodes.len().into()),
                );
            }
            Err(err) => {
                checks.insert("uiautomator_ax_ok".into(), Value::Bool(false));
                checks.insert(
                    "uiautomator_error".into(),
                    Value::String(err.code().to_string()),
                );
                if err.code() == "UIAUTOMATION_CONFLICT" {
                    let owner = self.detect_uiautomation_conflict(&target).await;
                    if owner.active {
                        checks.insert(
                            "uiautomation_conflict_owner".into(),
                            serde_json::to_value(owner)?,
                        );
                    }
                }
                hints.push(err.to_string());
            }
        }

        Ok(json!({
            "ok": true,
            "checks": checks,
            "status": status,
            "hints": hints,
        }))
    }

    fn capabilities(&self) -> Value {
        let has_adb = self.adb.resolve_adb_path().is_ok();
        let has_scrcpy = find_scrcpy_server_jar().is_some()
            || cached_scrcpy_jar_path(&self.scrcpy_cache_dir()).is_file();
        let has_ffmpeg = find_ffmpeg_bin().is_some();
        let live_stream_ready = !scrcpy_disabled_by_env() && has_scrcpy;
        let active_streams = self
            .scrcpy_streams
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .filter(|s| !s.nalu_metrics().closed)
            .count();
        let cached_caps = self
            .helper_capabilities_cache
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .next()
            .cloned();
        let uhid_available = cached_caps
            .as_ref()
            .and_then(|c| c.get("uhid_available"))
            .cloned()
            .unwrap_or(Value::Null);
        let audio_capture_supported = cached_caps
            .as_ref()
            .and_then(|c| c.get("audio_capture_supported"))
            .cloned()
            .unwrap_or(Value::Null);
        let video_channel_supported = cached_caps
            .as_ref()
            .and_then(|c| c.get("video_channel_supported"))
            .cloned()
            .unwrap_or(Value::Null);
        let aoa_otg_usb_available = discover_usb_aoa_devices()
            .map(|devs| !devs.is_empty())
            .unwrap_or(false);
        json!({
            "backend": self.backend_name(),
            "adb_tcp_5037_direct": true,
            "pure_rust_direct_adb": self.direct_mode,
            "pure_rust_direct_adb_supported": true,
            "usb_adb": if has_adb { "available" } else { "missing_adb" },
            "wireless_adb": if has_adb { "available" } else { "missing_adb" },
            "scrcpy_protocol_codecs": "v4_v5",
            "scrcpy_server_jar_found": has_scrcpy,
            "scrcpy_ffmpeg_found": has_ffmpeg,
            "scrcpy_builtin_h264_decoder": true,
            "scrcpy_live_stream_ready": live_stream_ready,
            "scrcpy_active_streams": active_streams,
            "helper_dex": if has_adb { "embedded_mit" } else { "missing_adb" },
            "helper_dex_multitouch": true,
            "helper_dex_vdisplay": true,
            "aoa_otg": aoa_otg_usb_available,
            "aoa_otg_usb_available": aoa_otg_usb_available,
            "uhid_available": uhid_available,
            "audio_capture_supported": audio_capture_supported,
            "video_channel_b": video_channel_supported,
            "video_channel_supported": video_channel_supported,
            "uiautomator_ax": if has_adb { "available" } else { "missing_adb" },
        })
    }

    async fn list_cameras(&self, serial: Option<&str>) -> CoreResult<Vec<CameraInfo>> {
        let target = self.resolve_serial(serial).await?;
        let mut scrcpy_available = false;
        if let Some(jar) = self.resolve_scrcpy_jar().await {
            scrcpy_available = true;
            if self
                .adb
                .push_file_readonly(
                    &target,
                    &jar,
                    SCRCPY_REMOTE_SERVER_JAR,
                    Duration::from_secs(15),
                )
                .await
                .is_ok()
            {
                let classpath_arg = format!("CLASSPATH={SCRCPY_REMOTE_SERVER_JAR}");
                if let Ok(out) = self
                    .adb
                    .shell(
                        &target,
                        &[
                            &classpath_arg,
                            "app_process",
                            "/",
                            "com.genymobile.scrcpy.Server",
                            SCRCPY_SERVER_VERSION,
                            "cleanup=false",
                            "list_cameras=true",
                            "list_camera_sizes=true",
                        ],
                        Duration::from_secs(8),
                    )
                    .await
                {
                    let parsed = parse_camera_list_output(&out);
                    if !parsed.is_empty() {
                        return Ok(parsed);
                    }
                }
            }
        }
        if let Some(scrcpy_bin) = find_in_path("scrcpy") {
            scrcpy_available = true;
            if let Ok(Ok(out)) = tokio::time::timeout(
                Duration::from_secs(8),
                agent_android_protocol::process::background_command(scrcpy_bin)
                    .kill_on_drop(true)
                    .args(["-s", &target, "--list-cameras", "--list-camera-sizes"])
                    .output(),
            )
            .await
            {
                let combined = format!(
                    "{}\n{}",
                    String::from_utf8_lossy(&out.stdout),
                    String::from_utf8_lossy(&out.stderr)
                );
                let parsed = parse_camera_list_output(&combined);
                if !parsed.is_empty() {
                    return Ok(parsed);
                }
            }
        }
        // Fallback: read-only `dumpsys media.camera` works on Android 5.0–16 without scrcpy or
        // Android 12+ camera mirroring support.
        if let Ok(dump) = self
            .adb
            .shell(
                &target,
                &["dumpsys", "media.camera"],
                Duration::from_secs(8),
            )
            .await
        {
            let parsed = parse_dumpsys_media_camera(&dump);
            if !parsed.is_empty() {
                return Ok(parsed);
            }
        }
        if scrcpy_available {
            return Ok(Vec::new());
        }
        Err(CoreError::with_hint(
            "SCRCPY_UNAVAILABLE",
            "Neither scrcpy-server.jar nor `scrcpy` binary is available, and `dumpsys media.camera` returned no cameras.",
            "Run `agent-android setup scrcpy --download` or install `scrcpy` on PATH.",
        ))
    }

    async fn release_all_inputs(&self, serial: Option<&str>) -> CoreResult<()> {
        let target = self.resolve_serial(serial).await?;
        let cached_uhid: Vec<u32> = {
            let mut set = self.uhid_created.lock().unwrap_or_else(|e| e.into_inner());
            let ids: Vec<u32> = set
                .iter()
                .filter(|(s, _)| s == &target)
                .map(|(_, id)| *id)
                .collect();
            for id in &ids {
                set.remove(&(target.clone(), *id));
            }
            ids
        };
        if !self.enable_helper_dex {
            return Err(CoreError::coded(
                "HELPER_UNAVAILABLE",
                "Nothing was released: the helper DEX that holds injected input is disabled.",
            ));
        }
        // An emergency stop must be sent, so an open circuit breaker does not count here.
        let helper = self.helper_client(&target).await;
        let mut released = helper.release_all().await;
        if released.as_ref().is_err_and(is_dropped_session) {
            // The session may have died unnoticed since its last use. Releasing twice is harmless.
            released = helper.release_all().await;
        }
        for uhid_id in cached_uhid {
            let _ = helper.uhid_destroy(uhid_id, Duration::from_secs(3)).await;
        }
        match released {
            Ok(_) => {
                self.record_helper_success(&target, &helper);
                Ok(())
            }
            Err(err) => {
                self.record_helper_failure(&target, &err).await;
                Err(classify_transport_error("release_all_inputs", err))
            }
        }
    }

    async fn close(&self) {
        let cached_uhid: Vec<(String, u32)> = self
            .uhid_created
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .drain()
            .collect();
        if !cached_uhid.is_empty() {
            let helper_pairs: Vec<(HelperDexClient, u32)> = {
                let helpers = self.helpers.lock().await;
                cached_uhid
                    .into_iter()
                    .filter_map(|(serial, uhid_id)| {
                        helpers.get(&serial).cloned().map(|h| (h, uhid_id))
                    })
                    .collect()
            };
            for (helper, uhid_id) in helper_pairs {
                let _ = helper.uhid_destroy(uhid_id, Duration::from_secs(2)).await;
            }
        }

        let streams: Vec<_> = self
            .scrcpy_streams
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .drain()
            .collect();
        self.scrcpy_stream_configs
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
        self.scrcpy_attached
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
        self.scrcpy_failed
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
        self.scrcpy_frame_barriers
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
        self.scrcpy_start_locks
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
        for (_, stream) in streams {
            if let Ok(owned) = Arc::try_unwrap(stream) {
                owned.close().await;
            }
        }

        let videos: Vec<_> = self.helper_videos.lock().await.drain().collect();
        self.helper_video_failed
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
        self.helper_video_barriers
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
        self.helper_video_start_locks
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
        for (_, video) in videos {
            video.close().await;
        }

        let fast_inputs: Vec<_> = self.input_fast_clients.lock().await.drain().collect();
        for (_, ifs) in fast_inputs {
            ifs.close().await;
        }
        let fast_slots: Vec<_> = self.helper_fast_clients.lock().await.drain().collect();
        for (_, slot) in fast_slots {
            slot.client.close().await;
        }
        self.helper_fast_unsupported
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear();

        let snaps: Vec<_> = self.rotation_snapshots.lock().await.drain().collect();
        for (serial, (accel, rot)) in snaps {
            if let Some(a) = accel {
                let _ = self
                    .put_setting_verified("system", "accelerometer_rotation", &a, Some(&serial))
                    .await;
            } else {
                let _ = self
                    .adb
                    .delete_setting(&serial, "system", "accelerometer_rotation")
                    .await;
            }
            if let Some(r) = rot {
                let _ = self
                    .put_setting_verified("system", "user_rotation", &r, Some(&serial))
                    .await;
            } else {
                let _ = self
                    .adb
                    .delete_setting(&serial, "system", "user_rotation")
                    .await;
            }
        }

        let helpers: Vec<_> = self.helpers.lock().await.drain().collect();
        for (_, helper) in helpers {
            let _ = helper.video_stream_stop(Duration::from_secs(2)).await;
            let _ = helper.input_fast_stop(Duration::from_secs(2)).await;
            helper.close().await;
        }
        self.helper_capabilities_cache
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
    }

    async fn video_mpa_channel(
        &self,
        serial: Option<&str>,
        codec: VideoCodec,
    ) -> Option<Arc<agent_android_protocol::mpa_pipe::MpaChannel>> {
        let target = self.resolve_serial(serial).await.ok()?;
        let opts = ScrcpyStreamOptions {
            codec,
            video_codec: codec.as_scrcpy_arg().to_string(),
            ..Default::default()
        };
        let stream = self
            .ensure_scrcpy_stream_with_options(&target, Some(&opts))
            .await?;
        Some(
            stream
                .mpa_hub()
                .channel(agent_android_protocol::mpa_pipe::MPA_CHANNEL_VIDEO),
        )
    }
}

/// Sanitize a CDP `webSocketDebuggerUrl` down to a strictly safe HTTP request-target path.
/// Rejects CRLF, control bytes, whitespace, traversal (`..`), and oversized paths to prevent
/// HTTP request splitting on the `localabstract:webview_devtools_remote_<pid>` socket.
pub(crate) fn sanitize_cdp_ws_path(ws_url: &str) -> Option<String> {
    let raw_path = if let Some((_, rest)) = ws_url.split_once("://") {
        let idx = rest.find('/')?;
        &rest[idx..]
    } else if ws_url.starts_with('/') {
        ws_url
    } else {
        return None;
    };
    if raw_path.is_empty()
        || raw_path.len() > 512
        || !raw_path.starts_with('/')
        || raw_path.contains("..")
        || raw_path
            .bytes()
            .any(|b| b <= 0x20 || b == 0x7f || b == b'\r' || b == b'\n')
    {
        return None;
    }
    Some(raw_path.to_string())
}

/// Strip query parameters and fragments (which frequently carry OAuth tokens, emails, or session
/// secrets) and redact any remaining PII before storing a WebView CDP target URL in AX output.
pub(crate) fn sanitize_cdp_target_url(raw_url: &str) -> String {
    let trimmed = raw_url.trim();
    let base = trimmed.split(['?', '#']).next().unwrap_or(trimmed).trim();
    crate::privacy::redact_text(
        base,
        false,
        crate::privacy::RedactionMode::Irreversible,
        None,
    )
    .0
}

/// Deterministic offline mock Android backend for fast zero-device testing.
#[derive(Debug, Clone)]
pub struct MockState {
    pub foreground_package: String,
    /// Activity reported in front; `None` means `<package>/.MainActivity`.
    pub foreground_activity: Option<String>,
    pub locked: bool,
    pub flag_secure: bool,
    pub in_call: bool,
    pub has_banner: bool,
    pub shade_expanded: bool,
    pub keyboard_shown: bool,
    pub display_power_on: bool,
    pub ime_bounds: Option<AxBounds>,
    pub geometry: ScreenGeometry,
    pub vdisplay_geometries: HashMap<u32, ScreenGeometry>,
    /// Fail the next geometry request for this secondary display, then use its normal geometry.
    pub mock_geometry_fail_once: Option<u32>,
    pub mock_approval_geometry_missing: bool,
    pub settings: HashMap<(String, String), String>,
    pub typed_text: String,
    pub toasts: Vec<String>,
    pub custom_ax_xml: Option<String>,
    pub mock_png_override: Option<Vec<u8>>,
    /// Frames returned by successive approval captures. The last frame stays.
    pub next_approval_png: VecDeque<Vec<u8>>,
    pub approval_capture_count: usize,
    pub action_log: Vec<Value>,
    pub mock_content_rows: HashMap<String, Vec<String>>,
    pub mock_device_files: HashMap<String, Vec<u8>>,
    pub mock_notifications: Vec<NotificationEntry>,
    pub mock_installed_packages: Vec<String>,
    pub mock_adbd_pid: String,
    pub mock_drop_first_put_keys: HashSet<(String, String)>,
    pub mock_set_progress_fail: bool,
    pub mock_slider_pct: Option<f64>,
    pub mock_uhid_unavailable: bool,
    pub mock_api_level: u32,
    pub mock_audio_pcm: Option<Vec<u8>>,
    pub mock_webview_cdp_eval_json: Option<String>,
    /// Screens for the coming AX dumps, one each. The last one stays.
    pub next_ax_xml: VecDeque<String>,
    pub mock_ax_fail: bool,
    /// Error code of a failing AX dump; `None` means `UIAUTOMATION_CONFLICT`.
    pub mock_ax_fail_code: Option<&'static str>,
    /// Fail AX dumps of this display only.
    pub mock_ax_fail_display: Option<u32>,
    pub mock_ax_truncated: bool,
    /// The connection drops during `uhid_key`: whether it reached the device is unknown.
    pub mock_hid_lost: bool,
}

impl Default for MockState {
    fn default() -> Self {
        let mut settings = HashMap::new();
        settings.insert(("global".into(), "zen_mode".into()), "0".into());
        settings.insert(
            ("global".into(), "stay_on_while_plugged_in".into()),
            "0".into(),
        );
        settings.insert(
            ("system".into(), "screen_off_timeout".into()),
            "60000".into(),
        );
        Self {
            foreground_package: "com.android.settings".into(),
            foreground_activity: None,
            locked: false,
            flag_secure: false,
            in_call: false,
            has_banner: false,
            shade_expanded: false,
            keyboard_shown: false,
            display_power_on: true,
            ime_bounds: None,
            geometry: ScreenGeometry::new(1080, 2400, 420, 0),
            vdisplay_geometries: HashMap::new(),
            mock_geometry_fail_once: None,
            mock_approval_geometry_missing: false,
            settings,
            typed_text: String::new(),
            toasts: Vec::new(),
            custom_ax_xml: None,
            mock_png_override: None,
            next_approval_png: VecDeque::new(),
            approval_capture_count: 0,
            action_log: Vec::new(),
            mock_content_rows: HashMap::new(),
            mock_device_files: HashMap::new(),
            mock_notifications: Vec::new(),
            mock_installed_packages: Vec::new(),
            mock_adbd_pid: "1001".into(),
            mock_drop_first_put_keys: HashSet::new(),
            mock_set_progress_fail: false,
            mock_slider_pct: None,
            mock_uhid_unavailable: false,
            mock_api_level: 35,
            mock_audio_pcm: None,
            mock_webview_cdp_eval_json: None,
            next_ax_xml: VecDeque::new(),
            mock_ax_fail: false,
            mock_ax_fail_code: None,
            mock_ax_fail_display: None,
            mock_ax_truncated: false,
            mock_hid_lost: false,
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct MockAndroidBackend {
    pub state: Arc<Mutex<MockState>>,
    video_channel: Arc<Mutex<Option<Arc<agent_android_protocol::mpa_pipe::MpaChannel>>>>,
    typed_secrets: TypedSecrets,
}

impl MockAndroidBackend {
    pub fn new() -> Self {
        Self::default()
    }

    /// Attach a mock VOXL MPA video channel so `serve-mirror --video-stream` and WebCodecs tests
    /// can stream synthetic encoded video units through `AndroidClient::video_mpa_channel`.
    pub fn attach_video_mpa_channel(
        &self,
        channel: Arc<agent_android_protocol::mpa_pipe::MpaChannel>,
    ) {
        *self.video_channel.lock().unwrap_or_else(|e| e.into_inner()) = Some(channel);
    }

    fn render_mock_png(&self) -> Vec<u8> {
        let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(ref custom) = st.mock_png_override {
            return custom.clone();
        }
        let img = RgbaImage::from_pixel(
            st.geometry.width.min(540),
            st.geometry.height.min(1200),
            Rgba([248, 249, 252, 255]),
        );
        let mut out = Vec::new();
        let _ =
            DynamicImage::ImageRgba8(img).write_to(&mut Cursor::new(&mut out), ImageFormat::Png);
        out
    }
}

#[async_trait]
impl AndroidBackend for MockAndroidBackend {
    fn bind_runtime_dir(&self, runtime_dir: &Path) {
        self.typed_secrets.bind(runtime_dir);
    }
    fn withhold_secrets(&self, texts: Vec<&mut String>) -> CoreResult<bool> {
        self.typed_secrets.withhold(texts)
    }
    fn backend_name(&self) -> &'static str {
        "mock"
    }

    fn is_mock(&self) -> bool {
        true
    }

    async fn list_devices(&self) -> CoreResult<Vec<AdbDevice>> {
        Ok(vec![AdbDevice {
            serial: MOCK_DEVICE_SERIAL.into(),
            state: "device".into(),
            transport: "mock".into(),
            model: Some("Mock_Pixel_9".into()),
            product: Some("mock_android".into()),
            device: Some("mock".into()),
            transport_id: Some("1".into()),
            usb: None,
            avd_name: None,
        }])
    }

    async fn list_mdns_services(&self) -> CoreResult<Vec<MdnsService>> {
        Ok(Vec::new())
    }

    async fn resolve_serial(&self, explicit: Option<&str>) -> CoreResult<String> {
        Ok(explicit
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(MOCK_DEVICE_SERIAL)
            .to_string())
    }

    async fn get_geometry(
        &self,
        _serial: Option<&str>,
        display_id: Option<u32>,
    ) -> CoreResult<ScreenGeometry> {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(id) = display_id {
            if st.mock_geometry_fail_once == Some(id) {
                st.mock_geometry_fail_once = None;
                return Err(CoreError::coded(
                    "GEOMETRY_UNAVAILABLE",
                    "Mock geometry unavailable once",
                ));
            }
            if let Some(&g) = st.vdisplay_geometries.get(&id) {
                return Ok(g);
            }
        }
        Ok(st.geometry)
    }

    async fn get_verified_geometry(
        &self,
        serial: Option<&str>,
        display_id: Option<u32>,
    ) -> CoreResult<ScreenGeometry> {
        if self.state.lock().unwrap_or_else(|e| e.into_inner()).mock_approval_geometry_missing {
            return Err(CoreError::coded("GEOMETRY_UNAVAILABLE", "Mock geometry unavailable"));
        }
        self.get_geometry(serial, display_id).await
    }

    async fn get_foreground_state(&self, _serial: Option<&str>) -> CoreResult<ForegroundState> {
        let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let fg = st.foreground_package.clone();
        let activity = st
            .foreground_activity
            .clone()
            .unwrap_or_else(|| format!("{fg}/.MainActivity"));
        Ok(ForegroundState {
            primary_package: Some(fg.clone()),
            primary_activity: Some(activity.clone()),
            visible_packages: vec![fg.clone()],
            focused_window: Some(activity),
            focused_package: Some(fg),
            source: "mock".into(),
        })
    }

    async fn get_flag_secure_state(&self, _serial: Option<&str>) -> CoreResult<FlagSecureState> {
        let sec = self
            .state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .flag_secure;
        Ok(FlagSecureState {
            flag_secure: sec,
            capture_blocked: sec,
            secure_windows: if sec {
                vec!["SecureWindow".into()]
            } else {
                vec![]
            },
            surfaceflinger_secure: false,
            secure_layers: vec![],
        })
    }

    async fn get_status(&self, serial: Option<&str>) -> CoreResult<DeviceStatus> {
        let target = self.resolve_serial(serial).await?;
        let st = self.state.lock().unwrap_or_else(|e| e.into_inner()).clone();
        let fg = self.get_foreground_state(Some(&target)).await?;
        let fs = self.get_flag_secure_state(Some(&target)).await?;
        Ok(DeviceStatus {
            serial: target,
            physical_serial: Some(MOCK_DEVICE_SERIAL.into()),
            transport: "mock".into(),
            state: "device".into(),
            model: Some("Mock_Pixel_9".into()),
            manufacturer: Some("Google".into()),
            android_version: Some("15".into()),
            api_level: Some(35),
            awake: !st.locked,
            locked: st.locked,
            biometric_prompt: false,
            auth_required: st.locked,
            flag_secure: st.flag_secure,
            capture_blocked: st.flag_secure,
            foreground_package: Some(st.foreground_package.clone()),
            visible_packages: vec![st.foreground_package],
            in_call: st.in_call,
            has_banner: st.has_banner || st.shade_expanded,
            geometry: st.geometry,
            foreground: fg,
            flag_secure_details: fs,
            auth: agent_android_protocol::AuthState {
                locked: st.locked,
                biometric_prompt: false,
                auth_required: st.locked,
                lock_reasons: if st.locked {
                    vec!["mock:locked".into()]
                } else {
                    vec![]
                },
                biometric_reasons: vec![],
                credential_type: None,
            },
            call: agent_android_protocol::CallState {
                in_call: st.in_call,
                state: if st.in_call { "ringing" } else { "idle" }.into(),
                ringing: st.in_call,
                offhook: false,
                phone_states: Default::default(),
                telecom_calls: vec![],
                is_voip: false,
            },
            banner: agent_android_protocol::BannerState {
                has_banner: st.has_banner || st.shade_expanded,
                has_pinned_heads_up: st.has_banner,
                shade_expanded: st.shade_expanded,
                banner_windows: vec![],
                reasons: vec![],
            },
        })
    }

    async fn list_apps(
        &self,
        _serial: Option<&str>,
        query: Option<&str>,
        include_system: bool,
    ) -> CoreResult<Vec<AppInfo>> {
        let custom = self
            .state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .mock_installed_packages
            .clone();
        let all = if custom.is_empty() {
            vec![
                AppInfo {
                    package: "com.android.settings".into(),
                    apk_path: Some("/system/priv-app/Settings.apk".into()),
                    is_system: true,
                },
                AppInfo {
                    package: "com.android.chrome".into(),
                    apk_path: Some("/data/app/chrome.apk".into()),
                    is_system: false,
                },
                AppInfo {
                    package: "com.kakao.talk".into(),
                    apk_path: Some("/data/app/kakaotalk.apk".into()),
                    is_system: false,
                },
                AppInfo {
                    package: "com.google.android.youtube".into(),
                    apk_path: Some("/data/app/youtube.apk".into()),
                    is_system: false,
                },
            ]
        } else {
            custom
                .into_iter()
                .map(|pkg| AppInfo {
                    apk_path: Some(format!("/data/app/{pkg}.apk")),
                    is_system: pkg.starts_with("com.android."),
                    package: pkg,
                })
                .collect()
        };
        let q = query.map(|s| s.trim().to_ascii_lowercase());
        Ok(all
            .into_iter()
            .filter(|a| include_system || !a.is_system)
            .filter(|a| {
                q.as_deref()
                    .map(|needle| {
                        needle.is_empty() || a.package.to_ascii_lowercase().contains(needle)
                    })
                    .unwrap_or(true)
            })
            .collect())
    }

    async fn capture_approval_screen(
        &self,
        _serial: Option<&str>,
        display_id: Option<u32>,
    ) -> CoreResult<ScreenCapture> {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        st.approval_capture_count += 1;
        if let Some(next) = st.next_approval_png.pop_front() {
            st.mock_png_override = Some(next);
        }
        let g = display_id.and_then(|id| st.vdisplay_geometries.get(&id).copied()).unwrap_or(st.geometry);
        // Small uniform PNG for synthetic screens without an explicit picture. Its aspect
        // ratio still follows the capture display and its pixels stand in for the AX fixture.
        let png_bytes = if st.flag_secure {
            Vec::new()
        } else if let Some(png) = &st.mock_png_override {
            png.clone()
        } else {
            let width = g.width.min(120);
            let height = (u64::from(g.height) * u64::from(width) / u64::from(g.width.max(1))).max(1) as u32;
            let img = RgbaImage::from_pixel(width, height, Rgba([248, 249, 252, 255]));
            let mut png = Vec::new();
            DynamicImage::ImageRgba8(img)
                .write_to(&mut Cursor::new(&mut png), ImageFormat::Png)
                .map_err(|_| CoreError::coded("PNG_ENCODE_ERROR", "Could not encode mock picture."))?;
            png
        };
        Ok(ScreenCapture {
            png_bytes,
            width: g.width,
            height: g.height,
            capture_format: "mock_approval_png".into(),
            geometry: g,
            flag_secure: st.flag_secure,
            capture_blocked: st.flag_secure,
            foreground_package: Some(st.foreground_package.clone()),
            secure_windows: Vec::new(),
        })
    }

    async fn capture_screen(
        &self,
        _serial: Option<&str>,
        _prefer_raw: bool,
        display_id: Option<u32>,
        _timeout: Option<Duration>,
    ) -> CoreResult<ScreenCapture> {
        let st = self.state.lock().unwrap_or_else(|e| e.into_inner()).clone();
        if st.flag_secure {
            return Ok(ScreenCapture {
                png_bytes: Vec::new(),
                width: st.geometry.width,
                height: st.geometry.height,
                capture_format: "blocked".into(),
                geometry: st.geometry,
                flag_secure: true,
                capture_blocked: true,
                foreground_package: Some(st.foreground_package),
                secure_windows: vec!["SecureWindow".into()],
            });
        }
        let png = self.render_mock_png();
        let (w, h) = match image::load_from_memory(&png) {
            Ok(img) if st.mock_png_override.is_some() => img.dimensions(),
            _ => (st.geometry.width, st.geometry.height),
        };
        let capture = ScreenCapture {
            png_bytes: png,
            width: w,
            height: h,
            capture_format: if display_id.is_some() {
                "mock_vdisplay_png".into()
            } else {
                "mock_png".into()
            },
            geometry: st.geometry,
            flag_secure: false,
            capture_blocked: false,
            foreground_package: Some(st.foreground_package),
            secure_windows: vec![],
        };
        cover_secret_fields(self, &self.typed_secrets, capture, _serial, display_id).await
    }

    async fn dump_ax_tree(
        &self,
        _serial: Option<&str>,
        interactive_only: bool,
        include_empty: bool,
        display_id: Option<u32>,
        _timeout: Option<Duration>,
    ) -> CoreResult<(AxDumpResult, Vec<String>)> {
        let st = {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(next) = st.next_ax_xml.pop_front() {
                st.custom_ax_xml = Some(next);
            }
            st.clone()
        };
        if st.mock_ax_fail || (display_id.is_some() && display_id == st.mock_ax_fail_display) {
            return Err(CoreError::coded(
                st.mock_ax_fail_code.unwrap_or("UIAUTOMATION_CONFLICT"),
                "Mock AX dump failed",
            ));
        }
        let xml_src = st.custom_ax_xml.as_deref().unwrap_or(MOCK_SETTINGS_XML);
        let cdp_enabled = webview_cdp_enabled_by_env() || st.mock_webview_cdp_eval_json.is_some();
        let parsed = parse_uiautomator_dump(
            xml_src,
            if cdp_enabled { false } else { interactive_only },
            include_empty,
        )?;
        let empty_webview_bounds = if cdp_enabled {
            parsed
                .nodes
                .iter()
                .find(|n| n.class_name.contains("WebView") && n.child_count == 0)
                .map(|n| n.bounds)
        } else {
            None
        };
        let mut nodes: Vec<AxNode> = parsed.nodes;
        if interactive_only && cdp_enabled {
            nodes.retain(|n| n.is_interactive() || n.tappable);
        }
        if let Some(wb) = empty_webview_bounds {
            if let Some(ref eval_json) = st.mock_webview_cdp_eval_json {
                let cdp_nodes =
                    parse_webview_cdp_dom_eval_json(eval_json, &st.foreground_package, Some(wb));
                nodes.extend(cdp_nodes);
            }
        }
        if !st.typed_text.is_empty() {
            for n in &mut nodes {
                if n.role == "input" && !n.password {
                    n.text = st.typed_text.clone();
                    n.label = st.typed_text.clone();
                }
            }
        }
        if let Some(pct) = st.mock_slider_pct {
            for n in &mut nodes {
                if n.role == "slider" || n.class_name.contains("SeekBar") {
                    n.range_min = Some(0.0);
                    n.range_max = Some(100.0);
                    n.range_current = Some(pct);
                }
            }
        }
        self.typed_secrets.masked(
            AxDumpResult {
                nodes,
                source: "mock".into(),
                raw_xml: Some(xml_src.to_string()),
                foreground_package: Some(st.foreground_package),
                flag_secure: st.flag_secure,
                ime_bounds: st.ime_bounds.or(parsed.ime_bounds),
                truncated: st.mock_ax_truncated,
            },
            st.toasts,
        )
    }

    async fn pull_file(
        &self,
        remote_path: &str,
        local_path: &Path,
        _serial: Option<&str>,
        overwrite: bool,
    ) -> CoreResult<PullResult> {
        if local_path.exists() && !overwrite {
            return Err(CoreError::coded("FILE_EXISTS", "Destination exists."));
        }
        if let Some(p) = local_path.parent() {
            std::fs::create_dir_all(p)?;
        }
        let bytes: Vec<u8> = {
            let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(custom) = st.mock_device_files.get(remote_path) {
                custom.clone()
            } else {
                format!("mock-pulled:{remote_path}\n").into_bytes()
            }
        };
        std::fs::write(local_path, &bytes)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(local_path, std::fs::Permissions::from_mode(0o600));
        }
        Ok(PullResult {
            remote_path: remote_path.into(),
            local_path: local_path.display().to_string(),
            size_bytes: bytes.len() as u64,
            mode: "0600".into(),
        })
    }

    async fn push_file(
        &self,
        local_path: &Path,
        remote_path: &str,
        _serial: Option<&str>,
    ) -> CoreResult<Value> {
        agent_android_protocol::validate_remote_push_path(remote_path)?;
        let size = std::fs::metadata(local_path)?.len();
        Ok(json!({
            "action": "push_file",
            "local_path": local_path.display().to_string(),
            "remote_path": remote_path,
            "size_bytes": size,
            "mock": true,
        }))
    }

    async fn tap(
        &self,
        x: i32,
        y: i32,
        _serial: Option<&str>,
        double_tap: bool,
        hold_s: f64,
        display_id: Option<u32>,
    ) -> CoreResult<Value> {
        let ev = json!({
            "transport": "mock",
            "x": x,
            "y": y,
            "double_tap": double_tap,
            "hold_s": hold_s,
            "display_id": display_id.unwrap_or(0),
        });
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .action_log
            .push(ev.clone());
        Ok(ev)
    }

    async fn swipe(
        &self,
        x1: i32,
        y1: i32,
        x2: i32,
        y2: i32,
        _serial: Option<&str>,
        duration_s: f64,
        display_id: Option<u32>,
    ) -> CoreResult<Value> {
        let ev = json!({
            "transport": "mock",
            "x1": x1,
            "y1": y1,
            "x2": x2,
            "y2": y2,
            "duration_s": duration_s,
            "display_id": display_id.unwrap_or(0),
        });
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .action_log
            .push(ev.clone());
        Ok(ev)
    }

    async fn smooth_drag(
        &self,
        x1: i32,
        y1: i32,
        x2: i32,
        y2: i32,
        steps: usize,
        duration_s: f64,
        hold_before_up_ms: u32,
        display_id: Option<u32>,
        _serial: Option<&str>,
    ) -> CoreResult<Value> {
        let ev = json!({
            "transport": "mock_multitouch",
            "x1": x1,
            "y1": y1,
            "x2": x2,
            "y2": y2,
            "steps": steps,
            "duration_s": duration_s,
            "hold_before_up_ms": hold_before_up_ms,
            "display_id": display_id.unwrap_or(0),
        });
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if st.mock_slider_pct.is_some() {
            // Simulate closed-loop slider drag moving proportionally toward `x2` within any SeekBar bounds
            let xml_src = st.custom_ax_xml.as_deref().unwrap_or(MOCK_SETTINGS_XML);
            if let Ok(parsed) = parse_uiautomator_dump(xml_src, false, true) {
                if let Some(slider) = parsed
                    .nodes
                    .iter()
                    .find(|n| n.role == "slider" || n.class_name.contains("SeekBar"))
                {
                    let inset = (slider.bounds.width / 16).min(24);
                    let x_start = slider.bounds.x + inset;
                    let x_end = slider.bounds.x + slider.bounds.width - inset;
                    let span = (x_end - x_start).max(1) as f64;
                    let pct = ((f64::from(x2 - x_start) / span) * 100.0).clamp(0.0, 100.0);
                    st.mock_slider_pct = Some(pct);
                }
            }
        }
        st.action_log.push(ev.clone());
        Ok(ev)
    }

    async fn pinch(
        &self,
        cx: i32,
        cy: i32,
        scale: f64,
        rotate_deg: f64,
        steps: usize,
        duration_s: f64,
        display_id: Option<u32>,
        _serial: Option<&str>,
    ) -> CoreResult<Value> {
        let ev = json!({
            "transport": "mock_multitouch",
            "cx": cx,
            "cy": cy,
            "scale": scale,
            "rotate_deg": rotate_deg,
            "steps": steps,
            "duration_s": duration_s,
            "display_id": display_id.unwrap_or(0),
        });
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .action_log
            .push(ev.clone());
        Ok(ev)
    }

    async fn set_progress(
        &self,
        coords: Option<(i32, i32)>,
        value: f32,
        display_id: Option<u32>,
        _serial: Option<&str>,
    ) -> CoreResult<Value> {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if st.mock_set_progress_fail {
            return Err(CoreError::coded(
                "NO_PROGRESS_NODE",
                "Mock set_progress disabled for closed-loop slider fallback.",
            ));
        }
        st.mock_slider_pct = Some(f64::from(value).clamp(0.0, 100.0));
        let ev = json!({
            "action": "set_progress",
            "transport": "mock_set_progress",
            "coords": coords,
            "value": value,
            "display_id": display_id.unwrap_or(0),
        });
        st.action_log.push(ev.clone());
        Ok(ev)
    }

    async fn inject_touch_plan(
        &self,
        plan: &TouchPlan,
        _serial: Option<&str>,
    ) -> CoreResult<Value> {
        plan.validate()
            .map_err(|msg| CoreError::coded("TOUCH_PLAN_INVALID", msg))?;
        let ev = json!({
            "action": "multi_touch",
            "transport": "mock_touch_plan",
            "step_count": plan.steps.len(),
            "pointers": plan.pointer_count(),
            "duration_ms": plan.duration_ms(),
            "display_id": plan.display_id.unwrap_or(0),
        });
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .action_log
            .push(ev.clone());
        Ok(ev)
    }

    async fn send_input_fast_events(
        &self,
        events: &[InputFastEvent],
        _serial: Option<&str>,
    ) -> CoreResult<()> {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        st.action_log.push(json!({
            "action": "send_input_fast",
            "transport": "mock_input_fast",
            "event_count": events.len(),
            "events": events.iter().map(|e| json!([e.kind, e.action])).collect::<Vec<_>>(),
        }));
        Ok(())
    }

    async fn uhid_key(
        &self,
        stroke: &KeyStroke,
        count: u32,
        hold_s: f64,
        display_id: Option<u32>,
        serial: Option<&str>,
    ) -> CoreResult<Value> {
        let usage = android_key_to_hid_usage(stroke.keycode).ok_or_else(|| {
            CoreError::coded(
                "UHID_UNSUPPORTED_KEY",
                format!(
                    "Key '{}' (keycode {}) has no USB HID keyboard usage mapping.",
                    stroke.canonical, stroke.keycode
                ),
            )
        })?;
        if self
            .state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .mock_hid_lost
        {
            return Err(CoreError::unknown("TIMEOUT", "Mock HID connection dropped"));
        }
        let unavailable = self
            .state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .mock_uhid_unavailable;
        if unavailable {
            let mut res = self
                .press_key(stroke, serial, count, hold_s, display_id)
                .await?;
            if let Some(m) = res.as_object_mut() {
                m.insert("uhid_fallback".into(), Value::Bool(true));
                m.insert(
                    "fallback_reason".into(),
                    Value::String("UHID_UNAVAILABLE".into()),
                );
            }
            return Ok(res);
        }
        let ev = json!({
            "action": "uhid_key",
            "transport": "mock_uhid_keyboard",
            "key": stroke.canonical,
            "keycode": stroke.keycode,
            "hid_usage": usage,
            "count": count.clamp(1, 50),
            "uhid_fallback": false,
        });
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .action_log
            .push(ev.clone());
        Ok(ev)
    }

    async fn uhid_mouse(
        &self,
        buttons: u8,
        dx: i8,
        dy: i8,
        wheel: i8,
        pan: i8,
        _display_id: Option<u32>,
        _serial: Option<&str>,
    ) -> CoreResult<Value> {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if st.mock_uhid_unavailable {
            return Err(CoreError::coded(
                "UHID_UNAVAILABLE",
                "Mock UHID device unavailable (/dev/uhid permission denied).",
            ));
        }
        let ev = json!({
            "action": "uhid_mouse",
            "transport": "mock_uhid_mouse",
            "buttons": buttons,
            "dx": dx,
            "dy": dy,
            "wheel": wheel,
            "pan": pan,
        });
        st.action_log.push(ev.clone());
        Ok(ev)
    }

    async fn audio_listen(
        &self,
        duration_ms: u64,
        sample_rate: u32,
        channels: u16,
        _serial: Option<&str>,
    ) -> CoreResult<(Vec<u8>, AudioFormat, u32)> {
        let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if st.mock_api_level < 30 {
            return Err(CoreError::coded(
                "AUDIO_UNSUPPORTED",
                format!(
                    "Device audio capture requires Android 11+ (API 30+), found API {}.",
                    st.mock_api_level
                ),
            ));
        }
        let fmt = AudioFormat {
            sample_rate: if sample_rate == 0 {
                AUDIO_SAMPLE_RATE
            } else {
                sample_rate
            },
            channels: if channels == 0 {
                AUDIO_CHANNELS
            } else {
                channels
            },
        };
        let pcm = if let Some(ref custom) = st.mock_audio_pcm {
            custom.clone()
        } else {
            vec![0u8; fmt.bytes_for_ms(duration_ms.clamp(100, 30_000))]
        };
        Ok((pcm, fmt, st.mock_api_level))
    }

    async fn vdisplay_op(
        &self,
        action: &str,
        display_id: Option<u32>,
        width: u32,
        height: u32,
        dpi: u32,
        _serial: Option<&str>,
    ) -> CoreResult<Value> {
        let act = action.trim().to_ascii_lowercase();
        let id = display_id.unwrap_or(2);
        let ev = match act.as_str() {
            "create" => {
                self.state
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .vdisplay_geometries
                    .insert(id, ScreenGeometry::new(width, height, dpi, 0));
                json!({ "ok": true, "mock": true, "display_id": id, "width": width, "height": height, "dpi": dpi })
            }
            "capture" => {
                json!({ "ok": true, "mock": true, "display_id": id, "width": width, "height": height, "png_base64": "" })
            }
            "handoff" => json!({ "ok": true, "mock": true, "display_id": id, "moved_tasks": 1 }),
            "park" => json!({ "ok": true, "mock": true, "display_id": id, "hidden": true }),
            "unpark" => json!({ "ok": true, "mock": true, "display_id": id, "hidden": false }),
            "destroy" => {
                self.state
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .vdisplay_geometries
                    .remove(&id);
                json!({ "ok": true, "mock": true, "display_id": id, "removed_tasks": 1 })
            }
            "list" => {
                json!({ "ok": true, "mock": true, "displays": [{ "display_id": id, "width": width, "height": height, "dpi": dpi }] })
            }
            other => {
                return Err(CoreError::coded(
                    "INVALID_PARAMS",
                    format!("Unsupported vdisplay action '{other}'."),
                ));
            }
        };
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .action_log
            .push(ev.clone());
        Ok(ev)
    }

    async fn press_key(
        &self,
        stroke: &KeyStroke,
        _serial: Option<&str>,
        count: u32,
        _hold_s: f64,
        display_id: Option<u32>,
    ) -> CoreResult<Value> {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if stroke.keycode == KEYCODE_BACK
            || stroke.keycode == agent_android_protocol::KEYCODE_ESCAPE
        {
            st.keyboard_shown = false;
            st.ime_bounds = None;
        }
        let ev = json!({
            "transport": "mock",
            "key": stroke.canonical,
            "keycode": stroke.keycode,
            "count": count,
            "display_id": display_id.unwrap_or(0),
        });
        st.action_log.push(ev.clone());
        Ok(ev)
    }

    async fn press_button(
        &self,
        button: &str,
        _serial: Option<&str>,
        _hold_s: f64,
        display_id: Option<u32>,
    ) -> CoreResult<Value> {
        let kc = resolve_button_keycode(button)?;
        let norm = button.trim().to_ascii_lowercase();
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if norm == "lock" || norm == "power" {
            st.locked = true;
        } else if norm == "back" {
            st.keyboard_shown = false;
        }
        let ev = json!({
            "transport": "mock",
            "button": norm,
            "keycode": kc,
            "display_id": display_id.unwrap_or(0),
        });
        st.action_log.push(ev.clone());
        Ok(ev)
    }

    async fn rotate_screen(&self, direction: &str, _serial: Option<&str>) -> CoreResult<Value> {
        let d = direction.trim().to_ascii_lowercase();
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if matches!(d.as_str(), "landscape" | "left" | "right" | "90" | "270")
            && st.geometry.width < st.geometry.height
        {
            st.geometry = ScreenGeometry::new(
                st.geometry.height,
                st.geometry.width,
                st.geometry.density_dpi,
                if matches!(d.as_str(), "right" | "270") {
                    270
                } else {
                    90
                },
            );
        } else if matches!(
            d.as_str(),
            "portrait_reversed" | "reverse_portrait" | "upside_down" | "180"
        ) {
            let (w, h) = (
                st.geometry.width.min(st.geometry.height),
                st.geometry.width.max(st.geometry.height),
            );
            st.geometry = ScreenGeometry::new(w, h, st.geometry.density_dpi, 180);
        } else if matches!(d.as_str(), "portrait" | "0") && st.geometry.width > st.geometry.height {
            st.geometry = ScreenGeometry::new(
                st.geometry.height,
                st.geometry.width,
                st.geometry.density_dpi,
                0,
            );
        }
        Ok(
            json!({ "direction": d, "orientation": st.geometry.orientation, "rotation": st.geometry.rotation, "verified": true }),
        )
    }

    async fn type_text(
        &self,
        text: &str,
        _serial: Option<&str>,
        _type_method: &str,
        clear: bool,
        submit: bool,
        verify: bool,
    ) -> CoreResult<Value> {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if clear {
            st.typed_text = text.to_string();
        } else {
            st.typed_text.push_str(text);
        }
        Ok(json!({
            "action": "type_text",
            "method": "mock_pasteboard",
            "length": text.chars().count(),
            "cleared": clear,
            "submitted": submit,
            "verified": if verify { Some(true) } else { None },
            "clipboard_restored": true,
        }))
    }

    async fn type_text_with_options(
        &self,
        text: &str,
        submit: bool,
        method: &str,
        display_id: Option<u32>,
        no_clipboard_no_argv: bool,
        _serial: Option<&str>,
    ) -> CoreResult<Value> {
        let m = method.trim().to_ascii_lowercase();
        if no_clipboard_no_argv && matches!(m.as_str(), "pasteboard" | "clipboard" | "argv") {
            return Err(CoreError::coded(
                "SECRET_TRANSPORT_UNSAFE",
                format!(
                    "Secret input refuses `{m}` transport; only ACTION_SET_TEXT or UHID is allowed."
                ),
            ));
        }
        if no_clipboard_no_argv {
            self.typed_secrets.remember(text);
        }
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        st.typed_text.push_str(text);
        let used_method = if no_clipboard_no_argv {
            "mock_action_set_text"
        } else {
            "mock_pasteboard"
        };
        Ok(json!({
            "action": "type_text",
            "method": used_method,
            "length": text.chars().count(),
            "cleared": false,
            "submitted": submit,
            "verified": true,
            "clipboard_restored": !no_clipboard_no_argv,
            "display_id": display_id.unwrap_or(0),
        }))
    }

    async fn is_keyboard_shown(&self, _serial: Option<&str>) -> CoreResult<bool> {
        Ok(self
            .state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .keyboard_shown)
    }

    async fn collapse_statusbar(&self, _serial: Option<&str>) -> CoreResult<()> {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        st.shade_expanded = false;
        st.has_banner = false;
        st.action_log
            .push(json!({ "action": "collapse_statusbar", "transport": "mock" }));
        Ok(())
    }

    async fn open_notifications(&self, _serial: Option<&str>) -> CoreResult<Value> {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        st.shade_expanded = true;
        let ev = json!({ "action": "open_notifications", "opened": true, "mock": true });
        st.action_log.push(ev.clone());
        Ok(ev)
    }

    async fn send_keep_awake_heartbeat(&self, _serial: Option<&str>) -> CoreResult<bool> {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if st.locked {
            return Ok(false);
        }
        st.action_log
            .push(json!({ "action": "keep_awake_heartbeat", "keycode": 0 }));
        Ok(true)
    }

    async fn launch_app(
        &self,
        package: Option<&str>,
        component: Option<&str>,
        uri: Option<&str>,
        kill_existing: bool,
        clear_task: bool,
        display_id: Option<u32>,
        _serial: Option<&str>,
    ) -> CoreResult<Value> {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(pkg) = package {
            st.foreground_package = pkg.to_string();
        }
        let ev = json!({
            "action": "launch_app",
            "package": package,
            "component": component,
            "uri": uri,
            "kill_existing": kill_existing,
            "clear_task": clear_task || kill_existing,
            "display_id": display_id,
            "mock": true,
        });
        st.action_log.push(ev.clone());
        Ok(ev)
    }

    async fn terminate_app(&self, package: &str, _serial: Option<&str>) -> CoreResult<Value> {
        Ok(json!({ "action": "terminate_app", "package": package, "stopped": true, "mock": true }))
    }

    async fn get_dnd(&self, _serial: Option<&str>) -> CoreResult<Value> {
        let zen = self
            .state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .settings
            .get(&("global".into(), "zen_mode".into()))
            .cloned()
            .unwrap_or_else(|| "0".into());
        let mode = match zen.as_str() {
            "0" => "off",
            "1" => "priority",
            "2" => "none",
            "3" => "alarms",
            _ => "on",
        };
        Ok(json!({ "enabled": zen != "0", "zen_mode": zen, "mode": mode }))
    }

    async fn set_dnd(&self, mode: &str, serial: Option<&str>) -> CoreResult<Value> {
        let code = match mode.trim().to_ascii_lowercase().as_str() {
            "off" => "0",
            "on" | "priority" => "1",
            "none" => "2",
            "alarms" => "3",
            other => {
                return Err(CoreError::coded(
                    "INVALID_PARAMS",
                    format!("Invalid DND mode '{other}'"),
                ));
            }
        };
        let verified = self
            .put_setting_verified("global", "zen_mode", code, serial)
            .await?;
        let mut st = self.get_dnd(serial).await?;
        if let Some(obj) = st.as_object_mut() {
            obj.insert("verified".into(), Value::Bool(verified));
        }
        Ok(st)
    }

    async fn get_setting(
        &self,
        namespace: &str,
        key: &str,
        _serial: Option<&str>,
    ) -> CoreResult<Option<String>> {
        Ok(self
            .state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .settings
            .get(&(namespace.into(), key.into()))
            .cloned())
    }

    async fn put_setting(
        &self,
        namespace: &str,
        key: &str,
        value: &str,
        _serial: Option<&str>,
    ) -> CoreResult<()> {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let k = (namespace.to_string(), key.to_string());
        if st.mock_drop_first_put_keys.remove(&k) {
            return Ok(());
        }
        st.settings.insert(k, value.into());
        Ok(())
    }

    async fn set_display_power(
        &self,
        power_on: bool,
        display_id: Option<u32>,
        _serial: Option<&str>,
    ) -> CoreResult<Value> {
        let disp = display_id.unwrap_or(0);
        let mode = if power_on { 2 } else { 0 };
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        st.display_power_on = power_on;
        let ev = json!({
            "action": "display_power",
            "transport": "mock",
            "power_on": power_on,
            "mode": mode,
            "display_id": disp,
        });
        st.action_log.push(ev.clone());
        Ok(ev)
    }

    async fn helper_diagnostics(&self, _serial: Option<&str>) -> Value {
        let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        json!({
            "helper_startup_timings": HelperStartupTimings {
                push_ms: 12,
                spawn_ms: 38,
                auth_ms: 4,
                ping_ms: 2,
                helper_init_ms: 15,
                helper_uiautomation_ms: 22,
                helper_socket_ms: 3,
                watchdog_active: true,
                watchdog_beats: 5,
            },
            "helper_circuit_breaker": HelperCircuitBreaker::default().snapshot(),
            "adbd_pid": st.mock_adbd_pid,
            "adbd_pid_continuity": {
                "current_pid": st.mock_adbd_pid,
                "previous_pid": Value::Null,
                "restarted": false,
                "transitions": 0,
            },
        })
    }

    async fn query_content_provider(
        &self,
        uri: &str,
        _projection: &[String],
        _where_clause: Option<&str>,
        _serial: Option<&str>,
    ) -> CoreResult<Vec<String>> {
        let clean_uri = validate_content_provider_uri(uri)?;
        let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        Ok(st
            .mock_content_rows
            .get(&clean_uri)
            .cloned()
            .unwrap_or_default())
    }

    async fn inspect_device_file(
        &self,
        path: &str,
        need_body: bool,
        _serial: Option<&str>,
    ) -> CoreResult<Option<DeviceFileProbe>> {
        let clean = validate_device_eval_path(path)?;
        let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let Some(bytes) = st.mock_device_files.get(&clean) else {
            return Ok(None);
        };
        if !need_body {
            return Ok(Some(DeviceFileProbe {
                size_bytes: bytes.len() as u64,
                sha256: None,
                text_lossy: None,
            }));
        }
        let mut h = Sha256::new();
        h.update(bytes);
        let sha_hex = format!("{:x}", h.finalize());
        Ok(Some(DeviceFileProbe {
            size_bytes: bytes.len() as u64,
            sha256: Some(sha_hex),
            text_lossy: Some(String::from_utf8_lossy(bytes).to_string()),
        }))
    }

    async fn query_notifications(
        &self,
        _serial: Option<&str>,
    ) -> CoreResult<Vec<NotificationEntry>> {
        Ok(self
            .state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .mock_notifications
            .clone())
    }

    async fn delete_setting(
        &self,
        namespace: &str,
        key: &str,
        _serial: Option<&str>,
    ) -> CoreResult<()> {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .settings
            .remove(&(namespace.into(), key.into()));
        Ok(())
    }

    async fn doctor_device(&self, serial: Option<&str>) -> CoreResult<Value> {
        let st = self.get_status(serial).await?;
        Ok(json!({
            "ok": true,
            "checks": {
                "adb_found": true,
                "adb_devices_ok": true,
                "device_count": 1,
                "device_resolved": true,
                "serial": st.serial,
                "helper_dex_bundled": true,
                "uiautomator_ax_ok": true,
                "ax_source": "mock",
                "unlocked": !st.locked,
                "flag_secure": st.flag_secure,
            },
            "status": st,
            "hints": [],
        }))
    }

    fn capabilities(&self) -> Value {
        let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        json!({
            "backend": "mock",
            "pure_rust_direct_adb": false,
            "pure_rust_direct_adb_supported": true,
            "usb_adb": "mock",
            "wireless_adb": "mock",
            "scrcpy_stream": "mock",
            "scrcpy_builtin_h264_decoder": true,
            "helper_dex": "mock",
            "aoa_otg": false,
            "aoa_otg_usb_available": false,
            "uhid_available": !st.mock_uhid_unavailable,
            "audio_capture_supported": st.mock_api_level >= 30,
            "video_channel_b": true,
            "video_channel_supported": true,
            "uiautomator_ax": "mock",
        })
    }

    async fn list_cameras(&self, _serial: Option<&str>) -> CoreResult<Vec<CameraInfo>> {
        const MOCK_CAMERA_LIST: &str = "\
[server] INFO: List of cameras:\n\
    --camera-id=0    (facing=back, 4000x3000, fps=[15, 24, 30, 60])\n\
        - 4000x3000\n\
        - 1920x1080\n\
    --camera-id=1    (facing=front, 1920x1080, fps=[30])\n\
";
        Ok(parse_camera_list_output(MOCK_CAMERA_LIST))
    }

    async fn release_all_inputs(&self, serial: Option<&str>) -> CoreResult<()> {
        let target = self.resolve_serial(serial).await?;
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .action_log
            .push(json!({
                "action": "release_all_inputs",
                "serial": target,
            }));
        Ok(())
    }

    async fn video_mpa_channel(
        &self,
        _serial: Option<&str>,
        _codec: VideoCodec,
    ) -> Option<Arc<agent_android_protocol::mpa_pipe::MpaChannel>> {
        self.video_channel
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    async fn close(&self) {}
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::Outcome;

    #[test]
    fn cdp_ws_path_and_target_url_sanitization_blocks_crlf_and_query_pii() {
        // Valid paths
        assert_eq!(
            sanitize_cdp_ws_path("ws://localhost:9222/devtools/page/ABC-123").as_deref(),
            Some("/devtools/page/ABC-123")
        );
        assert_eq!(
            sanitize_cdp_ws_path("/devtools/page/42").as_deref(),
            Some("/devtools/page/42")
        );
        // CRLF / HTTP request splitting / whitespace / traversal rejected
        assert!(
            sanitize_cdp_ws_path("ws://localhost:9222/devtools/page/1\r\nX-Injected: evil")
                .is_none()
        );
        assert!(sanitize_cdp_ws_path("/devtools/page/1 HTTP/1.1").is_none());
        assert!(sanitize_cdp_ws_path("/devtools/../../secret").is_none());
        assert!(sanitize_cdp_ws_path("not-a-path").is_none());
        // Query strings and fragments stripped so tokens/emails never leak in target_url
        assert_eq!(
            sanitize_cdp_target_url(
                "https://app.example.com/inbox?token=secret123&email=user@example.com#frag"
            ),
            "https://app.example.com/inbox"
        );
    }

    #[test]
    fn transport_errors_uri_scheme_am_start_readback_alias_and_cdp_helpers() {
        // P1-CO-04: host-refusal ADB errors map to Outcome::NotSent, mid-flight timeouts to Unknown
        let not_sent = classify_transport_error(
            "Tap",
            ProtocolError::coded("DEVICE_UNAUTHORIZED", "unauthorized"),
        );
        assert_eq!(not_sent.outcome(), Outcome::NotSent);
        let unk = classify_transport_error("Tap", ProtocolError::coded("ADB_TIMEOUT", "timeout"));
        assert_eq!(unk.outcome(), Outcome::Unknown);

        // P0-CO-13: URI scheme lowercasing, strict component validation, exit-0 am start error
        assert_eq!(
            normalize_uri_scheme("HTTPS://Example.COM/Path"),
            "https://Example.COM/Path"
        );
        assert!(is_valid_android_component("com.android.settings/.Settings"));
        assert!(!is_valid_android_component("No activity found"));
        assert!(
            detect_am_start_error(
                "Starting: Intent...\nError type 3\nError: Activity class does not exist."
            )
            .is_some()
        );
        assert!(detect_am_start_error("Starting: Intent\nStatus: ok\nComplete").is_none());

        // P1-CO-05: readback normalization + max_text_length truncation
        assert!(readback_matches_expected(
            "hello\u{200B} world",
            "hello\nworld",
            None
        ));
        assert!(readback_matches_expected("1234", "12345678", Some(4)));

        // P2-CO-10: multilingual app alias resolution
        assert_eq!(resolve_app_alias("설정"), Some("com.android.settings"));
        assert_eq!(resolve_app_alias("KakaoTalk"), Some("com.kakao.talk"));

        // P1-CO-17: WebView CDP /json response parser & DOM eval parser
        let cdp = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n[{\"type\":\"page\",\"id\":\"PAGE1\",\"title\":\"Login Page\",\"url\":\"https://example.com/login\",\"webSocketDebuggerUrl\":\"ws://localhost:9222/devtools/page/PAGE1\"}]";
        let nodes = parse_webview_cdp_targets_json(cdp, "com.example.web");
        assert_eq!(nodes.len(), 1);
        assert_eq!(nodes[0].label, "Login Page");
        assert_eq!(nodes[0].target_url, "https://example.com/login");
        assert_eq!(
            extract_webview_cdp_ws_path(cdp).as_deref(),
            Some("/devtools/page/PAGE1")
        );

        let dom_eval = r#"{"id":1,"result":{"result":{"type":"array","value":[{"tag":"button","role":"button","label":"Sign in","x":40,"y":120,"width":200,"height":80,"disabled":false,"href":""}]}}}"#;
        let dom_nodes = parse_webview_cdp_dom_eval_json(
            dom_eval,
            "com.example.web",
            Some(AxBounds::new(0, 200, 1080, 1800)),
        );
        assert_eq!(dom_nodes.len(), 1);
        assert_eq!(dom_nodes[0].role, "button");
        assert_eq!(dom_nodes[0].label, "Sign in");
        assert_eq!(dom_nodes[0].bounds, AxBounds::new(40, 320, 200, 80));
        assert!(dom_nodes[0].clickable);
    }

    #[test]
    fn helper_circuit_breaker_handles_watchdog_12_13_backoff_and_half_open_reset() {
        let wd12 = ProtocolError::coded(
            "HELPER_START_FAILED",
            "Helper app_process exited early (exit status: 12)",
        );
        let wd13 = ProtocolError::coded("HELPER_START_FAILED", "exit(13) binder dead");
        assert!(is_watchdog_exit_error(&wd12));
        assert!(is_watchdog_exit_error(&wd13));
        assert!(is_helper_trippable_error(&wd12));
        assert!(is_helper_trippable_error(&ProtocolError::coded(
            "AX_TIMEOUT",
            "timeout"
        )));
        // A dropped helper socket surfaces as EOF on read or an I/O error on write.
        assert!(is_helper_trippable_error(&ProtocolError::coded(
            "HELPER_EOF",
            "Helper socket EOF."
        )));
        assert!(is_helper_trippable_error(&ProtocolError::Io(
            std::io::ErrorKind::BrokenPipe.into()
        )));

        let mut cb =
            HelperCircuitBreaker::new(Duration::from_millis(15), Duration::from_millis(80));
        assert!(cb.allow_attempt());

        // Single AX_TIMEOUT keeps circuit closed, second trips it open
        cb.record_failure("AX_TIMEOUT", false, "t1");
        assert!(!cb.is_open());
        cb.record_failure("AX_TIMEOUT", false, "t2");
        assert!(cb.is_open());
        assert!(!cb.allow_attempt());

        std::thread::sleep(Duration::from_millis(35));
        assert!(cb.allow_attempt());
        assert_eq!(cb.state_label(), "half_open");

        // Watchdog exit(12) immediately opens circuit even on first failure from closed
        cb.record_success();
        assert_eq!(cb.state_label(), "closed");
        cb.record_failure("HELPER_START_FAILED", true, "exit(12)");
        assert!(cb.is_open());
    }

    #[tokio::test]
    async fn put_setting_verified_retries_once_on_flaky_rom_and_adbd_pid_tracks_transitions() {
        let mock = MockAndroidBackend::new();
        mock.state
            .lock()
            .unwrap()
            .mock_drop_first_put_keys
            .insert(("global".into(), "zen_mode".into()));
        let verified = mock
            .put_setting_verified("global", "zen_mode", "2", None)
            .await
            .unwrap();
        assert!(verified);
        assert_eq!(
            mock.get_setting("global", "zen_mode", None)
                .await
                .unwrap()
                .as_deref(),
            Some("2")
        );

        let mut tracker = AdbdPidTracker::default();
        let first = tracker.observe(Some("4200".into()));
        assert_eq!(first["restarted"], false);
        assert_eq!(first["transitions"], 0);
        let second = tracker.observe(Some("4890".into()));
        assert_eq!(second["restarted"], true);
        assert_eq!(second["transitions"], 1);
        assert_eq!(second["previous_pid"], "4200");
        assert_eq!(second["current_pid"], "4890");
    }

    #[tokio::test]
    async fn type_text_with_options_and_audio_source_work_on_mock_backend() {
        let mock = MockAndroidBackend::new();

        // Secret mode refuses clipboard/argv transports
        let err = mock
            .type_text_with_options("s3cr3t", false, "pasteboard", Some(2), true, None)
            .await
            .unwrap_err();
        assert_eq!(err.code(), "SECRET_TRANSPORT_UNSAFE");

        // Secret mode with auto uses ACTION_SET_TEXT and preserves display_id
        let ok = mock
            .type_text_with_options("s3cr3t", true, "auto", Some(2), true, None)
            .await
            .unwrap();
        assert_eq!(ok["method"], "mock_action_set_text");
        assert_eq!(ok["display_id"], 2);
        assert_eq!(ok["submitted"], true);

        // capture_audio_with_source delegates cleanly
        let cap = mock
            .capture_audio_with_source(100, Some("playback"), None)
            .await
            .unwrap();
        assert!(cap.api_level >= 30);
        assert!(!cap.pcm.is_empty());
    }

    #[test]
    fn v7_ax_semantic_elements_and_fast_redaction_helpers() {
        let flutter_btn = AxNode {
            element_ref: Some("@e1".into()),
            label: "결제하기".into(),
            role: "button".into(),
            class_name: "android.view.View".into(),
            clickable: true,
            enabled: true,
            hint: "Confirm".into(),
            state_desc: "Ready".into(),
            role_desc: "Button".into(),
            bounds: AxBounds::new(10, 20, 200, 80),
            ..Default::default()
        };

        let pw_input = AxNode {
            element_ref: Some("@e2".into()),
            label: "Password".into(),
            role: "input".into(),
            class_name: "android.widget.EditText".into(),
            enabled: true,
            password: true,
            error: "Raw secret error must be suppressed".into(),
            bounds: AxBounds::new(10, 120, 300, 60),
            ..Default::default()
        };

        let sem = vec![
            HelperNodeSemantics {
                framework: AxFramework::Flutter,
                supports_set_text: Some(false),
                supports_paste: Some(false),
                from_helper: true,
                ..Default::default()
            },
            HelperNodeSemantics {
                framework: AxFramework::Webview,
                input_type: Some(0x81), // TYPE_CLASS_TEXT | TYPE_TEXT_VARIATION_PASSWORD
                supports_set_text: Some(true),
                supports_paste: Some(true),
                from_helper: true,
                ..Default::default()
            },
        ];

        let elems = build_ax_semantic_elements(&[flutter_btn.clone(), pw_input.clone()], &sem);
        assert_eq!(elems.len(), 2);
        assert!(elems[0].flutter && !elems[0].webview && elems[0].semantics_from_helper);
        assert_eq!(elems[0].center, (110, 60));
        assert_eq!(elems[0].hint_text, "Confirm");
        assert_eq!(elems[0].state_description, "Ready");
        assert_eq!(elems[0].role_description, "Button");

        assert!(elems[1].webview && elems[1].password && elems[1].editable);
        assert!(
            elems[1].error.is_empty(),
            "password field error must be suppressed"
        );
        assert_eq!(elems[1].supports_set_text, Some(true));
        assert_eq!(elems[1].supports_paste, Some(true));

        // Empty semantics gracefully falls back to inference
        let fallback = build_ax_semantic_elements(&[flutter_btn], &[]);
        assert_eq!(fallback.len(), 1);
        assert!(!fallback[0].semantics_from_helper);

        // Redaction strips raw text/readback_text and caps batch timeout
        let redacted = redact_fast_detail(json!({
            "ok": true,
            "text": "비밀번호1234",
            "readback_text": "비밀번호1234",
            "clipboard_restored": true
        }));
        assert!(redacted.get("text").is_none());
        assert!(redacted.get("readback_text").is_none());
        assert_eq!(redacted["clipboard_restored"], true);

        let ops = vec![
            FastOp::Tap {
                x: 100,
                y: 200,
                hold_ms: 50,
                display_id: 0,
            },
            FastOp::ImePaste {
                text: "안녕하세요🚀".into(),
                point: None,
                display_id: None,
            },
        ];
        let to = fast_batch_timeout(&ops);
        assert!(to >= Duration::from_secs(12) && to <= Duration::from_secs(60));
    }

    #[tokio::test]
    async fn ensure_helper_video_stream_evicts_dead_stream_without_self_deadlock() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let secret = [0x42u8; 32];
        let srv = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut got = [0u8; 32];
            let _ = sock.read_exact(&mut got).await;
            // Send valid 12-byte H.264 header (64x64), then immediately close (EOF before frame 1)
            let mut hdr = [0u8; 12];
            hdr[0..4].copy_from_slice(&agent_android_protocol::SCRCPY_CODEC_ID_H264.to_be_bytes());
            hdr[4..8].copy_from_slice(&64u32.to_be_bytes());
            hdr[8..12].copy_from_slice(&64u32.to_be_bytes());
            let _ = sock.write_all(&hdr).await;
            let _ = sock.flush().await;
            // Drop socket immediately -> reader_task exits (`running == false`)
        });

        let stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        let hv = Arc::new(
            HelperVideoClient::from_stream(
                agent_android_protocol::BoxedAdbStream::new(stream),
                &secret,
                Duration::from_secs(3),
            )
            .await
            .unwrap(),
        );
        let _ = srv.await;
        // Wait briefly for reader_task to observe EOF and set running = false
        for _ in 0..40 {
            if !hv.stats().running {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(!hv.stats().running);

        let tmp = tempfile::tempdir().unwrap();
        let backend = AdbBackend::new(
            AdbClient::new(Some(PathBuf::from("/nonexistent-adb-offline-test"))),
            tmp.path().to_path_buf(),
            false,
        );
        backend.attach_helper_video_stream("DEAD-HV-1", hv).await;
        backend
            .helper_video_barriers
            .lock()
            .unwrap()
            .insert("DEAD-HV-1".into(), 5);

        // Previously this permanently self-deadlocked on `self.helper_videos.lock().await`!
        let res = tokio::time::timeout(
            Duration::from_secs(2),
            backend.ensure_helper_video_stream("DEAD-HV-1"),
        )
        .await
        .expect("ensure_helper_video_stream must not self-deadlock on dead stream");
        assert!(res.is_none());
        assert!(backend.helper_videos.lock().await.is_empty());
        assert!(backend.helper_video_barriers.lock().unwrap().is_empty());
    }

    #[test]
    fn scrcpy_slot_keys_and_mutating_fallback_policy_are_strict() {
        assert_eq!(scrcpy_slot_key("DEV1", false), "DEV1");
        assert_eq!(scrcpy_slot_key("DEV1", true), "DEV1#camera");
        assert_ne!(
            scrcpy_slot_key("DEV1", false),
            scrcpy_slot_key("DEV1", true)
        );

        // Mid-flight / ambiguous errors MUST NEVER allow mutating fallback (prevents double-exec)
        for code in [
            "HELPER_TIMEOUT",
            "HELPER_EOF",
            "ADB_TIMEOUT",
            "FAST_MODE_TIMEOUT",
            "AOA_USB_TRANSFER_ERROR",
            "ADB_STREAM_ERROR",
        ] {
            assert!(
                !mutating_error_allows_fallback(&ProtocolError::coded(code, "mid-flight")),
                "mutating fallback must be forbidden for {code}"
            );
        }
        for pre_send in [
            "HELPER_UNAVAILABLE",
            "HELPER_CONNECT_FAILED",
            "UHID_UNAVAILABLE",
            "SCRCPY_CONTROL_DISABLED",
        ] {
            assert!(
                mutating_error_allows_fallback(&ProtocolError::coded(pre_send, "pre-send")),
                "pre-send fallback should be allowed for {pre_send}"
            );
        }
    }

    #[tokio::test]
    async fn windows_and_displays_dumpsys_preserves_flag_secure_when_known_silent() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        // Stand up a tiny offline mock ADB TCP server returning FLAG_SECURE in `dumpsys window windows`
        // (without `mCurrentFocus=`) and `mCurrentFocus=` in `dumpsys window displays`.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let srv = tokio::spawn(async move {
            async fn read_frame(s: &mut tokio::net::TcpStream) -> Option<String> {
                let mut len_buf = [0u8; 4];
                if s.read_exact(&mut len_buf).await.is_err() {
                    return None;
                }
                let len = usize::from_str_radix(std::str::from_utf8(&len_buf).ok()?, 16).ok()?;
                let mut payload = vec![0u8; len];
                s.read_exact(&mut payload).await.ok()?;
                Some(String::from_utf8_lossy(&payload).to_string())
            }
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    // Features probe is a single-frame host query:
                    // `host-serial:<serial>:features` -> hex payload `shell_v2,cmd`.
                    // Must be handled before the two-frame transport+shell flow,
                    // otherwise it consumes the shell slot and races/timeouts.
                    let Some(first) = read_frame(&mut sock).await else {
                        return;
                    };
                    if first.ends_with(":features") {
                        let mut out = b"OKAY".to_vec();
                        let payload = b"shell_v2,cmd";
                        out.extend_from_slice(format!("{:04x}", payload.len()).as_bytes());
                        out.extend_from_slice(payload);
                        let _ = sock.write_all(&out).await;
                        let _ = sock.shutdown().await;
                        return;
                    }
                    // 1. host:transport:<serial> (already read as `first`)
                    let _ = sock.write_all(b"OKAY").await;
                    // 2. shell:v2,raw:<cmd> (client sends CLOSE_STDIN packet first;
                    //    drain its 5-byte frame before replying so ordering is deterministic)
                    let Some(cmd) = read_frame(&mut sock).await else {
                        return;
                    };
                    let _ = sock.write_all(b"OKAY").await;
                    // Drain the client's CLOSE_STDIN packet (sent after service OKAY).
                    if cmd.starts_with("shell,v2") {
                        let mut close_pkt = [0u8; 5];
                        let _ = sock.read_exact(&mut close_pkt).await;
                    }
                    let body = if cmd.contains("window windows") {
                        "  Window #1 Window{abc u0 com.bank.app/Main}:\n    mHasSurface=true isOnScreen=true isVisible=true\n    mAttrs={(0,0)(fillxfill) fl=FLAG_SECURE}\n    mSecure=true\n"
                    } else if cmd.contains("window displays") {
                        "  mCurrentFocus=Window{abc u0 com.bank.app/Main}\n"
                    } else {
                        ""
                    };
                    if cmd.starts_with("shell,v2") {
                        let mut frame = Vec::with_capacity(5 + body.len() + 6);
                        frame.push(1u8); // SHELL_V2_ID_STDOUT
                        frame.extend_from_slice(&(body.len() as u32).to_le_bytes());
                        frame.extend_from_slice(body.as_bytes());
                        frame.push(3u8); // SHELL_V2_ID_EXIT
                        frame.extend_from_slice(&1u32.to_le_bytes());
                        frame.push(0u8);
                        let _ = sock.write_all(&frame).await;
                    } else {
                        let _ = sock.write_all(body.as_bytes()).await;
                    }
                    let _ = sock.shutdown().await;
                });
            }
        });

        let tmp = tempfile::tempdir().unwrap();
        let adb = AdbClient::with_rpc(
            Some(PathBuf::from("/nonexistent-adb-offline-test")),
            agent_android_protocol::AdbServerRpc::new("127.0.0.1", port),
        );
        let backend = AdbBackend::new(adb, tmp.path().to_path_buf(), false);

        // Call #1 discovers Android 14-16 silent windows behavior and memoizes `serial`
        let out1 = backend.windows_and_displays_dumpsys("ANDROID15").await;
        assert!(parse_flag_secure(&out1, "").flag_secure);
        assert!(out1.contains("mCurrentFocus="));
        assert!(
            backend
                .window_windows_silent
                .lock()
                .unwrap()
                .contains("ANDROID15")
        );

        // Call #2 (with `known_silent == true`) MUST STILL detect `FLAG_SECURE`!
        let out2 = backend.windows_and_displays_dumpsys("ANDROID15").await;
        assert!(
            parse_flag_secure(&out2, "").flag_secure,
            "FLAG_SECURE detection regressed on call #2 when known_silent is true: {out2}"
        );
        assert!(out2.contains("mCurrentFocus="));
        srv.abort();
    }

    #[tokio::test]
    async fn capture_screen_reports_cut_png_instead_of_returning_it_or_claiming_flag_secure() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        // Offline ADB server: `exec:screencap … -p` ends just before IEND, shell output is empty,
        // and the on-device screencap file fallback fails.
        let mut png = Vec::new();
        RgbaImage::from_pixel(4, 4, Rgba([9, 80, 200, 255]))
            .write_to(&mut std::io::Cursor::new(&mut png), ImageFormat::Png)
            .unwrap();
        png.truncate(png.len() - 12);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let srv = tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                let png = png.clone();
                tokio::spawn(async move {
                    let mut len = [0u8; 4];
                    while sock.read_exact(&mut len).await.is_ok() {
                        let n = usize::from_str_radix(std::str::from_utf8(&len).unwrap(), 16);
                        let mut req = vec![0u8; n.unwrap()];
                        sock.read_exact(&mut req).await.unwrap();
                        let req = String::from_utf8(req).unwrap();
                        let mut out = b"OKAY".to_vec();
                        if req.ends_with(":features") {
                            out.extend_from_slice(b"0008shell_v2");
                        } else if req.starts_with("exec:screencap") && req.ends_with("-p") {
                            out.extend_from_slice(&png);
                        } else if req.starts_with("shell,v2") {
                            let failed = u8::from(req.contains("screencap"));
                            if req.contains("dumpsys display") {
                                let info = b"Logical Displays: size=1\n  Display 3:\n    mDisplayId=3\n    mBaseDisplayInfo=DisplayInfo{\"Synthetic\", displayId 3, real 4 x 4, largest app 4 x 4, rotation 0, state ON, density 160 (160 x 160) dpi}\n    mOverrideDisplayInfo=null\n";
                                out.push(1);
                                out.extend_from_slice(&(info.len() as u32).to_le_bytes());
                                out.extend_from_slice(info);
                            }
                            out.extend_from_slice(&[3, 1, 0, 0, 0, failed]);
                        }
                        let _ = sock.write_all(&out).await;
                        if !req.starts_with("host:transport:") {
                            break;
                        }
                    }
                });
            }
        });

        let tmp = tempfile::tempdir().unwrap();
        let adb = AdbClient::with_rpc(
            Some(PathBuf::from("/nonexistent-adb-offline-test")),
            agent_android_protocol::AdbServerRpc::new("127.0.0.1", port),
        );
        let backend = AdbBackend::new(adb, tmp.path().to_path_buf(), false);
        // Keep the live-stream path out of the way so the screencap path is what runs.
        backend.scrcpy_failed.lock().unwrap().insert(
            scrcpy_slot_key("SER1", false),
            (std::time::Instant::now(), SCRCPY_CRASH_COOLDOWN),
        );
        for display_id in [None, Some(3)] {
            let res = backend
                .capture_screen(Some("SER1"), true, display_id, Some(Duration::from_secs(3)))
                .await;
            match res {
                Ok(cap) => panic!(
                    "display {display_id:?}: cut PNG returned as {}",
                    cap.capture_format
                ),
                Err(err) => assert_eq!(err.code(), "SCREENCAP_TRUNCATED", "{display_id:?}"),
            }
        }
        srv.abort();
    }

    #[tokio::test]
    async fn dead_scrcpy_stream_with_zero_frames_records_cooldown_and_not_counted_active() {
        use tokio::io::AsyncWriteExt;
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut hs = [0u8; 77];
            hs[1..10].copy_from_slice(b"CrashMock");
            hs[65..69].copy_from_slice(&agent_android_protocol::SCRCPY_CODEC_ID_H264.to_be_bytes());
            hs[69..73].copy_from_slice(&608u32.to_be_bytes());
            hs[73..77].copy_from_slice(&1280u32.to_be_bytes());
            sock.write_all(&hs).await.unwrap();
            sock.shutdown().await.unwrap();
        });

        let client =
            ScrcpyStreamClient::connect_video_only_with_ffmpeg(addr, None, Duration::from_secs(2))
                .await
                .unwrap();
        // Wait until the video task observes EOF and marks the MPA channel closed.
        assert!(
            client
                .latest_frame_after(0, Duration::from_secs(1))
                .await
                .is_none()
        );
        assert!(client.nalu_metrics().closed);

        let tmp = tempfile::tempdir().unwrap();
        let adb = AdbClient::new(Some(PathBuf::from("/nonexistent-adb-offline-test")));
        let backend = AdbBackend::new(adb, tmp.path().to_path_buf(), false);
        let slot_key = scrcpy_slot_key("CRASH_SERIAL", false);
        backend
            .scrcpy_streams
            .lock()
            .unwrap()
            .insert(slot_key.clone(), Arc::new(client));

        // Dead streams must NOT inflate `scrcpy_active_streams`.
        assert_eq!(backend.capabilities()["scrcpy_active_streams"], 0);

        // `ensure_scrcpy_stream_with_options` must evict the dead 0-frame stream and place it in
        // cooldown instead of attempting to relaunch `scrcpy-server` on every capture.
        let got = backend
            .ensure_scrcpy_stream_with_options("CRASH_SERIAL", None)
            .await;
        assert!(got.is_none());
        assert!(backend.scrcpy_streams.lock().unwrap().is_empty());
        let cooldown = backend
            .scrcpy_failed
            .lock()
            .unwrap()
            .get(&slot_key)
            .map(|(_, d)| *d);
        assert_eq!(
            cooldown,
            Some(SCRCPY_CRASH_COOLDOWN),
            "expected dead 0-frame scrcpy stream to trigger long OEM crash cooldown"
        );
        srv.await.unwrap();
    }
}
