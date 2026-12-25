//! Compile-time MCP tool catalog & parameter schemas for all 47 `android_*` tools
//! (plus the 7-tool `compact` profile).
//!
//! `resume`, `estop_clear`, and `quarantine_clear` are intentionally omitted
//! (strictly local terminal `OPERATOR_ONLY`).

use std::collections::BTreeMap;
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use schemars::{JsonSchema, schema_for};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::schema_compat::{SchemaProfile, normalize_schema_for_profile};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct McpToolDefinition {
    pub name: String,
    /// Human-readable display title (MCP 2025-06-18 `title`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    pub description: String,
    #[serde(rename = "inputSchema")]
    pub input_schema: Value,
    /// MCP `annotations` (`readOnlyHint`, `destructiveHint`, `idempotentHint`, `openWorldHint`)
    /// so hosts can auto-approve the strictly read-only tools.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub annotations: Option<McpToolAnnotations>,
    /// MCP 2025-11-25 `execution` block (`taskSupport`); omitted (= `forbidden`) for tools
    /// that cannot run as a long-lived task.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub execution: Option<McpToolExecution>,
}

/// MCP 2025-11-25 `Tool.execution` (task-augmented execution negotiation).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct McpToolExecution {
    /// `"optional"`: callers MAY send `params.task` on `tools/call` to run it as a task.
    #[serde(rename = "taskSupport")]
    pub task_support: String,
}

/// Which subset of the catalog `tools/list` exposes.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum ToolProfile {
    /// All 47 `android_*` tools (never `resume`, `estop_clear`, or `quarantine_clear`).
    #[default]
    Full,
    /// 7 high-leverage tools (`observe`, `act`, `wait`, `script`, `status`, `pause`, `estop`) for small tool budgets.
    Compact,
}

/// Tool suffixes (without prefix) exposed by [`ToolProfile::Compact`].
pub const COMPACT_TOOL_SUFFIXES: &[&str] =
    &["observe", "act", "wait", "script", "status", "pause", "estop"];

impl ToolProfile {
    /// Parse `"full"` / `"compact"` (case-insensitive).
    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "full" => Some(Self::Full),
            "compact" => Some(Self::Compact),
            _ => None,
        }
    }

    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Full => "full",
            Self::Compact => "compact",
        }
    }

    /// `true` when the tool `suffix` (without `android_` / `phone_` prefix) is in this profile.
    pub fn includes(&self, suffix: &str) -> bool {
        match self {
            Self::Full => true,
            Self::Compact => COMPACT_TOOL_SUFFIXES.contains(&suffix),
        }
    }
}

/// MCP tool behaviour hints (advisory; the server still enforces policy itself).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct McpToolAnnotations {
    #[serde(rename = "readOnlyHint")]
    pub read_only_hint: bool,
    #[serde(rename = "destructiveHint")]
    pub destructive_hint: bool,
    #[serde(rename = "idempotentHint")]
    pub idempotent_hint: bool,
    #[serde(rename = "openWorldHint")]
    pub open_world_hint: bool,
}

impl McpToolAnnotations {
    const fn read_only(open_world: bool) -> Self {
        Self {
            read_only_hint: true,
            destructive_hint: false,
            idempotent_hint: true,
            open_world_hint: open_world,
        }
    }

    const fn mutating(destructive: bool, idempotent: bool, open_world: bool) -> Self {
        Self {
            read_only_hint: false,
            destructive_hint: destructive,
            idempotent_hint: idempotent,
            open_world_hint: open_world,
        }
    }
}

/// `(title, annotations)` for a tool `suffix` (without the `android_` / `phone_` prefix).
///
/// `readOnlyHint = true` is only claimed for tools that can never mutate the device or the
/// shared control state for ANY argument combination (e.g. `control_lock`, `record`, `logcat`,
/// `wait_ready(auto_acquire)` and `pause` are deliberately NOT marked read-only).
pub fn tool_metadata(suffix: &str) -> (&'static str, McpToolAnnotations) {
    use McpToolAnnotations as A;
    match suffix {
        "devices" => ("List Android devices", A::read_only(false)),
        "capabilities" => ("Bridge capabilities", A::read_only(false)),
        "status" => ("Device status", A::read_only(true)),
        "control_lock" => ("Device control lock", A::mutating(false, false, false)),
        "apps" => ("List installed apps", A::read_only(true)),
        "icons" => ("Read launcher icons", A::read_only(true)),
        "ax" => ("Read accessibility tree", A::read_only(true)),
        "push" => ("Push file to device", A::mutating(true, true, true)),
        "pull" => ("Pull file from device", A::read_only(true)),
        "observe" => ("Observe screen", A::read_only(true)),
        "act" => ("Perform device action", A::mutating(true, false, true)),
        "batch" => ("Run action batch", A::mutating(true, false, true)),
        "pause" => ("Pause AI control", A::mutating(false, true, false)),
        "wait" => ("Wait for condition", A::read_only(true)),
        "wait_auth" => ("Wait for human authentication", A::read_only(true)),
        "wait_ready" => ("Wait until device ready", A::mutating(false, true, false)),
        "doctor" => ("Run diagnostics", A::read_only(true)),
        "read" => ("Read screen text", A::read_only(true)),
        "find" => ("Find elements", A::read_only(true)),
        "logcat" => ("Android logcat buffer", A::mutating(false, false, true)),
        "record" => ("Record screen", A::mutating(false, false, true)),
        "script" => ("Run QuickJS script", A::mutating(true, false, true)),
        "dnd" => ("Do Not Disturb", A::mutating(false, true, false)),
        "connect" => (
            "Wireless debugging endpoints",
            A::mutating(false, true, true),
        ),
        "diagnose" => ("Collect diagnostic bundle", A::read_only(true)),
        "fill_secret" => (
            "Inject stored secret by alias",
            A::mutating(true, false, true),
        ),
        "qa" => ("Run read-only QA matrix", A::read_only(true)),
        "eval" => ("Evaluate TaskEval postconditions", A::read_only(true)),
        "audio_listen" => ("Listen and transcribe device audio", A::read_only(true)),
        "manage_workflows" => (
            "Manage active workflow tool groups",
            A::mutating(false, true, false),
        ),
        "visual_assert" => ("Opt-in redacted VLM visual assertion", A::read_only(true)),
        "visual_query" => (
            "Opt-in redacted VLM visual query / ground",
            A::mutating(false, false, true),
        ),
        "vision_dag" => (
            "Run declarative Vision DAG",
            A::mutating(false, false, true),
        ),
        "otg" => ("USB AOAv2 OTG HID input", A::mutating(true, false, true)),
        "vdisplay" => (
            "Manage headless VirtualDisplay",
            A::mutating(false, false, false),
        ),
        "cameras" => ("List device cameras", A::read_only(true)),
        "flow" => (
            "Run declarative Maestro flow",
            A::mutating(true, false, true),
        ),
        "bench" => ("Run offline benchmark suite", A::read_only(false)),
        "estop" => (
            "Emergency stop trigger and status",
            A::mutating(false, true, false),
        ),
        "steering" => ("Inspect human steering queue", A::read_only(false)),
        "ilux_purchase_gate" => ("Evaluate ilux 1-won purchase gate", A::read_only(false)),
        "mux_simulate" => ("Run offline mux simulation", A::read_only(false)),
        "mux_lease" => ("Inspect or manage ADB mux lease", A::mutating(false, true, false)),
        "screen_diff" => ("Diff synthetic AX screen trees", A::read_only(true)),
        "screen_guard" => ("Evaluate sensitive screen guard", A::read_only(true)),
        "action_guard" => ("Evaluate action replay and loop guard", A::read_only(true)),
        "purchase_preflight" => ("Evaluate exact-won purchase preflight", A::read_only(true)),
        _ => ("Android tool", A::mutating(true, false, true)),
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct EmptySessionParams {
    /// Optional target Android device serial.
    pub serial: Option<String>,
    /// Private per-worker key for cooperative control_lock coordination.
    pub session_key: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct DevicesParams {
    /// Include discovered Wireless Debugging mDNS services.
    pub include_mdns: Option<bool>,
    pub session_key: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct DoctorParams {
    /// Run live device-side readiness checks (ADB, geometry, AX/helper DEX).
    pub device_checks: Option<bool>,
    pub serial: Option<String>,
    pub session_key: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct ControlLockParams {
    /// Operation: status, acquire, renew (extend TTL, keeps the control_epoch), preempt (take over an expired/stale lock with a fresh control_epoch), release, or wait. Acquire/renew/preempt return `control_epoch`; pass it as `control_epoch` on `act` / `fill_secret` to fence stale writers (EPOCH_MISMATCH).
    pub operation: Option<String>,
    pub owner: Option<String>,
    pub reason: Option<String>,
    pub ttl: Option<u64>,
    pub auto_acquire: Option<bool>,
    pub end_keep_awake: Option<bool>,
    pub timeout: Option<f64>,
    pub interval: Option<f64>,
    pub session_key: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct AppsParams {
    pub serial: Option<String>,
    pub query: Option<String>,
    pub include_system: Option<bool>,
    pub session_key: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct RegionParam {
    pub x: u32,
    pub y: u32,
    pub width: u32,
    pub height: u32,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct ObserveParams {
    pub serial: Option<String>,
    /// Element extraction mode: auto, ax, vision, ocr, or none.
    pub elements_mode: Option<String>,
    /// OCR language code (e.g. eng, kor+eng).
    pub ocr_lang: Option<String>,
    pub som: Option<bool>,
    pub grid: Option<bool>,
    pub grid_step: Option<u32>,
    pub region: Option<RegionParam>,
    pub max_dim: Option<u32>,
    pub wait_stable: Option<bool>,
    pub stable_timeout: Option<f64>,
    pub stable_settle: Option<f64>,
    pub include_diff: Option<bool>,
    pub include_image: Option<bool>,
    pub image_format: Option<String>,
    pub image_quality: Option<u8>,
    pub point_coords: Option<bool>,
    /// Optional PNG path strictly confined inside private runtime dir.
    pub output_path: Option<String>,
    /// Enable local PII redaction and coordinated visual screenshot masking.
    pub privacy_redact: Option<bool>,
    /// Use reversible session-scoped pseudonyms (`<EMAIL#xxxxx>`) instead of `[REDACTED:*]`.
    pub privacy_pseudonymize: Option<bool>,
    /// Optional target display ID (e.g. headless VirtualDisplay).
    pub display_id: Option<u32>,
    /// Render a redacted structural wireframe sketch instead of full raw pixels when supported.
    pub wireframe: Option<bool>,
    /// Attach an opt-in low-res JPEG thumbnail to the execution journal (never on sensitive/secure screens).
    pub include_thumbnail: Option<bool>,
    /// Optional scrcpy video codec (`h264`, `h265`/`hevc`, `av1`).
    pub video_codec: Option<String>,
    /// Optional host video decoder preference (`auto`, `pure_rust_h264`, `ffmpeg_vaapi`, `ffmpeg_video_toolbox`, `ffmpeg_nvdec`, `ffmpeg_software`).
    pub decoder_preference: Option<String>,
    /// Optional scrcpy camera facing (`front`, `back`, `external`) to mirror camera instead of display.
    pub camera_facing: Option<String>,
    /// Optional scrcpy camera ID (`0`, `1`, ...).
    pub camera_id: Option<String>,
    pub session_key: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct ReadParams {
    /// Target device serial (required when multiple Android devices are attached).
    pub serial: Option<String>,
    pub app_only: Option<bool>,
    pub interactive_only: Option<bool>,
    pub include_empty: Option<bool>,
    pub raw: Option<bool>,
    /// Compact output (default: true): omit empty structural containers and default/boilerplate AX fields, adding `center: [x, y]` for quick tapping. Set `false` for full raw AX node metadata.
    pub compact: Option<bool>,
    pub max_elements: Option<usize>,
    /// Optional target display ID (e.g. headless VirtualDisplay).
    pub display_id: Option<u32>,
    pub session_key: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct FindParams {
    /// Cross-platform selector DSL (e.g. 'label~="Wi-Fi" role=toggle checked=true'). Optional when template_path or color_rgb is provided.
    pub selector: Option<String>,
    /// Optional PNG template path (strictly confined inside private runtime dir) for pure-Rust NCC template matching.
    pub template_path: Option<String>,
    /// Optional list of PNG template paths (strictly confined inside private runtime dir) for batch template matching.
    pub template_paths: Option<Vec<String>>,
    /// Optional RGB color specification ('R,G,B', 'rgb(R,G,B)', or '#RRGGBB') for pure-Rust color-region matching.
    pub color_rgb: Option<String>,
    /// Per-channel RGB tolerance (0..=255, default 16) for color_rgb matching.
    pub tolerance: Option<u8>,
    /// Minimum NCC similarity score (default 0.85) for template_path matching.
    pub min_score: Option<f64>,
    /// Visual matching method: "template" (NCC, default with template_path), "feature" (pure-Rust ORB keypoint matcher, robust to scale/rotation), or "color" (default with color_rgb).
    pub method: Option<String>,
    /// Enable multi-instance visual matching (`match_features_multi_png` / multi-match template NMS).
    pub multi: Option<bool>,
    /// Ignore chroma-key green (`#00FF00`) background pixels during template matching.
    pub green_mask: Option<bool>,
    /// Reference screen width in pixels for automatic template scaling.
    pub scale_ref_width: Option<u32>,
    /// Estimate and return 2D homography matrix during ORB feature matching.
    pub homography: Option<bool>,
    /// Match ordering: "score", "horizontal", "vertical", or "area".
    pub order_by: Option<String>,
    /// Zero-based index of the ordered match to highlight as primary target.
    pub result_index: Option<usize>,
    /// Maximum number of visual matches to return.
    pub max_matches: Option<usize>,
    pub serial: Option<String>,
    pub include_empty: Option<bool>,
    pub limit: Option<usize>,
    pub unique: Option<bool>,
    /// Optional target display ID (e.g. headless VirtualDisplay).
    pub display_id: Option<u32>,
    pub session_key: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct AxParams {
    /// Target device serial (required when multiple Android devices are attached).
    pub serial: Option<String>,
    pub interactive_only: Option<bool>,
    /// Compact output (default: true): omit empty structural containers and default/boilerplate AX fields, adding `center: [x, y]`. Set `false` for full raw AX metadata.
    pub compact: Option<bool>,
    pub max_elements: Option<usize>,
    /// Optional target display ID (e.g. headless VirtualDisplay).
    pub display_id: Option<u32>,
    pub session_key: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct PushParams {
    /// Local source file path strictly confined inside `<runtime_dir>/uploads/`.
    pub local_path: String,
    pub remote_path: String,
    pub serial: Option<String>,
    pub confirm_risky: Option<bool>,
    /// Optional single-use human approval token issued by the local operator approval broker.
    pub approval_token: Option<String>,
    /// Optional cryptographic HMAC-bound single-use `ApprovalReceipt` required under `AGENT_ANDROID_APPROVAL_MODE=broker_required`.
    pub approval_receipt: Option<Value>,
    /// Optional `control_epoch` from `control_lock`; stale epochs fail closed with EPOCH_MISMATCH.
    pub control_epoch: Option<u64>,
    pub session_key: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct PullParams {
    pub remote_path: String,
    pub local_path: String,
    pub overwrite: Option<bool>,
    pub serial: Option<String>,
    pub session_key: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct ActParams {
    /// Action: tap, double_tap, long_press, fill, swipe, drag, pinch, scroll, set_slider, multi_touch, uhid_key, uhid_mouse, type_text, press_key, press_button, home, back, rotate, vdisplay, display_power, launch_app, terminate_app, push_file. `display_power` turns the physical panel on/off via `power_on` (auto-restored to on at session end).
    pub action: String,
    /// Target device serial (required when multiple Android devices are attached).
    pub serial: Option<String>,
    /// Target X coordinate (in `coord_space`; default physical pixels).
    pub x: Option<f64>,
    /// Target Y coordinate (in `coord_space`; default physical pixels).
    pub y: Option<f64>,
    /// End X coordinate for `swipe` / `drag`.
    pub x2: Option<f64>,
    /// End Y coordinate for `swipe` / `drag`.
    pub y2: Option<f64>,
    /// Coordinate space for `x`/`y`: `pixels` (default), `points` (dp), `normalized` (`0..1`), or `vlm1000` (`0..1000`).
    pub coord_space: Option<String>,
    /// Element ref from the latest `android_observe` (e.g. `@e5` or generation-pinned `@e5#g3`).
    #[serde(rename = "ref")]
    pub element_ref: Option<String>,
    /// Cross-platform AX selector DSL or plain label text (e.g. `"Search settings"` or `role=button label~="Next"`).
    pub selector: Option<String>,
    /// Optional expected label hint for ref/coordinate safety verification.
    pub label: Option<String>,
    /// Text to input for `type_text` or `fill` (supports full Unicode/Korean via IME-safe clipboard paste with automatic clipboard restore).
    pub text: Option<String>,
    /// Direction for `swipe` / `scroll` (`up`, `down`, `left`, `right`, `back`, `home_bar`) or `rotate` (`portrait`, `landscape`, `auto`).
    pub direction: Option<String>,
    /// Gesture duration in seconds (for `swipe` / `drag`).
    pub duration: Option<f64>,
    /// Press hold duration in seconds (for `tap` / `long_press`).
    pub hold: Option<f64>,
    /// Key name or Android keycode for `press_key` (e.g. `back`, `home`, `enter`, `tab`, `del`, `app_switch`, `volume_up`).
    pub key: Option<String>,
    /// Hardware button name for `press_button` (`home`, `back`, `recents`, `power`, `volume_up`, `volume_down`).
    pub button: Option<String>,
    /// Repeat count for `press_key` / `press_button` / `scroll`.
    pub count: Option<u32>,
    /// Android package name for `launch_app` / `terminate_app` (e.g. `com.android.settings`).
    pub package: Option<String>,
    /// Optional explicit component (`pkg/.Activity`) for `launch_app`.
    pub component: Option<String>,
    /// Deep-link or `http(s)` URI to open via `launch_app`.
    pub uri: Option<String>,
    /// Force-stop the app before launching (`launch_app`).
    pub kill_existing: Option<bool>,
    /// Start activity with FLAG_ACTIVITY_NEW_TASK | FLAG_ACTIVITY_CLEAR_TASK (fresh app home screen).
    pub clear_task: Option<bool>,
    /// Dismiss soft keyboard via BACK before swipe/scroll when IME is shown (default: true).
    pub dismiss_ime: Option<bool>,
    /// Typing transport for `type_text`/`fill`: `auto` (default, IME-safe Unicode), `adb`, `clipboard`, or `uhid`.
    pub type_method: Option<String>,
    /// Clear existing text in the focused field before typing (`type_text` / `fill`).
    pub clear: Option<bool>,
    /// Press Enter/submit after typing (`type_text` / `fill`).
    pub submit: Option<bool>,
    /// Read back the focused AX field after `type_text`/`fill` to confirm text landed.
    pub verify: Option<bool>,
    /// Target selector to scroll until visible (`action="scroll"`).
    pub until: Option<String>,
    /// Maximum scroll iterations when `until` is set.
    pub max_steps: Option<usize>,
    /// Pin the action to a specific `observation_id` (fails with `STALE_OBSERVATION` if screen changed).
    pub observation_id: Option<String>,
    /// Explicit confirmation flag for risky actions when required by policy.
    pub confirm_risky: Option<bool>,
    pub call_guard: Option<bool>,
    pub banner_guard: Option<bool>,
    /// Automatically capture a post-action observation and attach it under `observation`.
    pub observe_after: Option<bool>,
    /// Delay in seconds before capturing `observe_after`.
    pub observe_delay: Option<f64>,
    /// Optional PNG path strictly confined inside private runtime dir (for observe_after).
    pub observe_output_path: Option<String>,
    /// Draw Cobalt `#3A5CFF` Set-of-Mark badges on the `observe_after` screenshot.
    pub som: Option<bool>,
    /// Scale factor for `pinch` (e.g. 1.5 zoom in, 0.5 zoom out).
    pub scale: Option<f64>,
    /// Interpolation step count for `drag` / `pinch`.
    pub steps: Option<usize>,
    /// Optional target display ID (e.g. headless VirtualDisplay).
    pub display_id: Option<u32>,
    /// VirtualDisplay width in pixels (default 1080, used by `action="vdisplay"`).
    pub width: Option<u32>,
    /// VirtualDisplay height in pixels (default 1920, used by `action="vdisplay"`).
    pub height: Option<u32>,
    /// VirtualDisplay density DPI (default 320, used by `action="vdisplay"`).
    pub dpi: Option<u32>,
    /// Target panel state for `action="display_power"` (true = on, false = off).
    pub power_on: Option<bool>,
    /// Optional idempotency key preventing duplicate replay of confirmed risky actions.
    pub request_id: Option<String>,
    /// Optional `control_epoch` from `control_lock` acquire/renew/preempt; stale epochs fail closed with EPOCH_MISMATCH.
    pub control_epoch: Option<u64>,
    /// Slider target raw progress value (`action="set_slider"`).
    pub value: Option<f64>,
    /// Slider target percentage `0..=100` (`action="set_slider"`).
    pub percent: Option<f64>,
    /// Relative mouse X delta (`action="uhid_mouse"`, `-127..=127`).
    pub dx: Option<i32>,
    /// Relative mouse Y delta (`action="uhid_mouse"`, `-127..=127`).
    pub dy: Option<i32>,
    /// Vertical scroll wheel delta (`action="uhid_mouse"`, `-127..=127`).
    pub wheel: Option<i32>,
    /// Horizontal pan delta (`action="uhid_mouse"`, `-127..=127`).
    pub pan: Option<i32>,
    /// HID mouse button bitmask (`action="uhid_mouse"`).
    pub buttons: Option<u8>,
    /// Multi-finger gesture plan JSON for `action="multi_touch"` (`{"steps":[{"t_ms":0,"pointer_id":0,"action":"down","x":100,"y":200},...]}`).
    pub touch_plan: Option<Value>,
    /// Local source file path for `action="push_file"` (strictly confined inside `<runtime_dir>/uploads/`).
    pub local_path: Option<String>,
    /// Remote destination path for `action="push_file"`.
    pub remote_path: Option<String>,
    /// Optional single-use human approval token issued by the local operator approval broker.
    pub approval_token: Option<String>,
    /// Optional cryptographic HMAC-bound single-use `ApprovalReceipt` required under `AGENT_ANDROID_APPROVAL_MODE=broker_required`.
    pub approval_receipt: Option<Value>,
    pub session_key: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct BatchStepSchema {
    pub action: String,
    #[serde(rename = "ref")]
    pub element_ref: Option<String>,
    pub selector: Option<String>,
    pub x: Option<f64>,
    pub y: Option<f64>,
    pub x2: Option<f64>,
    pub y2: Option<f64>,
    pub text: Option<String>,
    pub direction: Option<String>,
    pub duration: Option<f64>,
    pub seconds: Option<f64>,
    pub package: Option<String>,
    pub uri: Option<String>,
    pub kill_existing: Option<bool>,
    pub clear_task: Option<bool>,
    pub key: Option<String>,
    pub button: Option<String>,
    pub clear: Option<bool>,
    pub submit: Option<bool>,
    pub display_id: Option<u32>,
    pub confirm_risky: Option<bool>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct BatchParams {
    pub steps: Vec<BatchStepSchema>,
    pub args: Option<Map<String, Value>>,
    /// Default true. A step refused by a safety check ends the batch even when false.
    pub stop_on_error: Option<bool>,
    pub observe_after: Option<bool>,
    pub som: Option<bool>,
    pub serial: Option<String>,
    /// Optional `control_epoch` from `control_lock`; stale epochs fail closed with EPOCH_MISMATCH.
    pub control_epoch: Option<u64>,
    pub session_key: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct PauseParams {
    pub reason: Option<String>,
    pub session_key: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct WaitParams {
    pub serial: Option<String>,
    pub text: Option<String>,
    pub gone_text: Option<String>,
    pub selector: Option<String>,
    pub screen_changed: Option<bool>,
    pub since_observation_id: Option<String>,
    /// Optional composable postcondition AST (`all`/`any`/`not`/`text`/`gone_text`/`selector`/`foreground`/`logcat_regex`/`screen_changed`).
    pub condition: Option<serde_json::Value>,
    /// Optional target display ID (e.g. headless VirtualDisplay).
    pub display_id: Option<u32>,
    pub timeout: Option<f64>,
    pub interval: Option<f64>,
    /// Foreground package must match (exact or dot-boundary prefix).
    pub package: Option<String>,
    /// Resource-id shorthand (`id=<value>` selector).
    pub id: Option<String>,
    /// Require match to hold stably for this many milliseconds.
    pub stable_ms: Option<u64>,
    pub session_key: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct WaitAuthParams {
    pub serial: Option<String>,
    pub until_unlocked: Option<bool>,
    pub timeout: Option<f64>,
    pub interval: Option<f64>,
    pub settle: Option<f64>,
    /// Also require this text to be visible before reporting the handoff complete.
    pub expect_text: Option<String>,
    /// Also require this selector DSL query to match before reporting the handoff complete.
    pub expect_selector: Option<String>,
    pub session_key: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct WaitReadyParams {
    pub serial: Option<String>,
    pub wait_lock: Option<bool>,
    pub wait_unlocked: Option<bool>,
    pub wait_unpaused: Option<bool>,
    pub avoid_sensitive_apps: Option<bool>,
    pub gone_package: Option<String>,
    pub gone_packages: Option<Vec<String>>,
    pub auto_acquire: Option<bool>,
    pub owner: Option<String>,
    pub reason: Option<String>,
    pub ttl: Option<u64>,
    pub timeout: Option<f64>,
    pub interval: Option<f64>,
    pub session_key: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct LogcatParams {
    /// Action: start, read, stop, or status.
    pub action: String,
    pub serial: Option<String>,
    pub pid: Option<u32>,
    pub tags: Option<Vec<String>>,
    pub level: Option<String>,
    pub grep: Option<String>,
    pub after: Option<u64>,
    pub max: Option<usize>,
    /// Return the NEWEST `max` matching lines instead of the oldest after the cursor.
    pub tail: Option<bool>,
    pub output_path: Option<String>,
    pub session_key: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct RecordParams {
    /// Action: start, stop, or status.
    pub action: String,
    pub serial: Option<String>,
    pub output_path: Option<String>,
    pub max_seconds: Option<f64>,
    /// Optional `control_epoch` from `control_lock`; stale epochs fail closed with EPOCH_MISMATCH.
    pub control_epoch: Option<u64>,
    pub session_key: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct ScriptParams {
    /// Inline QuickJS automation script (`android.*` / `phone.*` global SDK). Evaluate a top-level expression or IIFE `(() => { ... })()` to return a value (do not use bare top-level `return`).
    pub code: Option<String>,
    /// Named built-in or user saved script to run.
    pub name: Option<String>,
    /// Target device serial forwarded as the default for all `android.*` calls inside the script.
    pub serial: Option<String>,
    /// List available scripts only.
    pub list_only: Option<bool>,
    /// Show source of a named script.
    pub show: Option<String>,
    pub args: Option<Map<String, Value>>,
    pub timeout_s: Option<f64>,
    pub memory_mb: Option<usize>,
    pub session_key: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct DndParams {
    /// Action: status, on, off, priority, alarms, or none.
    pub action: String,
    pub serial: Option<String>,
    /// Optional `control_epoch` from `control_lock`; stale epochs fail closed with EPOCH_MISMATCH.
    pub control_epoch: Option<u64>,
    pub session_key: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct ConnectParams {
    /// Action: list, connect, connect-mdns, disconnect, remove, pair, enable-tcpip, or switch-usb.
    pub action: Option<String>,
    pub target: Option<String>,
    pub pairing_code: Option<String>,
    /// Optional `control_epoch` from `control_lock`; stale epochs fail closed with EPOCH_MISMATCH.
    pub control_epoch: Option<u64>,
    pub session_key: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct DiagnoseParams {
    pub device_checks: Option<bool>,
    /// Optional `.json` path strictly confined inside the private runtime dir.
    pub output_path: Option<String>,
    /// Optional `.html` report path strictly confined inside the private runtime dir.
    pub html_output_path: Option<String>,
    /// Optional interactive step-replay timeline `.html` path strictly confined inside the private runtime dir.
    pub timeline_output_path: Option<String>,
    /// Optional OTLP/JSON trace `.json` path strictly confined inside the private runtime dir.
    pub otel_output_path: Option<String>,
    pub serial: Option<String>,
    pub session_key: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct FillSecretParams {
    /// Secret alias resolved host-side (the raw value is NEVER returned, logged or journaled).
    pub alias: String,
    /// Optional explicit secret provider: in_memory, env, keychain, or cli_vault.
    pub provider: Option<String>,
    /// Foreground package allowlist (exact name, or prefix when ending with `.`).
    pub allowed_packages: Option<Vec<String>>,
    /// Permit any foreground package that is not auth / keyguard / SystemUI or user-configured via `AGENT_ANDROID_BLOCKED_PACKAGES`.
    pub allow_any_non_sensitive: Option<bool>,
    /// Target element ref (e.g. `@e3`) from the latest observation.
    #[serde(rename = "ref")]
    pub target_ref: Option<String>,
    /// Target element selector DSL query.
    pub selector: Option<String>,
    pub x: Option<f64>,
    pub y: Option<f64>,
    /// Clear the field before typing.
    pub clear: Option<bool>,
    /// Press Enter/submit after typing.
    pub submit: Option<bool>,
    /// Pin to a specific observation (STALE_OBSERVATION when the screen changed).
    pub observation_id: Option<String>,
    pub serial: Option<String>,
    pub session_key: Option<String>,
    /// Optional `control_epoch` from `control_lock`; stale epochs fail with EPOCH_MISMATCH.
    pub control_epoch: Option<u64>,
    /// Approves the press that `submit` makes on a payment or sign-in screen.
    pub confirm_risky: Option<bool>,
    /// Receipt for the same under `broker_required`.
    pub approval_receipt: Option<Value>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct QaParams {
    pub serial: Option<String>,
    pub session_key: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct EvalParams {
    /// TaskEval JSON spec (`{"task_id":"t1","assertions":[{"name":"fg","condition":{"op":"foreground_package","package":"com.android.chrome"}},{"name":"text","condition":{"op":"text_contains","text":"Example Domain"}}]}` — also accepts shorthand `{"foreground":"..."}` / `{"text":"..."}`). `task_id` defaults to `"inline"` if omitted.
    pub spec: Value,
    pub serial: Option<String>,
    pub display_id: Option<u32>,
    pub session_key: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct AudioListenParams {
    /// Capture duration in milliseconds (default: 2000, clamped to 100..=30000).
    pub duration_ms: Option<u64>,
    /// Optionally transcribe recorded audio using local Whisper.
    pub transcribe: Option<bool>,
    /// Audio capture source: `"mic"`, `"playback"`, or `"auto"`.
    pub source: Option<String>,
    pub serial: Option<String>,
    pub session_key: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct ManageWorkflowsParams {
    /// Action: list, enable, disable, or reset.
    pub action: String,
    /// Target workflow group: core, input, vision, safety, diagnostics, or flow_eval.
    pub group: Option<String>,
    /// Optional list of workflow groups to enable or disable together.
    pub groups: Option<Vec<String>>,
    pub session_key: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct VisualAssertParams {
    /// Natural-language visual assertion prompt evaluated against a PII-redacted screenshot.
    pub prompt: String,
    /// Must be explicitly `true` (and VLM env configured) or fails closed with VLM_NOT_CONFIGURED.
    pub allow_vlm: Option<bool>,
    pub serial: Option<String>,
    pub session_key: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct VisionDagParams {
    /// Serialized VisionDag JSON string (alternative to `dag`).
    pub dag_json: Option<String>,
    /// Inline VisionDag JSON object (alternative to `dag_json`).
    pub dag: Option<Value>,
    /// Optional entry node ID (defaults to `"entry"` or first node).
    pub entry_node: Option<String>,
    /// Maximum DAG traversal steps (default 16).
    pub max_steps: Option<usize>,
    /// Enable multi-frame reactive action/interrupt loop (requires `--allow-control`).
    pub execute: Option<bool>,
    /// Confirm risky actions when `execute: true`.
    pub confirm_risky: Option<bool>,
    /// Optional `control_epoch` from `control_lock` when `execute: true`.
    pub control_epoch: Option<u64>,
    /// Optional cryptographic HMAC-bound single-use `ApprovalReceipt` when `execute: true`.
    pub approval_receipt: Option<Value>,
    pub serial: Option<String>,
    pub session_key: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct OtgParams {
    /// Action: probe (read-only USB AOAv2 discovery), start_accessory, key, mouse, abs_touch, or tap.
    pub action: Option<String>,
    /// Text or key chord for `action="key"`, or `"x,y"` for `abs_touch`/`tap`.
    pub text: Option<String>,
    /// Relative mouse X delta (`-127..=127`) for `action="mouse"`.
    pub dx: Option<i32>,
    /// Relative mouse Y delta (`-127..=127`) for `action="mouse"`.
    pub dy: Option<i32>,
    /// HID mouse button bitmask for `action="mouse"`.
    pub buttons: Option<u8>,
    /// Absolute X coordinate (`0..=32767`) for `action="abs_touch"|"tap"`.
    pub x: Option<u16>,
    /// Absolute Y coordinate (`0..=32767`) for `action="abs_touch"|"tap"`.
    pub y: Option<u16>,
    /// Approve a press on a payment, transfer or sign-in control, or on a screen that cannot be read.
    pub confirm_risky: Option<bool>,
    pub serial: Option<String>,
    /// Optional `control_epoch` from `control_lock`; stale epochs fail closed with EPOCH_MISMATCH.
    pub control_epoch: Option<u64>,
    pub session_key: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct VdisplayParams {
    /// Action: create, capture, handoff, park, unpark, destroy, or list.
    pub action: String,
    pub display_id: Option<u32>,
    /// Optional Android package to auto-launch onto a newly created virtual display (`action="create"`).
    pub package: Option<String>,
    /// VirtualDisplay width in pixels (default 1080).
    pub width: Option<u32>,
    /// VirtualDisplay height in pixels (default 1920).
    pub height: Option<u32>,
    /// VirtualDisplay density DPI (default 320).
    pub dpi: Option<u32>,
    pub serial: Option<String>,
    /// Optional `control_epoch` from `control_lock`; stale epochs fail closed with EPOCH_MISMATCH.
    pub control_epoch: Option<u64>,
    pub session_key: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct VisualQueryParams {
    /// Natural-language visual query or grounding goal evaluated against a PII-redacted screenshot.
    pub prompt: String,
    /// Must be explicitly `true` (and VLM env configured) or fails closed with VLM_NOT_CONFIGURED.
    pub allow_vlm: Option<bool>,
    /// When `true`, runs `aiAct` visual action grounding (`call_vlm_visual_ground`) instead of free-form Q&A.
    pub ground: Option<bool>,
    /// When `true`, executes the grounded action via `act()` (requires `--allow-control`).
    pub execute: Option<bool>,
    /// Confirm risky actions when `execute: true`.
    pub confirm_risky: Option<bool>,
    /// Optional `control_epoch` from `control_lock` when `execute: true`.
    pub control_epoch: Option<u64>,
    /// Optional cryptographic HMAC-bound single-use `ApprovalReceipt` when `execute: true`.
    pub approval_receipt: Option<Value>,
    pub serial: Option<String>,
    pub session_key: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct FlowParams {
    /// Inline Maestro-compatible YAML or JSON flow string (alternative to `yaml` / `spec`).
    pub flow: Option<String>,
    /// Alias for `flow`: inline Maestro-compatible YAML flow string.
    pub yaml: Option<String>,
    /// Inline Maestro-compatible JSON flow object (alternative to `flow`).
    pub spec: Option<Value>,
    /// Optional template substitution variables (`{{KEY}}`).
    pub vars: Option<Map<String, Value>>,
    pub serial: Option<String>,
    pub confirm_risky: Option<bool>,
    /// Optional `control_epoch` from `control_lock`; stale epochs fail closed with EPOCH_MISMATCH.
    pub control_epoch: Option<u64>,
    pub session_key: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct BenchParams {
    /// Benchmark suite: eval, corpus, safety, latency, or all.
    pub suite: Option<String>,
    /// Optional corpus category filter (`contacts`, `clock`, `calendar`, `notes`, `files`, `settings`, `messaging`, `finance_ledger`, `recipes`, `media`, `tasks`, `cross_app`).
    pub category: Option<String>,
    /// Sample iterations for `suite="latency"` (1..=500, default 10).
    pub iterations: Option<usize>,
    /// Optional absolute p95 latency budget in milliseconds for `suite="latency"`.
    pub max_p95_ms: Option<f64>,
    /// Optional baseline p95 latency in milliseconds for `suite="latency"` regression gating.
    pub baseline_p95_ms: Option<f64>,
    /// Maximum allowed relative p95 regression percentage for `suite="latency"` (default 20.0).
    pub max_regression_pct: Option<f64>,
    /// Optional `.xml` JUnit output path strictly confined inside the private runtime dir.
    pub junit_output_path: Option<String>,
    pub serial: Option<String>,
    pub session_key: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct EstopParams {
    /// Action: trigger (emergency stop + pause + lock release) or status. (`clear` is OPERATOR_ONLY and refused.)
    pub action: Option<String>,
    /// Optional human-readable reason for triggering E-STOP.
    pub reason: Option<String>,
    pub serial: Option<String>,
    pub session_key: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct SteeringParams {
    /// Action: peek (read-only inspection of human steering guidance). (`push` is OPERATOR_ONLY and refused.)
    pub action: Option<String>,
    pub session_key: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct IluxPurchaseGateParams {
    /// Trusted PurchaseIntent JSON object (`order_key`, `buyer_id`, `product`, `option_color`, `quantity`, `random_address`, `safe_phone`, `target_amount_won`, optional `exact_amount_card_override`).
    pub intent: Value,
    /// Observed PurchaseProof JSON object (`buyer_id`, `product`, `option_color`, `quantity`, `address`, `safe_phone`, `button_amount_won`, `card`).
    pub proof: Value,
    /// Optional correlation ID (scrubbed before transmission and audit logging).
    pub request_id: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct MuxSimulateParams {
    /// Synthetic device serials to simulate.
    pub devices: Vec<String>,
    /// Number of synthetic tasks to enqueue.
    pub tasks: u32,
    /// Deterministic PRNG seed.
    pub seed: u64,
    /// Priority aging interval in milliseconds.
    pub aging_ms: u64,
    /// Breaker cooldown in milliseconds.
    pub cooldown_ms: u64,
    /// Breaker failure threshold.
    pub failure_threshold: u32,
    /// Lease TTL in milliseconds.
    pub ttl_ms: u64,
    /// Include redacted audit ring entries in output.
    #[serde(default)]
    pub audit: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct MuxLeaseParams {
    /// Lease operation: status | acquire | release | renew.
    pub operation: String,
    /// Explicit target device serial (no implicit fallback).
    pub serial: String,
    /// Optional lease owner label.
    pub owner: Option<String>,
    /// Optional lease TTL in milliseconds.
    pub ttl_ms: Option<u64>,
    /// Optional lease directory (must be confined to private runtime dir).
    pub lease_dir: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct ScreenDiffParams {
    /// Before AX tree JSON.
    pub before_json: Value,
    /// After AX tree JSON.
    pub after_json: Value,
    /// Run SensitiveScreenGuard on the after tree.
    #[serde(default = "default_true_bool")]
    pub guard: bool,
    /// Redact displayed/exported text (cannot be disabled).
    #[serde(default = "default_true_bool")]
    pub redact: bool,
}

fn default_true_bool() -> bool {
    true
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct ScreenGuardParams {
    /// Screen text/node signals to evaluate.
    pub signals: Vec<String>,
    /// Optional foreground Android package name.
    pub package: Option<String>,
    /// Optional foreground Android activity name.
    pub activity: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct ActionGuardParams {
    /// Synthetic ActionEvent JSON objects.
    pub events: Vec<Value>,
    /// Synthetic ScreenContext JSON object.
    pub screen: Value,
    /// Optional GuardConfig JSON object.
    pub config: Option<Value>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PurchasePreflightParams {
    /// Target settlement amount in won (integer i64 widened to i128).
    pub target_amount_won: i64,
    /// Observed UI pay button amount after discount in won.
    pub ui_pay_button_after_discount_won: i64,
    /// Optional listed price in won.
    pub listed_price_won: Option<i64>,
    /// Optional card discount in basis points.
    pub discount_bp: Option<u32>,
    /// Optional fixed card discount in won.
    pub discount_fixed_won: Option<i64>,
    /// Optional max card discount cap in won.
    pub discount_max_won: Option<i64>,
    /// Optional minimum spend for card discount in won.
    pub discount_min_spend_won: Option<i64>,
    /// Buyer identifier.
    pub buyer_id: String,
    /// Explicit device serial.
    pub device_serial: String,
    /// Optional card last 4 digits.
    pub card_last4: Option<String>,
    /// Optional card label.
    pub card_label: Option<String>,
    /// Whether safe number checkbox is checked.
    pub safe_number_checked: bool,
    /// Observed quantity.
    pub quantity: u32,
    /// Expected quantity.
    pub expected_quantity: u32,
    /// Selected SKU option.
    pub selected_option: String,
    /// Expected SKU option.
    pub expected_option: String,
    /// Campaign identifier.
    pub campaign_id: String,
    /// SKU option identifier.
    pub sku_option: String,
    /// Monotonic line sequence number.
    pub line_seq: u64,
}

fn schema_of<T: JsonSchema>(profile: SchemaProfile) -> Value {
    let raw = serde_json::to_value(schema_for!(T))
        .unwrap_or_else(|_| serde_json::json!({ "type": "object" }));
    normalize_schema_for_profile(&raw, profile)
}

/// Build all 47 MCP tool definitions with `prefix` (`"android_"` default or `"phone_"`).
pub fn build_tool_definitions_for_profile(
    prefix: &str,
    control_enabled: bool,
    profile: SchemaProfile,
) -> Vec<McpToolDefinition> {
    let ctrl_note = if control_enabled {
        "Control is ENABLED for this session."
    } else {
        "READ-ONLY session: mutating calls fail closed with CONTROL_DISABLED."
    };

    let t = |suffix: &str, desc: String, schema: Value| {
        let (title, annotations) = tool_metadata(suffix);
        McpToolDefinition {
            name: format!("{prefix}{suffix}"),
            title: Some(title.to_string()),
            description: desc,
            input_schema: schema,
            annotations: Some(annotations),
            execution: tool_supports_task(suffix).then(|| McpToolExecution {
                task_support: "optional".to_string(),
            }),
        }
    };

    vec![
        t("devices", "List connected USB / Wireless ADB Android devices and optional mDNS services.".into(), schema_of::<DevicesParams>(profile)),
        t("capabilities", "Inspect active Rust Android bridge capabilities (embedded MIT helper DEX, scrcpy, OCR/Vision, safety gates).".into(), schema_of::<EmptySessionParams>(profile)),
        t("status", "Inspect Android device status, display geometry, foreground app, auth/call/banner, and FLAG_SECURE state.".into(), schema_of::<EmptySessionParams>(profile)),
        t("control_lock", "Inspect, acquire, renew, preempt, release, or event-driven FIFO wait for exclusive device control lock (acquire/renew/preempt return a fencing `control_epoch`).".into(), schema_of::<ControlLockParams>(profile)),
        t("apps", "List installed Android packages (read-only).".into(), schema_of::<AppsParams>(profile)),
        t("icons", "Read foreground launcher/app icon layout from Accessibility tree.".into(), schema_of::<EmptySessionParams>(profile)),
        t("ax", "Read Accessibility tree elements of the foreground Android app.".into(), schema_of::<AxParams>(profile)),
        t("push", format!("Push a local file onto Android under /data/local/tmp/ or /sdcard/Download/. ({ctrl_note})"), schema_of::<PushParams>(profile)),
        t("pull", "Pull a remote Android file to a local 0600 file (read-only).".into(), schema_of::<PullParams>(profile)),
        t("observe", "Capture Android screen PNG + @e1..@eN elements (Helper DEX AX / Vision / OCR fallback) with optional Cobalt #3A5CFF SoM badges and inline JPEG.".into(), schema_of::<ObserveParams>(profile)),
        t("act", format!("Perform an Android input or app action (tap, swipe, scroll, IME-safe Korean type_text, fill, press_key, display_power, launch_app, terminate_app). ({ctrl_note})"), schema_of::<ActParams>(profile)),
        t("batch", format!("Execute a sequence of Android actions/sleeps/observes with {{{{arg}}}} expansion (halts immediately on outcome=unknown). ({ctrl_note})"), schema_of::<BatchParams>(profile)),
        t("pause", "Pause AI mutations for human takeover (reads remain live; resume is local operator terminal ONLY).".into(), schema_of::<PauseParams>(profile)),
        t("wait", "Poll until text/selector/screen-change postcondition matches or timeout expires.".into(), schema_of::<WaitParams>(profile)),
        t("wait_auth", "Hand off Keyguard, BiometricPrompt, or FLAG_SECURE screen to human owner and wait for completion.".into(), schema_of::<WaitAuthParams>(profile)),
        t("wait_ready", "Zero-screenshot readiness wait: waits until control_lock is free, unlocked, unpaused, and outside user-blocked/auth screens.".into(), schema_of::<WaitReadyParams>(profile)),
        t("doctor", "Run host prerequisites and optional Android device readiness diagnostics (including UIAUTOMATION_CONFLICT detection).".into(), schema_of::<DoctorParams>(profile)),
        t("read", "Read normalized Android Accessibility tree (embedded MIT helper DEX -> uiautomator fallback; passwords redacted).".into(), schema_of::<ReadParams>(profile)),
        t("find", "Find Android Accessibility elements matching a selector DSL query, or locate visual targets via pure-Rust NCC / ORB feature template_path or color_rgb matching (method=template|feature|color).".into(), schema_of::<FindParams>(profile)),
        t("logcat", "Start, cursor-read, inspect, or stop the resident Android logcat ring buffer.".into(), schema_of::<LogcatParams>(profile)),
        t("record", "Record the Android screen to an owner-only 0600 MP4 file (start, stop, status).".into(), schema_of::<RecordParams>(profile)),
        t("script", format!("Run an embedded QuickJS Code Mode automation script (`android.*` / `phone.*` SDK) in one call. ({ctrl_note})"), schema_of::<ScriptParams>(profile)),
        t("dnd", format!("Inspect or switch Android Do Not Disturb (restores prior zen_mode; reports DND_UNSUPPORTED honestly on Android 8-9). ({ctrl_note})"), schema_of::<DndParams>(profile)),
        t("connect", "List, connect, connect-mdns, disconnect, remove, pair, enable-tcpip, or switch-usb Android debugging endpoints.".into(), schema_of::<ConnectParams>(profile)),
        t("diagnose", "Collect a secret-redacted 0600 diagnostic JSON bundle (plus optional HTML/timeline/OTLP exports) inside the private runtime directory.".into(), schema_of::<DiagnoseParams>(profile)),
        t("fill_secret", format!("Type a stored secret (by alias) into a password field without ever exposing the value. The host must have bound the alias to that package (AGENT_ANDROID_ALIAS_PACKAGES_<ALIAS>); allowed_packages or allow_any_non_sensitive is still required and can only narrow the binding. Refuses auth/keyguard/FLAG_SECURE and user-blocked packages. ({ctrl_note})"), schema_of::<FillSecretParams>(profile)),
        t("qa", "Run the zero-mutation read-only QA matrix against the device.".into(), schema_of::<QaParams>(profile)),
        t("eval", "Evaluate a deterministic TaskEval JSON postcondition spec against live device state (read-only).".into(), schema_of::<EvalParams>(profile)),
        t("audio_listen", "Capture device audio (honest AUDIO_UNSUPPORTED on API < 30), apply RMS silence gate, and optionally transcribe locally (read-only).".into(), schema_of::<AudioListenParams>(profile)),
        t("manage_workflows", format!("List (read-only), enable, disable, or reset dynamic MCP workflow tool groups (`core`, `input`, `vision`, `safety`, `diagnostics`, `flow_eval`) for every session of this server and emit `notifications/tools/list_changed`. `pause` and `estop` always stay on. ({ctrl_note})"), schema_of::<ManageWorkflowsParams>(profile)),
        t("visual_assert", "Strictly opt-in, PII-redacted VLM visual assertion (fails closed with VLM_NOT_CONFIGURED / FLAG_SECURE_BLOCKED / BLOCKED_SENSITIVE_APP).".into(), schema_of::<VisualAssertParams>(profile)),
        t("visual_query", format!("Strictly opt-in, PII-redacted VLM visual query, action grounding (`ground=true`), or grounded execution (`execute=true`; fails closed with VLM_NOT_CONFIGURED / FLAG_SECURE_BLOCKED / BLOCKED_SENSITIVE_APP). ({ctrl_note})"), schema_of::<VisualQueryParams>(profile)),
        t("vision_dag", format!("Parse and execute a declarative multi-engine Vision DAG against a privacy-redacted screenshot and UI elements (`execute=true` runs reactive action loop; refuses FLAG_SECURE and sensitive apps). ({ctrl_note})"), schema_of::<VisionDagParams>(profile)),
        t("otg", format!("Probe USB AOAv2 OTG devices (`probe`, read-only) or inject HID keyboard/mouse input (`key`/`mouse`). ({ctrl_note})"), schema_of::<OtgParams>(profile)),
        t("vdisplay", format!("Manage headless non-secure VirtualDisplay (`list`/`capture` read-only; `create`/`handoff`/`park`/`unpark`/`destroy` gated by control policy). ({ctrl_note})"), schema_of::<VdisplayParams>(profile)),
        t("cameras", "List device cameras via scrcpy enumeration (`id`, `facing`, `sizes`, `fps_ranges`; read-only).".into(), schema_of::<EmptySessionParams>(profile)),
        t("flow", format!("Parse and execute a declarative Maestro-compatible YAML/JSON flow against live device state. ({ctrl_note})"), schema_of::<FlowParams>(profile)),
        t("bench", "Run offline deterministic benchmark suites (`eval`, `corpus`, `safety`, `latency`, `all`; read-only).".into(), schema_of::<BenchParams>(profile)),
        t("estop", "Trigger Emergency Stop (`trigger`, pauses AI, releases control_lock & active inputs) or inspect status (`status`); `clear` is OPERATOR_ONLY and refused.".into(), schema_of::<EstopParams>(profile)),
        t("steering", "Inspect queued human-in-the-loop steering guidance (`action=\"peek\"`, read-only; `push` is OPERATOR_ONLY).".into(), schema_of::<SteeringParams>(profile)),
        t("ilux_purchase_gate", "Evaluate checkout proof against trusted purchase intent using the exact 1-won ilux purchase gate (off|shadow|primary, read-only).".into(), schema_of::<IluxPurchaseGateParams>(profile)),
        t("mux_simulate", "Run deterministic offline multi-device scheduler, lease, and breaker simulation with redacted audit output (read-only).".into(), schema_of::<MuxSimulateParams>(profile)),
        t("mux_lease", format!("Inspect (`status`) or manage (`acquire`/`release`/`renew`) a per-serial ADB mux lease routed through the single effective lease authority. ({ctrl_note})"), schema_of::<MuxLeaseParams>(profile)),
        t("screen_diff", "Diff two synthetic Accessibility trees and optionally evaluate SensitiveScreenGuard with mandatory redaction (read-only).".into(), schema_of::<ScreenDiffParams>(profile)),
        t("screen_guard", "Evaluate synthetic screen signals, package, and activity against the fail-closed SensitiveScreenGuard policy (read-only).".into(), schema_of::<ScreenGuardParams>(profile)),
        t("action_guard", "Evaluate synthetic ActionEvent and ScreenContext sequences against replay, policy, and loop-breaker guards (read-only).".into(), schema_of::<ActionGuardParams>(profile)),
        t("purchase_preflight", "Run pure exact-won purchase preflight (ExactWonGate, BuyerPolicy, in-memory IdempotencyLedger) without initiating payment (read-only).".into(), schema_of::<PurchasePreflightParams>(profile)),
    ]
}

/// Keep only the tools in `tool_profile` (`prefix` is the active `android_` / `phone_` prefix).
pub fn filter_tools_for_profile(
    all: Vec<McpToolDefinition>,
    prefix: &str,
    tool_profile: ToolProfile,
) -> Vec<McpToolDefinition> {
    all.into_iter()
        .filter(|tool| {
            let suffix = tool.name.strip_prefix(prefix).unwrap_or(&tool.name);
            tool_profile.includes(suffix)
        })
        .collect()
}

pub fn filter_tools(
    all: Vec<McpToolDefinition>,
    allowlist: Option<&[String]>,
) -> Vec<McpToolDefinition> {
    let Some(list) = allowlist else {
        return all;
    };
    if list.is_empty() {
        return all;
    }
    all.into_iter()
        .filter(|tool| {
            list.iter().any(|allowed| {
                let a = allowed.trim();
                tool.name.eq_ignore_ascii_case(a)
                    || tool
                        .name
                        .strip_prefix("android_")
                        .or_else(|| tool.name.strip_prefix("phone_"))
                        .is_some_and(|s| s.eq_ignore_ascii_case(a))
            })
        })
        .collect()
}

// ---------------------------------------------------------------------------------------------
// MCP 2025-11-25 Tasks (`tasks/list|get|result|cancel` + task-augmented `tools/call`)
// ---------------------------------------------------------------------------------------------

/// Tool suffixes that advertise `execution.taskSupport = "optional"` (long-running tools).
pub const TASK_TOOL_SUFFIXES: &[&str] = &["wait", "flow", "bench", "qa"];
pub const TASK_DEFAULT_TTL_MS: u64 = 10 * 60 * 1000;
pub const TASK_MIN_TTL_MS: u64 = 1_000;
pub const TASK_MAX_TTL_MS: u64 = 60 * 60 * 1000;
pub const TASK_POLL_INTERVAL_MS: u64 = 1_000;
pub const MAX_TASKS: usize = 128;
pub const TASK_LIST_PAGE_SIZE: usize = 50;
/// `_meta` key linking a message to its task (`tasks/result`, status notifications).
pub const RELATED_TASK_META_KEY: &str = "io.modelcontextprotocol/related-task";
/// `_meta` key for agent-android progress metadata attached to a task object.
pub const TASK_PROGRESS_META_KEY: &str = "agent-android/progress";

/// Whether the tool `suffix` (without `android_` / `phone_`) may run as an MCP task.
pub fn tool_supports_task(suffix: &str) -> bool {
    TASK_TOOL_SUFFIXES.contains(&suffix)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TaskStatus {
    Working,
    InputRequired,
    Completed,
    Failed,
    Cancelled,
}

impl TaskStatus {
    pub const fn is_terminal(self) -> bool {
        matches!(self, Self::Completed | Self::Failed | Self::Cancelled)
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Working => "working",
            Self::InputRequired => "input_required",
            Self::Completed => "completed",
            Self::Failed => "failed",
            Self::Cancelled => "cancelled",
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum TaskError {
    Poisoned,
    NotFound,
    LimitReached,
    AlreadyTerminal(TaskStatus),
    /// The task ended without a result (cancelled / expired / internal error).
    NoResult(String),
}

impl TaskError {
    pub fn message(&self) -> String {
        match self {
            Self::Poisoned => "Task registry is unavailable".into(),
            Self::NotFound => {
                "Task not found (unknown, expired, or owned by another session)".into()
            }
            Self::LimitReached => "Task registry is full; retry after a task finishes".into(),
            Self::AlreadyTerminal(s) => {
                format!(
                    "Cannot cancel task already in terminal status '{}'",
                    s.as_str()
                )
            }
            Self::NoResult(m) => m.clone(),
        }
    }
}

/// Immutable point-in-time view of a task (MCP `Task` object).
#[derive(Debug, Clone, PartialEq)]
pub struct TaskSnapshot {
    pub task_id: String,
    pub status: TaskStatus,
    pub status_message: Option<String>,
    pub created_at: String,
    pub last_updated_at: String,
    pub ttl_ms: u64,
    pub poll_interval_ms: u64,
    pub tool: String,
    pub progress: Option<(f64, Option<f64>, Option<String>)>,
}

impl TaskSnapshot {
    /// Serialize as the MCP 2025-11-25 `Task` object (with progress under `_meta`).
    pub fn to_json(&self) -> Value {
        let mut obj = serde_json::json!({
            "taskId": self.task_id,
            "status": self.status.as_str(),
            "createdAt": self.created_at,
            "lastUpdatedAt": self.last_updated_at,
            "ttl": self.ttl_ms,
            "pollInterval": self.poll_interval_ms,
        });
        if let Some(msg) = &self.status_message {
            obj["statusMessage"] = Value::String(msg.clone());
        }
        let mut meta = serde_json::json!({ "agent-android/tool": self.tool });
        if let Some((progress, total, message)) = &self.progress {
            let mut p = serde_json::json!({ "progress": progress });
            if let Some(t) = total {
                p["total"] = serde_json::json!(t);
            }
            if let Some(m) = message {
                p["message"] = Value::String(m.clone());
            }
            meta[TASK_PROGRESS_META_KEY] = p;
        }
        obj["_meta"] = meta;
        obj
    }
}

/// Terminal outcome of a task as returned by `tasks/result`.
#[derive(Debug, Clone, PartialEq)]
pub enum TaskOutcome {
    /// The underlying request's `result` (a `CallToolResult` for tools).
    Result(Value),
    /// The underlying request failed with a JSON-RPC error object.
    Error(Value),
}

#[derive(Debug)]
struct TaskEntry {
    id: String,
    owner: String,
    tool: String,
    status: TaskStatus,
    status_message: Option<String>,
    created: Instant,
    created_wall: SystemTime,
    updated_wall: SystemTime,
    ttl: Duration,
    progress: Option<(f64, Option<f64>, Option<String>)>,
    outcome: Option<TaskOutcome>,
    abort: Option<tokio::task::AbortHandle>,
}

impl TaskEntry {
    fn snapshot(&self) -> TaskSnapshot {
        TaskSnapshot {
            task_id: self.id.clone(),
            status: self.status,
            status_message: self.status_message.clone(),
            created_at: iso8601_utc(self.created_wall),
            last_updated_at: iso8601_utc(self.updated_wall),
            ttl_ms: self.ttl.as_millis() as u64,
            poll_interval_ms: TASK_POLL_INTERVAL_MS,
            tool: self.tool.clone(),
            progress: self.progress.clone(),
        }
    }

    fn touch(&mut self) {
        self.updated_wall = SystemTime::now();
    }
}

#[derive(Debug, Default)]
struct TaskRegistryState {
    next_seq: u64,
    tasks: BTreeMap<u64, TaskEntry>,
}

/// Bounded in-memory MCP task registry: monotonic task ids, TTL eviction, owner (session)
/// isolation, state machine (`working` / `input_required` / terminal), progress metadata and
/// abortable background execution.
#[derive(Debug)]
pub struct TaskRegistry {
    max_tasks: usize,
    state: Mutex<TaskRegistryState>,
    changed: tokio::sync::Notify,
}

impl Default for TaskRegistry {
    fn default() -> Self {
        Self::new(MAX_TASKS)
    }
}

impl TaskRegistry {
    pub fn new(max_tasks: usize) -> Self {
        Self {
            max_tasks: max_tasks.max(1),
            state: Mutex::new(TaskRegistryState::default()),
            changed: tokio::sync::Notify::new(),
        }
    }

    pub fn clamp_ttl_ms(requested: Option<u64>) -> u64 {
        requested
            .unwrap_or(TASK_DEFAULT_TTL_MS)
            .clamp(TASK_MIN_TTL_MS, TASK_MAX_TTL_MS)
    }

    fn sweep(st: &mut TaskRegistryState, now: Instant) -> (usize, Vec<tokio::task::AbortHandle>) {
        let expired: Vec<u64> = st
            .tasks
            .iter()
            .filter(|(_, t)| now.checked_duration_since(t.created).unwrap_or_default() >= t.ttl)
            .map(|(k, _)| *k)
            .collect();
        let mut aborts = Vec::new();
        for k in &expired {
            if let Some(mut t) = st.tasks.remove(k) {
                if let Some(a) = t.abort.take() {
                    aborts.push(a);
                }
            }
        }
        (expired.len(), aborts)
    }

    /// Evict tasks whose TTL (from creation) elapsed, aborting any still-running work.
    pub fn sweep_at(&self, now: Instant) -> usize {
        let (n, aborts) = {
            let mut st = self
                .state
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            Self::sweep(&mut st, now)
        };
        for a in &aborts {
            a.abort();
        }
        if n > 0 {
            self.changed.notify_waiters();
        }
        n
    }

    /// Drop every task of a closed session, aborting any still-running work.
    pub fn remove_owner(&self, owner: &str) -> usize {
        let aborts: Vec<Option<tokio::task::AbortHandle>> = {
            let mut st = self
                .state
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let keys: Vec<u64> = st
                .tasks
                .iter()
                .filter(|(_, t)| t.owner == owner)
                .map(|(k, _)| *k)
                .collect();
            keys.iter()
                .filter_map(|k| st.tasks.remove(k))
                .map(|mut t| t.abort.take())
                .collect()
        };
        for a in aborts.iter().flatten() {
            a.abort();
        }
        self.changed.notify_waiters();
        aborts.len()
    }

    pub fn len(&self) -> usize {
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .tasks
            .len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Create a `working` task for `owner`; evicts expired tasks first and the oldest terminal
    /// task when full. Fails with [`TaskError::LimitReached`] if every slot is still running.
    pub fn create(
        &self,
        owner: &str,
        tool: &str,
        ttl_ms: Option<u64>,
    ) -> Result<TaskSnapshot, TaskError> {
        let mut aborts = Vec::new();
        let res = {
            let mut st = match self.state.lock() {
                Ok(g) => g,
                Err(_) => return Err(TaskError::Poisoned),
            };
            aborts.extend(Self::sweep(&mut st, Instant::now()).1);
            while st.tasks.len() >= self.max_tasks {
                let oldest_terminal = st
                    .tasks
                    .iter()
                    .find(|(_, t)| t.status.is_terminal())
                    .map(|(k, _)| *k);
                match oldest_terminal {
                    Some(k) => {
                        st.tasks.remove(&k);
                    }
                    None => break,
                }
            }
            if st.tasks.len() >= self.max_tasks {
                Err(TaskError::LimitReached)
            } else {
                st.next_seq += 1;
                let seq = st.next_seq;
                let now_wall = SystemTime::now();
                let entry = TaskEntry {
                    id: format!("task-{seq:08}-{}", uuid::Uuid::new_v4().simple()),
                    owner: owner.to_string(),
                    tool: tool.to_string(),
                    status: TaskStatus::Working,
                    status_message: Some(format!("{tool} is running")),
                    created: Instant::now(),
                    created_wall: now_wall,
                    updated_wall: now_wall,
                    ttl: Duration::from_millis(Self::clamp_ttl_ms(ttl_ms)),
                    progress: Some((0.0, Some(1.0), Some(format!("{tool} started")))),
                    outcome: None,
                    abort: None,
                };
                let snap = entry.snapshot();
                st.tasks.insert(seq, entry);
                Ok(snap)
            }
        };
        for a in &aborts {
            a.abort();
        }
        res
    }

    fn find_mut<'a>(
        st: &'a mut TaskRegistryState,
        owner: Option<&str>,
        id: &str,
    ) -> Option<&'a mut TaskEntry> {
        st.tasks
            .values_mut()
            .find(|t| t.id == id && owner.is_none_or(|o| t.owner == o))
    }

    pub fn attach_abort(&self, id: &str, handle: tokio::task::AbortHandle) {
        let mut st = match self.state.lock() {
            Ok(g) => g,
            Err(_) => {
                handle.abort();
                return;
            }
        };
        match Self::find_mut(&mut st, None, id) {
            Some(t) if !t.status.is_terminal() => t.abort = Some(handle),
            _ => handle.abort(),
        }
    }

    pub fn get(&self, owner: &str, id: &str) -> Result<TaskSnapshot, TaskError> {
        let mut st = self.state.lock().map_err(|_| TaskError::Poisoned)?;
        let _ = Self::sweep(&mut st, Instant::now());
        Self::find_mut(&mut st, Some(owner), id)
            .map(|t| t.snapshot())
            .ok_or(TaskError::NotFound)
    }

    /// Paginated listing (oldest first). `cursor` is the opaque value of a previous page.
    pub fn list(
        &self,
        owner: &str,
        cursor: Option<&str>,
        page_size: usize,
    ) -> Result<(Vec<TaskSnapshot>, Option<String>), TaskError> {
        let after: u64 = match cursor {
            None => 0,
            Some(c) => c
                .strip_prefix("t:")
                .and_then(|n| n.parse().ok())
                .ok_or(TaskError::NotFound)?,
        };
        let page = page_size.clamp(1, TASK_LIST_PAGE_SIZE);
        let mut st = self.state.lock().map_err(|_| TaskError::Poisoned)?;
        let _ = Self::sweep(&mut st, Instant::now());
        let mut matching = st
            .tasks
            .range((std::ops::Bound::Excluded(after), std::ops::Bound::Unbounded))
            .filter(|(_, t)| t.owner == owner);
        let mut out = Vec::new();
        let mut last_seq = 0;
        for (seq, t) in matching.by_ref().take(page) {
            last_seq = *seq;
            out.push(t.snapshot());
        }
        let next = matching.next().map(|_| format!("t:{last_seq}"));
        Ok((out, next))
    }

    /// Cancel a non-terminal task (aborting its work). Terminal tasks cannot be cancelled.
    pub fn cancel(&self, owner: &str, id: &str) -> Result<TaskSnapshot, TaskError> {
        let (snap, abort) = {
            let mut st = self.state.lock().map_err(|_| TaskError::Poisoned)?;
            let t = Self::find_mut(&mut st, Some(owner), id).ok_or(TaskError::NotFound)?;
            if t.status.is_terminal() {
                return Err(TaskError::AlreadyTerminal(t.status));
            }
            t.status = TaskStatus::Cancelled;
            t.status_message = Some("Cancelled by client request".into());
            t.outcome = None;
            t.touch();
            (t.snapshot(), t.abort.take())
        };
        if let Some(a) = abort {
            a.abort();
        }
        self.changed.notify_waiters();
        Ok(snap)
    }

    /// Record the underlying result. `isError: true` tool results move the task to `failed`.
    /// No-op (returns `None`) if the task already reached a terminal status (e.g. cancelled).
    pub fn complete(&self, id: &str, result: Value) -> Option<TaskSnapshot> {
        let is_err = result.get("isError").and_then(Value::as_bool) == Some(true);
        let snap = {
            let mut st = match self.state.lock() {
                Ok(g) => g,
                Err(_) => return None,
            };
            let t = Self::find_mut(&mut st, None, id)?;
            if t.status.is_terminal() {
                return None;
            }
            t.status = if is_err {
                TaskStatus::Failed
            } else {
                TaskStatus::Completed
            };
            t.status_message = Some(if is_err {
                "Tool returned an error result".into()
            } else {
                "Completed".into()
            });
            t.progress = Some((
                1.0,
                Some(1.0),
                Some(t.status_message.clone().unwrap_or_default()),
            ));
            t.outcome = Some(TaskOutcome::Result(result));
            t.abort = None;
            t.touch();
            t.snapshot()
        };
        self.changed.notify_waiters();
        Some(snap)
    }

    pub fn fail(&self, id: &str, error: Value) -> Option<TaskSnapshot> {
        let snap = {
            let mut st = match self.state.lock() {
                Ok(g) => g,
                Err(_) => return None,
            };
            let t = Self::find_mut(&mut st, None, id)?;
            if t.status.is_terminal() {
                return None;
            }
            t.status = TaskStatus::Failed;
            t.status_message = error
                .get("message")
                .and_then(Value::as_str)
                .map(ToString::to_string)
                .or_else(|| Some("Task failed".into()));
            t.outcome = Some(TaskOutcome::Error(error));
            t.abort = None;
            t.touch();
            t.snapshot()
        };
        self.changed.notify_waiters();
        Some(snap)
    }

    pub fn set_progress(
        &self,
        id: &str,
        progress: f64,
        total: Option<f64>,
        message: Option<String>,
    ) -> Option<TaskSnapshot> {
        let mut st = match self.state.lock() {
            Ok(g) => g,
            Err(_) => return None,
        };
        let t = Self::find_mut(&mut st, None, id)?;
        if t.status.is_terminal() {
            return None;
        }
        t.progress = Some((progress, total, message));
        t.touch();
        Some(t.snapshot())
    }

    /// Move `working -> input_required` (waiting on an elicitation answer).
    pub fn set_input_required(&self, id: &str, message: &str) -> Option<TaskSnapshot> {
        self.transition_live(id, TaskStatus::InputRequired, message)
    }

    /// Move `input_required -> working` once the human answered.
    pub fn resume_working(&self, id: &str, message: &str) -> Option<TaskSnapshot> {
        self.transition_live(id, TaskStatus::Working, message)
    }

    fn transition_live(&self, id: &str, to: TaskStatus, message: &str) -> Option<TaskSnapshot> {
        let snap = {
            let mut st = match self.state.lock() {
                Ok(g) => g,
                Err(_) => return None,
            };
            let t = Self::find_mut(&mut st, None, id)?;
            if t.status.is_terminal() {
                return None;
            }
            t.status = to;
            t.status_message = Some(message.to_string());
            t.touch();
            t.snapshot()
        };
        self.changed.notify_waiters();
        Some(snap)
    }

    /// Block until the task is terminal (`tasks/result`) and return its outcome.
    pub async fn wait_result(&self, owner: &str, id: &str) -> Result<TaskOutcome, TaskError> {
        loop {
            let notified = self.changed.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            {
                let mut st = self.state.lock().map_err(|_| TaskError::Poisoned)?;
                let _ = Self::sweep(&mut st, Instant::now());
                let t = Self::find_mut(&mut st, Some(owner), id).ok_or(TaskError::NotFound)?;
                match (t.status, t.outcome.clone()) {
                    (TaskStatus::Cancelled, _) => {
                        return Err(TaskError::NoResult("Task was cancelled".into()));
                    }
                    (s, Some(o)) if s.is_terminal() => return Ok(o),
                    (s, None) if s.is_terminal() => {
                        return Err(TaskError::NoResult("Task ended without a result".into()));
                    }
                    _ => {}
                }
            }
            notified.await;
        }
    }
}

/// RFC 3339 UTC timestamp (`2025-11-25T12:00:00Z`) without a date/time dependency.
pub fn iso8601_utc(t: SystemTime) -> String {
    let secs = match t.duration_since(UNIX_EPOCH) {
        Ok(d) => d.as_secs() as i64,
        Err(e) => -(e.duration().as_secs() as i64),
    };
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    // Howard Hinnant's civil-from-days algorithm.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z",
        rem / 3_600,
        (rem % 3_600) / 60,
        rem % 60
    )
}

// ---------------------------------------------------------------------------------------------
// MCP 2025-11-25 Elicitation (`elicitation/create`, form + url modes)
// ---------------------------------------------------------------------------------------------

/// Client-declared elicitation support (`initialize.params.capabilities.elicitation`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ClientElicitationCaps {
    pub form: bool,
    pub url: bool,
}

impl ClientElicitationCaps {
    /// Parse client capabilities. `"elicitation": {}` means form mode only (spec back-compat).
    pub fn from_client_capabilities(caps: &Value) -> Self {
        let Some(e) = caps.get("elicitation").and_then(Value::as_object) else {
            return Self::default();
        };
        let form = e.contains_key("form") || e.is_empty();
        let url = e.contains_key("url");
        Self { form, url }
    }

    pub const fn any(self) -> bool {
        self.form || self.url
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum ElicitationError {
    /// Client did not declare the needed elicitation mode.
    Unsupported(&'static str),
    /// Form mode MUST NOT collect secrets (PIN / OTP / password ...): hand off via URL / wait_auth.
    SensitiveField(String),
    InvalidSchema(String),
    InvalidUrl(String),
    InvalidResponse(String),
}

impl ElicitationError {
    pub fn message(&self) -> String {
        match self {
            Self::Unsupported(m) => format!("Client does not support elicitation mode '{m}'"),
            Self::SensitiveField(f) => format!(
                "Refusing to request sensitive field '{f}' via form elicitation; use android_wait_auth / URL mode"
            ),
            Self::InvalidSchema(m) => format!("Invalid elicitation schema: {m}"),
            Self::InvalidUrl(m) => format!("Invalid elicitation URL: {m}"),
            Self::InvalidResponse(m) => format!("Invalid elicitation response: {m}"),
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum ElicitationFieldKind {
    String {
        min_length: Option<u64>,
        max_length: Option<u64>,
    },
    Number {
        minimum: Option<f64>,
        maximum: Option<f64>,
    },
    Integer {
        minimum: Option<i64>,
        maximum: Option<i64>,
    },
    Boolean {
        default: Option<bool>,
    },
    Enum {
        values: Vec<String>,
    },
}

#[derive(Debug, Clone, PartialEq)]
pub struct ElicitationField {
    pub name: String,
    pub title: Option<String>,
    pub description: Option<String>,
    pub required: bool,
    pub kind: ElicitationFieldKind,
}

/// Flat primitive-only `requestedSchema` (the only shape MCP form elicitation permits).
#[derive(Debug, Clone, Default, PartialEq)]
pub struct ElicitationSchema {
    pub fields: Vec<ElicitationField>,
}

fn is_sensitive_field_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    let segments: Vec<&str> = lower
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|s| !s.is_empty())
        .collect();
    const EXACT: &[&str] = &["pin", "otp", "cvv", "cvc", "ssn", "2fa", "mfa", "totp"];
    const SUBSTR: &[&str] = &[
        "password",
        "passwd",
        "passcode",
        "secret",
        "token",
        "credential",
        "apikey",
        "seed",
        "mnemonic",
        "privatekey",
    ];
    segments.iter().any(|s| EXACT.contains(s))
        || SUBSTR
            .iter()
            .any(|w| lower.replace(['_', '-'], "").contains(w))
}

impl ElicitationSchema {
    /// The canonical risky-action confirmation form: required boolean `confirm` + optional note.
    pub fn confirmation() -> Self {
        Self {
            fields: vec![
                ElicitationField {
                    name: "confirm".into(),
                    title: Some("Confirm".into()),
                    description: Some("Allow this action to proceed?".into()),
                    required: true,
                    kind: ElicitationFieldKind::Boolean {
                        default: Some(false),
                    },
                },
                ElicitationField {
                    name: "note".into(),
                    title: Some("Note".into()),
                    description: Some("Optional comment for the audit log".into()),
                    required: false,
                    kind: ElicitationFieldKind::String {
                        min_length: None,
                        max_length: Some(280),
                    },
                },
            ],
        }
    }

    pub fn validate(&self) -> Result<(), ElicitationError> {
        if self.fields.is_empty() || self.fields.len() > 16 {
            return Err(ElicitationError::InvalidSchema(
                "form must have 1..=16 fields".into(),
            ));
        }
        let mut seen = std::collections::HashSet::new();
        for f in &self.fields {
            if f.name.is_empty() || !seen.insert(f.name.as_str()) {
                return Err(ElicitationError::InvalidSchema(format!(
                    "empty or duplicate field '{}'",
                    f.name
                )));
            }
            if is_sensitive_field_name(&f.name) {
                return Err(ElicitationError::SensitiveField(f.name.clone()));
            }
            if let ElicitationFieldKind::Enum { values } = &f.kind {
                if values.is_empty() {
                    return Err(ElicitationError::InvalidSchema(format!(
                        "enum field '{}' has no values",
                        f.name
                    )));
                }
            }
            match &f.kind {
                ElicitationFieldKind::String {
                    min_length,
                    max_length,
                } => {
                    if min_length.is_some_and(|min| max_length.is_some_and(|max| min > max)) {
                        return Err(ElicitationError::InvalidSchema(format!(
                            "field '{}' minLength exceeds maxLength",
                            f.name
                        )));
                    }
                }
                ElicitationFieldKind::Number { minimum, maximum } => {
                    if minimum.is_some_and(|v| !v.is_finite())
                        || maximum.is_some_and(|v| !v.is_finite())
                        || minimum
                            .zip(*maximum)
                            .is_some_and(|(min, max)| min > max)
                    {
                        return Err(ElicitationError::InvalidSchema(format!(
                            "field '{}' has invalid numeric bounds",
                            f.name
                        )));
                    }
                }
                ElicitationFieldKind::Integer { minimum, maximum } => {
                    if minimum
                        .zip(*maximum)
                        .is_some_and(|(min, max)| min > max)
                    {
                        return Err(ElicitationError::InvalidSchema(format!(
                            "field '{}' minimum exceeds maximum",
                            f.name
                        )));
                    }
                }
                ElicitationFieldKind::Boolean { .. } | ElicitationFieldKind::Enum { .. } => {}
            }
        }
        Ok(())
    }

    pub fn to_json(&self) -> Value {
        let mut props = Map::new();
        let mut required = Vec::new();
        for f in &self.fields {
            let mut p = Map::new();
            match &f.kind {
                ElicitationFieldKind::String {
                    min_length,
                    max_length,
                } => {
                    p.insert("type".into(), "string".into());
                    if let Some(v) = min_length {
                        p.insert("minLength".into(), (*v).into());
                    }
                    if let Some(v) = max_length {
                        p.insert("maxLength".into(), (*v).into());
                    }
                }
                ElicitationFieldKind::Number { minimum, maximum } => {
                    p.insert("type".into(), "number".into());
                    if let Some(v) = minimum {
                        p.insert("minimum".into(), (*v).into());
                    }
                    if let Some(v) = maximum {
                        p.insert("maximum".into(), (*v).into());
                    }
                }
                ElicitationFieldKind::Integer { minimum, maximum } => {
                    p.insert("type".into(), "integer".into());
                    if let Some(v) = minimum {
                        p.insert("minimum".into(), (*v).into());
                    }
                    if let Some(v) = maximum {
                        p.insert("maximum".into(), (*v).into());
                    }
                }
                ElicitationFieldKind::Boolean { default } => {
                    p.insert("type".into(), "boolean".into());
                    if let Some(v) = default {
                        p.insert("default".into(), (*v).into());
                    }
                }
                ElicitationFieldKind::Enum { values } => {
                    p.insert("type".into(), "string".into());
                    p.insert("enum".into(), Value::from(values.clone()));
                }
            }
            if let Some(t) = &f.title {
                p.insert("title".into(), t.clone().into());
            }
            if let Some(d) = &f.description {
                p.insert("description".into(), d.clone().into());
            }
            if f.required {
                required.push(Value::String(f.name.clone()));
            }
            props.insert(f.name.clone(), Value::Object(p));
        }
        let mut schema = serde_json::json!({ "type": "object", "properties": props });
        if !required.is_empty() {
            schema["required"] = Value::Array(required);
        }
        schema
    }
}

/// Build an `elicitation/create` form-mode JSON-RPC request.
pub fn build_form_elicitation_request(
    id: Value,
    message: &str,
    schema: &ElicitationSchema,
    caps: ClientElicitationCaps,
) -> Result<Value, ElicitationError> {
    if !caps.form {
        return Err(ElicitationError::Unsupported("form"));
    }
    schema.validate()?;
    Ok(serde_json::json!({
        "jsonrpc": "2.0",
        "id": id,
        "method": "elicitation/create",
        "params": {
            "mode": "form",
            "message": message,
            "requestedSchema": schema.to_json(),
        }
    }))
}

/// Build an `elicitation/create` URL-mode request (auth / sensitive-interaction handoff).
/// Only `https://` URLs and loopback `http://` URLs without userinfo are accepted.
pub fn build_url_elicitation_request(
    id: Value,
    message: &str,
    url: &str,
    elicitation_id: &str,
    caps: ClientElicitationCaps,
) -> Result<Value, ElicitationError> {
    if !caps.url {
        return Err(ElicitationError::Unsupported("url"));
    }
    let rest = url
        .strip_prefix("https://")
        .map(|r| (true, r))
        .or_else(|| url.strip_prefix("http://").map(|r| (false, r)))
        .ok_or_else(|| {
            ElicitationError::InvalidUrl("scheme must be https or loopback http".into())
        })?;
    let authority = rest.1.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') || url.chars().any(char::is_control) {
        return Err(ElicitationError::InvalidUrl(
            "empty host, userinfo, or control characters".into(),
        ));
    }
    let host = authority
        .strip_prefix('[')
        .and_then(|r| r.split(']').next())
        .unwrap_or_else(|| authority.rsplit_once(':').map_or(authority, |(h, _)| h));
    let loopback = matches!(host, "127.0.0.1" | "localhost" | "::1");
    if !rest.0 && !loopback {
        return Err(ElicitationError::InvalidUrl(
            "plain http is only allowed for loopback hosts".into(),
        ));
    }
    if elicitation_id.is_empty() {
        return Err(ElicitationError::InvalidSchema(
            "elicitationId is empty".into(),
        ));
    }
    Ok(serde_json::json!({
        "jsonrpc": "2.0",
        "id": id,
        "method": "elicitation/create",
        "params": {
            "mode": "url",
            "message": message,
            "url": url,
            "elicitationId": elicitation_id,
        }
    }))
}

/// Build `notifications/elicitation/complete` for a URL-mode elicitation.
pub fn build_elicitation_complete_notification(elicitation_id: &str) -> Value {
    serde_json::json!({
        "jsonrpc": "2.0",
        "method": "notifications/elicitation/complete",
        "params": { "elicitationId": elicitation_id }
    })
}

#[derive(Debug, Clone, PartialEq)]
pub enum ElicitationOutcome {
    Accepted(Map<String, Value>),
    Declined,
    Cancelled,
}

impl ElicitationOutcome {
    /// `true` only for an accepted form whose boolean `confirm` field is `true`.
    pub fn is_confirmed(&self) -> bool {
        matches!(self, Self::Accepted(c) if c.get("confirm").and_then(Value::as_bool) == Some(true))
    }
}

/// Parse and validate a client's `ElicitResult` (`action` + `content`) against `schema`.
/// Pass `None` for URL-mode responses (no content expected).
pub fn parse_elicitation_result(
    schema: Option<&ElicitationSchema>,
    result: &Value,
) -> Result<ElicitationOutcome, ElicitationError> {
    let action = result
        .get("action")
        .and_then(Value::as_str)
        .ok_or_else(|| ElicitationError::InvalidResponse("missing action".into()))?;
    match action {
        "decline" => return Ok(ElicitationOutcome::Declined),
        "cancel" => return Ok(ElicitationOutcome::Cancelled),
        "accept" => {}
        other => {
            return Err(ElicitationError::InvalidResponse(format!(
                "unknown action '{other}'"
            )));
        }
    }
    let Some(schema) = schema else {
        return Ok(ElicitationOutcome::Accepted(Map::new()));
    };
    let content = result
        .get("content")
        .and_then(Value::as_object)
        .ok_or_else(|| ElicitationError::InvalidResponse("accept without content object".into()))?;
    for key in content.keys() {
        if !schema.fields.iter().any(|f| &f.name == key) {
            return Err(ElicitationError::InvalidResponse(format!(
                "unexpected field '{key}'"
            )));
        }
    }
    for f in &schema.fields {
        let Some(v) = content.get(&f.name) else {
            if f.required {
                return Err(ElicitationError::InvalidResponse(format!(
                    "missing required field '{}'",
                    f.name
                )));
            }
            continue;
        };
        let bad =
            |why: &str| ElicitationError::InvalidResponse(format!("field '{}' {why}", f.name));
        match &f.kind {
            ElicitationFieldKind::String {
                min_length,
                max_length,
            } => {
                let s = v.as_str().ok_or_else(|| bad("must be a string"))?;
                let n = s.chars().count() as u64;
                if min_length.is_some_and(|m| n < m) || max_length.is_some_and(|m| n > m) {
                    return Err(bad("violates length bounds"));
                }
            }
            ElicitationFieldKind::Number { minimum, maximum } => {
                let n = v.as_f64().ok_or_else(|| bad("must be a number"))?;
                if minimum.is_some_and(|m| n < m) || maximum.is_some_and(|m| n > m) {
                    return Err(bad("out of range"));
                }
            }
            ElicitationFieldKind::Integer { minimum, maximum } => {
                let n = v.as_i64().ok_or_else(|| bad("must be an integer"))?;
                if minimum.is_some_and(|m| n < m) || maximum.is_some_and(|m| n > m) {
                    return Err(bad("out of range"));
                }
            }
            ElicitationFieldKind::Boolean { .. } => {
                v.as_bool().ok_or_else(|| bad("must be a boolean"))?;
            }
            ElicitationFieldKind::Enum { values } => {
                let s = v.as_str().ok_or_else(|| bad("must be a string"))?;
                if !values.iter().any(|x| x == s) {
                    return Err(bad("is not an allowed value"));
                }
            }
        }
    }
    Ok(ElicitationOutcome::Accepted(content.clone()))
}

#[cfg(test)]
mod task_elicitation_tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn iso8601_known_epochs() {
        assert_eq!(iso8601_utc(UNIX_EPOCH), "1970-01-01T00:00:00Z");
        assert_eq!(
            iso8601_utc(UNIX_EPOCH + Duration::from_secs(1_764_072_000)),
            "2025-11-25T12:00:00Z"
        );
        assert_eq!(
            iso8601_utc(UNIX_EPOCH + Duration::from_secs(951_782_400)),
            "2000-02-29T00:00:00Z"
        );
    }

    #[test]
    fn task_support_is_limited_to_long_running_tools() {
        let defs = build_tool_definitions_for_profile("android_", true, SchemaProfile::default());
        for d in &defs {
            let suffix = d.name.strip_prefix("android_").unwrap();
            assert_eq!(
                d.execution.is_some(),
                ["wait", "flow", "bench", "qa"].contains(&suffix),
                "{suffix}"
            );
            assert!(!suffix.contains("resume") && !suffix.contains("clear"));
        }
        let wait = defs.iter().find(|d| d.name == "android_wait").unwrap();
        assert_eq!(
            serde_json::to_value(wait).unwrap()["execution"]["taskSupport"],
            "optional"
        );
    }

    #[tokio::test]
    async fn registry_lifecycle_ttl_cancel_and_isolation() {
        let reg = TaskRegistry::new(2);
        let a = reg.create("s1", "android_wait", Some(60_000)).unwrap();
        let b = reg.create("s1", "android_flow", None).unwrap();
        assert!(a.task_id < b.task_id, "monotonic ids");
        assert_eq!(a.status, TaskStatus::Working);
        // Full with two running tasks: refuse.
        assert_eq!(reg.create("s1", "x", None), Err(TaskError::LimitReached));
        // Other session cannot see/cancel.
        assert_eq!(reg.get("s2", &a.task_id), Err(TaskError::NotFound));
        assert_eq!(reg.cancel("s2", &a.task_id), Err(TaskError::NotFound));
        let (listed, next) = reg.list("s1", None, 1).unwrap();
        assert_eq!(listed.len(), 1);
        let (rest, none) = reg.list("s1", next.as_deref(), 1).unwrap();
        assert_eq!((rest.len(), none), (1, None));
        assert!(reg.list("s1", Some("bogus"), 1).is_err());

        reg.set_input_required(&a.task_id, "need human").unwrap();
        assert_eq!(
            reg.get("s1", &a.task_id).unwrap().status,
            TaskStatus::InputRequired
        );
        reg.resume_working(&a.task_id, "ok").unwrap();

        let c = reg.cancel("s1", &a.task_id).unwrap();
        assert_eq!(c.status, TaskStatus::Cancelled);
        assert_eq!(
            reg.cancel("s1", &a.task_id),
            Err(TaskError::AlreadyTerminal(TaskStatus::Cancelled))
        );
        assert!(
            reg.complete(&a.task_id, json!({})).is_none(),
            "no resurrection"
        );
        assert!(matches!(
            reg.wait_result("s1", &a.task_id).await,
            Err(TaskError::NoResult(_))
        ));

        // Terminal task evicted to make room.
        assert!(reg.complete(&b.task_id, json!({"isError": true})).is_some());
        assert_eq!(
            reg.get("s1", &b.task_id).unwrap().status,
            TaskStatus::Failed
        );
        reg.create("s1", "android_qa", None).unwrap();
        assert_eq!(reg.len(), 2);

        // TTL eviction.
        let evicted = reg.sweep_at(Instant::now() + Duration::from_secs(3_601));
        assert_eq!(evicted, 2);
        assert!(reg.is_empty());
    }

    #[tokio::test]
    async fn wait_result_unblocks_on_complete() {
        let reg = std::sync::Arc::new(TaskRegistry::default());
        let t = reg.create("s", "android_wait", None).unwrap();
        let r2 = reg.clone();
        let id = t.task_id.clone();
        let waiter = tokio::spawn(async move { r2.wait_result("s", &id).await });
        tokio::time::sleep(Duration::from_millis(20)).await;
        reg.complete(&t.task_id, json!({"content": [], "isError": false}));
        let out = waiter.await.unwrap().unwrap();
        assert!(matches!(out, TaskOutcome::Result(_)));
        assert_eq!(TaskRegistry::clamp_ttl_ms(Some(1)), TASK_MIN_TTL_MS);
        assert_eq!(TaskRegistry::clamp_ttl_ms(Some(u64::MAX)), TASK_MAX_TTL_MS);
    }

    #[test]
    fn elicitation_form_build_and_validate() {
        let caps = ClientElicitationCaps::from_client_capabilities(&json!({"elicitation": {}}));
        assert!(caps.form && !caps.url);
        let schema = ElicitationSchema::confirmation();
        let req = build_form_elicitation_request(json!("e1"), "Tap Send?", &schema, caps).unwrap();
        assert_eq!(req["method"], "elicitation/create");
        assert_eq!(req["params"]["requestedSchema"]["required"][0], "confirm");
        assert_eq!(
            build_form_elicitation_request(
                json!(1),
                "x",
                &schema,
                ClientElicitationCaps::default()
            ),
            Err(ElicitationError::Unsupported("form"))
        );

        let ok = parse_elicitation_result(
            Some(&schema),
            &json!({"action":"accept","content":{"confirm":true,"note":"ok"}}),
        )
        .unwrap();
        assert!(ok.is_confirmed());
        assert!(
            !parse_elicitation_result(Some(&schema), &json!({"action":"decline"}))
                .unwrap()
                .is_confirmed()
        );
        for bad in [
            json!({"action":"accept"}),
            json!({"action":"accept","content":{}}),
            json!({"action":"accept","content":{"confirm":"yes"}}),
            json!({"action":"accept","content":{"confirm":true,"extra":1}}),
            json!({"action":"accept","content":{"confirm":true,"note":"x".repeat(300)}}),
            json!({"action":"maybe"}),
        ] {
            assert!(
                parse_elicitation_result(Some(&schema), &bad).is_err(),
                "{bad}"
            );
        }
    }

    #[test]
    fn elicitation_refuses_secret_fields_and_unsafe_urls() {
        let caps = ClientElicitationCaps {
            form: true,
            url: true,
        };
        for name in [
            "pin",
            "otp_code",
            "Password",
            "api_token",
            "user-pin",
            "cvv",
        ] {
            let s = ElicitationSchema {
                fields: vec![ElicitationField {
                    name: name.into(),
                    title: None,
                    description: None,
                    required: true,
                    kind: ElicitationFieldKind::String {
                        min_length: None,
                        max_length: None,
                    },
                }],
            };
            assert!(
                matches!(s.validate(), Err(ElicitationError::SensitiveField(_))),
                "{name}"
            );
        }
        let ok = ElicitationSchema {
            fields: vec![ElicitationField {
                name: "shipping_note".into(),
                title: None,
                description: None,
                required: false,
                kind: ElicitationFieldKind::Enum {
                    values: vec!["a".into()],
                },
            }],
        };
        assert!(ok.validate().is_ok());

        let req = build_url_elicitation_request(
            json!(2),
            "Sign in",
            "https://example.com/auth?x=1",
            "el-1",
            caps,
        )
        .unwrap();
        assert_eq!(req["params"]["mode"], "url");
        for bad in [
            "http://example.com/a",
            "javascript:alert(1)",
            "https://user:pw@example.com/",
            "https://",
            "file:///etc/passwd",
        ] {
            assert!(
                build_url_elicitation_request(json!(3), "m", bad, "e", caps).is_err(),
                "{bad}"
            );
        }
        assert!(
            build_url_elicitation_request(json!(3), "m", "http://127.0.0.1:8080/ok", "e", caps)
                .is_ok()
        );
        assert_eq!(
            build_url_elicitation_request(
                json!(3),
                "m",
                "https://a.b",
                "e",
                ClientElicitationCaps {
                    form: true,
                    url: false
                }
            ),
            Err(ElicitationError::Unsupported("url"))
        );
    }
    // ----- hardening: edge / boundary / poison -----

    fn poison_task_state(reg: &TaskRegistry) {
        std::thread::scope(|scope| {
            let state = &reg.state;
            let h = scope.spawn(move || {
                let _g = state.lock().unwrap();
                panic!("intentional poison");
            });
            let _ = h.join();
        });
    }

    #[test]
    fn iso8601_pre_epoch_leap_and_far_future() {
        assert_eq!(iso8601_utc(UNIX_EPOCH - Duration::from_secs(1)), "1969-12-31T23:59:59Z");
        assert_eq!(iso8601_utc(UNIX_EPOCH - Duration::from_secs(86_400)), "1969-12-31T00:00:00Z");
        // 2024-02-29T12:34:56Z = 1709210096
        let leap = UNIX_EPOCH + Duration::from_secs(1_709_210_096);
        assert_eq!(iso8601_utc(leap), "2024-02-29T12:34:56Z");
        // 2100-01-01T00:00:00Z = 4102444800 (2100 is not a leap year)
        assert_eq!(
            iso8601_utc(UNIX_EPOCH + Duration::from_secs(4_102_444_800)),
            "2100-01-01T00:00:00Z"
        );
        // 2000-02-29 exists (divisible by 400): 951782400 = 2000-02-29T00:00:00Z
        assert_eq!(
            iso8601_utc(UNIX_EPOCH + Duration::from_secs(951_782_400)),
            "2000-02-29T00:00:00Z"
        );
    }

    #[test]
    fn task_list_cursor_and_page_size_edges() {
        let reg = TaskRegistry::new(8);
        let a = reg.create("s", "android_wait", None).unwrap();
        let _b = reg.create("s", "android_flow", None).unwrap();
        let _c = reg.create("s", "android_qa", None).unwrap();
        // page_size 0 clamps to 1; huge clamps to TASK_LIST_PAGE_SIZE.
        let (one, next) = reg.list("s", None, 0).unwrap();
        assert_eq!(one.len(), 1);
        assert!(next.is_some());
        let (all, none) = reg.list("s", None, usize::MAX).unwrap();
        assert_eq!(all.len(), 3);
        assert_eq!(none, None);
        // Cursor at t:0 lists from the beginning; cursor beyond end is empty.
        let (from_zero, _) = reg.list("s", Some("t:0"), 10).unwrap();
        assert_eq!(from_zero.len(), 3);
        assert_eq!(from_zero[0].task_id, a.task_id);
        let (beyond, beyond_next) = reg.list("s", Some("t:999999"), 10).unwrap();
        assert!(beyond.is_empty());
        assert_eq!(beyond_next, None);
        // Malformed cursors are NotFound, never panic.
        for bad in ["", "x", "t:", "t:-1", "t:abc", "t:99999999999999999999999999", "T:1"] {
            assert_eq!(
                reg.list("s", Some(bad), 1),
                Err(TaskError::NotFound),
                "cursor {bad:?}"
            );
        }
        // Owner isolation on list.
        let (other, _) = reg.list("other", None, 10).unwrap();
        assert!(other.is_empty());
    }

    #[test]
    fn task_registry_zero_capacity_and_terminal_guards() {
        let reg = TaskRegistry::new(0); // clamps to 1
        assert!(reg.is_empty());
        let t = reg.create("s", "android_wait", Some(0)).unwrap();
        assert_eq!(t.ttl_ms, TASK_MIN_TTL_MS);
        assert_eq!(reg.create("s", "x", None), Err(TaskError::LimitReached));
        // Unknown ids: get/cancel NotFound; complete/fail/set_progress None.
        assert_eq!(reg.get("s", "nope"), Err(TaskError::NotFound));
        assert_eq!(reg.cancel("s", "nope"), Err(TaskError::NotFound));
        assert!(reg.complete("nope", json!({})).is_none());
        assert!(reg.fail("nope", json!({"message": "m"})).is_none());
        assert!(reg.set_progress("nope", 0.5, None, None).is_none());
        assert!(reg.set_input_required("nope", "m").is_none());
        // Wrong owner cannot complete transitions via scoped APIs.
        assert_eq!(reg.get("other", &t.task_id), Err(TaskError::NotFound));
        // Cancel then complete must not resurrect; fail must not overwrite.
        let cancelled = reg.cancel("s", &t.task_id).unwrap();
        assert_eq!(cancelled.status, TaskStatus::Cancelled);
        assert!(reg.complete(&t.task_id, json!({})).is_none());
        assert!(reg.fail(&t.task_id, json!({"message": "late"})).is_none());
        assert_eq!(reg.get("s", &t.task_id).unwrap().status, TaskStatus::Cancelled);
        assert_eq!(
            reg.cancel("s", &t.task_id),
            Err(TaskError::AlreadyTerminal(TaskStatus::Cancelled))
        );
    }

    #[tokio::test]
    async fn task_sweep_with_past_instant_does_not_panic_or_evict() {
        let reg = TaskRegistry::new(4);
        let t = reg.create("s", "android_wait", None).unwrap();
        // Sweeping at an instant BEFORE creation must evict nothing (and not panic
        // on duration_since(now < created)).
        let before = Instant::now() - Duration::from_secs(3600);
        assert_eq!(reg.sweep_at(before), 0);
        assert_eq!(reg.get("s", &t.task_id).unwrap().status, TaskStatus::Working);
    }

    #[test]
    fn poisoned_task_registry_fails_closed_and_cleanup_recovers() {
        let reg = TaskRegistry::new(4);
        let t = reg.create("s", "android_wait", None).unwrap();
        poison_task_state(&reg);
        assert_eq!(reg.create("s", "x", None), Err(TaskError::Poisoned));
        assert_eq!(reg.get("s", &t.task_id), Err(TaskError::Poisoned));
        assert_eq!(reg.list("s", None, 1), Err(TaskError::Poisoned));
        assert_eq!(reg.cancel("s", &t.task_id), Err(TaskError::Poisoned));
        assert!(reg.complete(&t.task_id, json!({})).is_none());
        assert!(reg.fail(&t.task_id, json!({"message": "m"})).is_none());
        assert!(reg.set_progress(&t.task_id, 1.0, None, None).is_none());
        assert!(reg.set_input_required(&t.task_id, "m").is_none());
        assert!(reg.resume_working(&t.task_id, "m").is_none());
        // Cleanup helpers recover the (consistent) poisoned state.
        assert_eq!(reg.len(), 1);
        assert_eq!(reg.sweep_at(Instant::now()), 0);
        assert_eq!(reg.remove_owner("s"), 1);
        assert_eq!(reg.len(), 0);
        assert_eq!(TaskError::Poisoned.message(), "Task registry is unavailable");
    }

    #[tokio::test]
    async fn poisoned_wait_result_errors_without_hanging() {
        let reg = std::sync::Arc::new(TaskRegistry::new(2));
        let t = reg.create("s", "android_wait", None).unwrap();
        poison_task_state(&reg);
        assert_eq!(reg.wait_result("s", &t.task_id).await, Err(TaskError::Poisoned));
    }

    #[test]
    fn elicitation_validate_rejects_inverted_and_nonfinite_bounds() {
        let mk = |kind: ElicitationFieldKind| ElicitationSchema {
            fields: vec![ElicitationField {
                name: "choice".into(),
                title: None,
                description: None,
                required: true,
                kind,
            }],
        };
        // Inverted string bounds.
        assert!(matches!(
            mk(ElicitationFieldKind::String { min_length: Some(10), max_length: Some(5) }).validate(),
            Err(ElicitationError::InvalidSchema(_))
        ));
        // Equal bounds are fine.
        assert!(mk(ElicitationFieldKind::String { min_length: Some(5), max_length: Some(5) }).validate().is_ok());
        // Inverted integer bounds.
        assert!(matches!(
            mk(ElicitationFieldKind::Integer { minimum: Some(10), maximum: Some(3) }).validate(),
            Err(ElicitationError::InvalidSchema(_))
        ));
        // Non-finite / inverted number bounds (these serialize as JSON null otherwise).
        for (min, max) in [
            (Some(f64::NAN), None),
            (None, Some(f64::INFINITY)),
            (Some(5.0), Some(1.0)),
        ] {
            assert!(
                matches!(mk(ElicitationFieldKind::Number { minimum: min, maximum: max }).validate(),
                    Err(ElicitationError::InvalidSchema(_))),
                "bounds {min:?}..{max:?}"
            );
        }
        // Finite ordered bounds pass; i64 extremes pass.
        assert!(mk(ElicitationFieldKind::Number { minimum: Some(-1.5), maximum: Some(1.5) }).validate().is_ok());
        assert!(mk(ElicitationFieldKind::Integer { minimum: Some(i64::MIN), maximum: Some(i64::MAX) }).validate().is_ok());
        // Empty schema and 17 fields rejected; 16 accepted.
        assert!(matches!(
            ElicitationSchema { fields: vec![] }.validate(),
            Err(ElicitationError::InvalidSchema(_))
        ));
        let field = |n: String| ElicitationField {
            name: n,
            title: None,
            description: None,
            required: false,
            kind: ElicitationFieldKind::Boolean { default: None },
        };
        let sixteen: Vec<_> = (0..16).map(|i| field(format!("f{i}"))).collect();
        assert!(ElicitationSchema { fields: sixteen }.validate().is_ok());
    }

    #[test]
    fn elicitation_parse_boundary_values_and_unicode_lengths() {
        let schema = ElicitationSchema {
            fields: vec![
                ElicitationField {
                    name: "note".into(),
                    title: None,
                    description: None,
                    required: true,
                    kind: ElicitationFieldKind::String { min_length: Some(2), max_length: Some(3) },
                },
                ElicitationField {
                    name: "count".into(),
                    title: None,
                    description: None,
                    required: true,
                    kind: ElicitationFieldKind::Integer { minimum: Some(-5), maximum: Some(5) },
                },
                ElicitationField {
                    name: "score".into(),
                    title: None,
                    description: None,
                    required: false,
                    kind: ElicitationFieldKind::Number { minimum: Some(0.5), maximum: Some(2.5) },
                },
            ],
        };
        let parse = |content: Value| {
            parse_elicitation_result(
                Some(&schema),
                &json!({"action": "accept", "content": content}),
            )
        };
        // Inclusive boundaries pass (emoji string: 2 chars, 8 UTF-8 bytes; also 3-char bound).
        assert!(parse(json!({"note": "\u{1f600}\u{1f600}", "count": -5, "score": 0.5})).is_ok());
        assert!(parse(json!({"note": "abc", "count": 5, "score": 2.5})).is_ok());
        // Char-count (not byte) length: single emoji = 1 char < min 2 fails.
        assert!(parse(json!({"note": "\u{1f600}", "count": 0})).is_err());
        // Out-of-range / wrong types fail.
        assert!(parse(json!({"note": "ab", "count": 6})).is_err());
        assert!(parse(json!({"note": "ab", "count": 1.5})).is_err());
        assert!(parse(json!({"note": "ab", "count": true})).is_err());
        assert!(parse(json!({"note": "ab", "count": 0, "score": true})).is_err());
        assert!(parse(json!({"note": 42, "count": 0})).is_err());
        // NaN programmatic value serializes to null -> must error, never pass.
        let nan_result = json!({"action": "accept", "content": {"note": "ab", "count": 0, "score": Value::from(f64::NAN)}});
        assert!(parse_elicitation_result(Some(&schema), &nan_result).is_err());
        // Missing required / unexpected field / unknown action / missing action.
        assert!(parse(json!({"count": 0})).is_err());
        assert!(parse(json!({"note": "ab", "count": 0, "extra": 1})).is_err());
        assert!(parse_elicitation_result(Some(&schema), &json!({"action": "bogus"})).is_err());
        assert!(parse_elicitation_result(Some(&schema), &json!({})).is_err());
        assert!(parse_elicitation_result(Some(&schema), &json!({"action": "accept"})).is_err());
        // Decline/cancel carry no content validation.
        assert_eq!(
            parse_elicitation_result(Some(&schema), &json!({"action": "decline"})),
            Ok(ElicitationOutcome::Declined)
        );
        assert_eq!(
            parse_elicitation_result(Some(&schema), &json!({"action": "cancel"})),
            Ok(ElicitationOutcome::Cancelled)
        );
        // URL mode (None schema): accept yields empty content.
        assert_eq!(
            parse_elicitation_result(None, &json!({"action": "accept"})),
            Ok(ElicitationOutcome::Accepted(serde_json::Map::new()))
        );
    }

    #[test]
    fn task_snapshot_json_roundtrip_preserves_terminal_fields() {
        let reg = TaskRegistry::new(2);
        let t = reg.create("s", "android_wait", None).unwrap();
        reg.complete(&t.task_id, json!({"isError": false})).unwrap();
        let snap = reg.get("s", &t.task_id).unwrap();
        let v = snap.to_json();
        assert_eq!(v["taskId"], snap.task_id);
        assert_eq!(v["status"], "completed");
        assert_eq!(v["ttl"], TASK_DEFAULT_TTL_MS);
        assert!(v["createdAt"].as_str().unwrap().ends_with('Z'));
        // Serialize -> parse roundtrip keeps the object intact.
        let text = serde_json::to_string(&v).unwrap();
        let back: Value = serde_json::from_str(&text).unwrap();
        assert_eq!(back, v);
    }

}
