//! Drop-in Pure Rust CLI binary (`agent-android`) for physical Android automation.

#![forbid(unsafe_code)]

mod add_mcp;
mod mirror;
mod repl;
mod commands;

use std::collections::BTreeMap;
use std::io::IsTerminal;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Instant;

use agent_android_core::{
    AndroidAction, AndroidClient, ApprovalPolicyMode, BenchCategory, CoreError,
    CoreResult, EXIT_FAILED, EXIT_OK, EXIT_POLICY, EXIT_UNKNOWN,
    EXIT_WAIT_TIMEOUT, FillSecretRequest, FindVisualOptions, FlowParseOptions,
    FlowRunOptions, JunitFailure, JunitSuite, JunitTestCase, LogcatFilter, ObserveOptions,
    Postcondition, RegionCrop, RpcDispatcher, ScriptRunOptions, SteeringQueue, TaskEvalSpec,
    WaitAuthOptions, WaitLockOptions, WaitOptions, WaitReadyOptions, call_ipc,
    check_latency_regression, claim_user_runtime_dir, compute_latency_stats, daemon_is_alive,
    default_ipc_endpoint, ensure_private_dir, find_script, flow_report_to_junit, format_bench_summary_markdown,
    format_human, format_latency_gate_json, format_latency_gate_markdown, list_scripts,
    parse_flow_file, render_junit_xml, resolve_runtime_dir,
    resolve_session_key, run_116_task_corpus_offline, run_builtin_eval_corpus,
    run_safety_bench, run_script, serve_ipc, write_private_bytes,
};
use agent_android_mcp::{
    McpServer, SchemaProfile, ToolProfile, build_tool_definitions_for_profile, validate_catalog,
};
use agent_android_protocol::TouchPlan;
use agent_android_vision::MatchOrder;
use clap::{Args, Parser, Subcommand};
use serde_json::{Map, Value, json};

#[derive(Debug, Parser)]
#[command(
    name = "agent-android",
    version,
    about = "Fast zero-Python Rust CLI & MCP server for physical Android devices over USB/Wireless ADB, zero-APK helper DEX, and scrcpy (read-only by default)."
)]
struct Cli {
    /// Target Android serial or host:port.
    #[arg(long, global = true, env = "AGENT_ANDROID_SERIAL")]
    serial: Option<String>,

    /// Explicitly authorize mutating device actions (default: read-only).
    #[arg(
        long,
        global = true,
        env = "AGENT_ANDROID_ALLOW_CONTROL",
        value_parser = clap::builder::BoolishValueParser::new()
    )]
    allow_control: bool,

    /// Hard-block financial/banking/wallet/crypto packages without confirm_risky override.
    #[arg(long, global = true, env = "AGENT_ANDROID_STRICT_BLOCK")]
    strict_block: bool,

    /// Override approval policy mode (`confirm_flag`, `broker_required`, `deny_all`).
    #[arg(long, global = true, env = "AGENT_ANDROID_APPROVAL_MODE")]
    approval_mode: Option<String>,

    /// Cryptographic single-use `ApprovalReceipt` JSON (or `@/path/to/receipt.json`) for `broker_required` actions.
    #[arg(long, global = true)]
    approval_receipt: Option<String>,

    /// Optional single-use human approval token issued by the local approval broker.
    #[arg(long, global = true)]
    approval_token: Option<String>,

    /// Fail closed with OUT_OF_SCOPE_APP outside this Android package.
    #[arg(long, global = true)]
    lock_package: Option<String>,

    /// Validate policy without mutating the device.
    #[arg(long, global = true)]
    dry_run: bool,

    /// Run against deterministic offline mock backend.
    #[arg(long, global = true)]
    mock: bool,

    /// Override private 0700 runtime directory.
    #[arg(long, global = true, env = "AGENT_ANDROID_RUNTIME_DIR")]
    runtime_dir: Option<PathBuf>,

    /// Private per-worker session key for cooperative control_lock.
    #[arg(long, global = true, env = "AGENT_ANDROID_SESSION")]
    session: Option<String>,

    /// Bypass any running local daemon IPC socket and run directly in-process.
    #[arg(long, global = true)]
    no_daemon: bool,

    /// Use the pure-Rust serverless Direct ADB transport (TLS 1.3 + SPAKE2 + USB) instead of the `adb` binary.
    #[arg(long, global = true, env = "AGENT_ANDROID_DIRECT_ADB")]
    direct_adb: bool,

    /// Pretty-print JSON output.
    #[arg(long, global = true)]
    pretty: bool,

    /// Format concise human-readable terminal summary.
    #[arg(long, global = true)]
    human: bool,

    /// Language for --human output (en|ko).
    #[arg(long, global = true, default_value = "en")]
    lang: String,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Args)]
struct ObserveArgs {
    #[arg(short, long)]
    output: Option<String>,
    #[arg(long, default_value = "auto")]
    elements: String,
    #[arg(long, default_value = "eng")]
    ocr_lang: String,
    #[arg(long)]
    som: bool,
    #[arg(long)]
    grid: bool,
    #[arg(long, default_value_t = 200)]
    grid_step: u32,
    #[arg(long)]
    max_dim: Option<u32>,
    #[arg(long)]
    region: Option<String>,
    #[arg(long)]
    wait_stable: bool,
    #[arg(long, default_value_t = 4.0)]
    stable_timeout: f64,
    #[arg(long, default_value_t = 0.6)]
    stable_settle: f64,
    #[arg(long)]
    no_diff: bool,
    #[arg(long)]
    base64: bool,
    #[arg(long)]
    png: bool,
    /// Deterministically redact PII (cards, IBAN, Korean RRN, phone, email, OTP) from text & screenshot.
    #[arg(long)]
    privacy_redact: bool,
    /// Use consistent reversible in-memory pseudonyms instead of opaque `[REDACTED:*]` markers.
    #[arg(long)]
    privacy_pseudonymize: bool,
    /// Optional target display ID (e.g. headless VirtualDisplay).
    #[arg(long)]
    display_id: Option<u32>,
    /// Render a redacted structural wireframe sketch instead of full raw pixels when supported.
    #[arg(long)]
    wireframe: bool,
    /// Optional scrcpy video codec (`h264`, `h265`/`hevc`, `av1`).
    #[arg(long)]
    video_codec: Option<String>,
    /// Optional host video decoder preference (`auto`, `pure_rust_h264`, `ffmpeg_vaapi`, `ffmpeg_video_toolbox`, `ffmpeg_nvdec`, `ffmpeg_software`).
    #[arg(long = "decoder")]
    decoder: Option<String>,
    /// Optional scrcpy camera facing (`front`, `back`, `external`) to mirror camera instead of display.
    #[arg(long)]
    camera_facing: Option<String>,
    /// Optional scrcpy camera ID (`0`, `1`, ...).
    #[arg(long)]
    camera_id: Option<String>,
    /// Include a low-resolution base64 JPEG thumbnail in the observe payload.
    #[arg(long)]
    include_thumbnail: bool,
}

#[allow(clippy::large_enum_variant)]
#[derive(Debug, Subcommand)]
enum Commands {
    /// Inspect host prerequisites and optional Android device readiness.
    Doctor {
        #[arg(long)]
        device: bool,
    },
    /// Inspect active Rust bridge capabilities, transports, vision, and safety state.
    Capabilities,
    /// Print validated MCP tool schemas (supports 4 provider profiles).
    Schema {
        #[arg(long, default_value = "android_")]
        tool_prefix: String,
        #[arg(long, default_value = "gemini")]
        schema_profile: String,
    },
    /// List connected USB / Wireless ADB devices.
    Devices {
        #[arg(long)]
        mdns: bool,
    },
    /// Inspect Android device status, display geometry, auth/call/banner, and FLAG_SECURE state.
    Status,
    /// List installed Android packages (read-only).
    Apps {
        #[arg(short, long)]
        query: Option<String>,
        #[arg(long, alias = "all")]
        include_system: bool,
    },
    /// Best-effort read-only foreground launcher/app icon layout from Accessibility tree.
    Icons,
    /// Capture screen PNG + @e1..@eN elements (AX / Vision / OCR) + optional Cobalt SoM / grid.
    Observe(ObserveArgs),
    /// Shortcut for `observe`.
    Snapshot(ObserveArgs),
    /// Shortcut for `observe --elements none` (or low-latency budgeted JPEG via `--fast`).
    Screenshot {
        output_pos: Option<String>,
        #[arg(short, long)]
        output: Option<String>,
        /// Capture a low-latency budgeted JPEG screenshot scaled to `--max-dim`.
        #[arg(long)]
        fast: bool,
        /// Latency budget in milliseconds when `--fast` is enabled.
        #[arg(long, default_value_t = 500)]
        budget_ms: u64,
        /// Maximum image edge in pixels when `--fast` is enabled.
        #[arg(long, default_value_t = 720)]
        max_dim: u32,
    },
    /// List device cameras via scrcpy enumeration (read-only).
    Cameras,
    /// Read normalized Android Accessibility tree (embedded MIT helper DEX -> uiautomator).
    Read {
        #[arg(long, alias = "app")]
        app_only: bool,
        #[arg(long)]
        interactive: bool,
        #[arg(long, alias = "all")]
        include_empty: bool,
        #[arg(long)]
        raw: bool,
        #[arg(long)]
        max_elements: Option<usize>,
        #[arg(long)]
        display_id: Option<u32>,
    },
    /// Parity alias for `read`.
    Ax {
        #[arg(long)]
        interactive: bool,
        #[arg(long)]
        max_elements: Option<usize>,
        #[arg(long)]
        display_id: Option<u32>,
    },
    /// Find Android Accessibility nodes matching a cross-platform selector DSL query.
    Find {
        selector: String,
        #[arg(long, alias = "all")]
        include_empty: bool,
        #[arg(long)]
        limit: Option<usize>,
        #[arg(long)]
        unique: bool,
        #[arg(long)]
        display_id: Option<u32>,
    },
    /// Pure-Rust visual template (NCC), ORB feature, or RGB color-region matching (read-only).
    FindVisual {
        #[arg(long)]
        template: Option<String>,
        /// Repeatable PNG template paths for batch NCC matching (`match_templates_batch_png`).
        #[arg(long = "template-paths")]
        template_paths: Vec<String>,
        #[arg(long)]
        color: Option<String>,
        /// Matching method: template (NCC), feature (ORB), or color.
        #[arg(long, value_parser = ["template", "feature", "color"])]
        method: Option<String>,
        #[arg(long, default_value_t = 16)]
        tolerance: u8,
        #[arg(long, default_value_t = 0.85)]
        min_score: f64,
        #[arg(long, default_value_t = 5)]
        max_matches: usize,
        #[arg(long)]
        multi: bool,
        #[arg(long)]
        green_mask: bool,
        #[arg(long)]
        scale_ref_width: Option<u32>,
        #[arg(long)]
        homography: bool,
        #[arg(long, value_parser = ["score", "horizontal", "vertical", "area"])]
        order_by: Option<String>,
        #[arg(long, default_value_t = 0)]
        result_index: usize,
        #[arg(long)]
        display_id: Option<u32>,
    },
    /// Turn the physical display panel on or off without locking the device (--allow-control).
    DisplayPower {
        /// Target panel state: on | off.
        state: String,
        #[arg(long)]
        display_id: Option<u32>,
        /// Fencing `control_epoch` from `lock acquire|renew|preempt`; stale epochs fail with EPOCH_MISMATCH.
        #[arg(long)]
        control_epoch: Option<u64>,
    },
    /// Run the zero-mutation QA matrix against the device (read-only; no --allow-control needed).
    Qa {
        /// Explicit read-only marker (QA is always read-only).
        #[arg(long)]
        read_only: bool,
    },
    /// Inspect or populate cached pure-Rust dependencies (scrcpy JAR, vision ONNX models).
    Setup {
        /// Component: scrcpy | vision | all.
        component: String,
        /// Allow network download of missing components (default: status check only).
        #[arg(long)]
        download: bool,
        /// Build procedural icon prototype crops (`icon_cls/icon_prototypes.json`, `0600`) for `vision` / `all`.
        #[arg(long)]
        build_prototypes: bool,
    },
    /// Evaluate a deterministic TaskEval JSON spec against live device state (read-only).
    Eval {
        /// TaskEval JSON spec (`{"task_id":"...","assertions":[...]}`).
        #[arg(long)]
        spec: String,
        #[arg(long)]
        display_id: Option<u32>,
    },
    /// Pull a remote Android file to a local 0600 path (read-only).
    Pull {
        remote_path: String,
        local_path: PathBuf,
        #[arg(long)]
        overwrite: bool,
    },
    /// Push a local file onto Android under a safe remote directory (--allow-control).
    Push {
        local_path: String,
        remote_path: String,
        /// Fencing `control_epoch` from `lock acquire|renew|preempt`; stale epochs fail with EPOCH_MISMATCH.
        #[arg(long)]
        control_epoch: Option<u64>,
    },
    /// Execute a generic policy-checked Android action (--allow-control).
    Act {
        action: String,
        #[arg(long)]
        x: Option<f64>,
        #[arg(long)]
        y: Option<f64>,
        #[arg(long)]
        x2: Option<f64>,
        #[arg(long)]
        y2: Option<f64>,
        #[arg(long, default_value = "pixel")]
        coord_space: String,
        #[arg(long, name = "ref")]
        element_ref: Option<String>,
        #[arg(long)]
        selector: Option<String>,
        #[arg(long)]
        label: Option<String>,
        #[arg(long)]
        text: Option<String>,
        #[arg(long)]
        direction: Option<String>,
        #[arg(long)]
        key: Option<String>,
        #[arg(long)]
        button: Option<String>,
        #[arg(long)]
        package: Option<String>,
        #[arg(long)]
        uri: Option<String>,
        #[arg(long)]
        observation_id: Option<String>,
        #[arg(long)]
        request_id: Option<String>,
        #[arg(long)]
        scale: Option<f64>,
        #[arg(long)]
        steps: Option<usize>,
        #[arg(long)]
        display_id: Option<u32>,
        #[arg(long)]
        value: Option<f64>,
        #[arg(long)]
        percent: Option<f64>,
        #[arg(long)]
        dx: Option<i32>,
        #[arg(long)]
        dy: Option<i32>,
        #[arg(long)]
        wheel: Option<i32>,
        #[arg(long)]
        pan: Option<i32>,
        #[arg(long)]
        buttons: Option<u8>,
        /// Multi-finger gesture plan JSON for `multi_touch` (`{"steps":[...]}`).
        #[arg(long)]
        touch_plan: Option<String>,
        #[arg(long)]
        confirm_risky: bool,
        #[arg(
            long,
            default_value_t = true,
            num_args = 0..=1,
            default_missing_value = "true",
            action = clap::ArgAction::Set
        )]
        call_guard: bool,
        #[arg(long)]
        banner_guard: bool,
        #[arg(long)]
        observe_after: bool,
        #[arg(long)]
        som: bool,
        /// Fencing `control_epoch` from `lock acquire|renew|preempt`; stale epochs fail with EPOCH_MISMATCH.
        #[arg(long)]
        control_epoch: Option<u64>,
    },
    /// Tap coordinates (`x y`), `@eN` ref, or AX selector (--allow-control).
    Tap {
        #[arg(required = true)]
        targets: Vec<String>,
        #[arg(long, default_value = "pixel")]
        coord_space: String,
        #[arg(long)]
        long: bool,
        #[arg(long)]
        double: bool,
        #[arg(long)]
        display_id: Option<u32>,
        #[arg(long)]
        observation_id: Option<String>,
        #[arg(long)]
        request_id: Option<String>,
        #[arg(long)]
        confirm_risky: bool,
        #[arg(
            long,
            default_value_t = true,
            num_args = 0..=1,
            default_missing_value = "true",
            action = clap::ArgAction::Set
        )]
        call_guard: bool,
        #[arg(long)]
        banner_guard: bool,
        #[arg(long)]
        observe_after: bool,
        #[arg(long)]
        som: bool,
        /// Fencing `control_epoch` from `lock acquire|renew|preempt`; stale epochs fail with EPOCH_MISMATCH.
        #[arg(long)]
        control_epoch: Option<u64>,
    },
    /// Swipe by direction (up|down|left|right|back|home_bar) or `x1 y1 x2 y2` (--allow-control).
    Swipe {
        #[arg(required = true)]
        swipe_args: Vec<String>,
        #[arg(long, default_value = "pixel")]
        coord_space: String,
        #[arg(long, default_value_t = 0.35)]
        duration: f64,
        #[arg(long)]
        display_id: Option<u32>,
        #[arg(long)]
        observe_after: bool,
        /// Fencing `control_epoch` from `lock acquire|renew|preempt`; stale epochs fail with EPOCH_MISMATCH.
        #[arg(long)]
        control_epoch: Option<u64>,
        /// Approve a press on a payment, transfer or sign-in control, or on a screen that cannot be read.
        #[arg(long)]
        confirm_risky: bool,
    },
    /// Scroll up/down/left/right, optionally `--until <selector>` (--allow-control).
    Scroll {
        #[arg(default_value = "down")]
        direction: String,
        #[arg(long)]
        until: Option<String>,
        #[arg(long, default_value_t = 8)]
        max: usize,
        #[arg(long)]
        display_id: Option<u32>,
        #[arg(long)]
        observe_after: bool,
        /// Fencing `control_epoch` from `lock acquire|renew|preempt`; stale epochs fail with EPOCH_MISMATCH.
        #[arg(long)]
        control_epoch: Option<u64>,
        /// Approve sliding a payment, transfer or sign-in control, or scrolling sideways on a screen that cannot be read.
        #[arg(long)]
        confirm_risky: bool,
    },
    /// Multi-touch pinch/zoom gesture around center `(x, y)` (--allow-control).
    Pinch {
        /// Scale factor (`> 1.0` zoom in / spread, `< 1.0` zoom out / pinch).
        #[arg(long, default_value_t = 2.0)]
        scale: f64,
        #[arg(long)]
        x: Option<f64>,
        #[arg(long)]
        y: Option<f64>,
        #[arg(long, default_value = "pixel")]
        coord_space: String,
        #[arg(long, default_value_t = 0.35)]
        duration: f64,
        #[arg(long, default_value_t = 12)]
        steps: usize,
        #[arg(long)]
        display_id: Option<u32>,
        #[arg(long)]
        observe_after: bool,
        /// Fencing `control_epoch` from `lock acquire|renew|preempt`; stale epochs fail with EPOCH_MISMATCH.
        #[arg(long)]
        control_epoch: Option<u64>,
    },
    /// Manage headless non-secure VirtualDisplay (create|capture|handoff|park|unpark|destroy|list; Android 10+).
    Vdisplay {
        /// Operation: create, capture, handoff, park, unpark, destroy, or list.
        op: String,
        #[arg(long)]
        display_id: Option<u32>,
        #[arg(long, default_value_t = 1080)]
        width: u32,
        #[arg(long, default_value_t = 1920)]
        height: u32,
        #[arg(long, default_value_t = 320)]
        dpi: u32,
        /// With `create`: auto-launch this package onto the newly created display.
        #[arg(long)]
        package: Option<String>,
        /// Fencing `control_epoch` from `lock acquire|renew|preempt`; stale epochs fail with EPOCH_MISMATCH.
        #[arg(long)]
        control_epoch: Option<u64>,
    },
    /// IME-safe Korean/Unicode text entry with clipboard save/restore (--allow-control).
    Type {
        text: String,
        #[arg(long, default_value = "auto")]
        type_method: String,
        #[arg(long)]
        clear: bool,
        #[arg(long)]
        submit: bool,
        #[arg(long)]
        verify: bool,
        #[arg(long)]
        observe_after: bool,
        /// Fencing `control_epoch` from `lock acquire|renew|preempt`; stale epochs fail with EPOCH_MISMATCH.
        #[arg(long)]
        control_epoch: Option<u64>,
        /// Approve a press on a payment, transfer or sign-in control, or on a screen that cannot be read.
        #[arg(long)]
        confirm_risky: bool,
    },
    /// Tap a target (`@eN` or selector) and type Korean/Unicode text (--allow-control).
    Fill {
        target: String,
        text: String,
        #[arg(long, default_value = "auto")]
        type_method: String,
        #[arg(long)]
        clear: bool,
        #[arg(long)]
        submit: bool,
        #[arg(long)]
        verify: bool,
        #[arg(long)]
        confirm_risky: bool,
        #[arg(long)]
        observe_after: bool,
        /// Fencing `control_epoch` from `lock acquire|renew|preempt`; stale epochs fail with EPOCH_MISMATCH.
        #[arg(long)]
        control_epoch: Option<u64>,
    },
    /// Type a stored secret (by alias) into a password field of a host-bound app; the value is never printed, logged or journaled (--allow-control).
    FillSecret {
        /// Secret alias resolved host-side by the configured secret provider.
        #[arg(long)]
        alias: String,
        /// Explicit secret provider (in_memory, env, keychain, cli_vault).
        #[arg(long)]
        provider: Option<String>,
        /// Foreground package allowlist (exact name, or prefix ending with `.`); repeatable.
        #[arg(long = "allowed-package")]
        allowed_package: Vec<String>,
        /// Do not narrow the host binding by package (financial / auth / keyguard / SystemUI stay refused).
        #[arg(long)]
        allow_any_non_sensitive: bool,
        /// Target element ref (e.g. `@e3`).
        #[arg(long = "ref")]
        target_ref: Option<String>,
        #[arg(long)]
        selector: Option<String>,
        #[arg(long)]
        x: Option<f64>,
        #[arg(long)]
        y: Option<f64>,
        #[arg(long)]
        clear: bool,
        #[arg(long)]
        submit: bool,
        #[arg(long)]
        observation_id: Option<String>,
        /// Fencing `control_epoch` from `lock acquire|renew|preempt`.
        #[arg(long)]
        control_epoch: Option<u64>,
        /// Approve the press that `--submit` makes on a payment or sign-in screen.
        #[arg(long)]
        confirm_risky: bool,
    },
    /// Send a named key or modifier combo (enter, backspace, ctrl+a, ...) (--allow-control).
    Key {
        key: String,
        #[arg(long, default_value_t = 1)]
        count: u32,
        #[arg(long, default_value_t = 0.03)]
        hold: f64,
        #[arg(long)]
        display_id: Option<u32>,
        #[arg(long)]
        observe_after: bool,
        /// Fencing `control_epoch` from `lock acquire|renew|preempt`; stale epochs fail with EPOCH_MISMATCH.
        #[arg(long)]
        control_epoch: Option<u64>,
        /// Approve a press on a payment, transfer or sign-in control, or on a screen that cannot be read.
        #[arg(long)]
        confirm_risky: bool,
    },
    /// Press a hardware/navigation button (--allow-control).
    Button {
        button: String,
        #[arg(long, default_value_t = 0.04)]
        hold: f64,
        #[arg(long)]
        display_id: Option<u32>,
        /// Fencing `control_epoch` from `lock acquire|renew|preempt`; stale epochs fail with EPOCH_MISMATCH.
        #[arg(long)]
        control_epoch: Option<u64>,
    },
    /// Press Android Home button (--allow-control).
    Home {
        /// Fencing `control_epoch` from `lock acquire|renew|preempt`; stale epochs fail with EPOCH_MISMATCH.
        #[arg(long)]
        control_epoch: Option<u64>,
    },
    /// Press Android Back button (--allow-control).
    Back {
        /// Fencing `control_epoch` from `lock acquire|renew|preempt`; stale epochs fail with EPOCH_MISMATCH.
        #[arg(long)]
        control_epoch: Option<u64>,
    },
    /// Rotate display orientation (portrait|landscape|left|right) (--allow-control).
    Rotate {
        direction: String,
        /// Fencing `control_epoch` from `lock acquire|renew|preempt`; stale epochs fail with EPOCH_MISMATCH.
        #[arg(long)]
        control_epoch: Option<u64>,
    },
    /// Launch an Android package, activity component, or URI (--allow-control).
    #[command(alias = "open")]
    Launch {
        package: Option<String>,
        #[arg(long)]
        uri: Option<String>,
        #[arg(long)]
        component: Option<String>,
        #[arg(long, alias = "restart")]
        kill_existing: bool,
        #[arg(long)]
        clear_task: bool,
        #[arg(long)]
        display_id: Option<u32>,
        #[arg(long)]
        confirm_risky: bool,
        #[arg(long)]
        observe_after: bool,
        /// Fencing `control_epoch` from `lock acquire|renew|preempt`; stale epochs fail with EPOCH_MISMATCH.
        #[arg(long)]
        control_epoch: Option<u64>,
    },
    /// Force-stop an Android package (--allow-control).
    Terminate {
        package: String,
        #[arg(long)]
        confirm_risky: bool,
        /// Fencing `control_epoch` from `lock acquire|renew|preempt`; stale epochs fail with EPOCH_MISMATCH.
        #[arg(long)]
        control_epoch: Option<u64>,
    },
    /// Execute a JSON batch of steps (halts immediately on outcome=='unknown').
    Batch {
        #[arg(long)]
        file: Option<PathBuf>,
        #[arg(long)]
        steps: Option<String>,
        #[arg(long)]
        args: Option<String>,
        /// Go on after a step that fails. A step refused by a safety check always ends the batch.
        #[arg(long)]
        continue_on_error: bool,
        #[arg(long)]
        observe_after: bool,
        #[arg(long)]
        som: bool,
        /// Fencing `control_epoch` from `lock acquire|renew|preempt`; stale epochs fail with EPOCH_MISMATCH.
        #[arg(long)]
        control_epoch: Option<u64>,
    },
    /// Poll until text/selector/screen-change/composable condition matches or timeout expires (exit 4).
    Wait {
        #[arg(long)]
        text: Option<String>,
        #[arg(long)]
        gone_text: Option<String>,
        #[arg(long)]
        selector: Option<String>,
        #[arg(long)]
        screen_changed: bool,
        #[arg(long)]
        since_observation_id: Option<String>,
        /// Composable JSON postcondition AST (`{"all":[...]}`, `{"any":[...]}`, `{"not":...}`).
        #[arg(long)]
        condition: Option<String>,
        #[arg(long)]
        display_id: Option<u32>,
        #[arg(long)]
        package: Option<String>,
        #[arg(long)]
        id: Option<String>,
        #[arg(long, default_value_t = 0)]
        stable_ms: u64,
        #[arg(long, default_value_t = 15.0)]
        timeout: f64,
        #[arg(long, default_value_t = 0.4)]
        interval: f64,
    },
    /// Alias for `wait` with composable `--text/--id/--package/--stable-ms` flags.
    #[command(alias = "wait_for")]
    WaitFor {
        #[arg(long)]
        text: Option<String>,
        #[arg(long)]
        gone_text: Option<String>,
        #[arg(long)]
        selector: Option<String>,
        #[arg(long)]
        id: Option<String>,
        #[arg(long)]
        package: Option<String>,
        #[arg(long)]
        screen_changed: bool,
        #[arg(long, default_value_t = 0)]
        stable_ms: u64,
        #[arg(long, default_value_t = 15.0)]
        timeout: f64,
        #[arg(long, default_value_t = 0.4)]
        interval: f64,
        #[arg(long)]
        display_id: Option<u32>,
    },
    /// Non-invasive read-only health preflight (transport, build, battery, lock, keyguard).
    Health {
        /// Target serial or fleet alias (`--serial work` resolves via fleet.toml).
        #[arg(long)]
        serial: Option<String>,
        /// Probe every configured/live device.
        #[arg(long)]
        all: bool,
        /// Structured JSON output (default is JSON; kept for explicit scripting).
        #[arg(long)]
        json: bool,
        /// Also run the non-reading `1=0` SMS provider probe.
        #[arg(long = "check-sms-provider")]
        check_sms_provider: bool,
    },
    /// Staged ilux Rust core cutover controls (`status`, `purchase-gate`, `lease`; default `ILUX_CORE_MODE=off`).
    Ilux {
        #[command(subcommand)]
        command: commands::ilux::IluxCommand,
    },
    /// Offline ADB multiplexer simulation, benchmark, lease, and mock breaker controls.
    Mux {
        #[command(subcommand)]
        command: commands::mux_cli::MuxCommand,
    },
    /// Accessibility tree diff, fail-closed sensitive-screen guard, and canonical PII redaction.
    Screen {
        #[command(subcommand)]
        command: commands::screen_cli::ScreenCommand,
    },
    /// Defensive action replay, policy, and loop-breaker stream checker.
    ActionGuard {
        #[command(subcommand)]
        command: commands::guard_cli::ActionGuardCommand,
    },
    /// Exact-won purchase preflight, UI triage classifier, and attestation verifier (never initiates payment).
    Purchase {
        #[command(subcommand)]
        command: commands::purchase_cli::PurchaseCommand,
    },
    /// Hand off Keyguard/BiometricPrompt/FLAG_SECURE screen to human owner and wait for completion.
    WaitAuth {
        #[arg(long)]
        until_unlocked: bool,
        #[arg(long, default_value_t = 120.0)]
        timeout: f64,
        #[arg(long, default_value_t = 0.6)]
        interval: f64,
        #[arg(long, default_value_t = 1.0)]
        settle: f64,
        /// Also require this text to be visible before the human handoff counts as complete.
        #[arg(long)]
        expect_text: Option<String>,
        /// Also require this selector DSL query to match before the handoff counts as complete.
        #[arg(long)]
        expect_selector: Option<String>,
    },
    /// Zero-screenshot readiness wait (control_lock free, unlocked, unpaused, outside sensitive apps).
    WaitReady {
        #[arg(long)]
        gone_package: Option<String>,
        #[arg(long)]
        auto_acquire: bool,
        #[arg(long)]
        owner: Option<String>,
        #[arg(long)]
        reason: Option<String>,
        #[arg(long)]
        ttl: Option<u64>,
        #[arg(long, default_value_t = 300.0)]
        timeout: f64,
        #[arg(long, default_value_t = 0.5)]
        interval: f64,
        /// Optional fencing `control_epoch` checked against the active `control_lock` lease.
        #[arg(long)]
        control_epoch: Option<u64>,
    },
    /// Pause AI mutations for human takeover.
    Pause {
        #[arg(long)]
        reason: Option<String>,
    },
    /// Resume AI control (local operator terminal ONLY; never exposed over MCP).
    Resume,
    /// Trigger Emergency Stop (pauses AI, releases control_lock & active inputs), inspect status, or operator-clear (--clear).
    Estop {
        /// Optional human-readable reason when triggering E-STOP.
        #[arg(long)]
        reason: Option<String>,
        /// Inspect current E-STOP status instead of triggering.
        #[arg(long)]
        status: bool,
        /// Operator-only local terminal clear of estop.json (requires interactive TTY + confirmation + process-lineage check).
        #[arg(long)]
        clear: bool,
    },
    /// Inspect or operator-clear persistent HID input quarantine (`status` | `clear`).
    Quarantine {
        /// Operation: status | clear (`clear` is local operator terminal ONLY).
        #[arg(default_value = "status")]
        action: String,
    },
    /// Queue human-in-the-loop steering guidance for the next agent `act` or `observe`.
    Say {
        /// Guidance message to surface as `human_said` on the next agent step.
        text: String,
    },
    /// Local operator-only human approval cards: list | approve | deny | takeover (never exposed over MCP).
    Approvals {
        /// Operation: list | approve | deny | takeover.
        #[arg(default_value = "list")]
        action: String,
        /// Approval card ID (required for approve | deny | takeover).
        card_id: Option<String>,
        /// Target Android package to bind into the issued `ApprovalReceipt` when approving.
        #[arg(long)]
        package: Option<String>,
        /// Control epoch to bind into the issued `ApprovalReceipt` when approving (default: the
        /// current one).
        #[arg(long)]
        epoch: Option<u64>,
    },
    /// Exclusive multi-worker control lock: status | acquire | renew (extend TTL, same control_epoch) | preempt (take over an expired/stale lock with a fresh control_epoch) | release | wait.
    Lock {
        #[arg(default_value = "status")]
        operation: String,
        #[arg(long)]
        owner: Option<String>,
        #[arg(long)]
        reason: Option<String>,
        #[arg(long)]
        ttl: Option<u64>,
        #[arg(long)]
        auto_acquire: bool,
        #[arg(long)]
        end_keep_awake: bool,
        #[arg(long, default_value_t = 300.0)]
        timeout: f64,
    },
    /// Manage the persistent cross-platform daemon (0600 Unix socket / Windows Named Pipe).
    Daemon {
        #[arg(default_value = "status")]
        action: String,
        #[arg(long)]
        socket: Option<PathBuf>,
        /// Enforce `SO_PEERCRED` operator UID on accepted Unix socket connections (`daemon start`).
        #[arg(long, env = "AGENT_ANDROID_OPERATOR_UID")]
        operator_uid: Option<u32>,
    },
    /// Run embedded QuickJS Code Mode script (`android.*` / `phone.*` SDK).
    Script {
        #[arg(long)]
        code: Option<String>,
        #[arg(long)]
        name: Option<String>,
        #[arg(long)]
        list: bool,
        #[arg(long)]
        show: Option<String>,
        #[arg(long)]
        args: Option<String>,
        #[arg(long, default_value_t = 30.0)]
        timeout: f64,
    },
    /// Pair Android 11+ Wireless Debugging (`adb pair <ip>:<port> <code>`).
    PairWifi {
        host_port: String,
        pairing_code: String,
        /// Fencing `control_epoch` from `lock acquire|renew|preempt`; stale epochs fail with EPOCH_MISMATCH.
        #[arg(long)]
        control_epoch: Option<u64>,
    },
    /// Connect, disconnect, list, or remove saved Wireless ADB endpoints.
    Connect {
        #[arg(default_value = "list")]
        action: String,
        target: Option<String>,
        /// Fencing `control_epoch` from `lock acquire|renew|preempt`; stale epochs fail with EPOCH_MISMATCH.
        #[arg(long)]
        control_epoch: Option<u64>,
    },
    /// Inspect or switch Android Do Not Disturb.
    Dnd {
        #[arg(default_value = "status")]
        action: String,
        /// Fencing `control_epoch` from `lock acquire|renew|preempt`; stale epochs fail with EPOCH_MISMATCH.
        #[arg(long)]
        control_epoch: Option<u64>,
    },
    /// Capture and cursor-read Android system logcat.
    Logcat {
        #[arg(default_value = "status")]
        action: String,
        #[arg(long)]
        pid: Option<u32>,
        #[arg(long)]
        tag: Vec<String>,
        #[arg(long)]
        level: Option<String>,
        #[arg(long)]
        grep: Option<String>,
        #[arg(long, default_value_t = 0)]
        after: u64,
        #[arg(long, default_value_t = 200)]
        max: usize,
        /// Return the NEWEST `--max` matching lines instead of the oldest after `--after`.
        #[arg(long)]
        tail: bool,
        #[arg(short, long)]
        output: Option<String>,
    },
    /// Record Android screen to an owner-only 0600 MP4 file.
    Record {
        #[arg(default_value = "status")]
        action: String,
        #[arg(short, long)]
        output: Option<String>,
        #[arg(long, default_value_t = 180.0)]
        max_seconds: f64,
        /// Fencing `control_epoch` from `lock acquire|renew|preempt`; stale epochs fail with EPOCH_MISMATCH.
        #[arg(long)]
        control_epoch: Option<u64>,
    },
    /// Collect a secret-redacted 0600 diagnostic JSON bundle.
    Diagnose {
        #[arg(long)]
        device: bool,
        #[arg(short, long)]
        output: Option<String>,
        /// Also render a self-contained redacted HTML report (default path: `diagnose_<ts>.html` in the runtime dir).
        #[arg(long)]
        html: bool,
        /// Explicit HTML report path (implies `--html`).
        #[arg(long)]
        html_out: Option<String>,
        /// Also render an interactive step-replay timeline HTML (default path: `timeline_<ts>.html` in the runtime dir).
        #[arg(long)]
        timeline: bool,
        /// Explicit interactive timeline HTML report path.
        #[arg(long)]
        timeline_out: Option<String>,
        /// Export an OTLP/JSON `resourceSpans` trace file (`0600`).
        #[arg(long)]
        otel_out: Option<String>,
    },
    /// Run deterministic offline benchmarks, adversarial safety bench, or latency regression gates.
    Bench {
        /// Suite: eval | corpus | safety | latency | all.
        suite: String,
        /// Filter `corpus` tasks by category (e.g. contacts, clock, finance_ledger, cross_app).
        #[arg(long)]
        category: Option<String>,
        /// Sample iterations for `bench latency` (default: 20).
        #[arg(long, default_value_t = 20)]
        iterations: usize,
        /// Absolute p95 latency budget in ms for `bench latency`.
        #[arg(long)]
        max_p95_ms: Option<f64>,
        /// Baseline p95 latency in ms for relative regression gate in `bench latency`.
        #[arg(long)]
        baseline_p95_ms: Option<f64>,
        /// Maximum allowed relative p95 regression percentage (default: 20.0).
        #[arg(long, default_value_t = 20.0)]
        max_regression_pct: f64,
        /// Write a `0600` JUnit XML report.
        #[arg(long)]
        junit_out: Option<PathBuf>,
        /// Render summary as Markdown instead of JSON.
        #[arg(long)]
        markdown: bool,
    },
    /// Parse and execute Maestro-compatible YAML/JSON flows.
    Flow {
        #[command(subcommand)]
        action: FlowCommands,
    },
    /// Strictly opt-in, PII-redacted VLM visual assertion (`--allow-vlm` + env config required).
    AssertVisual {
        #[arg(long)]
        prompt: String,
        #[arg(long)]
        allow_vlm: bool,
    },
    /// Strictly opt-in, PII-redacted VLM visual query (`--allow-vlm` + env config required).
    QueryVisual {
        #[arg(long)]
        prompt: String,
        #[arg(long)]
        allow_vlm: bool,
    },
    /// Strictly opt-in, PII-redacted VLM visual grounding / aiAct (`--allow-vlm`; `--execute` requires `--allow-control`).
    #[command(alias = "ai-act")]
    GroundVisual {
        #[arg(long)]
        goal: String,
        #[arg(long)]
        allow_vlm: bool,
        /// Execute the grounded action via `act()` (requires `--allow-control`).
        #[arg(long)]
        execute: bool,
        #[arg(long)]
        confirm_risky: bool,
        /// Fencing `control_epoch` from `lock acquire|renew|preempt`; stale epochs fail with EPOCH_MISMATCH.
        #[arg(long)]
        control_epoch: Option<u64>,
    },
    /// Capture device audio (honest AUDIO_UNSUPPORTED on API < 30) and optionally transcribe locally.
    Audio {
        #[arg(long, default_value_t = 2000)]
        duration_ms: u64,
        #[arg(long)]
        transcribe: bool,
        /// Optional audio source (`mic` | `playback`).
        #[arg(long)]
        source: Option<String>,
    },
    /// Probe USB AOAv2 OTG devices (`probe`, read-only) or inject HID input (`start_accessory`/`key`/`mouse`/`abs_touch`/`tap`, --allow-control).
    Otg {
        /// Action: probe | start_accessory | key | mouse | abs_touch | tap.
        action: String,
        #[arg(long)]
        text: Option<String>,
        #[arg(long, default_value_t = 0, allow_hyphen_values = true)]
        dx: i8,
        #[arg(long, default_value_t = 0, allow_hyphen_values = true)]
        dy: i8,
        #[arg(long, default_value_t = 0)]
        buttons: u8,
        /// Absolute X coordinate (`0..=32767`) for `abs_touch`/`tap`.
        #[arg(long)]
        x: Option<u16>,
        /// Absolute Y coordinate (`0..=32767`) for `abs_touch`/`tap`.
        #[arg(long)]
        y: Option<u16>,
        /// Fencing `control_epoch` from `lock acquire|renew|preempt`; stale epochs fail with EPOCH_MISMATCH.
        #[arg(long)]
        control_epoch: Option<u64>,
        /// Approve a press on a payment, transfer or sign-in control, or on a screen that cannot be read.
        #[arg(long)]
        confirm_risky: bool,
    },
    /// Execute a declarative multi-engine Vision DAG JSON file against redacted screen state.
    VisionDag {
        #[arg(long)]
        file: PathBuf,
        #[arg(long)]
        entry: Option<String>,
        #[arg(long, default_value_t = 16)]
        max_steps: usize,
        /// Run multi-frame reactive action/interrupt loop (requires `--allow-control`).
        #[arg(long)]
        execute: bool,
        #[arg(long)]
        confirm_risky: bool,
        /// Fencing `control_epoch` from `lock acquire|renew|preempt`; stale epochs fail with EPOCH_MISMATCH.
        #[arg(long)]
        control_epoch: Option<u64>,
    },
    /// Run `status`, `qa`, or `flow` across multiple Android devices in parallel.
    Fleet {
        /// Operation: status | qa | flow.
        action: String,
        /// Comma-separated target serials (repeatable).
        #[arg(long, value_delimiter = ',')]
        serials: Vec<String>,
        /// Target all currently connected devices (`adb devices`).
        #[arg(long)]
        all_devices: bool,
        /// Maximum parallel device workers (default: 4).
        #[arg(long, default_value_t = 4)]
        max_concurrency: usize,
        /// Abort remaining devices on first device failure.
        #[arg(long)]
        fail_fast: bool,
        /// Flow YAML/JSON file (required for `fleet flow`).
        #[arg(long)]
        file: Option<PathBuf>,
        /// Flow variable substitution `KEY=VAL` (repeatable, for `fleet flow`).
        #[arg(long = "var", value_name = "KEY=VAL")]
        vars: Vec<String>,
        /// Write a `0600` JUnit XML fleet report.
        #[arg(long)]
        junit_out: Option<PathBuf>,
        /// Fencing `control_epoch` for `fleet flow`.
        #[arg(long)]
        control_epoch: Option<u64>,
    },
    /// Launch an interactive pure-Rust REPL (`status`, `observe`, `act`, `flow`, `qa`, `bench`, ...).
    Repl,
    /// Register agent-android-mcp in an MCP client config (claude, claude-desktop, cursor, codex, antigravity).
    AddMcp {
        /// Target client: claude | claude-desktop | cursor | codex | antigravity.
        client: String,
        /// Explicit config file (overrides the client's default location).
        #[arg(long)]
        config_path: Option<PathBuf>,
        /// Project directory for project-scoped MCP configs (e.g. Claude Code `.mcp.json`).
        #[arg(long)]
        project_dir: Option<PathBuf>,
        /// MCP server executable (default: sibling `agent-android-mcp`, else `PATH`).
        #[arg(long)]
        binary_path: Option<String>,
        /// MCP tool profile: full (47 tools) or compact (7 tools: observe, act, wait, script, status, pause, estop).
        #[arg(long, default_value = "full")]
        profile: String,
        /// Remove only the agent-android entry.
        #[arg(long)]
        remove: bool,
    },
    /// Serve the loopback-only live phone mirror viewer with privacy curtain and one-click takeover.
    ServeMirror {
        #[arg(long, default_value = "127.0.0.1")]
        host: String,
        /// TCP port (0 = ephemeral).
        #[arg(long, default_value_t = 0)]
        port: u16,
        #[arg(long, default_value_t = 2.0)]
        fps: f64,
        /// Longest edge of streamed JPEG frames.
        #[arg(long, default_value_t = 960)]
        max_dim: u32,
        /// JPEG quality (10..=100).
        #[arg(long, default_value_t = 75)]
        quality: u8,
        /// Attach VOXL MPA `MpaVideoBridge` so `/ws/video` serves WebCodecs encoded frames.
        #[arg(long)]
        video_stream: bool,
        /// Codec for `/ws/video` (`h264` | `h265` | `av1`).
        #[arg(long, default_value = "h264")]
        video_codec: String,
    },
    /// Launch the MCP JSON-RPC 2.0 server (stdio or hardened loopback --http).
    Mcp {
        #[arg(long, default_value = "android_")]
        tool_prefix: String,
        #[arg(long)]
        tools: Option<String>,
        #[arg(long, default_value = "gemini")]
        schema_profile: String,
        /// MCP tool profile: full (47 tools, default) or compact (7 tools: observe, act, wait, script, status, pause, estop).
        #[arg(long, default_value = "full", env = "AGENT_ANDROID_MCP_PROFILE")]
        profile: String,
        #[arg(long)]
        http: bool,
        #[arg(long, default_value = "127.0.0.1")]
        host: String,
        #[arg(long, default_value_t = 8765)]
        port: u16,
        /// Enable opt-in OAuth 2.1 + PKCE S256 endpoints alongside static Bearer auth for --http.
        #[arg(long)]
        enable_oauth: bool,
    },
}

#[derive(Debug, Subcommand)]
enum FlowCommands {
    /// Execute a Maestro-compatible YAML or JSON flow file.
    Run {
        file: PathBuf,
        #[arg(long = "var", value_name = "KEY=VAL")]
        vars: Vec<String>,
        #[arg(long)]
        junit_out: Option<PathBuf>,
        /// Fencing `control_epoch` from `lock acquire|renew|preempt`; stale epochs fail with EPOCH_MISMATCH.
        #[arg(long)]
        control_epoch: Option<u64>,
        #[arg(long)]
        confirm_risky: bool,
    },
}

fn parse_region(raw: &str) -> CoreResult<RegionCrop> {
    let nums: Vec<u32> = raw
        .split(',')
        .map(|s| s.trim().parse::<u32>())
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| {
            CoreError::coded(
                "INVALID_PARAMS",
                format!("Invalid --region '{raw}' (expected x,y,w,h)"),
            )
        })?;
    if nums.len() != 4 {
        return Err(CoreError::coded(
            "INVALID_PARAMS",
            format!("Invalid --region '{raw}' (expected 4 comma-separated integers x,y,w,h)"),
        ));
    }
    Ok(RegionCrop {
        x: nums[0],
        y: nums[1],
        width: nums[2],
        height: nums[3],
    })
}

fn emit_output(cmd_name: &str, payload: &Value, pretty: bool, human: bool, lang: &str) {
    if human {
        println!("{}", format_human(cmd_name, payload, lang));
    } else if pretty {
        println!(
            "{}",
            serde_json::to_string_pretty(payload).unwrap_or_else(|_| "{}".into())
        );
    } else {
        println!(
            "{}",
            serde_json::to_string(payload).unwrap_or_else(|_| "{}".into())
        );
    }
}

/// Parse argv on a dedicated large-stack thread: clap's derive parser for this many subcommands
/// can exceed small default stacks (e.g. 1 MiB Windows main thread) in unoptimized builds.
fn parse_cli_args() -> Cli {
    std::thread::Builder::new()
        .name("agent-android-argv".into())
        .stack_size(16 * 1024 * 1024)
        .spawn(Cli::parse)
        .and_then(|h| {
            h.join()
                .map_err(|_| std::io::Error::other("argv parser panicked"))
        })
        .unwrap_or_else(|_| Cli::parse())
}

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .with_writer(std::io::stderr)
        .init();

    let cli = parse_cli_args();
    let exit_code = run_cli(cli).await;
    std::process::exit(exit_code);
}

async fn run_cli(mut cli: Cli) -> i32 {
    let cmd_name = match &cli.command {
        Commands::Status => "status",
        Commands::Observe(_) | Commands::Snapshot(_) => "observe",
        Commands::Doctor { .. } => "doctor",
        _ => "command",
    };

    // Fast path for `schema` (zero device I/O)
    if let Commands::Schema {
        ref tool_prefix,
        ref schema_profile,
    } = cli.command
    {
        match SchemaProfile::parse(schema_profile) {
            Ok(profile) => {
                let tools =
                    build_tool_definitions_for_profile(tool_prefix, cli.allow_control, profile);
                let violations = validate_catalog(&tools, profile);
                let payload = json!({
                    "ok": violations.is_empty(),
                    "outcome": "done",
                    "version": env!("CARGO_PKG_VERSION"),
                    "tool_prefix": tool_prefix,
                    "schema_profile": profile.as_str(),
                    "tool_count": tools.len(),
                    "violations": violations,
                    "tools": tools,
                });
                emit_output("schema", &payload, cli.pretty, cli.human, &cli.lang);
                return if violations.is_empty() {
                    EXIT_OK
                } else {
                    EXIT_FAILED
                };
            }
            Err(msg) => {
                let err = CoreError::coded("INVALID_PARAMS", msg);
                emit_output(
                    "schema",
                    &err.to_json_envelope(),
                    cli.pretty,
                    cli.human,
                    &cli.lang,
                );
                return err.exit_code();
            }
        }
    }

    let rt_dir = resolve_runtime_dir(cli.runtime_dir.as_deref());
    let sess_key = resolve_session_key(cli.session.as_deref());

    // `ilux`: env-configured ilux Rust core cutover commands (default ILUX_CORE_MODE=off; no ADB device needed).
    if let Commands::Ilux { ref command } = cli.command {
        let res = commands::ilux::run_ilux(command);
        return finish_result("ilux", res, &cli);
    }

    // `mux`, `screen`, `action-guard`, `purchase`: offline-first ADR-005 safety kernel commands.
    if let Commands::Mux { ref command } = cli.command {
        if let Err(err) = enforce_cli_local_control(&cli) {
            return finish_result("mux", Err(err), &cli);
        }
        let res = match command {
            commands::mux_cli::MuxCommand::Lease {
                action,
                serial,
                owner,
                ttl_ms,
                lease_dir,
            } => {
                let client = build_client(&cli, &rt_dir);
                client
                    .mux_lease_op(
                        action,
                        serial,
                        owner.as_deref(),
                        *ttl_ms,
                        lease_dir.as_deref(),
                        sess_key.as_deref(),
                        cli.mock,
                        true,
                    )
                    .and_then(|report| Ok(serde_json::to_value(report)?))
            }
            _ => commands::mux_cli::run_mux(command, &rt_dir, sess_key.as_deref(), cli.mock),
        };
        return finish_result("mux", res, &cli);
    }
    if let Commands::Screen { ref command } = cli.command {
        let res = commands::screen_cli::run_screen(command);
        return finish_result("screen", res, &cli);
    }
    if let Commands::ActionGuard { ref command } = cli.command {
        let res = commands::guard_cli::run_action_guard(command);
        return finish_result("action-guard", res, &cli);
    }
    if let Commands::Purchase { ref command } = cli.command {
        let res = commands::purchase_cli::run_purchase(command, &rt_dir);
        return finish_result("purchase", res, &cli);
    }

    // `health`: non-invasive read-only preflight (fleet alias aware, no daemon split).
    if let Commands::Health {
        ref serial,
        all,
        json: _json_flag,
        check_sms_provider,
    } = cli.command
    {
        let fleet_cfg = agent_android_core::load_fleet_config(None).unwrap_or_default();
        let adb = agent_android_protocol::AdbClient::default();
        let client = build_client(&cli, &rt_dir);
        let res = commands::health::run_health(
            &client,
            &adb,
            &fleet_cfg,
            serial.as_deref().or(cli.serial.as_deref()),
            all,
            check_sms_provider,
        )
        .await;
        return finish_result("health", res, &cli);
    }

    // Fleet alias pre-resolution: `--serial <alias>` resolves via live ro.serialno.
    if !cli.mock {
        if let Some(candidate) = cli.serial.clone() {
            if let Ok(cfg) = agent_android_core::load_fleet_config(None) {
                if cfg.is_alias(&candidate) {
                    let adb = agent_android_protocol::AdbClient::default();
                    if let Ok((live, _)) =
                        agent_android_core::health::resolve_candidate(&adb, &cfg, &candidate).await
                    {
                        cli.serial = Some(live);
                    }
                }
            }
        }
    }

    // `add-mcp`: pure config-file edit (no device I/O, no daemon).
    if let Commands::AddMcp {
        ref client,
        ref config_path,
        ref project_dir,
        ref binary_path,
        ref profile,
        remove,
    } = cli.command
    {
        let res = run_add_mcp(
            client,
            config_path.clone(),
            project_dir.clone(),
            binary_path.clone(),
            cli.allow_control,
            profile,
            cli.dry_run,
            remove,
        );
        return finish_result("add-mcp", res, &cli);
    }

    // Everything below may write state into the runtime directory.
    if let Err(err) = claim_user_runtime_dir(cli.runtime_dir.as_deref()) {
        return finish_result(cmd_name, Err(err), &cli);
    }

    // `serve-mirror`: loopback-only live viewer; read-only unless the human passed --allow-control.
    if let Commands::ServeMirror {
        ref host,
        port,
        fps,
        max_dim,
        quality,
        video_stream,
        ref video_codec,
    } = cli.command
    {
        let client = build_client(&cli, &rt_dir);
        let cfg = mirror::MirrorConfig {
            host: host.clone(),
            port,
            fps,
            max_dim,
            jpeg_quality: quality,
            ..Default::default()
        };
        let video_bridge: Option<Arc<dyn mirror::VideoStreamBridge>> = if video_stream {
            let (mirror_codec, proto_codec) = match video_codec.trim().to_ascii_lowercase().as_str()
            {
                "h265" | "hevc" => (
                    mirror::VideoCodec::H265,
                    agent_android_protocol::VideoCodec::H265,
                ),
                "av1" => (
                    mirror::VideoCodec::Av1,
                    agent_android_protocol::VideoCodec::Av1,
                ),
                _ => (
                    mirror::VideoCodec::H264,
                    agent_android_protocol::VideoCodec::H264,
                ),
            };
            client
                .video_mpa_channel(cli.serial.as_deref(), proto_codec)
                .await
                .map(|ch| {
                    mirror::MpaVideoBridge::new(ch, mirror_codec)
                        as Arc<dyn mirror::VideoStreamBridge>
                })
        } else {
            None
        };
        let pretty = cli.pretty;
        let res = mirror::serve_mirror_with_video(client, cfg, video_bridge, |handle| {
            let addr = handle.local_addr();
            // The operator URL carries the session token exactly once; no separate token field.
            let ready = mirror_ready_envelope(addr.ip().to_string(), addr.port(), handle.url());
            emit_output("serve-mirror", &ready, pretty, false, "en");
        })
        .await
        .map(|()| json!({ "ok": true, "outcome": "done", "stopped": true }))
        .map_err(|err| CoreError::coded("MIRROR_FAILED", err.to_string()));
        return finish_result("serve-mirror", res, &cli);
    }

    // Handle `daemon` lifecycle directly
    if let Commands::Daemon {
        ref action,
        ref socket,
        operator_uid,
    } = cli.command
    {
        let ep = socket
            .clone()
            .unwrap_or_else(|| default_ipc_endpoint(Some(&rt_dir)));
        let act = action.trim().to_ascii_lowercase();
        let res: CoreResult<Value> = match act.as_str() {
            "status" => {
                if daemon_is_alive(&ep).await {
                    call_ipc(&ep, "daemon_status", json!({})).await
                } else {
                    Ok(
                        json!({ "ok": true, "running": false, "daemon": "stopped", "socket": ep.display().to_string() }),
                    )
                }
            }
            "sleep" => {
                if daemon_is_alive(&ep).await {
                    call_ipc(&ep, "daemon_sleep", json!({})).await
                } else {
                    Ok(json!({ "ok": true, "running": false, "slept": false }))
                }
            }
            "stop" => {
                if daemon_is_alive(&ep).await {
                    call_ipc(&ep, "daemon_stop", json!({})).await
                } else {
                    Ok(json!({ "ok": true, "running": false, "stopped": false }))
                }
            }
            "start" => {
                if daemon_is_alive(&ep).await {
                    Err(CoreError::coded(
                        "DAEMON_ALREADY_RUNNING",
                        format!(
                            "A resident daemon is already listening on {}. Stop it first with `agent-android daemon stop`.",
                            ep.display()
                        ),
                    ))
                } else {
                    // The default socket lives in the tool's runtime directory: keep that private.
                    if ep.parent() == Some(rt_dir.as_path())
                        && let Err(err) = ensure_private_dir(&rt_dir)
                    {
                        return finish_result("daemon", Err(err), &cli);
                    }
                    let mut client = new_client(&cli, &rt_dir);
                    let session = match client.start_resident_session().await {
                        Ok(session) => session,
                        Err(err) => return finish_result("daemon", Err(err), &cli),
                    };
                    let client = Arc::new(client);
                    let disp: Arc<dyn RpcDispatcher> = client.clone();
                    let serve_res = if let Some(uid) = operator_uid {
                        #[cfg(unix)]
                        {
                            agent_android_core::serve_ipc_with_operator_uid(
                                ep.clone(),
                                disp,
                                Some(uid),
                            )
                            .await
                        }
                        #[cfg(not(unix))]
                        {
                            let _ = uid;
                            Err(CoreError::coded(
                                "UNSUPPORTED",
                                "--operator-uid SO_PEERCRED gating is only supported on Unix platforms.",
                            ))
                        }
                    } else {
                        serve_ipc(ep.clone(), disp).await
                    };
                    if let Err(err) = client.close_resident_session(session).await {
                        eprintln!("agent-android daemon: cleanup on exit failed: {err}");
                    }
                    serve_res.map(|()| {
                        json!({ "ok": true, "daemon": "stopped", "socket": ep.display().to_string() })
                    })
                }
            }
            other => Err(CoreError::coded(
                "INVALID_PARAMS",
                format!("Unsupported daemon action '{other}' (expected start|status|sleep|stop)."),
            )),
        };
        return finish_result("daemon", res, &cli);
    }

    // Handle `mcp` directly
    if let Commands::Mcp {
        ref tool_prefix,
        ref tools,
        ref schema_profile,
        ref profile,
        http,
        ref host,
        port,
        enable_oauth,
    } = cli.command
    {
        let Some(tool_profile) = ToolProfile::parse(profile) else {
            emit_output(
                "mcp",
                &CoreError::coded(
                    "INVALID_PARAMS",
                    format!("Unknown MCP --profile '{profile}' (expected full|compact)."),
                )
                .to_json_envelope(),
                cli.pretty,
                cli.human,
                &cli.lang,
            );
            return EXIT_FAILED;
        };
        let profile = match SchemaProfile::parse(schema_profile) {
            Ok(p) => p,
            Err(m) => {
                emit_output(
                    "mcp",
                    &CoreError::coded("INVALID_PARAMS", m).to_json_envelope(),
                    cli.pretty,
                    cli.human,
                    &cli.lang,
                );
                return EXIT_FAILED;
            }
        };
        let mut client = new_client(&cli, &rt_dir);
        let session = match client.start_resident_session().await {
            Ok(session) => session,
            Err(err) => return finish_result("mcp", Err(err), &cli),
        };
        let client = Arc::new(client);
        let filter: Option<Vec<String>> = tools.as_ref().map(|s| {
            s.split(',')
                .map(|p| p.trim().to_string())
                .filter(|p| !p.is_empty())
                .collect()
        });
        let mcp_strict_override = has_strict_local_override(&cli)
            || client.policy().strict_block
            || client.policy().dry_run
            || client.policy().lock_package.is_some()
            || client.policy().approval_mode != ApprovalPolicyMode::ConfirmFlag;
        let daemon_ep = if cli.mock || cli.no_daemon || mcp_strict_override {
            None
        } else {
            Some(default_ipc_endpoint(Some(&rt_dir)))
        };
        let srv = Arc::new(
            McpServer::new(
                Arc::clone(&client),
                tool_prefix.clone(),
                filter.as_deref(),
                profile,
            )
            .with_tool_profile(tool_profile)
            .with_optional_daemon_endpoint(daemon_ep),
        );
        let http = http.then_some((host.as_str(), port, enable_oauth));
        return match srv.serve_until_shutdown(session, http).await {
            Ok(()) => EXIT_OK,
            Err(err) => {
                emit_output(
                    "mcp",
                    &err.to_json_envelope(),
                    cli.pretty,
                    cli.human,
                    &cli.lang,
                );
                err.exit_code()
            }
        };
    }

    // Handle `repl` directly
    if matches!(cli.command, Commands::Repl) {
        let client = build_client(&cli, &rt_dir);
        let res = repl::run_repl(Arc::clone(&client), cli.serial.clone(), sess_key.clone()).await;
        client.sleep_session().await;
        return match res {
            Ok(()) => EXIT_OK,
            Err(err) => {
                emit_output(
                    "repl",
                    &err.to_json_envelope(),
                    cli.pretty,
                    cli.human,
                    &cli.lang,
                );
                err.exit_code()
            }
        };
    }

    // Handle `bench --markdown` cleanly so Markdown prints directly without JSON wrapping.
    if let Commands::Bench {
        ref suite,
        ref category,
        iterations,
        max_p95_ms,
        baseline_p95_ms,
        max_regression_pct,
        ref junit_out,
        markdown: true,
    } = cli.command
    {
        let client = build_client(&cli, &rt_dir);
        return match run_bench_command(
            &client,
            cli.serial.as_deref(),
            sess_key.as_deref(),
            suite,
            category.as_deref(),
            iterations,
            max_p95_ms,
            baseline_p95_ms,
            max_regression_pct,
            junit_out.as_deref(),
            true,
        )
        .await
        {
            Ok((val, Some(md))) => {
                print!("{md}");
                if val.get("ok").and_then(Value::as_bool) == Some(false) {
                    EXIT_FAILED
                } else {
                    EXIT_OK
                }
            }
            Ok((val, None)) => finish_result("bench", Ok(val), &cli),
            Err(err) => finish_result("bench", Err(err), &cli),
        };
    }

    // Automatic CLI -> running daemon IPC routing for ALL device/stateful commands
    // (unless --no-daemon, --mock, --direct-adb, or stricter per-invocation policy overrides like
    // --dry-run / --lock-package / --strict-block are explicitly passed).
    let has_strict_local_override = has_strict_local_override(&cli);
    if !cli.no_daemon && !cli.mock && !has_strict_local_override {
        let ep = default_ipc_endpoint(Some(&rt_dir));
        if let Some(rpc_prep) = cli_to_daemon_rpc(&cli, sess_key.as_deref()) {
            // Always enforce local read-only policy BEFORE forwarding to a control-enabled daemon!
            if let Err(err) = enforce_cli_local_control(&cli) {
                return finish_result(cmd_name, Err(err), &cli);
            }
            if daemon_is_alive(&ep).await {
                let res = match rpc_prep {
                    Ok((method, mut params)) => {
                        if matches!(
                            method,
                            "act" | "push" | "visual_ground" | "vision_dag" | "fill_secret"
                        ) {
                            if let Some(obj) = params.as_object_mut() {
                                if let Some(ref tok) = cli.approval_token {
                                    fill_absent(obj, "approval_token", Value::String(tok.clone()));
                                }
                                if let Some(raw_rcpt) = cli.approval_receipt.as_deref() {
                                    match parse_cli_approval_receipt(Some(raw_rcpt)) {
                                        Ok(Some(rcpt)) => {
                                            if let Ok(v) = serde_json::to_value(rcpt) {
                                                fill_absent(obj, "approval_receipt", v);
                                            }
                                        }
                                        Ok(None) => {}
                                        Err(err) => return finish_result(cmd_name, Err(err), &cli),
                                    }
                                }
                            }
                        }
                        let mut out = call_ipc(&ep, method, params).await;
                        if let (
                            Commands::Vdisplay {
                                op,
                                package,
                                control_epoch,
                                ..
                            },
                            Ok(created),
                        ) = (&cli.command, &out)
                        {
                            // The daemon `vdisplay` RPC does not launch packages, so follow up
                            // with a `launch_app` onto the new display (P2-CL-01).
                            if let Some((pkg, new_display)) =
                                vdisplay_launch_target(op, package.as_deref(), created)
                            {
                                vdisplay_launch_settle().await;
                                let mut act = vdisplay_launch_action(
                                    pkg,
                                    new_display,
                                    cli.serial.clone(),
                                    sess_key.as_deref(),
                                );
                                act.control_epoch = *control_epoch;
                                if act.approval_token.is_none() {
                                    act.approval_token = cli.approval_token.clone();
                                }
                                if act.approval_receipt.is_none() {
                                    match parse_cli_approval_receipt(
                                        cli.approval_receipt.as_deref(),
                                    ) {
                                        Ok(rcpt) => act.approval_receipt = rcpt,
                                        Err(err) => {
                                            return finish_result(cmd_name, Err(err), &cli);
                                        }
                                    }
                                }
                                let launch = match serde_json::to_value(act) {
                                    Ok(p) => call_ipc(&ep, "act", p).await,
                                    Err(e) => Err(e.into()),
                                };
                                let launch_failed = match &launch {
                                    Ok(v) => v.get("ok").and_then(Value::as_bool) == Some(false),
                                    Err(_) => true,
                                };
                                let mut attached = attach_vdisplay_launch(created.clone(), launch);
                                if launch_failed {
                                    let cleanup_params = json!({
                                        "action": "destroy",
                                        "display_id": new_display,
                                        "serial": cli.serial,
                                        "session_key": sess_key.as_deref(),
                                        "control_epoch": *control_epoch,
                                    });
                                    let cleaned =
                                        call_ipc(&ep, "vdisplay", cleanup_params).await.is_ok();
                                    if let Some(obj) = attached.as_object_mut() {
                                        obj.insert("cleaned_up".into(), Value::Bool(cleaned));
                                    }
                                }
                                out = Ok(attached);
                            }
                        }
                        if method == "capabilities" && !cli.allow_control {
                            if let Ok(Value::Object(ref mut obj)) = out {
                                obj.insert("control_enabled".into(), Value::Bool(false));
                                obj.insert("read_only".into(), Value::Bool(true));
                            }
                        }
                        out
                    }
                    Err(err) => Err(err),
                };
                return finish_result(cmd_name, res, &cli);
            }
        }
    }

    // Past this point the command runs in this process, and a capture would die with it. Checked
    // on every path that did not reach a daemon, including the explicit bypasses above.
    if matches!(
        &cli.command,
        Commands::Record { action, .. } | Commands::Logcat { action, .. }
            if action.trim().eq_ignore_ascii_case("start")
    ) {
        let err = enforce_cli_local_control(&cli).err().unwrap_or_else(|| {
            CoreError::with_hint(
                "DAEMON_REQUIRED",
                "`record/logcat start` requires a resident daemon process so capture stays alive between CLI invocations.",
                "Run `agent-android daemon start` first and drop anything that bypasses it (--no-daemon, --mock, --dry-run, --direct-adb, --strict-block, --lock-package, --approval-mode, or their environment variables), or use the MCP server / AndroidClient API.",
            )
        });
        return finish_result(cmd_name, Err(err), &cli);
    }

    let client = build_client(&cli, &rt_dir);
    let res = dispatch_command(Arc::clone(&client), &cli, sess_key.as_deref()).await;
    client.sleep_session().await;
    finish_result(cmd_name, res, &cli)
}

/// P0-CL-02: gate for `agent-android resume`. Requires BOTH stdin and stdout to be a local
/// terminal AND an interactive confirmation read from the controlling terminal, so a piped /
/// agent-driven invocation can never lift a human `pause`.
fn authorize_operator_resume(
    stdin_tty: bool,
    stdout_tty: bool,
    confirm: impl FnOnce() -> std::io::Result<bool>,
) -> CoreResult<()> {
    if !(stdin_tty && stdout_tty) {
        return Err(CoreError::policy(
            "OPERATOR_ONLY",
            "`resume` requires an interactive local terminal (stdin and stdout must be TTYs); it cannot be piped, scripted, or run over MCP/IPC.",
        ));
    }
    match confirm() {
        Ok(true) => Ok(()),
        Ok(false) => Err(CoreError::policy(
            "OPERATOR_ONLY",
            "Resume was not confirmed by the human operator; AI control stays paused.",
        )),
        Err(err) => Err(CoreError::policy(
            "OPERATOR_ONLY",
            format!("Could not read operator confirmation from the terminal: {err}"),
        )),
    }
}

/// `true` when a typed confirmation line is an explicit yes.
fn is_resume_confirmation(line: &str) -> bool {
    matches!(
        line.trim().to_ascii_lowercase().as_str(),
        "y" | "yes" | "resume"
    )
}

/// Prompt on `/dev/tty` (falling back to stdin on non-Unix platforms) for resume confirmation.
fn confirm_resume_on_tty() -> std::io::Result<bool> {
    use std::io::{BufRead, Write};
    const PROMPT: &str = "Resume AI control of this Android device? Type 'yes' to confirm [y/N]: ";
    #[cfg(unix)]
    {
        let mut tty = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open("/dev/tty")?;
        tty.write_all(PROMPT.as_bytes())?;
        tty.flush()?;
        let mut line = String::new();
        std::io::BufReader::new(tty.try_clone()?).read_line(&mut line)?;
        Ok(is_resume_confirmation(&line))
    }
    #[cfg(not(unix))]
    {
        let mut out = std::io::stderr();
        out.write_all(PROMPT.as_bytes())?;
        out.flush()?;
        let mut line = String::new();
        std::io::stdin().lock().read_line(&mut line)?;
        Ok(is_resume_confirmation(&line))
    }
}

/// P2-CL-01: `(package, display_id)` to auto-launch after a successful `vdisplay create --package`.
fn vdisplay_launch_target<'a>(
    op: &str,
    package: Option<&'a str>,
    created: &Value,
) -> Option<(&'a str, u32)> {
    if !op.trim().eq_ignore_ascii_case("create") {
        return None;
    }
    let pkg = package.map(str::trim).filter(|p| !p.is_empty())?;
    let id = ["display_id", "displayId", "id"]
        .iter()
        .find_map(|k| created.get(*k).and_then(Value::as_u64))?;
    u32::try_from(id).ok().map(|id| (pkg, id))
}

/// `vdisplay create` counts toward the action rate limiter; wait past the minimum interval so
/// the follow-up `launch_app` is not rejected with `RATE_LIMITED`.
async fn vdisplay_launch_settle() {
    tokio::time::sleep(std::time::Duration::from_millis(120)).await;
}

fn vdisplay_launch_action(
    package: &str,
    display_id: u32,
    serial: Option<String>,
    session_key: Option<&str>,
) -> AndroidAction {
    AndroidAction {
        action: "launch_app".into(),
        serial,
        package: Some(package.to_string()),
        display_id: Some(display_id),
        session_key: session_key.map(ToString::to_string),
        ..Default::default()
    }
}

/// Merge the follow-up `launch_app` result into the `vdisplay create` payload. A failed launch
/// keeps the created `display_id` visible but flips `ok` so the exit code is non-zero.
fn attach_vdisplay_launch(mut created: Value, launch: CoreResult<Value>) -> Value {
    let (launch_val, failed) = match launch {
        Ok(v) => {
            let failed = v.get("ok").and_then(Value::as_bool) == Some(false);
            (v, failed)
        }
        Err(err) => (err.to_json_envelope(), true),
    };
    if let Some(obj) = created.as_object_mut() {
        if failed {
            obj.insert("ok".into(), Value::Bool(false));
            if let Some(code) = launch_val.get("error").cloned() {
                obj.insert("error".into(), code);
            }
            if let Some(outcome) = launch_val.get("outcome").cloned() {
                obj.insert("outcome".into(), outcome);
            }
        }
        obj.insert("launch".into(), launch_val);
    }
    created
}

fn enforce_cli_local_control(cli: &Cli) -> CoreResult<()> {
    if cli.allow_control {
        return Ok(());
    }
    let denied = match &cli.command {
        Commands::Push { .. }
        | Commands::Act { .. }
        | Commands::Tap { .. }
        | Commands::Swipe { .. }
        | Commands::Scroll { .. }
        | Commands::Pinch { .. }
        | Commands::Type { .. }
        | Commands::Fill { .. }
        | Commands::FillSecret { .. }
        | Commands::Key { .. }
        | Commands::Button { .. }
        | Commands::Home { .. }
        | Commands::Back { .. }
        | Commands::Rotate { .. }
        | Commands::Launch { .. }
        | Commands::Terminate { .. }
        | Commands::DisplayPower { .. }
        | Commands::Batch { .. }
        | Commands::PairWifi { .. } => true,
        Commands::Connect { action, .. } => matches!(
            action.trim().to_ascii_lowercase().as_str(),
            "connect"
                | "connect-mdns"
                | "connect_mdns"
                | "disconnect"
                | "remove"
                | "enable-tcpip"
                | "enable_tcpip"
                | "switch-usb"
                | "switch_usb"
                | "pair"
        ),
        Commands::Vdisplay { op, .. } => {
            !matches!(op.trim().to_ascii_lowercase().as_str(), "capture" | "list")
        }
        Commands::Dnd { action, .. } => {
            let act = action.trim().to_ascii_lowercase();
            !act.is_empty() && act != "status"
        }
        Commands::Lock {
            operation,
            auto_acquire,
            end_keep_awake,
            ..
        } => {
            let op = operation.trim().to_ascii_lowercase();
            matches!(op.as_str(), "acquire" | "renew" | "preempt")
                || (op == "release" && *end_keep_awake)
                || (matches!(op.as_str(), "wait" | "watch") && *auto_acquire)
        }
        Commands::WaitReady { auto_acquire, .. } => *auto_acquire,
        Commands::GroundVisual { execute, .. } => *execute,
        Commands::VisionDag { execute, .. } => *execute,
        Commands::Otg { action, .. } => {
            matches!(
                action.trim().to_ascii_lowercase().as_str(),
                "start_accessory" | "key" | "mouse" | "abs_touch" | "tap"
            )
        }
        // The daemon that keeps the log capture may have control the caller does not.
        Commands::Logcat { action, .. } if action.trim().eq_ignore_ascii_case("start") => true,
        // P0-CL-01: `record start` captures the screen; `stop` / `status` stay read-only.
        Commands::Record { action, .. } if action.trim().eq_ignore_ascii_case("start") => true,
        Commands::Mux { command } => match command {
            commands::mux_cli::MuxCommand::Lease { action, .. } => matches!(
                action.trim().to_ascii_lowercase().as_str(),
                "acquire" | "release" | "renew"
            ),
            commands::mux_cli::MuxCommand::Breaker { action, .. } => {
                action.trim().eq_ignore_ascii_case("reset")
            }
            _ => false,
        },
        _ => false,
    };
    if denied {
        return Err(CoreError::policy(
            "CONTROL_DISABLED",
            "Mutating device control requires --allow-control or AGENT_ANDROID_ALLOW_CONTROL=1.",
        ));
    }
    Ok(())
}

fn has_strict_local_override(cli: &Cli) -> bool {
    cli.dry_run
        || cli.lock_package.is_some()
        || cli.strict_block
        || cli.direct_adb
        || cli.approval_mode.is_some()
}

/// Set `key` unless the request already says something there; a request serialized from a struct
/// carries `null` for what it does not have.
fn fill_absent(obj: &mut serde_json::Map<String, Value>, key: &str, value: Value) {
    let slot = obj.entry(key.to_string()).or_insert(Value::Null);
    if slot.is_null() {
        *slot = value;
    }
}

fn parse_cli_approval_receipt(
    raw: Option<&str>,
) -> CoreResult<Option<agent_android_core::approval::ApprovalReceipt>> {
    let Some(s) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    let json_text = if let Some(path) = s.strip_prefix('@') {
        std::fs::read_to_string(path).map_err(|err| {
            CoreError::coded(
                "INVALID_PARAMS",
                format!("Failed to read --approval-receipt file '{path}': {err}"),
            )
        })?
    } else {
        s.to_string()
    };
    serde_json::from_str::<agent_android_core::approval::ApprovalReceipt>(&json_text)
        .map(Some)
        .map_err(|err| {
            CoreError::coded(
                "INVALID_PARAMS",
                format!("Invalid --approval-receipt JSON: {err}"),
            )
        })
}

async fn run_cli_act(
    client: &AndroidClient,
    cli: &Cli,
    mut act: AndroidAction,
) -> CoreResult<Value> {
    if act.approval_token.is_none() {
        act.approval_token = cli.approval_token.clone();
    }
    if act.approval_receipt.is_none() {
        act.approval_receipt = parse_cli_approval_receipt(cli.approval_receipt.as_deref())?;
    }
    client.act(&act).await
}

fn parse_touch_plan_json(raw: Option<&str>) -> CoreResult<Option<TouchPlan>> {
    let Some(s) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    serde_json::from_str::<TouchPlan>(s)
        .map(Some)
        .map_err(|err| {
            CoreError::coded(
                "INVALID_PARAMS",
                format!("Invalid --touch-plan JSON: {err}"),
            )
        })
}

fn parse_match_order(raw: Option<&str>) -> CoreResult<MatchOrder> {
    let Some(s) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(MatchOrder::Score);
    };
    match s.to_ascii_lowercase().as_str() {
        "score" => Ok(MatchOrder::Score),
        "horizontal" => Ok(MatchOrder::Horizontal),
        "vertical" => Ok(MatchOrder::Vertical),
        "area" => Ok(MatchOrder::Area),
        other => Err(CoreError::coded(
            "INVALID_PARAMS",
            format!("Unsupported --order-by '{other}' (expected score|horizontal|vertical|area)."),
        )),
    }
}

fn cli_to_daemon_rpc(
    cli: &Cli,
    session_key: Option<&str>,
) -> Option<CoreResult<(&'static str, Value)>> {
    let sk = session_key.map(ToString::to_string);
    match &cli.command {
        Commands::Health { .. }
        | Commands::Ilux { .. }
        | Commands::Mux { .. }
        | Commands::Screen { .. }
        | Commands::ActionGuard { .. }
        | Commands::Purchase { .. } => None,
        Commands::Doctor { device } => Some(Ok((
            "doctor",
            json!({ "device_checks": device, "serial": cli.serial }),
        ))),
        Commands::Capabilities => Some(Ok(("capabilities", json!({})))),
        Commands::Devices { mdns } => Some(Ok(("devices", json!({ "include_mdns": mdns })))),
        Commands::Status => Some(Ok((
            "status",
            json!({ "serial": cli.serial, "session_key": sk }),
        ))),
        Commands::Apps {
            query,
            include_system,
        } => Some(Ok((
            "apps",
            json!({ "serial": cli.serial, "query": query, "include_system": include_system }),
        ))),
        Commands::Icons => Some(Ok(("icons", json!({ "serial": cli.serial })))),
        Commands::Observe(a) | Commands::Snapshot(a) => {
            let region = match a.region.as_deref() {
                Some(r) => match parse_region(r) {
                    Ok(reg) => Some(reg),
                    Err(e) => return Some(Err(e)),
                },
                None => None,
            };
            let opts = ObserveOptions {
                serial: cli.serial.clone(),
                output_path: a.output.clone(),
                elements_mode: Some(a.elements.clone()),
                ocr_lang: Some(a.ocr_lang.clone()),
                max_dim: a.max_dim,
                region,
                grid: a.grid,
                grid_step: Some(a.grid_step),
                som: a.som,
                wait_stable: a.wait_stable,
                stable_timeout: Some(a.stable_timeout),
                stable_settle: Some(a.stable_settle),
                include_diff: !a.no_diff,
                include_image: false,
                include_base64: a.base64,
                prefer_png: a.png,
                privacy_redact: if a.privacy_redact { Some(true) } else { None },
                privacy_pseudonymize: a.privacy_pseudonymize,
                display_id: a.display_id,
                wireframe: a.wireframe,
                video_codec: a.video_codec.clone(),
                decoder_preference: a.decoder.clone(),
                camera_facing: a.camera_facing.clone(),
                camera_id: a.camera_id.clone(),
                include_thumbnail: a.include_thumbnail,
                ..Default::default()
            };
            Some(
                serde_json::to_value(opts)
                    .map(|v| ("observe", v))
                    .map_err(Into::into),
            )
        }
        Commands::Screenshot {
            output_pos,
            output,
            fast,
            budget_ms,
            max_dim,
        } => {
            let out_path = output.clone().or_else(|| output_pos.clone());
            if *fast {
                Some(Ok((
                    "screenshot_fast",
                    json!({
                        "max_dim": max_dim,
                        "budget_ms": budget_ms,
                        "output_path": out_path,
                        "serial": cli.serial,
                    }),
                )))
            } else {
                let opts = ObserveOptions {
                    serial: cli.serial.clone(),
                    output_path: out_path,
                    elements_mode: Some("none".into()),
                    ..Default::default()
                };
                Some(
                    serde_json::to_value(opts)
                        .map(|v| ("observe", v))
                        .map_err(Into::into),
                )
            }
        }
        Commands::Cameras => Some(Ok(("list_cameras", json!({ "serial": cli.serial })))),
        Commands::Read {
            app_only,
            interactive,
            include_empty,
            raw,
            max_elements,
            display_id,
        } => Some(Ok((
            "read",
            json!({
                "serial": cli.serial,
                "app_only": app_only,
                "interactive_only": interactive,
                "include_empty": include_empty,
                "raw": raw,
                "max_elements": max_elements,
                "display_id": display_id,
            }),
        ))),
        Commands::Ax {
            interactive,
            max_elements,
            display_id,
        } => Some(Ok((
            "ax",
            json!({
                "serial": cli.serial,
                "app_only": false,
                "interactive_only": interactive,
                "include_empty": false,
                "raw": false,
                "max_elements": max_elements,
                "display_id": display_id,
            }),
        ))),
        Commands::Find {
            selector,
            include_empty,
            limit,
            unique,
            display_id,
        } => Some(Ok((
            "find",
            json!({
                "selector": selector,
                "serial": cli.serial,
                "include_empty": include_empty,
                "limit": limit,
                "unique": unique,
                "display_id": display_id,
            }),
        ))),
        Commands::FindVisual {
            template,
            template_paths,
            color,
            method,
            tolerance,
            min_score,
            max_matches,
            multi,
            green_mask,
            scale_ref_width,
            homography,
            order_by,
            result_index,
            display_id,
        } => Some(Ok((
            "find_visual",
            json!({
                "serial": cli.serial,
                "template_path": template,
                "template_paths": template_paths,
                "color_rgb": color,
                "method": method,
                "tolerance": tolerance,
                "min_score": min_score,
                "max_matches": max_matches,
                "multi": multi,
                "green_mask": green_mask,
                "scale_ref_width": scale_ref_width,
                "homography": homography,
                "order_by": order_by,
                "result_index": result_index,
                "display_id": display_id,
            }),
        ))),
        Commands::DisplayPower {
            state,
            display_id,
            control_epoch,
        } => Some(display_power_rpc(
            state,
            *display_id,
            cli.serial.clone(),
            sk,
            *control_epoch,
        )),
        Commands::Qa { .. } => Some(Ok(("qa", json!({ "serial": cli.serial })))),
        Commands::Setup {
            component,
            download,
            build_prototypes,
        } => Some(Ok((
            "setup",
            json!({
                "component": component,
                "allow_download": download,
                "build_prototypes": build_prototypes,
            }),
        ))),
        Commands::Eval { spec, display_id } => {
            let mut parsed: TaskEvalSpec = match serde_json::from_str(spec) {
                Ok(s) => s,
                Err(e) => {
                    return Some(Err(CoreError::coded(
                        "INVALID_PARAMS",
                        format!("Invalid --spec JSON: {e}"),
                    )));
                }
            };
            if parsed.display_id.is_none() {
                parsed.display_id = *display_id;
            }
            Some(Ok((
                "eval_task",
                json!({
                    "serial": cli.serial,
                    "spec": parsed,
                }),
            )))
        }
        Commands::Pull {
            remote_path,
            local_path,
            overwrite,
        } => Some(Ok((
            "pull",
            json!({
                "remote_path": remote_path,
                "local_path": local_path.display().to_string(),
                "serial": cli.serial,
                "overwrite": overwrite,
            }),
        ))),
        Commands::Push {
            local_path,
            remote_path,
            control_epoch,
        } => Some(Ok((
            "push",
            json!({
                "local_path": local_path,
                "remote_path": remote_path,
                "serial": cli.serial,
                "control_epoch": control_epoch,
                "session_key": sk,
            }),
        ))),
        Commands::Act {
            action,
            x,
            y,
            x2,
            y2,
            coord_space,
            element_ref,
            selector,
            label,
            text,
            direction,
            key,
            button,
            package,
            uri,
            observation_id,
            request_id,
            scale,
            steps,
            display_id,
            value,
            percent,
            dx,
            dy,
            wheel,
            pan,
            buttons,
            touch_plan,
            confirm_risky,
            call_guard,
            banner_guard,
            observe_after,
            som,
            control_epoch,
        } => {
            let parsed_touch_plan = match parse_touch_plan_json(touch_plan.as_deref()) {
                Ok(tp) => tp,
                Err(err) => return Some(Err(err)),
            };
            let act = AndroidAction {
                action: action.clone(),
                serial: cli.serial.clone(),
                x: *x,
                y: *y,
                x2: *x2,
                y2: *y2,
                coord_space: Some(coord_space.clone()),
                element_ref: element_ref.clone(),
                selector: selector.clone().map(Value::String),
                label: label.clone(),
                text: text.clone(),
                direction: direction.clone(),
                key: key.clone(),
                button: button.clone(),
                package: package.clone(),
                uri: uri.clone(),
                observation_id: observation_id.clone(),
                request_id: request_id.clone(),
                scale: *scale,
                steps: *steps,
                display_id: *display_id,
                value: *value,
                percent: *percent,
                touch_plan: parsed_touch_plan,
                dx: *dx,
                dy: *dy,
                wheel: *wheel,
                pan: *pan,
                buttons: *buttons,
                confirm_risky: *confirm_risky,
                call_guard: *call_guard,
                banner_guard: *banner_guard,
                observe_after: *observe_after,
                som: *som,
                control_epoch: *control_epoch,
                session_key: sk,
                ..Default::default()
            };
            Some(
                serde_json::to_value(act)
                    .map(|v| ("act", v))
                    .map_err(Into::into),
            )
        }
        Commands::Tap {
            targets,
            coord_space,
            long,
            double,
            display_id,
            observation_id,
            request_id,
            confirm_risky,
            call_guard,
            banner_guard,
            observe_after,
            som,
            control_epoch,
        } => {
            let mut act = AndroidAction {
                action: if *double {
                    "double_tap".into()
                } else if *long {
                    "long_press".into()
                } else {
                    "tap".into()
                },
                serial: cli.serial.clone(),
                coord_space: Some(coord_space.clone()),
                display_id: *display_id,
                observation_id: observation_id.clone(),
                request_id: request_id.clone(),
                confirm_risky: *confirm_risky,
                call_guard: *call_guard,
                banner_guard: *banner_guard,
                observe_after: *observe_after,
                som: *som,
                control_epoch: *control_epoch,
                session_key: sk,
                ..Default::default()
            };
            if targets.len() == 2 {
                if let (Ok(x), Ok(y)) = (targets[0].parse::<f64>(), targets[1].parse::<f64>()) {
                    act.x = Some(x);
                    act.y = Some(y);
                } else {
                    act.selector = Some(Value::String(targets.join(" ")));
                }
            } else if targets[0].starts_with("@e") {
                act.element_ref = Some(targets[0].clone());
            } else {
                act.selector = Some(Value::String(targets.join(" ")));
            }
            Some(
                serde_json::to_value(act)
                    .map(|v| ("act", v))
                    .map_err(Into::into),
            )
        }
        Commands::Swipe {
            swipe_args,
            coord_space,
            duration,
            display_id,
            observe_after,
            control_epoch,
            confirm_risky,
        } => {
            let mut act = AndroidAction {
                action: "swipe".into(),
                serial: cli.serial.clone(),
                coord_space: Some(coord_space.clone()),
                duration: Some(*duration),
                display_id: *display_id,
                observe_after: *observe_after,
                control_epoch: *control_epoch,
                confirm_risky: *confirm_risky,
                session_key: sk,
                ..Default::default()
            };
            if swipe_args.len() == 4 {
                act.x = swipe_args[0].parse().ok();
                act.y = swipe_args[1].parse().ok();
                act.x2 = swipe_args[2].parse().ok();
                act.y2 = swipe_args[3].parse().ok();
            } else {
                act.direction = Some(swipe_args[0].clone());
            }
            Some(
                serde_json::to_value(act)
                    .map(|v| ("act", v))
                    .map_err(Into::into),
            )
        }
        Commands::Scroll {
            direction,
            until,
            max,
            display_id,
            observe_after,
            control_epoch,
            confirm_risky,
        } => {
            let act = AndroidAction {
                action: "scroll".into(),
                serial: cli.serial.clone(),
                direction: Some(direction.clone()),
                until: until.clone().map(Value::String),
                max_steps: Some(*max),
                display_id: *display_id,
                observe_after: *observe_after,
                control_epoch: *control_epoch,
                confirm_risky: *confirm_risky,
                session_key: sk,
                ..Default::default()
            };
            Some(
                serde_json::to_value(act)
                    .map(|v| ("act", v))
                    .map_err(Into::into),
            )
        }
        Commands::Pinch {
            scale,
            x,
            y,
            coord_space,
            duration,
            steps,
            display_id,
            observe_after,
            control_epoch,
        } => {
            let act = AndroidAction {
                action: "pinch".into(),
                serial: cli.serial.clone(),
                x: *x,
                y: *y,
                coord_space: Some(coord_space.clone()),
                scale: Some(*scale),
                duration: Some(*duration),
                steps: Some(*steps),
                display_id: *display_id,
                observe_after: *observe_after,
                control_epoch: *control_epoch,
                session_key: sk,
                ..Default::default()
            };
            Some(
                serde_json::to_value(act)
                    .map(|v| ("act", v))
                    .map_err(Into::into),
            )
        }
        Commands::Vdisplay {
            op,
            display_id,
            width,
            height,
            dpi,
            package,
            control_epoch,
        } => Some(Ok((
            "vdisplay",
            json!({
                "action": op,
                "display_id": display_id,
                "width": width,
                "height": height,
                "dpi": dpi,
                "package": package,
                "serial": cli.serial,
                "control_epoch": control_epoch,
                "session_key": sk,
            }),
        ))),
        Commands::Type {
            text,
            type_method,
            clear,
            submit,
            verify,
            observe_after,
            control_epoch,
            confirm_risky,
        } => {
            let act = AndroidAction {
                action: "type_text".into(),
                serial: cli.serial.clone(),
                text: Some(text.clone()),
                type_method: Some(type_method.clone()),
                clear: *clear,
                submit: *submit,
                verify: *verify,
                observe_after: *observe_after,
                control_epoch: *control_epoch,
                confirm_risky: *confirm_risky,
                session_key: sk,
                ..Default::default()
            };
            Some(
                serde_json::to_value(act)
                    .map(|v| ("act", v))
                    .map_err(Into::into),
            )
        }
        Commands::Fill {
            target,
            text,
            type_method,
            clear,
            submit,
            verify,
            confirm_risky,
            observe_after,
            control_epoch,
        } => {
            let mut act = AndroidAction {
                action: "fill".into(),
                serial: cli.serial.clone(),
                text: Some(text.clone()),
                type_method: Some(type_method.clone()),
                clear: *clear,
                submit: *submit,
                verify: *verify,
                confirm_risky: *confirm_risky,
                observe_after: *observe_after,
                control_epoch: *control_epoch,
                session_key: sk,
                ..Default::default()
            };
            if target.starts_with("@e") {
                act.element_ref = Some(target.clone());
            } else {
                act.selector = Some(Value::String(target.clone()));
            }
            Some(
                serde_json::to_value(act)
                    .map(|v| ("act", v))
                    .map_err(Into::into),
            )
        }
        Commands::FillSecret {
            alias,
            provider,
            allowed_package,
            allow_any_non_sensitive,
            target_ref,
            selector,
            x,
            y,
            clear,
            submit,
            observation_id,
            control_epoch,
            confirm_risky,
        } => {
            let req = FillSecretRequest {
                alias: alias.clone(),
                provider: provider.clone(),
                allowed_packages: allowed_package.clone(),
                allow_any_non_sensitive: *allow_any_non_sensitive,
                target_ref: target_ref.clone(),
                selector: selector.clone(),
                x: *x,
                y: *y,
                clear: *clear,
                submit: *submit,
                observation_id: observation_id.clone(),
                serial: cli.serial.clone(),
                session_key: sk,
                control_epoch: *control_epoch,
                confirm_risky: *confirm_risky,
                approval_receipt: None,
            };
            Some(
                serde_json::to_value(req)
                    .map(|v| ("fill_secret", v))
                    .map_err(Into::into),
            )
        }
        Commands::Key {
            key,
            count,
            hold,
            display_id,
            observe_after,
            control_epoch,
            confirm_risky,
        } => {
            let act = AndroidAction {
                action: "press_key".into(),
                serial: cli.serial.clone(),
                key: Some(key.clone()),
                count: Some(*count),
                hold: Some(*hold),
                display_id: *display_id,
                observe_after: *observe_after,
                control_epoch: *control_epoch,
                confirm_risky: *confirm_risky,
                session_key: sk,
                ..Default::default()
            };
            Some(
                serde_json::to_value(act)
                    .map(|v| ("act", v))
                    .map_err(Into::into),
            )
        }
        Commands::Button {
            button,
            hold,
            display_id,
            control_epoch,
        } => {
            let act = AndroidAction {
                action: "press_button".into(),
                serial: cli.serial.clone(),
                button: Some(button.clone()),
                hold: Some(*hold),
                display_id: *display_id,
                control_epoch: *control_epoch,
                session_key: sk,
                ..Default::default()
            };
            Some(
                serde_json::to_value(act)
                    .map(|v| ("act", v))
                    .map_err(Into::into),
            )
        }
        Commands::Home { control_epoch } => Some(Ok((
            "act",
            json!({
                "action": "home",
                "serial": cli.serial,
                "control_epoch": control_epoch,
                "session_key": sk,
            }),
        ))),
        Commands::Back { control_epoch } => Some(Ok((
            "act",
            json!({
                "action": "back",
                "serial": cli.serial,
                "control_epoch": control_epoch,
                "session_key": sk,
            }),
        ))),
        Commands::Rotate {
            direction,
            control_epoch,
        } => Some(Ok((
            "act",
            json!({
                "action": "rotate",
                "serial": cli.serial,
                "direction": direction,
                "control_epoch": control_epoch,
                "session_key": sk,
            }),
        ))),
        Commands::Launch {
            package,
            uri,
            component,
            kill_existing,
            clear_task,
            display_id,
            confirm_risky,
            observe_after,
            control_epoch,
        } => {
            let act = AndroidAction {
                action: "launch_app".into(),
                serial: cli.serial.clone(),
                package: package.clone(),
                uri: uri.clone(),
                component: component.clone(),
                kill_existing: *kill_existing,
                clear_task: *clear_task,
                display_id: *display_id,
                confirm_risky: *confirm_risky,
                observe_after: *observe_after,
                control_epoch: *control_epoch,
                session_key: sk,
                ..Default::default()
            };
            Some(
                serde_json::to_value(act)
                    .map(|v| ("act", v))
                    .map_err(Into::into),
            )
        }
        Commands::Terminate {
            package,
            confirm_risky,
            control_epoch,
        } => Some(Ok((
            "act",
            json!({
                "action": "terminate_app",
                "serial": cli.serial,
                "package": package,
                "confirm_risky": confirm_risky,
                "control_epoch": control_epoch,
                "session_key": sk,
            }),
        ))),
        Commands::Batch {
            file,
            steps,
            args,
            continue_on_error,
            observe_after,
            som,
            control_epoch,
        } => {
            let raw = if let Some(p) = file {
                match std::fs::read_to_string(p) {
                    Ok(s) => s,
                    Err(e) => return Some(Err(e.into())),
                }
            } else if let Some(s) = steps {
                s.clone()
            } else {
                return Some(Err(CoreError::coded(
                    "INVALID_PARAMS",
                    "batch requires --file <path> or --steps <json>.",
                )));
            };
            let parsed_steps: Vec<Value> = match serde_json::from_str(&raw) {
                Ok(v) => v,
                Err(e) => return Some(Err(e.into())),
            };
            let parsed_args: Option<Value> = match args {
                Some(a) => match serde_json::from_str::<Value>(a) {
                    Ok(v) => Some(v),
                    Err(e) => return Some(Err(e.into())),
                },
                None => None,
            };
            Some(Ok((
                "batch",
                json!({
                    "steps": parsed_steps,
                    "args": parsed_args,
                    "stop_on_error": !continue_on_error,
                    "observe_after": observe_after,
                    "som": som,
                    "serial": cli.serial,
                    "control_epoch": control_epoch,
                    "session_key": sk,
                }),
            )))
        }
        Commands::Wait {
            text,
            gone_text,
            selector,
            screen_changed,
            since_observation_id,
            condition,
            display_id,
            timeout,
            interval,
            package,
            id,
            stable_ms,
        } => {
            let parsed_condition = match condition {
                Some(raw) => match serde_json::from_str::<Postcondition>(raw) {
                    Ok(c) => Some(c),
                    Err(e) => {
                        return Some(Err(CoreError::coded(
                            "INVALID_PARAMS",
                            format!("Invalid wait --condition AST: {e}"),
                        )));
                    }
                },
                None => None,
            };
            Some(Ok((
                "wait",
                json!({
                    "serial": cli.serial,
                    "text": text,
                    "gone_text": gone_text,
                    "selector": selector,
                    "screen_changed": screen_changed,
                    "since_observation_id": since_observation_id,
                    "condition": parsed_condition,
                    "display_id": display_id,
                    "timeout": timeout,
                    "interval": interval,
                    "package": package,
                    "id": id,
                    "stable_ms": stable_ms,
                }),
            )))
        }
        Commands::WaitFor {
            text,
            gone_text,
            selector,
            id,
            package,
            screen_changed,
            stable_ms,
            timeout,
            interval,
            display_id,
        } => Some(Ok((
            "wait",
            json!({
                "serial": cli.serial,
                "text": text,
                "gone_text": gone_text,
                "selector": selector,
                "id": id,
                "package": package,
                "screen_changed": screen_changed,
                "stable_ms": stable_ms,
                "timeout": timeout,
                "interval": interval,
                "display_id": display_id,
            }),
        ))),
        Commands::WaitAuth {
            until_unlocked,
            timeout,
            interval,
            settle,
            expect_text,
            expect_selector,
        } => Some(Ok((
            "wait_auth",
            json!({
                "serial": cli.serial,
                "until_unlocked": until_unlocked,
                "timeout": timeout,
                "interval": interval,
                "settle": settle,
                "expect_text": expect_text,
                "expect_selector": expect_selector,
            }),
        ))),
        Commands::WaitReady {
            gone_package,
            auto_acquire,
            owner,
            reason,
            ttl,
            timeout,
            interval,
            control_epoch,
        } => Some(Ok((
            "wait_ready",
            json!({
                "serial": cli.serial,
                "session_key": sk,
                "owner": owner,
                "reason": reason,
                "ttl": ttl,
                "gone_package": gone_package,
                "auto_acquire": auto_acquire,
                "timeout": timeout,
                "interval": interval,
                "control_epoch": control_epoch,
            }),
        ))),
        Commands::Pause { reason } => Some(Ok(("pause", json!({ "reason": reason })))),
        // P0-CL-02: the daemon rejects IPC `resume`, `estop_clear`, and `quarantine_clear`
        // (`OPERATOR_ONLY`); clearing is always handled locally after TTY confirmation.
        Commands::Resume => None,
        Commands::Estop { clear: true, .. } => None,
        Commands::Estop { status: true, .. } => Some(Ok(("estop_status", json!({})))),
        Commands::Estop {
            reason,
            status: false,
            clear: false,
        } => Some(Ok((
            "estop_trigger",
            json!({
                "reason": reason,
                "triggered_by": "cli",
                "serial": cli.serial,
            }),
        ))),
        Commands::Quarantine { action } => {
            if matches!(action.trim().to_ascii_lowercase().as_str(), "status" | "") {
                Some(Ok(("quarantine_status", json!({ "serial": cli.serial }))))
            } else {
                None
            }
        }
        // P1-1: `say` pushes directly to local `SteeringQueue` (daemon RPC blocks `steering_push` as OPERATOR_ONLY).
        Commands::Say { .. } => None,
        // Local operator-only approval card decision & receipt issuance (never over daemon/MCP).
        Commands::Approvals { .. } => None,
        Commands::Lock {
            operation,
            owner,
            reason,
            ttl,
            auto_acquire,
            end_keep_awake,
            timeout,
        } => Some(Ok((
            "control_lock",
            json!({
                "operation": operation,
                "session_key": sk,
                "owner": owner,
                "reason": reason,
                "ttl": ttl,
                "auto_acquire": auto_acquire,
                "end_keep_awake": end_keep_awake,
                "timeout": timeout,
            }),
        ))),
        Commands::PairWifi {
            host_port,
            pairing_code,
            control_epoch,
        } => Some(Ok((
            "connect",
            json!({
                "action": "pair",
                "target": host_port,
                "pairing_code": pairing_code,
                "session_key": sk,
                "control_epoch": control_epoch,
            }),
        ))),
        Commands::Connect {
            action,
            target,
            control_epoch,
        } => Some(Ok((
            "connect",
            json!({
                "action": action,
                "target": target,
                "session_key": sk,
                "control_epoch": control_epoch,
            }),
        ))),
        Commands::Dnd {
            action,
            control_epoch,
        } => Some(Ok((
            "dnd",
            json!({
                "action": action,
                "serial": cli.serial,
                "control_epoch": control_epoch,
                "session_key": sk,
            }),
        ))),
        Commands::Logcat {
            action,
            pid,
            tag,
            level,
            grep,
            after,
            max,
            tail,
            output,
        } => Some(Ok((
            "logcat",
            json!({
                "action": action,
                "serial": cli.serial,
                "pid": pid,
                "tags": tag,
                "level": level,
                "grep": grep,
                "after": after,
                "max": max,
                "tail": tail,
                "output_path": output,
            }),
        ))),
        Commands::Record {
            action,
            output,
            max_seconds,
            control_epoch,
        } => Some(Ok((
            "record",
            json!({
                "action": action,
                "serial": cli.serial,
                "output_path": output,
                "max_seconds": max_seconds,
                "control_epoch": control_epoch,
                "session_key": sk,
            }),
        ))),
        Commands::Diagnose {
            device,
            output,
            html,
            html_out,
            timeline,
            timeline_out,
            otel_out,
        } => Some(Ok((
            "diagnose",
            json!({
                "include_device": device,
                "output_path": output,
                "html_output_path": diagnose_html_path(cli, *html, html_out.as_deref()),
                "timeline_output_path": diagnose_timeline_path(cli, *timeline, timeline_out.as_deref()),
                "otel_output_path": otel_out,
                "serial": cli.serial,
            }),
        ))),
        Commands::AssertVisual { prompt, allow_vlm } => Some(Ok((
            "visual_assert",
            json!({
                "prompt": prompt,
                "allow_vlm": allow_vlm,
                "serial": cli.serial,
                "session_key": sk,
            }),
        ))),
        Commands::QueryVisual { prompt, allow_vlm } => Some(Ok((
            "visual_query",
            json!({
                "prompt": prompt,
                "allow_vlm": allow_vlm,
                "serial": cli.serial,
                "session_key": sk,
            }),
        ))),
        Commands::GroundVisual {
            goal,
            allow_vlm,
            execute,
            confirm_risky,
            control_epoch,
        } => Some(Ok((
            "visual_ground",
            json!({
                "goal": goal,
                "allow_vlm": allow_vlm,
                "execute": execute,
                "confirm_risky": confirm_risky,
                "control_epoch": control_epoch,
                "serial": cli.serial,
                "session_key": sk,
            }),
        ))),
        Commands::Audio {
            duration_ms,
            transcribe,
            source,
        } => Some(Ok((
            "audio_listen",
            json!({
                "duration_ms": duration_ms,
                "transcribe": transcribe,
                "source": source,
                "serial": cli.serial,
                "session_key": sk,
            }),
        ))),
        Commands::Otg {
            action,
            text,
            dx,
            dy,
            buttons,
            x,
            y,
            control_epoch,
            confirm_risky,
        } => Some(Ok((
            "otg",
            json!({
                "action": action,
                "text": text,
                "dx": dx,
                "dy": dy,
                "buttons": buttons,
                "x": x,
                "y": y,
                "serial": cli.serial,
                "session_key": sk,
                "control_epoch": control_epoch,
                "confirm_risky": confirm_risky,
            }),
        ))),
        Commands::VisionDag {
            file,
            entry,
            max_steps,
            execute,
            confirm_risky,
            control_epoch,
        } => match std::fs::read_to_string(file) {
            Ok(dag_json) => Some(Ok((
                "vision_dag",
                json!({
                    "dag_json": dag_json,
                    "entry_node": entry,
                    "max_steps": max_steps,
                    "execute": execute,
                    "confirm_risky": confirm_risky,
                    "control_epoch": control_epoch,
                    "serial": cli.serial,
                    "session_key": sk,
                }),
            ))),
            Err(err) => Some(Err(CoreError::coded(
                "INVALID_PARAMS",
                format!("Failed to read VisionDAG file {}: {err}", file.display()),
            ))),
        },
        Commands::Bench { .. }
        | Commands::Flow { .. }
        | Commands::Fleet { .. }
        | Commands::Repl
        | Commands::Script { .. }
        | Commands::Schema { .. }
        | Commands::Daemon { .. }
        | Commands::Mcp { .. }
        | Commands::AddMcp { .. }
        | Commands::ServeMirror { .. } => None,
    }
}

/// JSON "ready" envelope printed by `serve-mirror` once the loopback listener is bound.
fn mirror_ready_envelope(host: String, port: u16, url: String) -> Value {
    json!({
        "ok": true,
        "outcome": "done",
        "url": url,
        "host": host,
        "port": port,
        "privacy_curtain": true,
        "takeover_endpoint": "/api/takeover",
        "resume_over_http": false,
    })
}

/// `add-mcp <client>`: add / update / remove the `agent-android` MCP server entry.
#[allow(clippy::too_many_arguments)]
fn run_add_mcp(
    client: &str,
    config_path: Option<PathBuf>,
    project_dir: Option<PathBuf>,
    binary_path: Option<String>,
    allow_control: bool,
    profile: &str,
    dry_run: bool,
    remove: bool,
) -> CoreResult<Value> {
    let invalid = |err: anyhow::Error| CoreError::coded("INVALID_PARAMS", format!("{err:#}"));
    let mut opts = add_mcp::AddMcpOptions::new(add_mcp::McpClient::parse(client).map_err(invalid)?);
    opts.config_path = config_path;
    opts.project_dir = project_dir;
    opts.binary_path = binary_path;
    opts.allow_control = allow_control;
    opts.profile = Some(profile.to_string());
    opts.dry_run = dry_run;
    opts.remove = remove;
    let result = add_mcp::add_mcp(&opts)
        .map_err(|err| CoreError::coded("ADD_MCP_FAILED", format!("{err:#}")))?;
    let mut value = serde_json::to_value(result)?;
    if let Some(obj) = value.as_object_mut() {
        obj.insert("outcome".into(), Value::String("done".into()));
    }
    Ok(value)
}

/// HTML report destination for `diagnose --html` / `--html-out <PATH>` (`None` = no HTML report).
fn diagnose_html_path(cli: &Cli, html: bool, html_out: Option<&str>) -> Option<String> {
    if let Some(path) = html_out.map(str::trim).filter(|p| !p.is_empty()) {
        return Some(path.to_string());
    }
    if !html {
        return None;
    }
    let rt = resolve_runtime_dir(cli.runtime_dir.as_deref());
    Some(
        rt.join(format!(
            "diagnose_{}.html",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_secs())
        ))
        .display()
        .to_string(),
    )
}

/// Interactive timeline HTML destination for `diagnose --timeline` / `--timeline-out <PATH>`.
fn diagnose_timeline_path(cli: &Cli, timeline: bool, timeline_out: Option<&str>) -> Option<String> {
    if let Some(path) = timeline_out.map(str::trim).filter(|p| !p.is_empty()) {
        return Some(path.to_string());
    }
    if !timeline {
        return None;
    }
    let rt = resolve_runtime_dir(cli.runtime_dir.as_deref());
    Some(
        rt.join(format!(
            "timeline_{}.html",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_secs())
        ))
        .display()
        .to_string(),
    )
}

/// Daemon RPC for `display-power` (kept out-of-line to bound `cli_to_daemon_rpc`'s stack frame).
#[inline(never)]
fn display_power_rpc(
    state: &str,
    display_id: Option<u32>,
    serial: Option<String>,
    session_key: Option<String>,
    control_epoch: Option<u64>,
) -> CoreResult<(&'static str, Value)> {
    let act = display_power_action(state, display_id, serial, session_key, control_epoch)?;
    Ok(("act", serde_json::to_value(act)?))
}

/// Build the `display_power` action for `display-power on|off [--display-id N]`.
fn display_power_action(
    state: &str,
    display_id: Option<u32>,
    serial: Option<String>,
    session_key: Option<String>,
    control_epoch: Option<u64>,
) -> CoreResult<AndroidAction> {
    let power_on = match state.trim().to_ascii_lowercase().as_str() {
        "on" => true,
        "off" => false,
        other => {
            return Err(CoreError::coded(
                "INVALID_PARAMS",
                format!("Unsupported display-power state '{other}' (expected on|off)."),
            ));
        }
    };
    Ok(AndroidAction {
        action: "display_power".into(),
        serial,
        power_on: Some(power_on),
        display_id,
        control_epoch,
        session_key,
        ..Default::default()
    })
}

fn build_client(cli: &Cli, rt_dir: &Path) -> Arc<AndroidClient> {
    Arc::new(new_client(cli, rt_dir))
}

fn new_client(cli: &Cli, rt_dir: &Path) -> AndroidClient {
    let client = if cli.mock {
        AndroidClient::mock(
            cli.allow_control,
            cli.strict_block,
            cli.dry_run,
            cli.lock_package.clone(),
            Some(rt_dir),
        )
    } else {
        AndroidClient::adb_with_options(
            cli.serial.clone(),
            cli.allow_control,
            cli.strict_block,
            cli.dry_run,
            cli.lock_package.clone(),
            Some(rt_dir),
            cli.direct_adb,
        )
    };
    if let Some(ref raw_mode) = cli.approval_mode {
        client.with_approval_mode(agent_android_core::ApprovalPolicyMode::from_env_value(
            Some(raw_mode.as_str()),
        ))
    } else {
        client
    }
}

fn is_policy_error_code(code: &str) -> bool {
    code.starts_with("APPROVAL_")
        || code.starts_with("SECRET_")
        || matches!(
            code,
            "CONTROL_DISABLED"
                | "PAUSED_BY_HUMAN"
                | "BLOCKED_SENSITIVE_APP"
                | "IRREVERSIBLE_ACTION_BLOCKED"
                | "OUT_OF_SCOPE_APP"
                | "BLOCKED_URI_SCHEME"
                | "OPERATOR_ONLY"
                | "RATE_LIMITED"
                | "SESSION_TAINTED"
                | "EPOCH_MISMATCH"
                | "INPUT_QUARANTINED"
                | "ESTOP_ACTIVE"
                | "FLAG_SECURE_BLOCKED"
                | "AGENT_SELF_APPROVAL_BLOCKED"
                | "UNSAFE_OUTPUT_PATH"
                | "PATH_CONFINEMENT"
                | "BLOCKED_APP_LAUNCHER_TAP"
                | "HIDDEN_KEYPAD_BLOCKED"
                | "SECURE_WINDOW_ACTIVE"
                | "DUPLICATE_REQUEST_ID"
                | "UNSAFE_HTTP_BIND"
        )
}

fn finish_result(cmd_name: &str, res: CoreResult<Value>, cli: &Cli) -> i32 {
    match res {
        Ok(payload) => {
            emit_output(cmd_name, &payload, cli.pretty, cli.human, &cli.lang);
            if payload.get("ok").and_then(Value::as_bool) == Some(false) {
                if payload.get("outcome").and_then(Value::as_str) == Some("unknown") {
                    return EXIT_UNKNOWN;
                }
                if payload.get("is_policy").and_then(Value::as_bool) == Some(true) {
                    return EXIT_POLICY;
                }
                match payload.get("error").and_then(Value::as_str) {
                    Some("WAIT_TIMEOUT") | Some("LOCK_WAIT_TIMEOUT") => EXIT_WAIT_TIMEOUT,
                    Some(code) if is_policy_error_code(code) => EXIT_POLICY,
                    _ => EXIT_FAILED,
                }
            } else {
                EXIT_OK
            }
        }
        Err(err) => {
            emit_output(
                cmd_name,
                &err.to_json_envelope(),
                cli.pretty,
                cli.human,
                &cli.lang,
            );
            err.exit_code()
        }
    }
}

async fn dispatch_command(
    client: Arc<AndroidClient>,
    cli: &Cli,
    session_key: Option<&str>,
) -> CoreResult<Value> {
    let serial = cli.serial.as_deref();
    match &cli.command {
        Commands::Doctor { device } => client.doctor(*device, serial).await,
        Commands::Capabilities => Ok(client.capabilities().await),
        Commands::Devices { mdns } => client.devices(*mdns).await,
        Commands::Status => client.status(serial, session_key).await,
        Commands::Apps {
            query,
            include_system,
        } => client.apps(serial, query.as_deref(), *include_system).await,
        Commands::Icons => client.icons(serial).await,
        Commands::Observe(a) | Commands::Snapshot(a) => {
            let region = match a.region.as_deref() {
                Some(r) => Some(parse_region(r)?),
                None => None,
            };
            let (obs, _) = client
                .observe(&ObserveOptions {
                    serial: cli.serial.clone(),
                    output_path: a.output.clone(),
                    elements_mode: Some(a.elements.clone()),
                    ocr_lang: Some(a.ocr_lang.clone()),
                    max_dim: a.max_dim,
                    region,
                    grid: a.grid,
                    grid_step: Some(a.grid_step),
                    som: a.som,
                    wait_stable: a.wait_stable,
                    stable_timeout: Some(a.stable_timeout),
                    stable_settle: Some(a.stable_settle),
                    include_diff: !a.no_diff,
                    include_image: false,
                    include_base64: a.base64,
                    prefer_png: a.png,
                    privacy_redact: if a.privacy_redact { Some(true) } else { None },
                    privacy_pseudonymize: a.privacy_pseudonymize,
                    display_id: a.display_id,
                    wireframe: a.wireframe,
                    video_codec: a.video_codec.clone(),
                    decoder_preference: a.decoder.clone(),
                    camera_facing: a.camera_facing.clone(),
                    camera_id: a.camera_id.clone(),
                    include_thumbnail: a.include_thumbnail,
                    ..Default::default()
                })
                .await?;
            Ok(obs)
        }
        Commands::Screenshot {
            output_pos,
            output,
            fast,
            budget_ms,
            max_dim,
        } => {
            let out_path = output.as_deref().or(output_pos.as_deref());
            if *fast {
                client
                    .screenshot_fast(*max_dim, *budget_ms, out_path, serial)
                    .await
            } else {
                let (obs, _) = client
                    .observe(&ObserveOptions {
                        serial: cli.serial.clone(),
                        output_path: out_path.map(ToString::to_string),
                        elements_mode: Some("none".into()),
                        ..Default::default()
                    })
                    .await?;
                Ok(obs)
            }
        }
        Commands::Cameras => client.list_cameras(serial).await,
        Commands::Read {
            app_only,
            interactive,
            include_empty,
            raw,
            max_elements,
            display_id,
        } => {
            client
                .read(
                    serial,
                    *app_only,
                    *interactive,
                    *include_empty,
                    *raw,
                    *max_elements,
                    *display_id,
                )
                .await
        }
        Commands::Ax {
            interactive,
            max_elements,
            display_id,
        } => {
            client
                .read(
                    serial,
                    false,
                    *interactive,
                    false,
                    false,
                    *max_elements,
                    *display_id,
                )
                .await
        }
        Commands::Find {
            selector,
            include_empty,
            limit,
            unique,
            display_id,
        } => {
            client
                .find(
                    &Value::String(selector.clone()),
                    serial,
                    *include_empty,
                    *limit,
                    *unique,
                    *display_id,
                )
                .await
        }
        Commands::FindVisual {
            template,
            template_paths,
            color,
            method,
            tolerance,
            min_score,
            max_matches,
            multi,
            green_mask,
            scale_ref_width,
            homography,
            order_by,
            result_index,
            display_id,
        } => {
            let opts = FindVisualOptions {
                serial: serial.map(ToString::to_string),
                template_path: template.clone(),
                template_paths: template_paths.clone(),
                color_rgb: color.clone(),
                tolerance: Some(*tolerance),
                min_score: Some(*min_score),
                max_matches: Some(*max_matches),
                display_id: *display_id,
                restrict_template_to_runtime: false,
                method: method.clone(),
                multi: *multi,
                green_mask: *green_mask,
                scale_ref_width: *scale_ref_width,
                homography: *homography,
                order_by: parse_match_order(order_by.as_deref())?,
                result_index: *result_index,
            };
            client.find_visual_with_options(&opts).await
        }
        Commands::DisplayPower {
            state,
            display_id,
            control_epoch,
        } => {
            let act = display_power_action(
                state,
                *display_id,
                cli.serial.clone(),
                session_key.map(ToString::to_string),
                *control_epoch,
            )?;
            run_cli_act(&client, cli, act).await
        }
        Commands::Qa { .. } => client.run_qa_read_only(serial).await,
        Commands::Setup {
            component,
            download,
            build_prototypes,
        } => {
            client
                .setup_component_with_options(component, *download, *build_prototypes)
                .await
        }
        Commands::Eval { spec, display_id } => {
            let mut parsed: TaskEvalSpec = serde_json::from_str(spec).map_err(|e| {
                CoreError::coded("INVALID_PARAMS", format!("Invalid --spec JSON: {e}"))
            })?;
            if parsed.display_id.is_none() {
                parsed.display_id = *display_id;
            }
            client.eval_task(&parsed, serial).await
        }
        Commands::Pull {
            remote_path,
            local_path,
            overwrite,
        } => {
            client
                .pull(remote_path, local_path, serial, *overwrite)
                .await
        }
        Commands::Push {
            local_path,
            remote_path,
            control_epoch,
        } => {
            run_cli_act(
                &client,
                cli,
                AndroidAction {
                    action: "push_file".into(),
                    serial: cli.serial.clone(),
                    local_path: Some(local_path.clone()),
                    remote_path: Some(remote_path.clone()),
                    control_epoch: *control_epoch,
                    session_key: session_key.map(ToString::to_string),
                    ..Default::default()
                },
            )
            .await
        }
        Commands::Act {
            action,
            x,
            y,
            x2,
            y2,
            coord_space,
            element_ref,
            selector,
            label,
            text,
            direction,
            key,
            button,
            package,
            uri,
            observation_id,
            request_id,
            scale,
            steps,
            display_id,
            value,
            percent,
            dx,
            dy,
            wheel,
            pan,
            buttons,
            touch_plan,
            confirm_risky,
            call_guard,
            banner_guard,
            observe_after,
            som,
            control_epoch,
        } => {
            let parsed_touch_plan = parse_touch_plan_json(touch_plan.as_deref())?;
            run_cli_act(
                &client,
                cli,
                AndroidAction {
                    action: action.clone(),
                    serial: cli.serial.clone(),
                    x: *x,
                    y: *y,
                    x2: *x2,
                    y2: *y2,
                    coord_space: Some(coord_space.clone()),
                    element_ref: element_ref.clone(),
                    selector: selector.clone().map(Value::String),
                    label: label.clone(),
                    text: text.clone(),
                    direction: direction.clone(),
                    key: key.clone(),
                    button: button.clone(),
                    package: package.clone(),
                    uri: uri.clone(),
                    observation_id: observation_id.clone(),
                    request_id: request_id.clone(),
                    scale: *scale,
                    steps: *steps,
                    display_id: *display_id,
                    value: *value,
                    percent: *percent,
                    touch_plan: parsed_touch_plan,
                    dx: *dx,
                    dy: *dy,
                    wheel: *wheel,
                    pan: *pan,
                    buttons: *buttons,
                    confirm_risky: *confirm_risky,
                    call_guard: *call_guard,
                    banner_guard: *banner_guard,
                    observe_after: *observe_after,
                    som: *som,
                    control_epoch: *control_epoch,
                    session_key: session_key.map(ToString::to_string),
                    ..Default::default()
                },
            )
            .await
        }
        Commands::Tap {
            targets,
            coord_space,
            long,
            double,
            display_id,
            observation_id,
            request_id,
            confirm_risky,
            call_guard,
            banner_guard,
            observe_after,
            som,
            control_epoch,
        } => {
            let mut act = AndroidAction {
                action: if *double {
                    "double_tap".into()
                } else if *long {
                    "long_press".into()
                } else {
                    "tap".into()
                },
                serial: cli.serial.clone(),
                coord_space: Some(coord_space.clone()),
                display_id: *display_id,
                observation_id: observation_id.clone(),
                request_id: request_id.clone(),
                confirm_risky: *confirm_risky,
                call_guard: *call_guard,
                banner_guard: *banner_guard,
                observe_after: *observe_after,
                som: *som,
                control_epoch: *control_epoch,
                session_key: session_key.map(ToString::to_string),
                ..Default::default()
            };
            if targets.len() == 2 {
                if let (Ok(x), Ok(y)) = (targets[0].parse::<f64>(), targets[1].parse::<f64>()) {
                    act.x = Some(x);
                    act.y = Some(y);
                } else {
                    act.selector = Some(Value::String(targets.join(" ")));
                }
            } else if targets[0].starts_with("@e") {
                act.element_ref = Some(targets[0].clone());
            } else {
                act.selector = Some(Value::String(targets.join(" ")));
            }
            run_cli_act(&client, cli, act).await
        }
        Commands::Swipe {
            swipe_args,
            coord_space,
            duration,
            display_id,
            observe_after,
            control_epoch,
            confirm_risky,
        } => {
            let mut act = AndroidAction {
                action: "swipe".into(),
                serial: cli.serial.clone(),
                coord_space: Some(coord_space.clone()),
                duration: Some(*duration),
                display_id: *display_id,
                observe_after: *observe_after,
                control_epoch: *control_epoch,
                confirm_risky: *confirm_risky,
                session_key: session_key.map(ToString::to_string),
                ..Default::default()
            };
            if swipe_args.len() == 4 {
                act.x = swipe_args[0].parse().ok();
                act.y = swipe_args[1].parse().ok();
                act.x2 = swipe_args[2].parse().ok();
                act.y2 = swipe_args[3].parse().ok();
            } else {
                act.direction = Some(swipe_args[0].clone());
            }
            run_cli_act(&client, cli, act).await
        }
        Commands::Scroll {
            direction,
            until,
            max,
            display_id,
            observe_after,
            control_epoch,
            confirm_risky,
        } => {
            run_cli_act(
                &client,
                cli,
                AndroidAction {
                    action: "scroll".into(),
                    serial: cli.serial.clone(),
                    direction: Some(direction.clone()),
                    until: until.clone().map(Value::String),
                    max_steps: Some(*max),
                    display_id: *display_id,
                    observe_after: *observe_after,
                    control_epoch: *control_epoch,
                    confirm_risky: *confirm_risky,
                    session_key: session_key.map(ToString::to_string),
                    ..Default::default()
                },
            )
            .await
        }
        Commands::Pinch {
            scale,
            x,
            y,
            coord_space,
            duration,
            steps,
            display_id,
            observe_after,
            control_epoch,
        } => {
            run_cli_act(
                &client,
                cli,
                AndroidAction {
                    action: "pinch".into(),
                    serial: cli.serial.clone(),
                    x: *x,
                    y: *y,
                    coord_space: Some(coord_space.clone()),
                    scale: Some(*scale),
                    duration: Some(*duration),
                    steps: Some(*steps),
                    display_id: *display_id,
                    observe_after: *observe_after,
                    control_epoch: *control_epoch,
                    session_key: session_key.map(ToString::to_string),
                    ..Default::default()
                },
            )
            .await
        }
        Commands::Vdisplay {
            op,
            display_id,
            width,
            height,
            dpi,
            package,
            control_epoch,
        } => {
            let res = client
                .vdisplay_with_options(
                    op,
                    *display_id,
                    *width,
                    *height,
                    *dpi,
                    serial,
                    session_key,
                    *control_epoch,
                )
                .await?;
            match vdisplay_launch_target(op, package.as_deref(), &res) {
                Some((pkg, new_display)) => {
                    vdisplay_launch_settle().await;
                    let mut launch_act =
                        vdisplay_launch_action(pkg, new_display, cli.serial.clone(), session_key);
                    launch_act.control_epoch = *control_epoch;
                    let launch = run_cli_act(&client, cli, launch_act).await;
                    let launch_failed = match &launch {
                        Ok(v) => v.get("ok").and_then(Value::as_bool) == Some(false),
                        Err(_) => true,
                    };
                    let mut attached = attach_vdisplay_launch(res, launch);
                    if launch_failed {
                        let cleaned = client
                            .vdisplay_with_options(
                                "destroy",
                                Some(new_display),
                                0,
                                0,
                                0,
                                serial,
                                session_key,
                                *control_epoch,
                            )
                            .await
                            .is_ok();
                        if let Some(obj) = attached.as_object_mut() {
                            obj.insert("cleaned_up".into(), Value::Bool(cleaned));
                        }
                    }
                    Ok(attached)
                }
                None => Ok(res),
            }
        }
        Commands::Type {
            text,
            type_method,
            clear,
            submit,
            verify,
            observe_after,
            control_epoch,
            confirm_risky,
        } => {
            run_cli_act(
                &client,
                cli,
                AndroidAction {
                    action: "type_text".into(),
                    serial: cli.serial.clone(),
                    text: Some(text.clone()),
                    type_method: Some(type_method.clone()),
                    clear: *clear,
                    submit: *submit,
                    verify: *verify,
                    observe_after: *observe_after,
                    control_epoch: *control_epoch,
                    confirm_risky: *confirm_risky,
                    session_key: session_key.map(ToString::to_string),
                    ..Default::default()
                },
            )
            .await
        }
        Commands::Fill {
            target,
            text,
            type_method,
            clear,
            submit,
            verify,
            confirm_risky,
            observe_after,
            control_epoch,
        } => {
            let mut act = AndroidAction {
                action: "fill".into(),
                serial: cli.serial.clone(),
                text: Some(text.clone()),
                type_method: Some(type_method.clone()),
                clear: *clear,
                submit: *submit,
                verify: *verify,
                confirm_risky: *confirm_risky,
                observe_after: *observe_after,
                control_epoch: *control_epoch,
                session_key: session_key.map(ToString::to_string),
                ..Default::default()
            };
            if target.starts_with("@e") {
                act.element_ref = Some(target.clone());
            } else {
                act.selector = Some(Value::String(target.clone()));
            }
            run_cli_act(&client, cli, act).await
        }
        Commands::FillSecret {
            alias,
            provider,
            allowed_package,
            allow_any_non_sensitive,
            target_ref,
            selector,
            x,
            y,
            clear,
            submit,
            observation_id,
            control_epoch,
            confirm_risky,
        } => {
            let req = FillSecretRequest {
                alias: alias.clone(),
                provider: provider.clone(),
                allowed_packages: allowed_package.clone(),
                allow_any_non_sensitive: *allow_any_non_sensitive,
                target_ref: target_ref.clone(),
                selector: selector.clone(),
                x: *x,
                y: *y,
                clear: *clear,
                submit: *submit,
                observation_id: observation_id.clone(),
                serial: cli.serial.clone(),
                session_key: session_key.map(ToString::to_string),
                control_epoch: *control_epoch,
                confirm_risky: *confirm_risky,
                approval_receipt: parse_cli_approval_receipt(cli.approval_receipt.as_deref())?,
            };
            client.fill_secret(req).await
        }
        Commands::Key {
            key,
            count,
            hold,
            display_id,
            observe_after,
            control_epoch,
            confirm_risky,
        } => {
            run_cli_act(
                &client,
                cli,
                AndroidAction {
                    action: "press_key".into(),
                    serial: cli.serial.clone(),
                    key: Some(key.clone()),
                    count: Some(*count),
                    hold: Some(*hold),
                    display_id: *display_id,
                    observe_after: *observe_after,
                    control_epoch: *control_epoch,
                    confirm_risky: *confirm_risky,
                    session_key: session_key.map(ToString::to_string),
                    ..Default::default()
                },
            )
            .await
        }
        Commands::Button {
            button,
            hold,
            display_id,
            control_epoch,
        } => {
            run_cli_act(
                &client,
                cli,
                AndroidAction {
                    action: "press_button".into(),
                    serial: cli.serial.clone(),
                    button: Some(button.clone()),
                    hold: Some(*hold),
                    display_id: *display_id,
                    control_epoch: *control_epoch,
                    session_key: session_key.map(ToString::to_string),
                    ..Default::default()
                },
            )
            .await
        }
        Commands::Home { control_epoch } => {
            run_cli_act(
                &client,
                cli,
                AndroidAction {
                    action: "home".into(),
                    serial: cli.serial.clone(),
                    control_epoch: *control_epoch,
                    session_key: session_key.map(ToString::to_string),
                    ..Default::default()
                },
            )
            .await
        }
        Commands::Back { control_epoch } => {
            run_cli_act(
                &client,
                cli,
                AndroidAction {
                    action: "back".into(),
                    serial: cli.serial.clone(),
                    control_epoch: *control_epoch,
                    session_key: session_key.map(ToString::to_string),
                    ..Default::default()
                },
            )
            .await
        }
        Commands::Rotate {
            direction,
            control_epoch,
        } => {
            run_cli_act(
                &client,
                cli,
                AndroidAction {
                    action: "rotate".into(),
                    serial: cli.serial.clone(),
                    direction: Some(direction.clone()),
                    control_epoch: *control_epoch,
                    session_key: session_key.map(ToString::to_string),
                    ..Default::default()
                },
            )
            .await
        }
        Commands::Launch {
            package,
            uri,
            component,
            kill_existing,
            clear_task,
            display_id,
            confirm_risky,
            observe_after,
            control_epoch,
        } => {
            run_cli_act(
                &client,
                cli,
                AndroidAction {
                    action: "launch_app".into(),
                    serial: cli.serial.clone(),
                    package: package.clone(),
                    uri: uri.clone(),
                    component: component.clone(),
                    kill_existing: *kill_existing,
                    clear_task: *clear_task,
                    display_id: *display_id,
                    confirm_risky: *confirm_risky,
                    observe_after: *observe_after,
                    control_epoch: *control_epoch,
                    session_key: session_key.map(ToString::to_string),
                    ..Default::default()
                },
            )
            .await
        }
        Commands::Terminate {
            package,
            confirm_risky,
            control_epoch,
        } => {
            run_cli_act(
                &client,
                cli,
                AndroidAction {
                    action: "terminate_app".into(),
                    serial: cli.serial.clone(),
                    package: Some(package.clone()),
                    confirm_risky: *confirm_risky,
                    control_epoch: *control_epoch,
                    session_key: session_key.map(ToString::to_string),
                    ..Default::default()
                },
            )
            .await
        }
        Commands::Batch {
            file,
            steps,
            args,
            continue_on_error,
            observe_after,
            som,
            control_epoch,
        } => {
            let raw = if let Some(p) = file {
                std::fs::read_to_string(p)?
            } else if let Some(s) = steps {
                s.clone()
            } else {
                return Err(CoreError::coded(
                    "INVALID_PARAMS",
                    "batch requires --file <path> or --steps <json>.",
                ));
            };
            let parsed_steps: Vec<Value> = serde_json::from_str(&raw)?;
            let parsed_args: Option<Map<String, Value>> = match args {
                Some(a) => Some(serde_json::from_str(a)?),
                None => None,
            };
            client
                .batch_with_options(
                    &parsed_steps,
                    parsed_args.as_ref(),
                    !*continue_on_error,
                    *observe_after,
                    *som,
                    serial,
                    session_key,
                    *control_epoch,
                )
                .await
        }
        Commands::Wait {
            text,
            gone_text,
            selector,
            screen_changed,
            since_observation_id,
            condition,
            display_id,
            timeout,
            interval,
            package,
            id,
            stable_ms,
        } => {
            let parsed_condition = match condition {
                Some(raw) => Some(serde_json::from_str::<Postcondition>(raw).map_err(|e| {
                    CoreError::coded(
                        "INVALID_PARAMS",
                        format!("Invalid wait --condition AST: {e}"),
                    )
                })?),
                None => None,
            };
            client
                .wait(&WaitOptions {
                    serial: cli.serial.clone(),
                    text: text.clone(),
                    gone_text: gone_text.clone(),
                    selector: selector.clone().map(Value::String),
                    screen_changed: Some(*screen_changed),
                    since_observation_id: since_observation_id.clone(),
                    condition: parsed_condition,
                    display_id: *display_id,
                    timeout: Some(*timeout),
                    interval: Some(*interval),
                    package: package.clone(),
                    id: id.clone(),
                    stable_ms: Some(*stable_ms),
                })
                .await
        }
        Commands::WaitFor {
            text,
            gone_text,
            selector,
            id,
            package,
            screen_changed,
            stable_ms,
            timeout,
            interval,
            display_id,
        } => {
            client
                .wait(&WaitOptions {
                    serial: cli.serial.clone(),
                    text: text.clone(),
                    gone_text: gone_text.clone(),
                    selector: selector.clone().map(Value::String),
                    screen_changed: Some(*screen_changed),
                    since_observation_id: None,
                    condition: None,
                    display_id: *display_id,
                    timeout: Some(*timeout),
                    interval: Some(*interval),
                    package: package.clone(),
                    id: id.clone(),
                    stable_ms: Some(*stable_ms),
                })
                .await
        }
        Commands::Health { .. }
        | Commands::Ilux { .. }
        | Commands::Mux { .. }
        | Commands::Screen { .. }
        | Commands::ActionGuard { .. }
        | Commands::Purchase { .. } => {
            // `health` and `ilux` are intercepted in `run_cli` before dispatch (they bypass
            // the daemon split). Keep dispatch total: a direct call gets an explicit error.
            Err(CoreError::coded(
                "INVALID_PARAMS",
                "`health`/`ilux` are handled before dispatch and cannot be routed to the daemon.",
            ))
        }
        Commands::WaitAuth {
            until_unlocked,
            timeout,
            interval,
            settle,
            expect_text,
            expect_selector,
        } => {
            client
                .wait_auth(&WaitAuthOptions {
                    serial: cli.serial.clone(),
                    until_unlocked: *until_unlocked,
                    timeout: Some(*timeout),
                    interval: Some(*interval),
                    settle: Some(*settle),
                    expect_text: expect_text.clone(),
                    expect_selector: expect_selector.clone().map(Value::String),
                })
                .await
        }
        Commands::WaitReady {
            gone_package,
            auto_acquire,
            owner,
            reason,
            ttl,
            timeout,
            interval,
            control_epoch,
        } => {
            client
                .wait_ready(&WaitReadyOptions {
                    serial: cli.serial.clone(),
                    session_key: session_key.map(ToString::to_string),
                    owner: owner.clone(),
                    reason: reason.clone(),
                    ttl: *ttl,
                    wait_lock: true,
                    wait_unlocked: true,
                    wait_unpaused: true,
                    avoid_sensitive_apps: true,
                    gone_package: gone_package.clone(),
                    gone_packages: Vec::new(),
                    auto_acquire: *auto_acquire,
                    control_epoch: *control_epoch,
                    timeout: Some(*timeout),
                    interval: Some(*interval),
                })
                .await
        }
        Commands::Pause { reason } => Ok(client.pause(reason.clone())),
        Commands::Resume => {
            // P0-CL-02: only a human at a real local terminal may resume AI control; clear
            // `pause.json` locally instead of sending a spoofable `operator_cli` flag over IPC.
            authorize_operator_resume(
                std::io::stdin().is_terminal(),
                std::io::stdout().is_terminal(),
                confirm_resume_on_tty,
            )?;
            client.resume_local()
        }
        Commands::Estop {
            reason,
            status,
            clear,
        } => {
            if *clear && *status {
                return Err(CoreError::coded(
                    "INVALID_PARAMS",
                    "estop cannot combine --clear and --status.",
                ));
            }
            if *clear {
                authorize_operator_resume(
                    std::io::stdin().is_terminal(),
                    std::io::stdout().is_terminal(),
                    confirm_resume_on_tty,
                )?;
                client.estop_clear_local()
            } else if *status {
                client.estop_status()
            } else {
                client.estop_trigger(reason.clone(), "cli", serial).await
            }
        }
        Commands::Quarantine { action } => match action.trim().to_ascii_lowercase().as_str() {
            "status" | "" => {
                client.identify_device(serial).await;
                client.quarantine_status(serial)
            }
            "clear" => {
                authorize_operator_resume(
                    std::io::stdin().is_terminal(),
                    std::io::stdout().is_terminal(),
                    confirm_resume_on_tty,
                )?;
                client.identify_device(serial).await;
                client.quarantine_clear_local(serial)
            }
            other => Err(CoreError::coded(
                "INVALID_PARAMS",
                format!("Unsupported quarantine action '{other}' (expected status|clear)."),
            )),
        },
        Commands::Say { text } => {
            let msg = SteeringQueue::new(client.runtime_dir().to_path_buf()).push(text, "cli")?;
            Ok(json!({
                "ok": true,
                "outcome": "done",
                "message": msg,
            }))
        }
        Commands::Approvals {
            action,
            card_id,
            package,
            epoch,
        } => {
            let broker = client.approval_broker();
            match action.trim().to_ascii_lowercase().as_str() {
                "list" | "" => {
                    let pending = broker.list_pending_for_operator();
                    Ok(json!({
                        "ok": true,
                        "outcome": "done",
                        "pending_count": pending.len(),
                        "cards": pending,
                    }))
                }
                "approve" | "deny" | "takeover" => {
                    let cid = card_id
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .ok_or_else(|| {
                            CoreError::coded(
                                "INVALID_PARAMS",
                                format!("`approvals {action}` requires a `<card_id>`."),
                            )
                        })?;
                    let kind = match action.trim().to_ascii_lowercase().as_str() {
                        "approve" => agent_android_core::approval::ApprovalDecisionKind::AllowOnce,
                        "takeover" => agent_android_core::approval::ApprovalDecisionKind::TakeOver,
                        _ => agent_android_core::approval::ApprovalDecisionKind::Deny,
                    };
                    let decided = broker.decide_as_operator(cid, kind, "cli-operator", None)?;
                    let receipt = if kind.is_allow() {
                        if let Some(pkg) =
                            package.as_deref().map(str::trim).filter(|p| !p.is_empty())
                        {
                            let epoch = match epoch {
                                Some(epoch) => *epoch,
                                None => client.current_control_epoch()?,
                            };
                            Some(broker.issue_receipt_for_card(cid, pkg, epoch)?)
                        } else {
                            None
                        }
                    } else {
                        None
                    };
                    if kind == agent_android_core::approval::ApprovalDecisionKind::TakeOver {
                        let _ = client.pause(Some(format!("approval takeover for {cid}")));
                    }
                    let mut out = json!({
                        "ok": true,
                        "outcome": "done",
                        "card": decided,
                    });
                    if let Some(r) = receipt {
                        out["receipt"] = serde_json::to_value(r)?;
                    }
                    Ok(out)
                }
                other => Err(CoreError::coded(
                    "INVALID_PARAMS",
                    format!(
                        "Unsupported approvals action '{other}' (expected list|approve|deny|takeover)."
                    ),
                )),
            }
        }
        Commands::Lock {
            operation,
            owner,
            reason,
            ttl,
            auto_acquire,
            end_keep_awake,
            timeout,
        } => {
            if operation.eq_ignore_ascii_case("wait") {
                let res = client
                    .wait_control_lock(&WaitLockOptions {
                        session_key: session_key.map(ToString::to_string),
                        owner: owner.clone(),
                        reason: reason.clone(),
                        ttl: *ttl,
                        auto_acquire: *auto_acquire,
                        timeout: Some(*timeout),
                        interval: Some(0.5),
                    })
                    .await?;
                Ok(serde_json::to_value(res)?)
            } else {
                let res = client
                    .control_lock_op(
                        operation,
                        session_key,
                        owner.as_deref(),
                        reason.as_deref(),
                        *ttl,
                        *end_keep_awake,
                    )
                    .await?;
                Ok(serde_json::to_value(res)?)
            }
        }
        Commands::Script {
            code,
            name,
            list,
            show,
            args,
            timeout,
        } => {
            if *list {
                return Ok(json!({ "ok": true, "scripts": list_scripts() }));
            }
            if let Some(s_name) = show {
                let s = find_script(s_name).ok_or_else(|| {
                    CoreError::coded("SCRIPT_NOT_FOUND", format!("Script '{s_name}' not found."))
                })?;
                return Ok(json!({ "ok": true, "script": s }));
            }
            let src = if let Some(c) = code {
                c.clone()
            } else if let Some(n) = name {
                find_script(n)
                    .ok_or_else(|| {
                        CoreError::coded("SCRIPT_NOT_FOUND", format!("Script '{n}' not found."))
                    })?
                    .source
            } else {
                return Err(CoreError::coded(
                    "INVALID_PARAMS",
                    "script requires --code <js>, --name <name>, --list, or --show <name>.",
                ));
            };
            let parsed_args: Map<String, Value> = match args {
                Some(a) => serde_json::from_str(a)?,
                None => Map::new(),
            };
            let res = run_script(
                client,
                src,
                ScriptRunOptions {
                    args: parsed_args,
                    serial: serial.map(ToString::to_string),
                    timeout_s: Some(*timeout),
                    memory_mb: Some(64),
                    session_key: session_key.map(ToString::to_string),
                    ..Default::default()
                },
            )
            .await?;
            Ok(serde_json::to_value(res)?)
        }
        Commands::PairWifi {
            host_port,
            pairing_code,
            control_epoch,
        } => {
            client
                .pair_wifi_with_options(host_port, pairing_code, session_key, *control_epoch)
                .await
        }
        Commands::Connect {
            action,
            target,
            control_epoch,
        } => {
            client
                .connect_op_with_options(action, target.as_deref(), session_key, *control_epoch)
                .await
        }
        Commands::Dnd {
            action,
            control_epoch,
        } => {
            client
                .dnd_with_epoch(action, serial, session_key, *control_epoch)
                .await
        }
        Commands::Logcat {
            action,
            pid,
            tag,
            level,
            grep,
            after,
            max,
            tail,
            output,
        } => {
            let filter = LogcatFilter {
                pid: *pid,
                tags: tag.clone(),
                level: level.clone(),
                grep: grep.clone(),
                after: *after,
                limit: *max,
                tail: *tail,
            };
            client
                .logcat(action, serial, &filter, output.as_deref(), false)
                .await
        }
        Commands::Record {
            action,
            output,
            max_seconds,
            control_epoch,
        } => {
            client
                .record_with_options(
                    action,
                    serial,
                    output.as_deref(),
                    *max_seconds,
                    false,
                    session_key,
                    *control_epoch,
                )
                .await
        }
        Commands::Diagnose {
            device,
            output,
            html,
            html_out,
            timeline,
            timeline_out,
            otel_out,
        } => {
            let html_path = diagnose_html_path(cli, *html, html_out.as_deref());
            let timeline_path = diagnose_timeline_path(cli, *timeline, timeline_out.as_deref());
            client
                .diagnose_full_with_exports(
                    *device,
                    serial,
                    output.as_deref(),
                    html_path.as_deref(),
                    timeline_path.as_deref(),
                    otel_out.as_deref(),
                    false,
                )
                .await
        }
        Commands::Bench {
            suite,
            category,
            iterations,
            max_p95_ms,
            baseline_p95_ms,
            max_regression_pct,
            junit_out,
            markdown,
        } => {
            let (val, _) = run_bench_command(
                &client,
                serial,
                session_key,
                suite,
                category.as_deref(),
                *iterations,
                *max_p95_ms,
                *baseline_p95_ms,
                *max_regression_pct,
                junit_out.as_deref(),
                *markdown,
            )
            .await?;
            Ok(val)
        }
        Commands::Flow { action } => match action {
            FlowCommands::Run {
                file,
                vars,
                junit_out,
                control_epoch,
                confirm_risky,
            } => {
                run_flow_command(
                    &client,
                    serial,
                    session_key,
                    file,
                    vars,
                    junit_out.as_deref(),
                    *control_epoch,
                    *confirm_risky,
                )
                .await
            }
        },
        Commands::AssertVisual { prompt, allow_vlm } => {
            client
                .visual_assert(prompt, *allow_vlm, serial, session_key)
                .await
        }
        Commands::QueryVisual { prompt, allow_vlm } => {
            client
                .visual_query(prompt, *allow_vlm, serial, session_key)
                .await
        }
        Commands::GroundVisual {
            goal,
            allow_vlm,
            execute,
            confirm_risky,
            control_epoch,
        } => {
            let approval_receipt = parse_cli_approval_receipt(cli.approval_receipt.as_deref())?;
            client
                .visual_ground_with_control(
                    goal,
                    *allow_vlm,
                    *execute,
                    serial,
                    session_key,
                    *confirm_risky,
                    *control_epoch,
                    approval_receipt,
                )
                .await
        }
        Commands::Audio {
            duration_ms,
            transcribe,
            source,
        } => {
            client
                .audio_listen_with_source(
                    *duration_ms,
                    *transcribe,
                    source.as_deref(),
                    serial,
                    session_key,
                )
                .await
        }
        Commands::Otg {
            action,
            text,
            dx,
            dy,
            buttons,
            x,
            y,
            control_epoch,
            confirm_risky,
        } => {
            let text_eff = text.clone().or_else(|| match (*x, *y) {
                (Some(xv), Some(yv)) => Some(format!("{xv},{yv}")),
                _ => None,
            });
            client
                .otg_op_with_options(
                    action,
                    text_eff.as_deref(),
                    *dx,
                    *dy,
                    *buttons,
                    serial,
                    session_key,
                    *control_epoch,
                    *confirm_risky,
                )
                .await
        }
        Commands::VisionDag {
            file,
            entry,
            max_steps,
            execute,
            confirm_risky,
            control_epoch,
        } => {
            let approval_receipt = parse_cli_approval_receipt(cli.approval_receipt.as_deref())?;
            let dag_json = std::fs::read_to_string(file).map_err(|err| {
                CoreError::coded(
                    "INVALID_PARAMS",
                    format!("Failed to read VisionDAG file {}: {err}", file.display()),
                )
            })?;
            client
                .run_vision_dag_with_control(
                    &dag_json,
                    entry.as_deref(),
                    *max_steps,
                    *execute,
                    serial,
                    session_key,
                    *confirm_risky,
                    *control_epoch,
                    approval_receipt,
                )
                .await
        }
        Commands::Fleet {
            action,
            serials,
            all_devices,
            max_concurrency,
            fail_fast,
            file,
            vars,
            junit_out,
            control_epoch,
        } => {
            commands::fleet_cli::run_fleet_command(
                &client,
                session_key,
                action,
                serials,
                *all_devices,
                *max_concurrency,
                *fail_fast,
                file.as_deref(),
                vars,
                junit_out.as_deref(),
                *control_epoch,
            )
            .await
        }
        // These commands are intercepted in `run_cli` before dispatch. Keep dispatch
        // total: a direct call gets an explicit error instead of a panic.
        Commands::Repl
        | Commands::Schema { .. }
        | Commands::Daemon { .. }
        | Commands::Mcp { .. }
        | Commands::AddMcp { .. }
        | Commands::ServeMirror { .. } => Err(CoreError::coded(
            "INVALID_PARAMS",
            "this command is handled before daemon dispatch and cannot be routed here.",
        )),
    }
}

fn parse_bench_category(raw: &str) -> CoreResult<BenchCategory> {
    let norm = raw.trim().to_ascii_lowercase().replace('-', "_");
    BenchCategory::ALL
        .into_iter()
        .find(|c| c.as_str() == norm)
        .ok_or_else(|| {
            CoreError::coded(
                "INVALID_PARAMS",
                format!("Unknown bench --category '{raw}'."),
            )
        })
}

pub(crate) fn parse_var_pairs(vars: &[String]) -> CoreResult<BTreeMap<String, String>> {
    let mut map = BTreeMap::new();
    for kv in vars {
        let (k, v) = kv.split_once('=').ok_or_else(|| {
            CoreError::coded(
                "INVALID_PARAMS",
                format!("Invalid --var '{kv}' (expected KEY=VAL)."),
            )
        })?;
        map.insert(k.to_string(), v.to_string());
    }
    Ok(map)
}

#[allow(clippy::too_many_arguments)]
async fn run_bench_command(
    client: &Arc<AndroidClient>,
    serial: Option<&str>,
    session_key: Option<&str>,
    suite: &str,
    category: Option<&str>,
    iterations: usize,
    max_p95_ms: Option<f64>,
    baseline_p95_ms: Option<f64>,
    max_regression_pct: f64,
    junit_out: Option<&Path>,
    markdown: bool,
) -> CoreResult<(Value, Option<String>)> {
    let parsed_cat = category.map(parse_bench_category).transpose()?;
    let key = suite.trim().to_ascii_lowercase();
    match key.as_str() {
        "latency" => {
            let count = iterations.clamp(1, 500);
            let mut samples = Vec::with_capacity(count);
            for _ in 0..count {
                let t0 = Instant::now();
                let _ = client.status(serial, session_key).await?;
                samples.push(t0.elapsed().as_secs_f64() * 1000.0);
            }
            let stats = compute_latency_stats(&samples);
            let gate =
                check_latency_regression(&stats, max_p95_ms, baseline_p95_ms, max_regression_pct);
            if let Some(jpath) = junit_out {
                let failure = if gate.ok {
                    None
                } else {
                    Some(JunitFailure {
                        message: gate.violations.join("; "),
                        failure_type: "LatencyRegressionError".into(),
                        details: None,
                    })
                };
                let suite_xml = JunitSuite::from_cases(
                    "latency",
                    vec![JunitTestCase {
                        name: "p95_latency_gate".into(),
                        classname: "agent_android.bench.latency".into(),
                        time_secs: stats.p95_ms / 1000.0,
                        failure,
                        skipped: None,
                        system_out: Some(format!(
                            "p50={:.3}ms p95={:.3}ms p99={:.3}ms",
                            stats.p50_ms, stats.p95_ms, stats.p99_ms
                        )),
                    }],
                );
                let xml = render_junit_xml(&suite_xml);
                write_private_bytes(jpath, xml.as_bytes())?;
            }
            let mut val = format_latency_gate_json(&gate);
            if let Some(obj) = val.as_object_mut() {
                obj.insert("outcome".into(), Value::String("done".into()));
                obj.insert("suite".into(), Value::String("latency".into()));
                if let Some(jpath) = junit_out {
                    obj.insert(
                        "junit_path".into(),
                        Value::String(jpath.display().to_string()),
                    );
                }
            }
            let md = if markdown {
                Some(format_latency_gate_markdown(&gate))
            } else {
                None
            };
            Ok((val, md))
        }
        "eval" | "eval_12" => {
            let val = client.run_bench("eval", junit_out, parsed_cat).await?;
            let md = if markdown {
                let summary = run_builtin_eval_corpus();
                Some(format_bench_summary_markdown(Some(&summary), None, None))
            } else {
                None
            };
            Ok((val, md))
        }
        "safety" => {
            let val = client.run_bench("safety", junit_out, parsed_cat).await?;
            let md = if markdown {
                let report = run_safety_bench();
                Some(format_bench_summary_markdown(None, Some(&report), None))
            } else {
                None
            };
            Ok((val, md))
        }
        "corpus_live" | "live" => {
            let val = client
                .run_bench("corpus_live", junit_out, parsed_cat)
                .await?;
            Ok((val, None))
        }
        "corpus" | "corpus_116" | "116" => {
            let mut val = client.run_bench("corpus", None, parsed_cat).await?;
            let report = run_116_task_corpus_offline(parsed_cat);
            if let Some(jpath) = junit_out {
                let cases = report
                    .categories
                    .iter()
                    .map(|c| {
                        let ok = c.pass_snapshots_passed == c.total
                            && c.fail_snapshots_rejected == c.total;
                        JunitTestCase {
                            name: c.category.as_str().to_string(),
                            classname: "agent_android.bench.corpus_116".into(),
                            time_secs: 0.0,
                            failure: if ok {
                                None
                            } else {
                                Some(JunitFailure {
                                    message: format!(
                                        "pass={}/{} fail_rejected={}/{}",
                                        c.pass_snapshots_passed,
                                        c.total,
                                        c.fail_snapshots_rejected,
                                        c.total
                                    ),
                                    failure_type: "CorpusFailure".into(),
                                    details: None,
                                })
                            },
                            skipped: None,
                            system_out: None,
                        }
                    })
                    .collect();
                let xml = render_junit_xml(&JunitSuite::from_cases("corpus_116", cases));
                write_private_bytes(jpath, xml.as_bytes())?;
                if let Some(obj) = val.as_object_mut() {
                    obj.insert(
                        "junit_path".into(),
                        Value::String(jpath.display().to_string()),
                    );
                }
            }
            let md = if markdown {
                Some(format!(
                    "## agent-android 116-Task Corpus\n\n- Verified: {}\n- Total tasks: {}\n- Pass snapshots passed: {}\n- Fail snapshots rejected: {}\n",
                    if report.all_verified { "PASS" } else { "FAIL" },
                    report.total_tasks,
                    report.pass_snapshots_passed,
                    report.fail_snapshots_rejected
                ))
            } else {
                None
            };
            Ok((val, md))
        }
        "all" => {
            let val = client.run_bench("all", junit_out, parsed_cat).await?;
            let md = if markdown {
                let eval_sum = run_builtin_eval_corpus();
                let safety_rep = run_safety_bench();
                Some(format_bench_summary_markdown(
                    Some(&eval_sum),
                    Some(&safety_rep),
                    None,
                ))
            } else {
                None
            };
            Ok((val, md))
        }
        other => Err(CoreError::coded(
            "INVALID_PARAMS",
            format!("Unsupported bench suite '{other}' (expected eval|corpus|safety|latency|all)."),
        )),
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_flow_command(
    client: &Arc<AndroidClient>,
    serial: Option<&str>,
    session_key: Option<&str>,
    file: &Path,
    vars: &[String],
    junit_out: Option<&Path>,
    control_epoch: Option<u64>,
    confirm_risky: bool,
) -> CoreResult<Value> {
    let env_map = parse_var_pairs(vars)?;
    let spec = parse_flow_file(
        file,
        &FlowParseOptions {
            env: env_map,
            ..Default::default()
        },
    )?;
    let report = client
        .run_flow(
            &spec,
            FlowRunOptions {
                serial: serial.map(ToString::to_string),
                session_key: session_key.map(ToString::to_string),
                control_epoch,
                confirm_risky,
            },
        )
        .await?;
    if let Some(jpath) = junit_out {
        let xml = render_junit_xml(&flow_report_to_junit(&report));
        write_private_bytes(jpath, xml.as_bytes())?;
    }
    let mut val = serde_json::to_value(&report)?;
    if let Some(obj) = val.as_object_mut() {
        obj.insert(
            "outcome".into(),
            Value::String(if report.ok { "done" } else { "not_sent" }.into()),
        );
        if let Some(jpath) = junit_out {
            obj.insert(
                "junit_path".into(),
                Value::String(jpath.display().to_string()),
            );
        }
    }
    Ok(val)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Parse CLI args on a large-stack thread: unoptimized clap derive parsing of this many
    /// subcommands needs more than the 2 MiB default test-thread stack.
    fn parse_cli<I, T>(args: I) -> Result<Cli, clap::Error>
    where
        I: IntoIterator<Item = T>,
        T: Into<std::ffi::OsString>,
    {
        let args: Vec<std::ffi::OsString> = args.into_iter().map(Into::into).collect();
        std::thread::Builder::new()
            .stack_size(32 * 1024 * 1024)
            .spawn(move || Cli::try_parse_from(args))
            .unwrap()
            .join()
            .unwrap()
    }

    #[test]
    fn cli_vdisplay_find_visual_eval_and_wait_route_cleanly_to_daemon_rpc() {
        let cli_vd = parse_cli([
            "agent-android",
            "--allow-control",
            "vdisplay",
            "create",
            "--width",
            "720",
            "--height",
            "1280",
            "--dpi",
            "280",
        ])
        .unwrap();
        let (method, params) = cli_to_daemon_rpc(&cli_vd, None).unwrap().unwrap();
        assert_eq!(method, "vdisplay");
        assert_eq!(params["action"], "create");
        assert_eq!(params["width"], 720);
        assert_eq!(params["height"], 1280);
        assert_eq!(params["dpi"], 280);

        let cli_fv = parse_cli([
            "agent-android",
            "find-visual",
            "--color",
            "#3A5CFF",
            "--tolerance",
            "12",
            "--display-id",
            "2",
        ])
        .unwrap();
        let (fv_method, fv_params) = cli_to_daemon_rpc(&cli_fv, None).unwrap().unwrap();
        assert_eq!(fv_method, "find_visual");
        assert_eq!(fv_params["color_rgb"], "#3A5CFF");
        assert_eq!(fv_params["tolerance"], 12);
        assert_eq!(fv_params["display_id"], 2);

        let cli_eval = parse_cli([
            "agent-android",
            "eval",
            "--spec",
            r#"{"task_id":"t1","assertions":[{"name":"a1","condition":{"text":"Wi-Fi"}}]}"#,
        ])
        .unwrap();
        let (ev_method, ev_params) = cli_to_daemon_rpc(&cli_eval, None).unwrap().unwrap();
        assert_eq!(ev_method, "eval_task");
        assert_eq!(ev_params["spec"]["task_id"], "t1");

        let cli_bad_wait =
            parse_cli(["agent-android", "wait", "--condition", r#"{"bogus":123}"#]).unwrap();
        let err = cli_to_daemon_rpc(&cli_bad_wait, None).unwrap().unwrap_err();
        assert_eq!(err.code(), "INVALID_PARAMS");
    }

    #[test]
    fn v030_display_power_is_local_control_gated_and_routes_to_act_rpc() {
        let off =
            parse_cli(["agent-android", "display-power", "off", "--display-id", "0"]).unwrap();
        assert_eq!(
            enforce_cli_local_control(&off).unwrap_err().code(),
            "CONTROL_DISABLED"
        );
        let allowed =
            parse_cli(["agent-android", "--allow-control", "display-power", "ON"]).unwrap();
        assert!(enforce_cli_local_control(&allowed).is_ok());
        let (method, params) = cli_to_daemon_rpc(&off, Some("s1")).unwrap().unwrap();
        assert_eq!(method, "act");
        assert_eq!(params["action"], "display_power");
        assert_eq!(params["power_on"], false);
        assert_eq!(params["display_id"], 0);
        let (_, on_params) = cli_to_daemon_rpc(&allowed, None).unwrap().unwrap();
        assert_eq!(on_params["power_on"], true);

        let bad = parse_cli(["agent-android", "display-power", "dim"]).unwrap();
        assert_eq!(
            cli_to_daemon_rpc(&bad, None).unwrap().unwrap_err().code(),
            "INVALID_PARAMS"
        );
    }

    #[test]
    fn v030_find_visual_method_qa_setup_and_direct_adb_flags_route_cleanly() {
        let fv = parse_cli([
            "agent-android",
            "find-visual",
            "--template",
            "icon.png",
            "--method",
            "feature",
        ])
        .unwrap();
        let (m, p) = cli_to_daemon_rpc(&fv, None).unwrap().unwrap();
        assert_eq!(m, "find_visual");
        assert_eq!(p["method"], "feature");
        assert!(parse_cli(["agent-android", "find-visual", "--method", "bogus"]).is_err());

        let qa = parse_cli(["agent-android", "qa", "--read-only"]).unwrap();
        assert!(enforce_cli_local_control(&qa).is_ok());
        assert_eq!(cli_to_daemon_rpc(&qa, None).unwrap().unwrap().0, "qa");

        let setup = parse_cli(["agent-android", "setup", "vision"]).unwrap();
        assert!(enforce_cli_local_control(&setup).is_ok());
        let (m, p) = cli_to_daemon_rpc(&setup, None).unwrap().unwrap();
        assert_eq!(m, "setup");
        assert_eq!(p["component"], "vision");
        assert_eq!(p["allow_download"], false);
        let dl = parse_cli(["agent-android", "setup", "scrcpy", "--download"]).unwrap();
        assert_eq!(
            cli_to_daemon_rpc(&dl, None).unwrap().unwrap().1["allow_download"],
            true
        );

        let direct = parse_cli(["agent-android", "--direct-adb", "status"]).unwrap();
        assert!(direct.direct_adb);
    }

    #[tokio::test]
    async fn cli_presses_on_payment_and_auth_controls_need_approval() {
        let press = |label: &'static str, args: Vec<&'static str>| async move {
            let backend = Arc::new(agent_android_core::MockAndroidBackend::new());
            {
                let mut state = backend.state.lock().unwrap();
                state.mock_ax_fail = label == "unreadable";
                state.foreground_package = "com.example.shop".to_string();
                state.custom_ax_xml = Some(format!(
                    r#"<hierarchy><node class="android.widget.FrameLayout" package="com.example.shop" bounds="[0,0][1080,2400]">
                    <node text="고객센터" class="android.widget.TextView" package="com.example.shop" bounds="[40,2200][1040,2300]"/>
                    <node text="{label}" class="android.widget.Button" package="com.example.shop" clickable="true" enabled="true" focused="true" bounds="[40,900][1040,1260]"/>
                    </node></hierarchy>"#
                ));
            }
            let tmp = tempfile::tempdir().unwrap();
            let client = Arc::new(AndroidClient::with_backend(
                backend.clone(),
                Some("SYNTH-CLI-1".to_string()),
                true,
                true,
                false,
                None,
                tmp.path().to_path_buf(),
            ));
            let mut argv = vec!["agent-android", "--mock", "--no-daemon", "--allow-control"];
            argv.extend(args);
            let cli = parse_cli(argv).unwrap();
            let result = dispatch_command(client, &cli, None).await;
            let sent = backend.state.lock().unwrap().action_log.len();
            (result, sent)
        };
        let presses: &[&[&str]] = &[
            &["tap", "540", "1000"],
            &["tap", "--long", "540", "1000"],
            &["tap", "--double", "540", "1000"],
            &["act", "tap", "--x", "540", "--y", "1000", "--label", "닫기"],
            &["swipe", "100", "1000", "1000", "1000"],
            &["scroll", "left"],
            &["key", "enter"],
            &["key", "space"],
            &["type", "\n"],
            &["otg", "tap", "--x", "16383", "--y", "13653"],
            &["otg", "mouse", "--buttons", "1"],
            &["otg", "key", "--text", "ENTER"],
        ];
        for args in presses {
            for label in ["Checkout", "입금", "Face ID", "2FA", "구매하기", "unreadable"] {
                let (result, sent) = press(label, args.to_vec()).await;
                let err = result.expect_err(label);
                assert_eq!(err.code(), "APPROVAL_REQUIRED", "{label} {args:?}: {err}");
                assert_eq!(
                    err.to_string().contains("could not be read"),
                    label == "unreadable",
                    "{args:?}: {err}"
                );
                assert_eq!(sent, 0, "{label} {args:?}");
                let approved = args.iter().copied().chain(["--confirm-risky"]).collect();
                let (result, _) = press(label, approved).await;
                assert!(result.is_ok(), "{label} {args:?}: {result:?}");
            }
            let (result, _) = press("장바구니", args.to_vec()).await;
            assert!(result.is_ok(), "{args:?}: {result:?}");
        }
        let (approved, sent) = press("Checkout", vec!["tap", "540", "1000", "--confirm-risky"]).await;
        assert!(approved.is_ok(), "{approved:?}");
        assert_eq!(sent, 1);
    }

    #[tokio::test]
    async fn v030_offline_mock_dispatch_display_power_qa_setup_and_find_visual_method() {
        let tmp = tempfile::tempdir().unwrap();
        let rt = tmp.path().to_str().unwrap();
        let run = |args: &[&str]| {
            let mut v = vec![
                "agent-android",
                "--mock",
                "--no-daemon",
                "--runtime-dir",
                rt,
            ];
            v.extend_from_slice(args);
            parse_cli(v).unwrap()
        };

        // Read-only mock: display-power fails closed in core.
        let cli = run(&["display-power", "off"]);
        let client = build_client(&cli, tmp.path());
        let err = dispatch_command(client, &cli, None).await.unwrap_err();
        assert_eq!(err.code(), "CONTROL_DISABLED");

        // Control mock: display-power succeeds.
        let cli = parse_cli([
            "agent-android",
            "--mock",
            "--no-daemon",
            "--allow-control",
            "--runtime-dir",
            rt,
            "display-power",
            "off",
        ])
        .unwrap();
        let client = build_client(&cli, tmp.path());
        let out = dispatch_command(client, &cli, None).await.unwrap();
        assert_eq!(out["power_on"], false);

        // qa --read-only works without --allow-control.
        let cli = run(&["qa", "--read-only"]);
        let client = build_client(&cli, tmp.path());
        let out = dispatch_command(client, &cli, None).await.unwrap();
        assert_eq!(out["read_only"], true);

        // setup vision (no --download) performs zero network access.
        let cli = run(&["setup", "vision"]);
        let client = build_client(&cli, tmp.path());
        let out = dispatch_command(client, &cli, None).await.unwrap();
        assert!(out.is_object());

        // find-visual rejects unsupported combos before touching the device.
        let cli = run(&["find-visual", "--color", "#000000", "--method", "feature"]);
        let client = build_client(&cli, tmp.path());
        let err = dispatch_command(client, &cli, None).await.unwrap_err();
        assert_eq!(err.code(), "INVALID_PARAMS");
    }

    #[test]
    fn p0_cl_01_record_start_is_local_control_but_stop_and_status_are_read_only() {
        let start = parse_cli(["agent-android", "record", " Start "]).unwrap();
        assert_eq!(
            enforce_cli_local_control(&start).unwrap_err().code(),
            "CONTROL_DISABLED"
        );
        for action in ["stop", "status"] {
            let cli = parse_cli(["agent-android", "record", action]).unwrap();
            assert!(enforce_cli_local_control(&cli).is_ok(), "{action}");
        }
        let allowed = parse_cli(["agent-android", "--allow-control", "record", "start"]).unwrap();
        assert!(enforce_cli_local_control(&allowed).is_ok());
    }

    #[test]
    fn p0_cl_02_resume_requires_tty_and_confirmation_and_never_routes_over_ipc() {
        let cli = parse_cli(["agent-android", "resume"]).unwrap();
        assert!(cli_to_daemon_rpc(&cli, None).is_none());

        let never = || -> std::io::Result<bool> { panic!("must not prompt without a TTY") };
        for (i, o) in [(false, false), (true, false), (false, true)] {
            let err = authorize_operator_resume(i, o, never).unwrap_err();
            assert_eq!(err.code(), "OPERATOR_ONLY");
        }
        assert!(authorize_operator_resume(true, true, || Ok(true)).is_ok());
        assert_eq!(
            authorize_operator_resume(true, true, || Ok(false))
                .unwrap_err()
                .code(),
            "OPERATOR_ONLY"
        );
        assert_eq!(
            authorize_operator_resume(true, true, || Err(std::io::Error::other("no tty")))
                .unwrap_err()
                .code(),
            "OPERATOR_ONLY"
        );
        assert!(is_resume_confirmation(" YES\n"));
        assert!(is_resume_confirmation("y"));
        assert!(!is_resume_confirmation(""));
        assert!(!is_resume_confirmation("no"));
    }

    #[tokio::test]
    async fn p0_cl_02_local_resume_clears_pause_json_after_confirmation() {
        let tmp = tempfile::tempdir().unwrap();
        let client = AndroidClient::mock(true, false, false, None, Some(tmp.path()));
        client.pause(Some("manual login".into()));
        assert!(tmp.path().join("pause.json").exists());
        // Piped / non-TTY invocation is refused and pause stays in force.
        assert!(authorize_operator_resume(false, false, || Ok(true)).is_err());
        assert!(tmp.path().join("pause.json").exists());
        authorize_operator_resume(true, true, || Ok(true)).unwrap();
        match agent_android_core::verify_current_process_not_agent_descendant() {
            Ok(_) => {
                let res = client.resume_local().unwrap();
                assert_eq!(res["resumed"], true);
                assert!(!tmp.path().join("pause.json").exists());
            }
            Err(_) => {
                let err = client.resume_local().unwrap_err();
                assert_eq!(err.code(), "AGENT_SELF_APPROVAL_BLOCKED");
                assert!(tmp.path().join("pause.json").exists());
            }
        }
    }

    #[tokio::test]
    async fn p2_cl_01_vdisplay_create_package_launches_onto_new_display() {
        let tmp = tempfile::tempdir().unwrap();
        let cli = parse_cli([
            "agent-android",
            "--mock",
            "--allow-control",
            "vdisplay",
            "create",
            "--package",
            "com.android.settings",
        ])
        .unwrap();
        let client = Arc::new(AndroidClient::mock(
            true,
            false,
            false,
            None,
            Some(tmp.path()),
        ));
        let res = dispatch_command(client, &cli, Some("sess")).await.unwrap();
        assert_eq!(res["ok"], true, "{res}");
        assert_eq!(res["launch"]["ok"], true, "{res}");

        let created = json!({ "ok": true, "display_id": 7 });
        assert_eq!(
            vdisplay_launch_target("create", Some(" com.x "), &created),
            Some(("com.x", 7))
        );
        assert_eq!(
            vdisplay_launch_target("destroy", Some("com.x"), &created),
            None
        );
        assert_eq!(vdisplay_launch_target("create", None, &created), None);
        assert_eq!(vdisplay_launch_target("create", Some(" "), &created), None);
        let act = vdisplay_launch_action("com.x", 7, None, Some("s"));
        assert_eq!(act.action, "launch_app");
        assert_eq!(act.display_id, Some(7));
        assert_eq!(act.package.as_deref(), Some("com.x"));

        let failed =
            attach_vdisplay_launch(created, Err(CoreError::coded("APP_LAUNCH_FAILED", "nope")));
        assert_eq!(failed["ok"], false);
        assert_eq!(failed["error"], "APP_LAUNCH_FAILED");
        assert_eq!(failed["display_id"], 7);
    }

    #[tokio::test]
    async fn wave3_wait_auth_expect_flags_and_logcat_tail_route_to_daemon_and_direct() {
        let cli = parse_cli([
            "agent-android",
            "wait-auth",
            "--expect-text",
            "Home",
            "--expect-selector",
            "role=button",
        ])
        .unwrap();
        let (method, params) = cli_to_daemon_rpc(&cli, None).unwrap().unwrap();
        assert_eq!(method, "wait_auth");
        assert_eq!(params["expect_text"], "Home");
        assert_eq!(params["expect_selector"], "role=button");

        let cli = parse_cli(["agent-android", "logcat", "read", "--tail", "--max", "5"]).unwrap();
        let (method, params) = cli_to_daemon_rpc(&cli, None).unwrap().unwrap();
        assert_eq!(method, "logcat");
        assert_eq!(params["tail"], true);
        assert_eq!(params["max"], 5);

        let tmp = tempfile::tempdir().unwrap();
        let client = Arc::new(AndroidClient::mock(
            false,
            false,
            false,
            None,
            Some(tmp.path()),
        ));
        let cli = parse_cli([
            "agent-android",
            "--mock",
            "wait-auth",
            "--expect-text",
            "Wi-Fi",
            "--timeout",
            "2",
            "--interval",
            "0.05",
            "--settle",
            "0.05",
        ])
        .unwrap();
        let res = dispatch_command(client, &cli, None).await.unwrap();
        assert_ne!(res["ok"], false, "{res}");
    }

    #[test]
    fn v040_fill_secret_parses_is_read_only_gated_and_routes_to_daemon_rpc() {
        let args = [
            "agent-android",
            "fill-secret",
            "--alias",
            "login_pw",
            "--provider",
            "env",
            "--allowed-package",
            "com.example.app",
            "--allowed-package",
            "com.example.other.",
            "--ref",
            "@e3",
            "--clear",
            "--submit",
            "--observation-id",
            "obs_1_abc",
            "--control-epoch",
            "7",
        ];
        let ro = parse_cli(args).unwrap();
        assert_eq!(
            enforce_cli_local_control(&ro).unwrap_err().code(),
            "CONTROL_DISABLED"
        );
        let mut rw_args = vec!["agent-android", "--allow-control"];
        rw_args.extend_from_slice(&args[1..]);
        let rw = parse_cli(rw_args).unwrap();
        assert!(enforce_cli_local_control(&rw).is_ok());
        let (method, params) = cli_to_daemon_rpc(&rw, Some("sess")).unwrap().unwrap();
        assert_eq!(method, "fill_secret");
        assert_eq!(params["alias"], "login_pw");
        assert_eq!(params["provider"], "env");
        assert_eq!(
            params["allowed_packages"],
            json!(["com.example.app", "com.example.other."])
        );
        assert_eq!(params["target_ref"], "@e3");
        assert_eq!(params["clear"], true);
        assert_eq!(params["submit"], true);
        assert_eq!(params["control_epoch"], 7);
        assert_eq!(params["session_key"], "sess");
        // No secret value is ever part of the request.
        assert!(params.get("text").is_none() && params.get("value").is_none());
        // The wire shape round-trips through the core request type (`ref` alias accepted).
        let req: FillSecretRequest = serde_json::from_value(params).unwrap();
        assert_eq!(req.target_ref.as_deref(), Some("@e3"));
    }

    #[test]
    fn v040_control_epoch_and_lock_renew_preempt_gating() {
        let tap = parse_cli(["agent-android", "tap", "@e1", "--control-epoch", "4"]).unwrap();
        let (_, p) = cli_to_daemon_rpc(&tap, Some("s")).unwrap().unwrap();
        assert_eq!(p["control_epoch"], 4);
        let act = parse_cli(["agent-android", "act", "home", "--control-epoch", "5"]).unwrap();
        let (_, p) = cli_to_daemon_rpc(&act, Some("s")).unwrap().unwrap();
        assert_eq!(p["control_epoch"], 5);
        let fill = parse_cli([
            "agent-android",
            "fill",
            "@e2",
            "hello",
            "--control-epoch",
            "6",
        ])
        .unwrap();
        let (_, p) = cli_to_daemon_rpc(&fill, Some("s")).unwrap().unwrap();
        assert_eq!(p["control_epoch"], 6);

        for op in ["acquire", "renew", "preempt"] {
            let lock = parse_cli(["agent-android", "lock", op]).unwrap();
            assert_eq!(
                enforce_cli_local_control(&lock).unwrap_err().code(),
                "CONTROL_DISABLED",
                "{op}"
            );
            let lock = parse_cli(["agent-android", "--allow-control", "lock", op]).unwrap();
            assert!(enforce_cli_local_control(&lock).is_ok(), "{op}");
        }
        let status = parse_cli(["agent-android", "lock", "status"]).unwrap();
        assert!(enforce_cli_local_control(&status).is_ok());
    }

    #[test]
    fn v040_add_mcp_serve_mirror_and_mcp_profile_parse() {
        let cli = parse_cli([
            "agent-android",
            "add-mcp",
            "cursor",
            "--profile",
            "compact",
            "--dry-run",
            "--config-path",
            "/tmp/x.json",
        ])
        .unwrap();
        match cli.command {
            Commands::AddMcp {
                ref client,
                ref profile,
                remove,
                ..
            } => {
                assert_eq!(client, "cursor");
                assert_eq!(profile, "compact");
                assert!(cli.dry_run && !remove);
            }
            ref other => panic!("unexpected {other:?}"),
        }
        let mirror = parse_cli(["agent-android", "serve-mirror"]).unwrap();
        match mirror.command {
            Commands::ServeMirror {
                ref host,
                port,
                fps,
                max_dim,
                quality,
                ..
            } => {
                assert_eq!(host, "127.0.0.1");
                assert_eq!((port, max_dim, quality), (0, 960, 75));
                assert!((fps - 2.0).abs() < f64::EPSILON);
            }
            ref other => panic!("unexpected {other:?}"),
        }
        let mcp = parse_cli(["agent-android", "mcp", "--profile", "compact"]).unwrap();
        assert!(matches!(
            mcp.command,
            Commands::Mcp { ref profile, .. } if profile == "compact"
        ));
        // Neither command is ever forwarded to a daemon.
        assert!(cli_to_daemon_rpc(&cli, None).is_none());
        assert!(cli_to_daemon_rpc(&mirror, None).is_none());
    }

    #[test]
    fn v040_add_mcp_writes_read_only_entry_and_ready_envelope_has_no_resume() {
        let tmp = tempfile::tempdir().unwrap();
        let cfg = tmp.path().join("mcp.json");
        let dry = run_add_mcp(
            "cursor",
            Some(cfg.clone()),
            None,
            Some("agent-android-mcp".into()),
            false,
            "compact",
            true,
            false,
        )
        .unwrap();
        assert_eq!(dry["action"], "dry_run");
        assert!(!cfg.exists(), "dry-run must not touch the filesystem");

        let added = run_add_mcp(
            "cursor",
            Some(cfg.clone()),
            None,
            Some("agent-android-mcp".into()),
            false,
            "compact",
            false,
            false,
        )
        .unwrap();
        assert_eq!(added["ok"], true);
        assert_eq!(added["action"], "added");
        assert_eq!(added["allow_control"], false);
        let written = std::fs::read_to_string(&cfg).unwrap();
        assert!(written.contains("agent-android"));
        assert!(written.contains("compact"));
        assert!(!written.contains("--allow-control"));

        let removed = run_add_mcp(
            "cursor",
            Some(cfg.clone()),
            None,
            None,
            false,
            "full",
            false,
            true,
        )
        .unwrap();
        assert_eq!(removed["action"], "removed");
        assert_eq!(
            run_add_mcp("nope", None, None, None, false, "full", true, false)
                .unwrap_err()
                .code(),
            "INVALID_PARAMS"
        );

        let ready = mirror_ready_envelope(
            "127.0.0.1".into(),
            4242,
            "http://127.0.0.1:4242/?token=abc".into(),
        );
        assert_eq!(ready["ok"], true);
        assert_eq!(ready["privacy_curtain"], true);
        assert_eq!(ready["takeover_endpoint"], "/api/takeover");
        assert_eq!(ready["resume_over_http"], false);
        assert!(ready.get("token").is_none());
    }

    #[tokio::test]
    async fn v040_diagnose_html_and_fill_secret_read_only_offline_mock() {
        let tmp = tempfile::tempdir().unwrap();
        let rt = tmp.path().to_str().unwrap();
        let html = tmp.path().join("report.html");
        let cli = parse_cli([
            "agent-android",
            "--mock",
            "--no-daemon",
            "--runtime-dir",
            rt,
            "diagnose",
            "--html-out",
            html.to_str().unwrap(),
        ])
        .unwrap();
        let client = build_client(&cli, tmp.path());
        let res = dispatch_command(client, &cli, None).await.unwrap();
        assert_eq!(res["ok"], true, "{res}");
        assert!(html.is_file());
        assert_eq!(res["html_path"], html.display().to_string());

        // Plain `--html` picks a default path inside the runtime dir.
        let cli = parse_cli([
            "agent-android",
            "--mock",
            "--no-daemon",
            "--runtime-dir",
            rt,
            "diagnose",
            "--html",
        ])
        .unwrap();
        let client = build_client(&cli, tmp.path());
        let res = dispatch_command(client, &cli, None).await.unwrap();
        let path = res["html_path"].as_str().unwrap();
        assert!(path.ends_with(".html") && path.starts_with(rt), "{path}");

        // Without --html there is no HTML report.
        let cli = parse_cli(["agent-android", "--mock", "--runtime-dir", rt, "diagnose"]).unwrap();
        let client = build_client(&cli, tmp.path());
        let res = dispatch_command(client, &cli, None).await.unwrap();
        assert!(res.get("html_path").is_none());

        // Read-only mock: fill-secret fails closed in core with CONTROL_DISABLED.
        let cli = parse_cli([
            "agent-android",
            "--mock",
            "--no-daemon",
            "--runtime-dir",
            rt,
            "fill-secret",
            "--alias",
            "pw",
            "--allow-any-non-sensitive",
            "--ref",
            "@e1",
        ])
        .unwrap();
        let client = build_client(&cli, tmp.path());
        let err = dispatch_command(client, &cli, None).await.unwrap_err();
        assert_eq!(err.code(), "CONTROL_DISABLED");
    }

    #[tokio::test]
    async fn v050_control_epoch_on_all_remaining_mutating_subcommands_and_new_commands() {
        let tmp = tempfile::tempdir().unwrap();
        let rt = tmp.path().to_str().unwrap();

        // All 12 remaining mutating subcommands accept `--control-epoch` and forward it cleanly.
        for (argv, expected_method) in [
            (vec!["home", "--control-epoch", "42"], "act"),
            (vec!["back", "--control-epoch", "42"], "act"),
            (vec!["rotate", "landscape", "--control-epoch", "42"], "act"),
            (
                vec!["launch", "com.android.settings", "--control-epoch", "42"],
                "act",
            ),
            (
                vec!["terminate", "com.android.settings", "--control-epoch", "42"],
                "act",
            ),
            (vec!["display-power", "off", "--control-epoch", "42"], "act"),
            (
                vec!["vdisplay", "create", "--control-epoch", "42"],
                "vdisplay",
            ),
            (vec!["dnd", "on", "--control-epoch", "42"], "dnd"),
            (
                vec![
                    "push",
                    "local.txt",
                    "/data/local/tmp/local.txt",
                    "--control-epoch",
                    "42",
                ],
                "push",
            ),
            (
                vec![
                    "batch",
                    "--steps",
                    "[{\"action\":\"home\"}]",
                    "--control-epoch",
                    "42",
                ],
                "batch",
            ),
            (vec!["record", "start", "--control-epoch", "42"], "record"),
            (vec!["wait-ready", "--control-epoch", "42"], "wait_ready"),
        ] {
            let mut full = vec!["agent-android", "--allow-control"];
            full.extend(argv);
            let cli = parse_cli(full).unwrap();
            let (m, p) = cli_to_daemon_rpc(&cli, Some("s1")).unwrap().unwrap();
            assert_eq!(m, expected_method);
            assert_eq!(p["control_epoch"], 42, "{expected_method}: {p}");
        }

        // New subcommands parse & execute offline against mock backend.
        let flow_path = tmp.path().join("test_flow.yaml");
        std::fs::write(
            &flow_path,
            "appId: com.android.settings\n---\n- assertVisible: \"${TARGET}\"\n- home\n",
        )
        .unwrap();
        let flow_junit = tmp.path().join("flow.junit.xml");
        let cli = parse_cli([
            "agent-android",
            "--mock",
            "--no-daemon",
            "--allow-control",
            "--runtime-dir",
            rt,
            "flow",
            "run",
            flow_path.to_str().unwrap(),
            "--var",
            "TARGET=Wi-Fi",
            "--junit-out",
            flow_junit.to_str().unwrap(),
        ])
        .unwrap();
        let client = build_client(&cli, tmp.path());
        let flow_out = dispatch_command(client, &cli, None).await.unwrap();
        assert_eq!(flow_out["ok"], true, "{flow_out}");
        assert!(flow_junit.is_file());

        // bench eval, corpus, safety, latency
        let bench_junit = tmp.path().join("bench.junit.xml");
        for args in [
            vec![
                "bench",
                "eval",
                "--junit-out",
                bench_junit.to_str().unwrap(),
            ],
            vec!["bench", "corpus", "--category", "contacts"],
            vec!["bench", "safety"],
            vec![
                "bench",
                "latency",
                "--iterations",
                "5",
                "--max-p95-ms",
                "5000",
            ],
        ] {
            let mut full = vec![
                "agent-android",
                "--mock",
                "--no-daemon",
                "--runtime-dir",
                rt,
            ];
            full.extend(args);
            let cli = parse_cli(full).unwrap();
            let client = build_client(&cli, tmp.path());
            let res = dispatch_command(client, &cli, None).await.unwrap();
            assert_eq!(res["ok"], true, "{res}");
        }
        assert!(bench_junit.is_file());

        // assert-visual & query-visual fail closed with VLM_NOT_CONFIGURED
        for sub in ["assert-visual", "query-visual"] {
            let cli = parse_cli([
                "agent-android",
                "--mock",
                "--no-daemon",
                "--runtime-dir",
                rt,
                sub,
                "--prompt",
                "Is Wi-Fi shown?",
            ])
            .unwrap();
            let client = build_client(&cli, tmp.path());
            let err = dispatch_command(client, &cli, None).await.unwrap_err();
            assert_eq!(err.code(), "VLM_NOT_CONFIGURED", "{sub}");
        }

        // audio offline mock
        let cli = parse_cli([
            "agent-android",
            "--mock",
            "--no-daemon",
            "--runtime-dir",
            rt,
            "audio",
            "--duration-ms",
            "200",
        ])
        .unwrap();
        let client = build_client(&cli, tmp.path());
        let audio = dispatch_command(client, &cli, None).await.unwrap();
        assert_eq!(audio["ok"], true, "{audio}");

        // fleet status & fleet qa offline mock
        let fleet_junit = tmp.path().join("fleet.junit.xml");
        let cli = parse_cli([
            "agent-android",
            "--mock",
            "--no-daemon",
            "--runtime-dir",
            rt,
            "fleet",
            "qa",
            "--serials",
            "mock-1,mock-2",
            "--max-concurrency",
            "2",
            "--junit-out",
            fleet_junit.to_str().unwrap(),
        ])
        .unwrap();
        let client = build_client(&cli, tmp.path());
        let fleet = dispatch_command(client, &cli, None).await.unwrap();
        assert_eq!(fleet["ok"], true, "{fleet}");
        assert_eq!(fleet["total"], 2);
        assert!(fleet_junit.is_file());

        // diagnose --timeline-out & --otel-out
        let tl_path = tmp.path().join("timeline.html");
        let otel_path = tmp.path().join("trace.json");
        let cli = parse_cli([
            "agent-android",
            "--mock",
            "--no-daemon",
            "--runtime-dir",
            rt,
            "diagnose",
            "--timeline-out",
            tl_path.to_str().unwrap(),
            "--otel-out",
            otel_path.to_str().unwrap(),
        ])
        .unwrap();
        let client = build_client(&cli, tmp.path());
        let diag = dispatch_command(client, &cli, None).await.unwrap();
        assert_eq!(diag["ok"], true, "{diag}");
        assert!(tl_path.is_file());
        assert!(otel_path.is_file());

        // setup vision --build-prototypes & mcp --enable-oauth parse
        let setup_cli =
            parse_cli(["agent-android", "setup", "vision", "--build-prototypes"]).unwrap();
        let (_, sp) = cli_to_daemon_rpc(&setup_cli, None).unwrap().unwrap();
        assert_eq!(sp["build_prototypes"], true);

        let mcp_cli = parse_cli(["agent-android", "mcp", "--http", "--enable-oauth"]).unwrap();
        assert!(matches!(
            mcp_cli.command,
            Commands::Mcp {
                http: true,
                enable_oauth: true,
                ..
            }
        ));
    }

    #[tokio::test]
    async fn v051_cli_direct_adb_otg_vision_dag_wireframe_touch_plan_and_find_visual_flags() {
        let tmp = tempfile::tempdir().unwrap();
        let rt = tmp.path().to_str().unwrap();

        // --direct-adb triggers strict local override so daemon proxy is never silently used.
        let direct_cli =
            parse_cli(["agent-android", "--direct-adb", "observe", "--wireframe"]).unwrap();
        assert!(has_strict_local_override(&direct_cli));
        let client_ro = Arc::new(AndroidClient::mock(
            false,
            false,
            false,
            None,
            Some(tmp.path()),
        ));
        let wf = dispatch_command(Arc::clone(&client_ro), &direct_cli, None)
            .await
            .unwrap();
        assert_eq!(wf["ok"], true, "{wf}");

        // otg probe is read-only; otg key/mouse are gated by --allow-control.
        let otg_probe = parse_cli(["agent-android", "--mock", "otg", "probe"]).unwrap();
        assert!(enforce_cli_local_control(&otg_probe).is_ok());
        let probe_res = dispatch_command(Arc::clone(&client_ro), &otg_probe, None)
            .await
            .unwrap();
        assert_eq!(probe_res["ok"], true);

        let otg_key_ro =
            parse_cli(["agent-android", "--mock", "otg", "key", "--text", "hi"]).unwrap();
        assert_eq!(
            enforce_cli_local_control(&otg_key_ro).unwrap_err().code(),
            "CONTROL_DISABLED"
        );
        let otg_mouse_ro = parse_cli([
            "agent-android",
            "--mock",
            "otg",
            "mouse",
            "--dx",
            "-5",
            "--dy",
            "10",
            "--buttons",
            "1",
        ])
        .unwrap();
        assert_eq!(
            enforce_cli_local_control(&otg_mouse_ro).unwrap_err().code(),
            "CONTROL_DISABLED"
        );

        // vision-dag --file runs offline against mock backend.
        let dag_path = tmp.path().join("dag.json");
        std::fs::write(
            &dag_path,
            r#"{"nodes":{"entry":{"name":"entry","recognition":{"kind":"color_match","rgb_min":[240,240,245],"rgb_max":[255,255,255],"min_pixels":10}}}}"#,
        )
        .unwrap();
        let dag_cli = parse_cli([
            "agent-android",
            "--mock",
            "--runtime-dir",
            rt,
            "vision-dag",
            "--file",
            dag_path.to_str().unwrap(),
            "--entry",
            "entry",
            "--max-steps",
            "4",
        ])
        .unwrap();
        let dag_res = dispatch_command(Arc::clone(&client_ro), &dag_cli, None)
            .await
            .unwrap();
        assert_eq!(dag_res["ok"], true, "{dag_res}");

        // find-visual extended flags work end-to-end.
        let fv_cli = parse_cli([
            "agent-android",
            "--mock",
            "--runtime-dir",
            rt,
            "find-visual",
            "--color",
            "248,249,252",
            "--tolerance",
            "4",
            "--multi",
            "--green-mask",
            "--scale-ref-width",
            "1080",
            "--homography",
            "--order-by",
            "horizontal",
            "--result-index",
            "0",
            "--max-matches",
            "3",
        ])
        .unwrap();
        let fv_res = dispatch_command(Arc::clone(&client_ro), &fv_cli, None)
            .await
            .unwrap();
        assert_eq!(fv_res["ok"], true, "{fv_res}");

        // act --touch-plan forwards multi_touch plan.
        let client_ctl = Arc::new(AndroidClient::mock(
            true,
            false,
            false,
            None,
            Some(tmp.path()),
        ));
        let mt_cli = parse_cli([
            "agent-android",
            "--mock",
            "--allow-control",
            "act",
            "multi_touch",
            "--touch-plan",
            r#"{"steps":[{"t_ms":0,"pointer_id":0,"action":"down","x":100,"y":200},{"t_ms":10,"pointer_id":0,"action":"up","x":100,"y":200}]}"#,
        ])
        .unwrap();
        let mt_res = dispatch_command(client_ctl, &mt_cli, None).await.unwrap();
        assert_eq!(mt_res["ok"], true, "{mt_res}");
    }

    #[tokio::test]
    async fn v060_cli_estop_quarantine_say_cameras_vdisplay_park_screenshot_fast_and_fleet() {
        let tmp = tempfile::tempdir().unwrap();
        let rt = tmp.path().to_str().unwrap();
        let client_ro = Arc::new(AndroidClient::mock(
            false,
            false,
            false,
            None,
            Some(tmp.path()),
        ));

        // 1. say <TEXT> pushes steering guidance directly to local SteeringQueue (never over daemon RPC).
        let say_cli = parse_cli([
            "agent-android",
            "--mock",
            "--runtime-dir",
            rt,
            "say",
            "Check 2FA",
        ])
        .unwrap();
        assert!(cli_to_daemon_rpc(&say_cli, None).is_none());
        let say_res = dispatch_command(Arc::clone(&client_ro), &say_cli, None)
            .await
            .unwrap();
        assert_eq!(say_res["ok"], true);
        assert_eq!(say_res["message"]["source"], "cli");
        assert_eq!(client_ro.steering_peek().unwrap()["count"], 1);

        // 2. cameras lists device cameras (read-only).
        let cam_cli =
            parse_cli(["agent-android", "--mock", "--runtime-dir", rt, "cameras"]).unwrap();
        let (cam_rpc, _) = cli_to_daemon_rpc(&cam_cli, None).unwrap().unwrap();
        assert_eq!(cam_rpc, "list_cameras");
        let cam_res = dispatch_command(Arc::clone(&client_ro), &cam_cli, None)
            .await
            .unwrap();
        assert_eq!(cam_res["ok"], true);
        assert!(cam_res["cameras"].is_array());

        // 3. screenshot --fast --budget-ms 500 --max-dim 720 routes to screenshot_fast.
        let shot_cli = parse_cli([
            "agent-android",
            "--mock",
            "--runtime-dir",
            rt,
            "screenshot",
            "--fast",
            "--budget-ms",
            "500",
            "--max-dim",
            "720",
        ])
        .unwrap();
        let (shot_rpc, shot_params) = cli_to_daemon_rpc(&shot_cli, None).unwrap().unwrap();
        assert_eq!(shot_rpc, "screenshot_fast");
        assert_eq!(shot_params["budget_ms"], 500);
        assert_eq!(shot_params["max_dim"], 720);
        let shot_res = dispatch_command(Arc::clone(&client_ro), &shot_cli, None)
            .await
            .unwrap();
        assert_eq!(shot_res["ok"], true);
        assert_eq!(shot_res["format"], "jpeg");
        assert_eq!(shot_res["max_dim"], 720);

        // 4. observe --video-codec / --decoder / --camera-facing / --camera-id forwards options.
        let obs_cli = parse_cli([
            "agent-android",
            "--mock",
            "--runtime-dir",
            rt,
            "observe",
            "--video-codec",
            "h265",
            "--decoder",
            "pure_rust_h264",
            "--camera-facing",
            "back",
            "--camera-id",
            "0",
        ])
        .unwrap();
        let (obs_rpc, obs_params) = cli_to_daemon_rpc(&obs_cli, None).unwrap().unwrap();
        assert_eq!(obs_rpc, "observe");
        assert_eq!(obs_params["video_codec"], "h265");
        assert_eq!(obs_params["decoder_preference"], "pure_rust_h264");
        assert_eq!(obs_params["camera_facing"], "back");
        assert_eq!(obs_params["camera_id"], "0");
        let obs_res = dispatch_command(Arc::clone(&client_ro), &obs_cli, None)
            .await
            .unwrap();
        assert_eq!(obs_res["ok"], true);

        // 5. vdisplay park & unpark are gated in read-only mode and work when control enabled.
        for op in ["park", "unpark"] {
            let ro_vd = parse_cli([
                "agent-android",
                "--mock",
                "--runtime-dir",
                rt,
                "vdisplay",
                op,
                "--display-id",
                "1",
            ])
            .unwrap();
            assert_eq!(
                enforce_cli_local_control(&ro_vd).unwrap_err().code(),
                "CONTROL_DISABLED"
            );
        }
        let client_ctl = Arc::new(AndroidClient::mock(
            true,
            false,
            false,
            None,
            Some(tmp.path()),
        ));
        let vd_create = parse_cli([
            "agent-android",
            "--mock",
            "--allow-control",
            "--runtime-dir",
            rt,
            "vdisplay",
            "create",
        ])
        .unwrap();
        let vd_created = dispatch_command(Arc::clone(&client_ctl), &vd_create, None)
            .await
            .unwrap();
        let did = vd_created["display_id"].as_u64().unwrap_or(2).to_string();
        for op in ["park", "unpark"] {
            tokio::time::sleep(std::time::Duration::from_millis(60)).await;
            let vd_cli = parse_cli([
                "agent-android",
                "--mock",
                "--allow-control",
                "--runtime-dir",
                rt,
                "vdisplay",
                op,
                "--display-id",
                &did,
            ])
            .unwrap();
            let res = dispatch_command(Arc::clone(&client_ctl), &vd_cli, None)
                .await
                .unwrap();
            assert_eq!(res["ok"], true, "{op}: {res}");
        }

        // 6. fleet routes through DriverRegistry + AndroidDriver + run_fleet_with_registry.
        let fleet_cli = parse_cli([
            "agent-android",
            "--mock",
            "--runtime-dir",
            rt,
            "fleet",
            "status",
            "--serials",
            "mock-1,emulator-5554",
        ])
        .unwrap();
        let fleet_res = dispatch_command(Arc::clone(&client_ro), &fleet_cli, None)
            .await
            .unwrap();
        assert_eq!(fleet_res["ok"], true, "{fleet_res}");
        assert_eq!(fleet_res["total"], 2);
        assert_eq!(fleet_res["passed"], 2);
        assert_eq!(fleet_res["drivers"][0]["platform"], "android");
        assert_eq!(fleet_res["drivers"][1]["platform"], "android_emulator");

        // 7. estop trigger/status/--clear and quarantine status/clear gates.
        let estop_trig = parse_cli([
            "agent-android",
            "--mock",
            "--runtime-dir",
            rt,
            "estop",
            "--reason",
            "cli test",
        ])
        .unwrap();
        assert_eq!(
            cli_to_daemon_rpc(&estop_trig, None).unwrap().unwrap().0,
            "estop_trigger"
        );
        let trig_res = dispatch_command(Arc::clone(&client_ro), &estop_trig, None)
            .await
            .unwrap();
        assert_eq!(trig_res["ok"], true);
        assert!(tmp.path().join("estop.json").exists());

        let estop_st = parse_cli([
            "agent-android",
            "--mock",
            "--runtime-dir",
            rt,
            "estop",
            "--status",
        ])
        .unwrap();
        assert_eq!(
            cli_to_daemon_rpc(&estop_st, None).unwrap().unwrap().0,
            "estop_status"
        );
        let st_res = dispatch_command(Arc::clone(&client_ro), &estop_st, None)
            .await
            .unwrap();
        assert_eq!(st_res["active"], true);

        let estop_clr = parse_cli([
            "agent-android",
            "--mock",
            "--runtime-dir",
            rt,
            "estop",
            "--clear",
        ])
        .unwrap();
        assert!(cli_to_daemon_rpc(&estop_clr, None).is_none());
        assert!(authorize_operator_resume(false, false, || Ok(true)).is_err());
        authorize_operator_resume(true, true, || Ok(true)).unwrap();
        match agent_android_core::verify_current_process_not_agent_descendant() {
            Ok(_) => {
                let clr = client_ro.estop_clear_local().unwrap();
                assert_eq!(clr["active"], false);
            }
            Err(_) => {
                let err = client_ro.estop_clear_local().unwrap_err();
                assert_eq!(err.code(), "AGENT_SELF_APPROVAL_BLOCKED");
            }
        }

        let q_st = parse_cli([
            "agent-android",
            "--mock",
            "--runtime-dir",
            rt,
            "quarantine",
            "status",
        ])
        .unwrap();
        assert_eq!(
            cli_to_daemon_rpc(&q_st, None).unwrap().unwrap().0,
            "quarantine_status"
        );
        let q_res = dispatch_command(Arc::clone(&client_ro), &q_st, None)
            .await
            .unwrap();
        assert_eq!(q_res["ok"], true);

        let q_clr = parse_cli([
            "agent-android",
            "--mock",
            "--runtime-dir",
            rt,
            "quarantine",
            "clear",
        ])
        .unwrap();
        assert!(cli_to_daemon_rpc(&q_clr, None).is_none());
        authorize_operator_resume(true, true, || Ok(true)).unwrap();
        match agent_android_core::verify_current_process_not_agent_descendant() {
            Ok(_) => {
                let clr = client_ro.quarantine_clear_local(None).unwrap();
                assert_eq!(clr["quarantined"], false);
            }
            Err(_) => {
                let err = client_ro.quarantine_clear_local(None).unwrap_err();
                assert_eq!(err.code(), "AGENT_SELF_APPROVAL_BLOCKED");
            }
        }
    }

    #[tokio::test]
    async fn wave2b_fleet_per_device_client_isolation_say_local_observe_thumb_audio_source_and_daemon_uid()
     {
        let tmp = tempfile::tempdir().unwrap();
        let rt = tmp.path().to_str().unwrap();

        // 1. fleet qa and fleet flow isolate per-device AndroidClient instances in mock mode.
        let client_ro = Arc::new(AndroidClient::mock(
            false,
            false,
            false,
            None,
            Some(tmp.path()),
        ));
        let fleet_qa = parse_cli([
            "agent-android",
            "--mock",
            "--runtime-dir",
            rt,
            "fleet",
            "qa",
            "--serials",
            "dev-a,dev-b",
            "--max-concurrency",
            "2",
        ])
        .unwrap();
        let qa_res = dispatch_command(Arc::clone(&client_ro), &fleet_qa, None)
            .await
            .unwrap();
        assert_eq!(qa_res["ok"], true, "{qa_res}");
        assert_eq!(qa_res["total"], 2);
        assert_eq!(qa_res["passed"], 2);

        let flow_path = tmp.path().join("fleet_flow.yaml");
        std::fs::write(
            &flow_path,
            "name: fleet_isolation\nsteps:\n  - action: status\n",
        )
        .unwrap();
        let fleet_flow = parse_cli([
            "agent-android",
            "--mock",
            "--runtime-dir",
            rt,
            "fleet",
            "flow",
            "--serials",
            "dev-a,dev-b",
            "--max-concurrency",
            "2",
            "--file",
            flow_path.to_str().unwrap(),
        ])
        .unwrap();
        let flow_res = dispatch_command(Arc::clone(&client_ro), &fleet_flow, None)
            .await
            .unwrap();
        assert_eq!(flow_res["ok"], true, "{flow_res}");
        assert_eq!(flow_res["total"], 2);
        assert_eq!(flow_res["passed"], 2);
        let devices = flow_res["devices"].as_array().unwrap();
        assert_eq!(devices.len(), 2);
        assert_eq!(devices[0]["serial"], "dev-a");
        assert_eq!(devices[1]["serial"], "dev-b");

        // 2. say never routes over daemon RPC and writes directly to local SteeringQueue.
        let say_cli = parse_cli([
            "agent-android",
            "--mock",
            "--runtime-dir",
            rt,
            "say",
            "Pause for OTP",
        ])
        .unwrap();
        assert!(cli_to_daemon_rpc(&say_cli, None).is_none());
        let say_res = dispatch_command(Arc::clone(&client_ro), &say_cli, None)
            .await
            .unwrap();
        assert_eq!(say_res["ok"], true);
        assert_eq!(say_res["message"]["text"], "Pause for OTP");
        assert_eq!(say_res["message"]["source"], "cli");
        let peeked = SteeringQueue::new(tmp.path().to_path_buf()).peek().unwrap();
        assert_eq!(peeked.len(), 1);
        assert_eq!(peeked[0].text, "Pause for OTP");

        // 3. observe --include-thumbnail forwards to RPC and direct ObserveOptions.
        let obs_cli = parse_cli([
            "agent-android",
            "--mock",
            "--runtime-dir",
            rt,
            "observe",
            "--include-thumbnail",
        ])
        .unwrap();
        let (obs_method, obs_params) = cli_to_daemon_rpc(&obs_cli, None).unwrap().unwrap();
        assert_eq!(obs_method, "observe");
        assert_eq!(obs_params["include_thumbnail"], true);
        let obs_res = dispatch_command(Arc::clone(&client_ro), &obs_cli, None)
            .await
            .unwrap();
        assert_eq!(obs_res["ok"], true);

        // 4. audio --source forwards source in RPC JSON.
        let audio_cli = parse_cli([
            "agent-android",
            "--mock",
            "--runtime-dir",
            rt,
            "audio",
            "--duration-ms",
            "500",
            "--source",
            "playback",
        ])
        .unwrap();
        let (audio_method, audio_params) = cli_to_daemon_rpc(&audio_cli, None).unwrap().unwrap();
        assert_eq!(audio_method, "audio_listen");
        assert_eq!(audio_params["duration_ms"], 500);
        assert_eq!(audio_params["source"], "playback");

        // 5. daemon start --operator-uid parses cleanly.
        let daemon_cli =
            parse_cli(["agent-android", "daemon", "start", "--operator-uid", "1000"]).unwrap();
        match daemon_cli.command {
            Commands::Daemon {
                action,
                operator_uid,
                ..
            } => {
                assert_eq!(action, "start");
                assert_eq!(operator_uid, Some(1000));
            }
            other => panic!("unexpected command: {other:?}"),
        }
    }

    #[tokio::test]
    async fn v081_cli_flow_subfile_ground_visual_reactive_dag_otg_and_mirror_video_stream() {
        let tmp = tempfile::tempdir().unwrap();
        let rt = tmp.path().to_str().unwrap();

        // 1. CLI `flow run` loads nested `runFlow: sub/child.yaml` via `parse_flow_file`
        let sub_dir = tmp.path().join("flows").join("sub");
        std::fs::create_dir_all(&sub_dir).unwrap();
        std::fs::write(
            sub_dir.join("child.yaml"),
            "---\n- assertVisible: \"Wi-Fi\"\n",
        )
        .unwrap();
        let main_flow = tmp.path().join("flows").join("main.yaml");
        std::fs::write(
            &main_flow,
            "name: Nested CLI Flow\n---\n- runFlow: sub/child.yaml\n",
        )
        .unwrap();
        let client_ro = Arc::new(AndroidClient::mock(
            false,
            false,
            false,
            None,
            Some(tmp.path()),
        ));
        let flow_res = run_flow_command(&client_ro, None, None, &main_flow, &[], None, None, false)
            .await
            .unwrap();
        assert_eq!(flow_res["ok"], true);
        assert_eq!(flow_res["passed_steps"], 1);

        // 2. Read-only CLI guard refuses ground-visual --execute, vision-dag --execute, and otg abs_touch/start_accessory
        let gv = parse_cli([
            "agent-android",
            "--mock",
            "--runtime-dir",
            rt,
            "ground-visual",
            "--goal",
            "Tap Wi-Fi",
            "--allow-vlm",
            "--execute",
        ])
        .unwrap();
        assert_eq!(
            enforce_cli_local_control(&gv).unwrap_err().code(),
            "CONTROL_DISABLED"
        );

        let otg_abs = parse_cli([
            "agent-android",
            "--mock",
            "--runtime-dir",
            rt,
            "otg",
            "abs_touch",
            "--x",
            "12000",
            "--y",
            "16000",
        ])
        .unwrap();
        assert_eq!(
            enforce_cli_local_control(&otg_abs).unwrap_err().code(),
            "CONTROL_DISABLED"
        );

        let dag_exec = parse_cli([
            "agent-android",
            "--mock",
            "--runtime-dir",
            rt,
            "vision-dag",
            "--file",
            main_flow.to_str().unwrap(),
            "--execute",
        ])
        .unwrap();
        assert_eq!(
            enforce_cli_local_control(&dag_exec).unwrap_err().code(),
            "CONTROL_DISABLED"
        );

        // 3. serve-mirror --video-stream --video-codec h265 parses cleanly
        let mirror_cli = parse_cli([
            "agent-android",
            "serve-mirror",
            "--video-stream",
            "--video-codec",
            "h265",
        ])
        .unwrap();
        match mirror_cli.command {
            Commands::ServeMirror {
                video_stream,
                ref video_codec,
                ..
            } => {
                assert!(video_stream);
                assert_eq!(video_codec, "h265");
            }
            other => panic!("unexpected {other:?}"),
        }

        // 4. --approval-mode, --approval-receipt, and operator `approvals` CLI parse & bypass daemon
        let app_cli = parse_cli([
            "agent-android",
            "--mock",
            "--allow-control",
            "--approval-mode",
            "broker_required",
            "--approval-receipt",
            "{\"receipt_id\":\"r1\"}",
            "tap",
            "100",
            "200",
        ])
        .unwrap();
        assert!(has_strict_local_override(&app_cli));
        assert_eq!(app_cli.approval_mode.as_deref(), Some("broker_required"));
        assert!(app_cli.approval_receipt.is_some());

        let approvals_cli =
            parse_cli(["agent-android", "--runtime-dir", rt, "approvals", "list"]).unwrap();
        assert!(cli_to_daemon_rpc(&approvals_cli, None).is_none());
        let approvals_client = build_client(&approvals_cli, tmp.path());
        let list_out = dispatch_command(approvals_client, &approvals_cli, None)
            .await
            .unwrap();
        assert_eq!(list_out["ok"], true);
        assert_eq!(list_out["pending_count"], 0);
    }

    #[tokio::test]
    async fn cli_fixes_control_gates_exit_codes_call_guard_add_mcp_and_receipts() {
        // 1. enforce_cli_local_control covers PairWifi, mutating Connect ops, and Lock(release --end-keep-awake)
        for argv in [
            vec!["agent-android", "pair-wifi", "192.168.1.5:37000", "123456"],
            vec!["agent-android", "connect", "connect", "192.168.1.5:5555"],
            vec!["agent-android", "connect", "connect-mdns"],
            vec!["agent-android", "connect", "disconnect", "192.168.1.5:5555"],
            vec!["agent-android", "connect", "remove", "192.168.1.5:5555"],
            vec!["agent-android", "connect", "enable-tcpip"],
            vec!["agent-android", "connect", "switch-usb"],
            vec!["agent-android", "connect", "pair", "192.168.1.5:37000"],
            vec!["agent-android", "lock", "release", "--end-keep-awake"],
        ] {
            let cli = parse_cli(argv.clone()).unwrap();
            let err = enforce_cli_local_control(&cli).unwrap_err();
            assert_eq!(err.code(), "CONTROL_DISABLED", "failed for {argv:?}");
        }
        // Read-only variants remain allowed
        assert!(
            enforce_cli_local_control(&parse_cli(["agent-android", "connect", "list"]).unwrap())
                .is_ok()
        );
        assert!(
            enforce_cli_local_control(&parse_cli(["agent-android", "lock", "release"]).unwrap())
                .is_ok()
        );

        // 2. finish_result returns EXIT_UNKNOWN (2) for outcome=unknown and EXIT_POLICY (3) for all policy codes
        let dummy_cli = parse_cli(["agent-android", "status"]).unwrap();
        assert_eq!(
            finish_result(
                "act",
                Ok(json!({ "ok": false, "outcome": "unknown", "error": "TRANSPORT_TIMEOUT" })),
                &dummy_cli
            ),
            EXIT_UNKNOWN
        );
        for policy_code in [
            "APPROVAL_REQUIRED",
            "APPROVAL_RECEIPT_REQUIRED",
            "APPROVAL_DENIED_BY_POLICY",
            "RATE_LIMITED",
            "SESSION_TAINTED",
            "EPOCH_MISMATCH",
            "SECRET_NOT_FOUND",
            "INPUT_QUARANTINED",
            "ESTOP_ACTIVE",
            "FLAG_SECURE_BLOCKED",
            "AGENT_SELF_APPROVAL_BLOCKED",
            "UNSAFE_OUTPUT_PATH",
        ] {
            assert_eq!(
                finish_result(
                    "act",
                    Ok(json!({ "ok": false, "outcome": "not_sent", "error": policy_code })),
                    &dummy_cli
                ),
                EXIT_POLICY,
                "expected EXIT_POLICY for {policy_code}"
            );
        }

        // 3. Act & Tap default call_guard=true and support explicit --call-guard=false
        let tap_default = parse_cli(["agent-android", "tap", "10", "20"]).unwrap();
        assert!(matches!(
            tap_default.command,
            Commands::Tap {
                call_guard: true,
                ..
            }
        ));
        let tap_off =
            parse_cli(["agent-android", "tap", "10", "20", "--call-guard=false"]).unwrap();
        assert!(matches!(
            tap_off.command,
            Commands::Tap {
                call_guard: false,
                ..
            }
        ));
        let act_default =
            parse_cli(["agent-android", "act", "tap", "--x", "1", "--y", "2"]).unwrap();
        assert!(matches!(
            act_default.command,
            Commands::Act {
                call_guard: true,
                ..
            }
        ));
        let act_off = parse_cli([
            "agent-android",
            "act",
            "tap",
            "--x",
            "1",
            "--y",
            "2",
            "--call-guard=false",
        ])
        .unwrap();
        assert!(matches!(
            act_off.command,
            Commands::Act {
                call_guard: false,
                ..
            }
        ));

        // 4. Global --dry-run works before OR after `add-mcp` and --project-dir is exposed
        let add_before = parse_cli([
            "agent-android",
            "--dry-run",
            "add-mcp",
            "claude",
            "--project-dir",
            "/tmp/myproj",
        ])
        .unwrap();
        assert!(add_before.dry_run);
        assert!(matches!(
            add_before.command,
            Commands::AddMcp { ref project_dir, .. } if project_dir.as_deref() == Some(Path::new("/tmp/myproj"))
        ));
        let add_after = parse_cli(["agent-android", "add-mcp", "cursor", "--dry-run"]).unwrap();
        assert!(add_after.dry_run);

        // 5. ground-visual & vision-dag thread --confirm-risky & --control-epoch into daemon RPC
        let gv = parse_cli([
            "agent-android",
            "--allow-control",
            "ground-visual",
            "--goal",
            "tap ok",
            "--allow-vlm",
            "--execute",
            "--confirm-risky",
            "--control-epoch",
            "7",
        ])
        .unwrap();
        let (gv_method, gv_params) = cli_to_daemon_rpc(&gv, None).unwrap().unwrap();
        assert_eq!(gv_method, "visual_ground");
        assert_eq!(gv_params["confirm_risky"], true);
        assert_eq!(gv_params["control_epoch"], 7);

        let tmp = tempfile::tempdir().unwrap();
        let dag_file = tmp.path().join("dag.json");
        std::fs::write(&dag_file, r#"{"nodes":{"entry":{"action":"noop"}}}"#).unwrap();
        let vd = parse_cli([
            "agent-android",
            "--allow-control",
            "vision-dag",
            "--file",
            dag_file.to_str().unwrap(),
            "--execute",
            "--confirm-risky",
            "--control-epoch",
            "9",
        ])
        .unwrap();
        let (vd_method, vd_params) = cli_to_daemon_rpc(&vd, None).unwrap().unwrap();
        assert_eq!(vd_method, "vision_dag");
        assert_eq!(vd_params["confirm_risky"], true);
        assert_eq!(vd_params["control_epoch"], 9);

        // 6. All mutating subcommands route through run_cli_act (malformed --approval-receipt fails with INVALID_PARAMS)
        let rt = tmp.path().to_str().unwrap();
        for argv in [
            vec![
                "agent-android",
                "--mock",
                "--allow-control",
                "--runtime-dir",
                rt,
                "--approval-receipt",
                "not-json",
                "fill",
                "@e1",
                "hello",
            ],
            vec![
                "agent-android",
                "--mock",
                "--allow-control",
                "--runtime-dir",
                rt,
                "--approval-receipt",
                "not-json",
                "type",
                "hello",
            ],
            vec![
                "agent-android",
                "--mock",
                "--allow-control",
                "--runtime-dir",
                rt,
                "--approval-receipt",
                "not-json",
                "swipe",
                "up",
            ],
            vec![
                "agent-android",
                "--mock",
                "--allow-control",
                "--runtime-dir",
                rt,
                "--approval-receipt",
                "not-json",
                "scroll",
                "down",
            ],
            vec![
                "agent-android",
                "--mock",
                "--allow-control",
                "--runtime-dir",
                rt,
                "--approval-receipt",
                "not-json",
                "key",
                "enter",
            ],
            vec![
                "agent-android",
                "--mock",
                "--allow-control",
                "--runtime-dir",
                rt,
                "--approval-receipt",
                "not-json",
                "button",
                "home",
            ],
            vec![
                "agent-android",
                "--mock",
                "--allow-control",
                "--runtime-dir",
                rt,
                "--approval-receipt",
                "not-json",
                "home",
            ],
            vec![
                "agent-android",
                "--mock",
                "--allow-control",
                "--runtime-dir",
                rt,
                "--approval-receipt",
                "not-json",
                "back",
            ],
            vec![
                "agent-android",
                "--mock",
                "--allow-control",
                "--runtime-dir",
                rt,
                "--approval-receipt",
                "not-json",
                "rotate",
                "portrait",
            ],
            vec![
                "agent-android",
                "--mock",
                "--allow-control",
                "--runtime-dir",
                rt,
                "--approval-receipt",
                "not-json",
                "push",
                "a.txt",
                "/data/local/tmp/a.txt",
            ],
            vec![
                "agent-android",
                "--mock",
                "--allow-control",
                "--runtime-dir",
                rt,
                "--approval-receipt",
                "not-json",
                "display-power",
                "on",
            ],
        ] {
            let cli = parse_cli(argv.clone()).unwrap();
            let client = build_client(&cli, tmp.path());
            let err = dispatch_command(client, &cli, None).await.unwrap_err();
            assert_eq!(
                err.code(),
                "INVALID_PARAMS",
                "expected receipt validation via run_cli_act for {argv:?}"
            );
        }
    }

    // ----- hardening: dispatch totality + pure-helper boundaries -----

    #[tokio::test]
    async fn dispatch_is_total_for_pre_dispatch_commands() {
        let tmp = tempfile::tempdir().unwrap();
        for args in [
            &["agent-android", "--mock", "health"][..],
            &["agent-android", "--mock", "health", "--all"][..],
            &["agent-android", "--mock", "repl"][..],
            &["agent-android", "--mock", "serve-mirror"][..],
            &["agent-android", "--mock", "schema"][..],
        ] {
            let cli = parse_cli(args).unwrap();
            let client = build_client(&cli, tmp.path());
            let err = dispatch_command(client, &cli, None).await.unwrap_err();
            assert_eq!(err.code(), "INVALID_PARAMS", "args={args:?}");
            assert!(!err.to_string().is_empty());
        }
    }

    #[test]
    fn pure_helpers_boundary_cases() {
        // parse_var_pairs: duplicates last-wins, empty value allowed, junk rejected.
        let m = parse_var_pairs(&["A=1".into(), "A=2".into(), "B=".into()]).unwrap();
        assert_eq!(m.get("A").map(String::as_str), Some("2"));
        assert_eq!(m.get("B").map(String::as_str), Some(""));
        assert!(parse_var_pairs(&["NOEQUALS".into()]).is_err());
        assert!(parse_var_pairs(&[]).unwrap().is_empty());
        let kor = parse_var_pairs(&["키=값".into()]).unwrap();
        assert_eq!(kor.get("키").map(String::as_str), Some("값"));

        // parse_touch_plan_json / parse_match_order empty-input defaults.
        assert!(parse_touch_plan_json(None).unwrap().is_none());
        assert!(parse_touch_plan_json(Some("  ")).unwrap().is_none());
        assert!(parse_touch_plan_json(Some("{bad")).is_err());
        assert_eq!(parse_match_order(None).unwrap(), MatchOrder::Score);
        assert_eq!(parse_match_order(Some(" SCORE ")).unwrap(), MatchOrder::Score);
        assert!(parse_match_order(Some("diagonal")).is_err());

        // is_resume_confirmation accepts only explicit yes spellings.
        for yes in ["y", "Y", " yes ", "YES", "resume", "ReSuMe"] {
            assert!(is_resume_confirmation(yes), "{yes:?}");
        }
        for no in ["", "n", "no", "yes please", "yess", "1", "r"] {
            assert!(!is_resume_confirmation(no), "{no:?}");
        }

        // parse_cli_approval_receipt: blank is None, junk is an error, never a panic.
        assert!(parse_cli_approval_receipt(None).unwrap().is_none());
        assert!(parse_cli_approval_receipt(Some("   ")).unwrap().is_none());
        assert!(parse_cli_approval_receipt(Some("not-json")).is_err());
        assert!(parse_cli_approval_receipt(Some("@/nonexistent/receipt.json")).is_err());
    }

    #[test]
    fn region_and_bench_category_edges() {
        let r = parse_region("0,0,4294967295,1").unwrap();
        assert_eq!((r.x, r.y, r.width, r.height), (0, 0, u32::MAX, 1));
        let spaced = parse_region(" 10 , 20 , 30 , 40 ").unwrap();
        assert_eq!((spaced.x, spaced.y, spaced.width, spaced.height), (10, 20, 30, 40));
        for bad in ["", "1,2,3", "1,2,3,4,5", "1,2,3,-4", "1,2,3,4294967296", "a,b,c,d", "1,,3,4"] {
            assert!(parse_region(bad).is_err(), "region={bad:?}");
        }
        assert!(matches!(
            parse_bench_category("contacts").unwrap(),
            BenchCategory::Contacts
        ));
        assert!(matches!(
            parse_bench_category("finance-ledger").unwrap(),
            BenchCategory::FinanceLedger
        ));
        assert!(parse_bench_category("CONTACTS").is_ok());
        assert!(parse_bench_category("full-eval").is_err());
        assert!(parse_bench_category("eval").is_err());
        assert!(parse_bench_category("").is_err());
    }
}
