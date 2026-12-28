//! Async Source-of-Truth `AndroidClient` orchestrating perception, safety guards,
//! control actions, flows, captures, control locks, and daemon RPC dispatch.

mod act;
mod act_device;
pub(crate) mod approval_picture;
mod helpers;
pub(crate) use helpers::is_press_keycode;
mod observe;
mod resident;
mod rpc;
#[cfg(test)]
mod tests;
mod wait;

use self::helpers::*;
pub use self::helpers::{
    WifiDeviceRecord, adaptive_swipe_duration, evict_stale_wifi_records_by_boot_count,
    format_human, parse_adb_tls_port, pick_unoccluded_tap_point, shown,
};
pub use self::resident::ResidentSession;
pub(crate) use self::resident::{SESSIONS_DIR, recorded_secret_fields, unix_secs};

pub(crate) fn parse_generation_pinned_ref(raw: &str) -> (&str, Option<u64>) {
    self::helpers::parse_generation_pinned_ref(raw)
}

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use agent_android_protocol::{
    AdbClient, AoaControlTransport, AoaHidSessionPool, AxBounds, AxNode, INPUT_FAST_ACTION_DOWN,
    INPUT_FAST_ACTION_MOVE, INPUT_FAST_KIND_RELEASE_ALL, INPUT_FAST_KIND_TOUCH, InputFastEvent,
    LogcatCapture, MockAoaTransport, NusbAoaTransport, ProtocolResult, ScreenRecorder, VideoCodec,
    direct_adb_env_enabled,
};
use agent_android_vision::{FrameOcrCache, MatchOrder, RegionCrop, UiElement};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::approval::{APPROVALS_FILENAME, ApprovalBroker};
use crate::backend::{AdbBackend, AndroidBackend, MockAndroidBackend};
use crate::control_lock::{ControlLock, KeepAwakeManager};
use crate::error::{CoreError, CoreResult, Outcome};
use crate::estop::EstopController;
use crate::eval::Postcondition;
use crate::journal::{Dispatch, ExecutionJournal, TURN_WAIT, TaintTracker};
use crate::policy::ControlPolicy;
use crate::privacy::{PseudonymStore, RedactionMode};
use crate::quarantine::HIDInputQuarantine;
use crate::runtime_paths::{create_missing_private_dirs, resolve_runtime_dir};
use crate::secrets::{CompositeSecretProvider, SecretProvider};
use crate::state_journal::SettingsJournal;
use crate::steering::SteeringQueue;
use crate::steering::TakeoverObservationGuard;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ObserveOptions {
    pub serial: Option<String>,
    pub output_path: Option<String>,
    pub elements_mode: Option<String>,
    pub ocr_lang: Option<String>,
    pub max_dim: Option<u32>,
    pub region: Option<RegionCrop>,
    #[serde(default)]
    pub grid: bool,
    pub grid_step: Option<u32>,
    #[serde(default)]
    pub som: bool,
    #[serde(default)]
    pub wait_stable: bool,
    pub stable_timeout: Option<f64>,
    pub stable_settle: Option<f64>,
    #[serde(default)]
    pub include_diff: bool,
    #[serde(default)]
    pub include_image: bool,
    pub image_format: Option<String>,
    pub image_quality: Option<u8>,
    #[serde(default)]
    pub point_coords: bool,
    #[serde(default)]
    pub include_base64: bool,
    #[serde(default)]
    pub prefer_png: bool,
    #[serde(default)]
    pub restrict_output_to_runtime: bool,
    /// Enable local PII redaction + coordinated visual screenshot masking (or set `AGENT_ANDROID_PRIVACY_MODE=1`).
    pub privacy_redact: Option<bool>,
    /// Use session-scoped reversible pseudonyms (`<EMAIL#xxxxx>`) instead of `[REDACTED:*]`.
    #[serde(default)]
    pub privacy_pseudonymize: bool,
    /// Optional target display ID (e.g. headless VirtualDisplay).
    #[serde(default)]
    pub display_id: Option<u32>,
    /// Synthesize a privacy-redacted AX wireframe PNG when non-sensitive (never bypasses FLAG_SECURE).
    #[serde(default)]
    pub wireframe: bool,
    /// Attach an opt-in low-res JPEG thumbnail to the execution journal (never on sensitive/secure screens).
    #[serde(default)]
    pub include_thumbnail: bool,
    /// Optional scrcpy video codec (`h264`, `h265`/`hevc`, `av1`).
    #[serde(default)]
    pub video_codec: Option<String>,
    /// Optional host video decoder preference (`auto`, `pure_rust_h264`, `ffmpeg_vaapi`, `ffmpeg_video_toolbox`, `ffmpeg_nvdec`, `ffmpeg_software`).
    #[serde(default)]
    pub decoder_preference: Option<String>,
    /// Optional scrcpy camera facing (`front`, `back`, `external`) to mirror camera instead of display.
    #[serde(default)]
    pub camera_facing: Option<String>,
    /// Optional scrcpy camera ID (`0`, `1`, ...).
    #[serde(default)]
    pub camera_id: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FindVisualOptions {
    pub serial: Option<String>,
    pub template_path: Option<String>,
    #[serde(default)]
    pub template_paths: Vec<String>,
    pub color_rgb: Option<String>,
    pub tolerance: Option<u8>,
    pub min_score: Option<f64>,
    pub max_matches: Option<usize>,
    pub display_id: Option<u32>,
    #[serde(default)]
    pub restrict_template_to_runtime: bool,
    pub method: Option<String>,
    #[serde(default)]
    pub multi: bool,
    #[serde(default)]
    pub green_mask: bool,
    pub scale_ref_width: Option<u32>,
    #[serde(default)]
    pub homography: bool,
    #[serde(default)]
    pub order_by: MatchOrder,
    #[serde(default)]
    pub result_index: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AndroidAction {
    pub action: String,
    pub serial: Option<String>,
    pub x: Option<f64>,
    pub y: Option<f64>,
    pub x2: Option<f64>,
    pub y2: Option<f64>,
    pub coord_space: Option<String>,
    #[serde(rename = "ref")]
    pub element_ref: Option<String>,
    pub selector: Option<Value>,
    pub label: Option<String>,
    pub text: Option<String>,
    pub direction: Option<String>,
    pub duration: Option<f64>,
    pub hold: Option<f64>,
    pub key: Option<String>,
    pub button: Option<String>,
    pub count: Option<u32>,
    pub package: Option<String>,
    pub component: Option<String>,
    pub uri: Option<String>,
    #[serde(default)]
    pub kill_existing: bool,
    #[serde(default)]
    pub clear_task: bool,
    #[serde(default)]
    pub dismiss_ime: Option<bool>,
    pub type_method: Option<String>,
    #[serde(default)]
    pub clear: bool,
    #[serde(default)]
    pub submit: bool,
    #[serde(default)]
    pub verify: bool,
    pub until: Option<Value>,
    pub max_steps: Option<usize>,
    pub observation_id: Option<String>,
    #[serde(default)]
    pub confirm_risky: bool,
    #[serde(default = "default_true")]
    pub call_guard: bool,
    #[serde(default)]
    pub banner_guard: bool,
    #[serde(default)]
    pub observe_after: bool,
    pub observe_delay: Option<f64>,
    pub observe_output_path: Option<String>,
    #[serde(default)]
    pub restrict_output_to_runtime: bool,
    #[serde(default)]
    pub som: bool,
    pub scale: Option<f64>,
    pub steps: Option<usize>,
    pub display_id: Option<u32>,
    #[serde(default)]
    pub width: Option<u32>,
    #[serde(default)]
    pub height: Option<u32>,
    #[serde(default)]
    pub dpi: Option<u32>,
    pub request_id: Option<String>,
    pub local_path: Option<String>,
    pub remote_path: Option<String>,
    pub session_key: Option<String>,
    #[serde(default)]
    pub power_on: Option<bool>,
    /// Optional fencing token from `control_lock`; a stale epoch fails closed with `EPOCH_MISMATCH`.
    #[serde(default)]
    pub control_epoch: Option<u64>,
    /// Slider target value (`set_slider`) or raw progress value.
    #[serde(default)]
    pub value: Option<f64>,
    /// Slider target percentage `0..=100` (`set_slider`).
    #[serde(default)]
    pub percent: Option<f64>,
    /// Explicit multi-finger touch plan (`multi_touch`).
    #[serde(default)]
    pub touch_plan: Option<agent_android_protocol::TouchPlan>,
    /// Relative mouse X delta (`uhid_mouse`, `-127..=127`).
    #[serde(default)]
    pub dx: Option<i32>,
    /// Relative mouse Y delta (`uhid_mouse`, `-127..=127`).
    #[serde(default)]
    pub dy: Option<i32>,
    /// Vertical scroll wheel delta (`uhid_mouse`, `-127..=127`).
    #[serde(default)]
    pub wheel: Option<i32>,
    /// Horizontal pan delta (`uhid_mouse`, `-127..=127`).
    #[serde(default)]
    pub pan: Option<i32>,
    /// HID mouse button bitmask (`uhid_mouse`).
    #[serde(default)]
    pub buttons: Option<u8>,
    /// Optional single-use human approval token issued by `ApprovalBroker`.
    #[serde(default)]
    pub approval_token: Option<String>,
    /// Optional cryptographic HMAC-bound single-use [`crate::approval::ApprovalReceipt`] required
    /// when `AGENT_ANDROID_APPROVAL_MODE=broker_required`.
    #[serde(default)]
    pub approval_receipt: Option<crate::approval::ApprovalReceipt>,
    /// Internal flag for `fill_secret`: forbid clipboard/argv transports and skip pseudonym substitution.
    #[serde(default)]
    pub no_clipboard_no_argv: bool,
    /// Set by `fill_secret` only, never read from a caller: an approval binds to this alias
    /// instead of the secret text.
    #[serde(default, skip_deserializing, skip_serializing_if = "Option::is_none")]
    pub secret_alias: Option<String>,
}

impl Default for AndroidAction {
    fn default() -> Self {
        Self {
            action: String::new(),
            serial: None,
            x: None,
            y: None,
            x2: None,
            y2: None,
            coord_space: None,
            element_ref: None,
            selector: None,
            label: None,
            text: None,
            direction: None,
            duration: None,
            hold: None,
            key: None,
            button: None,
            count: None,
            package: None,
            component: None,
            uri: None,
            kill_existing: false,
            clear_task: false,
            dismiss_ime: None,
            type_method: None,
            clear: false,
            submit: false,
            verify: false,
            until: None,
            max_steps: None,
            observation_id: None,
            confirm_risky: false,
            call_guard: true,
            banner_guard: false,
            observe_after: false,
            observe_delay: None,
            observe_output_path: None,
            restrict_output_to_runtime: false,
            som: false,
            scale: None,
            steps: None,
            display_id: None,
            width: None,
            height: None,
            dpi: None,
            request_id: None,
            local_path: None,
            remote_path: None,
            session_key: None,
            power_on: None,
            control_epoch: None,
            value: None,
            percent: None,
            touch_plan: None,
            dx: None,
            dy: None,
            wheel: None,
            pan: None,
            buttons: None,
            approval_token: None,
            approval_receipt: None,
            no_clipboard_no_argv: false,
            secret_alias: None,
        }
    }
}

/// Zero-touch secret injection request (`fill_secret`): the caller only ever names a secret
/// `alias`; the raw value is resolved host-side and is never echoed, logged or journaled.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FillSecretRequest {
    pub alias: String,
    /// Optional explicit provider name (`in_memory`, `env`, `keychain`, `cli_vault`).
    #[serde(default)]
    pub provider: Option<String>,
    /// Foreground package allowlist (exact name, or prefix when ending with `.`).
    #[serde(default)]
    pub allowed_packages: Vec<String>,
    /// Permit any foreground package that is not financial / auth / keyguard / SystemUI.
    #[serde(default)]
    pub allow_any_non_sensitive: bool,
    #[serde(default, alias = "ref")]
    pub target_ref: Option<String>,
    #[serde(default)]
    pub selector: Option<String>,
    #[serde(default)]
    pub x: Option<f64>,
    #[serde(default)]
    pub y: Option<f64>,
    #[serde(default)]
    pub clear: bool,
    #[serde(default)]
    pub submit: bool,
    #[serde(default)]
    pub observation_id: Option<String>,
    #[serde(default)]
    pub serial: Option<String>,
    #[serde(default)]
    pub session_key: Option<String>,
    #[serde(default)]
    pub control_epoch: Option<u64>,
    /// Approves the press that `submit` makes on a payment or sign-in screen.
    #[serde(default)]
    pub confirm_risky: bool,
    /// Receipt for the same under `broker_required`.
    #[serde(default)]
    pub approval_receipt: Option<crate::approval::ApprovalReceipt>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct WaitOptions {
    pub serial: Option<String>,
    pub text: Option<String>,
    pub gone_text: Option<String>,
    pub selector: Option<Value>,
    pub screen_changed: Option<bool>,
    pub since_observation_id: Option<String>,
    /// Optional composable `AND`/`OR`/`NOT` multi-signal postcondition AST.
    pub condition: Option<Postcondition>,
    #[serde(default)]
    pub display_id: Option<u32>,
    pub timeout: Option<f64>,
    pub interval: Option<f64>,
    /// Foreground package must match (exact or dot-boundary prefix).
    #[serde(default)]
    pub package: Option<String>,
    /// Resource-id selector shorthand (`id=<value>`).
    #[serde(default)]
    pub id: Option<String>,
    /// Require the match to hold stably for this many milliseconds.
    #[serde(default)]
    pub stable_ms: Option<u64>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct WaitAuthOptions {
    pub serial: Option<String>,
    #[serde(default)]
    pub until_unlocked: bool,
    #[serde(default)]
    pub expect_text: Option<String>,
    #[serde(default)]
    pub expect_selector: Option<Value>,
    pub timeout: Option<f64>,
    pub interval: Option<f64>,
    pub settle: Option<f64>,
}

/// Zero-screenshot readiness wait options (`android_wait_ready` / `wait-ready`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WaitReadyOptions {
    pub serial: Option<String>,
    pub session_key: Option<String>,
    pub owner: Option<String>,
    pub reason: Option<String>,
    pub ttl: Option<u64>,
    #[serde(default = "default_true")]
    pub wait_lock: bool,
    #[serde(default = "default_true")]
    pub wait_unlocked: bool,
    #[serde(default = "default_true")]
    pub wait_unpaused: bool,
    #[serde(default = "default_true")]
    pub avoid_sensitive_apps: bool,
    pub gone_package: Option<String>,
    #[serde(default)]
    pub gone_packages: Vec<String>,
    #[serde(default)]
    pub auto_acquire: bool,
    #[serde(default)]
    pub control_epoch: Option<u64>,
    pub timeout: Option<f64>,
    pub interval: Option<f64>,
}

impl Default for WaitReadyOptions {
    fn default() -> Self {
        Self {
            serial: None,
            session_key: None,
            owner: None,
            reason: None,
            ttl: None,
            wait_lock: true,
            wait_unlocked: true,
            wait_unpaused: true,
            avoid_sensitive_apps: true,
            gone_package: None,
            gone_packages: Vec::new(),
            auto_acquire: false,
            control_epoch: None,
            timeout: None,
            interval: None,
        }
    }
}

fn default_true() -> bool {
    true
}

/// Quarantine key of a call whose device nobody knows.
const UNKNOWN_SERIAL: &str = "default";

#[derive(Debug, Clone)]
struct CachedObservation {
    observation_id: String,
    refs_generation: u64,
    takeover_gen: u64,
    sha256: String,
    width: u32,
    height: u32,
    elements: Vec<UiElement>,
    ax_nodes: Vec<AxNode>,
    ime_bounds: Option<AxBounds>,
    /// How `elements` and `ax_nodes` were redacted, to read a later screen the same way.
    redaction: Option<RedactionMode>,
}

/// Monotonic cross-snapshot `@eN` ref stabilizer: preserves `@eN` across observations for
/// identical UI elements and records retired refs for typed `stale_cause` diagnostics.
#[derive(Debug, Default)]
struct RefStabilizer {
    next_id: u64,
    active: HashMap<String, String>,
    retired: HashSet<String>,
    issued: HashSet<String>,
}

impl RefStabilizer {
    /// `nodes` are what `elements` were made from: an element whose name was hidden keeps its
    /// ref only while the hidden name stays the same.
    fn stabilize(&mut self, elements: &mut [UiElement], nodes: &[AxNode]) {
        let hidden: HashMap<(i32, i32, i32, i32), u64> = nodes
            .iter()
            .filter(|n| n.masked_identity != 0)
            .map(|n| {
                let b = n.bounds;
                ((b.x, b.y, b.width, b.height), n.masked_identity)
            })
            .collect();
        let mut counts: HashMap<String, usize> = HashMap::new();
        let mut new_active: HashMap<String, String> = HashMap::with_capacity(elements.len());
        let mut still_present: HashSet<String> = HashSet::with_capacity(elements.len());
        for el in elements.iter_mut() {
            let b = el.bounds;
            let base = format!(
                "{}|{}|{}|{}|{}",
                el.package.as_deref().unwrap_or(""),
                el.resource_id.as_deref().unwrap_or(""),
                el.role,
                el.label.trim(),
                hidden.get(&(b.x, b.y, b.width, b.height)).unwrap_or(&0)
            );
            let occ = {
                let c = counts.entry(base.clone()).or_insert(0);
                *c += 1;
                *c
            };
            let key = format!("{base}|{occ}");
            let assigned = if let Some(prev_ref) = self.active.get(&key) {
                prev_ref.clone()
            } else {
                self.next_id += 1;
                format!("@e{}", self.next_id)
            };
            self.issued.insert(assigned.clone());
            self.retired.remove(&assigned);
            still_present.insert(assigned.clone());
            new_active.insert(key, assigned.clone());
            el.element_ref = assigned;
        }
        for old_ref in self.active.values() {
            if !still_present.contains(old_ref) {
                self.retired.insert(old_ref.clone());
            }
        }
        self.active = new_active;
    }

    fn classify_missing(&self, base_ref: &str) -> &'static str {
        let norm = base_ref.to_ascii_lowercase();
        if self.retired.iter().any(|r| r.eq_ignore_ascii_case(&norm)) {
            "ref_retired"
        } else {
            "ref_unknown"
        }
    }
}

pub(super) enum AnyAoaTransport {
    Mock(MockAoaTransport),
    Usb(NusbAoaTransport),
}

impl AoaControlTransport for AnyAoaTransport {
    fn control_out(&self, request: u8, value: u16, index: u16, data: &[u8]) -> ProtocolResult<()> {
        match self {
            Self::Mock(t) => t.control_out(request, value, index, data),
            Self::Usb(t) => t.control_out(request, value, index, data),
        }
    }

    fn control_in(
        &self,
        request: u8,
        value: u16,
        index: u16,
        length: u16,
    ) -> ProtocolResult<Vec<u8>> {
        match self {
            Self::Mock(t) => t.control_in(request, value, index, length),
            Self::Usb(t) => t.control_in(request, value, index, length),
        }
    }
}

/// Embeddable async Source-of-Truth client for physical Android devices and `--mock`.
pub struct AndroidClient {
    backend: Arc<dyn AndroidBackend>,
    policy: ControlPolicy,
    runtime_dir: PathBuf,
    serial: Option<String>,
    control_lock: ControlLock,
    keep_awake: KeepAwakeManager,
    settings_journal: SettingsJournal,
    logcat: LogcatCapture,
    recorder: ScreenRecorder,
    obs_seq: AtomicU64,
    last_obs: Mutex<Option<CachedObservation>>,
    /// The device a call that names none reaches, as last asked.
    resolved_serial: Mutex<Option<String>>,
    ref_stabilizer: Mutex<RefStabilizer>,
    prior_zen: Mutex<HashMap<String, String>>,
    tree_busy_until: Mutex<Option<Instant>>,
    pseudonyms: Mutex<PseudonymStore>,
    ocr_cache: Mutex<FrameOcrCache>,
    delta_cache: agent_android_vision::ObservationDeltaCache,
    journal: Arc<ExecutionJournal>,
    taint: Arc<TaintTracker>,
    secret_provider: Arc<dyn SecretProvider>,
    require_control_epoch: bool,
    last_seen_epoch: AtomicU64,
    last_seen_session_epochs: Mutex<HashMap<String, u64>>,
    quarantine: Arc<HIDInputQuarantine>,
    estop: Arc<EstopController>,
    steering: Arc<SteeringQueue>,
    takeover_guard: Arc<TakeoverObservationGuard>,
    approval_broker: Arc<ApprovalBroker>,
    aoa_pool: Arc<Mutex<HashMap<String, AoaHidSessionPool<AnyAoaTransport>>>>,
    ilux_runtime: Result<
        android_ilux_cutover::runtime::IluxRuntime,
        android_ilux_cutover::runtime::RuntimeConfigError,
    >,
    device_action_guards: Arc<Mutex<HashMap<String, DeviceActionGuardState>>>,
    #[cfg(test)]
    skip_lineage_check_for_test: bool,
}

impl AndroidClient {
    pub fn adb(
        serial: Option<String>,
        allow_control: bool,
        strict_block: bool,
        dry_run: bool,
        lock_package: Option<String>,
        runtime_dir: Option<&Path>,
    ) -> Self {
        Self::adb_with_options(
            serial,
            allow_control,
            strict_block,
            dry_run,
            lock_package,
            runtime_dir,
            direct_adb_env_enabled(),
        )
    }

    pub fn adb_with_options(
        serial: Option<String>,
        allow_control: bool,
        strict_block: bool,
        dry_run: bool,
        lock_package: Option<String>,
        runtime_dir: Option<&Path>,
        direct_adb: bool,
    ) -> Self {
        let rt = resolve_runtime_dir(runtime_dir);
        let env_ctrl = std::env::var(crate::policy::CONTROL_ENV_VAR)
            .map(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
            .unwrap_or(false);
        let backend: Arc<dyn AndroidBackend> = Arc::new(AdbBackend::new_with_options(
            AdbClient::default(),
            rt.clone(),
            true,
            allow_control || env_ctrl,
            direct_adb || direct_adb_env_enabled(),
        ));
        Self::with_backend(
            backend,
            serial,
            allow_control,
            strict_block,
            dry_run,
            lock_package,
            rt,
        )
    }

    pub fn mock(
        allow_control: bool,
        strict_block: bool,
        dry_run: bool,
        lock_package: Option<String>,
        runtime_dir: Option<&Path>,
    ) -> Self {
        let rt = resolve_runtime_dir(runtime_dir);
        let backend: Arc<dyn AndroidBackend> = Arc::new(MockAndroidBackend::new());
        let client = Self::with_backend(
            backend,
            None,
            allow_control,
            strict_block,
            dry_run,
            lock_package,
            rt,
        );
        #[cfg(test)]
        let client = client.with_skip_lineage_check_for_test(true);
        client
    }

    pub fn with_backend(
        backend: Arc<dyn AndroidBackend>,
        serial: Option<String>,
        allow_control: bool,
        strict_block: bool,
        dry_run: bool,
        lock_package: Option<String>,
        runtime_dir: PathBuf,
    ) -> Self {
        // Created here so that no later writer leaves it with a shared default mode; a failure
        // shows up at the first write.
        let _ = create_missing_private_dirs(&runtime_dir);
        backend.bind_runtime_dir(&runtime_dir);
        let is_mock = backend.is_mock();
        let policy = ControlPolicy::from_flags(
            allow_control,
            strict_block,
            dry_run,
            lock_package,
            Some(&runtime_dir),
        );
        let control_lock = {
            let base = ControlLock::new(&runtime_dir, is_mock);
            // External coexisting lock: fleet.toml lock_file (by alias or serial) or
            // AGENT_ANDROID_EXTERNAL_LOCK_DIR. Inert when unconfigured.
            let cfg = crate::fleet_config::load_fleet_config(None).unwrap_or_default();
            let mut path: Option<std::path::PathBuf> = None;
            if let Some(ref s) = serial {
                if let Some(prof) = cfg.profile(s) {
                    path = crate::fleet_config::external_lock_path_for(prof);
                } else {
                    path = cfg
                        .devices
                        .values()
                        .find(|pr| pr.serial == *s)
                        .and_then(crate::fleet_config::external_lock_path_for);
                    if path.is_none() {
                        path = crate::fleet_config::external_lock_path_for_serial(s);
                    }
                }
            }
            base.with_external_lock_path(path)
        };
        let settings_journal = SettingsJournal::new(&runtime_dir);
        let logcat = LogcatCapture::new(is_mock);
        let recorder = ScreenRecorder::new(runtime_dir.clone(), is_mock);
        let quarantine = Arc::new(HIDInputQuarantine::new(runtime_dir.clone()));
        let estop = Arc::new(EstopController::new(runtime_dir.clone()));
        let steering = Arc::new(SteeringQueue::new(runtime_dir.clone()));
        let takeover_guard = Arc::new(TakeoverObservationGuard::new(runtime_dir.clone()));
        let approval_broker = Arc::new(
            ApprovalBroker::new("agent-android.local")
                .with_disk_path(runtime_dir.join(APPROVALS_FILENAME)),
        );
        let taint = Arc::new(TaintTracker::with_path(runtime_dir.join("taint.json")));
        // Disk-backed delta cache: separate CLI processes share the runtime-dir
        // file so back-to-back unchanged `observe` calls report cache_hit.
        let delta_cache = agent_android_vision::ObservationDeltaCache::with_defaults()
            .with_disk_path(runtime_dir.join("observe-delta-cache.json"));
        Self {
            backend,
            policy,
            runtime_dir,
            serial,
            control_lock,
            keep_awake: KeepAwakeManager::default(),
            settings_journal,
            logcat,
            recorder,
            obs_seq: AtomicU64::new(0),
            last_obs: Mutex::new(None),
            resolved_serial: Mutex::new(None),
            ref_stabilizer: Mutex::new(RefStabilizer::default()),
            prior_zen: Mutex::new(HashMap::new()),
            tree_busy_until: Mutex::new(None),
            pseudonyms: Mutex::new(PseudonymStore::default()),
            ocr_cache: Mutex::new(FrameOcrCache::default()),
            delta_cache,
            journal: Arc::new(ExecutionJournal::new()),
            taint,
            secret_provider: Arc::new(CompositeSecretProvider::standard()),
            require_control_epoch: std::env::var("AGENT_ANDROID_REQUIRE_CONTROL_EPOCH")
                .map(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
                .unwrap_or(false),
            last_seen_epoch: AtomicU64::new(0),
            last_seen_session_epochs: Mutex::new(HashMap::new()),
            quarantine,
            estop,
            steering,
            takeover_guard,
            approval_broker,
            aoa_pool: Arc::new(Mutex::new(HashMap::new())),
            ilux_runtime: android_ilux_cutover::runtime::IluxRuntime::from_env(),
            device_action_guards: Arc::new(Mutex::new(HashMap::new())),
            #[cfg(test)]
            skip_lineage_check_for_test: false,
        }
    }

    /// Require explicit `control_epoch` on all mutating calls (`EPOCH_MISMATCH` if omitted).
    #[must_use]
    pub fn with_require_control_epoch(mut self, require: bool) -> Self {
        self.require_control_epoch = require;
        self
    }

    /// Override the environment-loaded [`android_ilux_cutover::runtime::IluxRuntime`].
    #[must_use]
    pub fn with_ilux_runtime(
        mut self,
        runtime: android_ilux_cutover::runtime::IluxRuntime,
    ) -> Self {
        self.ilux_runtime = Ok(runtime);
        self
    }

    /// Access the active `IluxRuntime`, failing closed on invalid `ILUX_CORE_*` env configuration.
    pub fn ilux_runtime(&self) -> CoreResult<&android_ilux_cutover::runtime::IluxRuntime> {
        self.ilux_runtime
            .as_ref()
            .map_err(|err| crate::ilux_cutover::config_error_to_core(*err))
    }

    /// Effective `ILUX_CORE_MODE` (`off` default | `shadow` | `primary`).
    pub fn ilux_mode(&self) -> CoreResult<crate::ilux_cutover::IluxCutoverMode> {
        Ok(self.ilux_runtime()?.mode())
    }

    /// Inspect effective `ILUX_CORE_*` configuration and optionally probe `/healthz`.
    pub fn ilux_status(
        &self,
        probe_health: bool,
        request_id: Option<&str>,
    ) -> CoreResult<crate::ilux_cutover::IluxStatusReport> {
        let rt = self.ilux_runtime()?;
        crate::ilux_cutover::probe_ilux_status(rt, probe_health, request_id)
    }

    /// Evaluate a checkout purchase gate through the configured `IluxRuntime`.
    pub fn evaluate_purchase_gate(
        &self,
        intent: &crate::ilux_cutover::PurchaseIntentInput,
        proof: &crate::ilux_cutover::PurchaseProofInput,
        request_id: Option<&str>,
    ) -> CoreResult<crate::ilux_cutover::PurchaseGateReport> {
        let rt = self.ilux_runtime()?;
        crate::ilux_cutover::evaluate_purchase_gate_with_runtime(rt, intent, proof, request_id)
    }

    /// Override process-lineage anti-self-approval verification for `resume()` (used by mock
    /// unit tests executing inside an agent harness; production builds never compile this bypass).
    #[cfg(test)]
    #[must_use]
    pub fn with_skip_lineage_check_for_test(mut self, skip: bool) -> Self {
        self.skip_lineage_check_for_test = skip;
        self.estop = Arc::new(
            EstopController::new(self.runtime_dir.clone()).with_skip_lineage_check_for_test(skip),
        );
        self.quarantine = Arc::new(
            HIDInputQuarantine::new(self.runtime_dir.clone())
                .with_skip_lineage_check_for_test(skip),
        );
        self
    }

    /// Override [`ApprovalPolicyMode`] on this client's [`ControlPolicy`] (e.g. `BrokerRequired` or `DenyAll`).
    pub fn with_approval_mode(mut self, mode: crate::policy::ApprovalPolicyMode) -> Self {
        self.policy = self.policy.with_approval_mode(mode);
        self
    }

    #[cfg(test)]
    #[must_use]
    pub fn with_estop_kill_switch_file(mut self, path: Option<PathBuf>) -> Self {
        self.estop = Arc::new(
            EstopController::new(self.runtime_dir.clone())
                .with_kill_switch_file(path)
                .with_skip_lineage_check_for_test(self.skip_lineage_check_for_test),
        );
        self
    }

    /// Persistent HID input quarantine manager (`<runtime_dir>/quarantine/`).
    pub fn quarantine(&self) -> &Arc<HIDInputQuarantine> {
        &self.quarantine
    }

    /// Emergency stop + hardware kill-switch controller (`<runtime_dir>/estop.json`).
    pub fn estop(&self) -> &Arc<EstopController> {
        &self.estop
    }

    /// Human-in-the-loop steering queue (`<runtime_dir>/steering.jsonl`).
    pub fn steering(&self) -> &Arc<SteeringQueue> {
        &self.steering
    }

    /// Human takeover observation generation guard (`<runtime_dir>/takeover.seq`).
    pub fn takeover_guard(&self) -> &Arc<TakeoverObservationGuard> {
        &self.takeover_guard
    }

    /// Persistent human-approval card/token broker (`<runtime_dir>/approvals.json`).
    pub fn approval_broker(&self) -> &Arc<ApprovalBroker> {
        &self.approval_broker
    }

    /// Obtain a live VOXL MPA encoded video channel (`MpaChannel`) backed by `ScrcpyStreamClient`
    /// (or an attached mock channel) for WebCodecs `/ws/video` streaming.
    pub async fn video_mpa_channel(
        &self,
        serial: Option<&str>,
        codec: VideoCodec,
    ) -> Option<Arc<agent_android_protocol::mpa_pipe::MpaChannel>> {
        self.backend
            .video_mpa_channel(self.eff_serial(serial), codec)
            .await
    }

    /// Replace the host secret provider (e.g. an `InMemorySecretProvider` for offline tests).
    #[must_use]
    pub fn with_secret_provider(mut self, provider: Arc<dyn SecretProvider>) -> Self {
        self.secret_provider = provider;
        self
    }

    /// Redacted 256-entry execution ring buffer (never stores typed text or secrets).
    pub fn journal(&self) -> &Arc<ExecutionJournal> {
        &self.journal
    }

    /// Session-wide taint tracker (locked after `Outcome::Unknown` until a fresh `observe`).
    pub fn taint(&self) -> &Arc<TaintTracker> {
        &self.taint
    }

    /// Lock-free abort flag (`true` while tainted), suitable for script interrupt handlers.
    pub fn taint_abort_flag(&self) -> Arc<AtomicBool> {
        self.taint.abort_flag()
    }

    pub fn policy(&self) -> &ControlPolicy {
        &self.policy
    }

    /// Override `ControlPolicy.blocked_prefixes` explicitly for user opt-in package blocking.
    pub fn with_blocked_prefixes(mut self, prefixes: Vec<String>) -> Self {
        self.policy = self.policy.with_blocked_prefixes(prefixes);
        self
    }

    pub fn runtime_dir(&self) -> &Path {
        &self.runtime_dir
    }

    pub fn is_mock(&self) -> bool {
        self.backend.is_mock()
    }

    pub fn backend(&self) -> &Arc<dyn AndroidBackend> {
        &self.backend
    }

    pub fn configured_serial(&self) -> Option<&str> {
        self.serial.as_deref()
    }

    pub(super) fn record_observed_epoch(&self, session_key: Option<&str>, epoch: u64) {
        if epoch > 0 {
            self.last_seen_epoch
                .store(epoch, std::sync::atomic::Ordering::Release);
            if let Some(sk) = session_key.map(str::trim).filter(|s| !s.is_empty()) {
                self.last_seen_session_epochs
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .insert(sk.to_string(), epoch);
            }
        }
    }

    pub(super) fn clear_observed_epoch(
        &self,
        session_key: Option<&str>,
        released_epoch: Option<u64>,
    ) {
        if let Some(sk) = session_key.map(str::trim).filter(|s| !s.is_empty()) {
            let mut map = self
                .last_seen_session_epochs
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let should_clear = match (map.get(sk).copied(), released_epoch) {
                (Some(prev), Some(rel)) => prev == rel,
                (Some(_), None) => true,
                _ => false,
            };
            if should_clear {
                map.remove(sk);
            }
        }
        let cur = self
            .last_seen_epoch
            .load(std::sync::atomic::Ordering::Acquire);
        if cur > 0 && released_epoch.is_none_or(|rel| rel == cur) {
            self.last_seen_epoch
                .store(0, std::sync::atomic::Ordering::Release);
        }
    }

    fn expected_seen_epoch(&self, session_key: Option<&str>) -> u64 {
        if let Some(sk) = session_key.map(str::trim).filter(|s| !s.is_empty()) {
            if let Some(ep) = self
                .last_seen_session_epochs
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .get(sk)
                .copied()
            {
                return ep;
            }
            return 0;
        }
        self.last_seen_epoch
            .load(std::sync::atomic::Ordering::Acquire)
    }

    /// The serial a quarantine of this call is kept under: the named one, else that of the device
    /// [`Self::identify_device`] found, else `default`, which stands for a device nobody knows.
    pub(super) fn effective_quarantine_serial(&self, serial: Option<&str>) -> String {
        if let Some(named) = self.named_serial(serial) {
            return named.to_string();
        }
        if self.is_mock() {
            return crate::backend::MOCK_DEVICE_SERIAL.to_string();
        }
        let resolved = self
            .resolved_serial
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        resolved
            .clone()
            .unwrap_or_else(|| UNKNOWN_SERIAL.to_string())
    }

    fn named_serial<'a>(&'a self, serial: Option<&'a str>) -> Option<&'a str> {
        self.eff_serial(serial)
            .map(str::trim)
            .filter(|s| !s.is_empty())
    }

    /// Ask which device a call without a serial reaches, so that its quarantine is looked up and
    /// saved under that device's own number.
    pub async fn identify_device(&self, serial: Option<&str>) {
        if self.named_serial(serial).is_some() || self.is_mock() {
            return;
        }
        let found = self.backend.resolve_serial(None).await.ok();
        *self
            .resolved_serial
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = found;
    }

    /// Fail closed when the device is unknown and any device is quarantined: it may be that one.
    fn assert_device_not_quarantined(&self, serial: Option<&str>) -> CoreResult<()> {
        let eff_serial = self.effective_quarantine_serial(serial);
        self.quarantine.assert_not_quarantined(&eff_serial)?;
        if eff_serial != UNKNOWN_SERIAL {
            return self.quarantine.assert_not_quarantined(UNKNOWN_SERIAL);
        }
        if let Some(rec) = self.quarantine.records()?.first() {
            return Err(CoreError::policy_with_details(
                "INPUT_QUARANTINED",
                "A device is quarantined and the serial of this one is unknown; connect one device or pass --serial.",
                json!({ "quarantined": true, "serial_hash": rec.serial_hash, "reason": rec.reason }),
            ));
        }
        Ok(())
    }

    pub(super) fn is_ilux_primary(&self) -> CoreResult<bool> {
        Ok(self.ilux_runtime()?.mode() == crate::ilux_cutover::IluxCutoverMode::Primary)
    }

    pub(super) fn effective_control_lock_status(
        &self,
        session_key: Option<&str>,
    ) -> CoreResult<Option<crate::control_lock::PublicLease>> {
        if self.is_ilux_primary()? {
            crate::ilux_cutover::primary_lease_status(self.control_lock.directory(), session_key)
        } else {
            self.control_lock.status(session_key)
        }
    }

    pub(super) fn effective_has_active_lease(&self) -> CoreResult<bool> {
        if self.is_ilux_primary()? {
            crate::ilux_cutover::primary_has_active_lease(self.control_lock.directory())
        } else {
            self.control_lock.has_active_lease()
        }
    }

    /// The control epoch a press is checked against, for whoever mints an approval receipt.
    pub fn current_control_epoch(&self) -> CoreResult<u64> {
        self.effective_current_epoch()
    }

    pub(super) fn effective_current_epoch(&self) -> CoreResult<u64> {
        if self.is_ilux_primary()? {
            crate::ilux_cutover::primary_current_epoch(self.control_lock.directory())
        } else {
            self.control_lock.current_epoch()
        }
    }

    pub(super) fn effective_check_admitted(&self, session_key: Option<&str>) -> CoreResult<()> {
        if self.is_ilux_primary()? {
            crate::ilux_cutover::check_primary_admitted(self.control_lock.directory(), session_key)
        } else {
            self.control_lock.check_admitted(session_key)
        }
    }

    pub(super) fn effective_assert_owner(
        &self,
        session_key: Option<&str>,
    ) -> CoreResult<crate::control_lock::PublicLease> {
        if self.is_ilux_primary()? {
            crate::ilux_cutover::assert_primary_owner(self.control_lock.directory(), session_key)
        } else {
            self.control_lock.assert_owner(session_key)
        }
    }

    pub(super) fn effective_validate_epoch(
        &self,
        expected_epoch: u64,
        session_key: Option<&str>,
    ) -> CoreResult<crate::control_lock::PublicLease> {
        if self.is_ilux_primary()? {
            crate::ilux_cutover::validate_primary_epoch(
                self.control_lock.directory(),
                expected_epoch,
                session_key,
            )
        } else {
            self.control_lock
                .validate_epoch(expected_epoch, session_key)
        }
    }

    /// Fail-closed preflight shared by every mutating entry point: refuses on E-STOP
    /// (`ESTOP_ACTIVE`), quarantined HID input (`INPUT_QUARANTINED`), tainted session
    /// (`SESSION_TAINTED`), and stale `control_epoch` tokens (`EPOCH_MISMATCH`).
    ///
    /// The returned write-ahead record goes to [`TaintTracker::end_dispatch`] once the outcome
    /// has been through `finish_mutation`; left behind, it taints the session.
    #[must_use = "end the dispatch after recording its outcome"]
    pub(super) async fn preflight_mutation(
        &self,
        control_epoch: Option<u64>,
        session_key: Option<&str>,
    ) -> CoreResult<Option<Dispatch>> {
        self.preflight(None, control_epoch, session_key).await
    }

    #[must_use = "end the dispatch after recording its outcome"]
    pub(super) async fn preflight_mutation_for_serial(
        &self,
        serial: Option<&str>,
        control_epoch: Option<u64>,
        session_key: Option<&str>,
    ) -> CoreResult<Option<Dispatch>> {
        self.estop.check_fast()?;
        self.assert_device_not_quarantined(serial)?;
        self.preflight(serial, control_epoch, session_key).await
    }

    /// The checks of [`Self::preflight_mutation`], also for calls that press nothing.
    async fn preflight(
        &self,
        serial: Option<&str>,
        control_epoch: Option<u64>,
        session_key: Option<&str>,
    ) -> CoreResult<Option<Dispatch>> {
        self.estop.check_fast()?;
        let eff_serial = self.effective_quarantine_serial(serial);
        // Before the checks: what another program's press left behind is part of them.
        let turn = if self.policy.allow_control {
            let serial_hash = HIDInputQuarantine::serial_hash_prefix(&eff_serial);
            let turn = self.taint.wait_turn(&serial_hash, TURN_WAIT).await?;
            // Stopped or quarantined while waiting.
            self.estop.check_fast()?;
            self.assert_device_not_quarantined(serial)?;
            turn
        } else {
            None
        };
        self.quarantine.assert_not_quarantined(&eff_serial)?;
        if eff_serial != UNKNOWN_SERIAL {
            self.quarantine.assert_not_quarantined(UNKNOWN_SERIAL)?;
        }
        self.taint.assert_clean()?;
        if self.policy.allow_control {
            let primary = self.is_ilux_primary()?;
            if let Some(epoch) = control_epoch {
                // Read-only sessions are refused with `CONTROL_DISABLED` by the policy gate instead.
                let lease = self.effective_validate_epoch(epoch, session_key)?;
                self.record_observed_epoch(session_key, lease.epoch);
            } else {
                let active = if primary {
                    crate::ilux_cutover::primary_has_active_lease(self.control_lock.directory())?
                } else {
                    self.control_lock.has_active_lease().unwrap_or(false)
                };
                if active {
                    self.effective_check_admitted(session_key)?;
                }
                let cur_epoch = if primary {
                    crate::ilux_cutover::primary_current_epoch(self.control_lock.directory())?
                } else {
                    self.control_lock.current_epoch().unwrap_or(0)
                };
                if self.require_control_epoch {
                    return Err(CoreError::epoch_mismatch(
                        0,
                        cur_epoch,
                        "Strict control_epoch fencing requires an explicit control_epoch.",
                    ));
                }
                let persisted_ep = if primary {
                    0
                } else {
                    self.control_lock
                        .persisted_session_epoch(session_key)
                        .unwrap_or(0)
                };
                let expected = self.expected_seen_epoch(session_key).max(persisted_ep);
                if expected > 0 {
                    let lease = self.effective_validate_epoch(expected, session_key)?;
                    self.record_observed_epoch(session_key, lease.epoch);
                }
            }
            return Ok(self.taint.begin_dispatch()?.map(|d| d.hold(turn)));
        }
        // A read-only session sends nothing.
        Ok(None)
    }

    /// Before HID input is sent, note on the write-ahead record the quarantine that losing its
    /// outcome owes: the record is then what keeps it, should saving the quarantine fail.
    pub(super) fn owe_quarantine(
        &self,
        dispatch: &mut Option<Dispatch>,
        action: &str,
        serial: Option<&str>,
    ) -> CoreResult<()> {
        if let Some(dispatch) = dispatch
            && is_hid_input_action(action)
        {
            let serial = self.effective_quarantine_serial(serial);
            let serial_hash = HIDInputQuarantine::serial_hash_prefix(&serial);
            dispatch
                .owe_quarantine(&serial_hash, action)
                .map_err(|err| {
                    CoreError::session_tainted(
                        format!("Nothing was sent: the action could not be recorded first: {err}"),
                        None,
                    )
                })?;
        }
        Ok(())
    }

    /// Drop the write-ahead record of an action whose outcome is recorded. One that owes a
    /// quarantine which could not be saved stays.
    pub(super) fn end_dispatch(&self, dispatch: Option<Dispatch>) {
        if dispatch
            .as_ref()
            .and_then(Dispatch::owes_quarantine)
            .is_some_and(|hash| self.quarantine.is_unsaved(hash))
        {
            return;
        }
        self.taint.end_dispatch(dispatch);
    }

    /// Record a redacted journal entry for `action` and taint the session on `Outcome::Unknown`.
    pub(super) fn finish_mutation(
        &self,
        action: &str,
        target: Option<String>,
        package: Option<String>,
        control_epoch: Option<u64>,
        started: Instant,
        res: &CoreResult<Value>,
    ) {
        self.finish_mutation_for_serial(action, target, package, None, control_epoch, started, res);
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn finish_mutation_for_serial(
        &self,
        action: &str,
        target: Option<String>,
        package: Option<String>,
        serial: Option<&str>,
        control_epoch: Option<u64>,
        started: Instant,
        res: &CoreResult<Value>,
    ) {
        self.finish_aimed_mutation(
            action,
            target,
            None,
            package,
            serial,
            control_epoch,
            started,
            res,
            crate::journal::JournalRecordExtras::default(),
        );
    }

    /// Record a redacted journal entry with trace metadata, trip `HIDInputQuarantine` on
    /// `Outcome::Unknown` input mutations, and taint the session when un-observed. `aim` says what
    /// an unfinished action was aimed at, where `target` keeps that back.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn finish_aimed_mutation(
        &self,
        action: &str,
        target: Option<String>,
        aim: Option<&str>,
        package: Option<String>,
        serial: Option<&str>,
        control_epoch: Option<u64>,
        started: Instant,
        res: &CoreResult<Value>,
        extras: crate::journal::JournalRecordExtras,
    ) {
        let (outcome, error_code, observed_after) = match res {
            Ok(val) => {
                let outcome = match val.get("outcome").and_then(Value::as_str) {
                    Some("unknown") => Outcome::Unknown,
                    Some("not_sent") => Outcome::NotSent,
                    _ => Outcome::Done,
                };
                (outcome, None, val.get("observation").is_some())
            }
            Err(err) => (err.outcome(), Some(err.code().to_string()), false),
        };
        let duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
        let aim = (outcome == Outcome::Unknown)
            .then(|| aim.or(target.as_deref()).map(str::to_string))
            .flatten();
        let entry = self.journal.record_with_extras(
            action,
            target,
            package,
            outcome,
            control_epoch,
            duration_ms,
            error_code.clone(),
            extras,
        );
        if outcome == Outcome::Unknown {
            let mut reason = error_code.as_deref().map_or_else(
                || "uncertain delivery outcome".to_string(),
                |c| format!("outcome unknown ({c})"),
            );
            if let Some(aim) = aim {
                reason = format!("{reason} on {aim}");
            }
            if is_hid_input_action(action) {
                let eff_serial = self.effective_quarantine_serial(serial);
                let eff_epoch = control_epoch
                    .or_else(|| self.effective_current_epoch().ok().filter(|&e| e > 0));
                let _ = self
                    .quarantine
                    .trip(&eff_serial, action, &reason, eff_epoch);
            }
            if !observed_after {
                self.taint.mark_tainted(action, &reason, Some(entry.seq));
            }
        }
    }

    fn eff_serial<'a>(&'a self, override_serial: Option<&'a str>) -> Option<&'a str> {
        override_serial.or(self.serial.as_deref())
    }
}

#[derive(Debug, Clone)]
pub(super) struct DeviceActionGuardState {
    pub(super) guard: android_execution_kernel::replay::ActionGuard,
    pub(super) next_seq: u64,
    pub(super) last_ts_ms: u64,
    fingers: Vec<Finger>,
    pub(super) presses: crate::press_gate::ScreenPresses,
}

/// Presses that one `batch` or one `send_input_fast` call has made so far.
///
/// Such a call spells out everything it presses, so pressing one spot several times in it is meant
/// (`1000` on a keypad) and is no stuck loop. The exception is a control that needs approval: one
/// call presses a payment or transfer button once, and any other as often as separate calls may.
/// On a payment, transfer, sign-in or destructive screen the press gate allows one press per call.
#[derive(Debug, Default)]
pub(super) struct PressGroup {
    seen: Vec<(android_execution_kernel::replay::ActionKind, u64)>,
    payments: Vec<(u32, AxBounds)>,
}

/// What a press lands on, for [`PressGroup`].
#[derive(Debug, Clone, Copy)]
pub(super) enum PressTarget {
    /// Needs no approval.
    Plain,
    /// A payment or transfer button on a display. What it shows does not matter: a price may look
    /// like a key of a keypad.
    Payment(u32, AxBounds),
    /// Needs approval for something else, or nobody can tell what is pressed: the screen cannot be
    /// read, or the pointer may be anywhere.
    Risky,
}

impl PressTarget {
    /// Target of a press at a point that pays or transfers.
    fn payment_at(
        nodes: &[AxNode],
        point: (i32, i32),
        screen: agent_android_protocol::ScreenGeometry,
        display: u32,
    ) -> Self {
        let control = crate::policy::pressed_control(nodes, point, screen);
        Self::Payment(display, control.unwrap_or(AxBounds::new(point.0, point.1, 1, 1)))
    }
}

impl PressGroup {
    /// Whether the call has made this press before. Refuses to press a payment button again.
    fn admit(
        &mut self,
        action: &android_execution_kernel::replay::ActionKind,
        detail: u64,
        target: PressTarget,
    ) -> CoreResult<bool> {
        match target {
            PressTarget::Plain => {
                let press = (action.clone(), detail);
                let again = self.seen.contains(&press);
                if !again {
                    self.seen.push(press);
                }
                Ok(again)
            }
            PressTarget::Payment(display, bounds) => {
                if self.payments.contains(&(display, bounds)) {
                    return Err(CoreError::policy(
                        "ACTION_GUARD_BLOCKED",
                        "One call cannot press the same payment or transfer button twice. Look at the screen, then press it again in a call of its own.",
                    ));
                }
                self.payments.push((display, bounds));
                Ok(false)
            }
            PressTarget::Risky => Ok(false),
        }
    }
}

/// A finger that `input_fast` put down, followed to tell a press from a scroll.
#[derive(Debug, Clone)]
struct Finger {
    display_id: i32,
    pointer_id: i32,
    from: (i32, i32),
    at: (i32, i32),
    /// Android's touch slop: a finger that moves less still taps.
    slop: i32,
    /// Button under the finger on a payment, transfer or authentication screen.
    control: Option<AxBounds>,
}

impl DeviceActionGuardState {
    pub(super) fn new(config: android_execution_kernel::replay::GuardConfig) -> Self {
        Self {
            guard: android_execution_kernel::replay::ActionGuard::new(config),
            next_seq: 1,
            last_ts_ms: 0,
            fingers: Vec::new(),
            presses: Default::default(),
        }
    }

    fn put_finger(
        &mut self,
        ev: &InputFastEvent,
        slop: i32,
        control: Option<AxBounds>,
    ) {
        let at = (ev.x.round() as i32, ev.y.round() as i32);
        self.fingers.push(Finger {
            display_id: ev.display_id,
            pointer_id: ev.pointer_id,
            from: at,
            at,
            slop,
            control,
        });
    }

    /// Follow a finger through the events after its DOWN. The guard has counted that DOWN as a
    /// press; a finger that ends elsewhere has scrolled instead. A new DOWN ends the one before.
    fn follow_finger(&mut self, ev: &InputFastEvent) {
        let mut ended = Vec::new();
        if ev.kind == INPUT_FAST_KIND_RELEASE_ALL {
            ended = std::mem::take(&mut self.fingers);
        } else if ev.kind == INPUT_FAST_KIND_TOUCH
            && let Some(i) = self
                .fingers
                .iter()
                .position(|f| (f.display_id, f.pointer_id) == (ev.display_id, ev.pointer_id))
        {
            if ev.action != INPUT_FAST_ACTION_DOWN {
                self.fingers[i].at = (ev.x.round() as i32, ev.y.round() as i32);
            }
            if ev.action != INPUT_FAST_ACTION_MOVE {
                ended.push(self.fingers.swap_remove(i));
            }
        }
        let scrolled = |f: &Finger| {
            let far = |a: i32, b: i32| a.abs_diff(b) > f.slop as u32;
            (far(f.from.0, f.at.0) || far(f.from.1, f.at.1))
                && !f.control.is_some_and(|c| point_in_ax_bounds(f.at.0, f.at.1, c))
        };
        if ended.iter().any(scrolled) {
            self.guard.interrupt_repeat();
        }
    }
}

pub(super) fn fnv64_meta(bytes: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in bytes {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    h
}

pub(super) fn verified_screen_context(
    fg_pkgs: &[String],
) -> android_execution_kernel::replay::ScreenContext {
    let pkg = fg_pkgs
        .iter()
        .find(|p| android_execution_kernel::replay::policy::is_financial_package(p))
        .or_else(|| fg_pkgs.iter().find(|p| !p.trim().is_empty()))
        .map(String::as_str)
        .unwrap_or("");
    android_execution_kernel::replay::ScreenContext::new(pkg)
}

fn is_hid_input_action(action: &str) -> bool {
    matches!(
        action,
        "uhid_key" | "uhid_mouse" | "otg_key" | "otg_mouse" | "send_input_fast"
    )
}
