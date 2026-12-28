//! Embedded QuickJS (`rquickjs`) Code Mode runtime for `android_script`.
//!
//! Exposes both `android` and `phone` (cross-platform parity alias) global SDK objects:
//! `status()`, `observe()`, `read()`, `find()`, `tap()`, `type()`, `swipe()`, `scroll()`,
//! `key()`, `button()`, `home()`, `back()`, `launch()`, `sleep()`, `log()`.

#[cfg(feature = "scripting")]
use std::collections::HashSet;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
#[cfg(feature = "scripting")]
use std::sync::atomic::{AtomicU8, AtomicU32, Ordering};
#[cfg(feature = "scripting")]
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

#[cfg(feature = "scripting")]
use crate::control_lock::WaitLockOptions;
use crate::error::{CoreError, CoreResult};
#[cfg(feature = "scripting")]
use crate::eval::TaskEvalSpec;
#[cfg(not(feature = "scripting"))]
use crate::service::AndroidClient;
#[cfg(feature = "scripting")]
use crate::service::{
    AndroidAction, AndroidClient, FillSecretRequest, ObserveOptions, WaitOptions, WaitReadyOptions,
};

/// Default QuickJS heap limit (16 MiB).
pub const DEFAULT_SCRIPT_MAX_MEMORY_BYTES: usize = 16 * 1024 * 1024;
/// Default QuickJS native stack limit (256 KiB).
pub const DEFAULT_SCRIPT_MAX_STACK_BYTES: usize = 256 * 1024;
/// Default cooperative interrupt slice (60 ms).
pub const DEFAULT_SCRIPT_CPU_SLICE_MS: u64 = 60;
/// Default max script CPU/wall budget (15,000 ms).
pub const DEFAULT_SCRIPT_MAX_CPU_MS: u64 = 15_000;
/// Default host-bridge call budget per script execution.
pub const DEFAULT_SCRIPT_MAX_HOST_CALLS: u32 = 128;

const fn default_max_memory_bytes() -> usize {
    DEFAULT_SCRIPT_MAX_MEMORY_BYTES
}

const fn default_max_stack_bytes() -> usize {
    DEFAULT_SCRIPT_MAX_STACK_BYTES
}

const fn default_cpu_slice_ms() -> u64 {
    DEFAULT_SCRIPT_CPU_SLICE_MS
}

const fn default_max_cpu_ms() -> u64 {
    DEFAULT_SCRIPT_MAX_CPU_MS
}

const fn default_max_host_calls() -> u32 {
    DEFAULT_SCRIPT_MAX_HOST_CALLS
}

const fn default_true() -> bool {
    true
}

/// Hardened sandbox resource limits and isolation settings for QuickJS Code Mode.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScriptSandboxConfig {
    #[serde(default = "default_max_memory_bytes")]
    pub max_memory_bytes: usize,
    #[serde(default = "default_max_stack_bytes")]
    pub max_stack_bytes: usize,
    #[serde(default = "default_cpu_slice_ms")]
    pub cpu_slice_ms: u64,
    #[serde(default = "default_max_cpu_ms")]
    pub max_cpu_ms: u64,
    #[serde(default = "default_max_host_calls")]
    pub max_host_calls: u32,
    #[serde(default = "default_true")]
    pub strip_dangerous_globals: bool,
}

impl Default for ScriptSandboxConfig {
    fn default() -> Self {
        Self {
            max_memory_bytes: DEFAULT_SCRIPT_MAX_MEMORY_BYTES,
            max_stack_bytes: DEFAULT_SCRIPT_MAX_STACK_BYTES,
            cpu_slice_ms: DEFAULT_SCRIPT_CPU_SLICE_MS,
            max_cpu_ms: DEFAULT_SCRIPT_MAX_CPU_MS,
            max_host_calls: DEFAULT_SCRIPT_MAX_HOST_CALLS,
            strip_dangerous_globals: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SavedScript {
    pub name: String,
    pub description: String,
    pub source: String,
    pub builtin: bool,
}

/// Built-in saved scripts shipped inside the binary.
pub fn builtin_scripts() -> Vec<SavedScript> {
    vec![
        SavedScript {
            name: "device-info".into(),
            description: "Read the connected Android device version, API level, and screen geometry.".into(),
            source: r#"
const st = android.status();
({ serial: st.serial, model: st.model, android_version: st.android_version, api_level: st.api_level, locked: st.locked });
"#
            .trim()
            .into(),
            builtin: true,
        },
        SavedScript {
            name: "screen-summary".into(),
            description: "Read the foreground Accessibility tree and return top labels.".into(),
            source: r#"
const r = android.read({ app_only: true });
const labels = (r.elements || [])
  .filter(e => e.label)
  .slice(0, args.limit || 20)
  .map(e => ({ ref: e.ref, role: e.role, label: e.label }));
({ foreground_package: r.foreground_package, count: r.count, labels });
"#
            .trim()
            .into(),
            builtin: true,
        },
        SavedScript {
            name: "tap-label".into(),
            description: "Find and tap an element matching args.label.".into(),
            source: r#"
if (!args.label) { throw new Error("args.label is required"); }
android.tap({ selector: args.label, observe_after: !!args.observe_after });
"#
            .trim()
            .into(),
            builtin: true,
        },
    ]
}

/// List built-in and user-saved scripts from `~/.config/agent-android/scripts/*.js`.
pub fn list_scripts() -> Vec<SavedScript> {
    let mut all = builtin_scripts();
    if let Some(cfg) = dirs::config_dir() {
        let dir = cfg.join("agent-android").join("scripts");
        if let Ok(rd) = std::fs::read_dir(&dir) {
            for entry in rd.flatten() {
                let p = entry.path();
                if p.extension().and_then(|s| s.to_str()) == Some("js") {
                    if let (Some(stem), Ok(source)) = (
                        p.file_stem().and_then(|s| s.to_str()),
                        std::fs::read_to_string(&p),
                    ) {
                        all.push(SavedScript {
                            name: stem.to_string(),
                            description: format!("User script ({})", p.display()),
                            source,
                            builtin: false,
                        });
                    }
                }
            }
        }
    }
    all
}

pub fn find_script(name: &str) -> Option<SavedScript> {
    list_scripts()
        .into_iter()
        .find(|s| s.name.eq_ignore_ascii_case(name.trim()))
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ScriptRunOptions {
    #[serde(default)]
    pub args: Map<String, Value>,
    #[serde(default)]
    pub serial: Option<String>,
    #[serde(default)]
    pub timeout_s: Option<f64>,
    #[serde(default)]
    pub memory_mb: Option<usize>,
    #[serde(default)]
    pub session_key: Option<String>,
    #[serde(default)]
    pub sandbox: Option<ScriptSandboxConfig>,
    /// Confine all `observe`/`act`/`find_visual` file outputs & templates to `$XDG_RUNTIME_DIR/agent-android`.
    #[serde(default)]
    pub restrict_output_to_runtime: bool,
    /// Lock-free taint/cancellation signal checked inside QuickJS interrupt handler.
    #[serde(skip)]
    pub abort_signal: Option<Arc<AtomicBool>>,
    /// Lock-free human-pause signal checked inside QuickJS interrupt handler.
    #[serde(skip)]
    pub pause_abort: Option<Arc<AtomicBool>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScriptRunResult {
    pub ok: bool,
    pub value: Value,
    pub logs: Vec<String>,
    pub elapsed_ms: u64,
}

#[cfg(feature = "scripting")]
pub async fn run_script(
    client: Arc<AndroidClient>,
    code: String,
    opts: ScriptRunOptions,
) -> CoreResult<ScriptRunResult> {
    let handle = tokio::runtime::Handle::current();
    let script = crate::press_gate::one_blocking_request(move || {
        run_script_blocking(client, &code, opts, handle)
    });
    tokio::task::spawn_blocking(script)
        .await
        .map_err(|e| CoreError::coded("SCRIPT_PANIC", format!("script task failed: {e}")))?
}

#[cfg(feature = "scripting")]
fn normalize_ref_base(raw: &str) -> &str {
    let before_hash = raw.split('#').next().unwrap_or(raw).trim();
    let (base, _) = crate::service::parse_generation_pinned_ref(before_hash);
    base.trim()
}

#[cfg(feature = "scripting")]
fn collect_observed_refs(val: &Value, refs: &mut HashSet<String>) {
    for key in ["elements", "matches", "icons"] {
        if let Some(arr) = val.get(key).and_then(Value::as_array) {
            for item in arr {
                if let Some(raw_ref) = item.get("ref").and_then(Value::as_str) {
                    let base = normalize_ref_base(raw_ref);
                    if !base.is_empty() {
                        refs.insert(base.to_string());
                    }
                }
            }
        }
    }
}

#[cfg(feature = "scripting")]
#[allow(clippy::too_many_arguments)]
fn block_on_with_script_guards<F, T>(
    handle: &tokio::runtime::Handle,
    deadline: Instant,
    taint: &Option<Arc<AtomicBool>>,
    pause: &Option<Arc<AtomicBool>>,
    estop: &Arc<crate::estop::EstopController>,
    abort_reason: &Arc<AtomicU8>,
    abort_timeout_code: u8,
    abort_taint_code: u8,
    abort_pause_code: u8,
    abort_estop_code: u8,
    fut: F,
) -> CoreResult<T>
where
    F: std::future::Future<Output = CoreResult<T>>,
{
    handle.block_on(async move {
        let mut fut = Box::pin(fut);
        let mut interval = tokio::time::interval(Duration::from_millis(20));
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                res = &mut fut => return res,
                _ = interval.tick() => {
                    if taint.as_ref().is_some_and(|f| f.load(Ordering::Acquire)) {
                        abort_reason.store(abort_taint_code, Ordering::SeqCst);
                        return Err(CoreError::session_tainted(
                            "QuickJS script aborted during wait: session tainted.",
                            None,
                        ));
                    }
                    if pause.as_ref().is_some_and(|f| f.load(Ordering::Acquire)) {
                        abort_reason.store(abort_pause_code, Ordering::SeqCst);
                        return Err(CoreError::policy(
                            "PAUSED_BY_HUMAN",
                            "QuickJS script aborted during wait: paused by human.",
                        ));
                    }
                    if estop.check_fast().is_err() {
                        abort_reason.store(abort_estop_code, Ordering::SeqCst);
                        return Err(CoreError::policy(
                            "ESTOP_ACTIVE",
                            "QuickJS script aborted during wait: emergency stop is active.",
                        ));
                    }
                    if Instant::now() >= deadline {
                        abort_reason.store(abort_timeout_code, Ordering::SeqCst);
                        return Err(CoreError::coded(
                            "SCRIPT_TIMEOUT",
                            "QuickJS script deadline exceeded during wait.",
                        ));
                    }
                }
            }
        }
    })
}

#[cfg(feature = "scripting")]
fn run_script_blocking(
    client: Arc<AndroidClient>,
    code: &str,
    mut opts: ScriptRunOptions,
    handle: tokio::runtime::Handle,
) -> CoreResult<ScriptRunResult> {
    use rquickjs::{Context, Function, Object, Runtime};
    use std::sync::Mutex;

    // Default to the client's session-wide taint flag so any `Outcome::Unknown` raised by a host
    // call interrupts the script immediately (piercing JS `try/catch`).
    if opts.abort_signal.is_none() {
        opts.abort_signal = Some(client.taint_abort_flag());
    }

    const ABORT_NONE: u8 = 0;
    const ABORT_TIMEOUT: u8 = 1;
    const ABORT_TAINT: u8 = 2;
    const ABORT_PAUSE: u8 = 3;
    const ABORT_BUDGET: u8 = 4;
    const ABORT_INVALID_HANDLE: u8 = 5;
    const ABORT_ESTOP: u8 = 6;

    let estop_ctrl = Arc::clone(client.estop());
    estop_ctrl.check_fast()?;

    if opts
        .abort_signal
        .as_ref()
        .is_some_and(|f| f.load(Ordering::Acquire))
    {
        return Err(CoreError::session_tainted(
            "QuickJS script refused: session is tainted.",
            None,
        ));
    }
    if opts
        .pause_abort
        .as_ref()
        .is_some_and(|f| f.load(Ordering::Acquire))
    {
        return Err(CoreError::policy(
            "PAUSED_BY_HUMAN",
            "QuickJS script refused: automation is paused by human.",
        ));
    }

    let started = Instant::now();
    let restrict_out = opts.restrict_output_to_runtime;
    let mut cfg = opts.sandbox.clone().unwrap_or_default();
    if opts.sandbox.is_none() {
        if let Some(mb) = opts.memory_mb {
            cfg.max_memory_bytes = mb.clamp(4, 512) * 1024 * 1024;
        }
        if let Some(t) = opts.timeout_s {
            cfg.max_cpu_ms = (t.clamp(0.05, 300.0) * 1000.0).round() as u64;
        }
    } else if let Some(t) = opts.timeout_s {
        let opt_ms = (t.clamp(0.05, 300.0) * 1000.0).round() as u64;
        cfg.max_cpu_ms = cfg.max_cpu_ms.min(opt_ms);
    }

    let timeout = Duration::from_millis(cfg.max_cpu_ms.max(1));
    let rt = Runtime::new().map_err(|e| {
        CoreError::coded("SCRIPT_INIT", format!("QuickJS runtime init failed: {e}"))
    })?;
    rt.set_memory_limit(cfg.max_memory_bytes);
    rt.set_max_stack_size(cfg.max_stack_bytes);

    let abort_reason = Arc::new(AtomicU8::new(ABORT_NONE));
    let taint_abort = opts.abort_signal.clone();
    let pause_abort = opts.pause_abort.clone();
    let deadline = Instant::now() + timeout;
    let slice_ms = cfg.cpu_slice_ms;
    let mut last_slice = Instant::now();
    let mut last_estop_check: Option<Instant> = None;
    let abort_reason_ih = Arc::clone(&abort_reason);
    let taint_ih = taint_abort.clone();
    let pause_ih = pause_abort.clone();
    let estop_ih = Arc::clone(&estop_ctrl);

    rt.set_interrupt_handler(Some(Box::new(move || {
        if abort_reason_ih.load(Ordering::Acquire) != ABORT_NONE {
            return true;
        }
        if taint_ih.as_ref().is_some_and(|f| f.load(Ordering::Acquire)) {
            abort_reason_ih.store(ABORT_TAINT, Ordering::SeqCst);
            return true;
        }
        if pause_ih.as_ref().is_some_and(|f| f.load(Ordering::Acquire)) {
            abort_reason_ih.store(ABORT_PAUSE, Ordering::SeqCst);
            return true;
        }
        let now = Instant::now();
        if last_estop_check
            .is_none_or(|prev| now.saturating_duration_since(prev) >= Duration::from_millis(10))
        {
            last_estop_check = Some(now);
            if estop_ih.check_fast().is_err() {
                abort_reason_ih.store(ABORT_ESTOP, Ordering::SeqCst);
                return true;
            }
        }
        if now > deadline {
            abort_reason_ih.store(ABORT_TIMEOUT, Ordering::SeqCst);
            return true;
        }
        if slice_ms > 0
            && now.saturating_duration_since(last_slice) >= Duration::from_millis(slice_ms)
        {
            last_slice = now;
            std::thread::yield_now();
        }
        false
    })));

    let ctx = Context::full(&rt).map_err(|e| {
        CoreError::coded("SCRIPT_INIT", format!("QuickJS context init failed: {e}"))
    })?;

    let logs: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let observed_refs: Arc<Mutex<HashSet<String>>> = Arc::new(Mutex::new(HashSet::new()));
    let host_call_count = Arc::new(AtomicU32::new(0));
    let last_host_error: Arc<Mutex<Option<(String, String, bool)>>> = Arc::new(Mutex::new(None));
    let session_key = opts.session_key.clone();
    let default_serial = opts
        .serial
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string);
    let max_host_calls = cfg.max_host_calls;
    let strip_globals = cfg.strip_dangerous_globals;

    let eval_result: CoreResult<Value> = ctx.with(|ctx| {
        let globals = ctx.globals();
        let args_json =
            serde_json::to_string(&Value::Object(opts.args)).unwrap_or_else(|_| "{}".to_string());
        let args_val: rquickjs::Value<'_> = ctx
            .json_parse(args_json.as_bytes())
            .map_err(|e| CoreError::coded("SCRIPT_ARGS", e.to_string()))?;
        globals
            .set("args", args_val)
            .map_err(|e| CoreError::coded("SCRIPT_INIT", e.to_string()))?;

        let client_cb = Arc::clone(&client);
        let logs_cb = Arc::clone(&logs);
        let refs_cb = Arc::clone(&observed_refs);
        let calls_cb = Arc::clone(&host_call_count);
        let host_err_cb = Arc::clone(&last_host_error);
        let handle_cb = handle.clone();
        let sk_cb = session_key.clone();
        let serial_cb = default_serial.clone();
        let taint_cb = taint_abort.clone();
        let pause_cb = pause_abort.clone();
        let estop_cb = Arc::clone(&estop_ctrl);
        let abort_reason_cb = Arc::clone(&abort_reason);

        let host_call = Function::new(ctx.clone(), move |method: String, raw_json: String| -> String {
            if estop_cb.check_fast().is_err() {
                abort_reason_cb.store(ABORT_ESTOP, Ordering::SeqCst);
                *host_err_cb.lock().unwrap_or_else(|e| e.into_inner()) = Some((
                    "ESTOP_ACTIVE".into(),
                    "QuickJS script aborted: emergency stop is active.".into(),
                    true,
                ));
                return serde_json::json!({
                    "__err": "ESTOP_ACTIVE: emergency stop is active."
                })
                .to_string();
            }
            if taint_cb.as_ref().is_some_and(|f| f.load(Ordering::Acquire)) {
                abort_reason_cb.store(ABORT_TAINT, Ordering::SeqCst);
                *host_err_cb.lock().unwrap_or_else(|e| e.into_inner()) = Some((
                    "SESSION_TAINTED".into(),
                    "QuickJS script aborted: session is tainted.".into(),
                    true,
                ));
                return serde_json::json!({
                    "__err": "SESSION_TAINTED: session is tainted; observe required."
                })
                .to_string();
            }
            if pause_cb.as_ref().is_some_and(|f| f.load(Ordering::Acquire)) {
                abort_reason_cb.store(ABORT_PAUSE, Ordering::SeqCst);
                *host_err_cb.lock().unwrap_or_else(|e| e.into_inner()) = Some((
                    "PAUSED_BY_HUMAN".into(),
                    "QuickJS script aborted: paused by human.".into(),
                    true,
                ));
                return serde_json::json!({
                    "__err": "PAUSED_BY_HUMAN: automation paused by human."
                })
                .to_string();
            }
            if Instant::now() >= deadline {
                abort_reason_cb.store(ABORT_TIMEOUT, Ordering::SeqCst);
                *host_err_cb.lock().unwrap_or_else(|e| e.into_inner()) = Some((
                    "SCRIPT_TIMEOUT".into(),
                    "QuickJS script deadline exceeded.".into(),
                    false,
                ));
                return serde_json::json!({
                    "__err": "SCRIPT_TIMEOUT: QuickJS script deadline exceeded."
                })
                .to_string();
            }

            let prev_calls = calls_cb.fetch_add(1, Ordering::Relaxed);
            if prev_calls >= max_host_calls {
                let msg = format!(
                    "Script exceeded host call budget ({max_host_calls} calls)."
                );
                abort_reason_cb.store(ABORT_BUDGET, Ordering::SeqCst);
                *host_err_cb.lock().unwrap_or_else(|e| e.into_inner()) = Some((
                    "SCRIPT_CALL_BUDGET_EXCEEDED".into(),
                    msg.clone(),
                    true,
                ));
                return serde_json::json!({
                    "__err": format!("SCRIPT_CALL_BUDGET_EXCEEDED: {msg}")
                })
                .to_string();
            }

            let parsed: Value = serde_json::from_str(&raw_json).unwrap_or(Value::Null);
            let res: CoreResult<Value> = match method.as_str() {
                "log" => {
                    let msg = parsed
                        .as_str()
                        .map(ToString::to_string)
                        .unwrap_or_else(|| parsed.to_string());
                    logs_cb.lock().unwrap_or_else(|e| e.into_inner()).push(msg);
                    Ok(Value::Null)
                }
                "sleep" => {
                    let ms = parsed.as_u64().unwrap_or(100).min(30_000);
                    let target = Instant::now() + Duration::from_millis(ms);
                    loop {
                        if taint_cb.as_ref().is_some_and(|f| f.load(Ordering::Acquire)) {
                            abort_reason_cb.store(ABORT_TAINT, Ordering::SeqCst);
                            break;
                        }
                        if pause_cb.as_ref().is_some_and(|f| f.load(Ordering::Acquire)) {
                            abort_reason_cb.store(ABORT_PAUSE, Ordering::SeqCst);
                            break;
                        }
                        if estop_cb.check_fast().is_err() {
                            abort_reason_cb.store(ABORT_ESTOP, Ordering::SeqCst);
                            break;
                        }
                        let now = Instant::now();
                        if now >= deadline {
                            abort_reason_cb.store(ABORT_TIMEOUT, Ordering::SeqCst);
                            break;
                        }
                        if now >= target {
                            break;
                        }
                        let rem = target.min(deadline).saturating_duration_since(now);
                        let chunk = rem.min(Duration::from_millis(25));
                        std::thread::sleep(chunk);
                    }
                    if estop_cb.check_fast().is_err() {
                        Err(CoreError::policy(
                            "ESTOP_ACTIVE",
                            "QuickJS script aborted during sleep: emergency stop is active.",
                        ))
                    } else if taint_cb.as_ref().is_some_and(|f| f.load(Ordering::Acquire)) {
                        Err(CoreError::session_tainted(
                            "QuickJS script aborted during sleep: session tainted.",
                            None,
                        ))
                    } else if pause_cb.as_ref().is_some_and(|f| f.load(Ordering::Acquire)) {
                        Err(CoreError::policy(
                            "PAUSED_BY_HUMAN",
                            "QuickJS script aborted during sleep: paused by human.",
                        ))
                    } else if Instant::now() >= deadline {
                        Err(CoreError::coded(
                            "SCRIPT_TIMEOUT",
                            "QuickJS script deadline exceeded during android.sleep().",
                        ))
                    } else {
                        Ok(Value::Bool(true))
                    }
                }
                "wait" => {
                    let mut w: WaitOptions = match serde_json::from_value(parsed) {
                        Ok(o) => o,
                        Err(e) => {
                            return serde_json::json!({ "__err": format!("INVALID_PARAMS: {e}") })
                                .to_string();
                        }
                    };
                    if w.serial.is_none() {
                        w.serial = serial_cb.clone();
                    }
                    let rem_s = deadline
                        .saturating_duration_since(Instant::now())
                        .as_secs_f64();
                    if rem_s <= 0.0 {
                        abort_reason_cb.store(ABORT_TIMEOUT, Ordering::SeqCst);
                        Err(CoreError::coded(
                            "SCRIPT_TIMEOUT",
                            "QuickJS script deadline exceeded before android.wait().",
                        ))
                    } else {
                        w.timeout = Some(w.timeout.map_or(rem_s, |t| t.min(rem_s)));
                        block_on_with_script_guards(
                            &handle_cb,
                            deadline,
                            &taint_cb,
                            &pause_cb,
                            &estop_cb,
                            &abort_reason_cb,
                            ABORT_TIMEOUT,
                            ABORT_TAINT,
                            ABORT_PAUSE,
                            ABORT_ESTOP,
                            client_cb.wait(&w),
                        )
                    }
                }
                "wait_ready" => {
                    let mut w: WaitReadyOptions = serde_json::from_value(parsed).unwrap_or_default();
                    if w.serial.is_none() {
                        w.serial = serial_cb.clone();
                    }
                    if w.session_key.is_none() {
                        w.session_key = sk_cb.clone();
                    }
                    let rem_s = deadline
                        .saturating_duration_since(Instant::now())
                        .as_secs_f64();
                    if rem_s <= 0.0 {
                        abort_reason_cb.store(ABORT_TIMEOUT, Ordering::SeqCst);
                        Err(CoreError::coded(
                            "SCRIPT_TIMEOUT",
                            "QuickJS script deadline exceeded before android.waitReady().",
                        ))
                    } else {
                        w.timeout = Some(w.timeout.map_or(rem_s, |t| t.min(rem_s)));
                        block_on_with_script_guards(
                            &handle_cb,
                            deadline,
                            &taint_cb,
                            &pause_cb,
                            &estop_cb,
                            &abort_reason_cb,
                            ABORT_TIMEOUT,
                            ABORT_TAINT,
                            ABORT_PAUSE,
                            ABORT_ESTOP,
                            client_cb.wait_ready(&w),
                        )
                    }
                }
                "status" => {
                    let eff_serial = parsed
                        .get("serial")
                        .and_then(Value::as_str)
                        .or(serial_cb.as_deref());
                    handle_cb.block_on(client_cb.status(eff_serial, sk_cb.as_deref()))
                }
                "observe" => {
                    let mut o: ObserveOptions = serde_json::from_value(parsed).unwrap_or_default();
                    if o.serial.is_none() {
                        o.serial = serial_cb.clone();
                    }
                    o.include_image = false;
                    if restrict_out {
                        o.restrict_output_to_runtime = true;
                    }
                    let r = handle_cb
                        .block_on(client_cb.observe(&o))
                        .map(|(obs, _)| obs);
                    if let Ok(ref val) = r {
                        let mut guard = refs_cb.lock().unwrap_or_else(|e| e.into_inner());
                        guard.clear();
                        collect_observed_refs(val, &mut guard);
                    }
                    r
                }
                "read" => {
                    let eff_serial = parsed
                        .get("serial")
                        .and_then(Value::as_str)
                        .or(serial_cb.as_deref());
                    let app_only = parsed.get("app_only").and_then(Value::as_bool).unwrap_or(false);
                    let inter = parsed.get("interactive_only").and_then(Value::as_bool).unwrap_or(false);
                    let display_id = parsed
                        .get("display_id")
                        .and_then(Value::as_u64)
                        .map(|n| n as u32);
                    let r = handle_cb.block_on(client_cb.read(
                        eff_serial,
                        app_only,
                        inter,
                        false,
                        false,
                        Some(1500),
                        display_id,
                    ));
                    if let Ok(ref val) = r {
                        let mut guard = refs_cb.lock().unwrap_or_else(|e| e.into_inner());
                        collect_observed_refs(val, &mut guard);
                    }
                    r
                }
                "find" => {
                    let eff_serial = parsed
                        .get("serial")
                        .and_then(Value::as_str)
                        .or(serial_cb.as_deref());
                    let sel = parsed.get("selector").unwrap_or(&parsed);
                    let display_id = parsed
                        .get("display_id")
                        .and_then(Value::as_u64)
                        .map(|n| n as u32);
                    let r = handle_cb.block_on(client_cb.find(
                        sel,
                        eff_serial,
                        false,
                        None,
                        false,
                        display_id,
                    ));
                    if let Ok(ref val) = r {
                        let mut guard = refs_cb.lock().unwrap_or_else(|e| e.into_inner());
                        collect_observed_refs(val, &mut guard);
                    }
                    r
                }
                "find_visual" => {
                    let eff_serial = parsed
                        .get("serial")
                        .and_then(Value::as_str)
                        .or(serial_cb.as_deref());
                    let tmpl = parsed.get("template_path").and_then(Value::as_str);
                    let color = parsed
                        .get("color_rgb")
                        .or_else(|| parsed.get("color"))
                        .and_then(Value::as_str);
                    let tol = parsed
                        .get("tolerance")
                        .and_then(Value::as_u64)
                        .map(|n| n.min(255) as u8);
                    let min_score = parsed.get("min_score").and_then(Value::as_f64);
                    let max_matches = parsed
                        .get("max_matches")
                        .or_else(|| parsed.get("limit"))
                        .and_then(Value::as_u64)
                        .map(|n| n as usize);
                    let display_id = parsed
                        .get("display_id")
                        .and_then(Value::as_u64)
                        .map(|n| n as u32);
                    let method = parsed.get("method").and_then(Value::as_str);
                    let r = handle_cb.block_on(client_cb.find_visual(
                        eff_serial,
                        tmpl,
                        color,
                        tol,
                        min_score,
                        max_matches,
                        display_id,
                        restrict_out,
                        method,
                    ));
                    if let Ok(ref val) = r {
                        let mut guard = refs_cb.lock().unwrap_or_else(|e| e.into_inner());
                        collect_observed_refs(val, &mut guard);
                    }
                    r
                }
                "eval_task" => {
                    let eff_serial = parsed
                        .get("serial")
                        .and_then(Value::as_str)
                        .or(serial_cb.as_deref())
                        .map(ToString::to_string);
                    let spec: TaskEvalSpec = match serde_json::from_value(parsed) {
                        Ok(s) => s,
                        Err(e) => {
                            return serde_json::json!({ "__err": format!("INVALID_PARAMS: {e}") })
                                .to_string();
                        }
                    };
                    handle_cb.block_on(client_cb.eval_task(&spec, eff_serial.as_deref()))
                }
                "act" => {
                    let mut act: AndroidAction = match serde_json::from_value(parsed) {
                        Ok(a) => a,
                        Err(e) => return serde_json::json!({ "__err": e.to_string() }).to_string(),
                    };
                    if act.serial.is_none() {
                        act.serial = serial_cb.clone();
                    }
                    if let Some(ref raw_ref) = act.element_ref {
                        let base_ref = normalize_ref_base(raw_ref);
                        if base_ref.is_empty() || !refs_cb.lock().unwrap_or_else(|e| e.into_inner()).contains(base_ref) {
                            let err = CoreError::policy(
                                "INVALID_HANDLE",
                                format!(
                                    "Forged or unobserved element ref '{raw_ref}' rejected before reaching device."
                                ),
                            );
                            abort_reason_cb.store(ABORT_INVALID_HANDLE, Ordering::SeqCst);
                            *host_err_cb.lock().unwrap_or_else(|e| e.into_inner()) =
                                Some(("INVALID_HANDLE".into(), err.to_string(), true));
                            return serde_json::json!({
                                "__err": format!("INVALID_HANDLE: {err}")
                            })
                            .to_string();
                        }
                    }
                    if act.session_key.is_none() {
                        act.session_key = sk_cb.clone();
                    }
                    let is_push = matches!(
                        act.action.trim().to_ascii_lowercase().as_str(),
                        "push_file" | "push"
                    );
                    if restrict_out || is_push {
                        act.restrict_output_to_runtime = true;
                    }
                    handle_cb.block_on(client_cb.act(&act))
                }
                "fill_secret" => {
                    let mut req: FillSecretRequest = match serde_json::from_value(parsed) {
                        Ok(r) => r,
                        Err(e) => {
                            return serde_json::json!({ "__err": format!("INVALID_PARAMS: {e}") })
                                .to_string();
                        }
                    };
                    if let Some(ref raw_ref) = req.target_ref {
                        let base_ref = normalize_ref_base(raw_ref);
                        if base_ref.is_empty() || !refs_cb.lock().unwrap_or_else(|e| e.into_inner()).contains(base_ref) {
                            let err = CoreError::policy(
                                "INVALID_HANDLE",
                                format!(
                                    "Forged or unobserved element ref '{raw_ref}' rejected before fill_secret."
                                ),
                            );
                            abort_reason_cb.store(ABORT_INVALID_HANDLE, Ordering::SeqCst);
                            *host_err_cb.lock().unwrap_or_else(|e| e.into_inner()) =
                                Some(("INVALID_HANDLE".into(), err.to_string(), true));
                            return serde_json::json!({
                                "__err": format!("INVALID_HANDLE: {err}")
                            })
                            .to_string();
                        }
                    }
                    if req.serial.is_none() {
                        req.serial = serial_cb.clone();
                    }
                    if req.session_key.is_none() {
                        req.session_key = sk_cb.clone();
                    }
                    handle_cb.block_on(client_cb.fill_secret(req))
                }
                "control_lock" => {
                    let op = parsed
                        .get("operation")
                        .and_then(Value::as_str)
                        .unwrap_or("status");
                    let eff_sk = parsed
                        .get("session_key")
                        .and_then(Value::as_str)
                        .or(sk_cb.as_deref());
                    if op.eq_ignore_ascii_case("wait") {
                        let mut w: WaitLockOptions =
                            serde_json::from_value(parsed).unwrap_or_default();
                        if w.session_key.is_none() {
                            w.session_key = sk_cb.clone();
                        }
                        let rem_s = deadline
                            .saturating_duration_since(Instant::now())
                            .as_secs_f64();
                        if rem_s <= 0.0 {
                            abort_reason_cb.store(ABORT_TIMEOUT, Ordering::SeqCst);
                            Err(CoreError::coded(
                                "SCRIPT_TIMEOUT",
                                "QuickJS script deadline exceeded before controlLock(wait).",
                            ))
                        } else {
                            w.timeout = Some(w.timeout.map_or(rem_s, |t| t.min(rem_s)));
                            block_on_with_script_guards(
                                &handle_cb,
                                deadline,
                                &taint_cb,
                                &pause_cb,
                                &estop_cb,
                                &abort_reason_cb,
                                ABORT_TIMEOUT,
                                ABORT_TAINT,
                                ABORT_PAUSE,
                                ABORT_ESTOP,
                                client_cb.wait_control_lock(&w),
                            )
                            .and_then(|r| Ok(serde_json::to_value(r)?))
                        }
                    } else {
                        handle_cb
                            .block_on(client_cb.control_lock_op(
                                op,
                                eff_sk,
                                parsed.get("owner").and_then(Value::as_str),
                                parsed.get("reason").and_then(Value::as_str),
                                parsed.get("ttl").and_then(Value::as_u64),
                                parsed
                                    .get("end_keep_awake")
                                    .and_then(Value::as_bool)
                                    .unwrap_or(false),
                            ))
                            .and_then(|r| Ok(serde_json::to_value(r)?))
                    }
                }
                other => Err(CoreError::coded(
                    "UNKNOWN_HOST_CALL",
                    format!("unknown host call {other}"),
                )),
            };
            match res {
                Ok(val) => serde_json::json!({ "__ok": val }).to_string(),
                Err(err) => {
                    if matches!(
                        err.code(),
                        "SCRIPT_CALL_BUDGET_EXCEEDED"
                            | "INVALID_HANDLE"
                            | "SESSION_TAINTED"
                            | "PAUSED_BY_HUMAN"
                            | "ESTOP_ACTIVE"
                            | "SCRIPT_TIMEOUT"
                    ) {
                        let is_pol = !matches!(err.code(), "SCRIPT_TIMEOUT");
                        *host_err_cb.lock().unwrap_or_else(|e| e.into_inner()) =
                            Some((err.code().to_string(), err.to_string(), is_pol));
                    }
                    serde_json::json!({ "__err": format!("{}: {}", err.code(), err) }).to_string()
                }
            }
        })
        .map_err(|e| CoreError::coded("SCRIPT_INIT", e.to_string()))?;

        globals
            .set("__host_call", host_call)
            .map_err(|e| CoreError::coded("SCRIPT_INIT", e.to_string()))?;

        let shim = r##"
        (() => {
            const hostCall = globalThis.__host_call;
            delete globalThis.__host_call;
            const __validHandles = new WeakSet();
            const __observeHandles = new WeakSet();
            const __validRefs = new Set();

            function __normalizeRef(r) {
                if (typeof r !== "string") {
                    return "";
                }
                const beforeHash = r.split("#")[0].trim();
                return beforeHash.replace(/^(@e\d+)-s\d+$/, "$1");
            }

            function __unwrap(raw) {
                const parsed = JSON.parse(raw);
                if (Object.prototype.hasOwnProperty.call(parsed, "__err")) {
                    throw new Error(parsed.__err);
                }
                return parsed.__ok;
            }

            function __registerHandles(res, fromObserve) {
                if (fromObserve) {
                    __validRefs.clear();
                }
                if (!res || typeof res !== "object") {
                    return res;
                }
                for (const key of ["elements", "matches", "icons"]) {
                    const arr = res[key];
                    if (Array.isArray(arr)) {
                        for (const item of arr) {
                            if (item && typeof item === "object") {
                                __validHandles.add(item);
                                if (fromObserve) {
                                    __observeHandles.add(item);
                                }
                                if (typeof item.ref === "string") {
                                    const base = __normalizeRef(item.ref);
                                    if (base) {
                                        __validRefs.add(base);
                                    }
                                }
                            }
                        }
                    }
                }
                return res;
            }

            function __applyHandleToReq(req, h) {
                if (__observeHandles.has(h) && typeof h.ref === "string" && h.ref.trim()) {
                    req.ref = h.ref;
                    return;
                }
                if (Array.isArray(h.center) && h.center.length >= 2 && Number.isFinite(h.center[0]) && Number.isFinite(h.center[1])) {
                    req.x = h.center[0];
                    req.y = h.center[1];
                } else if (h.bounds && typeof h.bounds === "object" && h.bounds.width > 0 && h.bounds.height > 0) {
                    req.x = h.bounds.x + Math.floor(h.bounds.width / 2);
                    req.y = h.bounds.y + Math.floor(h.bounds.height / 2);
                } else if (typeof h.resource_id === "string" && h.resource_id.trim()) {
                    req.selector = { resource_id: h.resource_id };
                } else if (typeof h.label === "string" && h.label.trim()) {
                    req.selector = h.label;
                } else if (typeof h.ref === "string" && h.ref.trim()) {
                    req.ref = h.ref;
                }
                if (typeof h.label === "string" && h.label.trim() && req.label === undefined) {
                    req.label = h.label;
                }
                if (typeof h.display_id === "number" && req.display_id === undefined) {
                    req.display_id = h.display_id;
                }
            }

            function __buildTargetReq(actionName, target, extra) {
                if (typeof target === "string") {
                    return Object.assign({ action: actionName, selector: target }, extra || {});
                }
                if (target && typeof target === "object") {
                    if (target.handle !== undefined) {
                        if (!target.handle || typeof target.handle !== "object" || !__validHandles.has(target.handle)) {
                            throw new Error("INVALID_HANDLE: handle object was not issued by observe/read/find");
                        }
                        const out = Object.assign({ action: actionName }, extra || {}, target);
                        delete out.handle;
                        __applyHandleToReq(out, target.handle);
                        return out;
                    }
                    const looksLikeElement = (target.bounds !== undefined || target.role !== undefined || (target.ref !== undefined && target.label !== undefined)) && !target.selector && !target.action;
                    if (looksLikeElement && !__validHandles.has(target)) {
                        throw new Error("INVALID_HANDLE: forged element handle object rejected");
                    }
                    if (looksLikeElement) {
                        const out = Object.assign({ action: actionName }, extra || {});
                        __applyHandleToReq(out, target);
                        return out;
                    }
                    return Object.assign({ action: actionName }, extra || {}, target);
                }
                return Object.assign({ action: actionName }, extra || {});
            }

            const __sdk = {
                status() { return __unwrap(hostCall("status", "{}")); },
                observe(opts) { return __registerHandles(__unwrap(hostCall("observe", JSON.stringify(opts || {}))), true); },
                read(opts) { return __registerHandles(__unwrap(hostCall("read", JSON.stringify(opts || {}))), false); },
                find(selector, opts) {
                    let payload;
                    if (selector && typeof selector === "object" && Object.prototype.hasOwnProperty.call(selector, "selector")) {
                        payload = Object.assign({}, selector, opts || {});
                    } else {
                        payload = Object.assign({}, opts || {}, { selector });
                        if (selector && typeof selector === "object" && selector.display_id !== undefined && payload.display_id === undefined) {
                            payload.display_id = selector.display_id;
                        }
                    }
                    return __registerHandles(__unwrap(hostCall("find", JSON.stringify(payload))), false);
                },
                findVisual(opts) { return __registerHandles(__unwrap(hostCall("find_visual", JSON.stringify(opts || {}))), false); },
                evalTask(spec) { return __unwrap(hostCall("eval_task", JSON.stringify(spec || {}))); },
                wait(opts) { return __unwrap(hostCall("wait", JSON.stringify(opts || {}))); },
                waitReady(opts) { return __unwrap(hostCall("wait_ready", JSON.stringify(opts || {}))); },
                isValidHandle(h) { return Boolean(h && typeof h === "object" && __validHandles.has(h)); },
                isValidRef(r) {
                    const base = __normalizeRef(r);
                    return Boolean(base && __validRefs.has(base));
                },
                act(req) {
                    const obj = req && typeof req === "object" ? Object.assign({}, req) : {};
                    if (obj.handle !== undefined) {
                        if (!obj.handle || typeof obj.handle !== "object" || !__validHandles.has(obj.handle)) {
                            throw new Error("INVALID_HANDLE: handle object was not issued by observe/read/find");
                        }
                        const h = obj.handle;
                        delete obj.handle;
                        __applyHandleToReq(obj, h);
                    }
                    return __unwrap(hostCall("act", JSON.stringify(obj)));
                },
                tap(target) { return this.act(__buildTargetReq("tap", target, null)); },
                doubleTap(target) { return this.act(__buildTargetReq("double_tap", target, null)); },
                longPress(target, hold) { return this.act(__buildTargetReq("long_press", target, { hold: hold || 0.8 })); },
                fill(target, text, opts) {
                    if (target && typeof target === "object" && target.text !== undefined && text === undefined) {
                        return this.act(__buildTargetReq("fill", target, null));
                    }
                    return this.act(__buildTargetReq("fill", target, Object.assign({ text }, opts || {})));
                },
                type(text, opts) { return this.act(Object.assign({ action: "type_text", text }, opts || {})); },
                swipe(direction, opts) {
                    if (direction && typeof direction === "object") {
                        return this.act(Object.assign({ action: "swipe" }, direction, opts || {}));
                    }
                    return this.act(Object.assign({ action: "swipe", direction }, opts || {}));
                },
                drag(opts) { return this.act(Object.assign({ action: "drag" }, opts || {})); },
                pinch(opts) { return this.act(Object.assign({ action: "pinch" }, opts || {})); },
                scroll(direction, opts) {
                    if (direction && typeof direction === "object") {
                        return this.act(Object.assign({ action: "scroll" }, direction, opts || {}));
                    }
                    return this.act(Object.assign({ action: "scroll", direction }, opts || {}));
                },
                key(key, count) { return this.act({ action: "press_key", key, count: count || 1 }); },
                button(button) { return this.act({ action: "press_button", button }); },
                home() { return this.act({ action: "home" }); },
                back() { return this.act({ action: "back" }); },
                launch(pkg) { return this.act({ action: "launch_app", package: pkg }); },
                terminate(pkg) { return this.act({ action: "terminate_app", package: pkg }); },
                fillSecret(opts) {
                    const obj = opts && typeof opts === "object" ? Object.assign({}, opts) : {};
                    if (obj.handle !== undefined) {
                        if (!obj.handle || typeof obj.handle !== "object" || !__validHandles.has(obj.handle)) {
                            throw new Error("INVALID_HANDLE: handle object was not issued by observe/read/find");
                        }
                        const h = obj.handle;
                        delete obj.handle;
                        __applyHandleToReq(obj, h);
                    }
                    if (typeof obj.ref === "string") {
                        const base = __normalizeRef(obj.ref);
                        if (!base || !__validRefs.has(base)) {
                            throw new Error("INVALID_HANDLE: ref '" + obj.ref + "' was not observed in this script");
                        }
                    }
                    return __unwrap(hostCall("fill_secret", JSON.stringify(obj)));
                },
                controlLock(opts) {
                    const obj = typeof opts === "string"
                        ? { operation: opts }
                        : (opts && typeof opts === "object" ? opts : {});
                    return __unwrap(hostCall("control_lock", JSON.stringify(obj)));
                },
                sleep(ms) { return __unwrap(hostCall("sleep", JSON.stringify(ms || 100))); },
                log(...parts) { return __unwrap(hostCall("log", JSON.stringify(parts.map(String).join(" ")))); },
            };
            globalThis.android = __sdk;
            globalThis.phone = __sdk;
            globalThis.console = { log: (...a) => android.log(...a) };
        })();
        "##;
        let shim_res = ctx.eval::<rquickjs::Value<'_>, _>(shim);
        if abort_reason.load(Ordering::Acquire) == ABORT_ESTOP
            || estop_ctrl.check_fast().is_err()
        {
            return Err(CoreError::policy(
                "ESTOP_ACTIVE",
                "QuickJS script interrupted: emergency stop is active.",
            ));
        }
        if abort_reason.load(Ordering::Acquire) == ABORT_TAINT
            || taint_abort
                .as_ref()
                .is_some_and(|f| f.load(Ordering::Acquire))
        {
            return Err(CoreError::session_tainted(
                "QuickJS script interrupted: session tainted.",
                None,
            ));
        }
        if abort_reason.load(Ordering::Acquire) == ABORT_PAUSE
            || pause_abort
                .as_ref()
                .is_some_and(|f| f.load(Ordering::Acquire))
        {
            return Err(CoreError::policy(
                "PAUSED_BY_HUMAN",
                "QuickJS script interrupted: paused by human.",
            ));
        }
        let _: rquickjs::Value<'_> = shim_res
            .map_err(|e| CoreError::coded("SCRIPT_SHIM", format!("QuickJS shim error: {e}")))?;

        if strip_globals {
            let strip_js = r#"
            (() => {
                try {
                    const fnProto = Object.getPrototypeOf(function () {});
                    Object.defineProperty(fnProto, "constructor", {
                        value: undefined,
                        writable: false,
                        configurable: false
                    });
                } catch (_) {}
                try {
                    const genProto = Object.getPrototypeOf(function* () {});
                    Object.defineProperty(genProto, "constructor", {
                        value: undefined,
                        writable: false,
                        configurable: false
                    });
                } catch (_) {}
                try {
                    const asyncProto = Object.getPrototypeOf(async function () {});
                    Object.defineProperty(asyncProto, "constructor", {
                        value: undefined,
                        writable: false,
                        configurable: false
                    });
                } catch (_) {}
                try {
                    const asyncGenProto = Object.getPrototypeOf(async function* () {});
                    Object.defineProperty(asyncGenProto, "constructor", {
                        value: undefined,
                        writable: false,
                        configurable: false
                    });
                } catch (_) {}
                delete globalThis.eval;
                delete globalThis.Function;
                if (typeof globalThis.eval !== "undefined" || typeof globalThis.Function !== "undefined") {
                    throw new Error("SCRIPT_SANDBOX_VIOLATION: eval/Function remain accessible");
                }
            })();
            "#;
            let _: rquickjs::Value<'_> = ctx.eval(strip_js).map_err(|e| {
                CoreError::policy(
                    "SCRIPT_SANDBOX_VIOLATION",
                    format!("Failed to strip dangerous globals: {e}"),
                )
            })?;
        }

        let eval_res = ctx.eval::<rquickjs::Value<'_>, _>(code);

        if abort_reason.load(Ordering::Acquire) == ABORT_ESTOP
            || estop_ctrl.check_fast().is_err()
        {
            return Err(CoreError::policy(
                "ESTOP_ACTIVE",
                "QuickJS script interrupted: emergency stop is active.",
            ));
        }
        if abort_reason.load(Ordering::Acquire) == ABORT_TAINT
            || taint_abort
                .as_ref()
                .is_some_and(|f| f.load(Ordering::Acquire))
        {
            return Err(CoreError::session_tainted(
                "QuickJS script interrupted: session tainted.",
                None,
            ));
        }
        if abort_reason.load(Ordering::Acquire) == ABORT_PAUSE
            || pause_abort
                .as_ref()
                .is_some_and(|f| f.load(Ordering::Acquire))
        {
            return Err(CoreError::policy(
                "PAUSED_BY_HUMAN",
                "QuickJS script interrupted: paused by human.",
            ));
        }
        if abort_reason.load(Ordering::Acquire) == ABORT_TIMEOUT {
            return Err(CoreError::coded(
                "SCRIPT_TIMEOUT",
                "SCRIPT_TIMEOUT: QuickJS script exceeded CPU deadline.",
            ));
        }
        // Uncatchable fatal host errors (`SCRIPT_CALL_BUDGET_EXCEEDED`, `INVALID_HANDLE`, etc.)
        // fail the script execution even if user JS wrapped the host call in `try { ... } catch {}`.
        if let Some((err_code, err_msg, is_pol)) = last_host_error.lock().unwrap_or_else(|e| e.into_inner()).take() {
            if is_pol {
                return Err(CoreError::policy(err_code, err_msg));
            }
            return Err(CoreError::coded(err_code, err_msg));
        }

        let val = eval_res.map_err(|e| {
            let detail = ctx
                .catch()
                .as_exception()
                .and_then(|ex| ex.message())
                .unwrap_or_else(|| e.to_string());
            CoreError::coded("SCRIPT_ERROR", detail)
        })?;

        let _ = Object::new(ctx.clone());
        let json_str = ctx
            .json_stringify(val)
            .map_err(|e| CoreError::coded("SCRIPT_RESULT", e.to_string()))?
            .and_then(|s| s.to_string().ok())
            .unwrap_or_else(|| "null".to_string());
        let out_val: Value = serde_json::from_str(&json_str).unwrap_or(Value::Null);
        Ok(out_val)
    });

    let value = eval_result?;
    let collected_logs = logs.lock().unwrap_or_else(|e| e.into_inner()).clone();
    Ok(ScriptRunResult {
        ok: true,
        value,
        logs: collected_logs,
        elapsed_ms: started.elapsed().as_millis() as u64,
    })
}

#[cfg(not(feature = "scripting"))]
pub async fn run_script(
    _client: Arc<AndroidClient>,
    _code: String,
    _opts: ScriptRunOptions,
) -> CoreResult<ScriptRunResult> {
    Err(CoreError::coded(
        "SCRIPTING_DISABLED",
        "Built without the `scripting` (QuickJS) feature.",
    ))
}

#[cfg(all(test, feature = "scripting"))]
mod tests {
    use super::*;

    #[tokio::test]
    async fn executes_quickjs_code_mode_script_against_mock_android() {
        let tmp = tempfile::tempdir().unwrap();
        let client = Arc::new(AndroidClient::mock(
            true,
            false,
            false,
            None,
            Some(tmp.path()),
        ));
        let mut args = Map::new();
        args.insert("target".into(), Value::String("Bluetooth".into()));

        let res = run_script(
            client,
            r#"
            android.log("checking android status");
            const st = android.status();
            const found = android.find(args.target);
            const tapRes = android.tap({ selector: args.target });
            const evalRes = android.evalTask({
                task_id: "qjs_eval",
                assertions: [{ name: "has_wifi", condition: { text: "Wi-Fi" } }]
            });
            const visRes = android.findVisual({ color_rgb: "248,249,252", tolerance: 4 });
            ({
                serial: st.serial,
                found_count: found.count,
                tap_ok: tapRes.ok,
                eval_passed: evalRes.all_passed,
                vis_count: visRes.count
            });
            "#
            .to_string(),
            ScriptRunOptions {
                args,
                timeout_s: Some(30.0),
                memory_mb: Some(32),
                session_key: None,
                ..Default::default()
            },
        )
        .await
        .unwrap();

        assert!(res.ok);
        assert_eq!(res.logs, vec!["checking android status"]);
        assert_eq!(res.value["found_count"], 1);
        assert_eq!(res.value["tap_ok"], true);
        assert_eq!(res.value["eval_passed"], true);
        assert_eq!(res.value["vis_count"], 1);
    }

    #[tokio::test]
    async fn quickjs_sleep_respects_timeout_deadline_and_sdk_wrappers_work() {
        let tmp = tempfile::tempdir().unwrap();
        let client = Arc::new(AndroidClient::mock(
            true,
            false,
            false,
            None,
            Some(tmp.path()),
        ));

        // 1. android.sleep(5000) under a 0.15s deadline MUST abort promptly (< 600ms)
        let started = Instant::now();
        let err = run_script(
            Arc::clone(&client),
            "android.sleep(5000);".into(),
            ScriptRunOptions {
                timeout_s: Some(0.15),
                ..Default::default()
            },
        )
        .await
        .unwrap_err();
        assert!(
            started.elapsed() < Duration::from_millis(700),
            "sleep ignored deadline: {:?}",
            started.elapsed()
        );
        assert!(
            err.to_string().contains("SCRIPT_TIMEOUT")
                || err.to_string().contains("interrupted")
                || err.code() == "SCRIPT_ERROR",
            "unexpected error: {err:?}"
        );

        // 2. New __sdk wrappers: wait, waitReady, drag, pinch, fill, longPress, doubleTap, terminate
        let res = run_script(
            client,
            r#"
            const w = android.wait({ text: "Wi-Fi", timeout: 1.0, interval: 0.05 });
            const wr = android.waitReady({ timeout: 1.0, interval: 0.05 });
            android.sleep(60);
            const dt = android.doubleTap("Bluetooth");
            android.sleep(60);
            const lp = android.longPress("Bluetooth", 0.5);
            android.sleep(60);
            const dr = android.drag({ x: 100, y: 500, x2: 100, y2: 200 });
            android.sleep(60);
            const pn = android.pinch({ scale: 1.3, steps: 6 });
            android.sleep(60);
            const fl = android.fill("Search settings", "hello");
            android.sleep(60);
            const tm = android.terminate("com.android.chrome");
            ({ w: w.matched, wr: wr.ready, dt: dt.ok, lp: lp.ok, dr: dr.ok, pn: pn.ok, fl: fl.ok, tm: tm.ok });
            "#
            .into(),
            ScriptRunOptions {
                timeout_s: Some(10.0),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        assert_eq!(res.value["w"], true);
        assert_eq!(res.value["wr"], true);
        assert_eq!(res.value["dt"], true);
        assert_eq!(res.value["lp"], true);
        assert_eq!(res.value["dr"], true);
        assert_eq!(res.value["pn"], true);
        assert_eq!(res.value["fl"], true);
        assert_eq!(res.value["tm"], true);
    }

    #[tokio::test]
    async fn sandbox_strips_eval_and_function_and_enforces_host_call_budget() {
        let tmp = tempfile::tempdir().unwrap();
        let client = Arc::new(AndroidClient::mock(
            true,
            false,
            false,
            None,
            Some(tmp.path()),
        ));

        // 1. Dangerous globals (eval, Function, fn.constructor) are stripped
        let res = run_script(
            Arc::clone(&client),
            r#"
            let ctorBlocked = false;
            try {
                const c = (() => {}).constructor;
                if (typeof c === "function") {
                    c("return 1")();
                } else {
                    ctorBlocked = true;
                }
            } catch (_) {
                ctorBlocked = true;
            }
            let asyncGenCtorBlocked = false;
            try {
                const agc = (async function* () {}).constructor;
                if (typeof agc === "function") {
                    agc("return 1")();
                } else {
                    asyncGenCtorBlocked = true;
                }
            } catch (_) {
                asyncGenCtorBlocked = true;
            }
            ({
                evalType: typeof eval,
                fnType: typeof Function,
                ctorBlocked,
                asyncGenCtorBlocked
            });
            "#
            .into(),
            ScriptRunOptions::default(),
        )
        .await
        .unwrap();
        assert_eq!(res.value["evalType"], "undefined");
        assert_eq!(res.value["fnType"], "undefined");
        assert_eq!(res.value["ctorBlocked"], true);
        assert_eq!(res.value["asyncGenCtorBlocked"], true);

        // 2. Host call budget enforced cleanly
        let err = run_script(
            client,
            r#"
            android.status();
            android.status();
            android.status();
            android.status();
            "#
            .into(),
            ScriptRunOptions {
                sandbox: Some(ScriptSandboxConfig {
                    max_host_calls: 3,
                    ..Default::default()
                }),
                ..Default::default()
            },
        )
        .await
        .unwrap_err();
        assert_eq!(err.code(), "SCRIPT_CALL_BUDGET_EXCEEDED");
        assert_eq!(err.exit_code(), crate::error::EXIT_POLICY);
    }

    #[tokio::test]
    async fn sandbox_rejects_forged_handles_and_taint_abort_pierces_try_catch() {
        let tmp = tempfile::tempdir().unwrap();
        let client = Arc::new(AndroidClient::mock(
            true,
            false,
            false,
            None,
            Some(tmp.path()),
        ));

        // 1. Forged @e999 ref and forged JS handle objects are rejected before reaching device;
        //    real handle returned by observe() works and passes isValidHandle().
        let res = run_script(
            Arc::clone(&client),
            r#"
            const obs = android.observe({});
            const realEl = obs.elements[0];
            const forgedObj = { ref: realEl.ref, label: "forged", bounds: { x: 0, y: 0, width: 10, height: 10 } };
            let forgedObjErr = null;
            try {
                android.tap(forgedObj);
            } catch (e) {
                forgedObjErr = String(e.message || e);
            }
            let forgedHandleParamErr = null;
            try {
                android.tap({ handle: { ref: realEl.ref } });
            } catch (e) {
                forgedHandleParamErr = String(e.message || e);
            }
            const realTap = android.tap(realEl);
            ({
                realValid: phone.isValidHandle(realEl),
                forgedValid: phone.isValidHandle(forgedObj),
                forgedObjErr,
                forgedHandleParamErr,
                realTapOk: realTap.ok
            });
            "#
            .into(),
            ScriptRunOptions::default(),
        )
        .await
        .unwrap();
        assert_eq!(res.value["realValid"], true);
        assert_eq!(res.value["forgedValid"], false);
        assert!(
            res.value["forgedObjErr"]
                .as_str()
                .unwrap_or("")
                .contains("INVALID_HANDLE")
        );
        assert!(
            res.value["forgedHandleParamErr"]
                .as_str()
                .unwrap_or("")
                .contains("INVALID_HANDLE")
        );
        assert_eq!(res.value["realTapOk"], true);

        // Forged @e999 ref reaching Rust host_call CANNOT be swallowed by JS try/catch!
        let forged_host_err = run_script(
            Arc::clone(&client),
            r#"
            try {
                android.tap({ ref: "@e999" });
            } catch (_) {}
            "swallowed";
            "#
            .into(),
            ScriptRunOptions::default(),
        )
        .await
        .unwrap_err();
        assert_eq!(forged_host_err.code(), "INVALID_HANDLE");
        assert_eq!(forged_host_err.exit_code(), crate::error::EXIT_POLICY);

        // Host call budget exhaustion CANNOT be swallowed by JS try/catch!
        let budget_try_catch_err = run_script(
            Arc::clone(&client),
            r#"
            for (let i = 0; i < 10; i++) {
                try {
                    android.status();
                } catch (_) {}
            }
            "swallowed";
            "#
            .into(),
            ScriptRunOptions {
                sandbox: Some(ScriptSandboxConfig {
                    max_host_calls: 2,
                    ..Default::default()
                }),
                ..Default::default()
            },
        )
        .await
        .unwrap_err();
        assert_eq!(budget_try_catch_err.code(), "SCRIPT_CALL_BUDGET_EXCEEDED");
        assert_eq!(budget_try_catch_err.exit_code(), crate::error::EXIT_POLICY);

        // 2. taint_abort pierces JS `try { while (true) {} } catch (e) {}`!
        let abort_flag = Arc::new(AtomicBool::new(false));
        let trigger = Arc::clone(&abort_flag);
        let flipper = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(40)).await;
            trigger.store(true, Ordering::SeqCst);
        });

        let started = Instant::now();
        let err = run_script(
            Arc::clone(&client),
            r#"
            try {
                while (true) {
                    // tight infinite loop wrapped in try/catch
                }
            } catch (e) {
                // JS cannot catch QuickJS taint interruption
            }
            "should_not_reach";
            "#
            .into(),
            ScriptRunOptions {
                timeout_s: Some(10.0),
                abort_signal: Some(abort_flag),
                ..Default::default()
            },
        )
        .await
        .unwrap_err();
        flipper.await.unwrap();
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "taint_abort took too long: {:?}",
            started.elapsed()
        );
        assert_eq!(err.code(), "SESSION_TAINTED");
        assert_eq!(err.exit_code(), crate::error::EXIT_POLICY);

        // 3. pause_abort and max_stack_bytes enforcement
        let pause_flag = Arc::new(AtomicBool::new(true));
        let paused_err = run_script(
            Arc::clone(&client),
            "android.status();".into(),
            ScriptRunOptions {
                pause_abort: Some(pause_flag),
                ..Default::default()
            },
        )
        .await
        .unwrap_err();
        assert_eq!(paused_err.code(), "PAUSED_BY_HUMAN");
        assert_eq!(paused_err.exit_code(), crate::error::EXIT_POLICY);

        let stack_err = run_script(
            client,
            "function rec(n) { return rec(n + 1); } rec(0);".into(),
            ScriptRunOptions {
                sandbox: Some(ScriptSandboxConfig {
                    max_stack_bytes: 64 * 1024,
                    ..Default::default()
                }),
                ..Default::default()
            },
        )
        .await
        .unwrap_err();
        assert_eq!(stack_err.code(), "SCRIPT_ERROR");
    }

    /// A device whose focused field is a password box bound to the `app_pin` alias (`948271`).
    fn pin_screen_client(
        runtime_dir: &std::path::Path,
    ) -> (Arc<crate::MockAndroidBackend>, Arc<AndroidClient>) {
        use crate::secrets::InMemorySecretProvider;

        let secrets = Arc::new(InMemorySecretProvider::new());
        secrets.insert("app_pin", "948271").unwrap();
        secrets.bind("app_pin", &["com.android.settings"]).unwrap();
        let mock = Arc::new(crate::MockAndroidBackend::new());
        mock.state.lock().unwrap().custom_ax_xml = Some(
            r#"<hierarchy rotation="0"><node class="android.widget.EditText" package="com.android.settings" content-desc="Search settings" password="true" focused="true" clickable="true" enabled="true" bounds="[48,240][1032,360]" /></hierarchy>"#
                .into(),
        );
        let client = Arc::new(
            AndroidClient::with_backend(
                mock.clone(),
                None,
                true,
                false,
                false,
                None,
                runtime_dir.to_path_buf(),
            )
            .with_secret_provider(secrets),
        );
        (mock, client)
    }

    #[tokio::test]
    async fn quickjs_exposes_fill_secret_and_control_lock() {
        let tmp = tempfile::tempdir().unwrap();
        let (_mock, client) = pin_screen_client(tmp.path());
        let res = run_script(
            client,
            r#"
            const acq = android.controlLock({ operation: "acquire", owner: "qjs-test", ttl: 60 });
            const st = phone.controlLock("status");
            const obs = android.observe({});
            const sec = android.fillSecret({
                alias: "app_pin",
                allow_any_non_sensitive: true,
                selector: "Search settings",
                observation_id: obs.observation_id,
                // Digits typed on a code screen need the user's approval.
                confirm_risky: true
            });
            const rel = android.controlLock({ operation: "release" });
            ({
                acq_ok: acq.ok,
                epoch: acq.control_epoch,
                mine: st.control_lock && st.control_lock.mine,
                sec_ok: sec.ok,
                sec_redacted: sec.redacted,
                sec_len: sec.length,
                rel_ok: rel.ok
            });
            "#
            .into(),
            ScriptRunOptions {
                session_key: Some("qjs-secret-session".into()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        assert_eq!(res.value["acq_ok"], true);
        assert!(res.value["epoch"].as_u64().unwrap_or(0) >= 1);
        assert_eq!(res.value["mine"], true);
        assert_eq!(res.value["sec_ok"], true);
        assert_eq!(res.value["sec_redacted"], true);
        assert_eq!(res.value["sec_len"], Value::Null);
        assert_eq!(res.value["rel_ok"], true);
    }

    #[tokio::test]
    async fn quickjs_fill_secret_of_a_pin_on_a_code_screen_is_refused_without_approval() {
        let tmp = tempfile::tempdir().unwrap();
        let (mock, client) = pin_screen_client(tmp.path());
        let err = run_script(
            client,
            r#"
            android.controlLock({ operation: "acquire", owner: "qjs-test", ttl: 60 });
            const obs = android.observe({});
            android.fillSecret({
                alias: "app_pin",
                allow_any_non_sensitive: true,
                selector: "Search settings",
                observation_id: obs.observation_id
            });
            "#
            .into(),
            ScriptRunOptions {
                session_key: Some("qjs-secret-session".into()),
                ..Default::default()
            },
        )
        .await
        .unwrap_err();
        assert!(err.to_string().contains("APPROVAL_REQUIRED"), "{err}");
        assert!(mock.state.lock().unwrap().typed_text.is_empty());
    }

    #[tokio::test]
    async fn quickjs_sdk_fixes_find_handles_gen_refs_swipe_obj_wait_deadline_and_estop() {
        let tmp = tempfile::tempdir().unwrap();
        let client = Arc::new(AndroidClient::mock(
            true,
            false,
            false,
            None,
            Some(tmp.path()),
        ));

        // 1. find({selector, display_id}) doesn't double-wrap; read/find handle taps work without prior observe;
        //    swipe/scroll accept object args; generation-pinned -s<gen> refs are accepted.
        let res = run_script(
            Arc::clone(&client),
            r##"
            const f1 = android.find({ selector: "Bluetooth", display_id: 0 });
            const f2 = android.find("Wi-Fi", { display_id: 0 });
            const r = android.read({ app_only: false });
            const tapFind = android.tap(f1.matches[0]);
            android.sleep(60);
            const tapRead = android.tap(r.elements[0]);
            android.sleep(60);
            const sw = android.swipe({ x: 100, y: 800, x2: 100, y2: 200 });
            android.sleep(60);
            const sc = android.scroll({ direction: "down" });
            android.sleep(60);
            const obs = android.observe({});
            const genRef = obs.elements[0].ref.split("#")[0] + "-s1";
            const refValid = android.isValidRef(genRef);
            const tapGen = android.tap({ ref: genRef });
            ({
                f1_count: f1.count,
                f2_count: f2.count,
                tap_find_ok: tapFind.ok,
                tap_read_ok: tapRead.ok,
                sw_ok: sw.ok,
                sc_ok: sc.ok,
                ref_valid: refValid,
                tap_gen_ok: tapGen.ok
            });
            "##
            .into(),
            ScriptRunOptions {
                timeout_s: Some(10.0),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        assert_eq!(res.value["f1_count"], 1);
        assert_eq!(res.value["f2_count"], 1);
        assert_eq!(res.value["tap_find_ok"], true);
        assert_eq!(res.value["tap_read_ok"], true);
        assert_eq!(res.value["sw_ok"], true);
        assert_eq!(res.value["sc_ok"], true);
        assert_eq!(res.value["ref_valid"], true);
        assert_eq!(res.value["tap_gen_ok"], true);

        // 2. wait() with long timeout is capped to remaining script deadline
        let started = Instant::now();
        let err = run_script(
            Arc::clone(&client),
            r#"android.wait({ text: "NeverAppearsOnScreenXYZ", timeout: 60.0, interval: 0.05 });"#
                .into(),
            ScriptRunOptions {
                timeout_s: Some(0.2),
                ..Default::default()
            },
        )
        .await
        .unwrap_err();
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "android.wait ignored script deadline: {:?}",
            started.elapsed()
        );
        assert!(
            err.code() == "SCRIPT_TIMEOUT"
                || err.to_string().contains("SCRIPT_TIMEOUT")
                || err.to_string().contains("WAIT_TIMEOUT"),
            "unexpected error: {err:?}"
        );

        // 3. E-STOP hardware kill-switch interrupts a tight JS CPU loop immediately
        let ks_path = tmp.path().join("kill.switch");
        let client_ks = Arc::new(
            AndroidClient::mock(true, false, false, None, Some(tmp.path()))
                .with_estop_kill_switch_file(Some(ks_path.clone())),
        );
        let ks_trigger = ks_path.clone();
        let trigger_task = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(40)).await;
            std::fs::write(&ks_trigger, b"1").unwrap();
        });
        let started_ks = Instant::now();
        let estop_err = run_script(
            client_ks,
            "let x = 0; while (true) { x++; }".into(),
            ScriptRunOptions {
                timeout_s: Some(5.0),
                ..Default::default()
            },
        )
        .await
        .unwrap_err();
        trigger_task.await.unwrap();
        assert!(
            started_ks.elapsed() < Duration::from_secs(2),
            "estop took too long: {:?}",
            started_ks.elapsed()
        );
        assert_eq!(estop_err.code(), "ESTOP_ACTIVE");
        assert_eq!(estop_err.exit_code(), crate::error::EXIT_POLICY);
    }
}
