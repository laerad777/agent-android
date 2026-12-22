//! Shared service wiring between `agent-android-core` and the ADR-005 safety kernel crates.
//!
//! All helpers here are offline-first, fail-closed, and redact any displayed/exported/audit
//! strings through [`android_core_platform::Redactor`].

use std::path::{Path, PathBuf};
use std::time::Duration;

use agent_android_adb_mux::{
    AdbLeaseManager, AuditEntry as MuxAuditEntry, AuditLog as MuxAuditLog, AuditResult,
    BreakerConfig, DeviceFailure, DeviceHealthBreaker, DeviceMuxScheduler, Priority,
    SchedulerConfig,
};
use agent_android_screen_diff::{
    AxTreeNode, HALT_HUMAN_REQUIRED, NodeData, ScreenTreeDiff, SensitiveScreenGuard,
};
use android_core_platform::{Redactor, evaluate_screen_safety};
use android_execution_kernel::purchase::{
    BuyerPolicy, IdempotencyLedger, PreflightDecision, PreflightRequest, PurchaseAttestation,
    PurchaseGuard, SettlementTable, UiFormat, UiScreenClassifier, evaluate_purchase_payment,
};
use android_execution_kernel::loop_breaker::LoopBreakerConfig;
use android_execution_kernel::replay::{
    ActionEvent, ActionGuard, ActionKind, GuardConfig, ScreenContext, SequenceConfig,
};
use android_ilux_cutover::cutover::CutoverMode;
use android_ilux_cutover::runtime::IluxRuntime;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use serde_json::{Value, json};

use crate::error::{CoreError, CoreResult};
use crate::ilux_cutover::{
    PrimaryLeaseAcquireParams, acquire_primary_adb_lease, config_error_to_core,
    primary_lease_status, release_primary_adb_lease,
};
use crate::runtime_paths::{
    lock_private_file, read_private_bytes, validate_mcp_output_path, write_private_bytes,
};

/// Outcome of a `mux lease` operation routed through the single effective lease authority.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MuxLeaseReport {
    pub ok: bool,
    pub authority: String,
    pub mode: String,
    pub operation: String,
    pub serial: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub owner: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fencing_token: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires_at_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lease_dir: Option<String>,
    pub detail: String,
}

/// Parameters for [`mux_lease_op`].
#[derive(Debug, Clone)]
pub struct MuxLeaseRequest<'a> {
    pub operation: &'a str,
    pub serial: &'a str,
    pub owner: Option<&'a str>,
    pub ttl_ms: u64,
    pub lease_dir: Option<&'a Path>,
    pub runtime_dir: &'a Path,
    pub control_dir: Option<&'a Path>,
    pub session_key: Option<&'a str>,
    pub mock: bool,
    pub restrict_paths: bool,
}

/// Route `mux lease <status|acquire|release|renew>` through the single effective lease authority.
///
/// - Under `ILUX_CORE_MODE=primary`, `acquire` and `release` route through `IluxRuntime`
///   (`ilux_core_server`) and never create or fall back to a local `AdbLeaseManager` lease.
///   `renew` fails closed with `UNSUPPORTED_IN_PRIMARY`, and `status` reads only the persisted
///   primary lease receipt.
/// - Under `off` / `shadow`, local `AdbLeaseManager` manages `<lease_dir>/<serial>.lock`.
/// - Explicit `serial` is always required; there is no implicit fallback to another device.
pub fn mux_lease_op(req: MuxLeaseRequest<'_>) -> CoreResult<MuxLeaseReport> {
    let op = req.operation.trim().to_ascii_lowercase();
    if !matches!(op.as_str(), "status" | "acquire" | "release" | "renew") {
        return Err(CoreError::coded(
            "INVALID_PARAMS",
            format!("Unsupported mux lease operation '{op}' (expected status|acquire|release|renew)."),
        ));
    }
    let serial = req.serial.trim();
    if serial.is_empty()
        || serial.len() > 128
        || !serial
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | ':'))
    {
        return Err(CoreError::coded(
            "INVALID_PARAMS",
            "Explicit valid --serial is required for mux lease operations.",
        ));
    }
    if req.ttl_ms == 0 {
        return Err(CoreError::coded(
            "INVALID_PARAMS",
            "ttl_ms must be a positive integer.",
        ));
    }

    let redactor = Redactor::new();
    let runtime = IluxRuntime::from_env().map_err(config_error_to_core)?;
    let mode_str = match runtime.mode() {
        CutoverMode::Off => "off",
        CutoverMode::Shadow => "shadow",
        CutoverMode::Primary => "primary",
    };

    if runtime.mode() == CutoverMode::Primary {
        let primary_dir = req.control_dir.unwrap_or(req.runtime_dir);
        if let Some(dir) = req.lease_dir
            && req.restrict_paths
        {
            let dir_str = dir.to_str().ok_or_else(|| {
                CoreError::coded("UNSAFE_OUTPUT_PATH", "Lease dir must be valid UTF-8.")
            })?;
            let _ = validate_mcp_output_path(dir_str, req.runtime_dir, "")?;
        }
        return match op.as_str() {
            "status" => {
                let status = primary_lease_status(primary_dir, req.session_key)?;
                let (owner, fencing_token, expires_at_ms, detail) = match status {
                    Some(l) => (
                        Some(redactor.redact(&l.owner)),
                        Some(l.epoch),
                        Some((l.expires_at * 1000.0) as u64),
                        "active primary ilux lease".to_string(),
                    ),
                    None => (None, None, None, "no active primary ilux lease".to_string()),
                };
                Ok(MuxLeaseReport {
                    ok: true,
                    authority: "ilux_primary".to_string(),
                    mode: mode_str.to_string(),
                    operation: op,
                    serial: serial.to_string(),
                    owner,
                    fencing_token,
                    expires_at_ms,
                    lease_dir: None,
                    detail,
                })
            }
            "acquire" => {
                let ttl_secs = req.ttl_ms.div_ceil(1000).max(1);
                let persisted = acquire_primary_adb_lease(
                    &runtime,
                    primary_dir,
                    PrimaryLeaseAcquireParams {
                        serial,
                        session_key: req.session_key,
                        owner: req.owner,
                        reason: Some("mux_lease_acquire"),
                        ttl_secs: Some(ttl_secs),
                        request_id: None,
                    },
                )?;
                Ok(MuxLeaseReport {
                    ok: true,
                    authority: "ilux_primary".to_string(),
                    mode: mode_str.to_string(),
                    operation: op,
                    serial: persisted.serial,
                    owner: Some(redactor.redact(&persisted.owner)),
                    fencing_token: Some(persisted.fencing_token),
                    expires_at_ms: Some(persisted.expires_at_ms),
                    lease_dir: None,
                    detail: "acquired primary ilux adb lease".to_string(),
                })
            }
            "release" => {
                let token = release_primary_adb_lease(
                    &runtime,
                    primary_dir,
                    req.session_key,
                    None,
                )?;
                Ok(MuxLeaseReport {
                    ok: true,
                    authority: "ilux_primary".to_string(),
                    mode: mode_str.to_string(),
                    operation: op,
                    serial: serial.to_string(),
                    owner: req.owner.map(|o| redactor.redact(o)),
                    fencing_token: Some(token),
                    expires_at_ms: None,
                    lease_dir: None,
                    detail: "released primary ilux adb lease".to_string(),
                })
            }
            "renew" => Err(CoreError::coded(
                "UNSUPPORTED_IN_PRIMARY",
                "mux lease 'renew' is not supported under ILUX_CORE_MODE=primary; release and re-acquire.",
            )),
            _ => unreachable!(),
        };
    }

    let effective_dir =
        resolve_mux_lease_dir(req.lease_dir, req.runtime_dir, req.mock, req.restrict_paths)?;
    let meta_path = mux_lease_session_meta_path(&effective_dir, serial);
    // A session is not a process: its lease lives until it is released or the lock file expires.
    let mgr = AdbLeaseManager::new(&effective_dir, Duration::from_millis(req.ttl_ms))
        .with_pid_probe(|pid| {
            (pid & 0x8000_0000) != 0 || agent_android_adb_mux::default_pid_alive(pid)
        });

    if op == "status" {
        let info = mgr
            .inspect(serial)
            .map_err(|e| CoreError::coded(e.code(), redactor.redact(&e.to_string())))?;
        return match info {
            Some(i) => Ok(MuxLeaseReport {
                ok: true,
                authority: "local_mux_lease".to_string(),
                mode: mode_str.to_string(),
                operation: op,
                serial: i.serial.clone(),
                owner: Some(if (i.pid & 0x8000_0000) != 0 {
                    format!("session:{:08x}", i.pid & 0x7FFF_FFFF)
                } else {
                    format!("pid:{}", i.pid)
                }),
                fencing_token: Some(u64::from(i.pid)),
                expires_at_ms: Some(i.expires_at_ms),
                lease_dir: Some(effective_dir.display().to_string()),
                detail: if i.is_expired_at(mgr.now_ms()) {
                    "expired local mux lease".to_string()
                } else {
                    "active local mux lease".to_string()
                },
            }),
            None => Ok(MuxLeaseReport {
                ok: true,
                authority: "local_mux_lease".to_string(),
                mode: mode_str.to_string(),
                operation: op,
                serial: serial.to_string(),
                owner: None,
                fencing_token: None,
                expires_at_ms: None,
                lease_dir: Some(effective_dir.display().to_string()),
                detail: "no active local mux lease".to_string(),
            }),
        };
    }

    let raw_session_key = req
        .session_key
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            CoreError::coded(
                "SESSION_KEY_REQUIRED",
                "Provide --session or set AGENT_ANDROID_SESSION for local mux lease mutations.",
            )
        })?;
    let owner_hash = hash_mux_session_key(raw_session_key);
    let session_oid = session_owner_id(&owner_hash);
    // The lock file and the session record change together, one process at a time.
    let _op_lock = lock_private_file(&meta_path.with_extension("gate"))?;

    match op.as_str() {
        "acquire" => {
            let owner_raw = req
                .owner
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("agent-android-mux");
            let lease = mgr
                .acquire_with_pid(serial, session_oid)
                .map_err(|e| CoreError::coded(e.code(), redactor.redact(&e.to_string())))?;
            let info = lease.info();
            let expires_at_ms = info.expires_at_ms;
            let owner_redacted = redactor.redact(owner_raw);
            let meta = MuxLeaseSessionMeta {
                owner_hash,
                owner_id: session_oid,
                expires_at_ms,
            };
            let meta_bytes = serde_json::to_vec(&meta)?;
            write_private_bytes(&meta_path, &meta_bytes)?;
            // Keep the lock file persisted for CLI/MCP lifecycle; release is explicit.
            std::mem::forget(lease);
            Ok(MuxLeaseReport {
                ok: true,
                authority: "local_mux_lease".to_string(),
                mode: mode_str.to_string(),
                operation: op,
                serial: serial.to_string(),
                owner: Some(owner_redacted),
                fencing_token: Some(u64::from(session_oid)),
                expires_at_ms: Some(expires_at_ms),
                lease_dir: Some(effective_dir.display().to_string()),
                detail: "acquired local mux lease".to_string(),
            })
        }
        "release" => {
            let owner_raw = req
                .owner
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("agent-android-mux");
            let meta_bytes = read_private_bytes(&meta_path)?.ok_or_else(|| {
                if matches!(mgr.inspect(serial), Ok(Some(_))) {
                    CoreError::coded(
                        "UNAUTHORIZED_RELEASE",
                        format!("Lease for {serial:?} is not owned by this session."),
                    )
                } else {
                    CoreError::coded("NOT_HELD", format!("No local mux lease held for {serial:?}."))
                }
            })?;
            let meta: MuxLeaseSessionMeta = serde_json::from_slice(&meta_bytes).map_err(|_| {
                CoreError::coded("CORRUPT_LEASE", "Corrupt local mux lease session metadata.")
            })?;
            if meta.owner_hash != owner_hash {
                return Err(CoreError::coded(
                    "UNAUTHORIZED_RELEASE",
                    format!("Lease for {serial:?} is owned by a different session."),
                ));
            }
            mgr.release_for_pid(serial, meta.owner_id)
                .map_err(|e| CoreError::coded(e.code(), redactor.redact(&e.to_string())))?;
            let _ = std::fs::remove_file(&meta_path);
            Ok(MuxLeaseReport {
                ok: true,
                authority: "local_mux_lease".to_string(),
                mode: mode_str.to_string(),
                operation: op,
                serial: serial.to_string(),
                owner: Some(redactor.redact(owner_raw)),
                fencing_token: Some(u64::from(meta.owner_id)),
                expires_at_ms: None,
                lease_dir: Some(effective_dir.display().to_string()),
                detail: "released local mux lease".to_string(),
            })
        }
        "renew" => {
            let owner_raw = req
                .owner
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("agent-android-mux");
            let meta_bytes = read_private_bytes(&meta_path)?.ok_or_else(|| {
                if matches!(mgr.inspect(serial), Ok(Some(_))) {
                    CoreError::coded(
                        "UNAUTHORIZED_RELEASE",
                        format!("Lease for {serial:?} is not owned by this session."),
                    )
                } else {
                    CoreError::coded("NOT_HELD", format!("No local mux lease held for {serial:?}."))
                }
            })?;
            let mut meta: MuxLeaseSessionMeta =
                serde_json::from_slice(&meta_bytes).map_err(|_| {
                    CoreError::coded("CORRUPT_LEASE", "Corrupt local mux lease session metadata.")
                })?;
            if meta.owner_hash != owner_hash {
                return Err(CoreError::coded(
                    "UNAUTHORIZED_RELEASE",
                    format!("Lease for {serial:?} is owned by a different session."),
                ));
            }
            let lease = mgr
                .renew_for_pid(serial, meta.owner_id)
                .map_err(|e| CoreError::coded(e.code(), redactor.redact(&e.to_string())))?;
            let expires_at_ms = lease.info().expires_at_ms;
            meta.expires_at_ms = expires_at_ms;
            let updated_bytes = serde_json::to_vec(&meta)?;
            write_private_bytes(&meta_path, &updated_bytes)?;
            std::mem::forget(lease);
            Ok(MuxLeaseReport {
                ok: true,
                authority: "local_mux_lease".to_string(),
                mode: mode_str.to_string(),
                operation: op,
                serial: serial.to_string(),
                owner: Some(redactor.redact(owner_raw)),
                fencing_token: Some(u64::from(meta.owner_id)),
                expires_at_ms: Some(expires_at_ms),
                lease_dir: Some(effective_dir.display().to_string()),
                detail: "renewed local mux lease".to_string(),
            })
        }
        _ => unreachable!(),
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct MuxLeaseSessionMeta {
    owner_hash: String,
    owner_id: u32,
    expires_at_ms: u64,
}

fn hash_mux_session_key(session_key: &str) -> String {
    let mut h = Sha256::new();
    h.update(session_key.as_bytes());
    format!("{:x}", h.finalize())
}

fn session_owner_id(owner_hash: &str) -> u32 {
    let b = owner_hash.as_bytes();
    let mut acc: u32 = 0;
    for chunk in b.chunks(4) {
        let mut v = 0u32;
        for &byte in chunk {
            v = (v << 8) | u32::from(byte);
        }
        acc ^= v;
    }
    0x8000_0000 | (acc & 0x7FFF_FFFF).max(1)
}

fn mux_lease_session_meta_path(lease_dir: &Path, serial: &str) -> PathBuf {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in serial.as_bytes() {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    lease_dir.join(format!("{h:016x}.session.json"))
}

fn resolve_mux_lease_dir(
    explicit: Option<&Path>,
    runtime_dir: &Path,
    mock: bool,
    restrict_paths: bool,
) -> CoreResult<PathBuf> {
    if mock && explicit.is_none() {
        let dir = std::env::temp_dir().join("agent-android-mux-mock");
        std::fs::create_dir_all(&dir)?;
        return Ok(dir);
    }
    match explicit {
        Some(path) => {
            if restrict_paths {
                let raw = path.to_str().ok_or_else(|| {
                    CoreError::coded("UNSAFE_OUTPUT_PATH", "Lease dir must be valid UTF-8.")
                })?;
                validate_mcp_output_path(raw, runtime_dir, "")
            } else {
                Ok(path.to_path_buf())
            }
        }
        None => Ok(runtime_dir.join("mux-leases")),
    }
}

/// Parameters for offline deterministic mux simulation.
#[derive(Debug, Clone)]
pub struct MuxSimulateParams {
    pub devices: Vec<String>,
    pub tasks: u32,
    pub seed: u64,
    pub aging_ms: u64,
    pub cooldown_ms: u64,
    pub failure_threshold: u32,
    pub ttl_ms: u64,
    pub include_audit: bool,
}

/// Run deterministic offline multi-device scheduler + lease + breaker simulation.
pub fn run_mux_simulation(params: &MuxSimulateParams) -> CoreResult<Value> {
    if params.devices.is_empty() {
        return Err(CoreError::coded(
            "INVALID_PARAMS",
            "At least one synthetic device serial is required.",
        ));
    }
    let tmp = tempfile::tempdir()?;
    let lease_mgr = AdbLeaseManager::new(tmp.path(), Duration::from_millis(params.ttl_ms.max(1)));
    let mut scheduler = DeviceMuxScheduler::new(SchedulerConfig::new(
        Duration::from_millis(params.aging_ms.max(1)),
        4,
    ));
    let mut breaker = DeviceHealthBreaker::new(BreakerConfig::new(
        params.failure_threshold.max(1),
        Duration::from_millis(params.cooldown_ms.max(1)),
    ));
    let audit_path = tmp.path().join("sim_audit.jsonl");
    let audit = MuxAuditLog::new(&audit_path)?.with_ring_capacity(256)?;
    let redactor = Redactor::new();

    let mut rng = params.seed ^ 0x9E37_79B9_7F4A_7C15;
    let mut next_u64 = || {
        rng ^= rng << 13;
        rng ^= rng >> 7;
        rng ^= rng << 17;
        rng
    };

    let priorities = Priority::ALL;
    for idx in 0..params.tasks {
        let dev = &params.devices[(next_u64() as usize) % params.devices.len()];
        let prio = priorities[(next_u64() as usize) % priorities.len()];
        let _ = scheduler.submit(
            dev.clone(),
            prio,
            format!("synthetic_op_{}", idx % 5),
        );
    }

    let mut dispatched = 0u64;
    let mut rejected_breaker = 0u64;
    loop {
        let ready = scheduler.dispatch_ready();
        if ready.is_empty() {
            break;
        }
        for ticket in ready {
            if breaker.allow_request_now(&ticket.serial).is_err() {
                rejected_breaker += 1;
                let _ = audit.record(
                    MuxAuditEntry::new(
                        &ticket.serial,
                        &ticket.action,
                        Duration::from_millis(0),
                        AuditResult::Blocked,
                    )
                    .with_detail("cooldown"),
                );
                let _ = scheduler.complete_ticket(&ticket);
                continue;
            }
            match lease_mgr.acquire(&ticket.serial) {
                Ok(lease) => {
                    dispatched += 1;
                    if (next_u64() % 11) == 0 {
                        breaker.record_failure_now(&ticket.serial, DeviceFailure::AdbTimeout);
                        let _ = audit.record(
                            MuxAuditEntry::new(
                                &ticket.serial,
                                &ticket.action,
                                Duration::from_millis(1),
                                AuditResult::Failure,
                            )
                            .with_detail("synthetic_timeout"),
                        );
                    } else {
                        breaker.record_success_now(&ticket.serial);
                        let _ = audit.record(MuxAuditEntry::new(
                            &ticket.serial,
                            &ticket.action,
                            Duration::from_millis(1),
                            AuditResult::Success,
                        ));
                    }
                    let _ = lease.release();
                }
                Err(e) => {
                    let msg = redactor.redact(&e.to_string());
                    let _ = audit.record(
                        MuxAuditEntry::new(
                            &ticket.serial,
                            &ticket.action,
                            Duration::from_millis(0),
                            AuditResult::Rejected,
                        )
                        .with_detail(msg),
                    );
                }
            }
            let _ = scheduler.complete_ticket(&ticket);
        }
    }

    let stats = scheduler.stats();
    let mut out = json!({
        "ok": true,
        "devices": params.devices,
        "tasks_requested": params.tasks,
        "dispatched": dispatched,
        "rejected_breaker": rejected_breaker,
        "total_enqueued": stats.submitted,
        "total_completed": stats.completed,
        "redacted": true,
    });
    if params.include_audit {
        let entries: Vec<Value> = audit
            .recent_entries()?
            .into_iter()
            .map(|e| {
                json!({
                    "seq": e.seq.0,
                    "timestamp_ms": e.timestamp.0,
                    "message": redactor.redact(&e.message),
                })
            })
            .collect();
        out.as_object_mut()
            .expect("json object")
            .insert("audit".to_string(), Value::Array(entries));
    }
    Ok(out)
}

/// Run offline deterministic mux dispatch/lease/reclaim benchmark.
pub fn run_mux_bench(
    devices: &[String],
    tasks: u32,
    seed: u64,
    lease_dir: Option<&Path>,
    ttl_ms: u64,
    stale_every: u32,
) -> CoreResult<Value> {
    if devices.is_empty() {
        return Err(CoreError::coded(
            "INVALID_PARAMS",
            "At least one synthetic device serial is required.",
        ));
    }
    let temp_dir = if lease_dir.is_none() {
        Some(tempfile::tempdir()?)
    } else {
        None
    };
    let effective_dir = lease_dir.unwrap_or_else(|| temp_dir.as_ref().expect("temp").path());
    let lease_mgr = AdbLeaseManager::new(effective_dir, Duration::from_millis(ttl_ms.max(1)));
    let mut scheduler = DeviceMuxScheduler::new(SchedulerConfig::default());

    let started = std::time::Instant::now();
    let mut rng = seed ^ 0x517C_C1B7_2722_0A95;
    for _i in 0..tasks {
        rng = rng.wrapping_mul(6364136223846793005).wrapping_add(1);
        let dev = &devices[(rng as usize) % devices.len()];
        let _ = scheduler.submit(dev.clone(), Priority::InteractiveAct, "bench_op");
    }
    let mut completed = 0u32;
    loop {
        let ready = scheduler.dispatch_ready();
        if ready.is_empty() {
            break;
        }
        for ticket in ready {
            if let Ok(lease) = lease_mgr.acquire(&ticket.serial) {
                completed += 1;
                let _ = stale_every;
                let _ = lease.release();
            }
            let _ = scheduler.complete_ticket(&ticket);
        }
    }
    let elapsed_ms = started.elapsed().as_millis() as u64;
    Ok(json!({
        "ok": true,
        "devices": devices,
        "tasks": tasks,
        "completed": completed,
        "elapsed_ms": elapsed_ms,
        "redacted": true,
    }))
}

/// Convert JSON (`Value`) into an [`AxTreeNode`] root for `screen diff` / `screen guard`.
pub fn parse_ax_tree_json(val: &Value) -> CoreResult<AxTreeNode> {
    if let Some(arr) = val.as_array() {
        let children = arr.iter().map(parse_ax_node_value).collect::<CoreResult<Vec<_>>>()?;
        return Ok(AxTreeNode::new(NodeData::default()).with_children(children));
    }
    if let Some(nodes) = val.get("nodes").and_then(Value::as_array) {
        let children = nodes
            .iter()
            .map(parse_ax_node_value)
            .collect::<CoreResult<Vec<_>>>()?;
        return Ok(AxTreeNode::new(NodeData::default()).with_children(children));
    }
    if val.is_object() {
        return parse_ax_node_value(val);
    }
    Err(CoreError::coded(
        "INVALID_PARAMS",
        "AX tree JSON must be a node object, array of nodes, or {\"nodes\": [...]}.",
    ))
}

fn parse_ax_node_value(val: &Value) -> CoreResult<AxTreeNode> {
    let obj = val.as_object().ok_or_else(|| {
        CoreError::coded("INVALID_PARAMS", "Each AX node must be a JSON object.")
    })?;
    let mut data = NodeData::default();
    if let Some(s) = obj
        .get("class")
        .or_else(|| obj.get("class_name"))
        .and_then(Value::as_str)
    {
        data.class_name = s.to_string();
    }
    if let Some(s) = obj.get("package").and_then(Value::as_str) {
        data.package = s.to_string();
    }
    if let Some(s) = obj.get("role").and_then(Value::as_str) {
        data.role = s.to_string();
    }
    if let Some(s) = obj.get("text").and_then(Value::as_str) {
        data.text = s.to_string();
    }
    if let Some(s) = obj
        .get("content_desc")
        .or_else(|| obj.get("desc"))
        .and_then(Value::as_str)
    {
        data.content_desc = s.to_string();
    }
    if let Some(s) = obj.get("label").and_then(Value::as_str) {
        data.label = s.to_string();
    }
    if let Some(s) = obj
        .get("resource_id")
        .or_else(|| obj.get("id"))
        .and_then(Value::as_str)
    {
        data.resource_id = s.to_string();
    }
    if let Some(b) = obj.get("clickable").and_then(Value::as_bool) {
        data.clickable = b;
    }
    if let Some(b) = obj.get("enabled").and_then(Value::as_bool) {
        data.enabled = b;
    }
    if let Some(b) = obj.get("checked").and_then(Value::as_bool) {
        data.checked = b;
    }
    if let Some(b) = obj.get("selected").and_then(Value::as_bool) {
        data.selected = b;
    }
    if let Some(b) = obj.get("password").and_then(Value::as_bool) {
        data.password = b;
    }
    let children = match obj.get("children").and_then(Value::as_array) {
        Some(arr) => arr.iter().map(parse_ax_node_value).collect::<CoreResult<Vec<_>>>()?,
        None => Vec::new(),
    };
    Ok(AxTreeNode { data, children })
}

/// Run `ScreenTreeDiff` + optional `SensitiveScreenGuard` on `guard`, always redacting output.
pub fn run_screen_diff(
    before: &AxTreeNode,
    after: &AxTreeNode,
    guard: Option<&AxTreeNode>,
    include_unchanged: bool,
) -> Value {
    let redactor = Redactor::new();
    let diff = ScreenTreeDiff::diff(before, after);
    let compact = redactor.redact(&diff.render_compact());
    let unchanged_count = if include_unchanged {
        diff.unchanged_nodes
    } else {
        0
    };
    let mut categories: Vec<String> = Vec::new();
    let guard_status = if let Some(screen) = guard {
        let verdict = SensitiveScreenGuard::evaluate_tree(screen);
        if verdict.is_halted() {
            categories = verdict
                .categories()
                .into_iter()
                .map(|c| format!("{c:?}"))
                .collect();
            HALT_HUMAN_REQUIRED.to_string()
        } else {
            verdict.status_code().to_string()
        }
    } else {
        "SKIPPED".to_string()
    };
    let added_texts: Vec<String> = diff
        .added
        .iter()
        .filter(|a| !a.data.text.is_empty())
        .map(|a| redactor.redact(&a.data.text))
        .collect();
    let changed_texts: Vec<Value> = diff
        .changed
        .iter()
        .filter_map(|c| {
            c.changes.iter().find(|fc| fc.field == "text").map(|fc| {
                json!({
                    "path": redactor.redact(&c.path),
                    "before": redactor.redact(&fc.before),
                    "after": redactor.redact(&fc.after),
                })
            })
        })
        .collect();
    json!({
        "ok": guard_status != HALT_HUMAN_REQUIRED,
        "guard_status": guard_status,
        "categories": categories,
        "diff": {
            "added_count": diff.added.len(),
            "removed_count": diff.removed.len(),
            "changed_count": diff.changed.len(),
            "unchanged_count": unchanged_count,
            "compact": compact,
            "added_texts": added_texts,
            "changed_texts": changed_texts,
        },
        "redacted": true,
    })
}

/// Run `SensitiveScreenGuard` over signals/package/activity or AX tree, always redacting output.
pub fn run_screen_guard(
    package: Option<&str>,
    activity: Option<&str>,
    signals: &[String],
    tree: Option<&AxTreeNode>,
) -> Value {
    let redactor = Redactor::new();
    if let Some(root) = tree {
        let verdict = SensitiveScreenGuard::evaluate_tree(root);
        if verdict.is_halted() {
            let cats: Vec<String> = verdict
                .categories()
                .into_iter()
                .map(|c| format!("{c:?}"))
                .collect();
            return json!({
                "ok": false,
                "status": verdict.status_code(),
                "halted": true,
                "categories": cats,
                "redacted": true,
            });
        }
        return json!({
            "ok": true,
            "status": verdict.status_code(),
            "halted": false,
            "categories": [],
            "redacted": true,
        });
    }

    let sig_refs: Vec<&str> = signals.iter().map(String::as_str).collect();
    let pkg = package.unwrap_or("");
    let act = activity.unwrap_or("");
    let core_verdict = evaluate_screen_safety(pkg, act, &sig_refs);
    let guard_verdict = SensitiveScreenGuard::evaluate_signals(&sig_refs);

    match core_verdict {
        android_core_platform::ScreenSafetyVerdict::HaltHumanRequired(reason) => json!({
            "ok": false,
            "status": HALT_HUMAN_REQUIRED,
            "halted": true,
            "categories": [redactor.redact(&format!("{reason:?}"))],
            "redacted": true,
        }),
        android_core_platform::ScreenSafetyVerdict::Allow => {
            if guard_verdict.is_halted() {
                let cats: Vec<String> = guard_verdict
                    .categories()
                    .into_iter()
                    .map(|c| format!("{c:?}"))
                    .collect();
                json!({
                    "ok": false,
                    "status": guard_verdict.status_code(),
                    "halted": true,
                    "categories": cats,
                    "redacted": true,
                })
            } else {
                json!({
                    "ok": true,
                    "status": guard_verdict.status_code(),
                    "halted": false,
                    "categories": [],
                    "redacted": true,
                })
            }
        }
    }
}

/// Parse a synthetic `ScreenContext` from JSON.
pub fn parse_screen_context_json(val: &Value) -> CoreResult<ScreenContext> {
    let obj = val.as_object().ok_or_else(|| {
        CoreError::coded("INVALID_PARAMS", "ScreenContext must be a JSON object.")
    })?;
    let package = obj
        .get("package")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();
    let title = obj
        .get("title")
        .and_then(Value::as_str)
        .map(ToString::to_string);
    let labels = obj
        .get("labels")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(ToString::to_string)
                .collect()
        })
        .unwrap_or_default();
    Ok(ScreenContext {
        package,
        title,
        labels,
    })
}

/// Parse a synthetic `ActionEvent` from JSON.
pub fn parse_action_event_json(val: &Value) -> CoreResult<ActionEvent> {
    let obj = val.as_object().ok_or_else(|| {
        CoreError::coded("INVALID_PARAMS", "ActionEvent must be a JSON object.")
    })?;
    let sequence = obj
        .get("sequence")
        .or_else(|| obj.get("seq"))
        .and_then(Value::as_u64)
        .ok_or_else(|| CoreError::coded("INVALID_PARAMS", "ActionEvent requires u64 `sequence`."))?;
    let timestamp_ms = obj
        .get("timestamp_ms")
        .and_then(Value::as_u64)
        .unwrap_or_else(|| sequence.saturating_mul(100));
    let kind_raw = obj
        .get("kind")
        .or_else(|| obj.get("action"))
        .and_then(Value::as_str)
        .ok_or_else(|| CoreError::coded("INVALID_PARAMS", "ActionEvent requires string `kind`."))?;
    let kind = match kind_raw.trim().to_ascii_lowercase().as_str() {
        "tap" => {
            let x = obj.get("x").and_then(Value::as_i64).unwrap_or(0) as i32;
            let y = obj.get("y").and_then(Value::as_i64).unwrap_or(0) as i32;
            ActionKind::Tap { x, y }
        }
        "tap_node" => {
            let node_id = obj
                .get("node_id")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string();
            let label = obj
                .get("label")
                .and_then(Value::as_str)
                .map(ToString::to_string);
            ActionKind::TapNode { node_id, label }
        }
        "swipe" => {
            let fx = obj.get("from_x").and_then(Value::as_i64).unwrap_or(0) as i32;
            let fy = obj.get("from_y").and_then(Value::as_i64).unwrap_or(0) as i32;
            let tx = obj.get("to_x").and_then(Value::as_i64).unwrap_or(0) as i32;
            let ty = obj.get("to_y").and_then(Value::as_i64).unwrap_or(0) as i32;
            let duration_ms = obj.get("duration_ms").and_then(Value::as_u64).unwrap_or(300) as u32;
            ActionKind::Swipe {
                from: (fx, fy),
                to: (tx, ty),
                duration_ms,
            }
        }
        "text_input" | "type" => {
            let field = obj
                .get("field")
                .and_then(Value::as_str)
                .map(ToString::to_string);
            let text = obj
                .get("text")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string();
            ActionKind::TextInput { field, text }
        }
        "key_press" | "key" => {
            let key = obj
                .get("key")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string();
            ActionKind::KeyPress { key }
        }
        "scroll" => {
            let dx = obj.get("dx").and_then(Value::as_i64).unwrap_or(0) as i32;
            let dy = obj.get("dy").and_then(Value::as_i64).unwrap_or(0) as i32;
            ActionKind::Scroll { dx, dy }
        }
        "open_app" => {
            let package = obj
                .get("package")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string();
            ActionKind::OpenApp { package }
        }
        "back" => ActionKind::Back,
        "home" => ActionKind::Home,
        "recents" => ActionKind::Recents,
        "wait" => {
            let ms = obj.get("ms").and_then(Value::as_u64).unwrap_or(100);
            ActionKind::Wait { ms }
        }
        other => {
            return Err(CoreError::coded(
                "INVALID_PARAMS",
                format!("Unsupported ActionKind '{other}'."),
            ));
        }
    };
    Ok(ActionEvent::new(sequence, timestamp_ms, kind))
}

/// Parse an optional `GuardConfig` from JSON.
pub fn parse_guard_config_json(val: Option<&Value>, default_audit_cap: usize) -> GuardConfig {
    let mut cfg = GuardConfig {
        sequence: SequenceConfig::default(),
        loops: LoopBreakerConfig::default(),
        audit_capacity: default_audit_cap,
    };
    if let Some(obj) = val.and_then(Value::as_object) {
        if let Some(cap) = obj.get("audit_capacity").and_then(Value::as_u64) {
            cfg.audit_capacity = (cap as usize).clamp(1, 4096);
        }
        if let Some(rep) = obj.get("repeat_threshold").and_then(Value::as_u64) {
            cfg.loops.repeat_threshold = (rep as usize).max(1);
        }
        if let Some(osc) = obj.get("oscillation_cycles").and_then(Value::as_u64) {
            cfg.loops.oscillation_cycles = (osc as usize).max(1);
        }
        if let Some(steps) = obj.get("max_steps").and_then(Value::as_u64) {
            cfg.loops.max_steps = (steps as usize).max(1);
        }
    }
    cfg
}

/// Evaluate synthetic `ActionEvent` + `ScreenContext` stream with `ActionGuard`.
pub fn run_action_guard_check(
    events: &[(ActionEvent, ScreenContext)],
    config: GuardConfig,
) -> Value {
    let redactor = Redactor::new();
    let mut guard = ActionGuard::new(config);
    let mut decisions = Vec::with_capacity(events.len());
    let mut all_allowed = true;
    for (ev, ctx) in events {
        let dec = guard.process(ev, ctx);
        let allowed = dec.is_allowed();
        if !allowed {
            all_allowed = false;
        }
        let reason_str = if allowed {
            "ALLOW".to_string()
        } else {
            let joined = dec
                .reasons()
                .iter()
                .map(|r| r.describe())
                .collect::<Vec<_>>()
                .join("; ");
            redactor.redact(&joined)
        };
        decisions.push(json!({
            "seq": ev.sequence,
            "allowed": allowed,
            "decision": reason_str,
        }));
    }
    let audit: Vec<Value> = guard
        .audit()
        .snapshot()
        .into_iter()
        .map(|e| {
            json!({
                "seq": e.seq,
                "timestamp_ms": e.timestamp_ms,
                "kind": format!("{:?}", e.kind),
                "message": redactor.redact(&e.message),
            })
        })
        .collect();
    json!({
        "ok": all_allowed,
        "allowed": all_allowed,
        "decisions": decisions,
        "audit": audit,
        "redacted": true,
    })
}

/// Pure or private-confined-ledger purchase preflight evaluation (never initiates payment).
#[allow(clippy::too_many_arguments)]
pub fn run_purchase_preflight(
    req: &PreflightRequest<'_>,
    policy: &BuyerPolicy,
    table: Option<&SettlementTable>,
    model_name: Option<&str>,
    ledger_path: Option<&Path>,
    runtime_dir: &Path,
    dry_run: bool,
    allow_ledger_write: bool,
    restrict_paths: bool,
) -> CoreResult<Value> {
    let redactor = Redactor::new();
    let model = model_name.map(str::trim).filter(|m| !m.is_empty());
    let mut settlement = Value::Null;
    if let Some(t) = table {
        let blocked = |code: &str, detail: String| {
            Ok(json!({
                "ok": false,
                "allowed": false,
                "code": code,
                "gate": "settlement_table",
                "detail": redactor.redact(&detail),
                "dry_run": dry_run,
                "redacted": true,
            }))
        };
        if model.is_none() && !t.corrections.is_empty() {
            return blocked(
                "BLOCK_SETTLEMENT_MODEL_REQUIRED",
                "the settlement table lists amounts per model; name the model".to_string(),
            );
        }
        let listed = model.and_then(|m| t.correction(m));
        let expected_won = listed.unwrap_or(t.base_amount_won);
        let basis = if listed.is_some() { "model" } else { "base" };
        if expected_won != req.amount.target_amount_won {
            return blocked(
                "BLOCK_SETTLEMENT_MISMATCH",
                format!(
                    "target_amount_won {} does not match settlement table {} ({basis} amount, model {})",
                    req.amount.target_amount_won,
                    expected_won,
                    model.unwrap_or("not given"),
                ),
            );
        }
        settlement = json!({ "amount_won": expected_won.to_string(), "basis": basis });
    }

    let effective_ledger_path = if let Some(path) = ledger_path {
        if restrict_paths {
            let path_str = path.to_str().ok_or_else(|| {
                CoreError::coded("UNSAFE_OUTPUT_PATH", "Ledger path must be valid UTF-8.")
            })?;
            Some(validate_mcp_output_path(path_str, runtime_dir, "")?)
        } else {
            Some(path.to_path_buf())
        }
    } else {
        None
    };

    let reserves = allow_ledger_write && !dry_run && effective_ledger_path.is_some();
    // Held from the read to the write, so that two processes cannot both find the line free.
    let _ledger_lock = match &effective_ledger_path {
        Some(path) if reserves => {
            let mut lock_path = path.clone().into_os_string();
            lock_path.push(".lock");
            Some(lock_private_file(Path::new(&lock_path))?)
        }
        _ => None,
    };
    let ledger = if let Some(ref path) = effective_ledger_path {
        match read_private_bytes(path)? {
            Some(bytes) => {
                let text = String::from_utf8(bytes).map_err(|_| {
                    CoreError::coded("INVALID_PARAMS", "Idempotency ledger is not valid UTF-8.")
                })?;
                IdempotencyLedger::from_text(&text).map_err(|e| {
                    CoreError::coded("INVALID_PARAMS", redactor.redact(&e.to_string()))
                })?
            }
            None => IdempotencyLedger::new(),
        }
    } else {
        IdempotencyLedger::new()
    };

    let mut guard = PurchaseGuard::with_ledger(policy.clone(), ledger);
    let decision: PreflightDecision = guard.preflight(req);

    if decision.allowed
        && reserves
        && let Some(ref path) = effective_ledger_path
    {
        let serialized = guard.ledger.to_text();
        write_private_bytes(path, serialized.as_bytes())?;
    }
    let detail = if decision.allowed && !reserves {
        "preflight passed; no ledger was written, so the line is not reserved"
    } else {
        decision.detail
    };

    Ok(json!({
        "ok": decision.allowed,
        "allowed": decision.allowed,
        "code": decision.code,
        "gate": format!("{:?}", decision.gate),
        "detail": redactor.redact(detail),
        "line_reserved": decision.allowed && reserves,
        "settlement": settlement,
        "dry_run": dry_run,
        "redacted": true,
    }))
}

/// Spell out `&#44208;` and `&#xACB0;`. References to markup characters stay encoded, so the
/// document structure does not change. `None` when there is nothing to spell out.
fn decode_numeric_references(xml: &str) -> Option<String> {
    let mut out = String::new();
    let mut copied = 0;
    for (at, _) in xml.match_indices("&#") {
        let body = &xml[at + 2..];
        let Some(end) = body.bytes().take(10).position(|b| b == b';') else {
            continue;
        };
        let digits = &body[..end];
        let code = match digits.strip_prefix(['x', 'X']) {
            Some(hex) => u32::from_str_radix(hex, 16),
            None => digits.parse(),
        };
        let Some(ch) = code.ok().and_then(char::from_u32) else {
            continue;
        };
        if matches!(ch, '<' | '>' | '&' | '"' | '\'') {
            continue;
        }
        out.push_str(&xml[copied..at]);
        out.push(ch);
        copied = at + 2 + end + 1;
    }
    (copied > 0).then(|| out + &xml[copied..])
}

/// Classify synthetic UI text/XML with `UiScreenClassifier` and redact all output fields.
pub fn run_purchase_classify_ui(raw: &str, format: UiFormat) -> Value {
    let redactor = Redactor::new();
    let decoded = match format {
        UiFormat::Plain => None,
        _ => decode_numeric_references(raw),
    };
    let cls = UiScreenClassifier::classify_with(decoded.as_deref().unwrap_or(raw), format);
    let halted = matches!(
        cls.action,
        android_execution_kernel::purchase::TriageAction::HaltHumanRequired
    );
    json!({
        "ok": !halted,
        "halted": halted,
        "screen": cls.screen.as_str(),
        "action": cls.action.as_str(),
        "pay_amount_won": cls.pay_amount_won.map(|v| v.to_string()),
        "pay_amount_text": cls.pay_amount_text.map(|t| redactor.redact(t)),
        "card_label": cls.card_label.map(|c| redactor.redact(c)),
        "safe_number_checked": cls.safe_number_checked,
        "matched_signal": cls.matched_signal.map(|m| redactor.redact(m)),
        "redacted": true,
    })
}

/// Evaluate exact-won purchase attestation (pure, never initiates payment).
pub fn run_purchase_attest(att: &PurchaseAttestation) -> Value {
    let redactor = Redactor::new();
    let verdict = evaluate_purchase_payment(att);
    let allowed = verdict.is_allowed();
    json!({
        "ok": allowed,
        "allowed": allowed,
        "code": verdict.code(),
        "verdict": redactor.redact(&format!("{verdict:?}")),
        "redacted": true,
    })
}
