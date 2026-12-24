//! `RpcDispatcher` implementation routing daemon / MCP JSON-RPC methods to `AndroidClient`.

use std::path::Path;

use agent_android_protocol::{InputFastEvent, LogcatFilter};
use agent_android_vision::MatchOrder;
use serde_json::{Value, json};

use super::*;
use crate::approval::ApprovalReceipt;
use crate::control_lock::WaitLockOptions;
use crate::error::{CoreError, CoreResult, Outcome};
use crate::eval::TaskEvalSpec;
use crate::ipc::RpcDispatcher;

fn parse_optional_approval_receipt(params: &Value) -> CoreResult<Option<ApprovalReceipt>> {
    match params.get("approval_receipt") {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => serde_json::from_str::<ApprovalReceipt>(s)
            .map(Some)
            .map_err(|err| {
                CoreError::coded("INVALID_PARAMS", format!("Invalid approval_receipt: {err}"))
            }),
        Some(v) => serde_json::from_value::<ApprovalReceipt>(v.clone())
            .map(Some)
            .map_err(|err| {
                CoreError::coded("INVALID_PARAMS", format!("Invalid approval_receipt: {err}"))
            }),
    }
}

#[async_trait::async_trait]
impl RpcDispatcher for AndroidClient {
    async fn dispatch(&self, method: &str, params: Value) -> CoreResult<Value> {
        let raw_lower = method.trim().to_ascii_lowercase();
        let m = raw_lower
            .strip_prefix("android_")
            .or_else(|| raw_lower.strip_prefix("phone_"))
            .unwrap_or(&raw_lower);
        let sk = params.get("session_key").and_then(Value::as_str);
        match m {
            "ping" | "daemon_status" => Ok(json!({
                "ok": true,
                "running": true,
                "implementation": "rust",
                "version": env!("CARGO_PKG_VERSION"),
                "control_enabled": self.policy.allow_control,
                "paused": self.policy.is_paused(),
                "keep_awake_active": self.keep_awake.is_active(),
            })),
            "sleep" | "daemon_sleep" => Ok(self.sleep_session().await),
            "shutdown" | "daemon_stop" => {
                let _ = self.sleep_session().await;
                Ok(json!({ "ok": true, "stopped": true }))
            }
            "devices" => {
                self.devices(
                    params
                        .get("include_mdns")
                        .and_then(Value::as_bool)
                        .unwrap_or(false),
                )
                .await
            }
            "capabilities" => Ok(self.capabilities().await),
            "doctor" => {
                self.doctor(
                    params
                        .get("device_checks")
                        .or_else(|| params.get("include_device"))
                        .and_then(Value::as_bool)
                        .unwrap_or(false),
                    params.get("serial").and_then(Value::as_str),
                )
                .await
            }
            "status" => {
                self.status(params.get("serial").and_then(Value::as_str), sk)
                    .await
            }
            "apps" => {
                self.apps(
                    params.get("serial").and_then(Value::as_str),
                    params.get("query").and_then(Value::as_str),
                    params
                        .get("include_system")
                        .and_then(Value::as_bool)
                        .unwrap_or(false),
                )
                .await
            }
            "icons" => {
                self.icons(params.get("serial").and_then(Value::as_str))
                    .await
            }
            "observe" => {
                let mut opts: ObserveOptions = if params.is_null() {
                    ObserveOptions::default()
                } else {
                    serde_json::from_value(params.clone()).map_err(|err| {
                        CoreError::coded(
                            "INVALID_PARAMS",
                            format!("Invalid observe parameters: {err}"),
                        )
                    })?
                };
                if let Some(b) = params.get("include_thumbnail").and_then(Value::as_bool) {
                    opts.include_thumbnail = b;
                }
                let (mut val, img) = self.observe(&opts).await?;
                if let Some(block) = img {
                    if let Some(obj) = val.as_object_mut() {
                        obj.insert("_inline_image".into(), serde_json::to_value(block)?);
                    }
                }
                Ok(val)
            }
            "push" | "push_file" => {
                let lp = params
                    .get("local_path")
                    .and_then(Value::as_str)
                    .ok_or_else(|| {
                        CoreError::coded("INVALID_PARAMS", "push requires local_path.")
                    })?;
                let rp = params
                    .get("remote_path")
                    .and_then(Value::as_str)
                    .ok_or_else(|| {
                        CoreError::coded("INVALID_PARAMS", "push requires remote_path.")
                    })?;
                let approval_receipt = parse_optional_approval_receipt(&params)?;
                let act = AndroidAction {
                    action: "push_file".into(),
                    serial: params
                        .get("serial")
                        .and_then(Value::as_str)
                        .map(ToString::to_string),
                    local_path: Some(lp.to_string()),
                    remote_path: Some(rp.to_string()),
                    confirm_risky: params
                        .get("confirm_risky")
                        .and_then(Value::as_bool)
                        .unwrap_or(false),
                    approval_token: params
                        .get("approval_token")
                        .and_then(Value::as_str)
                        .map(ToString::to_string),
                    approval_receipt,
                    restrict_output_to_runtime: params
                        .get("restrict_output_to_runtime")
                        .or_else(|| params.get("restrict_output"))
                        .and_then(Value::as_bool)
                        .unwrap_or(false),
                    session_key: sk.map(ToString::to_string),
                    control_epoch: params.get("control_epoch").and_then(Value::as_u64),
                    ..Default::default()
                };
                self.act(&act).await
            }
            "pull" | "pull_file" => {
                let rp = params
                    .get("remote_path")
                    .and_then(Value::as_str)
                    .ok_or_else(|| {
                        CoreError::coded("INVALID_PARAMS", "pull requires remote_path.")
                    })?;
                let lp = params
                    .get("local_path")
                    .and_then(Value::as_str)
                    .ok_or_else(|| {
                        CoreError::coded("INVALID_PARAMS", "pull requires local_path.")
                    })?;
                self.pull(
                    rp,
                    Path::new(lp),
                    params.get("serial").and_then(Value::as_str),
                    params
                        .get("overwrite")
                        .and_then(Value::as_bool)
                        .unwrap_or(false),
                )
                .await
            }
            "connect" => {
                let action = params
                    .get("action")
                    .and_then(Value::as_str)
                    .unwrap_or("list");
                let target = params
                    .get("target")
                    .or_else(|| params.get("address"))
                    .or_else(|| params.get("host"))
                    .and_then(Value::as_str);
                let control_epoch = params.get("control_epoch").and_then(Value::as_u64);
                if action.eq_ignore_ascii_case("pair") {
                    let code = params
                        .get("pairing_code")
                        .and_then(Value::as_str)
                        .unwrap_or("");
                    self.pair_wifi_with_options(target.unwrap_or(""), code, sk, control_epoch)
                        .await
                } else {
                    self.connect_op_with_options(action, target, sk, control_epoch)
                        .await
                }
            }
            "script" => {
                if params
                    .get("list_only")
                    .and_then(Value::as_bool)
                    .unwrap_or(false)
                {
                    let scripts = crate::scripting::list_scripts();
                    return Ok(json!({
                        "ok": true,
                        "outcome": Outcome::Done.as_str(),
                        "scripts": scripts,
                    }));
                }
                if let Some(show_name) = params.get("show").and_then(Value::as_str) {
                    let s = crate::scripting::find_script(show_name).ok_or_else(|| {
                        CoreError::coded(
                            "SCRIPT_NOT_FOUND",
                            format!("Script '{show_name}' not found."),
                        )
                    })?;
                    return Ok(json!({
                        "ok": true,
                        "outcome": Outcome::Done.as_str(),
                        "script": s,
                    }));
                }
                Err(CoreError::coded(
                    "SCRIPT_LOCAL_ONLY",
                    "Inline/named script execution runs inside the calling client process.",
                ))
            }
            "read" | "ax" => {
                self.read(
                    params.get("serial").and_then(Value::as_str),
                    params
                        .get("app_only")
                        .and_then(Value::as_bool)
                        .unwrap_or(false),
                    params
                        .get("interactive_only")
                        .and_then(Value::as_bool)
                        .unwrap_or(false),
                    params
                        .get("include_empty")
                        .and_then(Value::as_bool)
                        .unwrap_or(false),
                    params.get("raw").and_then(Value::as_bool).unwrap_or(false),
                    params
                        .get("max_elements")
                        .and_then(Value::as_u64)
                        .map(|n| n as usize),
                    params
                        .get("display_id")
                        .and_then(Value::as_u64)
                        .map(|n| n as u32),
                )
                .await
            }
            "find" => {
                let sel = params
                    .get("selector")
                    .cloned()
                    .unwrap_or(Value::String(String::new()));
                self.find(
                    &sel,
                    params.get("serial").and_then(Value::as_str),
                    params
                        .get("include_empty")
                        .and_then(Value::as_bool)
                        .unwrap_or(false),
                    params
                        .get("limit")
                        .and_then(Value::as_u64)
                        .map(|n| n as usize),
                    params
                        .get("unique")
                        .and_then(Value::as_bool)
                        .unwrap_or(false),
                    params
                        .get("display_id")
                        .and_then(Value::as_u64)
                        .map(|n| n as u32),
                )
                .await
            }
            "find_visual" => {
                let restrict = params
                    .get("restrict_output")
                    .or_else(|| params.get("restrict_template_to_runtime"))
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                let template_paths = params
                    .get("template_paths")
                    .and_then(Value::as_array)
                    .map(|arr| {
                        arr.iter()
                            .filter_map(Value::as_str)
                            .map(ToString::to_string)
                            .collect()
                    })
                    .unwrap_or_default();
                let order_by: MatchOrder = params
                    .get("order_by")
                    .cloned()
                    .and_then(|v| serde_json::from_value(v).ok())
                    .unwrap_or_default();
                let opts = FindVisualOptions {
                    serial: params
                        .get("serial")
                        .and_then(Value::as_str)
                        .map(ToString::to_string),
                    template_path: params
                        .get("template_path")
                        .and_then(Value::as_str)
                        .map(ToString::to_string),
                    template_paths,
                    color_rgb: params
                        .get("color_rgb")
                        .and_then(Value::as_str)
                        .map(ToString::to_string),
                    tolerance: params
                        .get("tolerance")
                        .and_then(Value::as_u64)
                        .map(|n| n.min(255) as u8),
                    min_score: params.get("min_score").and_then(Value::as_f64),
                    max_matches: params
                        .get("max_matches")
                        .or_else(|| params.get("limit"))
                        .and_then(Value::as_u64)
                        .map(|n| n as usize),
                    display_id: params
                        .get("display_id")
                        .and_then(Value::as_u64)
                        .map(|n| n as u32),
                    restrict_template_to_runtime: restrict,
                    method: params
                        .get("method")
                        .and_then(Value::as_str)
                        .map(ToString::to_string),
                    multi: params
                        .get("multi")
                        .and_then(Value::as_bool)
                        .unwrap_or(false),
                    green_mask: params
                        .get("green_mask")
                        .and_then(Value::as_bool)
                        .unwrap_or(false),
                    scale_ref_width: params
                        .get("scale_ref_width")
                        .and_then(Value::as_u64)
                        .map(|n| n as u32),
                    homography: params
                        .get("homography")
                        .and_then(Value::as_bool)
                        .unwrap_or(false),
                    order_by,
                    result_index: params
                        .get("result_index")
                        .and_then(Value::as_u64)
                        .unwrap_or(0) as usize,
                };
                self.find_visual_with_options(&opts).await
            }
            "setup" => {
                let component = params
                    .get("component")
                    .and_then(Value::as_str)
                    .unwrap_or("all");
                let allow_download = params
                    .get("allow_download")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                let build_prototypes = params
                    .get("build_prototypes")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                self.setup_component_with_options(component, allow_download, build_prototypes)
                    .await
            }
            "qa" => {
                self.run_qa_read_only(params.get("serial").and_then(Value::as_str))
                    .await
            }
            "eval_task" | "eval" => {
                let serial = params
                    .get("serial")
                    .and_then(Value::as_str)
                    .map(ToString::to_string);
                let top_display_id = params
                    .get("display_id")
                    .and_then(Value::as_u64)
                    .map(|n| n as u32);
                let spec_val = params.get("spec").cloned().unwrap_or(params);
                let mut spec: TaskEvalSpec = serde_json::from_value(spec_val).map_err(|err| {
                    CoreError::coded("INVALID_PARAMS", format!("Invalid eval_task spec: {err}"))
                })?;
                if spec.display_id.is_none() {
                    spec.display_id = top_display_id;
                }
                self.eval_task(&spec, serial.as_deref()).await
            }
            "act" => {
                let act: AndroidAction = serde_json::from_value(params)?;
                self.act(&act).await
            }
            "fill_secret" => {
                let session_fallback = sk.map(ToString::to_string);
                let mut req: FillSecretRequest = serde_json::from_value(params).map_err(|err| {
                    CoreError::coded(
                        "INVALID_PARAMS",
                        format!("Invalid fill_secret parameters: {err}"),
                    )
                })?;
                if req.session_key.is_none() {
                    req.session_key = session_fallback;
                }
                self.fill_secret(req).await
            }
            "batch" => {
                let steps = params
                    .get("steps")
                    .and_then(Value::as_array)
                    .cloned()
                    .unwrap_or_default();
                let args = params.get("args").and_then(Value::as_object);
                let control_epoch = params.get("control_epoch").and_then(Value::as_u64);
                let restrict_output_to_runtime = params
                    .get("restrict_output_to_runtime")
                    .or_else(|| params.get("restrict_output"))
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                self.batch_with_full_options(
                    &steps,
                    args,
                    params
                        .get("stop_on_error")
                        .and_then(Value::as_bool)
                        .unwrap_or(true),
                    params
                        .get("observe_after")
                        .and_then(Value::as_bool)
                        .unwrap_or(false),
                    params.get("som").and_then(Value::as_bool).unwrap_or(false),
                    params.get("serial").and_then(Value::as_str),
                    sk,
                    control_epoch,
                    restrict_output_to_runtime,
                )
                .await
            }
            "wait" => {
                let opts: WaitOptions = serde_json::from_value(params).map_err(|err| {
                    CoreError::coded("INVALID_PARAMS", format!("Invalid wait parameters: {err}"))
                })?;
                self.wait(&opts).await
            }
            "wait_auth" => {
                let opts: WaitAuthOptions = if params.is_null() {
                    WaitAuthOptions::default()
                } else {
                    serde_json::from_value(params).map_err(|err| {
                        CoreError::coded(
                            "INVALID_PARAMS",
                            format!("Invalid wait_auth parameters: {err}"),
                        )
                    })?
                };
                self.wait_auth(&opts).await
            }
            "wait_ready" => {
                let opts: WaitReadyOptions = if params.is_null() {
                    WaitReadyOptions::default()
                } else {
                    serde_json::from_value(params).map_err(|err| {
                        CoreError::coded(
                            "INVALID_PARAMS",
                            format!("Invalid wait_ready parameters: {err}"),
                        )
                    })?
                };
                self.wait_ready(&opts).await
            }
            "pause" => Ok(self.pause(
                params
                    .get("reason")
                    .and_then(Value::as_str)
                    .map(ToString::to_string),
            )),
            "resume" => Err(CoreError::policy(
                "OPERATOR_ONLY",
                "`resume` is rejected unconditionally over daemon IPC; run `agent-android resume` directly in a local interactive terminal.",
            )),
            "estop" | "estop_trigger" => {
                let reason = params
                    .get("reason")
                    .and_then(Value::as_str)
                    .map(ToString::to_string);
                let triggered_by = params
                    .get("triggered_by")
                    .and_then(Value::as_str)
                    .unwrap_or("rpc");
                let serial = params.get("serial").and_then(Value::as_str);
                self.estop_trigger(reason, triggered_by, serial).await
            }
            "estop_status" => self.estop_status(),
            "estop_clear" | "estop_clear_local" => Err(CoreError::policy(
                "OPERATOR_ONLY",
                "`estop_clear` is rejected unconditionally over daemon IPC; run `agent-android estop clear` directly in a local interactive terminal.",
            )),
            "quarantine_status" => {
                let serial = params.get("serial").and_then(Value::as_str);
                self.identify_device(serial).await;
                self.quarantine_status(serial)
            }
            "quarantine_clear" | "quarantine_clear_local" => Err(CoreError::policy(
                "OPERATOR_ONLY",
                "`quarantine_clear` is rejected unconditionally over daemon IPC; run `agent-android quarantine clear` directly in a local interactive terminal.",
            )),
            "approvals_list" => {
                let pending = self.approval_broker.list_pending();
                Ok(json!({
                    "ok": true,
                    "outcome": Outcome::Done.as_str(),
                    "pending": pending,
                    "count": pending.len(),
                }))
            }
            "approvals_decide" | "approval_decide" => Err(CoreError::policy(
                "OPERATOR_ONLY",
                "`approvals_decide` is rejected unconditionally over daemon IPC; run operator approval directly in a local interactive terminal.",
            )),
            "steering_push" | "steer" => Err(CoreError::policy(
                "OPERATOR_ONLY",
                "`steering_push` is rejected unconditionally over daemon IPC; run `agent-android steer` directly in a local interactive terminal.",
            )),
            "steering_peek" => self.steering_peek(),
            "steering" => {
                let action = params
                    .get("action")
                    .and_then(Value::as_str)
                    .unwrap_or("peek");
                match action.trim().to_ascii_lowercase().as_str() {
                    "push" => Err(CoreError::policy(
                        "OPERATOR_ONLY",
                        "`steering(push)` is rejected unconditionally over daemon IPC; run `agent-android steer` directly in a local interactive terminal.",
                    )),
                    "peek" | "" => self.steering_peek(),
                    other => Err(CoreError::coded(
                        "INVALID_PARAMS",
                        format!("Unsupported steering action '{other}' (expected push|peek)."),
                    )),
                }
            }
            "list_cameras" | "cameras" => {
                self.list_cameras(params.get("serial").and_then(Value::as_str))
                    .await
            }
            "screenshot_fast" => {
                let max_dim = params.get("max_dim").and_then(Value::as_u64).unwrap_or(720) as u32;
                let budget_ms = params
                    .get("budget_ms")
                    .and_then(Value::as_u64)
                    .unwrap_or(2000);
                let output_path = params.get("output_path").and_then(Value::as_str);
                let serial = params.get("serial").and_then(Value::as_str);
                let restrict_output = params
                    .get("restrict_output")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                self.screenshot_fast_with_options(
                    max_dim,
                    budget_ms,
                    output_path,
                    serial,
                    restrict_output,
                )
                .await
            }
            "control_lock" => {
                let op = params
                    .get("operation")
                    .and_then(Value::as_str)
                    .unwrap_or("status");
                if op.eq_ignore_ascii_case("wait") {
                    let opts: WaitLockOptions = if params.is_null() {
                        WaitLockOptions::default()
                    } else {
                        serde_json::from_value(params).map_err(|err| {
                            CoreError::coded(
                                "INVALID_PARAMS",
                                format!("Invalid control_lock wait parameters: {err}"),
                            )
                        })?
                    };
                    Ok(serde_json::to_value(self.wait_control_lock(&opts).await?)?)
                } else {
                    let resp = self
                        .control_lock_op(
                            op,
                            sk,
                            params.get("owner").and_then(Value::as_str),
                            params.get("reason").and_then(Value::as_str),
                            params.get("ttl").and_then(Value::as_u64),
                            params
                                .get("end_keep_awake")
                                .and_then(Value::as_bool)
                                .unwrap_or(false),
                        )
                        .await?;
                    Ok(serde_json::to_value(resp)?)
                }
            }
            "dnd" => {
                self.dnd_with_epoch(
                    params
                        .get("action")
                        .and_then(Value::as_str)
                        .unwrap_or("status"),
                    params.get("serial").and_then(Value::as_str),
                    sk,
                    params.get("control_epoch").and_then(Value::as_u64),
                )
                .await
            }
            "display_power" => {
                let power_on =
                    params
                        .get("power_on")
                        .and_then(Value::as_bool)
                        .ok_or_else(|| {
                            CoreError::coded(
                                "INVALID_PARAMS",
                                "display_power requires `power_on` bool.",
                            )
                        })?;
                self.display_power(
                    power_on,
                    params
                        .get("display_id")
                        .and_then(Value::as_u64)
                        .map(|n| n as u32),
                    params.get("serial").and_then(Value::as_str),
                    sk,
                    params.get("control_epoch").and_then(Value::as_u64),
                )
                .await
            }
            "vdisplay" => {
                self.vdisplay_with_options(
                    params
                        .get("action")
                        .and_then(Value::as_str)
                        .unwrap_or("create"),
                    params
                        .get("display_id")
                        .and_then(Value::as_u64)
                        .map(|n| n as u32),
                    params.get("width").and_then(Value::as_u64).unwrap_or(1080) as u32,
                    params.get("height").and_then(Value::as_u64).unwrap_or(1920) as u32,
                    params.get("dpi").and_then(Value::as_u64).unwrap_or(320) as u32,
                    params.get("serial").and_then(Value::as_str),
                    sk,
                    params.get("control_epoch").and_then(Value::as_u64),
                )
                .await
            }
            "logcat" => {
                let filter = LogcatFilter {
                    pid: params.get("pid").and_then(Value::as_u64).map(|v| v as u32),
                    tags: params
                        .get("tags")
                        .and_then(Value::as_array)
                        .map(|a| {
                            a.iter()
                                .filter_map(Value::as_str)
                                .map(ToString::to_string)
                                .collect()
                        })
                        .unwrap_or_default(),
                    level: params
                        .get("level")
                        .and_then(Value::as_str)
                        .map(ToString::to_string),
                    grep: params
                        .get("grep")
                        .and_then(Value::as_str)
                        .map(ToString::to_string),
                    after: params.get("after").and_then(Value::as_u64).unwrap_or(0),
                    limit: params
                        .get("max")
                        .or_else(|| params.get("limit"))
                        .and_then(Value::as_u64)
                        .unwrap_or(200) as usize,
                    tail: params.get("tail").and_then(Value::as_bool).unwrap_or(false),
                };
                let restrict_output = params
                    .get("restrict_output")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                self.logcat(
                    params
                        .get("action")
                        .and_then(Value::as_str)
                        .unwrap_or("status"),
                    params.get("serial").and_then(Value::as_str),
                    &filter,
                    params.get("output_path").and_then(Value::as_str),
                    restrict_output,
                )
                .await
            }
            "record" => {
                let restrict_output = params
                    .get("restrict_output")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                self.record_with_options(
                    params
                        .get("action")
                        .and_then(Value::as_str)
                        .unwrap_or("status"),
                    params.get("serial").and_then(Value::as_str),
                    params.get("output_path").and_then(Value::as_str),
                    params
                        .get("max_seconds")
                        .and_then(Value::as_f64)
                        .unwrap_or(180.0),
                    restrict_output,
                    sk,
                    params.get("control_epoch").and_then(Value::as_u64),
                )
                .await
            }
            "diagnose" => {
                let restrict_output = params
                    .get("restrict_output")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                self.diagnose_full_with_exports(
                    params
                        .get("include_device")
                        .and_then(Value::as_bool)
                        .unwrap_or(false),
                    params.get("serial").and_then(Value::as_str),
                    params.get("output_path").and_then(Value::as_str),
                    params
                        .get("html_output_path")
                        .or_else(|| params.get("html_path"))
                        .and_then(Value::as_str),
                    params
                        .get("timeline_output_path")
                        .or_else(|| params.get("timeline_path"))
                        .and_then(Value::as_str),
                    params
                        .get("otel_output_path")
                        .or_else(|| params.get("otel_path"))
                        .and_then(Value::as_str),
                    restrict_output,
                )
                .await
            }
            "visual_assert" => {
                let prompt = params
                    .get("prompt")
                    .or_else(|| params.get("assertion"))
                    .and_then(Value::as_str)
                    .ok_or_else(|| {
                        CoreError::coded("INVALID_PARAMS", "visual_assert requires `prompt`.")
                    })?;
                let allow_vlm = params
                    .get("allow_vlm")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                self.visual_assert(
                    prompt,
                    allow_vlm,
                    params.get("serial").and_then(Value::as_str),
                    sk,
                )
                .await
            }
            "visual_query" => {
                let prompt = params
                    .get("prompt")
                    .or_else(|| params.get("query"))
                    .and_then(Value::as_str)
                    .ok_or_else(|| {
                        CoreError::coded("INVALID_PARAMS", "visual_query requires `prompt`.")
                    })?;
                let allow_vlm = params
                    .get("allow_vlm")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                self.visual_query(
                    prompt,
                    allow_vlm,
                    params.get("serial").and_then(Value::as_str),
                    sk,
                )
                .await
            }
            "visual_ground" | "ai_act" => {
                let goal = params
                    .get("goal")
                    .or_else(|| params.get("prompt"))
                    .and_then(Value::as_str)
                    .ok_or_else(|| {
                        CoreError::coded("INVALID_PARAMS", "visual_ground requires `goal`.")
                    })?;
                let allow_vlm = params
                    .get("allow_vlm")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                let execute = params
                    .get("execute")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                let confirm_risky = params
                    .get("confirm_risky")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                let control_epoch = params.get("control_epoch").and_then(Value::as_u64);
                let approval_receipt = parse_optional_approval_receipt(&params)?;
                self.visual_ground_with_control(
                    goal,
                    allow_vlm,
                    execute,
                    params.get("serial").and_then(Value::as_str),
                    sk,
                    confirm_risky,
                    control_epoch,
                    approval_receipt,
                )
                .await
            }
            "audio_listen" => {
                let duration_ms = params
                    .get("duration_ms")
                    .and_then(Value::as_u64)
                    .unwrap_or(2000);
                let transcribe = params
                    .get("transcribe")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                let source = params.get("source").and_then(Value::as_str);
                self.audio_listen_with_source(
                    duration_ms,
                    transcribe,
                    source,
                    params.get("serial").and_then(Value::as_str),
                    sk,
                )
                .await
            }
            "run_bench" | "bench" => {
                let suite = params
                    .get("suite")
                    .and_then(Value::as_str)
                    .unwrap_or("eval");
                let restrict_output = params
                    .get("restrict_output")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                let junit_owned = match params.get("junit_output_path").and_then(Value::as_str) {
                    Some(raw) if restrict_output => Some(crate::validate_mcp_output_path(
                        raw,
                        &self.runtime_dir,
                        ".xml",
                    )?),
                    Some(raw) => Some(PathBuf::from(raw)),
                    None => None,
                };
                let parsed_cat = match params.get("category").and_then(Value::as_str) {
                    Some(raw) if !raw.trim().is_empty() => {
                        let norm = raw.trim().to_ascii_lowercase().replace('-', "_");
                        let cat = crate::bench_corpus::BenchCategory::ALL
                            .into_iter()
                            .find(|c| c.as_str() == norm)
                            .ok_or_else(|| {
                                CoreError::coded(
                                    "INVALID_PARAMS",
                                    format!("Unknown bench category '{raw}'."),
                                )
                            })?;
                        Some(cat)
                    }
                    _ => None,
                };
                self.run_bench(suite, junit_owned.as_deref(), parsed_cat)
                    .await
            }
            "otg" => {
                let action = params
                    .get("action")
                    .and_then(Value::as_str)
                    .unwrap_or("probe");
                let text_or_key_owned = params
                    .get("text")
                    .or_else(|| params.get("key"))
                    .or_else(|| params.get("text_or_key"))
                    .and_then(Value::as_str)
                    .map(ToString::to_string)
                    .or_else(|| {
                        let x = params.get("x").and_then(Value::as_u64)?;
                        let y = params.get("y").and_then(Value::as_u64)?;
                        Some(format!("{x},{y}"))
                    });
                let dx = params
                    .get("dx")
                    .and_then(Value::as_i64)
                    .unwrap_or(0)
                    .clamp(-127, 127) as i8;
                let dy = params
                    .get("dy")
                    .and_then(Value::as_i64)
                    .unwrap_or(0)
                    .clamp(-127, 127) as i8;
                let buttons = params
                    .get("buttons")
                    .and_then(Value::as_u64)
                    .unwrap_or(0)
                    .min(255) as u8;
                self.otg_op_with_options(
                    action,
                    text_or_key_owned.as_deref(),
                    dx,
                    dy,
                    buttons,
                    params.get("serial").and_then(Value::as_str),
                    sk,
                    params.get("control_epoch").and_then(Value::as_u64),
                    confirm_flag(&params),
                )
                .await
            }
            "vision_dag" | "run_vision_dag" => {
                let dag_json = params
                    .get("dag_json")
                    .and_then(Value::as_str)
                    .map(ToString::to_string)
                    .or_else(|| params.get("dag").map(|v| v.to_string()))
                    .ok_or_else(|| {
                        CoreError::coded(
                            "INVALID_PARAMS",
                            "vision_dag requires `dag_json` or `dag`.",
                        )
                    })?;
                let entry_node = params.get("entry_node").and_then(Value::as_str);
                let max_steps = params
                    .get("max_steps")
                    .and_then(Value::as_u64)
                    .unwrap_or(16) as usize;
                let execute = params
                    .get("execute")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                let confirm_risky = confirm_flag(&params);
                let control_epoch = params.get("control_epoch").and_then(Value::as_u64);
                let approval_receipt = parse_optional_approval_receipt(&params)?;
                self.run_vision_dag_with_control(
                    &dag_json,
                    entry_node,
                    max_steps,
                    execute,
                    params.get("serial").and_then(Value::as_str),
                    sk,
                    confirm_risky,
                    control_epoch,
                    approval_receipt,
                )
                .await
            }
            "send_input_fast" | "input_fast" => {
                let raw_events =
                    params
                        .get("events")
                        .and_then(Value::as_array)
                        .ok_or_else(|| {
                            CoreError::coded(
                                "INVALID_PARAMS",
                                "send_input_fast requires `events` array.",
                            )
                        })?;
                let mut events = Vec::with_capacity(raw_events.len());
                for ev in raw_events {
                    let kind = ev.get("kind").and_then(Value::as_str).unwrap_or("touch");
                    let display_id =
                        ev.get("display_id").and_then(Value::as_i64).unwrap_or(0) as i32;
                    let flags = ev.get("flags").and_then(Value::as_u64).unwrap_or(0) as u32;
                    let parsed = match kind {
                        "key" => InputFastEvent::key(
                            display_id,
                            ev.get("keycode").and_then(Value::as_i64).unwrap_or(0) as i32,
                            ev.get("action").and_then(Value::as_u64).unwrap_or(0) as u8,
                            ev.get("meta").and_then(Value::as_i64).unwrap_or(0) as i32,
                            flags,
                        ),
                        "release_all" => InputFastEvent::release_all(display_id, flags),
                        _ => InputFastEvent::touch(
                            display_id,
                            ev.get("pointer_id").and_then(Value::as_u64).unwrap_or(0) as i32,
                            ev.get("action").and_then(Value::as_u64).unwrap_or(0) as u8,
                            ev.get("x").and_then(Value::as_f64).unwrap_or(0.0) as f32,
                            ev.get("y").and_then(Value::as_f64).unwrap_or(0.0) as f32,
                            ev.get("pressure").and_then(Value::as_f64).unwrap_or(1.0) as f32,
                            flags,
                        ),
                    };
                    events.push(parsed);
                }
                self.send_input_fast(
                    &events,
                    params.get("serial").and_then(Value::as_str),
                    sk,
                    params.get("control_epoch").and_then(Value::as_u64),
                    confirm_flag(&params),
                )
                .await
            }
            other => Err(CoreError::coded(
                "UNKNOWN_RPC_METHOD",
                format!("Unsupported RPC method '{other}'"),
            )),
        }
    }
}

fn confirm_flag(params: &Value) -> bool {
    params
        .get("confirm_risky")
        .and_then(Value::as_bool)
        .unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn rpc_strict_deserialization_and_control_epoch_and_eval_display_id_work() {
        let tmp = tempfile::tempdir().unwrap();
        let client = AndroidClient::mock(true, false, false, None, Some(tmp.path()));

        // 1. Strict deserialization rejects malformed field types instead of silently dropping options
        for (method, bad_params) in [
            ("observe", json!({ "privacy_redact": "not_a_bool" })),
            ("wait_auth", json!({ "timeout": "not_a_number" })),
            ("wait_ready", json!({ "wait_lock": "not_a_bool" })),
            (
                "control_lock",
                json!({ "operation": "wait", "timeout": "bad" }),
            ),
        ] {
            let err = client.dispatch(method, bad_params).await.unwrap_err();
            assert_eq!(
                err.code(),
                "INVALID_PARAMS",
                "method {method} should fail with INVALID_PARAMS, got {err:?}"
            );
        }

        // 2. wait_ready RPC honors control_epoch
        let acq = client
            .control_lock_op("acquire", Some("rpc-s"), Some("qa"), None, Some(60), false)
            .await
            .unwrap();
        let cur_ep = acq.control_epoch.unwrap();
        let stale_err = client
            .dispatch(
                "wait_ready",
                json!({
                    "session_key": "rpc-s",
                    "control_epoch": cur_ep + 10,
                    "timeout": 0.5,
                    "interval": 0.05
                }),
            )
            .await
            .unwrap_err();
        assert_eq!(stale_err.code(), "EPOCH_MISMATCH");

        // 3. eval_task merges top-level display_id into spec
        let eval_res = client
            .dispatch(
                "eval_task",
                json!({
                    "display_id": 0,
                    "spec": {
                        "task_id": "rpc_eval_disp",
                        "assertions": [{ "name": "has_wifi", "condition": { "text": "Wi-Fi" } }]
                    }
                }),
            )
            .await
            .unwrap();
        assert_eq!(eval_res["ok"], true);
        assert_eq!(eval_res["all_passed"], true);

        // 4. push / visual_ground / vision_dag validate malformed approval_receipt
        for (method, params) in [
            (
                "push",
                json!({
                    "local_path": "/tmp/a.txt",
                    "remote_path": "/sdcard/a.txt",
                    "approval_receipt": "not-valid-json"
                }),
            ),
            (
                "visual_ground",
                json!({
                    "goal": "tap ok",
                    "approval_receipt": { "bad": true }
                }),
            ),
            (
                "vision_dag",
                json!({
                    "dag_json": "{}",
                    "approval_receipt": { "bad": true }
                }),
            ),
        ] {
            let err = client.dispatch(method, params).await.unwrap_err();
            assert_eq!(
                err.code(),
                "INVALID_PARAMS",
                "method {method} should reject bad approval_receipt, got {err:?}"
            );
        }
    }
}
