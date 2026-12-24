//! Device-level control actions: pause/resume, E-STOP, HID quarantine, human steering,
//! control locks, keep-awake, VirtualDisplay, DND, recording, ADB Wi-Fi, OTG HID, and `InputFast`.

use std::path::{Path, PathBuf};
use std::time::Duration;

use agent_android_protocol::{
    AoaControlTransport, AoaHidSession, AxNode, HID_MOUSE_BTN_LEFT, HID_MOUSE_BTN_MIDDLE,
    HID_MOUSE_BTN_RIGHT, INPUT_FAST_ACTION_CANCEL, INPUT_FAST_ACTION_DOWN,
    INPUT_FAST_KIND_KEY, INPUT_FAST_KIND_RELEASE_ALL, INPUT_FAST_KIND_TOUCH,
    InputFastEvent, LogcatFilter, MockAoaTransport, NusbAoaTransport, ProtocolResult,
    ScreenGeometry, android_key_to_hid_usage, ascii_to_hid_chord, discover_usb_aoa_devices,
    encode_aoa_keyboard_report, encode_aoa_mouse_report, resolve_key_spec,
};
use chrono::Utc;
use serde_json::{Value, json};
use tokio::io::AsyncReadExt;

use super::act::{GesturePath, PressScreen, SILENT_WEB_PAGE};
use super::*;
use crate::control_lock::{ControlLockResponse, ControlLockWaitResponse, WaitLockOptions};
use crate::error::{CoreError, CoreResult, Outcome};
use crate::press_gate::{self, PressAt, ScreenPress};
use crate::policy::{
    ApprovalPolicyMode, BlockedAppTapGuard, TapRisk, detect_hidden_secure_keypad,
    first_risk, focused_control, inspect_slide_start, inspect_tap_risk_with_packages,
    inspect_untargeted_press_risk,
    is_on_silent_web_page, is_sensitive_screen, may_press_silent_web_page, pressed_control,
    match_financial_action_label, match_irreversible_destructive_label, sensitive_packages_by_area,
};
use crate::quarantine::HIDInputQuarantine;
use crate::runtime_paths::{ensure_private_dir, validate_mcp_output_path, write_private_bytes};
use crate::state_journal::zen_mode_to_dnd_name;

const AOA_POOL_MOUSE_HID_ID: u16 = 3;

struct BorrowedAoaTransport<'a, T>(&'a T);

impl<T: AoaControlTransport> AoaControlTransport for BorrowedAoaTransport<'_, T> {
    fn control_out(&self, request: u8, value: u16, index: u16, data: &[u8]) -> ProtocolResult<()> {
        self.0.control_out(request, value, index, data)
    }

    fn control_in(
        &self,
        request: u8,
        value: u16,
        index: u16,
        length: u16,
    ) -> ProtocolResult<Vec<u8>> {
        self.0.control_in(request, value, index, length)
    }
}

fn find_deepest_node_at(nodes: &[AxNode], x: i32, y: i32) -> Option<&AxNode> {
    nodes
        .iter()
        .filter(|n| point_in_ax_bounds(x, y, n.bounds))
        .min_by_key(|n| (n.bounds.area(), !n.clickable))
}

async fn drain_adb_service_reply(mut stream: agent_android_protocol::BoxedAdbStream) {
    let _ = tokio::time::timeout(Duration::from_secs(2), async {
        let mut buf = [0u8; 1024];
        let mut total = 0usize;
        while total < 4096 {
            match stream.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => total += n,
            }
        }
    })
    .await;
}

impl AndroidClient {
    pub fn pause(&self, reason: Option<String>) -> Value {
        self.policy.pause(reason);
        let takeover_gen = self.takeover_guard.increment().ok();
        json!({
            "ok": true,
            "outcome": Outcome::Done.as_str(),
            "paused": true,
            "reason": self.policy.pause_reason(),
            "takeover_generation": takeover_gen,
        })
    }

    pub fn resume(&self, operator_cli: bool) -> CoreResult<Value> {
        if !operator_cli {
            self.policy.resume(false)?;
        }
        #[cfg(test)]
        let skip_lineage = self.skip_lineage_check_for_test;
        #[cfg(not(test))]
        let skip_lineage = false;
        if !skip_lineage {
            crate::anti_self_approval::verify_current_process_not_agent_descendant_in_dir(
                None,
                Some(&self.runtime_dir),
            )?;
        }
        self.policy.resume(operator_cli)?;
        let takeover_gen = self.takeover_guard.increment()?;
        Ok(json!({
            "ok": true,
            "outcome": Outcome::Done.as_str(),
            "paused": false,
            "resumed": true,
            "takeover_generation": takeover_gen,
        }))
    }

    /// Operator-only local terminal resume clearing `<runtime_dir>/pause.json`.
    /// Never callable over daemon IPC or MCP.
    pub fn resume_local(&self) -> CoreResult<Value> {
        self.resume(true)
    }

    /// Trigger emergency stop (`estop.json`), pause AI control, advance takeover generation,
    /// release any active `control_lock` (bumping `control_epoch`), and release all active
    /// injected device inputs (`release_all_inputs`).
    pub async fn estop_trigger(
        &self,
        reason: Option<String>,
        triggered_by: &str,
        serial: Option<&str>,
    ) -> CoreResult<Value> {
        let triggered = self
            .estop
            .trigger(reason.as_deref().unwrap_or(""), triggered_by);
        let pause_reason = triggered
            .as_ref()
            .map_or_else(|_| reason.clone().unwrap_or_default(), |rec| rec.reason.clone());
        self.policy.pause(Some(format!("E-STOP: {pause_reason}")));
        // Before anything that can fail, such as writing the stop or lock files.
        let release_res = self
            .backend
            .release_all_inputs(self.eff_serial(serial))
            .await;
        let rec = triggered?;
        let takeover_gen = self.takeover_guard.increment()?;
        let primary_epoch = if let Ok(ilux_rt) = self.ilux_runtime() {
            if ilux_rt.mode() == crate::ilux_cutover::IluxCutoverMode::Primary {
                crate::ilux_cutover::force_release_primary_on_estop(
                    ilux_rt,
                    self.control_lock.directory(),
                )
            } else {
                0
            }
        } else {
            0
        };
        let control_epoch = self
            .control_lock
            .force_release_on_estop()?
            .max(primary_epoch);
        self.clear_observed_epoch(None, None);
        let mut out = json!({
            "ok": true,
            "outcome": Outcome::Done.as_str(),
            "estop": rec,
            "paused": true,
            "takeover_generation": takeover_gen,
            "control_epoch": control_epoch,
            "inputs_released": release_res.is_ok(),
        });
        if let Err(err) = release_res {
            out["release_error"] = json!({
                "error": err.code(),
                "message": err.to_string(),
            });
        }
        Ok(out)
    }

    /// Inspect current Emergency Stop (`estop.json` + hardware kill-switch) status.
    pub fn estop_status(&self) -> CoreResult<Value> {
        let rec = self.estop.status()?;
        Ok(json!({
            "ok": true,
            "outcome": Outcome::Done.as_str(),
            "active": rec.active,
            "estop": rec,
        }))
    }

    /// Operator-only local terminal clear of `estop.json` (refuses agent descendants and
    /// active hardware kill-switch files). Never exposed over daemon IPC or MCP.
    pub fn estop_clear_local(&self) -> CoreResult<Value> {
        let cleared = self.estop.clear_operator_only()?;
        Ok(json!({
            "ok": true,
            "outcome": Outcome::Done.as_str(),
            "active": false,
            "cleared": cleared,
            "paused": self.policy.is_paused(),
        }))
    }

    /// Inspect persistent HID input quarantine status for `serial`.
    pub fn quarantine_status(&self, serial: Option<&str>) -> CoreResult<Value> {
        let eff = self.effective_quarantine_serial(serial);
        let records = self.quarantine.records()?;
        let hash = HIDInputQuarantine::serial_hash_prefix(&eff);
        // A call without a known device is refused by any record.
        let rec = records
            .iter()
            .find(|r| r.serial_hash == hash)
            .or_else(|| records.first().filter(|_| eff == UNKNOWN_SERIAL));
        Ok(json!({
            "ok": true,
            "outcome": Outcome::Done.as_str(),
            "quarantined": rec.is_some(),
            "serial_hash": hash,
            "record": rec,
            "records": records,
        }))
    }

    /// Operator-only local terminal clear of HID quarantine for `serial` (refuses agent
    /// descendants). Never exposed over daemon IPC or MCP.
    ///
    /// Every lifted quarantine is written to the audit log and announced to whoever drives the
    /// device next: a process of the same user that detached itself cannot be told from a person.
    pub fn quarantine_clear_local(&self, serial: Option<&str>) -> CoreResult<Value> {
        let eff = self.effective_quarantine_serial(serial);
        let mut lifted = Vec::new();
        // A call that names no device also lifts the record of one nobody knew.
        let unknown = (self.named_serial(serial).is_none() && eff != UNKNOWN_SERIAL)
            .then_some(UNKNOWN_SERIAL);
        for key in std::iter::once(eff.as_str()).chain(unknown) {
            if self.quarantine.clear_operator_only(key)? {
                lifted.push(HIDInputQuarantine::serial_hash_prefix(key));
            }
        }
        for hash in &lifted {
            self.policy.record_audit(
                "quarantine_clear",
                &json!({ "serial_hash": hash }),
                Outcome::Done.as_str(),
                true,
                None,
            );
            self.steering.push(
                &format!("Notice: the HID input quarantine of device {hash} was cleared."),
                "quarantine_clear",
            )?;
        }
        let cleared = !lifted.is_empty();
        Ok(json!({
            "ok": true,
            "outcome": Outcome::Done.as_str(),
            "quarantined": false,
            "serial_hash": HIDInputQuarantine::serial_hash_prefix(&eff),
            "cleared": cleared,
        }))
    }

    /// Append a human-in-the-loop steering message (`steering.jsonl`, `0600`) to be drained
    /// and surfaced as `human_said` on the next `act()` or `observe()`.
    pub fn steering_push(&self, text: &str, source: &str) -> CoreResult<Value> {
        let msg = self.steering.push(text, source)?;
        Ok(json!({
            "ok": true,
            "outcome": Outcome::Done.as_str(),
            "message": msg,
        }))
    }

    /// Non-destructively inspect queued human steering messages (`steering.jsonl`).
    pub fn steering_peek(&self) -> CoreResult<Value> {
        let msgs = self.steering.peek()?;
        Ok(json!({
            "ok": true,
            "outcome": Outcome::Done.as_str(),
            "count": msgs.len(),
            "messages": msgs,
        }))
    }

    /// Zero-mutation lock-aware keep-awake heartbeat (`KEYCODE_UNKNOWN` only when unlocked)
    /// for Wi-Fi / battery-powered sessions.
    pub async fn keep_awake_heartbeat(&self, serial: Option<&str>) -> CoreResult<Value> {
        self.estop.check_fast()?;
        self.enforce_control_enabled_and_not_paused("keep_awake_heartbeat")?;
        self.identify_device(serial).await;
        self.assert_device_not_quarantined(serial)?;
        self.taint.assert_clean()?;
        if self.effective_has_active_lease()? {
            let keys: Vec<String> = self
                .last_seen_session_epochs
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .keys()
                .cloned()
                .collect();
            let admitted = keys
                .iter()
                .any(|k| self.effective_check_admitted(Some(k)).is_ok());
            if !admitted {
                self.effective_check_admitted(None)?;
            }
        }
        let sent = self
            .backend
            .send_keep_awake_heartbeat(self.eff_serial(serial))
            .await?;
        Ok(json!({
            "ok": true,
            "outcome": Outcome::Done.as_str(),
            "heartbeat_sent": sent,
        }))
    }

    pub async fn control_lock_op(
        &self,
        operation: &str,
        session_key: Option<&str>,
        owner: Option<&str>,
        reason: Option<&str>,
        ttl: Option<u64>,
        end_keep_awake: bool,
    ) -> CoreResult<ControlLockResponse> {
        let op = operation.trim().to_ascii_lowercase();
        let is_mutating = matches!(op.as_str(), "acquire" | "preempt" | "renew")
            || (op == "release" && end_keep_awake);
        if is_mutating {
            self.estop.check_fast()?;
            self.enforce_control_enabled_and_not_paused(&format!("control_lock:{op}"))?;
        }
        let ilux_rt = self.ilux_runtime()?;
        if ilux_rt.mode() == crate::ilux_cutover::IluxCutoverMode::Primary {
            let mut resp = match op.as_str() {
                "status" | "" => {
                    let pub_lease = crate::ilux_cutover::primary_lease_status(
                        self.control_lock.directory(),
                        session_key,
                    )?;
                    let ep = pub_lease.as_ref().map(|l| l.epoch);
                    ControlLockResponse {
                        ok: true,
                        control_lock: pub_lease,
                        keep_awake_active: None,
                        control_epoch: ep,
                    }
                }
                "acquire" => {
                    let resolved_serial = match self.serial.as_deref() {
                        Some(s) if !s.trim().is_empty() => s.trim().to_string(),
                        _ => self.backend.resolve_serial(None).await?,
                    };
                    let persisted = crate::ilux_cutover::acquire_primary_adb_lease(
                        ilux_rt,
                        self.control_lock.directory(),
                        crate::ilux_cutover::PrimaryLeaseAcquireParams {
                            serial: &resolved_serial,
                            session_key,
                            owner,
                            reason,
                            ttl_secs: ttl,
                            request_id: None,
                        },
                    )?;
                    let ep = persisted.fencing_token;
                    ControlLockResponse {
                        ok: true,
                        control_lock: Some(ControlLock::public_lease_from_ms(
                            persisted.owner,
                            persisted.reason,
                            persisted.expires_at_ms,
                            true,
                            ep,
                        )),
                        keep_awake_active: Some(true),
                        control_epoch: Some(ep),
                    }
                }
                "release" => {
                    let released_ep = crate::ilux_cutover::release_primary_adb_lease(
                        ilux_rt,
                        self.control_lock.directory(),
                        session_key,
                        None,
                    )?;
                    ControlLockResponse {
                        ok: true,
                        control_lock: None,
                        keep_awake_active: None,
                        control_epoch: Some(released_ep),
                    }
                }
                "renew" | "preempt" => {
                    return Err(CoreError::coded(
                        "UNSUPPORTED_IN_PRIMARY",
                        format!(
                            "control_lock '{op}' is not supported under ILUX_CORE_MODE=primary; release and re-acquire with a fresh fencing token."
                        ),
                    ));
                }
                _ => {
                    return Err(CoreError::coded(
                        "INVALID_PARAMS",
                        "Expected acquire, release, wait or status.",
                    ));
                }
            };
            if op == "acquire" && resp.ok {
                if let Some(ep) = resp.control_epoch {
                    self.record_observed_epoch(session_key, ep);
                }
                if let Ok(serial) = self.backend.resolve_serial(self.serial.as_deref()).await {
                    let orig_stay = self
                        .backend
                        .get_setting("global", "stay_on_while_plugged_in", Some(&serial))
                        .await
                        .ok()
                        .flatten();
                    let orig_to = self
                        .backend
                        .get_setting("system", "screen_off_timeout", Some(&serial))
                        .await
                        .ok()
                        .flatten();
                    self.keep_awake
                        .record_snapshot(&serial, orig_stay.clone(), orig_to.clone());
                    let _ = self
                        .settings_journal
                        .record_keep_awake(&serial, orig_stay, orig_to);
                    let _ = self
                        .backend
                        .put_setting_verified(
                            "global",
                            "stay_on_while_plugged_in",
                            "7",
                            Some(&serial),
                        )
                        .await;
                }
                resp.keep_awake_active = Some(self.keep_awake.is_active());
            } else if op == "release" && resp.ok {
                self.clear_observed_epoch(session_key, resp.control_epoch);
                if end_keep_awake {
                    self.restore_keep_awake().await;
                    resp.keep_awake_active = Some(false);
                }
            }
            return Ok(resp);
        }
        let mut resp = match op.as_str() {
            "renew" => self.control_lock.renew(session_key, ttl)?,
            "preempt" => self.control_lock.preempt(session_key, owner, reason, ttl)?,
            _ => self
                .control_lock
                .change(operation, session_key, owner, reason, ttl)?,
        };
        if matches!(op.as_str(), "acquire" | "preempt" | "renew") && resp.ok {
            if let Some(ep) = resp.control_epoch {
                self.record_observed_epoch(session_key, ep);
            }
        } else if op == "release" && resp.ok {
            self.clear_observed_epoch(session_key, resp.control_epoch);
        }
        if matches!(op.as_str(), "acquire" | "preempt") && resp.ok {
            if let Ok(serial) = self.backend.resolve_serial(self.serial.as_deref()).await {
                let orig_stay = self
                    .backend
                    .get_setting("global", "stay_on_while_plugged_in", Some(&serial))
                    .await
                    .ok()
                    .flatten();
                let orig_to = self
                    .backend
                    .get_setting("system", "screen_off_timeout", Some(&serial))
                    .await
                    .ok()
                    .flatten();
                self.keep_awake
                    .record_snapshot(&serial, orig_stay.clone(), orig_to.clone());
                let _ = self
                    .settings_journal
                    .record_keep_awake(&serial, orig_stay, orig_to);
                // 7 = AC(1) | USB(2) | Wireless(4)
                let _ = self
                    .backend
                    .put_setting_verified("global", "stay_on_while_plugged_in", "7", Some(&serial))
                    .await;
            }
            resp.keep_awake_active = Some(self.keep_awake.is_active());
        } else if op == "release" && end_keep_awake {
            self.restore_keep_awake().await;
            resp.keep_awake_active = Some(false);
        }
        Ok(resp)
    }

    pub async fn wait_control_lock(
        &self,
        opts: &WaitLockOptions,
    ) -> CoreResult<ControlLockWaitResponse> {
        if opts.auto_acquire {
            self.enforce_control_enabled_and_not_paused("control_lock:wait")?;
        }
        if self.is_ilux_primary()? {
            let timeout_s = opts
                .timeout
                .unwrap_or(crate::control_lock::DEFAULT_WAIT_TIMEOUT);
            if !timeout_s.is_finite()
                || timeout_s <= 0.0
                || timeout_s > crate::control_lock::MAX_WAIT_TIMEOUT
            {
                return Err(CoreError::coded(
                    "INVALID_PARAMS",
                    format!(
                        "timeout must be in (0, {}], got {timeout_s}",
                        crate::control_lock::MAX_WAIT_TIMEOUT
                    ),
                ));
            }
            let interval_s = opts
                .interval
                .unwrap_or(crate::control_lock::DEFAULT_WAIT_INTERVAL);
            if !interval_s.is_finite() || !(0.05..=60.0).contains(&interval_s) {
                return Err(CoreError::coded(
                    "INVALID_PARAMS",
                    format!("interval must be in [0.05, 60.0], got {interval_s}"),
                ));
            }
            let start = Instant::now();
            let mut saw_other_lock = false;
            let mut previous_lock = None;
            loop {
                let lease = crate::ilux_cutover::primary_lease_status(
                    self.control_lock.directory(),
                    opts.session_key.as_deref(),
                )?;
                let elapsed = start.elapsed().as_secs_f64();
                if let Some(existing) = lease {
                    if existing.mine {
                        let ep = existing.epoch;
                        self.record_observed_epoch(opts.session_key.as_deref(), ep);
                        return Ok(ControlLockWaitResponse {
                            ok: true,
                            waited_s: (elapsed * 1000.0).round() / 1000.0,
                            timed_out: false,
                            acquired: false,
                            already_mine: Some(true),
                            release_reason: Some("already_mine".into()),
                            previous_lock,
                            control_lock: Some(existing),
                            control_epoch: Some(ep),
                            keep_awake_active: None,
                            error: None,
                            message: None,
                        });
                    }
                    saw_other_lock = true;
                    previous_lock = Some(existing);
                } else {
                    let release_reason = if !saw_other_lock {
                        "already_free"
                    } else {
                        "released"
                    };
                    if opts.auto_acquire {
                        match self
                            .control_lock_op(
                                "acquire",
                                opts.session_key.as_deref(),
                                opts.owner.as_deref(),
                                opts.reason.as_deref(),
                                opts.ttl,
                                false,
                            )
                            .await
                        {
                            Ok(res) => {
                                return Ok(ControlLockWaitResponse {
                                    ok: true,
                                    waited_s: (elapsed * 1000.0).round() / 1000.0,
                                    timed_out: false,
                                    acquired: true,
                                    already_mine: Some(false),
                                    release_reason: Some(release_reason.into()),
                                    previous_lock,
                                    control_lock: res.control_lock,
                                    control_epoch: res.control_epoch,
                                    keep_awake_active: res.keep_awake_active,
                                    error: None,
                                    message: None,
                                });
                            }
                            Err(err) if matches!(err.code(), "CONTROL_LOCKED" | "CONTROL_BUSY") => {
                                saw_other_lock = true;
                            }
                            Err(err) => return Err(err),
                        }
                    } else {
                        return Ok(ControlLockWaitResponse {
                            ok: true,
                            waited_s: (elapsed * 1000.0).round() / 1000.0,
                            timed_out: false,
                            acquired: false,
                            already_mine: Some(false),
                            release_reason: Some(release_reason.into()),
                            previous_lock,
                            control_lock: None,
                            control_epoch: Some(0),
                            keep_awake_active: None,
                            error: None,
                            message: None,
                        });
                    }
                }
                let remaining = timeout_s - start.elapsed().as_secs_f64();
                if remaining <= 0.0 {
                    let cur_lock = crate::ilux_cutover::primary_lease_status(
                        self.control_lock.directory(),
                        opts.session_key.as_deref(),
                    )?;
                    let cur_ep = cur_lock.as_ref().map(|l| l.epoch).unwrap_or(0);
                    return Ok(ControlLockWaitResponse {
                        ok: false,
                        waited_s: (start.elapsed().as_secs_f64() * 1000.0).round() / 1000.0,
                        timed_out: true,
                        acquired: false,
                        already_mine: None,
                        release_reason: None,
                        previous_lock,
                        control_lock: cur_lock,
                        control_epoch: Some(cur_ep),
                        keep_awake_active: None,
                        error: Some("LOCK_WAIT_TIMEOUT".into()),
                        message: Some(format!(
                            "Timed out after {timeout_s:.1}s waiting for ilux primary control lock."
                        )),
                    });
                }
                let wait_s = interval_s.min(remaining).max(0.01);
                tokio::time::sleep(Duration::from_secs_f64(wait_s)).await;
            }
        }
        let resp = self.control_lock.wait(opts).await?;
        if resp.acquired
            && let Some(ep) = resp.control_epoch
        {
            self.record_observed_epoch(opts.session_key.as_deref(), ep);
        }
        Ok(resp)
    }

    pub(super) async fn restore_keep_awake(&self) {
        for (serial, orig_stay, orig_to) in self.keep_awake.take_all() {
            let stay_res = if let Some(v) = orig_stay {
                self.backend
                    .put_setting_verified("global", "stay_on_while_plugged_in", &v, Some(&serial))
                    .await
                    .map(|_| ())
            } else {
                self.backend
                    .delete_setting("global", "stay_on_while_plugged_in", Some(&serial))
                    .await
            };
            if stay_res.is_ok() {
                let _ = self
                    .settings_journal
                    .clear_stay_on_while_plugged_in(&serial);
            }
            if let Some(v) = orig_to {
                if self
                    .backend
                    .put_setting_verified("system", "screen_off_timeout", &v, Some(&serial))
                    .await
                    .is_ok()
                {
                    let _ = self.settings_journal.clear_screen_off_timeout(&serial);
                }
            } else {
                let _ = self.settings_journal.clear_screen_off_timeout(&serial);
            }
        }
    }

    /// Recover any orphaned device settings left behind by a prior crashed/SIGKILLed process
    /// using the crash-safe `0600` `state_journal.json`.
    ///
    /// Reads `pending()` without wiping the journal upfront and clears each setting entry
    /// individually ONLY after its restore succeeds, so offline devices retain dirty settings
    /// until recovery succeeds.
    pub async fn recover_orphaned_settings(&self) -> Value {
        let mut recovered_devices: Vec<String> = Vec::new();
        for (serial, snap) in self.settings_journal.pending() {
            let mut any_restored = false;
            if let Some(orig_stay) = snap.stay_on_while_plugged_in {
                let res = if let Some(v) = orig_stay {
                    self.backend
                        .put_setting_verified(
                            "global",
                            "stay_on_while_plugged_in",
                            &v,
                            Some(&serial),
                        )
                        .await
                        .map(|_| ())
                } else {
                    self.backend
                        .delete_setting("global", "stay_on_while_plugged_in", Some(&serial))
                        .await
                };
                if res.is_ok() {
                    let _ = self
                        .settings_journal
                        .clear_stay_on_while_plugged_in(&serial);
                    any_restored = true;
                }
            }
            if let Some(orig_timeout) = snap.screen_off_timeout {
                let res = if let Some(v) = orig_timeout {
                    self.backend
                        .put_setting_verified("system", "screen_off_timeout", &v, Some(&serial))
                        .await
                        .map(|_| ())
                } else {
                    self.backend
                        .delete_setting("system", "screen_off_timeout", Some(&serial))
                        .await
                };
                if res.is_ok() {
                    let _ = self.settings_journal.clear_screen_off_timeout(&serial);
                    any_restored = true;
                }
            }
            if let Some(ref zen) = snap.zen_mode
                && self
                    .backend
                    .set_dnd(zen_mode_to_dnd_name(zen), Some(&serial))
                    .await
                    .is_ok()
            {
                let _ = self.settings_journal.clear_zen_mode(&serial);
                any_restored = true;
            }
            if let Some(orig_accel) = snap.accelerometer_rotation {
                let res = if let Some(v) = orig_accel {
                    self.backend
                        .put_setting_verified("system", "accelerometer_rotation", &v, Some(&serial))
                        .await
                        .map(|_| ())
                } else {
                    self.backend
                        .delete_setting("system", "accelerometer_rotation", Some(&serial))
                        .await
                };
                if res.is_ok() {
                    let _ = self.settings_journal.clear_accelerometer_rotation(&serial);
                    any_restored = true;
                }
            }
            if let Some(orig_rot) = snap.user_rotation {
                let res = if let Some(v) = orig_rot {
                    self.backend
                        .put_setting_verified("system", "user_rotation", &v, Some(&serial))
                        .await
                        .map(|_| ())
                } else {
                    self.backend
                        .delete_setting("system", "user_rotation", Some(&serial))
                        .await
                };
                if res.is_ok() {
                    let _ = self.settings_journal.clear_user_rotation(&serial);
                    any_restored = true;
                }
            }
            if let Some(ref orig_ime) = snap.default_input_method
                && self
                    .backend
                    .put_setting_verified("secure", "default_input_method", orig_ime, Some(&serial))
                    .await
                    .is_ok()
            {
                let _ = self.settings_journal.clear_default_input_method(&serial);
                any_restored = true;
            }
            if let Some(orig_hu) = snap.heads_up_notifications_enabled {
                let res = if let Some(v) = orig_hu {
                    self.backend
                        .put_setting_verified(
                            "global",
                            "heads_up_notifications_enabled",
                            &v,
                            Some(&serial),
                        )
                        .await
                        .map(|_| ())
                } else {
                    self.backend
                        .delete_setting("global", "heads_up_notifications_enabled", Some(&serial))
                        .await
                };
                if res.is_ok() {
                    let _ = self.settings_journal.clear_heads_up_notifications(&serial);
                    any_restored = true;
                }
            }
            if let Some(ref disp_ids) = snap.display_power_off {
                for &did in disp_ids {
                    if self
                        .backend
                        .set_display_power(true, Some(did), Some(&serial))
                        .await
                        .is_ok()
                    {
                        let _ = self
                            .settings_journal
                            .clear_display_power(&serial, Some(did));
                        any_restored = true;
                    }
                }
            }
            if any_restored {
                recovered_devices.push(serial);
            }
        }
        let pending_remaining = self.settings_journal.pending().len();
        json!({
            "ok": true,
            "recovered_devices": recovered_devices,
            "pending_remaining": pending_remaining,
        })
    }

    /// Manage headless non-secure `VirtualDisplay` sessions (create/capture/handoff/destroy/list).
    /// Mutations (`create`/`handoff`/`destroy`) require `--allow-control`; `capture`/`list` are read-only.
    pub async fn vdisplay(
        &self,
        action: &str,
        display_id: Option<u32>,
        width: u32,
        height: u32,
        dpi: u32,
        serial: Option<&str>,
    ) -> CoreResult<Value> {
        self.vdisplay_with_options(action, display_id, width, height, dpi, serial, None, None)
            .await
    }

    /// `vdisplay` with optional `session_key` and `control_epoch` fencing + taint/journal tracking.
    #[allow(clippy::too_many_arguments)]
    pub async fn vdisplay_with_options(
        &self,
        action: &str,
        display_id: Option<u32>,
        width: u32,
        height: u32,
        dpi: u32,
        serial: Option<&str>,
        session_key: Option<&str>,
        control_epoch: Option<u64>,
    ) -> CoreResult<Value> {
        let act = action.trim().to_ascii_lowercase();
        let is_read_only = matches!(act.as_str(), "capture" | "list");
        let target_opt = self.eff_serial(serial);
        if is_read_only {
            if act == "capture" {
                let sec = self
                    .backend
                    .get_flag_secure_state(target_opt)
                    .await
                    .unwrap_or_default();
                if sec.flag_secure || sec.capture_blocked {
                    self.policy.record_policy_refusal();
                    return Err(CoreError::policy(
                        "FLAG_SECURE_BLOCKED",
                        "vdisplay capture refused while FLAG_SECURE is active.",
                    ));
                }
                if !self.policy.blocked_prefixes.is_empty() {
                    let mut fg_pkgs: Vec<String> = self
                        .backend
                        .get_foreground_state(target_opt)
                        .await
                        .map(|fg| fg.visible_packages)
                        .unwrap_or_default();
                    if let Ok((ax, _)) = self
                        .backend
                        .dump_ax_tree(
                            target_opt,
                            false,
                            false,
                            display_id,
                            Some(Duration::from_secs(4)),
                        )
                        .await
                    {
                        let (sw, sh) = self
                            .backend
                            .get_geometry(target_opt, display_id)
                            .await
                            .map(|g| (g.width, g.height))
                            .unwrap_or((1080, 2400));
                        for (pkg, _) in
                            sensitive_packages_by_area(&self.policy, &ax.nodes, sw, sh, 0.15)
                        {
                            if !fg_pkgs.iter().any(|p| p.eq_ignore_ascii_case(&pkg)) {
                                fg_pkgs.push(pkg);
                            }
                        }
                    }
                    if let Some(sens) = fg_pkgs.iter().find(|p| self.policy.is_sensitive_package(p))
                    {
                        self.policy.record_policy_refusal();
                        return Err(CoreError::policy_with_details(
                            "BLOCKED_SENSITIVE_APP",
                            format!(
                                "vdisplay capture refused while sensitive package '{sens}' is visible."
                            ),
                            json!({ "package": sens }),
                        ));
                    }
                }
            }
            let mut res = self
                .backend
                .vdisplay_op(&act, display_id, width, height, dpi, target_opt)
                .await?;
            if let Some(obj) = res.as_object_mut() {
                obj.entry("ok").or_insert(Value::Bool(true));
                obj.entry("outcome")
                    .or_insert(Value::String(Outcome::Done.as_str().into()));
                obj.entry("action").or_insert(Value::String(act));
            }
            return Ok(res);
        }

        let started = Instant::now();
        let mut dispatch = None;
        let res = async {
            self.identify_device(serial).await;
            dispatch = self.preflight_mutation_for_serial(serial, control_epoch, session_key).await?;
            self.effective_check_admitted(session_key)?;
            self.enforce_control_enabled_and_not_paused("vdisplay")?;
            let mut fg_pkgs = self
                .backend
                .get_foreground_state(target_opt)
                .await
                .map(|fg| fg.visible_packages)
                .unwrap_or_default();
            if let Ok((ax, _)) = self
                .backend
                .dump_ax_tree(target_opt, false, false, None, Some(Duration::from_secs(4)))
                .await
            {
                let (sw, sh) = self
                    .backend
                    .get_geometry(target_opt, None)
                    .await
                    .map(|g| (g.width, g.height))
                    .unwrap_or((1080, 2400));
                for (pkg, _) in sensitive_packages_by_area(&self.policy, &ax.nodes, sw, sh, 0.15) {
                    if !fg_pkgs.iter().any(|p| p.eq_ignore_ascii_case(&pkg)) {
                        fg_pkgs.push(pkg);
                    }
                }
            }
            self.policy
                .check_action("vdisplay", None, &fg_pkgs, Some(&act), None, false)?;
            let mut out = self
                .backend
                .vdisplay_op(&act, display_id, width, height, dpi, target_opt)
                .await?;
            if let Some(obj) = out.as_object_mut() {
                obj.entry("ok").or_insert(Value::Bool(true));
                obj.entry("outcome")
                    .or_insert(Value::String(Outcome::Done.as_str().into()));
                obj.entry("action").or_insert(Value::String(act.clone()));
            }
            Ok(out)
        }
        .await;
        self.finish_mutation_for_serial(
            "vdisplay",
            Some(act),
            None,
            serial,
            control_epoch,
            started,
            &res,
        );
        self.taint.end_dispatch(dispatch);
        res
    }

    pub async fn dnd(
        &self,
        action: &str,
        serial: Option<&str>,
        session_key: Option<&str>,
    ) -> CoreResult<Value> {
        self.dnd_with_epoch(action, serial, session_key, None).await
    }

    /// Toggle or query Do Not Disturb with optional `control_epoch` fencing and preflight checks.
    pub async fn dnd_with_epoch(
        &self,
        action: &str,
        serial: Option<&str>,
        session_key: Option<&str>,
        control_epoch: Option<u64>,
    ) -> CoreResult<Value> {
        let cleaned = action.trim().to_ascii_lowercase();
        let target_opt = self.eff_serial(serial);
        if cleaned == "status" || cleaned.is_empty() {
            let mut st = self.backend.get_dnd(target_opt).await?;
            st["ok"] = Value::Bool(true);
            st["outcome"] = Value::String(Outcome::Done.as_str().into());
            st["action"] = Value::String("status".into());
            return Ok(st);
        }

        self.act(&AndroidAction {
            action: "dnd".into(),
            serial: target_opt.map(ToString::to_string),
            direction: Some(cleaned),
            session_key: session_key.map(ToString::to_string),
            control_epoch,
            ..Default::default()
        })
        .await
    }

    /// Control physical display power (`power_on = true | false`) with optional `control_epoch`.
    pub async fn display_power(
        &self,
        power_on: bool,
        display_id: Option<u32>,
        serial: Option<&str>,
        session_key: Option<&str>,
        control_epoch: Option<u64>,
    ) -> CoreResult<Value> {
        self.act(&AndroidAction {
            action: "display_power".into(),
            serial: serial.map(ToString::to_string),
            display_id,
            power_on: Some(power_on),
            session_key: session_key.map(ToString::to_string),
            control_epoch,
            ..Default::default()
        })
        .await
    }

    /// Push a local file onto the device with optional `control_epoch` fencing.
    pub async fn push_file(
        &self,
        local_path: &Path,
        remote_path: &str,
        confirm_risky: bool,
        serial: Option<&str>,
        session_key: Option<&str>,
        control_epoch: Option<u64>,
    ) -> CoreResult<Value> {
        self.act(&AndroidAction {
            action: "push_file".into(),
            serial: serial.map(ToString::to_string),
            local_path: Some(local_path.display().to_string()),
            remote_path: Some(remote_path.to_string()),
            confirm_risky,
            session_key: session_key.map(ToString::to_string),
            control_epoch,
            ..Default::default()
        })
        .await
    }

    pub async fn logcat(
        &self,
        action: &str,
        serial: Option<&str>,
        filter: &LogcatFilter,
        output_path: Option<&str>,
        restrict_output: bool,
    ) -> CoreResult<Value> {
        let act = action.trim().to_ascii_lowercase();
        match act.as_str() {
            "start" => {
                self.identify_device(serial).await;
                let dispatch = self.preflight_mutation_for_serial(serial, None, None).await?;
                // A host-side capture: nothing on the device is left unknown.
                self.taint.end_dispatch(dispatch);
                self.enforce_control_enabled_and_not_paused("logcat_start")?;
                self.effective_check_admitted(None)?;
                let target = self.backend.resolve_serial(self.eff_serial(serial)).await?;
                let out_path = match output_path {
                    Some(raw) => Some(if restrict_output {
                        validate_mcp_output_path(raw, &self.runtime_dir, ".jsonl")?
                    } else {
                        PathBuf::from(raw)
                    }),
                    None => None,
                };
                Ok(self
                    .logcat
                    .start(self.backend.adb_client(), &target, 5000, out_path)
                    .await?)
            }
            "read" => {
                let mut out = self.logcat.read(filter)?;
                let messages = out
                    .get_mut("entries")
                    .and_then(Value::as_array_mut)
                    .into_iter()
                    .flatten()
                    .filter_map(|entry| match entry.get_mut("message") {
                        Some(Value::String(message)) => Some(message),
                        _ => None,
                    })
                    .collect();
                // Which lines a pattern matches would say what a withheld line holds.
                if self.backend.withhold_secrets(messages)? && filter.grep.is_some() {
                    return Err(CoreError::policy(
                        "SECRET_ON_SCREEN",
                        "Logcat `grep` is refused while a filled secret is known; filter by tag, level or pid.",
                    ));
                }
                if crate::privacy::privacy_mode_env_enabled() {
                    if let Some(entries) = out.get_mut("entries").and_then(Value::as_array_mut) {
                        for entry in entries {
                            if let Some(obj) = entry.as_object_mut() {
                                for field in ["message", "tag"] {
                                    if let Some(text) = obj.get(field).and_then(Value::as_str) {
                                        let (scrubbed, changed) = crate::privacy::redact_text(
                                            text,
                                            false,
                                            crate::privacy::RedactionMode::Irreversible,
                                            None,
                                        );
                                        if changed {
                                            obj.insert(field.to_string(), Value::String(scrubbed));
                                        }
                                    }
                                }
                            }
                        }
                    }
                    if let Some(obj) = out.as_object_mut() {
                        obj.insert("privacy_redacted".into(), Value::Bool(true));
                    }
                }
                Ok(out)
            }
            "stop" => Ok(self.logcat.stop().await),
            "status" | "" => Ok(self.logcat.status()),
            other => Err(CoreError::coded(
                "INVALID_PARAMS",
                format!("Unsupported logcat action '{other}' (expected start|read|stop|status)."),
            )),
        }
    }

    pub async fn record(
        &self,
        action: &str,
        serial: Option<&str>,
        output_path: Option<&str>,
        max_seconds: f64,
        restrict_output: bool,
    ) -> CoreResult<Value> {
        self.record_with_options(
            action,
            serial,
            output_path,
            max_seconds,
            restrict_output,
            None,
            None,
        )
        .await
    }

    /// `record` with optional `session_key` and `control_epoch` fencing + taint/journal tracking.
    #[allow(clippy::too_many_arguments)]
    pub async fn record_with_options(
        &self,
        action: &str,
        serial: Option<&str>,
        output_path: Option<&str>,
        max_seconds: f64,
        restrict_output: bool,
        session_key: Option<&str>,
        control_epoch: Option<u64>,
    ) -> CoreResult<Value> {
        let act = action.trim().to_ascii_lowercase();
        match act.as_str() {
            "start" => {
                let started = Instant::now();
                let mut dispatch = None;
                let res = async {
                    self.identify_device(serial).await;
                    dispatch = self.preflight_mutation_for_serial(serial, control_epoch, session_key).await?;
                    self.effective_check_admitted(session_key)?;
                    // P0-CO-03: `record start` enforces allow_control, !is_paused(), and non-bypassable
                    // live foreground + overlay sensitive-app gating (`stop`/`status` remain read-only).
                    let eff_ser = self.eff_serial(serial);
                    let mut fg_pkgs = match self.backend.get_foreground_state(eff_ser).await {
                        Ok(fg) => fg.visible_packages,
                        Err(_) => Vec::new(),
                    };
                    if let Ok((ax, _)) = self
                        .backend
                        .dump_ax_tree(eff_ser, false, false, None, Some(Duration::from_secs(4)))
                        .await
                    {
                        let (sw, sh) = self
                            .backend
                            .get_geometry(eff_ser, None)
                            .await
                            .map(|g| (g.width, g.height))
                            .unwrap_or((1080, 2400));
                        for (pkg, _) in
                            sensitive_packages_by_area(&self.policy, &ax.nodes, sw, sh, 0.15)
                        {
                            if !fg_pkgs.iter().any(|p| p.eq_ignore_ascii_case(&pkg)) {
                                fg_pkgs.push(pkg);
                            }
                        }
                    }
                    if let Err(err) =
                        self.policy
                            .check_action("record_start", None, &fg_pkgs, None, None, false)
                    {
                        self.policy.record_policy_refusal();
                        self.policy.record_audit(
                            "record_start",
                            &json!({ "action": "start", "max_seconds": max_seconds }),
                            Outcome::NotSent.as_str(),
                            false,
                            Some(err.code()),
                        );
                        return Err(err);
                    }
                    if let Some(sens) = fg_pkgs.iter().find(|p| self.policy.is_sensitive_package(p))
                    {
                        self.policy.record_policy_refusal();
                        let err = CoreError::policy_with_details(
                            "BLOCKED_SENSITIVE_APP",
                            format!(
                                "Screen recording refused while sensitive package '{sens}' is visible."
                            ),
                            json!({ "package": sens }),
                        );
                        self.policy.record_audit(
                            "record_start",
                            &json!({ "action": "start", "max_seconds": max_seconds }),
                            Outcome::NotSent.as_str(),
                            false,
                            Some(err.code()),
                        );
                        return Err(err);
                    }
                    let target = self.backend.resolve_serial(eff_ser).await?;
                    let out_path = match output_path {
                        Some(raw) => Some(if restrict_output {
                            validate_mcp_output_path(raw, &self.runtime_dir, ".mp4")?
                        } else {
                            PathBuf::from(raw)
                        }),
                        None => None,
                    };
                    let rec_res = self
                        .recorder
                        .start(self.backend.adb_client(), &target, out_path, max_seconds)
                        .await?;
                    self.policy.record_audit(
                        "record_start",
                        &json!({ "action": "start", "max_seconds": max_seconds }),
                        Outcome::Done.as_str(),
                        true,
                        None,
                    );
                    Ok(rec_res)
                }
                .await;
                self.finish_mutation_for_serial(
                    "record_start",
                    output_path.map(ToString::to_string),
                    None,
                    serial,
                    control_epoch,
                    started,
                    &res,
                );
                self.taint.end_dispatch(dispatch);
                res
            }
            "stop" => Ok(self.recorder.stop(false).await?),
            "status" | "" => Ok(self.recorder.status().await),
            other => Err(CoreError::coded(
                "INVALID_PARAMS",
                format!("Unsupported record action '{other}' (expected start|stop|status)."),
            )),
        }
    }

    pub async fn pair_wifi(&self, host_port: &str, pairing_code: &str) -> CoreResult<Value> {
        self.pair_wifi_with_options(host_port, pairing_code, None, None)
            .await
    }

    /// Pair ADB over Wi-Fi with `preflight_mutation`, `control_lock`, and `finish_mutation` fencing.
    pub async fn pair_wifi_with_options(
        &self,
        host_port: &str,
        pairing_code: &str,
        session_key: Option<&str>,
        control_epoch: Option<u64>,
    ) -> CoreResult<Value> {
        let started = Instant::now();
        let mut dispatch = None;
        let res = async {
            dispatch = self.preflight_mutation(control_epoch, session_key).await?;
            self.enforce_control_enabled_and_not_paused("pair_wifi")?;
            self.effective_check_admitted(session_key)?;
            if self.is_mock() {
                return Ok(json!({
                    "ok": true,
                    "outcome": "done",
                    "paired": true,
                    "host_port": host_port,
                    "mock": true,
                }));
            }
            let adb = self
                .backend
                .adb_client()
                .ok_or_else(|| CoreError::coded("ADB_NOT_FOUND", "ADB client unavailable."))?;
            let msg = adb.pair_wifi(host_port, pairing_code).await?;
            Ok(json!({
                "ok": true,
                "outcome": "done",
                "paired": true,
                "host_port": host_port,
                "message": msg,
            }))
        }
        .await;
        self.finish_mutation(
            "pair_wifi",
            Some(host_port.to_string()),
            None,
            control_epoch,
            started,
            &res,
        );
        self.taint.end_dispatch(dispatch);
        res
    }

    pub async fn connect_op(&self, action: &str, target: Option<&str>) -> CoreResult<Value> {
        self.connect_op_with_options(action, target, None, None)
            .await
    }

    /// ADB Wi-Fi / transport management with `preflight_mutation`, `control_lock`, and
    /// `finish_mutation` fencing on all mutating sub-actions (`connect`, `connect-mdns`,
    /// `disconnect`, `remove`, `enable-tcpip`, `switch-usb`, `pair`).
    pub async fn connect_op_with_options(
        &self,
        action: &str,
        target: Option<&str>,
        session_key: Option<&str>,
        control_epoch: Option<u64>,
    ) -> CoreResult<Value> {
        let op = action.trim().to_ascii_lowercase();
        let saved_path = ensure_private_dir(&self.runtime_dir)?.join("wifi_devices.json");
        let legacy_addrs = |recs: &[WifiDeviceRecord]| -> Vec<String> {
            recs.iter().map(|r| r.address.clone()).collect()
        };

        if matches!(op.as_str(), "list" | "") {
            let records: Vec<WifiDeviceRecord> = load_wifi_device_records(&saved_path);
            return Ok(json!({
                "ok": true,
                "outcome": "done",
                "devices": legacy_addrs(&records),
                "records": records,
            }));
        }

        let is_mutating = matches!(
            op.as_str(),
            "remove"
                | "connect"
                | "connect-mdns"
                | "connect_mdns"
                | "enable-tcpip"
                | "enable_tcpip"
                | "switch-usb"
                | "switch_usb"
                | "disconnect"
                | "pair"
        );
        if !is_mutating {
            return Err(CoreError::coded(
                "INVALID_PARAMS",
                format!(
                    "Unsupported connect action '{op}' (expected connect|disconnect|list|remove|connect-mdns|enable-tcpip|switch-usb)."
                ),
            ));
        }

        let started = Instant::now();
        let mut dispatch = None;
        let res = async {
            dispatch = self.preflight_mutation(control_epoch, session_key).await?;
            self.enforce_control_enabled_and_not_paused(&format!("connect:{op}"))?;
            self.effective_check_admitted(session_key)?;

            let mut records: Vec<WifiDeviceRecord> = load_wifi_device_records(&saved_path);
            let save_records = |recs: &[WifiDeviceRecord]| -> CoreResult<()> {
                write_private_bytes(&saved_path, serde_json::to_string_pretty(recs)?.as_bytes())
            };

            match op.as_str() {
                "pair" => Err(CoreError::coded(
                    "INVALID_PARAMS",
                    "connect action 'pair' requires a pairing_code via pair_wifi / connect(action=\"pair\", pairing_code=...).",
                )),
                "remove" => {
                    let t = target.ok_or_else(|| {
                        CoreError::coded("INVALID_PARAMS", "remove requires target")
                    })?;
                    records.retain(|x| x.address != t && x.physical_serial.as_deref() != Some(t));
                    save_records(&records)?;
                    Ok(json!({
                        "ok": true,
                        "outcome": "done",
                        "removed": t,
                        "devices": legacy_addrs(&records),
                        "records": records,
                    }))
                }
                "connect" => {
                    let t = target.ok_or_else(|| {
                        CoreError::coded("INVALID_PARAMS", "connect requires ip:port")
                    })?;
                    let mut connected_addr = t.to_string();
                    let mut phys_serial: Option<String> = None;
                    let mut live_boot_count: Option<u64> = None;
                    let mut evicted_stale_count = 0usize;
                    let want_host = t.rsplit_once(':').map(|(h, _)| h).unwrap_or(t);
                    if !self.is_mock() {
                        let adb = self.backend.adb_client().ok_or_else(|| {
                            CoreError::coded("ADB_NOT_FOUND", "ADB client unavailable.")
                        })?;
                        if let Err(first_err) = adb.connect_wifi(t).await {
                            // mDNS port-rotation fallback: if host matches a live `_adb-tls-connect`
                            // service on a rotated port, try reconnecting to the fresh port!
                            let mut reconnected = false;
                            if let Ok(services) = self.backend.list_mdns_services().await {
                                for svc in services {
                                    if svc.service_type.contains("_adb-tls-connect")
                                        && (svc.endpoint.starts_with(&format!("{want_host}:"))
                                            || svc.instance.contains(want_host))
                                        && adb.connect_wifi(&svc.endpoint).await.is_ok()
                                    {
                                        connected_addr = svc.endpoint;
                                        reconnected = true;
                                        break;
                                    }
                                }
                            }
                            // Fallback when mDNS lags: probe `getprop service.adb.tls.port` via an
                            // already-online USB/TCP transport for that device.
                            if !reconnected
                                && let Ok(devs) = adb.devices().await
                            {
                                for dev in devs.into_iter().filter(|d| d.state == "device") {
                                    let tls_raw = adb
                                        .shell(
                                            &dev.serial,
                                            &["getprop", "service.adb.tls.port"],
                                            Duration::from_secs(3),
                                        )
                                        .await
                                        .unwrap_or_default();
                                    if let Some(tls_port) = parse_adb_tls_port(&tls_raw) {
                                        let cand = format!("{want_host}:{tls_port}");
                                        if adb.connect_wifi(&cand).await.is_ok() {
                                            connected_addr = cand;
                                            reconnected = true;
                                            break;
                                        }
                                    }
                                }
                            }
                            if !reconnected {
                                return Err(CoreError::Protocol(first_err));
                            }
                        }
                        if let Ok(sn) = adb
                            .shell(
                                &connected_addr,
                                &["getprop", "ro.serialno"],
                                Duration::from_secs(4),
                            )
                            .await
                        {
                            let trimmed = sn.trim();
                            if !trimmed.is_empty() {
                                phys_serial = Some(trimmed.to_string());
                            }
                        }
                        if let Ok(Some(bc_raw)) = adb
                            .get_setting(&connected_addr, "global", "boot_count")
                            .await
                        {
                            live_boot_count = bc_raw.trim().parse::<u64>().ok();
                        }
                    } else {
                        phys_serial = Some(crate::backend::MOCK_DEVICE_SERIAL.to_string());
                        live_boot_count = self
                            .backend
                            .get_setting("global", "boot_count", None)
                            .await
                            .ok()
                            .flatten()
                            .and_then(|s| s.trim().parse::<u64>().ok());
                    }
                    if let Some(bc) = live_boot_count {
                        evicted_stale_count = evict_stale_wifi_records_by_boot_count(
                            &mut records,
                            phys_serial.as_deref(),
                            Some(want_host),
                            bc,
                        );
                    }
                    let now = Utc::now().to_rfc3339();
                    if let Some(existing) = records.iter_mut().find(|r| {
                        r.address == connected_addr
                            || (phys_serial.is_some() && r.physical_serial == phys_serial)
                    }) {
                        existing.address = connected_addr.clone();
                        if phys_serial.is_some() {
                            existing.physical_serial = phys_serial.clone();
                        }
                        if live_boot_count.is_some() {
                            existing.boot_count = live_boot_count;
                        }
                        existing.last_connected = now;
                    } else {
                        records.push(WifiDeviceRecord {
                            address: connected_addr.clone(),
                            physical_serial: phys_serial.clone(),
                            boot_count: live_boot_count,
                            last_connected: now,
                        });
                    }
                    save_records(&records)?;
                    Ok(json!({
                        "ok": true,
                        "outcome": "done",
                        "connected": connected_addr,
                        "physical_serial": phys_serial,
                        "boot_count": live_boot_count,
                        "evicted_stale_records": evicted_stale_count,
                        "devices": legacy_addrs(&records),
                        "records": records,
                    }))
                }
                "connect-mdns" | "connect_mdns" => {
                    let services = self.backend.list_mdns_services().await?;
                    let tls_svc = services
                        .iter()
                        .find(|s| s.service_type.contains("_adb-tls-connect"))
                        .or_else(|| services.first());
                    let mut connected_endpoint: Option<String> =
                        tls_svc.map(|s| s.endpoint.clone());
                    let mut service_name =
                        tls_svc.map(|s| s.instance.clone()).unwrap_or_default();
                    let mut service_type = tls_svc
                        .map(|s| s.service_type.clone())
                        .unwrap_or_default();
                    if connected_endpoint.is_none()
                        && !self.is_mock()
                        && let Some(adb) = self.backend.adb_client()
                        && let Ok(devs) = adb.devices().await
                    {
                        for dev in devs.into_iter().filter(|d| d.state == "device") {
                            let tls_raw = adb
                                .shell(
                                    &dev.serial,
                                    &["getprop", "service.adb.tls.port"],
                                    Duration::from_secs(3),
                                )
                                .await
                                .unwrap_or_default();
                            if let Some(tls_port) = parse_adb_tls_port(&tls_raw) {
                                let route_out = adb
                                    .shell(&dev.serial, &["ip", "route"], Duration::from_secs(3))
                                    .await
                                    .unwrap_or_default();
                                let wlan_out = adb
                                    .shell(
                                        &dev.serial,
                                        &["ip", "-f", "inet", "addr", "show", "wlan0"],
                                        Duration::from_secs(3),
                                    )
                                    .await
                                    .unwrap_or_default();
                                if let Some(ip) =
                                    parse_wlan_ip(&route_out).or_else(|| parse_wlan_ip(&wlan_out))
                                {
                                    connected_endpoint = Some(format!("{ip}:{tls_port}"));
                                    service_name = "service.adb.tls.port".into();
                                    service_type = "prop_fallback".into();
                                    break;
                                }
                            }
                        }
                    }
                    let Some(endpoint) = connected_endpoint else {
                        return Err(CoreError::coded(
                            "MDNS_NOT_FOUND",
                            "No wireless ADB mDNS services discovered on the local network.",
                        ));
                    };
                    if !self.is_mock() {
                        let adb = self.backend.adb_client().ok_or_else(|| {
                            CoreError::coded("ADB_NOT_FOUND", "ADB client unavailable.")
                        })?;
                        adb.connect_wifi(&endpoint).await?;
                    }
                    let now = Utc::now().to_rfc3339();
                    if !records.iter().any(|r| r.address == endpoint) {
                        records.push(WifiDeviceRecord {
                            address: endpoint.clone(),
                            physical_serial: None,
                            boot_count: None,
                            last_connected: now,
                        });
                        save_records(&records)?;
                    }
                    Ok(json!({
                        "ok": true,
                        "outcome": "done",
                        "connected": endpoint,
                        "service_name": service_name,
                        "service_type": service_type,
                        "devices": legacy_addrs(&records),
                    }))
                }
                "enable-tcpip" | "enable_tcpip" => {
                    let ser = self
                        .backend
                        .resolve_serial(target.or(self.serial.as_deref()))
                        .await?;
                    if self.is_mock() {
                        return Ok(json!({
                            "ok": true,
                            "outcome": "done",
                            "serial": ser,
                            "port": 5555,
                            "wlan_ip": "192.168.1.50",
                            "address": "192.168.1.50:5555",
                            "mock": true,
                        }));
                    }
                    let adb = self.backend.adb_client().ok_or_else(|| {
                        CoreError::coded("ADB_NOT_FOUND", "ADB client unavailable.")
                    })?;
                    // Query WLAN IP BEFORE restarting adbd on tcpip:5555 so we never race adbd restart.
                    let route_out = adb
                        .shell(&ser, &["ip", "route"], Duration::from_secs(4))
                        .await
                        .unwrap_or_default();
                    let wlan_out = adb
                        .shell(
                            &ser,
                            &["ip", "-f", "inet", "addr", "show", "wlan0"],
                            Duration::from_secs(4),
                        )
                        .await
                        .unwrap_or_default();
                    let wlan_ip = parse_wlan_ip(&route_out).or_else(|| parse_wlan_ip(&wlan_out));
                    let stream = adb
                        .open_service_stream(&ser, "tcpip:5555", Duration::from_secs(6))
                        .await?;
                    drain_adb_service_reply(stream).await;
                    let address = wlan_ip.as_ref().map(|ip| format!("{ip}:5555"));
                    Ok(json!({
                        "ok": true,
                        "outcome": "done",
                        "serial": ser,
                        "port": 5555,
                        "wlan_ip": wlan_ip,
                        "address": address,
                    }))
                }
                "switch-usb" | "switch_usb" => {
                    let ser = self
                        .backend
                        .resolve_serial(target.or(self.serial.as_deref()))
                        .await?;
                    if !self.is_mock() {
                        let adb = self.backend.adb_client().ok_or_else(|| {
                            CoreError::coded("ADB_NOT_FOUND", "ADB client unavailable.")
                        })?;
                        let stream = adb
                            .open_service_stream(&ser, "usb:", Duration::from_secs(6))
                            .await?;
                        drain_adb_service_reply(stream).await;
                    }
                    Ok(json!({
                        "ok": true,
                        "outcome": "done",
                        "serial": ser,
                        "transport": "usb",
                    }))
                }
                "disconnect" => {
                    let t = target.ok_or_else(|| {
                        CoreError::coded("INVALID_PARAMS", "disconnect requires ip:port")
                    })?;
                    if !self.is_mock()
                        && let Some(adb) = self.backend.adb_client()
                    {
                        let _ = adb.disconnect_wifi(t).await;
                    }
                    Ok(json!({ "ok": true, "outcome": "done", "disconnected": t }))
                }
                _ => unreachable!(),
            }
        }
        .await;
        self.finish_mutation(
            &format!("connect:{op}"),
            target.map(ToString::to_string),
            None,
            control_epoch,
            started,
            &res,
        );
        self.taint.end_dispatch(dispatch);
        res
    }

    /// High-frequency 30B binary `InputFast` event dispatch (`localabstract:<sock>_input`),
    /// strictly gated by `allow_control`, `!is_paused()`, `preflight_mutation`, and live
    /// foreground sensitive-app checks. `confirm_risky` approves a press that needs approval.
    pub async fn send_input_fast(
        &self,
        events: &[InputFastEvent],
        serial: Option<&str>,
        session_key: Option<&str>,
        control_epoch: Option<u64>,
        confirm_risky: bool,
    ) -> CoreResult<Value> {
        let started = Instant::now();
        let target_opt = self.eff_serial(serial);
        self.identify_device(serial).await;
        let guard_serial = self.effective_quarantine_serial(serial);
        if !events.is_empty() && events.iter().all(InputFastEvent::is_release) {
            self.follow_fingers(&guard_serial, events);
            // Lifting fingers is not refused for a taint or a quarantine, so there is no preflight;
            // a lost release still owes a quarantine that has to outlive a failed save.
            let mut dispatch = None;
            if self.policy.allow_control {
                // A release goes out even when it cannot be written ahead.
                dispatch = self.taint.begin_dispatch().ok().flatten();
                let _ = self.owe_quarantine(&mut dispatch, "send_input_fast", serial);
            }
            let res = self.release_input_fast(events, target_opt).await;
            self.finish_mutation_for_serial(
                "send_input_fast",
                Some(format!("release:{}", events.len())),
                None,
                serial,
                control_epoch,
                started,
                &res,
            );
            self.end_dispatch(dispatch);
            return res;
        }
        let mut dispatch = None;
        let res = async {
            self.identify_device(serial).await;
            dispatch = self.preflight_mutation_for_serial(serial, control_epoch, session_key).await?;
            if let Some(dispatch) = &dispatch {
                let down = events.iter().find(|e| e.kind == INPUT_FAST_KIND_TOUCH);
                let aim = down.map_or_else(
                    || "the focused control".to_string(),
                    |e| format!("point ({}, {})", e.x, e.y),
                );
                dispatch.describe("send_input_fast", &aim);
            }
            self.owe_quarantine(&mut dispatch, "send_input_fast", serial)?;
            self.effective_check_admitted(session_key)?;
            self.enforce_control_enabled_and_not_paused("send_input_fast")?;
            let mut fg_pkgs = self
                .backend
                .get_foreground_state(target_opt)
                .await
                .map(|fg| fg.visible_packages)
                .unwrap_or_default();
            // The display that is pressed is the one to look at.
            let display = |e: &InputFastEvent| u32::try_from(e.display_id).ok().filter(|&id| id > 0);
            let display_id = events.iter().find_map(display);
            let mut screen = self.read_press_screen(target_opt, display_id, false).await;
            if events.iter().any(|e| display(e) != display_id) {
                screen.unreadable = Some("the events go to more than one display".to_string());
            }
            let geom = self.press_screen_size(target_opt, display_id).await;
            let (sw, sh) = (geom.width, geom.height);
            let nodes = screen.nodes;
            let unread = screen.unreadable.is_some();
            let mut sensitive_screen = unread || is_sensitive_screen(&nodes);
            let mut tap_risk: Option<TapRisk> = None;
            let mut hidden_keypad_err: Option<CoreError> = None;
            let mut launcher_guard_err: Option<CoreError> = None;
            {
                for (pkg, _) in sensitive_packages_by_area(
                    &self.policy,
                    &nodes,
                    sw.max(1080),
                    sh.max(2400),
                    0.15,
                ) {
                    if !fg_pkgs.iter().any(|p| p.eq_ignore_ascii_case(&pkg)) {
                        fg_pkgs.push(pkg);
                    }
                }
                let has_touch = events.iter().any(|e| e.kind == INPUT_FAST_KIND_TOUCH);
                if has_touch && let Err(err) = detect_hidden_secure_keypad(&nodes) {
                    hidden_keypad_err = Some(err);
                }
                let launcher_guard = BlockedAppTapGuard::from_policy(&self.policy);
                let primary_fg = fg_pkgs.first().cloned();
                let mut best_prio = 0u8;
                if events
                    .iter()
                    .any(|e| e.kind == INPUT_FAST_KIND_KEY && is_press_keycode(e.pointer_id))
                {
                    tap_risk = inspect_untargeted_press_risk(&nodes, true);
                }
                for ev in events {
                    if ev.kind == INPUT_FAST_KIND_TOUCH {
                        let px = ev.x.round() as i32;
                        let py = ev.y.round() as i32;
                        if launcher_guard_err.is_none()
                            && let Some(node) = find_deepest_node_at(&nodes, px, py)
                        {
                            let lbl = (!node.label.trim().is_empty()).then_some(node.label.as_str());
                            let pkg =
                                (!node.package.trim().is_empty()).then_some(node.package.as_str());
                            if let Err(err) = launcher_guard.check_launcher_tap_blocked(
                                primary_fg.as_deref(),
                                lbl,
                                pkg,
                            ) {
                                launcher_guard_err = Some(err);
                            }
                        }
                        let (r, pkgs) = inspect_tap_risk_with_packages(&nodes, px, py, None);
                        for pkg in pkgs {
                            if !fg_pkgs.iter().any(|p| p.eq_ignore_ascii_case(&pkg)) {
                                fg_pkgs.push(pkg);
                            }
                        }
                        if let Some(tr) = r {
                            let prio = if match_irreversible_destructive_label(&tr.matched).is_some()
                            {
                                3
                            } else if match_financial_action_label(&tr.matched).is_some() {
                                2
                            } else {
                                1
                            };
                            if prio > best_prio {
                                best_prio = prio;
                                tap_risk = Some(tr);
                            }
                        }
                    }
                }
                if tap_risk.is_none() {
                    tap_risk = events
                        .iter()
                        .enumerate()
                        .filter(|(_, e)| e.kind == INPUT_FAST_KIND_TOUCH && is_input_down(e))
                        .find_map(|(i, down)| input_slide_risk(&nodes, down, &events[i + 1..], geom));
                }
                let presses = events.iter().any(|e| {
                    is_input_down(e)
                        && (e.kind == INPUT_FAST_KIND_TOUCH || is_press_keycode(e.pointer_id))
                });
                if tap_risk.is_none() && presses {
                    let on_silent_web_page = events.iter().any(|e| {
                        e.kind == INPUT_FAST_KIND_TOUCH
                            && is_input_down(e)
                            && is_on_silent_web_page(&nodes, e.x.round() as i32, e.y.round() as i32)
                    }) || (events
                        .iter()
                        .any(|e| e.kind == INPUT_FAST_KIND_KEY && is_press_keycode(e.pointer_id))
                        && may_press_silent_web_page(&nodes, true));
                    tap_risk = screen
                        .unreadable
                        .clone()
                        .or_else(|| on_silent_web_page.then(|| SILENT_WEB_PAGE.to_string()))
                        .map(TapRisk::screen_unreadable);
                }
            }
            let presses = press_gate::input_fast_presses(events);
            let mut screen_press = press_gate::inspect(&nodes, &presses);
            if let Some(reason) = tap_risk
                .as_ref()
                .filter(|risk| risk.label().is_none())
                .map(|risk| risk.matched.as_str())
                .or(screen.unreadable.as_deref())
            {
                screen_press.unseen(&presses, reason);
            }
            if tap_risk.is_none() {
                tap_risk = screen_press.risk().cloned();
            }
            sensitive_screen |= tap_risk.is_some()
                || fg_pkgs
                    .iter()
                    .any(|p| android_execution_kernel::replay::policy::is_financial_package(p));
            let audit_args = json!({ "event_count": events.len() });
            let mut policy_res = self.policy.check_action(
                "send_input_fast",
                None,
                &fg_pkgs,
                tap_risk.as_ref().and_then(TapRisk::label),
                None,
                confirm_risky,
            );
            if policy_res.is_ok()
                && let Some(err) = hidden_keypad_err
            {
                policy_res = Err(err);
            }
            if policy_res.is_ok()
                && let Some(err) = launcher_guard_err
            {
                policy_res = Err(err);
            }
            if policy_res.is_ok()
                && let Some(risk) = tap_risk
            {
                policy_res = self.gate_risky_press("send_input_fast", &risk, confirm_risky);
            }
            if let Err(err) = policy_res {
                self.policy.record_policy_refusal();
                self.policy.record_audit(
                    "send_input_fast",
                    &audit_args,
                    Outcome::NotSent.as_str(),
                    false,
                    Some(err.code()),
                );
                return Err(err);
            }
            if self.policy.dry_run {
                self.policy.record_audit(
                    "send_input_fast",
                    &audit_args,
                    Outcome::Done.as_str(),
                    true,
                    None,
                );
                return Ok(json!({
                    "ok": true,
                    "outcome": Outcome::Done.as_str(),
                    "dry_run": true,
                    "action": "send_input_fast",
                    "event_count": events.len(),
                }));
            }
            let mut guard_screen = super::verified_screen_context(&fg_pkgs);
            if !self.policy.strict_block && !guard_screen.package.trim().is_empty() {
                guard_screen.package = "com.android.policy_exempt".to_string();
            }
            // Only a touch or key going down starts a press. Whether a touch was one shows when the
            // finger comes up.
            let slop = (geom.density_dpi / 20).max(8) as i32;
            // The whole call is judged before any of it is counted.
            screen_press.single()?;
            let mut group = PressGroup::default();
            let mut presses = Vec::new();
            for (i, ev) in events.iter().enumerate().filter(|(_, ev)| is_input_down(ev)) {
                let guard_action = if ev.kind == INPUT_FAST_KIND_TOUCH {
                    android_execution_kernel::replay::ActionKind::Tap {
                        x: (ev.x.round() as i32).max(0),
                        y: (ev.y.round() as i32).max(0),
                    }
                } else {
                    key_action(ev.pointer_id, format!("input_fast:{}", ev.pointer_id))
                };
                let target = if unread {
                    PressTarget::Risky
                } else {
                    input_press_target(&nodes, ev, &events[i + 1..], geom)
                };
                // Meta is not part of the press effect; varying it must not reset the repeat guard.
                let detail = 0u64;
                let again = group.admit(&guard_action, detail, target)?;
                presses.push((guard_action, detail, again));
            }
            let mut presses = presses.into_iter();
            for ev in events {
                self.follow_fingers(&guard_serial, std::slice::from_ref(ev));
                if !is_input_down(ev) {
                    continue;
                }
                // The same press again in one call is part of the first.
                if let Some((guard_action, detail, false)) = presses.next() {
                    self.fence_device_action_auto(
                        &guard_serial,
                        guard_action,
                        detail,
                        sensitive_screen,
                        false,
                        &guard_screen,
                    )?;
                }
                if ev.kind == INPUT_FAST_KIND_TOUCH {
                    let at = (ev.x.round() as i32, ev.y.round() as i32);
                    let control = sensitive_screen.then(|| pressed_control(&nodes, at, geom)).flatten();
                    let mut guards = crate::error::lock_recover(self.device_action_guards.lock());
                    if let Some(state) = guards.get_mut(&guard_serial) {
                        state.put_finger(ev, slop, control);
                    }
                }
            }
            self.admit_press(&guard_serial, &screen_press)?;
            let send_res = self
                .backend
                .send_input_fast_events(events, target_opt)
                .await;
            match send_res {
                Ok(_) => {
                    self.policy.record_audit(
                        "send_input_fast",
                        &audit_args,
                        Outcome::Done.as_str(),
                        true,
                        None,
                    );
                }
                Err(err) => {
                    self.policy.record_audit(
                        "send_input_fast",
                        &audit_args,
                        err.outcome().as_str(),
                        false,
                        Some(err.code()),
                    );
                    return Err(err);
                }
            }
            Ok(json!({
                "ok": true,
                "outcome": Outcome::Done.as_str(),
                "action": "send_input_fast",
                "transport": "helper_input_fast",
                "event_count": events.len(),
            }))
        }
        .await;
        if res.as_ref().is_err_and(|err| err.outcome() == Outcome::NotSent) {
            // The gesture is refused, but a finger that is already down must come up. CANCEL lifts
            // it without completing the gesture.
            let releases: Vec<InputFastEvent> = events
                .iter()
                .filter(|e| e.is_release())
                .cloned()
                .map(|mut ev| {
                    ev.action = INPUT_FAST_ACTION_CANCEL;
                    ev
                })
                .collect();
            if !releases.is_empty() && ends_earlier_press(events) {
                let _ = self.release_input_fast(&releases, target_opt).await;
            }
        }
        self.finish_mutation_for_serial(
            "send_input_fast",
            Some(format!("events:{}", events.len())),
            None,
            serial,
            control_epoch,
            started,
            &res,
        );
        self.end_dispatch(dispatch);
        res
    }

    /// Screen size for the shared press checks.
    pub(super) async fn press_screen_size(
        &self,
        serial: Option<&str>,
        display_id: Option<u32>,
    ) -> ScreenGeometry {
        self.backend
            .get_geometry(serial, display_id)
            .await
            .unwrap_or_else(|_| ScreenGeometry::new(1080, 2400, 420, 0))
    }

    /// Approval of a risky press on the routes that carry a confirm flag but no receipt. Under
    /// `broker_required` and `deny_all` the flag alone is not enough.
    fn gate_risky_press(&self, action: &str, risk: &TapRisk, confirm_risky: bool) -> CoreResult<()> {
        if self.policy.approval_mode == ApprovalPolicyMode::ConfirmFlag && !confirm_risky {
            return Err(risk.approval_required(action));
        }
        let package = risk.package.as_deref().unwrap_or("");
        crate::policy::evaluate_risky_action_gate(
            self.policy.approval_mode,
            confirm_risky,
            None,
            None,
            "",
            package,
            0,
        )
        .map(drop)
    }

    fn follow_fingers(&self, serial: &str, events: &[InputFastEvent]) {
        let mut guards = crate::error::lock_recover(self.device_action_guards.lock());
        if let Some(state) = guards.get_mut(serial) {
            events.iter().for_each(|ev| state.follow_finger(ev));
        }
    }

    /// Lift fingers and keys. Nothing but read-only mode stops this: refusing it (pause, E-STOP,
    /// lease, rate limit, approval, repeat guard) would leave the device pressed.
    async fn release_input_fast(
        &self,
        events: &[InputFastEvent],
        target: Option<&str>,
    ) -> CoreResult<Value> {
        if !self.policy.allow_control {
            self.enforce_control_enabled_and_not_paused("send_input_fast")?;
        }
        let mut out = json!({
            "ok": true,
            "outcome": Outcome::Done.as_str(),
            "action": "send_input_fast",
            "event_count": events.len(),
        });
        let sent = if self.policy.dry_run {
            out["dry_run"] = Value::Bool(true);
            Ok(())
        } else {
            out["transport"] = json!("helper_input_fast");
            self.backend.send_input_fast_events(events, target).await
        };
        let error = sent.as_ref().err();
        self.policy.record_audit(
            "send_input_fast",
            &json!({ "event_count": events.len(), "release": true }),
            error.map_or(Outcome::Done, CoreError::outcome).as_str(),
            error.is_none(),
            error.map(CoreError::code),
        );
        sent.map(|()| out)
    }

    /// USB AOAv2 OTG HID probe (`"probe"`, read-only) and keyboard/mouse input (`"key" | "mouse"`).
    pub async fn otg_op(
        &self,
        action: &str,
        text_or_key: Option<&str>,
        dx: i8,
        dy: i8,
        buttons: u8,
        serial: Option<&str>,
    ) -> CoreResult<Value> {
        self.otg_op_with_options(action, text_or_key, dx, dy, buttons, serial, None, None, false)
            .await
    }

    /// AOAv2 OTG HID operation with optional `session_key` and `control_epoch` fencing.
    #[allow(clippy::too_many_arguments)]
    pub async fn otg_op_with_options(
        &self,
        action: &str,
        text_or_key: Option<&str>,
        dx: i8,
        dy: i8,
        buttons: u8,
        serial: Option<&str>,
        session_key: Option<&str>,
        control_epoch: Option<u64>,
        confirm_risky: bool,
    ) -> CoreResult<Value> {
        let act = action.trim().to_ascii_lowercase();
        if act == "probe" || act.is_empty() {
            if self.is_mock() {
                return Ok(json!({
                    "ok": true,
                    "outcome": Outcome::Done.as_str(),
                    "action": "probe",
                    "mock": true,
                    "aoa_device_count": 0,
                    "candidate_count": 0,
                    "devices": [],
                }));
            }
            let devs = tokio::task::spawn_blocking(discover_usb_aoa_devices)
                .await
                .map_err(|e| {
                    CoreError::coded("AOA_USB_ERROR", format!("OTG probe task failed: {e}"))
                })??;
            let aoa_count = devs.iter().filter(|d| d.in_accessory_mode).count();
            let dev_json: Vec<Value> = devs
                .into_iter()
                .map(|d| {
                    json!({
                        "bus_id": d.bus_id,
                        "device_address": d.device_address,
                        "vendor_id": d.vendor_id,
                        "product_id": d.product_id,
                        "serial_number": d.serial_number,
                        "manufacturer": d.manufacturer,
                        "product": d.product,
                        "in_accessory_mode": d.in_accessory_mode,
                    })
                })
                .collect();
            return Ok(json!({
                "ok": true,
                "outcome": Outcome::Done.as_str(),
                "action": "probe",
                "aoa_device_count": aoa_count,
                "candidate_count": dev_json.len(),
                "devices": dev_json,
            }));
        }

        if !matches!(
            act.as_str(),
            "key" | "mouse" | "start_accessory" | "abs_touch" | "tap"
        ) {
            return Err(CoreError::coded(
                "INVALID_PARAMS",
                format!(
                    "Unsupported otg action '{act}' (expected probe|start_accessory|key|mouse|abs_touch|tap)."
                ),
            ));
        }

        let started = Instant::now();
        let target_opt = self.eff_serial(serial);
        let mut dispatch = None;
        let res = async {
            self.identify_device(serial).await;
            dispatch = self.preflight_mutation_for_serial(serial, control_epoch, session_key).await?;
            if let Some(dispatch) = &dispatch {
                // A key may be typed text; a point is not.
                let aim = match text_or_key {
                    Some(point) if matches!(act.as_str(), "tap" | "abs_touch") => {
                        format!("point ({point})")
                    }
                    _ => "the focused control".to_string(),
                };
                dispatch.describe(&format!("otg_{act}"), &aim);
            }
            self.owe_quarantine(&mut dispatch, &format!("otg_{act}"), serial)?;
            self.effective_check_admitted(session_key)?;
            self.enforce_control_enabled_and_not_paused(&format!("otg:{act}"))?;
            let mut fg_pkgs = self
                .backend
                .get_foreground_state(target_opt)
                .await
                .map(|fg| fg.visible_packages)
                .unwrap_or_default();

            let abs_xy: Option<(u16, u16)> = if matches!(act.as_str(), "abs_touch" | "tap") {
                let raw = text_or_key
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| {
                        CoreError::coded(
                            "INVALID_PARAMS",
                            "otg abs_touch/tap requires coordinates `x,y` (0..=32767).",
                        )
                    })?;
                let (xs, ys) = raw.split_once(',').ok_or_else(|| {
                    CoreError::coded(
                        "INVALID_PARAMS",
                        format!("Invalid otg abs_touch coordinates '{raw}' (expected 'x,y')."),
                    )
                })?;
                let x = xs.trim().parse::<u16>().map_err(|_| {
                    CoreError::coded("INVALID_PARAMS", format!("Invalid X coordinate '{xs}'."))
                })?;
                let y = ys.trim().parse::<u16>().map_err(|_| {
                    CoreError::coded("INVALID_PARAMS", format!("Invalid Y coordinate '{ys}'."))
                })?;
                if x > 32_767 || y > 32_767 {
                    return Err(CoreError::coded(
                        "INVALID_PARAMS",
                        "otg abs_touch coordinates must be in 0..=32767.",
                    ));
                }
                Some((x, y))
            } else {
                None
            };

            let screen = if matches!(act.as_str(), "abs_touch" | "tap" | "mouse" | "key") {
                Some(self.read_press_screen(target_opt, None, false).await)
            } else {
                None
            };

            let mut tap_risk: Option<TapRisk> = None;
            let mut screen_press = ScreenPress::Nothing;
            let mut presses = Vec::new();
            let mut hidden_keypad_err: Option<CoreError> = None;
            let mut launcher_guard_err: Option<CoreError> = None;
            let mut sensitive_screen = false;
            if let Some(PressScreen { nodes, unreadable, .. }) = screen {
                sensitive_screen = unreadable.is_some() || is_sensitive_screen(&nodes);
                let geom = self.press_screen_size(target_opt, None).await;
                let (sw, sh) = (geom.width, geom.height);
                let unread_screen = unreadable.clone();
                let mut unreadable = unreadable;
                for (pkg, _) in sensitive_packages_by_area(
                    &self.policy,
                    &nodes,
                    sw.max(1080),
                    sh.max(2400),
                    0.15,
                ) {
                    if !fg_pkgs.iter().any(|p| p.eq_ignore_ascii_case(&pkg)) {
                        fg_pkgs.push(pkg);
                    }
                }
                if matches!(act.as_str(), "abs_touch" | "tap" | "mouse")
                    && let Err(err) = detect_hidden_secure_keypad(&nodes)
                {
                    hidden_keypad_err = Some(err);
                }
                if let Some((ax, ay)) = abs_xy {
                    let eff_w = sw.max(1);
                    let eff_h = sh.max(1);
                    let px = ((f64::from(ax) / 32_767.0) * f64::from(eff_w.saturating_sub(1)))
                        .round() as i32;
                    let py = ((f64::from(ay) / 32_767.0) * f64::from(eff_h.saturating_sub(1)))
                        .round() as i32;
                    presses.push(PressAt::tap(px, py));
                    let primary_fg = fg_pkgs.first().map(String::as_str);
                    if let Some(node) = find_deepest_node_at(&nodes, px, py) {
                        let lbl = (!node.label.trim().is_empty()).then_some(node.label.as_str());
                        let pkg =
                            (!node.package.trim().is_empty()).then_some(node.package.as_str());
                        if let Err(err) = BlockedAppTapGuard::from_policy(&self.policy)
                            .check_launcher_tap_blocked(primary_fg, lbl, pkg)
                        {
                            launcher_guard_err = Some(err);
                        }
                    }
                    let (r, pkgs) = inspect_tap_risk_with_packages(&nodes, px, py, None);
                    for pkg in pkgs {
                        if !fg_pkgs.iter().any(|p| p.eq_ignore_ascii_case(&pkg)) {
                            fg_pkgs.push(pkg);
                        }
                    }
                    tap_risk = r.or_else(|| inspect_slide_start(&nodes, (px, py)));
                    if unreadable.is_none() && is_on_silent_web_page(&nodes, px, py) {
                        unreadable = Some(SILENT_WEB_PAGE.to_string());
                    }
                } else if (act == "mouse" && buttons != 0)
                    || (act == "key" && text_or_key.is_some_and(keys_press_focus))
                {
                    let by_focus = act == "key";
                    tap_risk = inspect_untargeted_press_risk(&nodes, by_focus);
                    if unreadable.is_none() && may_press_silent_web_page(&nodes, by_focus) {
                        unreadable = Some(SILENT_WEB_PAGE.to_string());
                    }
                } else {
                    // Moving the pointer and typing letters press nothing.
                    unreadable = None;
                }
                tap_risk = tap_risk.or_else(|| unreadable.map(TapRisk::screen_unreadable));
                if act == "mouse"
                    && buttons & (HID_MOUSE_BTN_LEFT | HID_MOUSE_BTN_RIGHT | HID_MOUSE_BTN_MIDDLE)
                        != 0
                {
                    presses.push(PressAt::Pointer);
                } else if act == "key"
                    && let Some(text) = text_or_key.map(str::trim)
                {
                    presses = press_gate::otg_key_presses(text);
                }
                screen_press = press_gate::inspect(&nodes, &presses);
                if let Some(reason) = tap_risk
                    .as_ref()
                    .filter(|risk| risk.label().is_none())
                    .map(|risk| risk.matched.as_str())
                    .or(unread_screen.as_deref())
                {
                    screen_press.unseen(&presses, reason);
                }
            }
            if tap_risk.is_none() {
                tap_risk = screen_press.risk().cloned();
            }

            sensitive_screen |= tap_risk.is_some()
                || fg_pkgs
                    .iter()
                    .any(|p| android_execution_kernel::replay::policy::is_financial_package(p));

            let audit_args = json!({
                "action": act,
                "dx": dx,
                "dy": dy,
                "buttons": buttons,
                "has_text": text_or_key.is_some(),
            });
            let mut policy_res = self.policy.check_action(
                &format!("otg_{act}"),
                None,
                &fg_pkgs,
                tap_risk.as_ref().and_then(TapRisk::label),
                None,
                confirm_risky,
            );
            if policy_res.is_ok()
                && let Some(err) = hidden_keypad_err
            {
                policy_res = Err(err);
            }
            if policy_res.is_ok()
                && let Some(err) = launcher_guard_err
            {
                policy_res = Err(err);
            }
            if policy_res.is_ok()
                && let Some(risk) = tap_risk
            {
                policy_res = self.gate_risky_press(&format!("otg_{act}"), &risk, confirm_risky);
            }
            let approved = confirm_risky
                && matches!(self.policy.approval_mode, ApprovalPolicyMode::ConfirmFlag);
            if policy_res.is_ok() && act == "key" && !approved {
                if let Some(raw_untrimmed) = text_or_key {
                    // Reject embedded newline / carriage-return in multi-char OTG key text inside
                    // messenger apps (would emit HID Enter and send messages without approval).
                    if (raw_untrimmed.contains('\n') || raw_untrimmed.contains('\r'))
                        && let Some(pkg) = fg_pkgs.iter().find(|p| is_messenger_package(p))
                    {
                        policy_res = Err(CoreError::policy_with_details(
                            "APPROVAL_REQUIRED",
                            format!(
                                "Action 'otg_key' text containing newline/carriage-return inside messenger package '{pkg}' may send a message; explicit approval required."
                            ),
                            json!({
                                "risk_kind": "messenger_submit",
                                "package": pkg,
                            }),
                        ));
                    }
                }
                if policy_res.is_ok()
                    && let Some(raw) = text_or_key.map(str::trim).filter(|s| !s.is_empty())
                {
                    let tmp_req = AndroidAction {
                        action: "uhid_key".into(),
                        key: Some(raw.to_string()),
                        ..Default::default()
                    };
                    if let Some(danger_err) =
                        check_dangerous_key_or_messenger_submit("uhid_key", &tmp_req, &fg_pkgs)
                    {
                        policy_res = Err(danger_err);
                    }
                }
            }
            if let Err(err) = policy_res {
                self.policy.record_policy_refusal();
                self.policy.record_audit(
                    &format!("otg_{act}"),
                    &audit_args,
                    Outcome::NotSent.as_str(),
                    false,
                    Some(err.code()),
                );
                return Err(err);
            }

            let key_chords: Vec<(u8, u8)> = if act == "key" {
                let raw = text_or_key
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| {
                        CoreError::coded("INVALID_PARAMS", "otg key requires text or key spec.")
                    })?;
                if let Ok(stroke) = resolve_key_spec(raw) {
                    let usage = android_key_to_hid_usage(stroke.keycode).ok_or_else(|| {
                        CoreError::coded(
                            "AOA_UNSUPPORTED_KEY",
                            format!("Key '{}' has no USB HID usage mapping.", stroke.canonical),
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
                    vec![(mod_mask, usage)]
                } else {
                    let mut chords = Vec::with_capacity(raw.chars().count());
                    for ch in raw.chars() {
                        let chord = ascii_to_hid_chord(ch).ok_or_else(|| {
                            CoreError::coded(
                                "AOA_UNSUPPORTED_CHAR",
                                format!("OTG HID keyboard supports ASCII only (got '{ch}')."),
                            )
                        })?;
                        chords.push(chord);
                    }
                    chords
                }
            } else {
                Vec::new()
            };

            if self.policy.dry_run {
                self.policy.record_audit(
                    &format!("otg_{act}"),
                    &audit_args,
                    Outcome::Done.as_str(),
                    true,
                    None,
                );
                return Ok(json!({
                    "ok": true,
                    "outcome": Outcome::Done.as_str(),
                    "dry_run": true,
                    "action": format!("otg_{act}"),
                    "chords": key_chords.len(),
                    "dx": dx,
                    "dy": dy,
                    "buttons": buttons,
                    "abs_xy": abs_xy,
                }));
            }

            let guard_serial = match serial {
                Some(s) => s.trim().to_string(),
                None => self.effective_quarantine_serial(None),
            };
            let mut guard_screen = super::verified_screen_context(&fg_pkgs);
            if !self.policy.strict_block && !guard_screen.package.trim().is_empty() {
                guard_screen.package = "com.android.policy_exempt".to_string();
            }
            let guard_action = match act.as_str() {
                "abs_touch" | "tap" => {
                    if let Some((x, y)) = abs_xy {
                        android_execution_kernel::replay::ActionKind::Tap {
                            x: i32::from(x),
                            y: i32::from(y),
                        }
                    } else {
                        android_execution_kernel::replay::ActionKind::Tap { x: -1, y: -1 }
                    }
                }
                "key" => {
                    let chord_bytes: Vec<u8> =
                        key_chords.iter().flat_map(|&(m, u)| [m, u]).collect();
                    let name = format!(
                        "otg_key:{:016x}:n={}",
                        super::fnv64_meta(&chord_bytes),
                        key_chords.len()
                    );
                    match resolve_key_spec(text_or_key.unwrap_or_default()) {
                        Ok(stroke) => key_action(stroke.keycode, name),
                        Err(_) => {
                            android_execution_kernel::replay::ActionKind::KeyPress { key: name }
                        }
                    }
                }
                "mouse" if buttons != 0 => android_execution_kernel::replay::ActionKind::KeyPress {
                    key: format!("mouse_button:{dx}:{dy}"),
                },
                "mouse" => android_execution_kernel::replay::ActionKind::Scroll {
                    dx: i32::from(dx),
                    dy: i32::from(dy),
                },
                "start_accessory" => android_execution_kernel::replay::ActionKind::Command {
                    name: "otg_start_accessory".to_string(),
                },
                _ => android_execution_kernel::replay::ActionKind::KeyPress {
                    key: String::new(),
                },
            };
            self.fence_device_action_auto(
                &guard_serial,
                guard_action,
                u64::from(buttons),
                sensitive_screen,
                false,
                &guard_screen,
            )?;
            self.admit_press(&guard_serial, &screen_press)?;

            let act_owned = act.clone();
            let pool_arc = Arc::clone(&self.aoa_pool);
            let pool_key = target_opt.unwrap_or("default").to_string();
            let is_mock = self.is_mock();
            let exec_res: CoreResult<(u16, bool, Option<Value>)> =
                if matches!(act_owned.as_str(), "abs_touch" | "tap" | "key" | "mouse") {
                    let eff_ser = target_opt.map(ToString::to_string);
                    let chords_owned = key_chords.clone();
                    let run_pooled = move || -> CoreResult<(u16, bool, Option<Value>)> {
                        let mut map = pool_arc.lock().unwrap_or_else(|e| e.into_inner());
                        for p in map.values_mut() {
                            p.expire_idle();
                        }
                        let mut reused = false;
                        if let Some(pool) = map.get_mut(&pool_key) {
                            if !pool.is_active() {
                                let _ = pool.close();
                                map.remove(&pool_key);
                            } else {
                                reused = true;
                            }
                        }
                        if !map.contains_key(&pool_key) {
                            let transport = if is_mock {
                                AnyAoaTransport::Mock(MockAoaTransport::new(2))
                            } else {
                                AnyAoaTransport::Usb(NusbAoaTransport::open(
                                    eff_ser.as_deref(),
                                    false,
                                    Duration::from_secs(4),
                                )?)
                            };
                            let pool = agent_android_protocol::AoaHidSessionPool::new(
                                transport,
                                Duration::from_secs(30),
                            );
                            map.insert(pool_key.clone(), pool);
                        }
                        let Some(pool) = map.get_mut(&pool_key) else {
                            return Err(CoreError::unknown(
                                "AOA_USB_ERROR",
                                "OTG HID session pool entry unexpectedly absent.",
                            ));
                        };
                        let ver = pool.start_accessory_session()?;
                        let send_res = match act_owned.as_str() {
                            "abs_touch" | "tap" => {
                                let (x, y) = abs_xy.ok_or_else(|| {
                                    CoreError::coded(
                                        "INVALID_PARAMS",
                                        "otg abs_touch/tap missing coordinates.",
                                    )
                                })?;
                                pool.tap_persistent(x, y)
                                    .map_err(|e| crate::backend::classify_transport_error("OTG tap", e))
                            }
                            "key" => {
                                let mut res = Ok(());
                                for &(mods, usage) in &chords_owned {
                                    if let Err(e) = pool.send_key_persistent(mods, usage) {
                                        res = Err(crate::backend::classify_transport_error(
                                            "OTG key", e,
                                        ));
                                        break;
                                    }
                                }
                                res
                            }
                            "mouse" => {
                                // Use dedicated HID ID 3 on the pooled transport so we never collide
                                // with pooled touch (ID 1) or keyboard (ID 2) nor open a second USB handle.
                                let borrowed = BorrowedAoaTransport(pool.session().transport());
                                let mut mouse_session = AoaHidSession::new(borrowed);
                                let mut run_mouse = || -> CoreResult<()> {
                                    mouse_session.register_mouse(AOA_POOL_MOUSE_HID_ID)?;
                                    let report = encode_aoa_mouse_report(buttons, dx, dy, 0, 0);
                                    mouse_session
                                        .send_mouse_report(AOA_POOL_MOUSE_HID_ID, &report)
                                        .map_err(|e| {
                                            crate::backend::classify_transport_error("OTG mouse", e)
                                        })?;
                                    if buttons != 0 {
                                        let up = encode_aoa_mouse_report(0, 0, 0, 0, 0);
                                        mouse_session
                                            .send_mouse_report(AOA_POOL_MOUSE_HID_ID, &up)
                                            .map_err(|e| {
                                                crate::backend::classify_transport_error(
                                                    "OTG mouse release",
                                                    e,
                                                )
                                            })?;
                                    }
                                    Ok(())
                                };
                                let r = run_mouse();
                                let _ = mouse_session.close();
                                r
                            }
                            _ => unreachable!(),
                        };
                        send_res?;
                        let stats = serde_json::to_value(pool.stats()).ok();
                        Ok((ver, reused, stats))
                    };
                    if is_mock {
                        run_pooled()
                    } else {
                        tokio::task::spawn_blocking(run_pooled).await.map_err(|e| {
                            CoreError::unknown(
                                "AOA_USB_ERROR",
                                format!("OTG HID pool task failed: {e}"),
                            )
                        })?
                    }
                } else {
                    let old_pool = if act_owned == "start_accessory" {
                        self.aoa_pool
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .remove(&pool_key)
                    } else {
                        None
                    };
                    let ver_res = if is_mock {
                        if let Some(mut p) = old_pool {
                            let _ = p.close();
                        }
                        let transport = MockAoaTransport::new(2);
                        execute_aoa_hid_action(
                            transport,
                            &act_owned,
                            &key_chords,
                            buttons,
                            dx,
                            dy,
                            abs_xy,
                        )
                    } else {
                        let eff_ser = target_opt.map(ToString::to_string);
                        tokio::task::spawn_blocking(move || -> CoreResult<u16> {
                            if let Some(mut p) = old_pool {
                                let _ = p.close();
                            }
                            let transport = NusbAoaTransport::open(
                                eff_ser.as_deref(),
                                false,
                                Duration::from_secs(4),
                            )?;
                            execute_aoa_hid_action(
                                transport,
                                &act_owned,
                                &key_chords,
                                buttons,
                                dx,
                                dy,
                                abs_xy,
                            )
                        })
                        .await
                        .map_err(|e| {
                            CoreError::unknown("AOA_USB_ERROR", format!("OTG HID task failed: {e}"))
                        })?
                    };
                    ver_res.map(|v| (v, false, None))
                };
            let (ver, pool_reused, pool_stats) = match exec_res {
                Ok(v) => {
                    self.policy.record_audit(
                        &format!("otg_{act}"),
                        &audit_args,
                        Outcome::Done.as_str(),
                        true,
                        None,
                    );
                    v
                }
                Err(err) => {
                    self.policy.record_audit(
                        &format!("otg_{act}"),
                        &audit_args,
                        err.outcome().as_str(),
                        false,
                        Some(err.code()),
                    );
                    return Err(err);
                }
            };

            let mut out = json!({
                "ok": true,
                "outcome": Outcome::Done.as_str(),
                "action": format!("otg_{act}"),
                "transport": if self.is_mock() { "mock_aoa_otg" } else { "aoa_otg_usb" },
                "aoa_protocol_version": ver,
                "dx": dx,
                "dy": dy,
                "buttons": buttons,
                "pool_reused": pool_reused,
            });
            if let Some(stats) = pool_stats {
                out["pool_stats"] = stats;
            }
            Ok(out)
        }
        .await;
        self.finish_mutation_for_serial(
            &format!("otg_{act}"),
            target_opt.map(ToString::to_string),
            None,
            serial,
            control_epoch,
            started,
            &res,
        );
        self.end_dispatch(dispatch);
        res
    }

    /// Cleanly release all resident captures, settings snapshots, and helper connections.
    pub async fn sleep_session(&self) -> Value {
        self.restore_keep_awake().await;
        let dnd_items: Vec<(String, String)> = {
            let mut map = self.prior_zen.lock().unwrap_or_else(|e| e.into_inner());
            map.drain().collect()
        };
        let mut dnd_restored: Vec<String> = Vec::new();
        for (ser, prior_val) in dnd_items {
            let mode = zen_mode_to_dnd_name(&prior_val);
            if self.backend.set_dnd(mode, Some(&ser)).await.is_ok() {
                dnd_restored.push(ser.clone());
                let _ = self.settings_journal.clear_zen_mode(&ser);
            }
        }
        // Also recover any remaining journaled settings (e.g. rotation/keep-awake).
        let _ = self.recover_orphaned_settings().await;
        let _ = self.logcat.stop().await;
        let _ = self.recorder.stop(true).await;
        let pools: Vec<_> = self
            .aoa_pool
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .drain()
            .collect();
        if !pools.is_empty() {
            if self.is_mock() {
                for (_, mut pool) in pools {
                    let _ = pool.close();
                }
            } else {
                let _ = tokio::task::spawn_blocking(move || {
                    for (_, mut pool) in pools {
                        let _ = pool.close();
                    }
                })
                .await;
            }
        }
        self.backend.close().await;
        json!({
            "ok": true,
            "outcome": Outcome::Done.as_str(),
            "keep_awake_active": self.keep_awake.is_active(),
            "dnd_restored": dnd_restored,
        })
    }

    /// Route `mux lease <status|acquire|release|renew>` through the single effective lease authority
    /// (`IluxRuntime` when `ILUX_CORE_MODE=primary`, or `AdbLeaseManager` in `off`/`shadow`).
    #[allow(clippy::too_many_arguments)]
    pub fn mux_lease_op(
        &self,
        operation: &str,
        serial: &str,
        owner: Option<&str>,
        ttl_ms: u64,
        lease_dir: Option<&Path>,
        session_key: Option<&str>,
        mock: bool,
        restrict_paths: bool,
    ) -> CoreResult<crate::safety_wiring::MuxLeaseReport> {
        let op = operation.trim().to_ascii_lowercase();
        if matches!(op.as_str(), "acquire" | "release" | "renew") {
            self.estop.check_fast()?;
            self.enforce_control_enabled_and_not_paused(&format!("mux_lease:{op}"))?;
        }
        crate::safety_wiring::mux_lease_op(crate::safety_wiring::MuxLeaseRequest {
            operation: &op,
            serial,
            owner,
            ttl_ms,
            lease_dir,
            runtime_dir: &self.runtime_dir,
            control_dir: Some(self.control_lock.directory()),
            session_key,
            mock,
            restrict_paths,
        })
    }

    /// Fence a candidate action with per-device bounded `ActionGuard` state before transport.
    pub fn fence_device_action(
        &self,
        serial: &str,
        event: &android_execution_kernel::replay::ActionEvent,
        screen: &android_execution_kernel::replay::ScreenContext,
        config: Option<android_execution_kernel::replay::GuardConfig>,
    ) -> CoreResult<()> {
        self.estop.check_fast()?;
        let dev = serial.trim();
        if dev.is_empty() {
            return Err(CoreError::coded(
                "INVALID_PARAMS",
                "Explicit device serial is required for per-device action guard fencing.",
            ));
        }
        let mut guards = crate::error::lock_recover(self.device_action_guards.lock());
        const MAX_TRACKED_DEVICES: usize = 64;
        if !guards.contains_key(dev) && guards.len() >= MAX_TRACKED_DEVICES {
            if let Some(evict_key) = guards.keys().next().cloned() {
                guards.remove(&evict_key);
            }
        }
        let state = guards.entry(dev.to_string()).or_insert_with(|| {
            super::DeviceActionGuardState::new(config.unwrap_or_default())
        });
        let dec = state.guard.process(event, screen);
        state.next_seq = state.next_seq.max(event.sequence.saturating_add(1));
        state.last_ts_ms = state.last_ts_ms.max(event.timestamp_ms);
        if dec.is_allowed() {
            Ok(())
        } else {
            let redactor = android_core_platform::Redactor::new();
            let joined = dec
                .reasons()
                .iter()
                .map(|r| r.describe())
                .collect::<Vec<_>>()
                .join("; ");
            Err(CoreError::policy(
                "ACTION_GUARD_BLOCKED",
                redactor.redact(&joined),
            ))
        }
    }

    /// Count a press that is about to be injected. Call after `fence_device_action_auto`.
    pub(super) fn admit_press(&self, serial: &str, press: &ScreenPress) -> CoreResult<()> {
        crate::error::lock_recover(self.device_action_guards.lock())
            .get_mut(serial.trim())
            .map_or(Ok(()), |state| state.presses.admit(press))
    }

    /// Fence an authorized route action using per-device monotonic sequence/timestamp state
    /// and live-observed `ScreenContext` (never caller-owned screen/identity).
    pub(super) fn fence_device_action_auto(
        &self,
        serial: &str,
        action: android_execution_kernel::replay::ActionKind,
        detail: u64,
        sensitive_screen: bool,
        asked_again: bool,
        screen: &android_execution_kernel::replay::ScreenContext,
    ) -> CoreResult<()> {
        self.estop.check_fast()?;
        let dev = serial.trim();
        if dev.is_empty() {
            return Err(CoreError::coded(
                "INVALID_PARAMS",
                "Explicit device serial is required for per-device action guard fencing.",
            ));
        }
        let now_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(1);
        let mut guards = crate::error::lock_recover(self.device_action_guards.lock());
        const MAX_TRACKED_DEVICES: usize = 64;
        if !guards.contains_key(dev) && guards.len() >= MAX_TRACKED_DEVICES {
            if let Some(evict_key) = guards.keys().next().cloned() {
                guards.remove(&evict_key);
            }
        }
        let state = guards.entry(dev.to_string()).or_insert_with(|| {
            let mut cfg = android_execution_kernel::replay::GuardConfig::default();
            cfg.sequence.max_timestamp_gap_ms = None;
            let mut state = super::DeviceActionGuardState::new(cfg);
            // The foreground query can fail on a healthy screen, and refusing everything then
            // would also refuse the way out. Presses are judged by what the screen shows.
            state.guard = state.guard.with_policy(
                android_execution_kernel::replay::policy::PolicyEngine::new()
                    .with_strict_unknown_package(false),
            );
            state
        });
        let seq = state.next_seq;
        state.next_seq = state.next_seq.saturating_add(1);
        let ts_ms = now_ms.max(state.last_ts_ms.saturating_add(1));
        state.last_ts_ms = ts_ms;
        let event = android_execution_kernel::replay::ActionEvent::new(seq, ts_ms, action)
            .with_detail(detail)
            .on_sensitive_screen(sensitive_screen)
            .asked_again(asked_again);
        let dec = state.guard.process(&event, screen);
        if dec.is_allowed() {
            Ok(())
        } else {
            let redactor = android_core_platform::Redactor::new();
            let joined = dec
                .reasons()
                .iter()
                .map(|r| r.describe())
                .collect::<Vec<_>>()
                .join("; ");
            Err(CoreError::policy(
                "ACTION_GUARD_BLOCKED",
                redactor.redact(&joined),
            ))
        }
    }
}

fn is_input_down(ev: &InputFastEvent) -> bool {
    matches!(ev.kind, INPUT_FAST_KIND_TOUCH | INPUT_FAST_KIND_KEY)
        && ev.action == INPUT_FAST_ACTION_DOWN
}

/// Whether the batch lifts something it did not press itself.
fn ends_earlier_press(events: &[InputFastEvent]) -> bool {
    let mut pressed: Vec<(u8, i32)> = Vec::new();
    events.iter().any(|ev| {
        if is_input_down(ev) {
            pressed.push((ev.kind, ev.pointer_id));
        }
        ev.kind == INPUT_FAST_KIND_RELEASE_ALL
            || (ev.is_release() && !pressed.contains(&(ev.kind, ev.pointer_id)))
    })
}

/// Risk of the slide that begins with `down`. Usually the rest of it comes in later calls.
fn input_slide_risk(
    nodes: &[AxNode],
    down: &InputFastEvent,
    later: &[InputFastEvent],
    geom: ScreenGeometry,
) -> Option<TapRisk> {
    let point = |ev: &InputFastEvent| (ev.x.round() as i32, ev.y.round() as i32);
    let from = point(down);
    let end = later
        .iter()
        .take_while(|ev| !(is_input_down(ev) && ev.pointer_id == down.pointer_id))
        .filter(|ev| ev.kind == INPUT_FAST_KIND_TOUCH && ev.pointer_id == down.pointer_id)
        .last()
        .map(point)
        .filter(|&to| to != from);
    match end {
        Some(to) => GesturePath::new(from, to, geom).risk(nodes, None),
        None => inspect_slide_start(nodes, from),
    }
}

/// What the press that begins with `down` lands on.
fn input_press_target(
    nodes: &[AxNode],
    down: &InputFastEvent,
    later: &[InputFastEvent],
    geom: ScreenGeometry,
) -> PressTarget {
    let display = u32::try_from(down.display_id).unwrap_or(0);
    if down.kind != INPUT_FAST_KIND_TOUCH {
        if !is_press_keycode(down.pointer_id) {
            return PressTarget::Plain;
        }
        return match inspect_untargeted_press_risk(nodes, true) {
            Some(risk) if risk.payment => focused_control(nodes)
                .map_or(PressTarget::Risky, |control| PressTarget::Payment(display, control)),
            Some(_) => PressTarget::Risky,
            None if may_press_silent_web_page(nodes, true) => PressTarget::Risky,
            None => PressTarget::Plain,
        };
    }
    let (x, y) = (down.x.round() as i32, down.y.round() as i32);
    let tap = inspect_tap_risk_with_packages(nodes, x, y, None).0;
    let slide = std::iter::once_with(|| input_slide_risk(nodes, down, later, geom)).flatten();
    match first_risk(tap.into_iter().chain(slide)) {
        Some(risk) if risk.payment => PressTarget::payment_at(nodes, (x, y), geom, display),
        Some(_) => PressTarget::Risky,
        None if is_on_silent_web_page(nodes, x, y) => PressTarget::Risky,
        None => PressTarget::Plain,
    }
}

fn execute_aoa_hid_action<T: AoaControlTransport>(
    transport: T,
    act: &str,
    key_chords: &[(u8, u8)],
    buttons: u8,
    dx: i8,
    dy: i8,
    abs_xy: Option<(u16, u16)>,
) -> CoreResult<u16> {
    if act == "start_accessory" {
        let ver = agent_android_protocol::start_accessory_mode(
            &transport,
            &agent_android_protocol::AoaAccessoryIdentity::default(),
        )?;
        return Ok(ver);
    }
    if matches!(act, "abs_touch" | "tap") {
        let (x, y) = abs_xy.ok_or_else(|| {
            CoreError::coded("INVALID_PARAMS", "otg abs_touch/tap missing coordinates.")
        })?;
        let mut pool =
            agent_android_protocol::AoaHidSessionPool::new(transport, Duration::from_secs(30));
        let ver = pool.start_accessory_session()?;
        pool.tap_persistent(x, y)?;
        let _ = pool.close();
        return Ok(ver);
    }
    let mut session = AoaHidSession::new(transport);
    let ver = session.probe_protocol_version()?;
    if act == "key" {
        session.register_keyboard(2)?;
        let up = encode_aoa_keyboard_report(0, &[]);
        for &(mods, usage) in key_chords {
            let down = encode_aoa_keyboard_report(mods, &[usage]);
            session
                .send_keyboard_report(2, &down)
                .map_err(|e| crate::backend::classify_transport_error("OTG key", e))?;
            session
                .send_keyboard_report(2, &up)
                .map_err(|e| crate::backend::classify_transport_error("OTG key release", e))?;
        }
    } else {
        session.register_mouse(AOA_POOL_MOUSE_HID_ID)?;
        let report = encode_aoa_mouse_report(buttons, dx, dy, 0, 0);
        session
            .send_mouse_report(AOA_POOL_MOUSE_HID_ID, &report)
            .map_err(|e| crate::backend::classify_transport_error("OTG mouse", e))?;
        if buttons != 0 {
            let up = encode_aoa_mouse_report(0, 0, 0, 0, 0);
            session
                .send_mouse_report(AOA_POOL_MOUSE_HID_ID, &up)
                .map_err(|e| crate::backend::classify_transport_error("OTG mouse release", e))?;
        }
    }
    session.close()?;
    Ok(ver)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::{AdbBackend, MockAndroidBackend};
    use crate::error::EXIT_POLICY;
    use agent_android_protocol::{AdbClient, AxBounds};

    #[tokio::test]
    async fn otg_key_blocks_embedded_newline_in_messenger_and_reuses_pool_across_actions() {
        let tmp = tempfile::tempdir().unwrap();
        let mock = Arc::new(MockAndroidBackend::new());
        let client = AndroidClient::with_backend(
            mock.clone(),
            None,
            true,
            false,
            false,
            None,
            tmp.path().to_path_buf(),
        );

        // 1. Tap, key, and mouse share the same AOA pool without HID ID collision
        let tap_res = client
            .otg_op("tap", Some("16000,16000"), 0, 0, 0, None)
            .await
            .unwrap();
        assert_eq!(tap_res["ok"], true);
        assert_eq!(tap_res["pool_reused"], false);

        tokio::time::sleep(Duration::from_millis(60)).await;
        let key_res = client
            .otg_op("key", Some("hi"), 0, 0, 0, None)
            .await
            .unwrap();
        assert_eq!(key_res["ok"], true);
        assert_eq!(key_res["pool_reused"], true);

        // The pointer could be resting on the PIN field of this page.
        mock.state.lock().unwrap().custom_ax_xml = Some(
            r#"<hierarchy><node class="android.widget.EditText" password="true" bounds="[48,900][800,1000]"/></hierarchy>"#
                .into(),
        );
        tokio::time::sleep(Duration::from_millis(60)).await;
        let blind_click = client.otg_op("mouse", None, 4, -2, 1, None).await;
        assert_eq!(blind_click.unwrap_err().code(), "APPROVAL_REQUIRED");
        mock.state.lock().unwrap().custom_ax_xml = Some(
            r#"<hierarchy><node text="Home" class="android.widget.TextView" bounds="[0,0][1080,2400]"/></hierarchy>"#
                .into(),
        );
        tokio::time::sleep(Duration::from_millis(60)).await;
        let mouse_res = client.otg_op("mouse", None, 4, -2, 1, None).await.unwrap();
        mock.state.lock().unwrap().custom_ax_xml = None;
        assert_eq!(mouse_res["ok"], true);
        assert_eq!(mouse_res["pool_reused"], true);

        // 2. Embedded newline in messenger app must be blocked by policy
        tokio::time::sleep(Duration::from_millis(60)).await;
        mock.state.lock().unwrap().foreground_package = "com.kakao.talk".into();
        let err = client
            .otg_op("key", Some("hello\n"), 0, 0, 0, None)
            .await
            .unwrap_err();
        assert_eq!(err.code(), "APPROVAL_REQUIRED");
        assert_eq!(err.exit_code(), EXIT_POLICY);
    }

    #[tokio::test]
    async fn otg_tap_enforces_hidden_secure_keypad_and_launcher_blocked_app_guard() {
        let tmp = tempfile::tempdir().unwrap();
        let mock = Arc::new(MockAndroidBackend::new());
        let client = AndroidClient::with_backend(
            mock.clone(),
            None,
            true,
            false,
            false,
            None,
            tmp.path().to_path_buf(),
        )
        .with_blocked_prefixes(vec!["viva.republica.toss".into()]);

        // Inject a launcher icon for user-blocked package prefix at center of 1080x2400 screen
        {
            let mut st = mock.state.lock().unwrap();
            st.foreground_package = "com.google.android.apps.nexuslauncher".into();
            st.custom_ax_xml = Some(
                r#"<?xml version='1.0' encoding='UTF-8' standalone='yes'?>
<hierarchy rotation="0">
  <node index="0" text="viva.republica.toss" resource-id="" class="android.widget.TextView" package="com.google.android.apps.nexuslauncher" content-desc="viva.republica.toss" clickable="true" enabled="true" bounds="[400,1000][700,1400]" />
</hierarchy>"#
                    .into(),
            );
        }
        let launcher_err = client
            .otg_op("tap", Some("16384,16384"), 0, 0, 0, None)
            .await
            .unwrap_err();
        assert_eq!(launcher_err.code(), "BLOCKED_APP_LAUNCHER_TAP");
        assert_eq!(launcher_err.exit_code(), EXIT_POLICY);

        tokio::time::sleep(Duration::from_millis(60)).await;
        // Inject a 10-digit hidden secure keypad (buttons labeled 0..9)
        let mut keypad_xml = String::from(
            r#"<?xml version='1.0' encoding='UTF-8' standalone='yes'?><hierarchy rotation="0">"#,
        );
        for d in 0..10 {
            let x = (d % 3) * 300 + 50;
            let y = 1200 + (d / 3) * 200;
            keypad_xml.push_str(&format!(
                r#"<node index="{d}" text="{d}" resource-id="com.example.shop:id/sec_keypad_{d}" class="android.widget.Button" package="com.example.shop" content-desc="{d}" clickable="true" enabled="true" bounds="[{x},{y}][{},{}]" />"#,
                x + 200,
                y + 150
            ));
        }
        keypad_xml.push_str("</hierarchy>");
        {
            let mut st = mock.state.lock().unwrap();
            st.foreground_package = "com.example.shop".into();
            st.custom_ax_xml = Some(keypad_xml);
        }
        let kp_err = client
            .otg_op("tap", Some("5000,20000"), 0, 0, 0, None)
            .await
            .unwrap_err();
        assert_eq!(kp_err.code(), "HIDDEN_KEYPAD_BLOCKED");
        assert_eq!(kp_err.exit_code(), EXIT_POLICY);
        let _ = AxBounds::default();
    }

    #[tokio::test]
    async fn recover_orphaned_settings_preserves_unrestored_entries_when_device_offline() {
        let tmp = tempfile::tempdir().unwrap();
        let journal = crate::state_journal::SettingsJournal::new(tmp.path());
        journal
            .record_keep_awake("OFFLINE-DEV", Some("0".into()), Some("60000".into()))
            .unwrap();
        journal.record_display_power("OFFLINE-DEV", 0).unwrap();

        // Offline AdbBackend pointing to nonexistent adb binary fails all restores
        let offline_backend = Arc::new(AdbBackend::new(
            AdbClient::new(Some(PathBuf::from("/nonexistent-adb-offline-test"))),
            tmp.path().to_path_buf(),
            false,
        ));
        let offline_client = AndroidClient::with_backend(
            offline_backend,
            Some("OFFLINE-DEV".into()),
            true,
            false,
            false,
            None,
            tmp.path().to_path_buf(),
        );
        let res = offline_client.recover_orphaned_settings().await;
        assert_eq!(res["recovered_devices"].as_array().unwrap().len(), 0);
        assert_eq!(res["pending_remaining"], 1);
        // Journal entries MUST still exist on disk for future recovery
        let pending = journal.try_pending().unwrap();
        assert!(pending.contains_key("OFFLINE-DEV"));
        assert_eq!(
            pending["OFFLINE-DEV"].display_power_off.as_deref(),
            Some(&[0][..])
        );

        // Once a working backend is available, recovery succeeds and clears the journal
        let mock_client = AndroidClient::mock(true, false, false, None, Some(tmp.path()));
        let res2 = mock_client.recover_orphaned_settings().await;
        assert_eq!(res2["recovered_devices"].as_array().unwrap().len(), 1);
        assert_eq!(res2["pending_remaining"], 0);
        assert!(journal.pending().is_empty());
    }
}
