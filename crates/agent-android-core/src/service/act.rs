//! Mutating touch, text, gesture, and secret-injection actions plus batch execution.

use std::path::Path;
use std::time::Duration;

use agent_android_protocol::{
    AxBounds, AxNode, HID_MOUSE_BTN_BACK, HID_MOUSE_BTN_FORWARD, HID_MOUSE_BTN_LEFT,
    HID_MOUSE_BTN_MIDDLE, HID_MOUSE_BTN_RIGHT, KEYCODE_ESCAPE, KeyStroke, ScreenGeometry,
    SliderConfig, SliderController, SliderGeometry, SliderOutcome, directional_swipe_coords,
    resolve_key_spec, scroll_swipe_coords,
};
use agent_android_vision::{CoordinateSpace, visual_top_banner_hint};
use serde_json::{Map, Value, json};

use super::*;
use crate::error::{CoreError, CoreResult, Outcome};
use crate::journal::JournalRecordExtras;
use crate::policy::{
    ApprovalPolicyMode, BlockedAppTapGuard, ControlPolicy, TapRisk, detect_hidden_secure_keypad,
    inspect_tap_risk_with_packages, match_financial_action_label,
    match_irreversible_destructive_label, sensitive_packages_by_area,
};
use crate::privacy::{RedactionMode, privacy_mode_env_enabled, redact_ax_nodes};
use crate::runtime_paths::validate_mcp_output_path;
use crate::secrets::{SecretAccessScope, ZeroizingSecret, validate_secret_alias};
use crate::selector::SelectorQuery;
use crate::state_journal::zen_mode_to_dnd_name;
use agent_android_protocol::DeviceStatus;

impl AndroidClient {
    pub(super) fn enforce_control_enabled_and_not_paused(&self, action: &str) -> CoreResult<()> {
        if !self.policy.allow_control {
            return Err(CoreError::policy(
                "CONTROL_DISABLED",
                format!(
                    "Mutating action '{action}' refused in read-only mode. Pass --allow-control or set {}=1.",
                    crate::policy::CONTROL_ENV_VAR
                ),
            ));
        }
        if self.policy.is_paused() {
            return Err(CoreError::policy_with_details(
                "PAUSED_BY_HUMAN",
                "AI control is paused for human takeover. Run `agent-android resume` in a local terminal when ready.",
                json!({ "reason": self.policy.pause_reason() }),
            ));
        }
        Ok(())
    }

    pub async fn pull(
        &self,
        remote_path: &str,
        local_path: &Path,
        serial: Option<&str>,
        overwrite: bool,
    ) -> CoreResult<Value> {
        let res = self
            .backend
            .pull_file(remote_path, local_path, self.eff_serial(serial), overwrite)
            .await?;
        Ok(json!({
            "ok": true,
            "outcome": Outcome::Done.as_str(),
            "remote_path": res.remote_path,
            "local_path": res.local_path,
            "size_bytes": res.size_bytes,
            "mode": res.mode,
        }))
    }

    /// Execute a policy-checked mutating action (`tap`, `swipe`, `scroll`, `type_text`,
    /// `fill`, `press_key`, `press_button`, `home`, `back`, `rotate`, `launch_app`,
    /// `terminate_app`, `push_file`, `dnd`, `display_power`).
    ///
    /// Refuses with `SESSION_TAINTED` while the session is tainted, fences `control_epoch`
    /// (`EPOCH_MISMATCH`), journals a redacted outcome (never typed text) and taints the session
    /// whenever the outcome is `unknown`.
    pub async fn act(&self, req: &AndroidAction) -> CoreResult<Value> {
        let started = Instant::now();
        let act_name = normalize_action_name(&req.action);
        let mut res = match self.preflight_mutation_for_serial(
            req.serial.as_deref(),
            req.control_epoch,
            req.session_key.as_deref(),
        ) {
            Ok(()) => self.act_inner(req).await,
            Err(err) => Err(err),
        };
        if let Ok(ref mut val) = res {
            let human_msgs = self.steering.drain().unwrap_or_default();
            if !human_msgs.is_empty()
                && let Some(map) = val.as_object_mut()
            {
                map.insert("human_said".into(), serde_json::to_value(&human_msgs)?);
            }
        }
        let target = req
            .element_ref
            .clone()
            .or_else(|| req.selector.as_ref().map(|_| "selector".to_string()))
            .or_else(|| match (req.x, req.y) {
                (Some(_), Some(_)) => Some("point".to_string()),
                _ => None,
            });
        let extras = JournalRecordExtras {
            request_id: req.request_id.clone(),
            args_summary: Some(summarize_action_args(req)),
            ax_diff_summary: res.as_ref().ok().and_then(|v| {
                v.get("observation").and_then(|o| o.get("diff")).map(|d| {
                    let added = d
                        .get("added")
                        .and_then(Value::as_array)
                        .map(Vec::len)
                        .unwrap_or(0);
                    let removed = d
                        .get("removed")
                        .and_then(Value::as_array)
                        .map(Vec::len)
                        .unwrap_or(0);
                    format!("+{added}/-{removed}")
                })
            }),
            thumbnail_b64: res.as_ref().ok().and_then(|v| {
                v.get("observation")
                    .and_then(|o| o.get("thumbnail_b64"))
                    .and_then(Value::as_str)
                    .map(ToString::to_string)
            }),
        };
        self.finish_mutation_with_extras_for_serial(
            &act_name,
            target,
            req.package.clone(),
            req.serial.as_deref(),
            req.control_epoch,
            started,
            &res,
            extras,
        );
        res
    }

    /// Inner `act` pipeline (policy gates + backend dispatch) without taint/journal bookkeeping.
    pub(super) async fn act_inner(&self, req: &AndroidAction) -> CoreResult<Value> {
        let act_name = normalize_action_name(&req.action);
        let serial_opt = self.eff_serial(req.serial.as_deref());

        // Control lock admission check
        self.control_lock
            .check_admitted(req.session_key.as_deref())?;

        // Stale-screen & takeover-generation guard when caller pins `observation_id`
        if let Some(ref pinned_id) = req.observation_id {
            let (current, obs_takeover_gen) = {
                let guard = self.last_obs.lock().unwrap_or_else(|e| e.into_inner());
                (
                    guard.as_ref().map(|o| o.observation_id.clone()),
                    guard.as_ref().map(|o| o.takeover_gen),
                )
            };
            if current.as_deref() != Some(pinned_id.as_str()) {
                return Err(CoreError::with_details(
                    "STALE_OBSERVATION",
                    format!(
                        "Pinned observation_id '{pinned_id}' does not match latest observation ({current:?})."
                    ),
                    Some("Call `observe` again before acting on stale coordinates/refs.".into()),
                    json!({ "expected": pinned_id, "latest": current }),
                ));
            }
            if let Some(tg) = obs_takeover_gen {
                self.takeover_guard.validate_observation_generation(tg)?;
            }
        }

        // Atomic `request_id` reservation guard (`InFlight` -> `Done` | `UnknownRecorded`;
        // released ONLY on `Outcome::NotSent`, panic-safe & cancellation-safe via Drop).
        let args_sha256 = hash_action_args(req);
        let reserved_req_id = self
            .policy
            .reserve_request_id(req.request_id.as_deref(), &args_sha256)?;
        struct RequestIdGuard<'a> {
            policy: &'a ControlPolicy,
            request_id: Option<&'a str>,
            active: bool,
        }
        impl<'a> RequestIdGuard<'a> {
            fn commit(mut self, outcome: Outcome) {
                if self.active {
                    self.policy.finalize_request_id(self.request_id, outcome);
                    self.active = false;
                }
            }
        }
        impl Drop for RequestIdGuard<'_> {
            fn drop(&mut self) {
                if self.active {
                    self.policy
                        .finalize_request_id(self.request_id, Outcome::NotSent);
                }
            }
        }
        let req_id_guard = RequestIdGuard {
            policy: &self.policy,
            request_id: req.request_id.as_deref(),
            active: reserved_req_id,
        };

        // Allow receipt-bearing requests through static preflight so `evaluate_risky_action_gate`
        // performs cryptographic single-use receipt verification under `BrokerRequired` / `ConfirmFlag`.
        let effective_confirm = req.confirm_risky || req.approval_receipt.is_some();

        // For `press_button`, NEVER allow caller-supplied `req.label` to spoof an escape button
        // (`home`/`sleep`/`recents`) to bypass `strict_block` / `BLOCKED_SENSITIVE_APP`.
        let initial_label: Option<String> = if act_name == "press_button" {
            req.button.clone()
        } else {
            req.label.clone()
        };

        // Fail-closed static policy preflight BEFORE ANY backend call (`banner_guard`, IME,
        // `get_status`, `get_foreground_state`, `dump_ax_tree`, etc.): ZERO device mutations!
        if let Err(err) = self.policy.check_action_preflight(
            &act_name,
            req.package.as_deref(),
            &[],
            initial_label.as_deref(),
            req.uri.as_deref(),
            effective_confirm,
        ) {
            // Under `BrokerRequired`, defer `APPROVAL_RECEIPT_REQUIRED` to `evaluate_risky_action_gate`
            // so receipts can be verified or a pending `ApprovalCard` can be auto-enqueued with live context.
            if err.code() != "APPROVAL_RECEIPT_REQUIRED" {
                let early_risk = self.policy.assess_action_risk_with_uri(
                    &act_name,
                    req.package.as_deref(),
                    &[],
                    initial_label.as_deref(),
                    req.uri.as_deref(),
                );
                self.policy.record_policy_refusal();
                req_id_guard.commit(Outcome::NotSent);
                self.policy.record_audit_with_risk(
                    &act_name,
                    &sanitized_audit_params(req),
                    Outcome::NotSent.as_str(),
                    false,
                    Some(err.code()),
                    early_risk.category,
                    early_risk.level,
                );
                return Err(err);
            }
        }

        // Fail-closed MCP `push_file` local_path confinement BEFORE touching rate limits or backend.
        let confined_push_local_path = if act_name == "push_file" && req.restrict_output_to_runtime
        {
            let lp = req.local_path.as_deref().ok_or_else(|| {
                CoreError::coded("INVALID_PARAMS", "push_file requires `local_path`.")
            })?;
            let uploads_dir = self.runtime_dir.join("uploads");
            match validate_mcp_output_path(lp, &uploads_dir, "") {
                Ok(p) => Some(p),
                Err(err) => {
                    self.policy.record_policy_refusal();
                    req_id_guard.commit(Outcome::NotSent);
                    self.policy.record_audit_with_risk(
                        &act_name,
                        &sanitized_audit_params(req),
                        Outcome::NotSent.as_str(),
                        false,
                        Some(err.code()),
                        None,
                        crate::policy::RiskLevel::Block,
                    );
                    return Err(err);
                }
            }
        } else {
            None
        };

        // Gather live foreground state (read-only) and enforce foreground sensitive/scope gates
        // BEFORE any statusbar/banner/IME touch.
        let fg_pkgs = match self.backend.get_foreground_state(serial_opt).await {
            Ok(fg) => fg.visible_packages,
            Err(_) => Vec::new(),
        };
        if let Err(err) = self.policy.check_action_preflight(
            &act_name,
            req.package.as_deref(),
            &fg_pkgs,
            initial_label.as_deref(),
            req.uri.as_deref(),
            effective_confirm,
        ) {
            if err.code() != "APPROVAL_RECEIPT_REQUIRED" {
                let fg_risk = self.policy.assess_action_risk_with_uri(
                    &act_name,
                    req.package.as_deref(),
                    &fg_pkgs,
                    initial_label.as_deref(),
                    req.uri.as_deref(),
                );
                self.policy.record_policy_refusal();
                req_id_guard.commit(Outcome::NotSent);
                self.policy.record_audit_with_risk(
                    &act_name,
                    &sanitized_audit_params(req),
                    Outcome::NotSent.as_str(),
                    false,
                    Some(err.code()),
                    fg_risk.category,
                    fg_risk.level,
                );
                return Err(err);
            }
        }

        // Read-only call-guard check (cached for banner_guard after policy passes)
        let mut cached_status: Option<DeviceStatus> = None;
        if req.call_guard {
            if let Ok(st) = self.backend.get_status(serial_opt).await {
                if st.in_call {
                    self.policy.record_policy_refusal();
                    req_id_guard.commit(Outcome::NotSent);
                    return Err(CoreError::policy_with_details(
                        "INCOMING_CALL_ACTIVE",
                        format!(
                            "Aborted '{act_name}' because a phone/VoIP call is active ({}).",
                            st.call.state
                        ),
                        serde_json::to_value(&st.call)?,
                    ));
                }
                cached_status = Some(st);
            }
        }

        // Read-only target resolution BEFORE policy check so risky-label / overlay / irreversible gates see it!
        let mut resolved_xy: Option<(i32, i32)> = None;
        let mut resolved_label: Option<String> = initial_label;
        let mut resolved_ax_nodes: Vec<AxNode> = Vec::new();
        let mut resolved_target_idx: Option<usize> = None;
        let mut resolved_ime_bounds: Option<AxBounds> = None;
        let mut target_from_raw_coords = false;
        let mut pinned_el_for_banner_recheck: Option<agent_android_vision::UiElement> = None;
        let mut multi_touch_points: Vec<(i32, i32)> = Vec::new();

        if matches!(
            act_name.as_str(),
            "tap" | "double_tap" | "long_press" | "fill" | "set_slider"
        ) {
            if let Some(ref raw_ref) = req.element_ref {
                // Support generation-pinned refs (`@e3-s2` -> base `@e3`, pinned gen `2`)
                // as well as plain `@e3`, failing closed on stale pinned generations!
                let (base_ref, pinned_gen) = parse_generation_pinned_ref(raw_ref);
                let (found, cached_nodes, actual_gen, obs_takeover_gen, cached_ime) = {
                    let guard = self.last_obs.lock().unwrap_or_else(|e| e.into_inner());
                    let actual_gen = guard.as_ref().map(|o| o.refs_generation);
                    let obs_takeover_gen = guard.as_ref().map(|o| o.takeover_gen);
                    let found = guard.as_ref().and_then(|o| {
                        o.elements
                            .iter()
                            .find(|e| e.element_ref.eq_ignore_ascii_case(base_ref))
                            .cloned()
                    });
                    let nodes = guard
                        .as_ref()
                        .map(|o| o.ax_nodes.clone())
                        .unwrap_or_default();
                    let ime = guard.as_ref().and_then(|o| o.ime_bounds);
                    (found, nodes, actual_gen, obs_takeover_gen, ime)
                };
                if let Some(tg) = obs_takeover_gen {
                    self.takeover_guard.validate_observation_generation(tg)?;
                }
                if let (Some(want_gen), Some(cur_gen)) = (pinned_gen, actual_gen) {
                    if want_gen != cur_gen {
                        return Err(CoreError::with_details(
                            "STALE_REF_GENERATION",
                            format!(
                                "Pinned ref '{raw_ref}' belongs to generation s{want_gen}, but latest observation is s{cur_gen}; re-observe first."
                            ),
                            None,
                            json!({
                                "stale_cause": "generation_mismatch",
                                "expected_generation": want_gen,
                                "actual_generation": cur_gen,
                            }),
                        ));
                    }
                }
                let el = found.ok_or_else(|| {
                    let cause = self.ref_stabilizer.lock().unwrap_or_else(|e| e.into_inner()).classify_missing(base_ref);
                    CoreError::with_details(
                        "ELEMENT_NOT_FOUND",
                        format!("Element ref '{raw_ref}' not found in latest observation ({cause}); run `observe` first."),
                        None,
                        json!({ "stale_cause": cause, "ref": raw_ref }),
                    )
                })?;

                // Re-verify live AX coordinates on live devices (TOCTOU guard — fail closed if vanished)
                if !self.is_mock() && req.display_id.is_none() {
                    if let Ok((live_ax, _)) = self
                        .backend
                        .dump_ax_tree(
                            serial_opt,
                            false,
                            false,
                            req.display_id,
                            Some(Duration::from_secs(5)),
                        )
                        .await
                    {
                        resolved_ime_bounds = live_ax.ime_bounds;
                        let (live_pt, live_idx) =
                            resolve_live_ref_match(raw_ref, &el, &live_ax.nodes)?;
                        resolved_xy = Some(live_pt);
                        resolved_target_idx = Some(live_idx);
                        resolved_ax_nodes = live_ax.nodes;
                    } else {
                        resolved_xy = Some(el.center);
                        resolved_ax_nodes = cached_nodes;
                        resolved_ime_bounds = cached_ime;
                    }
                } else {
                    if let Some(idx) = find_matching_live_node(&el, &cached_nodes) {
                        resolved_xy = Some(pick_unoccluded_tap_point(&cached_nodes, idx));
                        resolved_target_idx = Some(idx);
                    } else {
                        resolved_xy = Some(el.center);
                    }
                    resolved_ax_nodes = cached_nodes;
                    resolved_ime_bounds = cached_ime;
                }
                if resolved_label.is_none() {
                    resolved_label = Some(el.label.clone());
                }
                pinned_el_for_banner_recheck = Some(el);
            } else if let Some(ref sel_val) = req.selector {
                let q = SelectorQuery::parse_value(sel_val)?;
                let (ax, _) = self
                    .backend
                    .dump_ax_tree(
                        serial_opt,
                        false,
                        false,
                        req.display_id,
                        Some(Duration::from_secs(10)),
                    )
                    .await?;
                resolved_ime_bounds = ax.ime_bounds;
                let first_idx = {
                    // Fail closed on an ambiguous selector instead of tapping the first node in
                    // document order: `{"id": "send"}` must never resolve to `resend_code`.
                    let target = q.find_unique(&ax.nodes, "tap target")?;
                    ax.nodes.iter().position(|n| std::ptr::eq(n, target))
                };
                if let Some(idx) = first_idx {
                    resolved_xy = Some(pick_unoccluded_tap_point(&ax.nodes, idx));
                    if resolved_label.is_none() {
                        resolved_label = Some(ax.nodes[idx].label.clone());
                    }
                    resolved_target_idx = Some(idx);
                }
                resolved_ax_nodes = ax.nodes;
            } else if let (Some(rx), Some(ry)) = (req.x, req.y) {
                target_from_raw_coords = true;
                let geom = self
                    .backend
                    .get_geometry(serial_opt, req.display_id)
                    .await?;
                let space = CoordinateSpace::parse(req.coord_space.as_deref().unwrap_or("pixel"))?;
                let (pt, _phys_pt) = resolve_rotated_point(rx, ry, space, geom)?;
                resolved_xy = Some(pt);
                // Always fetch fresh live AX nodes before coordinate taps (falling back to cached
                // `last_obs` only if live dump fails) so `BlockedAppTapGuard`, `inspect_tap_risk`,
                // `detect_hidden_secure_keypad`, and IME-occlusion guard cannot be bypassed by stale `last_obs`.
                let (cached, cached_ime) = {
                    let guard = self.last_obs.lock().unwrap_or_else(|e| e.into_inner());
                    (
                        guard
                            .as_ref()
                            .map(|o| o.ax_nodes.clone())
                            .unwrap_or_default(),
                        guard.as_ref().and_then(|o| o.ime_bounds),
                    )
                };
                if let Ok((ax, _)) = self
                    .backend
                    .dump_ax_tree(
                        serial_opt,
                        false,
                        false,
                        req.display_id,
                        Some(Duration::from_secs(5)),
                    )
                    .await
                    && !ax.nodes.is_empty()
                {
                    resolved_ime_bounds = ax.ime_bounds;
                    resolved_ax_nodes = ax.nodes;
                } else if !cached.is_empty() && req.display_id.is_none() {
                    resolved_ax_nodes = cached;
                    resolved_ime_bounds = cached_ime;
                }
                if let Some((tx, ty)) = resolved_xy {
                    let (idx, node_lbl, _node_pkg) =
                        resolve_node_at_point(&resolved_ax_nodes, tx, ty);
                    resolved_target_idx = idx;
                    if resolved_label.is_none() {
                        resolved_label = node_lbl;
                    }
                }
            } else if let Some(ref lbl) = req.label {
                let q = SelectorQuery::parse_str(lbl)?;
                let (ax, _) = self
                    .backend
                    .dump_ax_tree(
                        serial_opt,
                        false,
                        false,
                        req.display_id,
                        Some(Duration::from_secs(10)),
                    )
                    .await?;
                resolved_ime_bounds = ax.ime_bounds;
                let first_idx = {
                    let target = q.find_unique(&ax.nodes, &format!("label '{lbl}'"))?;
                    ax.nodes.iter().position(|n| std::ptr::eq(n, target))
                };
                if let Some(idx) = first_idx {
                    resolved_xy = Some(pick_unoccluded_tap_point(&ax.nodes, idx));
                    resolved_target_idx = Some(idx);
                }
                resolved_ax_nodes = ax.nodes;
            }
        } else if matches!(act_name.as_str(), "multi_touch" | "uhid_mouse") {
            let eff_display = if act_name == "multi_touch" {
                req.touch_plan
                    .as_ref()
                    .and_then(|p| p.display_id)
                    .or(req.display_id)
            } else {
                req.display_id
            };
            if act_name == "multi_touch" {
                if let Some(ref plan) = req.touch_plan {
                    for step in &plan.steps {
                        let pt = (step.x, step.y);
                        if !multi_touch_points.contains(&pt) {
                            multi_touch_points.push(pt);
                        }
                    }
                    if let Some(&first) = multi_touch_points.first() {
                        resolved_xy = Some(first);
                    }
                }
            } else if let (Some(rx), Some(ry)) = (req.x, req.y) {
                let geom = self.backend.get_geometry(serial_opt, eff_display).await?;
                let space = CoordinateSpace::parse(req.coord_space.as_deref().unwrap_or("pixel"))?;
                let (pt, _) = resolve_rotated_point(rx, ry, space, geom)?;
                resolved_xy = Some(pt);
            }
            let (cached, cached_ime) = {
                let guard = self.last_obs.lock().unwrap_or_else(|e| e.into_inner());
                (
                    guard
                        .as_ref()
                        .map(|o| o.ax_nodes.clone())
                        .unwrap_or_default(),
                    guard.as_ref().and_then(|o| o.ime_bounds),
                )
            };
            if let Ok((ax, _)) = self
                .backend
                .dump_ax_tree(
                    serial_opt,
                    false,
                    false,
                    eff_display,
                    Some(Duration::from_secs(5)),
                )
                .await
                && !ax.nodes.is_empty()
            {
                resolved_ime_bounds = ax.ime_bounds;
                resolved_ax_nodes = ax.nodes;
            } else if !cached.is_empty() && eff_display.is_none() {
                resolved_ax_nodes = cached;
                resolved_ime_bounds = cached_ime;
            }
            if let Some((tx, ty)) = resolved_xy {
                let (idx, node_lbl, _node_pkg) = resolve_node_at_point(&resolved_ax_nodes, tx, ty);
                resolved_target_idx = idx;
                if resolved_label.is_none() {
                    resolved_label = node_lbl;
                }
            }
        }

        // Merge split-screen / floating sensitive packages (>= 15% screen area) into fg_pkgs
        // so banking overlays are blocked even when mCurrentFocus is another window.
        let mut effective_fg_pkgs = fg_pkgs.clone();
        if !resolved_ax_nodes.is_empty() {
            let (sw, sh) = self
                .last_obs
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .as_ref()
                .map(|o| (o.width, o.height))
                .filter(|&(w, h)| w > 0 && h > 0)
                .unwrap_or((1080, 2400));
            for (pkg, _ratio) in
                sensitive_packages_by_area(&self.policy, &resolved_ax_nodes, sw, sh, 0.15)
            {
                if !effective_fg_pkgs
                    .iter()
                    .any(|p| p.eq_ignore_ascii_case(&pkg))
                {
                    effective_fg_pkgs.push(pkg);
                }
            }
        }

        // Inspect AX container/child scope BEFORE policy check so even unlabeled icons or raw `(x, y)`
        // taps, `set_slider`, `multi_touch`, and `uhid_mouse` over irreversible ("Factory reset"),
        // financial ("송금"/"Transfer"), or <15%-area sensitive overlays feed the monotonic risk ladder!
        let (tap_risk, scope_packages): (Option<TapRisk>, Vec<String>) = if act_name
            == "multi_touch"
        {
            let mut best_risk: Option<TapRisk> = None;
            let mut best_prio = 0u8;
            let mut all_pkgs: Vec<String> = Vec::new();
            for &(px, py) in &multi_touch_points {
                let (r, pkgs) = inspect_tap_risk_with_packages(&resolved_ax_nodes, px, py, None);
                for p in pkgs {
                    if !all_pkgs.iter().any(|x| x.eq_ignore_ascii_case(&p)) {
                        all_pkgs.push(p);
                    }
                }
                if let Some(tr) = r {
                    let prio = if match_irreversible_destructive_label(&tr.matched).is_some() {
                        3
                    } else if match_financial_action_label(&tr.matched).is_some() {
                        2
                    } else {
                        1
                    };
                    if prio > best_prio {
                        best_prio = prio;
                        best_risk = Some(tr);
                    }
                }
            }
            (best_risk, all_pkgs)
        } else if matches!(
            act_name.as_str(),
            "tap" | "double_tap" | "long_press" | "fill" | "set_slider" | "uhid_mouse"
        ) {
            if let Some((tx, ty)) = resolved_xy {
                let target_node = resolved_target_idx.and_then(|i| resolved_ax_nodes.get(i));
                inspect_tap_risk_with_packages(&resolved_ax_nodes, tx, ty, target_node)
            } else {
                (None, Vec::new())
            }
        } else {
            (None, Vec::new())
        };
        // P0-CO-05: Merge ALL unique packages from `inspect_tap_risk`'s scope into `effective_fg_pkgs`
        for pkg in scope_packages {
            if !effective_fg_pkgs
                .iter()
                .any(|p| p.eq_ignore_ascii_case(&pkg))
            {
                effective_fg_pkgs.push(pkg);
            }
        }
        if let Some(ref tr) = tap_risk {
            if resolved_label.is_none()
                || match_irreversible_destructive_label(&tr.matched).is_some()
                || match_financial_action_label(&tr.matched).is_some()
            {
                if tr.kind == "risky_label" {
                    resolved_label = Some(tr.matched.clone());
                }
            }
        }
        // Unconditionally bind `press_button` label to `req.button` so caller-supplied `req.label`
        // can never spoof an escape action (`home`/`sleep`/`recents`).
        if act_name == "press_button" {
            resolved_label = req.button.clone();
        }

        // Assess monotonic `(floor, ceiling)` risk for both enforcement and redacted audit logging
        let risk_assessment = self.policy.assess_action_risk_with_uri(
            &act_name,
            req.package.as_deref(),
            &effective_fg_pkgs,
            resolved_label.as_deref(),
            req.uri.as_deref(),
        );

        // Enforce ALL fail-closed ControlPolicy gates STRICTLY BEFORE any banner_guard or IME dismissal
        let mut policy_res = self.policy.check_action(
            &act_name,
            req.package.as_deref(),
            &effective_fg_pkgs,
            resolved_label.as_deref(),
            req.uri.as_deref(),
            effective_confirm,
        );
        let mut rate_limit_deferred = false;
        if let Err(ref err) = policy_res {
            if err.code() == "APPROVAL_RECEIPT_REQUIRED" {
                rate_limit_deferred = true;
                policy_res = Ok(());
            }
        }
        let dangerous_key_hit =
            check_dangerous_key_or_messenger_submit(&act_name, req, &effective_fg_pkgs);
        let dangerous_key_triggered = dangerous_key_hit.is_some();
        // P0-CO-06: Dangerous hardware keycodes & messenger ENTER/submit require approval
        if policy_res.is_ok()
            && matches!(self.policy.approval_mode, ApprovalPolicyMode::ConfirmFlag)
            && !effective_confirm
        {
            if let Some(danger_err) = dangerous_key_hit {
                policy_res = Err(danger_err);
            }
        }
        let tap_risk_triggered = matches!(
            act_name.as_str(),
            "tap"
                | "double_tap"
                | "long_press"
                | "fill"
                | "set_slider"
                | "multi_touch"
                | "uhid_mouse"
        ) && tap_risk.is_some();
        // Additionally enforce AX container/child scope & Settings toggles when `!effective_confirm`
        if policy_res.is_ok()
            && matches!(self.policy.approval_mode, ApprovalPolicyMode::ConfirmFlag)
            && !effective_confirm
            && tap_risk_triggered
        {
            if let Some(risk) = tap_risk {
                policy_res = Err(CoreError::policy_with_details(
                    "APPROVAL_REQUIRED",
                    format!(
                        "Action '{act_name}' targets risky control ({}: {:?}); pass --confirm-risky to proceed.",
                        risk.kind, risk.matched
                    ),
                    json!({
                        "risk_kind": risk.kind,
                        "matched": risk.matched,
                        "package": risk.package,
                    }),
                ));
            }
        }
        // Hard ban on launcher/home-screen taps targeting blocked financial/sensitive apps.
        if policy_res.is_ok()
            && matches!(
                act_name.as_str(),
                "tap"
                    | "double_tap"
                    | "long_press"
                    | "fill"
                    | "set_slider"
                    | "multi_touch"
                    | "uhid_mouse"
            )
        {
            let launcher_guard = BlockedAppTapGuard::from_policy(&self.policy);
            let fg_pkg_opt = fg_pkgs.first().map(String::as_str);
            let target_node_pkg = resolved_target_idx
                .and_then(|i| resolved_ax_nodes.get(i))
                .map(|n| n.package.as_str())
                .filter(|p| !p.is_empty());
            let target_pkg_opt = req.package.as_deref().or(target_node_pkg);
            policy_res = launcher_guard.check_launcher_tap_blocked(
                fg_pkg_opt,
                resolved_label.as_deref(),
                target_pkg_opt,
            );
            // Also check live AX node label/package at raw coordinate point(s) so caller-supplied
            // `req.label` cannot mask a launcher tap on a blocked app icon.
            if policy_res.is_ok()
                && let Some((tx, ty)) = resolved_xy
            {
                let (_, pt_lbl, pt_pkg) = resolve_node_at_point(&resolved_ax_nodes, tx, ty);
                policy_res = launcher_guard.check_launcher_tap_blocked(
                    fg_pkg_opt,
                    pt_lbl.as_deref(),
                    req.package.as_deref().or(pt_pkg.as_deref()),
                );
            }
            if policy_res.is_ok() && act_name == "multi_touch" {
                for &(px, py) in &multi_touch_points {
                    let (_, pt_lbl, pt_pkg) = resolve_node_at_point(&resolved_ax_nodes, px, py);
                    if let Err(e) = launcher_guard.check_launcher_tap_blocked(
                        fg_pkg_opt,
                        pt_lbl.as_deref(),
                        req.package.as_deref().or(pt_pkg.as_deref()),
                    ) {
                        policy_res = Err(e);
                        break;
                    }
                }
            }
        }
        // Refuse automation when a hidden or scrambled secure numeric keypad is present.
        if policy_res.is_ok()
            && !resolved_ax_nodes.is_empty()
            && matches!(
                act_name.as_str(),
                "tap"
                    | "double_tap"
                    | "long_press"
                    | "fill"
                    | "type_text"
                    | "set_slider"
                    | "multi_touch"
                    | "uhid_mouse"
            )
        {
            policy_res = detect_hidden_secure_keypad(&resolved_ax_nodes);
        }
        // Enforce `ApprovalPolicyMode` (`ConfirmFlag` | `BrokerRequired` | `DenyAll`) via
        // `evaluate_risky_action_gate` whenever an action is risky or carries an `ApprovalReceipt`.
        let action_is_risky = matches!(
            risk_assessment.level,
            crate::policy::RiskLevel::Confirm
                | crate::policy::RiskLevel::TakeOver
                | crate::policy::RiskLevel::Block
        ) || tap_risk_triggered
            || dangerous_key_triggered;
        if policy_res.is_ok() && (action_is_risky || req.approval_receipt.is_some()) {
            let mut args_req = req.clone();
            args_req.approval_token = None;
            args_req.approval_receipt = None;
            let args_val = serde_json::to_value(&args_req).unwrap_or(Value::Null);
            let dev_id = self.effective_quarantine_serial(req.serial.as_deref());
            let lease_id = req.control_epoch.map(|e| e.to_string()).unwrap_or_default();
            let sess_id = req.session_key.as_deref().unwrap_or("");
            let expected_pkg = req
                .package
                .as_deref()
                .or_else(|| effective_fg_pkgs.first().map(String::as_str))
                .unwrap_or("");
            let binding = crate::approval::ApprovalBinding::new(
                sess_id, &dev_id, &lease_id, &act_name, &args_val,
            );
            let expected_action_digest =
                crate::approval::approval_action_digest(&binding, expected_pkg);
            let current_epoch = req
                .control_epoch
                .unwrap_or_else(|| self.effective_current_epoch().unwrap_or(0));
            if let Err(e) = crate::policy::evaluate_risky_action_gate(
                self.policy.approval_mode,
                req.confirm_risky,
                Some(&self.approval_broker),
                req.approval_receipt.as_ref(),
                &expected_action_digest,
                expected_pkg,
                current_epoch,
            ) {
                if self.policy.approval_mode == ApprovalPolicyMode::BrokerRequired
                    && e.code() == "APPROVAL_RECEIPT_REQUIRED"
                {
                    let pkg_display = if expected_pkg.is_empty() {
                        "device"
                    } else {
                        expected_pkg
                    };
                    let summary = if let Some(ref matched) = risk_assessment.matched {
                        format!("Approve '{act_name}' ({matched}) on {pkg_display}")
                    } else {
                        format!("Approve risky '{act_name}' on {pkg_display}")
                    };
                    let card = self.approval_broker.find_or_request_approval(
                        sess_id, &dev_id, &lease_id, &act_name, &args_val, summary, None, false,
                    );
                    policy_res = Err(CoreError::policy_with_details(
                        "APPROVAL_RECEIPT_REQUIRED",
                        format!(
                            "Approval policy mode `broker_required` requires operator approval for card '{}'; approve via `agent-android approvals` or `serve-mirror` and retry with the minted ApprovalReceipt.",
                            card.card_id
                        ),
                        json!({
                            "approval_mode": self.policy.approval_mode.as_str(),
                            "card_id": card.card_id,
                            "expected_package": expected_pkg,
                            "package": expected_pkg,
                            "expires_at_ms": card.expires_at_ms,
                            "action_digest": expected_action_digest,
                            "binding_digest": card.binding_digest,
                            "control_epoch": current_epoch,
                        }),
                    ));
                } else {
                    policy_res = Err(e);
                }
            }
        }
        // Validate single-use human approval token when provided.
        if policy_res.is_ok() {
            if let Some(token) = req
                .approval_token
                .as_deref()
                .map(str::trim)
                .filter(|t| !t.is_empty())
            {
                let mut args_req = req.clone();
                args_req.approval_token = None;
                args_req.approval_receipt = None;
                let args_val = serde_json::to_value(&args_req).unwrap_or(Value::Null);
                let dev_id = self.effective_quarantine_serial(req.serial.as_deref());
                let lease_id = req.control_epoch.map(|e| e.to_string()).unwrap_or_default();
                let sess_id = req.session_key.as_deref().unwrap_or("");
                if let Err(e) = self
                    .approval_broker
                    .consume_token(token, sess_id, &dev_id, &lease_id, &act_name, &args_val)
                {
                    policy_res = Err(e);
                }
            }
        }
        // Enforce deferred rate limit after receipt verification so `approval_receipt` can NEVER
        // bypass `min_action_interval_ms`.
        if policy_res.is_ok() && rate_limit_deferred {
            if let Err(e) = self.policy.enforce_rate_limit() {
                policy_res = Err(e);
            }
        }
        if let Err(err) = policy_res {
            self.policy.record_policy_refusal();
            req_id_guard.commit(Outcome::NotSent);
            self.policy.record_audit_with_risk(
                &act_name,
                &sanitized_audit_params(req),
                Outcome::NotSent.as_str(),
                false,
                Some(err.code()),
                risk_assessment.category,
                risk_assessment.level,
            );
            return Err(err);
        }

        if self.policy.dry_run {
            req_id_guard.commit(Outcome::NotSent);
            let out = json!({
                "ok": true,
                "outcome": Outcome::Done.as_str(),
                "dry_run": true,
                "action": act_name,
                "resolved_xy": resolved_xy,
                "risk_category": risk_assessment.category,
                "risk_level": risk_assessment.level,
            });
            self.policy.record_audit_with_risk(
                &act_name,
                &sanitized_audit_params(req),
                "done",
                true,
                None,
                risk_assessment.category,
                risk_assessment.level,
            );
            return Ok(out);
        }

        // Banner-guard preflight (runs ONLY AFTER all ControlPolicy gates & !dry_run pass)
        let mut banner_dismissed = false;
        if req.banner_guard {
            let st_opt = match cached_status {
                Some(st) => Some(st),
                None => self.backend.get_status(serial_opt).await.ok(),
            };
            if let Some(st) = st_opt {
                let geom = st.geometry;
                let target_in_top_band = req
                    .y
                    .map(|ry| ry < (geom.height as f64 * 0.25))
                    .unwrap_or(true);
                if st.banner.shade_expanded {
                    let _ = self.backend.collapse_statusbar(serial_opt).await;
                    banner_dismissed = true;
                    if !self.is_mock() {
                        tokio::time::sleep(Duration::from_millis(250)).await;
                    }
                } else if st.has_banner && target_in_top_band {
                    let cx = (geom.width / 2) as i32;
                    let _ = self
                        .backend
                        .swipe(
                            cx,
                            (geom.height as f64 * 0.12) as i32,
                            cx,
                            20,
                            serial_opt,
                            0.25,
                            None,
                        )
                        .await;
                    banner_dismissed = true;
                    if !self.is_mock() {
                        tokio::time::sleep(Duration::from_millis(250)).await;
                    }
                } else if !st.has_banner && target_in_top_band {
                    if let Ok(cap) = self
                        .backend
                        .capture_screen(serial_opt, true, None, Some(Duration::from_secs(5)))
                        .await
                    {
                        if !cap.png_bytes.is_empty()
                            && visual_top_banner_hint(&cap.png_bytes).unwrap_or(false)
                        {
                            let cx = (cap.width / 2) as i32;
                            let _ = self
                                .backend
                                .swipe(
                                    cx,
                                    (cap.height as f64 * 0.12) as i32,
                                    cx,
                                    20,
                                    serial_opt,
                                    0.25,
                                    None,
                                )
                                .await;
                            banner_dismissed = true;
                            if !self.is_mock() {
                                tokio::time::sleep(Duration::from_millis(250)).await;
                            }
                        }
                    }
                }
            }
        }
        if banner_dismissed {
            if let Some(ref el) = pinned_el_for_banner_recheck {
                if let Ok((live_ax, _)) = self
                    .backend
                    .dump_ax_tree(
                        serial_opt,
                        false,
                        false,
                        req.display_id,
                        Some(Duration::from_secs(5)),
                    )
                    .await
                {
                    resolved_ime_bounds = live_ax.ime_bounds;
                    if let Some(live_idx) = find_matching_live_node(el, &live_ax.nodes) {
                        resolved_xy = Some(pick_unoccluded_tap_point(&live_ax.nodes, live_idx));
                        resolved_target_idx = Some(live_idx);
                    }
                    resolved_ax_nodes = live_ax.nodes;
                }
            }
        }

        // P0-CO-14: IME-occlusion guard on `tap`/`double_tap`/`long_press`/`fill`/`set_slider`
        // (runs ONLY AFTER all ControlPolicy gates & !dry_run pass).
        if let (Some((tx, ty)), Some(ib)) = (resolved_xy, resolved_ime_bounds) {
            if point_in_ax_bounds(tx, ty, ib) {
                if target_from_raw_coords {
                    return Err(CoreError::with_details(
                        "IME_OCCLUDED_TARGET",
                        format!(
                            "Raw tap target ({tx}, {ty}) is occluded by the soft keyboard ({ib:?})."
                        ),
                        Some(
                            "Dismiss the keyboard or re-observe before tapping raw coordinates."
                                .into(),
                        ),
                        json!({ "target": [tx, ty], "ime_bounds": ib }),
                    ));
                }
                let _ = self
                    .dismiss_keyboard_if_shown(serial_opt, req.display_id)
                    .await;
                if let Ok((ax2, _)) = self
                    .backend
                    .dump_ax_tree(
                        serial_opt,
                        false,
                        false,
                        req.display_id,
                        Some(Duration::from_secs(6)),
                    )
                    .await
                {
                    resolved_ime_bounds = ax2.ime_bounds;
                    let re_idx = if let Some(ref sel_val) = req.selector {
                        SelectorQuery::parse_value(sel_val).ok().and_then(|q| {
                            q.find_unique(&ax2.nodes, "tap target")
                                .ok()
                                .and_then(|f| ax2.nodes.iter().position(|n| std::ptr::eq(n, f)))
                        })
                    } else if let Some(ref lbl) = resolved_label {
                        SelectorQuery::parse_str(lbl).ok().and_then(|q| {
                            q.find_unique(&ax2.nodes, "tap target")
                                .ok()
                                .and_then(|f| ax2.nodes.iter().position(|n| std::ptr::eq(n, f)))
                        })
                    } else {
                        None
                    };
                    if let Some(idx) = re_idx {
                        let new_pt = pick_unoccluded_tap_point(&ax2.nodes, idx);
                        resolved_xy = Some(new_pt);
                        resolved_target_idx = Some(idx);
                    }
                    resolved_ax_nodes = ax2.nodes;
                }
                if let (Some((nx, ny)), Some(ib2)) = (resolved_xy, resolved_ime_bounds) {
                    if point_in_ax_bounds(nx, ny, ib2) {
                        return Err(CoreError::with_details(
                            "IME_OCCLUDED_TARGET",
                            format!(
                                "Target ({nx}, {ny}) remains occluded by soft keyboard after IME dismissal."
                            ),
                            None,
                            json!({ "target": [nx, ny], "ime_bounds": ib2 }),
                        ));
                    }
                }
            }
        }

        let exec_res: CoreResult<Value> = match act_name.as_str() {
            "tap" | "double_tap" | "long_press" => {
                let (x, y) = resolved_xy.ok_or_else(|| {
                    CoreError::coded(
                        "INVALID_PARAMS",
                        "tap requires coordinates (x, y), ref, selector, or label.",
                    )
                })?;
                let double = act_name == "double_tap";
                let hold = if act_name == "long_press" {
                    req.hold.unwrap_or(0.8)
                } else {
                    req.hold.unwrap_or(0.04)
                };
                self.backend
                    .tap(x, y, serial_opt, double, hold, req.display_id)
                    .await
            }
            "fill" => {
                let (x, y) = resolved_xy.ok_or_else(|| {
                    CoreError::coded(
                        "INVALID_PARAMS",
                        "fill requires target ref, selector, label, or (x, y).",
                    )
                })?;
                let raw_text = req
                    .text
                    .as_deref()
                    .ok_or_else(|| CoreError::coded("INVALID_PARAMS", "fill requires `text`."))?;
                let text = if req.no_clipboard_no_argv {
                    raw_text.to_string()
                } else {
                    self.pseudonyms
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .substitute_strict(raw_text)?
                };
                self.backend
                    .tap(x, y, serial_opt, false, 0.04, req.display_id)
                    .await?;
                tokio::time::sleep(Duration::from_millis(180)).await;
                let method = req.type_method.as_deref().unwrap_or("auto");
                if req.display_id.is_some()
                    || req.no_clipboard_no_argv
                    || (!req.clear && req.verify)
                {
                    self.backend
                        .type_text_with_options(
                            &text,
                            req.submit,
                            method,
                            req.display_id,
                            req.no_clipboard_no_argv,
                            serial_opt,
                        )
                        .await
                } else {
                    self.backend
                        .type_text(&text, serial_opt, method, req.clear, req.submit, req.verify)
                        .await
                }
            }
            "swipe" | "drag" => {
                let geom = self
                    .backend
                    .get_geometry(serial_opt, req.display_id)
                    .await?;
                let (x1, y1, x2, y2) =
                    if let (Some(a), Some(b), Some(c), Some(d)) = (req.x, req.y, req.x2, req.y2) {
                        let space =
                            CoordinateSpace::parse(req.coord_space.as_deref().unwrap_or("pixel"))?;
                        let ((px1, py1), _) = resolve_rotated_point(a, b, space, geom)?;
                        let ((px2, py2), _) = resolve_rotated_point(c, d, space, geom)?;
                        (px1, py1, px2, py2)
                    } else if let Some(ref dir) = req.direction {
                        if let Some(bounds) = self
                            .resolve_scroll_container_bounds(req, serial_opt, geom)
                            .await?
                        {
                            scoped_container_swipe_coords(dir, bounds, false)?
                        } else {
                            directional_swipe_coords(dir, geom)?
                        }
                    } else {
                        return Err(CoreError::coded(
                            "INVALID_PARAMS",
                            "swipe/drag requires direction or (x, y, x2, y2).",
                        ));
                    };
                let ime_dismissed = if req.dismiss_ime.unwrap_or(true) {
                    self.dismiss_keyboard_if_shown(serial_opt, req.display_id)
                        .await
                } else {
                    false
                };
                let dur = req.duration.unwrap_or_else(|| {
                    if act_name == "drag" {
                        0.55
                    } else {
                        adaptive_swipe_duration(x1, y1, x2, y2, geom)
                    }
                });
                let mut res = if act_name == "drag" {
                    self.backend
                        .smooth_drag(
                            x1,
                            y1,
                            x2,
                            y2,
                            req.steps.unwrap_or(16),
                            dur,
                            160,
                            req.display_id,
                            serial_opt,
                        )
                        .await?
                } else {
                    self.backend
                        .swipe(x1, y1, x2, y2, serial_opt, dur, req.display_id)
                        .await?
                };
                if let Some(obj) = res.as_object_mut() {
                    obj.insert("ime_dismissed".into(), Value::Bool(ime_dismissed));
                }
                Ok(res)
            }
            "pinch" => {
                let geom = self
                    .backend
                    .get_geometry(serial_opt, req.display_id)
                    .await?;
                let (cx, cy) = if let (Some(rx), Some(ry)) = (req.x, req.y) {
                    let space =
                        CoordinateSpace::parse(req.coord_space.as_deref().unwrap_or("pixel"))?;
                    let (pt, _) = resolve_rotated_point(rx, ry, space, geom)?;
                    pt
                } else {
                    ((geom.width / 2) as i32, (geom.height / 2) as i32)
                };
                let scale = req.scale.unwrap_or(1.5);
                let steps = req.steps.unwrap_or(16);
                let dur = req.duration.unwrap_or(0.36);
                self.backend
                    .pinch(cx, cy, scale, 0.0, steps, dur, req.display_id, serial_opt)
                    .await
            }
            "multi_touch" => {
                let mut plan = req.touch_plan.clone().ok_or_else(|| {
                    CoreError::coded(
                        "INVALID_PARAMS",
                        "multi_touch requires a `touch_plan` (`{ steps, display_id }`).",
                    )
                })?;
                if plan.display_id.is_none() {
                    plan.display_id = req.display_id;
                }
                plan.validate()
                    .map_err(|msg| CoreError::coded("TOUCH_PLAN_INVALID", msg))?;
                self.backend.inject_touch_plan(&plan, serial_opt).await
            }
            "set_slider" => {
                let target_pct = if let Some(p) = req.percent {
                    if !p.is_finite() {
                        return Err(CoreError::coded(
                            "INVALID_PARAMS",
                            "set_slider percent must be finite.",
                        ));
                    }
                    p.clamp(0.0, 100.0)
                } else if let Some(v) = req.value {
                    if !v.is_finite() {
                        return Err(CoreError::coded(
                            "INVALID_PARAMS",
                            "set_slider value must be finite.",
                        ));
                    }
                    if let Some(node) = resolved_target_idx.and_then(|i| resolved_ax_nodes.get(i)) {
                        if let (Some(min), Some(max)) = (node.range_min, node.range_max) {
                            let span = max - min;
                            if span.abs() > f64::EPSILON {
                                ((v - min) / span * 100.0).clamp(0.0, 100.0)
                            } else {
                                v.clamp(0.0, 100.0)
                            }
                        } else {
                            v.clamp(0.0, 100.0)
                        }
                    } else {
                        v.clamp(0.0, 100.0)
                    }
                } else if let Some(v) = req
                    .text
                    .as_deref()
                    .and_then(|s| s.trim().parse::<f64>().ok())
                {
                    if !v.is_finite() {
                        return Err(CoreError::coded(
                            "INVALID_PARAMS",
                            "set_slider text value must be finite.",
                        ));
                    }
                    v.clamp(0.0, 100.0)
                } else {
                    return Err(CoreError::coded(
                        "INVALID_PARAMS",
                        "set_slider requires `percent` (0..=100) or `value`.",
                    ));
                };

                let progress_val = if let Some(v) = req.value {
                    v
                } else if let Some(node) =
                    resolved_target_idx.and_then(|i| resolved_ax_nodes.get(i))
                {
                    if let (Some(min), Some(max)) = (node.range_min, node.range_max) {
                        min + (max - min) * (target_pct / 100.0)
                    } else {
                        target_pct
                    }
                } else {
                    target_pct
                };

                match self
                    .backend
                    .set_progress(resolved_xy, progress_val as f32, req.display_id, serial_opt)
                    .await
                {
                    Ok(mut resp) => {
                        if let Some(m) = resp.as_object_mut() {
                            m.entry("method").or_insert(json!("helper_set_progress"));
                            m.insert("target_pct".into(), json!(target_pct));
                        }
                        Ok(resp)
                    }
                    Err(first_err) => {
                        // Closed-loop `SliderController` drag fallback (0.5% tolerance)
                        let slider_node = resolved_target_idx
                            .and_then(|i| resolved_ax_nodes.get(i).cloned())
                            .or_else(|| {
                                resolved_xy.and_then(|(tx, ty)| {
                                    resolved_ax_nodes
                                        .iter()
                                        .filter(|n| point_in_ax_bounds(tx, ty, n.bounds))
                                        .min_by_key(|n| n.bounds.area())
                                        .cloned()
                                })
                            });
                        let slider_node = match slider_node {
                            Some(n) => n,
                            None => {
                                let (ax, _) = self
                                    .backend
                                    .dump_ax_tree(
                                        serial_opt,
                                        false,
                                        false,
                                        req.display_id,
                                        Some(Duration::from_secs(6)),
                                    )
                                    .await
                                    .map_err(|e| {
                                        CoreError::coded(
                                            first_err.code(),
                                            format!("{first_err}; fallback AX dump failed: {e}"),
                                        )
                                    })?;
                                ax.nodes
                                    .into_iter()
                                    .find(|n| {
                                        n.role == "slider"
                                            || n.class_name.contains("SeekBar")
                                            || n.range_max.is_some()
                                    })
                                    .ok_or(first_err)?
                            }
                        };
                        let geom = slider_geometry_from_bounds(slider_node.bounds);
                        let cfg = SliderConfig {
                            tolerance_pct: 0.5,
                            ..SliderConfig::default()
                        };
                        let mut ctrl = SliderController::new(cfg, geom, target_pct);
                        let mut cur_pct = ax_node_slider_pct(&slider_node).unwrap_or(0.0);
                        loop {
                            match ctrl.next_step(cur_pct) {
                                Ok(None) => {
                                    return Ok(json!({
                                        "ok": true,
                                        "outcome": Outcome::Done.as_str(),
                                        "method": "slider_controller_drag",
                                        "target_pct": target_pct,
                                        "final_pct": cur_pct,
                                        "steps": ctrl.steps(),
                                        "tolerance_pct": cfg.tolerance_pct,
                                    }));
                                }
                                Ok(Some(step)) => {
                                    self.backend
                                        .smooth_drag(
                                            step.drag_from.0,
                                            step.drag_from.1,
                                            step.drag_to.0,
                                            step.drag_to.1,
                                            req.steps.unwrap_or(10),
                                            req.duration.unwrap_or(0.25),
                                            60,
                                            req.display_id,
                                            serial_opt,
                                        )
                                        .await?;
                                    if !self.is_mock() {
                                        tokio::time::sleep(Duration::from_millis(120)).await;
                                    }
                                    let refreshed = if let Ok((ax2, _)) = self
                                        .backend
                                        .dump_ax_tree(
                                            serial_opt,
                                            false,
                                            false,
                                            req.display_id,
                                            Some(Duration::from_secs(5)),
                                        )
                                        .await
                                    {
                                        ax2.nodes
                                            .iter()
                                            .find(|n| {
                                                (!slider_node.resource_id.is_empty()
                                                    && n.resource_id == slider_node.resource_id)
                                                    || n.bounds == slider_node.bounds
                                                    || n.role == "slider"
                                            })
                                            .and_then(ax_node_slider_pct)
                                    } else {
                                        None
                                    };
                                    cur_pct = refreshed.unwrap_or_else(|| {
                                        estimate_pct_along_geometry(geom, step.drag_to)
                                    });
                                }
                                Err(outcome) => {
                                    let err_code = match outcome {
                                        SliderOutcome::Stalled { .. } => "SLIDER_STALLED",
                                        SliderOutcome::MaxSteps { .. } => "SLIDER_MAX_STEPS",
                                        SliderOutcome::Overshoot { .. } => "SLIDER_OVERSHOOT",
                                        SliderOutcome::Converged { .. } => "SLIDER_CONVERGED",
                                    };
                                    return Ok(json!({
                                        "ok": false,
                                        "outcome": Outcome::Done.as_str(),
                                        "method": "slider_controller_drag",
                                        "error": err_code,
                                        "slider_outcome": outcome,
                                        "target_pct": target_pct,
                                        "steps": ctrl.steps(),
                                    }));
                                }
                            }
                        }
                    }
                }
            }
            "uhid_key" => {
                let key = req.key.as_deref().ok_or_else(|| {
                    CoreError::coded("INVALID_PARAMS", "uhid_key requires `key`.")
                })?;
                let stroke = resolve_key_spec(key)?;
                self.backend
                    .uhid_key(
                        &stroke,
                        req.count.unwrap_or(1),
                        req.hold.unwrap_or(0.03),
                        req.display_id,
                        serial_opt,
                    )
                    .await
            }
            "uhid_mouse" => {
                let buttons = req.buttons.unwrap_or_else(|| {
                    match req
                        .button
                        .as_deref()
                        .map(|s| s.trim().to_ascii_lowercase())
                        .as_deref()
                    {
                        Some("left") => HID_MOUSE_BTN_LEFT,
                        Some("right") => HID_MOUSE_BTN_RIGHT,
                        Some("middle") => HID_MOUSE_BTN_MIDDLE,
                        Some("back") => HID_MOUSE_BTN_BACK,
                        Some("forward") => HID_MOUSE_BTN_FORWARD,
                        _ => 0,
                    }
                });
                let dx = req.dx.unwrap_or(0).clamp(-127, 127) as i8;
                let dy = req.dy.unwrap_or(0).clamp(-127, 127) as i8;
                let wheel = req.wheel.unwrap_or(0).clamp(-127, 127) as i8;
                let pan = req.pan.unwrap_or(0).clamp(-127, 127) as i8;
                self.backend
                    .uhid_mouse(buttons, dx, dy, wheel, pan, req.display_id, serial_opt)
                    .await
            }
            "scroll" => {
                let geom = self
                    .backend
                    .get_geometry(serial_opt, req.display_id)
                    .await?;
                let dir = req.direction.as_deref().unwrap_or("down");
                let (x1, y1, x2, y2) = if let Some(bounds) = self
                    .resolve_scroll_container_bounds(req, serial_opt, geom)
                    .await?
                {
                    scoped_container_swipe_coords(dir, bounds, true)?
                } else {
                    scroll_swipe_coords(dir, geom)?
                };
                let mut ime_dismissed = false;
                if let Some(ref until_sel) = req.until {
                    let q = SelectorQuery::parse_value(until_sel)?;
                    let max_steps = req.max_steps.unwrap_or(8).clamp(1, 30);
                    let mut prev_fingerprint: Option<String> = None;
                    let mut stagnant_steps = 0usize;
                    for step in 0..=max_steps {
                        if let Ok((ax, _)) = self
                            .backend
                            .dump_ax_tree(
                                serial_opt,
                                false,
                                false,
                                req.display_id,
                                Some(Duration::from_secs(8)),
                            )
                            .await
                        {
                            let found = q.find_matches(&ax.nodes);
                            if !found.is_empty() {
                                let mut matched_node = found[0].clone();
                                if privacy_mode_env_enabled() {
                                    let mut store =
                                        self.pseudonyms.lock().unwrap_or_else(|e| e.into_inner());
                                    let _ = redact_ax_nodes(
                                        std::slice::from_mut(&mut matched_node),
                                        RedactionMode::Irreversible,
                                        Some(&mut *store),
                                    );
                                }
                                return Ok(json!({
                                    "ok": true,
                                    "outcome": Outcome::Done.as_str(),
                                    "action": "scroll",
                                    "direction": dir,
                                    "found": true,
                                    "steps_taken": step,
                                    "ime_dismissed": ime_dismissed,
                                    "match": matched_node,
                                }));
                            }
                            let fp = ax_tree_scroll_fingerprint(&ax.nodes);
                            if step > 0 {
                                if prev_fingerprint.as_deref() == Some(fp.as_str()) {
                                    stagnant_steps += 1;
                                    if stagnant_steps >= 2 {
                                        return Ok(json!({
                                            "ok": false,
                                            "outcome": Outcome::Done.as_str(),
                                            "action": "scroll",
                                            "direction": dir,
                                            "found": false,
                                            "end_reached": true,
                                            "steps_taken": step,
                                            "ime_dismissed": ime_dismissed,
                                            "error": "SCROLL_END_REACHED",
                                        }));
                                    }
                                } else {
                                    stagnant_steps = 0;
                                }
                            }
                            prev_fingerprint = Some(fp);
                        }
                        if step < max_steps {
                            if step == 0 && req.dismiss_ime.unwrap_or(true) {
                                ime_dismissed = self
                                    .dismiss_keyboard_if_shown(serial_opt, req.display_id)
                                    .await;
                            }
                            self.backend
                                .smooth_drag(
                                    x1,
                                    y1,
                                    x2,
                                    y2,
                                    req.steps.unwrap_or(12),
                                    req.duration.unwrap_or(0.4),
                                    180,
                                    req.display_id,
                                    serial_opt,
                                )
                                .await?;
                            if !self.is_mock() {
                                tokio::time::sleep(Duration::from_millis(350)).await;
                            }
                        }
                    }
                    Ok(json!({
                        "ok": false,
                        "outcome": Outcome::Done.as_str(),
                        "action": "scroll",
                        "direction": dir,
                        "found": false,
                        "steps_taken": max_steps,
                        "ime_dismissed": ime_dismissed,
                        "error": "SCROLL_TARGET_NOT_FOUND",
                    }))
                } else {
                    if req.dismiss_ime.unwrap_or(true) {
                        ime_dismissed = self
                            .dismiss_keyboard_if_shown(serial_opt, req.display_id)
                            .await;
                    }
                    let mut res = self
                        .backend
                        .smooth_drag(
                            x1,
                            y1,
                            x2,
                            y2,
                            req.steps.unwrap_or(12),
                            req.duration.unwrap_or(0.35),
                            180,
                            req.display_id,
                            serial_opt,
                        )
                        .await?;
                    if let Some(obj) = res.as_object_mut() {
                        obj.insert("ime_dismissed".into(), Value::Bool(ime_dismissed));
                    }
                    Ok(res)
                }
            }
            "type_text" => {
                let raw_text = req.text.as_deref().ok_or_else(|| {
                    CoreError::coded("INVALID_PARAMS", "type_text requires `text`.")
                })?;
                let text = if req.no_clipboard_no_argv {
                    raw_text.to_string()
                } else {
                    self.pseudonyms
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .substitute_strict(raw_text)?
                };
                let method = req.type_method.as_deref().unwrap_or("auto");
                if req.display_id.is_some()
                    || req.no_clipboard_no_argv
                    || (!req.clear && req.verify)
                {
                    self.backend
                        .type_text_with_options(
                            &text,
                            req.submit,
                            method,
                            req.display_id,
                            req.no_clipboard_no_argv,
                            serial_opt,
                        )
                        .await
                } else {
                    self.backend
                        .type_text(&text, serial_opt, method, req.clear, req.submit, req.verify)
                        .await
                }
            }
            "press_key" => {
                let key = req.key.as_deref().ok_or_else(|| {
                    CoreError::coded("INVALID_PARAMS", "press_key requires `key`.")
                })?;
                let stroke = resolve_key_spec(key)?;
                self.backend
                    .press_key(
                        &stroke,
                        serial_opt,
                        req.count.unwrap_or(1),
                        req.hold.unwrap_or(0.03),
                        req.display_id,
                    )
                    .await
            }
            "press_button" => {
                let btn = req.button.as_deref().ok_or_else(|| {
                    CoreError::coded("INVALID_PARAMS", "press_button requires `button`.")
                })?;
                self.backend
                    .press_button(btn, serial_opt, req.hold.unwrap_or(0.04), req.display_id)
                    .await
            }
            "home" => {
                self.backend
                    .press_button("home", serial_opt, 0.04, req.display_id)
                    .await
            }
            "back" => {
                self.backend
                    .press_button("back", serial_opt, 0.04, req.display_id)
                    .await
            }
            "rotate" => {
                let dir = req.direction.as_deref().unwrap_or("portrait");
                if let Ok(target) = self.backend.resolve_serial(serial_opt).await {
                    let orig_accel = self
                        .backend
                        .get_setting("system", "accelerometer_rotation", Some(&target))
                        .await
                        .ok()
                        .flatten();
                    let orig_rot = self
                        .backend
                        .get_setting("system", "user_rotation", Some(&target))
                        .await
                        .ok()
                        .flatten();
                    let _ = self
                        .settings_journal
                        .record_rotation(&target, orig_accel, orig_rot);
                }
                self.backend.rotate_screen(dir, serial_opt).await
            }
            "vdisplay" => {
                let op = req.direction.as_deref().unwrap_or("create");
                self.backend
                    .vdisplay_op(
                        op,
                        req.display_id,
                        req.width.unwrap_or(1080),
                        req.height.unwrap_or(1920),
                        req.dpi.unwrap_or(320),
                        serial_opt,
                    )
                    .await
            }
            "launch_app" => {
                self.backend
                    .launch_app(
                        req.package.as_deref(),
                        req.component.as_deref(),
                        req.uri.as_deref(),
                        req.kill_existing,
                        req.clear_task,
                        req.display_id,
                        serial_opt,
                    )
                    .await
            }
            "terminate_app" => {
                let pkg = req.package.as_deref().ok_or_else(|| {
                    CoreError::coded("INVALID_PARAMS", "terminate_app requires `package`.")
                })?;
                self.backend.terminate_app(pkg, serial_opt).await
            }
            "push_file" => {
                let rp = req.remote_path.as_deref().ok_or_else(|| {
                    CoreError::coded("INVALID_PARAMS", "push_file requires `remote_path`.")
                })?;
                if let Some(ref confined) = confined_push_local_path {
                    self.backend.push_file(confined, rp, serial_opt).await
                } else {
                    let lp = req.local_path.as_deref().ok_or_else(|| {
                        CoreError::coded("INVALID_PARAMS", "push_file requires `local_path`.")
                    })?;
                    self.backend.push_file(Path::new(lp), rp, serial_opt).await
                }
            }
            "dnd" => {
                let mode = req
                    .direction
                    .as_deref()
                    .unwrap_or("off")
                    .trim()
                    .to_ascii_lowercase();
                let target = self.backend.resolve_serial(serial_opt).await?;
                if matches!(mode.as_str(), "on" | "priority" | "alarms" | "none") {
                    let cur = self.backend.get_dnd(Some(&target)).await?;
                    let zen = cur
                        .get("zen_mode")
                        .and_then(Value::as_str)
                        .unwrap_or("0")
                        .to_string();
                    self.prior_zen
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .entry(target.clone())
                        .or_insert_with(|| zen.clone());
                    let _ = self.settings_journal.record_zen_mode(&target, zen);
                    self.backend.set_dnd(&mode, Some(&target)).await
                } else if mode == "off" {
                    let prior = self
                        .prior_zen
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .remove(&target);
                    let _ = self.settings_journal.clear_zen_mode(&target);
                    let restore_mode = zen_mode_to_dnd_name(prior.as_deref().unwrap_or("0"));
                    self.backend.set_dnd(restore_mode, Some(&target)).await
                } else {
                    self.backend.set_dnd(&mode, Some(&target)).await
                }
            }
            "open_notifications" => self.backend.open_notifications(serial_opt).await,
            "display_power" => {
                let power_on = match req.power_on {
                    Some(v) => v,
                    None => match req
                        .direction
                        .as_deref()
                        .map(|s| s.trim().to_ascii_lowercase())
                        .as_deref()
                    {
                        Some("on" | "true" | "2") => true,
                        Some("off" | "false" | "0") => false,
                        Some(other) => {
                            return Err(CoreError::coded(
                                "INVALID_PARAMS",
                                format!(
                                    "Unsupported display_power value '{other}' (expected on|off|true|false|0|2)."
                                ),
                            ));
                        }
                        None => {
                            return Err(CoreError::coded(
                                "INVALID_PARAMS",
                                "display_power requires `power_on` (bool) or `direction` ('on'|'off').",
                            ));
                        }
                    },
                };
                let disp_id = req.display_id.unwrap_or(0);
                let resolved_target = self.backend.resolve_serial(serial_opt).await.ok();
                if !power_on {
                    if let Some(ref target) = resolved_target {
                        let _ = self.settings_journal.record_display_power(target, disp_id);
                    }
                }
                let res = self
                    .backend
                    .set_display_power(power_on, req.display_id, serial_opt)
                    .await?;
                if power_on {
                    if let Some(ref target) = resolved_target {
                        let _ = self
                            .settings_journal
                            .clear_display_power(target, Some(disp_id));
                    }
                }
                Ok(res)
            }
            other => Err(CoreError::coded(
                "INVALID_PARAMS",
                format!("Unsupported action '{other}'."),
            )),
        };

        match exec_res {
            Ok(mut data) => {
                req_id_guard.commit(Outcome::Done);
                // Arm post-action scrcpy frame freshness barrier before observe_after
                self.backend.arm_post_action_frame_barrier(serial_opt).await;
                if let Some(map) = data.as_object_mut() {
                    map.entry("ok").or_insert(Value::Bool(true));
                    map.entry("outcome")
                        .or_insert(Value::String(Outcome::Done.as_str().into()));
                    map.entry("action")
                        .or_insert(Value::String(act_name.clone()));
                }
                self.policy.record_audit_with_risk(
                    &act_name,
                    &sanitized_audit_params(req),
                    Outcome::Done.as_str(),
                    true,
                    None,
                    risk_assessment.category,
                    risk_assessment.level,
                );
                if req.observe_after {
                    let delay = req.observe_delay.unwrap_or(0.5).clamp(0.0, 10.0);
                    if delay > 0.0 {
                        tokio::time::sleep(Duration::from_secs_f64(delay)).await;
                    }
                    let obs_opts = ObserveOptions {
                        serial: req.serial.clone(),
                        output_path: req.observe_output_path.clone(),
                        restrict_output_to_runtime: req.restrict_output_to_runtime,
                        som: req.som,
                        display_id: req.display_id,
                        include_thumbnail: true,
                        privacy_redact: Some(true),
                        ..Default::default()
                    };
                    match self.observe_inner(&obs_opts, false).await {
                        Ok((obs, _)) => {
                            data["observation"] = obs;
                        }
                        Err(first_err) => {
                            // 1x retry before surfacing structured `observation_error`
                            tokio::time::sleep(Duration::from_millis(250)).await;
                            match self.observe_inner(&obs_opts, false).await {
                                Ok((obs, _)) => {
                                    data["observation"] = obs;
                                }
                                Err(retry_err) => {
                                    data["observation_error"] = json!({
                                        "error": retry_err.code(),
                                        "message": retry_err.to_string(),
                                        "first_error": first_err.code(),
                                    });
                                }
                            }
                        }
                    }
                }
                Ok(data)
            }
            Err(err) => {
                req_id_guard.commit(err.outcome());
                self.policy.record_audit_with_risk(
                    &act_name,
                    &sanitized_audit_params(req),
                    err.outcome().as_str(),
                    false,
                    Some(err.code()),
                    risk_assessment.category,
                    risk_assessment.level,
                );
                Err(err)
            }
        }
    }

    /// Zero-touch secret injection: resolve `req.alias` host-side and type it into the targeted
    /// field without ever exposing the raw value in responses, audit logs, journal entries or
    /// error strings.
    ///
    /// Fails closed with `CONTROL_DISABLED`, `PAUSED_BY_HUMAN`, `SESSION_TAINTED`,
    /// `CONTROL_LOCK_NOT_HELD` / `CONTROL_LOCKED`, `EPOCH_MISMATCH`, `BLOCKED_SENSITIVE_APP`
    /// (banking / payment / wallet / auth / keyguard / SystemUI — never bypassable),
    /// `SECRET_SCOPE_DENIED`, `OBSERVATION_REQUIRED` or `STALE_OBSERVATION`.
    pub async fn fill_secret(&self, req: FillSecretRequest) -> CoreResult<Value> {
        let started = Instant::now();
        let mut package: Option<String> = None;
        let res = self.fill_secret_inner(&req, &mut package).await;
        let target = Some(format!("secret:{}", req.alias.trim()));
        self.finish_mutation_for_serial(
            "fill_secret",
            target,
            package,
            req.serial.as_deref(),
            req.control_epoch,
            started,
            &res,
        );
        res
    }

    async fn fill_secret_inner(
        &self,
        req: &FillSecretRequest,
        package_out: &mut Option<String>,
    ) -> CoreResult<Value> {
        self.preflight_mutation_for_serial(
            req.serial.as_deref(),
            req.control_epoch,
            req.session_key.as_deref(),
        )?;
        if !self.policy.allow_control {
            return Err(CoreError::policy(
                "CONTROL_DISABLED",
                format!(
                    "Mutating action 'fill_secret' refused in read-only mode. Pass --allow-control or set {}=1.",
                    crate::policy::CONTROL_ENV_VAR
                ),
            ));
        }
        if self.policy.is_paused() {
            self.policy.record_policy_refusal();
            return Err(CoreError::policy_with_details(
                "PAUSED_BY_HUMAN",
                "AI control is paused for human takeover. Run `agent-android resume` in a local terminal when ready.",
                json!({ "reason": self.policy.pause_reason() }),
            ));
        }
        self.effective_assert_owner(req.session_key.as_deref())?;
        let alias = validate_secret_alias(&req.alias)?.to_string();

        let has_ref = req
            .target_ref
            .as_deref()
            .is_some_and(|r| !r.trim().is_empty());
        let has_selector = req
            .selector
            .as_deref()
            .is_some_and(|r| !r.trim().is_empty());
        let has_point = req.x.is_some() && req.y.is_some();
        if !has_ref && !has_selector && !has_point {
            return Err(CoreError::coded(
                "INVALID_PARAMS",
                "fill_secret requires a target: `ref`, `selector`, or (`x`, `y`).",
            ));
        }

        // Live foreground gate: the focused package must satisfy the secret scope, and no visible
        // package may be a financial / auth / wallet package (`AGENTS.md` §2.2 / §2.3).
        let serial_opt = self.eff_serial(req.serial.as_deref());
        let fg = self
            .backend
            .get_foreground_state(serial_opt)
            .await
            .map_err(|err| {
                CoreError::policy_with_details(
                    "SECRET_SCOPE_DENIED",
                    "Cannot inject secret: live foreground package check failed.",
                    json!({ "cause": err.code() }),
                )
            })?;
        let fg_pkg = fg
            .focused_package
            .clone()
            .or_else(|| fg.primary_package.clone())
            .unwrap_or_default();
        *package_out = (!fg_pkg.trim().is_empty()).then(|| fg_pkg.clone());
        let scope = SecretAccessScope {
            allowed_packages: req.allowed_packages.clone(),
            allow_any_non_sensitive: req.allow_any_non_sensitive,
        };
        if let Err(err) = scope.validate_package(&fg_pkg, &self.policy.blocked_prefixes) {
            self.policy.record_policy_refusal();
            return Err(err);
        }
        let mut visible = fg.visible_packages.clone();
        if !visible.iter().any(|p| p.eq_ignore_ascii_case(&fg_pkg)) {
            visible.push(fg_pkg.clone());
        }
        let open_scope = SecretAccessScope {
            allowed_packages: Vec::new(),
            allow_any_non_sensitive: true,
        };
        for pkg in &visible {
            if let Err(err) = open_scope.validate_package(pkg, &self.policy.blocked_prefixes) {
                self.policy.record_policy_refusal();
                return Err(err);
            }
        }
        // Remaining gates (read-only, pause, risk ladder, `--lock-package`, rate limit) are
        // enforced by the shared `fill` pipeline in `act_inner` below.
        let secure = self
            .backend
            .get_flag_secure_state(serial_opt)
            .await
            .map_err(|err| {
                CoreError::policy_with_details(
                    "SECRET_SCOPE_DENIED",
                    "Cannot inject secret: FLAG_SECURE state check failed.",
                    json!({ "cause": err.code() }),
                )
            })?;
        if secure.flag_secure {
            self.policy.record_policy_refusal();
            return Err(CoreError::policy(
                "SECURE_WINDOW_ACTIVE",
                "Refusing secret injection into a FLAG_SECURE window; hand this screen to the human owner (`pause` / `wait-auth`).",
            ));
        }

        // Fresh observation & takeover generation requirement.
        let (latest, obs_takeover_gen) = {
            let guard = self.last_obs.lock().unwrap_or_else(|e| e.into_inner());
            (
                guard.as_ref().map(|o| o.observation_id.clone()),
                guard.as_ref().map(|o| o.takeover_gen),
            )
        };
        match req.observation_id.as_deref() {
            Some(pinned) if latest.as_deref() != Some(pinned) => {
                return Err(CoreError::with_details(
                    "STALE_OBSERVATION",
                    format!(
                        "Pinned observation_id '{pinned}' does not match latest observation ({latest:?})."
                    ),
                    Some("Call `observe` again before injecting a secret.".into()),
                    json!({ "expected": pinned, "latest": latest }),
                ));
            }
            Some(_) => {
                if let Some(tg) = obs_takeover_gen {
                    self.takeover_guard.validate_observation_generation(tg)?;
                }
            }
            None if has_ref || has_selector => {
                if latest.is_none() {
                    return Err(CoreError::with_details(
                        "OBSERVATION_REQUIRED",
                        "fill_secret requires a recent `observe` before targeting a ref or selector.",
                        Some("Call `observe` first.".into()),
                        json!({}),
                    ));
                }
                if let Some(tg) = obs_takeover_gen {
                    self.takeover_guard.validate_observation_generation(tg)?;
                }
            }
            None => {
                return Err(CoreError::with_details(
                    "OBSERVATION_REQUIRED",
                    "fill_secret on raw (x, y) coordinates requires a pinned `observation_id`.",
                    Some("Call `observe` and pass its `observation_id`.".into()),
                    json!({}),
                ));
            }
        }

        // Host-side resolution into a zeroizing buffer via `spawn_blocking` so OS keychain /
        // vault CLI subprocesses never block tokio runtime worker threads; the value never
        // leaves this function except via the on-device typing path.
        let secret_provider = Arc::clone(&self.secret_provider);
        let alias_for_resolve = alias.clone();
        let provider_opt = req
            .provider
            .as_deref()
            .map(str::trim)
            .filter(|n| !n.is_empty())
            .map(ToString::to_string);
        let secret: ZeroizingSecret = tokio::task::spawn_blocking(move || match provider_opt {
            Some(name) => secret_provider.resolve_via(&alias_for_resolve, &name),
            None => secret_provider.resolve(&alias_for_resolve),
        })
        .await
        .map_err(|_| {
            CoreError::policy(
                "SECRET_DENIED",
                "Host secret resolution task failed to complete.",
            )
        })??;
        let provider_name = req
            .provider
            .as_deref()
            .map(str::trim)
            .filter(|n| !n.is_empty())
            .map_or_else(|| self.secret_provider.name().to_string(), str::to_string);
        let secret_len = secret.expose().chars().count();

        let mut fill = AndroidAction {
            action: "fill".into(),
            serial: req.serial.clone(),
            x: req.x,
            y: req.y,
            element_ref: req.target_ref.clone().filter(|r| !r.trim().is_empty()),
            selector: req
                .selector
                .clone()
                .filter(|r| !r.trim().is_empty())
                .map(Value::String),
            text: Some(secret.expose().to_string()),
            clear: req.clear,
            submit: req.submit,
            verify: false,
            observation_id: req.observation_id.clone(),
            session_key: req.session_key.clone(),
            control_epoch: req.control_epoch,
            no_clipboard_no_argv: true,
            ..Default::default()
        };
        let outcome = self.act_inner(&fill).await;
        if let Some(raw) = fill.text.take() {
            // Zeroize the transient plaintext copy handed to the typing path.
            drop(ZeroizingSecret::new(raw));
        }
        match outcome {
            Ok(data) => {
                let outcome_str = match data.get("outcome").and_then(Value::as_str) {
                    Some("unknown") => Outcome::Unknown,
                    Some("not_sent") => Outcome::NotSent,
                    _ => Outcome::Done,
                };
                Ok(json!({
                    "ok": outcome_str == Outcome::Done,
                    "outcome": outcome_str.as_str(),
                    "action": "fill_secret",
                    "alias": alias,
                    "provider": provider_name,
                    "redacted": true,
                    "length": secret_len,
                    "package": fg_pkg,
                }))
            }
            Err(err) => Err(scrub_secret_from_error(err, secret.expose())),
        }
    }

    /// Execute a batch of actions/sleeps/observes, expanding `{{arg}}` templates and
    /// **immediately halting on `Outcome::Unknown`** even if `stop_on_error == false`.
    #[allow(clippy::too_many_arguments)]
    pub async fn batch(
        &self,
        steps: &[Value],
        args: Option<&Map<String, Value>>,
        stop_on_error: bool,
        observe_after: bool,
        som: bool,
        serial: Option<&str>,
        session_key: Option<&str>,
    ) -> CoreResult<Value> {
        self.batch_with_options(
            steps,
            args,
            stop_on_error,
            observe_after,
            som,
            serial,
            session_key,
            None,
        )
        .await
    }

    /// Execute a batch with optional `control_epoch` fencing propagated to every mutating step.
    #[allow(clippy::too_many_arguments)]
    pub async fn batch_with_options(
        &self,
        steps: &[Value],
        args: Option<&Map<String, Value>>,
        stop_on_error: bool,
        observe_after: bool,
        som: bool,
        serial: Option<&str>,
        session_key: Option<&str>,
        control_epoch: Option<u64>,
    ) -> CoreResult<Value> {
        self.batch_with_full_options(
            steps,
            args,
            stop_on_error,
            observe_after,
            som,
            serial,
            session_key,
            control_epoch,
            false,
        )
        .await
    }

    /// Execute a batch with optional `control_epoch` fencing and `restrict_output_to_runtime`
    /// propagated to every `observe` and mutating step.
    #[allow(clippy::too_many_arguments)]
    pub async fn batch_with_full_options(
        &self,
        steps: &[Value],
        args: Option<&Map<String, Value>>,
        stop_on_error: bool,
        observe_after: bool,
        som: bool,
        serial: Option<&str>,
        session_key: Option<&str>,
        control_epoch: Option<u64>,
        restrict_output_to_runtime: bool,
    ) -> CoreResult<Value> {
        if let Some(ep) = control_epoch {
            if self.policy.allow_control {
                self.effective_validate_epoch(ep, session_key)?;
            }
        }
        let mut results = Vec::with_capacity(steps.len());
        let mut halted_reason: Option<String> = None;
        let mut final_outcome = Outcome::Done;

        for (idx, raw_step) in steps.iter().enumerate() {
            let expanded = expand_templates(raw_step, args);
            let step_action = expanded
                .get("action")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim()
                .to_ascii_lowercase();

            if step_action == "sleep" {
                let dur = expanded
                    .get("duration")
                    .or_else(|| expanded.get("seconds"))
                    .and_then(Value::as_f64)
                    .unwrap_or(0.3)
                    .clamp(0.0, 60.0);
                tokio::time::sleep(Duration::from_secs_f64(dur)).await;
                results.push(json!({ "step": idx, "action": "sleep", "ok": true, "outcome": "done", "duration": dur }));
                continue;
            }
            if step_action == "observe" {
                let mut opts: ObserveOptions = serde_json::from_value(expanded).unwrap_or_default();
                if opts.serial.is_none() {
                    opts.serial = serial.map(ToString::to_string);
                }
                if restrict_output_to_runtime {
                    opts.restrict_output_to_runtime = true;
                }
                match self.observe(&opts).await {
                    Ok((obs, _)) => results.push(json!({ "step": idx, "action": "observe", "ok": true, "outcome": "done", "observation": obs })),
                    Err(err) => {
                        results.push(json!({ "step": idx, "action": "observe", "ok": false, "error": err.code(), "message": err.to_string() }));
                        if stop_on_error {
                            halted_reason = Some(err.code().to_string());
                            break;
                        }
                    }
                }
                continue;
            }

            let mut act: AndroidAction = serde_json::from_value(expanded).map_err(|e| {
                CoreError::coded("INVALID_PARAMS", format!("Invalid batch step #{idx}: {e}"))
            })?;
            if act.serial.is_none() {
                act.serial = serial.map(ToString::to_string);
            }
            if act.session_key.is_none() {
                act.session_key = session_key.map(ToString::to_string);
            }
            if act.control_epoch.is_none() {
                act.control_epoch = control_epoch;
            }
            if restrict_output_to_runtime {
                act.restrict_output_to_runtime = true;
            }
            match self.act(&act).await {
                Ok(mut res) => {
                    if let Some(m) = res.as_object_mut() {
                        m.insert("step".into(), Value::Number(idx.into()));
                    }
                    results.push(res);
                }
                Err(err) => {
                    let mut env = err.to_json_envelope();
                    if let Some(m) = env.as_object_mut() {
                        m.insert("step".into(), Value::Number(idx.into()));
                        m.insert("action".into(), Value::String(act.action.clone()));
                    }
                    results.push(env);
                    if err.outcome() == Outcome::Unknown {
                        final_outcome = Outcome::Unknown;
                        halted_reason = Some(err.code().to_string());
                        break;
                    }
                    if stop_on_error {
                        halted_reason = Some(err.code().to_string());
                        break;
                    }
                }
            }
        }

        let ok = halted_reason.is_none();
        let mut out = json!({
            "ok": ok,
            "outcome": final_outcome.as_str(),
            "steps_executed": results.len(),
            "steps_total": steps.len(),
            "results": results,
        });
        if let Some(reason) = halted_reason {
            out["halted_reason"] = Value::String(reason.clone());
            out["error"] = Value::String(reason);
        }
        if ok && observe_after {
            if let Ok((obs, _)) = self
                .observe(&ObserveOptions {
                    serial: serial.map(ToString::to_string),
                    som,
                    restrict_output_to_runtime,
                    ..Default::default()
                })
                .await
            {
                out["observation"] = obs;
            }
        }
        Ok(out)
    }

    /// Resolve optional scroll/swipe container bounds from `element_ref`, `selector`, or `(x, y)`
    /// for element-scoped scrolling (`P1-CO-11`).
    pub(super) async fn resolve_scroll_container_bounds(
        &self,
        req: &AndroidAction,
        serial: Option<&str>,
        geom: ScreenGeometry,
    ) -> CoreResult<Option<AxBounds>> {
        if let Some(ref raw_ref) = req.element_ref {
            let (base_ref, _) = parse_generation_pinned_ref(raw_ref);
            let (found_bounds, obs_takeover_gen) = {
                let guard = self.last_obs.lock().unwrap_or_else(|e| e.into_inner());
                let tg = guard.as_ref().map(|o| o.takeover_gen);
                let bounds = guard
                    .as_ref()
                    .and_then(|o| {
                        o.elements
                            .iter()
                            .find(|e| e.element_ref.eq_ignore_ascii_case(base_ref))
                    })
                    .map(|el| {
                        AxBounds::new(el.bounds.x, el.bounds.y, el.bounds.width, el.bounds.height)
                    });
                (bounds, tg)
            };
            if let Some(tg) = obs_takeover_gen {
                self.takeover_guard.validate_observation_generation(tg)?;
            }
            if let Some(b) = found_bounds {
                return Ok(Some(b));
            }
        }
        if let Some(ref sel_val) = req.selector {
            let q = SelectorQuery::parse_value(sel_val)?;
            let (ax, _) = self
                .backend
                .dump_ax_tree(
                    serial,
                    false,
                    false,
                    req.display_id,
                    Some(Duration::from_secs(8)),
                )
                .await?;
            let matches = q.find_matches(&ax.nodes);
            if let Some(first) = matches.first() {
                return Ok(Some(first.bounds));
            }
            return Err(CoreError::with_details(
                "ELEMENT_NOT_FOUND",
                "No AX container matched scroll/swipe selector.",
                None,
                q.explain(&ax.nodes),
            ));
        }
        if let (Some(rx), Some(ry)) = (req.x, req.y) {
            if req.x2.is_none() && req.y2.is_none() {
                let space = CoordinateSpace::parse(req.coord_space.as_deref().unwrap_or("pixel"))?;
                let ((px, py), _) = resolve_rotated_point(rx, ry, space, geom)?;
                let nodes = self
                    .last_obs
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .as_ref()
                    .map(|o| o.ax_nodes.clone())
                    .unwrap_or_default();
                if let Some(c) = nodes
                    .iter()
                    .filter(|n| n.scrollable && point_in_ax_bounds(px, py, n.bounds))
                    .min_by_key(|n| n.bounds.area())
                    .or_else(|| {
                        nodes
                            .iter()
                            .filter(|n| point_in_ax_bounds(px, py, n.bounds) && n.bounds.area() > 0)
                            .min_by_key(|n| n.bounds.area())
                    })
                {
                    return Ok(Some(c.bounds));
                }
            }
        }
        Ok(None)
    }

    /// Dismiss the soft keyboard ONLY on display 0 (skipping when `display_id.is_some()` so
    /// VirtualDisplay gestures never leak `BACK` onto Display 0). Tries `KEYCODE_ESCAPE` (111)
    /// first with a 100ms check before falling back to `KEYCODE_BACK`.
    pub(super) async fn dismiss_keyboard_if_shown(
        &self,
        serial: Option<&str>,
        display_id: Option<u32>,
    ) -> bool {
        // Never leak display-0 IME dismissal during VirtualDisplay actions!
        if display_id.is_some() {
            return false;
        }
        let shown = self
            .backend
            .is_keyboard_shown(serial)
            .await
            .unwrap_or(false);
        if !shown {
            return false;
        }
        let esc = KeyStroke {
            keycode: KEYCODE_ESCAPE,
            metastate: 0,
            modifier_keycodes: Vec::new(),
            canonical: "escape".into(),
        };
        if self
            .backend
            .press_key(&esc, serial, 1, 0.03, None)
            .await
            .is_ok()
        {
            if !self.backend.is_mock() {
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            let still_shown = self
                .backend
                .is_keyboard_shown(serial)
                .await
                .unwrap_or(false);
            if !still_shown {
                return true;
            }
        }
        if self
            .backend
            .press_button("back", serial, 0.04, None)
            .await
            .is_err()
        {
            return false;
        }
        if !self.backend.is_mock() {
            tokio::time::sleep(Duration::from_millis(100)).await;
            if self
                .backend
                .is_keyboard_shown(serial)
                .await
                .unwrap_or(false)
            {
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
        }
        true
    }
}

fn slider_geometry_from_bounds(bounds: AxBounds) -> SliderGeometry {
    if bounds.width >= bounds.height {
        let inset = (bounds.width / 16).min(24);
        let cy = bounds.y + bounds.height / 2;
        SliderGeometry {
            track_start: (bounds.x + inset, cy),
            track_end: (bounds.x + bounds.width - inset, cy),
        }
    } else {
        let inset = (bounds.height / 16).min(24);
        let cx = bounds.x + bounds.width / 2;
        SliderGeometry {
            track_start: (cx, bounds.y + bounds.height - inset),
            track_end: (cx, bounds.y + inset),
        }
    }
}

fn ax_node_slider_pct(node: &AxNode) -> Option<f64> {
    if let (Some(min), Some(max), Some(cur)) = (node.range_min, node.range_max, node.range_current)
    {
        let span = max - min;
        if span.abs() > f64::EPSILON {
            return Some(((cur - min) / span * 100.0).clamp(0.0, 100.0));
        }
    }
    for s in [&node.state_desc, &node.label, &node.text] {
        let trimmed = s.trim();
        if let Some(num) = trimmed.strip_suffix('%') {
            if let Ok(v) = num.trim().parse::<f64>() {
                if v.is_finite() {
                    return Some(v.clamp(0.0, 100.0));
                }
            }
        }
    }
    None
}

fn estimate_pct_along_geometry(geom: SliderGeometry, pt: (i32, i32)) -> f64 {
    let dx = f64::from(geom.track_end.0 - geom.track_start.0);
    let dy = f64::from(geom.track_end.1 - geom.track_start.1);
    let len2 = dx * dx + dy * dy;
    if len2 <= f64::EPSILON {
        return 0.0;
    }
    let proj = (f64::from(pt.0 - geom.track_start.0) * dx
        + f64::from(pt.1 - geom.track_start.1) * dy)
        / len2;
    (proj * 100.0).clamp(0.0, 100.0)
}

/// Scrub `req.text` (zeroizing its buffer) and secret fields BEFORE `serde_json::to_value` so
/// raw typed text / secret payloads never enter an unzeroized `serde_json::Value`.
fn sanitized_audit_params(req: &AndroidAction) -> Value {
    let mut clean = req.clone();
    let text_len = clean.text.take().map(|raw| {
        let len = raw.chars().count();
        drop(ZeroizingSecret::new(raw));
        len
    });
    clean.approval_token = None;
    clean.approval_receipt = None;
    clean.session_key = None;
    let mut val = serde_json::to_value(&clean).unwrap_or(Value::Null);
    if let (Some(len), Some(obj)) = (text_len, val.as_object_mut()) {
        obj.insert("text".into(), Value::String("<REDACTED>".into()));
        obj.insert("text_len".into(), Value::Number(len.into()));
    }
    val
}

/// Re-verify a cached `@eN` reference against fresh live AX nodes, failing closed with `STALE_REF`
/// both when the element disappears and when it moves by more than 120px.
fn resolve_live_ref_match(
    raw_ref: &str,
    el: &agent_android_vision::UiElement,
    live_nodes: &[AxNode],
) -> CoreResult<((i32, i32), usize)> {
    let Some(live_idx) = find_matching_live_node(el, live_nodes) else {
        return Err(CoreError::with_details(
            "STALE_REF",
            format!(
                "Element ref '{raw_ref}' is no longer present in live AX tree; re-observe first."
            ),
            Some("Call `observe` again before retrying.".into()),
            json!({
                "stale_cause": "element_disappeared",
                "ref": raw_ref,
            }),
        ));
    };
    let live_pt = pick_unoccluded_tap_point(live_nodes, live_idx);
    let dx = (live_pt.0 - el.center.0).abs();
    let dy = (live_pt.1 - el.center.1).abs();
    if dx > 120 || dy > 120 {
        return Err(CoreError::with_details(
            "STALE_REF",
            format!(
                "Element ref '{raw_ref}' moved significantly ({:?} -> {:?}); re-observe first.",
                el.center, live_pt
            ),
            None,
            json!({
                "stale_cause": "element_moved",
                "ref": raw_ref,
                "old_center": el.center,
                "new_center": live_pt,
            }),
        ));
    }
    Ok((live_pt, live_idx))
}

fn node_display_label(n: &AxNode) -> Option<&str> {
    [n.label.trim(), n.text.trim(), n.content_desc.trim()]
        .into_iter()
        .find(|s| !s.is_empty())
}

/// Resolve the smallest live AX node containing `(x, y)` together with its effective label and package.
fn resolve_node_at_point(
    nodes: &[AxNode],
    x: i32,
    y: i32,
) -> (Option<usize>, Option<String>, Option<String>) {
    let smallest_idx = nodes
        .iter()
        .enumerate()
        .filter(|(_, n)| point_in_ax_bounds(x, y, n.bounds) && n.bounds.area() > 0)
        .min_by_key(|(_, n)| n.bounds.area())
        .map(|(i, _)| i);

    let label = smallest_idx
        .and_then(|i| node_display_label(&nodes[i]))
        .or_else(|| {
            nodes
                .iter()
                .filter(|n| {
                    point_in_ax_bounds(x, y, n.bounds)
                        && n.bounds.area() > 0
                        && node_display_label(n).is_some()
                })
                .min_by_key(|n| n.bounds.area())
                .and_then(node_display_label)
        })
        .map(ToString::to_string);

    let package = smallest_idx
        .map(|i| nodes[i].package.trim())
        .filter(|p| !p.is_empty())
        .or_else(|| {
            nodes
                .iter()
                .filter(|n| {
                    point_in_ax_bounds(x, y, n.bounds)
                        && n.bounds.area() > 0
                        && !n.package.trim().is_empty()
                })
                .min_by_key(|n| n.bounds.area())
                .map(|n| n.package.trim())
        })
        .map(ToString::to_string);

    (smallest_idx, label, package)
}

#[cfg(test)]
mod security_tests {
    use std::sync::Arc;

    use agent_android_vision::{BBox, UiElement};

    use super::*;
    use crate::backend::MockAndroidBackend;
    use crate::error::EXIT_POLICY;

    #[tokio::test]
    async fn push_file_confines_local_path_to_runtime_uploads_when_restricted() {
        let tmp = tempfile::tempdir().unwrap();
        let outside = tmp.path().join("secret_outside.txt");
        std::fs::write(&outside, b"host secret").unwrap();

        let runtime = tmp.path().join("rt");
        let mock = Arc::new(MockAndroidBackend::new());
        let client =
            AndroidClient::with_backend(mock, None, true, false, false, None, runtime.clone());

        // Outside path MUST fail closed with UNSAFE_OUTPUT_PATH when restricted.
        let err = client
            .act(&AndroidAction {
                action: "push_file".into(),
                local_path: Some(outside.display().to_string()),
                remote_path: Some("/sdcard/stolen.txt".into()),
                restrict_output_to_runtime: true,
                ..Default::default()
            })
            .await
            .unwrap_err();
        assert_eq!(err.code(), "UNSAFE_OUTPUT_PATH");
        assert_eq!(err.exit_code(), EXIT_POLICY);

        // Traversal out of uploads/ MUST fail closed.
        let trav = client
            .act(&AndroidAction {
                action: "push_file".into(),
                local_path: Some("../approvals.json".into()),
                remote_path: Some("/sdcard/stolen.json".into()),
                restrict_output_to_runtime: true,
                ..Default::default()
            })
            .await
            .unwrap_err();
        assert_eq!(trav.code(), "UNSAFE_OUTPUT_PATH");
        assert_eq!(trav.exit_code(), EXIT_POLICY);

        // Regular file inside runtime/uploads/ succeeds.
        let uploads = runtime.join("uploads");
        std::fs::create_dir_all(&uploads).unwrap();
        let allowed = uploads.join("photo.txt");
        std::fs::write(&allowed, b"hello").unwrap();
        let ok = client
            .act(&AndroidAction {
                action: "push_file".into(),
                local_path: Some("photo.txt".into()),
                remote_path: Some("/sdcard/Download/photo.txt".into()),
                restrict_output_to_runtime: true,
                ..Default::default()
            })
            .await
            .unwrap();
        assert_eq!(ok["ok"], true);
    }

    #[tokio::test]
    async fn broker_required_auto_enqueues_and_dedups_approval_card_and_enforces_rate_limit() {
        let tmp = tempfile::tempdir().unwrap();
        let mock = Arc::new(MockAndroidBackend::new());
        mock.state.lock().unwrap().custom_ax_xml = Some(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<hierarchy rotation="0">
  <node index="0" text="Confirm purchase" resource-id="com.example.shop:id/buy" class="android.widget.Button" package="com.example.shop" clickable="true" enabled="true" bounds="[40,300][500,420]" />
</hierarchy>"#
                .into(),
        );
        mock.state.lock().unwrap().foreground_package = "com.example.shop".into();

        let mut client = AndroidClient::with_backend(
            mock.clone(),
            None,
            true,
            false,
            false,
            None,
            tmp.path().join("rt"),
        )
        .with_approval_mode(ApprovalPolicyMode::BrokerRequired);
        client.policy.min_action_interval_ms = 5_000.0;

        let act_req = AndroidAction {
            action: "tap".into(),
            label: Some("Confirm purchase".into()),
            confirm_risky: true,
            ..Default::default()
        };

        // First call returns APPROVAL_RECEIPT_REQUIRED AND auto-enqueues a pending ApprovalCard!
        let err1 = client.act(&act_req).await.unwrap_err();
        assert_eq!(err1.code(), "APPROVAL_RECEIPT_REQUIRED");
        assert_eq!(err1.exit_code(), EXIT_POLICY);
        let env1 = err1.to_json_envelope();
        let card_id = env1["details"]["card_id"]
            .as_str()
            .expect("card_id in details")
            .to_string();
        assert_eq!(env1["details"]["expected_package"], "com.example.shop");
        assert!(env1["details"]["expires_at_ms"].as_u64().unwrap_or(0) > 0);
        assert_eq!(client.approval_broker().list_pending().len(), 1);

        // Second identical call deduplicates to the exact same pending card_id!
        let err2 = client.act(&act_req).await.unwrap_err();
        let env2 = err2.to_json_envelope();
        assert_eq!(env2["details"]["card_id"], card_id);
        assert_eq!(client.approval_broker().list_pending().len(), 1);

        // Operator approves the auto-enqueued card and mints a single-use receipt.
        client
            .approval_broker()
            .decide(
                &card_id,
                crate::ApprovalDecisionKind::AllowOnce,
                "operator",
                None,
            )
            .unwrap();
        let receipt = client
            .approval_broker()
            .issue_receipt_for_card(&card_id, "com.example.shop", 0)
            .unwrap();
        let mut with_rcpt = act_req.clone();
        with_rcpt.approval_receipt = Some(receipt);
        let ok = client.act(&with_rcpt).await.unwrap();
        assert_eq!(ok["ok"], true);

        // Immediate second receipt-bearing action MUST still hit RATE_LIMITED (not bypass rate limit).
        let err3 = client.act(&act_req).await.unwrap_err();
        let card2 = err3.to_json_envelope()["details"]["card_id"]
            .as_str()
            .unwrap()
            .to_string();
        client
            .approval_broker()
            .decide(
                &card2,
                crate::ApprovalDecisionKind::AllowOnce,
                "operator",
                None,
            )
            .unwrap();
        let receipt2 = client
            .approval_broker()
            .issue_receipt_for_card(&card2, "com.example.shop", 0)
            .unwrap();
        let mut with_rcpt2 = act_req.clone();
        with_rcpt2.approval_receipt = Some(receipt2);
        let rl_err = client.act(&with_rcpt2).await.unwrap_err();
        assert_eq!(rl_err.code(), "RATE_LIMITED");
        assert_eq!(rl_err.exit_code(), EXIT_POLICY);
    }

    #[tokio::test]
    async fn press_button_cannot_spoof_escape_label_to_bypass_strict_block() {
        let tmp = tempfile::tempdir().unwrap();
        let mock = Arc::new(MockAndroidBackend::new());
        mock.state.lock().unwrap().foreground_package = "viva.republica.toss".into();
        let client =
            AndroidClient::with_backend(mock, None, true, true, false, None, tmp.path().join("rt"))
                .with_blocked_prefixes(vec!["viva.republica.toss".into()]);

        // Attempt to spoof escape action `label: "home"` while pressing `button: "enter"` in Toss.
        let spoof_err = client
            .act(&AndroidAction {
                action: "press_button".into(),
                button: Some("enter".into()),
                label: Some("home".into()),
                ..Default::default()
            })
            .await
            .unwrap_err();
        assert_eq!(spoof_err.code(), "BLOCKED_SENSITIVE_APP");
        assert_eq!(spoof_err.exit_code(), EXIT_POLICY);

        // Actual `button: "home"` escape still works.
        let ok = client
            .act(&AndroidAction {
                action: "press_button".into(),
                button: Some("home".into()),
                ..Default::default()
            })
            .await
            .unwrap();
        assert_eq!(ok["ok"], true);
    }

    #[tokio::test]
    async fn raw_xy_launcher_tap_uses_live_ax_and_custom_policy_and_fill_triggers_tap_risk() {
        let tmp = tempfile::tempdir().unwrap();
        let mock = Arc::new(MockAndroidBackend::new());
        // First observe a benign screen to populate stale `last_obs`.
        mock.state.lock().unwrap().foreground_package = "com.example.notes".into();
        mock.state.lock().unwrap().custom_ax_xml = Some(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<hierarchy rotation="0">
  <node index="0" text="Hello" resource-id="com.example.notes:id/hello" class="android.widget.TextView" package="com.example.notes" clickable="true" enabled="true" bounds="[100,100][300,300]" />
</hierarchy>"#
                .into(),
        );
        let mut client = AndroidClient::with_backend(
            mock.clone(),
            None,
            true,
            true,
            false,
            None,
            tmp.path().join("rt"),
        );
        client.policy.min_action_interval_ms = 0.0;
        client
            .policy
            .blocked_prefixes
            .push("com.custom.vault".into());
        client
            .policy
            .blocked_prefixes
            .push("viva.republica.toss".into());
        client.observe(&ObserveOptions::default()).await.unwrap();

        // Screen switches to Launcher showing Toss (user-blocked package prefix) + custom blocked package icon.
        mock.state.lock().unwrap().foreground_package =
            "com.google.android.apps.nexuslauncher".into();
        mock.state.lock().unwrap().custom_ax_xml = Some(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<hierarchy rotation="0">
  <node index="0" text="viva.republica.toss" content-desc="viva.republica.toss" resource-id="com.google.android.apps.nexuslauncher:id/icon" class="android.widget.TextView" package="com.google.android.apps.nexuslauncher" clickable="true" enabled="true" bounds="[100,100][300,300]" />
  <node index="1" text="com.custom.vault" resource-id="com.google.android.apps.nexuslauncher:id/icon2" class="android.widget.TextView" package="com.google.android.apps.nexuslauncher" clickable="true" enabled="true" bounds="[400,100][600,300]" />
</hierarchy>"#
                .into(),
        );

        // Raw (x, y) tap over user-blocked icon MUST fail closed even with stale last_obs AND spoofed label!
        let err_toss = client
            .act(&AndroidAction {
                action: "tap".into(),
                x: Some(200.0),
                y: Some(200.0),
                label: Some("Calculator".into()),
                ..Default::default()
            })
            .await
            .unwrap_err();
        assert_eq!(err_toss.code(), "BLOCKED_APP_LAUNCHER_TAP");
        assert_eq!(err_toss.exit_code(), EXIT_POLICY);

        // Raw (x, y) tap over custom policy blocked_prefixes package MUST also be blocked!
        let err_custom = client
            .act(&AndroidAction {
                action: "tap".into(),
                x: Some(500.0),
                y: Some(200.0),
                ..Default::default()
            })
            .await
            .unwrap_err();
        assert_eq!(err_custom.code(), "BLOCKED_APP_LAUNCHER_TAP");
        assert_eq!(err_custom.exit_code(), EXIT_POLICY);

        // `fill` on a risky resource_id MUST trigger `tap_risk_triggered` (`APPROVAL_REQUIRED`).
        mock.state.lock().unwrap().foreground_package = "com.example.shop".into();
        mock.state.lock().unwrap().custom_ax_xml = Some(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<hierarchy rotation="0">
  <node index="0" text="" resource-id="com.example.shop:id/pay_amount_input" class="android.widget.EditText" package="com.example.shop" clickable="true" enabled="true" bounds="[100,400][600,500]" />
</hierarchy>"#
                .into(),
        );
        let fill_err = client
            .act(&AndroidAction {
                action: "fill".into(),
                x: Some(200.0),
                y: Some(450.0),
                text: Some("50000".into()),
                ..Default::default()
            })
            .await
            .unwrap_err();
        assert_eq!(fill_err.code(), "APPROVAL_REQUIRED");
        assert_eq!(fill_err.exit_code(), EXIT_POLICY);
    }

    #[test]
    fn live_ref_recheck_fails_closed_when_element_disappears() {
        let el = UiElement {
            element_ref: "@e1".into(),
            label: "Save".into(),
            role: "button".into(),
            source: "ax".into(),
            bounds: BBox::new(100, 100, 200, 80),
            center: (200, 140),
            resource_id: Some("com.example:id/save".into()),
            package: Some("com.example".into()),
            clickable: true,
            enabled: true,
            confidence: Some(1.0),
            focused: false,
            selected: false,
            checked: false,
        };
        let other_node = AxNode {
            label: "Delete Account".into(),
            text: "Delete Account".into(),

use std::path::Path;
use std::time::Duration;

use agent_android_protocol::{
    AxBounds, AxNode, HID_MOUSE_BTN_BACK, HID_MOUSE_BTN_FORWARD, HID_MOUSE_BTN_LEFT,
    HID_MOUSE_BTN_MIDDLE, HID_MOUSE_BTN_RIGHT, KEYCODE_ESCAPE, KeyStroke, ScreenGeometry,
    SliderConfig, SliderController, SliderGeometry, SliderOutcome, directional_swipe_coords,
    resolve_key_spec, scroll_swipe_coords,
};
use agent_android_vision::{CoordinateSpace, visual_top_banner_hint};
use serde_json::{Map, Value, json};

use super::*;
use crate::error::{CoreError, CoreResult, Outcome};
use crate::journal::JournalRecordExtras;
use crate::policy::{
    ApprovalPolicyMode, BlockedAppTapGuard, ControlPolicy, TapRisk, detect_hidden_secure_keypad,
    inspect_tap_risk_with_packages, match_financial_action_label,
    match_irreversible_destructive_label, sensitive_packages_by_area,
};
use crate::privacy::{RedactionMode, privacy_mode_env_enabled, redact_ax_nodes};
use crate::runtime_paths::validate_mcp_output_path;
use crate::secrets::{SecretAccessScope, ZeroizingSecret, validate_secret_alias};
use crate::selector::SelectorQuery;
use crate::state_journal::zen_mode_to_dnd_name;
use agent_android_protocol::DeviceStatus;

impl AndroidClient {
    pub(super) fn enforce_control_enabled_and_not_paused(&self, action: &str) -> CoreResult<()> {
        if !self.policy.allow_control {
            return Err(CoreError::policy(
                "CONTROL_DISABLED",
                format!(
                    "Mutating action '{action}' refused in read-only mode. Pass --allow-control or set {}=1.",
                    crate::policy::CONTROL_ENV_VAR
                ),
            ));
        }
        if self.policy.is_paused() {
            return Err(CoreError::policy_with_details(
                "PAUSED_BY_HUMAN",
                "AI control is paused for human takeover. Run `agent-android resume` in a local terminal when ready.",
                json!({ "reason": self.policy.pause_reason() }),
            ));
        }
        Ok(())
    }

    pub async fn pull(
        &self,
        remote_path: &str,
        local_path: &Path,
        serial: Option<&str>,
        overwrite: bool,
    ) -> CoreResult<Value> {
        let res = self
            .backend
            .pull_file(remote_path, local_path, self.eff_serial(serial), overwrite)
            .await?;
        Ok(json!({
            "ok": true,
            "outcome": Outcome::Done.as_str(),
            "remote_path": res.remote_path,
            "local_path": res.local_path,
            "size_bytes": res.size_bytes,
            "mode": res.mode,
        }))
    }

    /// Execute a policy-checked mutating action (`tap`, `swipe`, `scroll`, `type_text`,
    /// `fill`, `press_key`, `press_button`, `home`, `back`, `rotate`, `launch_app`,
    /// `terminate_app`, `push_file`, `dnd`, `display_power`).
    ///
    /// Refuses with `SESSION_TAINTED` while the session is tainted, fences `control_epoch`
    /// (`EPOCH_MISMATCH`), journals a redacted outcome (never typed text) and taints the session
    /// whenever the outcome is `unknown`.
    pub async fn act(&self, req: &AndroidAction) -> CoreResult<Value> {
        let started = Instant::now();
        let act_name = normalize_action_name(&req.action);
        let mut res = match self.preflight_mutation_for_serial(
            req.serial.as_deref(),
            req.control_epoch,
            req.session_key.as_deref(),
        ) {
            Ok(()) => self.act_inner(req).await,
            Err(err) => Err(err),
        };
        if let Ok(ref mut val) = res {
            let human_msgs = self.steering.drain().unwrap_or_default();
            if !human_msgs.is_empty()
                && let Some(map) = val.as_object_mut()
            {
                map.insert("human_said".into(), serde_json::to_value(&human_msgs)?);
            }
        }
        let target = req
            .element_ref
            .clone()
            .or_else(|| req.selector.as_ref().map(|_| "selector".to_string()))
            .or_else(|| match (req.x, req.y) {
                (Some(_), Some(_)) => Some("point".to_string()),
                _ => None,
            });
        let extras = JournalRecordExtras {
            request_id: req.request_id.clone(),
            args_summary: Some(summarize_action_args(req)),
            ax_diff_summary: res.as_ref().ok().and_then(|v| {
                v.get("observation").and_then(|o| o.get("diff")).map(|d| {
                    let added = d
                        .get("added")
                        .and_then(Value::as_array)
                        .map(Vec::len)
                        .unwrap_or(0);
                    let removed = d
                        .get("removed")
                        .and_then(Value::as_array)
                        .map(Vec::len)
                        .unwrap_or(0);
                    format!("+{added}/-{removed}")
                })
            }),
            thumbnail_b64: res.as_ref().ok().and_then(|v| {
                v.get("observation")
                    .and_then(|o| o.get("thumbnail_b64"))
                    .and_then(Value::as_str)
                    .map(ToString::to_string)
            }),
        };
        self.finish_mutation_with_extras_for_serial(
            &act_name,
            target,
            req.package.clone(),
            req.serial.as_deref(),
            req.control_epoch,
            started,
            &res,
            extras,
        );
        res
    }

    /// Inner `act` pipeline (policy gates + backend dispatch) without taint/journal bookkeeping.
    pub(super) async fn act_inner(&self, req: &AndroidAction) -> CoreResult<Value> {
        let act_name = normalize_action_name(&req.action);
        let serial_opt = self.eff_serial(req.serial.as_deref());

        // Control lock admission check
        self.control_lock
            .check_admitted(req.session_key.as_deref())?;

        // Stale-screen & takeover-generation guard when caller pins `observation_id`
        if let Some(ref pinned_id) = req.observation_id {
            let (current, obs_takeover_gen) = {
                let guard = self.last_obs.lock().unwrap_or_else(|e| e.into_inner());
                (
                    guard.as_ref().map(|o| o.observation_id.clone()),
                    guard.as_ref().map(|o| o.takeover_gen),
                )
            };
            if current.as_deref() != Some(pinned_id.as_str()) {
                return Err(CoreError::with_details(
                    "STALE_OBSERVATION",
                    format!(
                        "Pinned observation_id '{pinned_id}' does not match latest observation ({current:?})."
                    ),
                    Some("Call `observe` again before acting on stale coordinates/refs.".into()),
                    json!({ "expected": pinned_id, "latest": current }),
                ));
            }
            if let Some(tg) = obs_takeover_gen {
                self.takeover_guard.validate_observation_generation(tg)?;
            }
        }

        // Atomic `request_id` reservation guard (`InFlight` -> `Done` | `UnknownRecorded`;
        // released ONLY on `Outcome::NotSent`, panic-safe & cancellation-safe via Drop).
        let args_sha256 = hash_action_args(req);
        let reserved_req_id = self
            .policy
            .reserve_request_id(req.request_id.as_deref(), &args_sha256)?;
        struct RequestIdGuard<'a> {
            policy: &'a ControlPolicy,
            request_id: Option<&'a str>,
            active: bool,
        }
        impl<'a> RequestIdGuard<'a> {
            fn commit(mut self, outcome: Outcome) {
                if self.active {
                    self.policy.finalize_request_id(self.request_id, outcome);
                    self.active = false;
                }
            }
        }
        impl Drop for RequestIdGuard<'_> {
            fn drop(&mut self) {
                if self.active {
                    self.policy
                        .finalize_request_id(self.request_id, Outcome::NotSent);
                }
            }
        }
        let req_id_guard = RequestIdGuard {
            policy: &self.policy,
            request_id: req.request_id.as_deref(),
            active: reserved_req_id,
        };

        // Allow receipt-bearing requests through static preflight so `evaluate_risky_action_gate`
        // performs cryptographic single-use receipt verification under `BrokerRequired` / `ConfirmFlag`.
        let effective_confirm = req.confirm_risky || req.approval_receipt.is_some();

        // For `press_button`, NEVER allow caller-supplied `req.label` to spoof an escape button
        // (`home`/`sleep`/`recents`) to bypass `strict_block` / `BLOCKED_SENSITIVE_APP`.
        let initial_label: Option<String> = if act_name == "press_button" {
            req.button.clone()
        } else {
            req.label.clone()
        };

        // Fail-closed static policy preflight BEFORE ANY backend call (`banner_guard`, IME,
        // `get_status`, `get_foreground_state`, `dump_ax_tree`, etc.): ZERO device mutations!
        if let Err(err) = self.policy.check_action_preflight(
            &act_name,
            req.package.as_deref(),
            &[],
            initial_label.as_deref(),
            req.uri.as_deref(),
            effective_confirm,
        ) {
            // Under `BrokerRequired`, defer `APPROVAL_RECEIPT_REQUIRED` to `evaluate_risky_action_gate`
            // so receipts can be verified or a pending `ApprovalCard` can be auto-enqueued with live context.
            if err.code() != "APPROVAL_RECEIPT_REQUIRED" {
                let early_risk = self.policy.assess_action_risk_with_uri(
                    &act_name,
                    req.package.as_deref(),
                    &[],
                    initial_label.as_deref(),
                    req.uri.as_deref(),
                );
                self.policy.record_policy_refusal();
                req_id_guard.commit(Outcome::NotSent);
                self.policy.record_audit_with_risk(
                    &act_name,
                    &sanitized_audit_params(req),
                    Outcome::NotSent.as_str(),
                    false,
                    Some(err.code()),
                    early_risk.category,
                    early_risk.level,
                );
                return Err(err);
            }
        }

        // Fail-closed MCP `push_file` local_path confinement BEFORE touching rate limits or backend.
        let confined_push_local_path = if act_name == "push_file" && req.restrict_output_to_runtime
        {
            let lp = req.local_path.as_deref().ok_or_else(|| {
                CoreError::coded("INVALID_PARAMS", "push_file requires `local_path`.")
            })?;
            let uploads_dir = self.runtime_dir.join("uploads");
            match validate_mcp_output_path(lp, &uploads_dir, "") {
                Ok(p) => Some(p),
                Err(err) => {
                    self.policy.record_policy_refusal();
                    req_id_guard.commit(Outcome::NotSent);
                    self.policy.record_audit_with_risk(
                        &act_name,
                        &sanitized_audit_params(req),
                        Outcome::NotSent.as_str(),
                        false,
                        Some(err.code()),
                        None,
                        crate::policy::RiskLevel::Block,
                    );
                    return Err(err);
                }
            }
        } else {
            None
        };

        // Gather live foreground state (read-only) and enforce foreground sensitive/scope gates
        // BEFORE any statusbar/banner/IME touch.
        let fg_pkgs = match self.backend.get_foreground_state(serial_opt).await {
            Ok(fg) => fg.visible_packages,
            Err(_) => Vec::new(),
        };
        if let Err(err) = self.policy.check_action_preflight(
            &act_name,
            req.package.as_deref(),
            &fg_pkgs,
            initial_label.as_deref(),
            req.uri.as_deref(),
            effective_confirm,
        ) {
            if err.code() != "APPROVAL_RECEIPT_REQUIRED" {
                let fg_risk = self.policy.assess_action_risk_with_uri(
                    &act_name,
                    req.package.as_deref(),
                    &fg_pkgs,
                    initial_label.as_deref(),
                    req.uri.as_deref(),
                );
                self.policy.record_policy_refusal();
                req_id_guard.commit(Outcome::NotSent);
                self.policy.record_audit_with_risk(
                    &act_name,
                    &sanitized_audit_params(req),
                    Outcome::NotSent.as_str(),
                    false,
                    Some(err.code()),
                    fg_risk.category,
                    fg_risk.level,
                );
                return Err(err);
            }
        }

        // Read-only call-guard check (cached for banner_guard after policy passes)
        let mut cached_status: Option<DeviceStatus> = None;
        if req.call_guard {
            if let Ok(st) = self.backend.get_status(serial_opt).await {
                if st.in_call {
                    self.policy.record_policy_refusal();
                    req_id_guard.commit(Outcome::NotSent);
                    return Err(CoreError::policy_with_details(
                        "INCOMING_CALL_ACTIVE",
                        format!(
                            "Aborted '{act_name}' because a phone/VoIP call is active ({}).",
                            st.call.state
                        ),
                        serde_json::to_value(&st.call)?,
                    ));
                }
                cached_status = Some(st);
            }
        }

        // Read-only target resolution BEFORE policy check so risky-label / overlay / irreversible gates see it!
        let mut resolved_xy: Option<(i32, i32)> = None;
        let mut resolved_label: Option<String> = initial_label;
        let mut resolved_ax_nodes: Vec<AxNode> = Vec::new();
        let mut resolved_target_idx: Option<usize> = None;
        let mut resolved_ime_bounds: Option<AxBounds> = None;
        let mut target_from_raw_coords = false;
        let mut pinned_el_for_banner_recheck: Option<agent_android_vision::UiElement> = None;
        let mut multi_touch_points: Vec<(i32, i32)> = Vec::new();

        if matches!(
            act_name.as_str(),
            "tap" | "double_tap" | "long_press" | "fill" | "set_slider"
        ) {
            if let Some(ref raw_ref) = req.element_ref {
                // Support generation-pinned refs (`@e3-s2` -> base `@e3`, pinned gen `2`)
                // as well as plain `@e3`, failing closed on stale pinned generations!
                let (base_ref, pinned_gen) = parse_generation_pinned_ref(raw_ref);
                let (found, cached_nodes, actual_gen, obs_takeover_gen, cached_ime) = {
                    let guard = self.last_obs.lock().unwrap_or_else(|e| e.into_inner());
                    let actual_gen = guard.as_ref().map(|o| o.refs_generation);
                    let obs_takeover_gen = guard.as_ref().map(|o| o.takeover_gen);
                    let found = guard.as_ref().and_then(|o| {
                        o.elements
                            .iter()
                            .find(|e| e.element_ref.eq_ignore_ascii_case(base_ref))
                            .cloned()
                    });
                    let nodes = guard
                        .as_ref()
                        .map(|o| o.ax_nodes.clone())
                        .unwrap_or_default();
                    let ime = guard.as_ref().and_then(|o| o.ime_bounds);
                    (found, nodes, actual_gen, obs_takeover_gen, ime)
                };
                if let Some(tg) = obs_takeover_gen {
                    self.takeover_guard.validate_observation_generation(tg)?;
                }
                if let (Some(want_gen), Some(cur_gen)) = (pinned_gen, actual_gen) {
                    if want_gen != cur_gen {
                        return Err(CoreError::with_details(
                            "STALE_REF_GENERATION",
                            format!(
                                "Pinned ref '{raw_ref}' belongs to generation s{want_gen}, but latest observation is s{cur_gen}; re-observe first."
                            ),
                            None,
                            json!({
                                "stale_cause": "generation_mismatch",
                                "expected_generation": want_gen,
                                "actual_generation": cur_gen,
                            }),
                        ));
                    }
                }
                let el = found.ok_or_else(|| {
                    let cause = self.ref_stabilizer.lock().unwrap_or_else(|e| e.into_inner()).classify_missing(base_ref);
                    CoreError::with_details(
                        "ELEMENT_NOT_FOUND",
                        format!("Element ref '{raw_ref}' not found in latest observation ({cause}); run `observe` first."),
                        None,
                        json!({ "stale_cause": cause, "ref": raw_ref }),
                    )
                })?;

                // Re-verify live AX coordinates on live devices (TOCTOU guard — fail closed if vanished)
                if !self.is_mock() && req.display_id.is_none() {
                    if let Ok((live_ax, _)) = self
                        .backend
                        .dump_ax_tree(
                            serial_opt,
                            false,
                            false,
                            req.display_id,
                            Some(Duration::from_secs(5)),
                        )
                        .await
                    {
                        resolved_ime_bounds = live_ax.ime_bounds;
                        let (live_pt, live_idx) =
                            resolve_live_ref_match(raw_ref, &el, &live_ax.nodes)?;
                        resolved_xy = Some(live_pt);
                        resolved_target_idx = Some(live_idx);
                        resolved_ax_nodes = live_ax.nodes;
                    } else {
                        resolved_xy = Some(el.center);
                        resolved_ax_nodes = cached_nodes;
                        resolved_ime_bounds = cached_ime;
                    }
                } else {
                    if let Some(idx) = find_matching_live_node(&el, &cached_nodes) {
                        resolved_xy = Some(pick_unoccluded_tap_point(&cached_nodes, idx));
                        resolved_target_idx = Some(idx);
                    } else {
                        resolved_xy = Some(el.center);
                    }
                    resolved_ax_nodes = cached_nodes;
                    resolved_ime_bounds = cached_ime;
                }
                if resolved_label.is_none() {
                    resolved_label = Some(el.label.clone());
                }
                pinned_el_for_banner_recheck = Some(el);
            } else if let Some(ref sel_val) = req.selector {
                let q = SelectorQuery::parse_value(sel_val)?;
                let (ax, _) = self
                    .backend
                    .dump_ax_tree(
                        serial_opt,
                        false,
                        false,
                        req.display_id,
                        Some(Duration::from_secs(10)),
                    )
                    .await?;
                resolved_ime_bounds = ax.ime_bounds;
                let first_idx = {
                    // Fail closed on an ambiguous selector instead of tapping the first node in
                    // document order: `{"id": "send"}` must never resolve to `resend_code`.
                    let target = q.find_unique(&ax.nodes, "tap target")?;
                    ax.nodes.iter().position(|n| std::ptr::eq(n, target))
                };
                if let Some(idx) = first_idx {
                    resolved_xy = Some(pick_unoccluded_tap_point(&ax.nodes, idx));
                    if resolved_label.is_none() {
                        resolved_label = Some(ax.nodes[idx].label.clone());
                    }
                    resolved_target_idx = Some(idx);
                }
                resolved_ax_nodes = ax.nodes;
            } else if let (Some(rx), Some(ry)) = (req.x, req.y) {
                target_from_raw_coords = true;
                let geom = self
                    .backend
                    .get_geometry(serial_opt, req.display_id)
                    .await?;
                let space = CoordinateSpace::parse(req.coord_space.as_deref().unwrap_or("pixel"))?;
                let (pt, _phys_pt) = resolve_rotated_point(rx, ry, space, geom)?;
                resolved_xy = Some(pt);
                // Always fetch fresh live AX nodes before coordinate taps (falling back to cached
                // `last_obs` only if live dump fails) so `BlockedAppTapGuard`, `inspect_tap_risk`,
                // `detect_hidden_secure_keypad`, and IME-occlusion guard cannot be bypassed by stale `last_obs`.
                let (cached, cached_ime) = {
                    let guard = self.last_obs.lock().unwrap_or_else(|e| e.into_inner());
                    (
                        guard
                            .as_ref()
                            .map(|o| o.ax_nodes.clone())
                            .unwrap_or_default(),
                        guard.as_ref().and_then(|o| o.ime_bounds),
                    )
                };
                if let Ok((ax, _)) = self
                    .backend
                    .dump_ax_tree(
                        serial_opt,
                        false,
                        false,
                        req.display_id,
                        Some(Duration::from_secs(5)),
                    )
                    .await
                    && !ax.nodes.is_empty()
                {
                    resolved_ime_bounds = ax.ime_bounds;
                    resolved_ax_nodes = ax.nodes;
                } else if !cached.is_empty() && req.display_id.is_none() {
                    resolved_ax_nodes = cached;
                    resolved_ime_bounds = cached_ime;
                }
                if let Some((tx, ty)) = resolved_xy {
                    let (idx, node_lbl, _node_pkg) =
                        resolve_node_at_point(&resolved_ax_nodes, tx, ty);
                    resolved_target_idx = idx;
                    if resolved_label.is_none() {
                        resolved_label = node_lbl;
                    }
                }
            } else if let Some(ref lbl) = req.label {
                let q = SelectorQuery::parse_str(lbl)?;
                let (ax, _) = self
                    .backend
                    .dump_ax_tree(
                        serial_opt,
                        false,
                        false,
                        req.display_id,
                        Some(Duration::from_secs(10)),
                    )
                    .await?;
                resolved_ime_bounds = ax.ime_bounds;
                let first_idx = {
                    let target = q.find_unique(&ax.nodes, &format!("label '{lbl}'"))?;
                    ax.nodes.iter().position(|n| std::ptr::eq(n, target))
                };
                if let Some(idx) = first_idx {
                    resolved_xy = Some(pick_unoccluded_tap_point(&ax.nodes, idx));
                    resolved_target_idx = Some(idx);
                }
                resolved_ax_nodes = ax.nodes;
            }
        } else if matches!(act_name.as_str(), "multi_touch" | "uhid_mouse") {
            let eff_display = if act_name == "multi_touch" {
                req.touch_plan
                    .as_ref()
                    .and_then(|p| p.display_id)
                    .or(req.display_id)
            } else {
                req.display_id
            };
            if act_name == "multi_touch" {
                if let Some(ref plan) = req.touch_plan {
                    for step in &plan.steps {
                        let pt = (step.x, step.y);
                        if !multi_touch_points.contains(&pt) {
                            multi_touch_points.push(pt);
                        }
                    }
                    if let Some(&first) = multi_touch_points.first() {
                        resolved_xy = Some(first);
                    }
                }
            } else if let (Some(rx), Some(ry)) = (req.x, req.y) {
                let geom = self.backend.get_geometry(serial_opt, eff_display).await?;
                let space = CoordinateSpace::parse(req.coord_space.as_deref().unwrap_or("pixel"))?;
                let (pt, _) = resolve_rotated_point(rx, ry, space, geom)?;
                resolved_xy = Some(pt);
            }
            let (cached, cached_ime) = {
                let guard = self.last_obs.lock().unwrap_or_else(|e| e.into_inner());
                (
                    guard
                        .as_ref()
                        .map(|o| o.ax_nodes.clone())
                        .unwrap_or_default(),
                    guard.as_ref().and_then(|o| o.ime_bounds),
                )
            };
            if let Ok((ax, _)) = self
                .backend
                .dump_ax_tree(
                    serial_opt,
                    false,
                    false,
                    eff_display,
                    Some(Duration::from_secs(5)),
                )
                .await
                && !ax.nodes.is_empty()
            {
                resolved_ime_bounds = ax.ime_bounds;
                resolved_ax_nodes = ax.nodes;
            } else if !cached.is_empty() && eff_display.is_none() {
                resolved_ax_nodes = cached;
                resolved_ime_bounds = cached_ime;
            }
            if let Some((tx, ty)) = resolved_xy {
                let (idx, node_lbl, _node_pkg) = resolve_node_at_point(&resolved_ax_nodes, tx, ty);
                resolved_target_idx = idx;
                if resolved_label.is_none() {
                    resolved_label = node_lbl;
                }
            }
        }

        // Merge split-screen / floating sensitive packages (>= 15% screen area) into fg_pkgs
        // so banking overlays are blocked even when mCurrentFocus is another window.
        let mut effective_fg_pkgs = fg_pkgs.clone();
        if !resolved_ax_nodes.is_empty() {
            let (sw, sh) = self
                .last_obs
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .as_ref()
                .map(|o| (o.width, o.height))
                .filter(|&(w, h)| w > 0 && h > 0)
                .unwrap_or((1080, 2400));
            for (pkg, _ratio) in
                sensitive_packages_by_area(&self.policy, &resolved_ax_nodes, sw, sh, 0.15)
            {
                if !effective_fg_pkgs
                    .iter()
                    .any(|p| p.eq_ignore_ascii_case(&pkg))
                {
                    effective_fg_pkgs.push(pkg);
                }
            }
        }

        // Inspect AX container/child scope BEFORE policy check so even unlabeled icons or raw `(x, y)`
        // taps, `set_slider`, `multi_touch`, and `uhid_mouse` over irreversible ("Factory reset"),
        // financial ("송금"/"Transfer"), or <15%-area sensitive overlays feed the monotonic risk ladder!
        let (tap_risk, scope_packages): (Option<TapRisk>, Vec<String>) = if act_name
            == "multi_touch"
        {
            let mut best_risk: Option<TapRisk> = None;
            let mut best_prio = 0u8;
            let mut all_pkgs: Vec<String> = Vec::new();
            for &(px, py) in &multi_touch_points {
                let (r, pkgs) = inspect_tap_risk_with_packages(&resolved_ax_nodes, px, py, None);
                for p in pkgs {
                    if !all_pkgs.iter().any(|x| x.eq_ignore_ascii_case(&p)) {
                        all_pkgs.push(p);
                    }
                }
                if let Some(tr) = r {
                    let prio = if match_irreversible_destructive_label(&tr.matched).is_some() {
                        3
                    } else if match_financial_action_label(&tr.matched).is_some() {
                        2
                    } else {
                        1
                    };
                    if prio > best_prio {
                        best_prio = prio;
                        best_risk = Some(tr);
                    }
                }
            }
            (best_risk, all_pkgs)
        } else if matches!(
            act_name.as_str(),
            "tap" | "double_tap" | "long_press" | "fill" | "set_slider" | "uhid_mouse"
        ) {
            if let Some((tx, ty)) = resolved_xy {
                let target_node = resolved_target_idx.and_then(|i| resolved_ax_nodes.get(i));
                inspect_tap_risk_with_packages(&resolved_ax_nodes, tx, ty, target_node)
            } else {
                (None, Vec::new())
            }
        } else {
            (None, Vec::new())
        };
        // P0-CO-05: Merge ALL unique packages from `inspect_tap_risk`'s scope into `effective_fg_pkgs`
        for pkg in scope_packages {
            if !effective_fg_pkgs
                .iter()
                .any(|p| p.eq_ignore_ascii_case(&pkg))
            {
                effective_fg_pkgs.push(pkg);
            }
        }
        if let Some(ref tr) = tap_risk {
            if resolved_label.is_none()
                || match_irreversible_destructive_label(&tr.matched).is_some()
                || match_financial_action_label(&tr.matched).is_some()
            {
                if tr.kind == "risky_label" {
                    resolved_label = Some(tr.matched.clone());
                }
            }
        }
        // Unconditionally bind `press_button` label to `req.button` so caller-supplied `req.label`
        // can never spoof an escape action (`home`/`sleep`/`recents`).
        if act_name == "press_button" {
            resolved_label = req.button.clone();
        }

        // Assess monotonic `(floor, ceiling)` risk for both enforcement and redacted audit logging
        let risk_assessment = self.policy.assess_action_risk_with_uri(
            &act_name,
            req.package.as_deref(),
            &effective_fg_pkgs,
            resolved_label.as_deref(),
            req.uri.as_deref(),
        );

        // Enforce ALL fail-closed ControlPolicy gates STRICTLY BEFORE any banner_guard or IME dismissal
        let mut policy_res = self.policy.check_action(
            &act_name,
            req.package.as_deref(),
            &effective_fg_pkgs,
            resolved_label.as_deref(),
            req.uri.as_deref(),
            effective_confirm,
        );
        let mut rate_limit_deferred = false;
        if let Err(ref err) = policy_res {
            if err.code() == "APPROVAL_RECEIPT_REQUIRED" {
                rate_limit_deferred = true;
                policy_res = Ok(());
            }
        }
        let dangerous_key_hit =
            check_dangerous_key_or_messenger_submit(&act_name, req, &effective_fg_pkgs);
        let dangerous_key_triggered = dangerous_key_hit.is_some();
        // P0-CO-06: Dangerous hardware keycodes & messenger ENTER/submit require approval
        if policy_res.is_ok()
            && matches!(self.policy.approval_mode, ApprovalPolicyMode::ConfirmFlag)
            && !effective_confirm
        {
            if let Some(danger_err) = dangerous_key_hit {
                policy_res = Err(danger_err);
            }
        }
        let tap_risk_triggered = matches!(
            act_name.as_str(),
            "tap"
                | "double_tap"
                | "long_press"
                | "fill"
                | "set_slider"
                | "multi_touch"
                | "uhid_mouse"
        ) && tap_risk.is_some();
        // Additionally enforce AX container/child scope & Settings toggles when `!effective_confirm`
        if policy_res.is_ok()
            && matches!(self.policy.approval_mode, ApprovalPolicyMode::ConfirmFlag)
            && !effective_confirm
            && tap_risk_triggered
        {
            if let Some(risk) = tap_risk {
                policy_res = Err(CoreError::policy_with_details(
                    "APPROVAL_REQUIRED",
                    format!(
                        "Action '{act_name}' targets risky control ({}: {:?}); pass --confirm-risky to proceed.",
                        risk.kind, risk.matched
                    ),
                    json!({
                        "risk_kind": risk.kind,
                        "matched": risk.matched,
                        "package": risk.package,
                    }),
                ));
            }
        }
        // Hard ban on launcher/home-screen taps targeting blocked financial/sensitive apps.
        if policy_res.is_ok()
            && matches!(
                act_name.as_str(),
                "tap"
                    | "double_tap"
                    | "long_press"
                    | "fill"
                    | "set_slider"
                    | "multi_touch"
                    | "uhid_mouse"
            )
        {
            let launcher_guard = BlockedAppTapGuard::from_policy(&self.policy);
            let fg_pkg_opt = fg_pkgs.first().map(String::as_str);
            let target_node_pkg = resolved_target_idx
                .and_then(|i| resolved_ax_nodes.get(i))
                .map(|n| n.package.as_str())
                .filter(|p| !p.is_empty());
            let target_pkg_opt = req.package.as_deref().or(target_node_pkg);
            policy_res = launcher_guard.check_launcher_tap_blocked(
                fg_pkg_opt,
                resolved_label.as_deref(),
                target_pkg_opt,
            );
            // Also check live AX node label/package at raw coordinate point(s) so caller-supplied
            // `req.label` cannot mask a launcher tap on a blocked app icon.
            if policy_res.is_ok()
                && let Some((tx, ty)) = resolved_xy
            {
                let (_, pt_lbl, pt_pkg) = resolve_node_at_point(&resolved_ax_nodes, tx, ty);
                policy_res = launcher_guard.check_launcher_tap_blocked(
                    fg_pkg_opt,
                    pt_lbl.as_deref(),
                    req.package.as_deref().or(pt_pkg.as_deref()),
                );
            }
            if policy_res.is_ok() && act_name == "multi_touch" {
                for &(px, py) in &multi_touch_points {
                    let (_, pt_lbl, pt_pkg) = resolve_node_at_point(&resolved_ax_nodes, px, py);
                    if let Err(e) = launcher_guard.check_launcher_tap_blocked(
                        fg_pkg_opt,
                        pt_lbl.as_deref(),
                        req.package.as_deref().or(pt_pkg.as_deref()),
                    ) {
                        policy_res = Err(e);
                        break;
                    }
                }
            }
        }
        // Refuse automation when a hidden or scrambled secure numeric keypad is present.
        if policy_res.is_ok()
            && !resolved_ax_nodes.is_empty()
            && matches!(
                act_name.as_str(),
                "tap"
                    | "double_tap"
                    | "long_press"
                    | "fill"
                    | "type_text"
                    | "set_slider"
                    | "multi_touch"
                    | "uhid_mouse"
            )
        {
            policy_res = detect_hidden_secure_keypad(&resolved_ax_nodes);
        }
        // Enforce `ApprovalPolicyMode` (`ConfirmFlag` | `BrokerRequired` | `DenyAll`) via
        // `evaluate_risky_action_gate` whenever an action is risky or carries an `ApprovalReceipt`.
        let action_is_risky = matches!(
            risk_assessment.level,
            crate::policy::RiskLevel::Confirm
                | crate::policy::RiskLevel::TakeOver
                | crate::policy::RiskLevel::Block
        ) || tap_risk_triggered
            || dangerous_key_triggered;
        if policy_res.is_ok() && (action_is_risky || req.approval_receipt.is_some()) {
            let mut args_req = req.clone();
            args_req.approval_token = None;
            args_req.approval_receipt = None;
            let args_val = serde_json::to_value(&args_req).unwrap_or(Value::Null);
            let dev_id = self.effective_quarantine_serial(req.serial.as_deref());
            let lease_id = req.control_epoch.map(|e| e.to_string()).unwrap_or_default();
            let sess_id = req.session_key.as_deref().unwrap_or("");
            let expected_pkg = req
                .package
                .as_deref()
                .or_else(|| effective_fg_pkgs.first().map(String::as_str))
                .unwrap_or("");
            let binding = crate::approval::ApprovalBinding::new(
                sess_id, &dev_id, &lease_id, &act_name, &args_val,
            );
            let expected_action_digest =
                crate::approval::approval_action_digest(&binding, expected_pkg);
            let current_epoch = req
                .control_epoch
                .unwrap_or_else(|| self.effective_current_epoch().unwrap_or(0));
            if let Err(e) = crate::policy::evaluate_risky_action_gate(
                self.policy.approval_mode,
                req.confirm_risky,
                Some(&self.approval_broker),
                req.approval_receipt.as_ref(),
                &expected_action_digest,
                expected_pkg,
                current_epoch,
            ) {
                if self.policy.approval_mode == ApprovalPolicyMode::BrokerRequired
                    && e.code() == "APPROVAL_RECEIPT_REQUIRED"
                {
                    let pkg_display = if expected_pkg.is_empty() {
                        "device"
                    } else {
                        expected_pkg
                    };
                    let summary = if let Some(ref matched) = risk_assessment.matched {
                        format!("Approve '{act_name}' ({matched}) on {pkg_display}")
                    } else {
                        format!("Approve risky '{act_name}' on {pkg_display}")
                    };
                    let card = self.approval_broker.find_or_request_approval(
                        sess_id, &dev_id, &lease_id, &act_name, &args_val, summary, None, false,
                    );
                    policy_res = Err(CoreError::policy_with_details(
                        "APPROVAL_RECEIPT_REQUIRED",
                        format!(
                            "Approval policy mode `broker_required` requires operator approval for card '{}'; approve via `agent-android approvals` or `serve-mirror` and retry with the minted ApprovalReceipt.",
                            card.card_id
                        ),
                        json!({
                            "approval_mode": self.policy.approval_mode.as_str(),
                            "card_id": card.card_id,
                            "expected_package": expected_pkg,
                            "package": expected_pkg,
                            "expires_at_ms": card.expires_at_ms,
                            "action_digest": expected_action_digest,
                            "binding_digest": card.binding_digest,
                            "control_epoch": current_epoch,
                        }),
                    ));
                } else {
                    policy_res = Err(e);
                }
            }
        }
        // Validate single-use human approval token when provided.
        if policy_res.is_ok() {
            if let Some(token) = req
                .approval_token
                .as_deref()
                .map(str::trim)
                .filter(|t| !t.is_empty())
            {
                let mut args_req = req.clone();
                args_req.approval_token = None;
                args_req.approval_receipt = None;
                let args_val = serde_json::to_value(&args_req).unwrap_or(Value::Null);
                let dev_id = self.effective_quarantine_serial(req.serial.as_deref());
                let lease_id = req.control_epoch.map(|e| e.to_string()).unwrap_or_default();
                let sess_id = req.session_key.as_deref().unwrap_or("");
                if let Err(e) = self
                    .approval_broker
                    .consume_token(token, sess_id, &dev_id, &lease_id, &act_name, &args_val)
                {
                    policy_res = Err(e);
                }
            }
        }
        // Enforce deferred rate limit after receipt verification so `approval_receipt` can NEVER
        // bypass `min_action_interval_ms`.
        if policy_res.is_ok() && rate_limit_deferred {
            if let Err(e) = self.policy.enforce_rate_limit() {
                policy_res = Err(e);
            }
        }
        if let Err(err) = policy_res {
            self.policy.record_policy_refusal();
            req_id_guard.commit(Outcome::NotSent);
            self.policy.record_audit_with_risk(
                &act_name,
                &sanitized_audit_params(req),
                Outcome::NotSent.as_str(),
                false,
                Some(err.code()),
                risk_assessment.category,
                risk_assessment.level,
            );
            return Err(err);
        }

        if self.policy.dry_run {
            req_id_guard.commit(Outcome::NotSent);
            let out = json!({
                "ok": true,
                "outcome": Outcome::Done.as_str(),
                "dry_run": true,
                "action": act_name,
                "resolved_xy": resolved_xy,
                "risk_category": risk_assessment.category,
                "risk_level": risk_assessment.level,
            });
            self.policy.record_audit_with_risk(
                &act_name,
                &sanitized_audit_params(req),
                "done",
                true,
                None,
                risk_assessment.category,
                risk_assessment.level,
            );
            return Ok(out);
        }

        // Banner-guard preflight (runs ONLY AFTER all ControlPolicy gates & !dry_run pass)
        let mut banner_dismissed = false;
        if req.banner_guard {
            let st_opt = match cached_status {
                Some(st) => Some(st),
                None => self.backend.get_status(serial_opt).await.ok(),
            };
            if let Some(st) = st_opt {
                let geom = st.geometry;
                let target_in_top_band = req
                    .y
                    .map(|ry| ry < (geom.height as f64 * 0.25))
                    .unwrap_or(true);
                if st.banner.shade_expanded {
                    let _ = self.backend.collapse_statusbar(serial_opt).await;
                    banner_dismissed = true;
                    if !self.is_mock() {
                        tokio::time::sleep(Duration::from_millis(250)).await;
                    }
                } else if st.has_banner && target_in_top_band {
                    let cx = (geom.width / 2) as i32;
                    let _ = self
                        .backend
                        .swipe(
                            cx,
                            (geom.height as f64 * 0.12) as i32,
                            cx,
                            20,
                            serial_opt,
                            0.25,
                            None,
                        )
                        .await;
                    banner_dismissed = true;
                    if !self.is_mock() {
                        tokio::time::sleep(Duration::from_millis(250)).await;
                    }
                } else if !st.has_banner && target_in_top_band {
                    if let Ok(cap) = self
                        .backend
                        .capture_screen(serial_opt, true, None, Some(Duration::from_secs(5)))
                        .await
                    {
                        if !cap.png_bytes.is_empty()
                            && visual_top_banner_hint(&cap.png_bytes).unwrap_or(false)
                        {
                            let cx = (cap.width / 2) as i32;
                            let _ = self
                                .backend
                                .swipe(
                                    cx,
                                    (cap.height as f64 * 0.12) as i32,
                                    cx,
                                    20,
                                    serial_opt,
                                    0.25,
                                    None,
                                )
                                .await;
                            banner_dismissed = true;
                            if !self.is_mock() {
                                tokio::time::sleep(Duration::from_millis(250)).await;
                            }
                        }
                    }
                }
            }
        }
        if banner_dismissed {
            if let Some(ref el) = pinned_el_for_banner_recheck {
                if let Ok((live_ax, _)) = self
                    .backend
                    .dump_ax_tree(
                        serial_opt,
                        false,
                        false,
                        req.display_id,
                        Some(Duration::from_secs(5)),
                    )
                    .await
                {
                    resolved_ime_bounds = live_ax.ime_bounds;
                    if let Some(live_idx) = find_matching_live_node(el, &live_ax.nodes) {
                        resolved_xy = Some(pick_unoccluded_tap_point(&live_ax.nodes, live_idx));
                        resolved_target_idx = Some(live_idx);
                    }
                    resolved_ax_nodes = live_ax.nodes;
                }
            }
        }

        // P0-CO-14: IME-occlusion guard on `tap`/`double_tap`/`long_press`/`fill`/`set_slider`
        // (runs ONLY AFTER all ControlPolicy gates & !dry_run pass).
        if let (Some((tx, ty)), Some(ib)) = (resolved_xy, resolved_ime_bounds) {
            if point_in_ax_bounds(tx, ty, ib) {
                if target_from_raw_coords {
                    return Err(CoreError::with_details(
                        "IME_OCCLUDED_TARGET",
                        format!(
                            "Raw tap target ({tx}, {ty}) is occluded by the soft keyboard ({ib:?})."
                        ),
                        Some(
                            "Dismiss the keyboard or re-observe before tapping raw coordinates."
                                .into(),
                        ),
                        json!({ "target": [tx, ty], "ime_bounds": ib }),
                    ));
                }
                let _ = self
                    .dismiss_keyboard_if_shown(serial_opt, req.display_id)
                    .await;
                if let Ok((ax2, _)) = self
                    .backend
                    .dump_ax_tree(
                        serial_opt,
                        false,
                        false,
                        req.display_id,
                        Some(Duration::from_secs(6)),
                    )
                    .await
                {
                    resolved_ime_bounds = ax2.ime_bounds;
                    let re_idx = if let Some(ref sel_val) = req.selector {
                        SelectorQuery::parse_value(sel_val).ok().and_then(|q| {
                            q.find_unique(&ax2.nodes, "tap target")
                                .ok()
                                .and_then(|f| ax2.nodes.iter().position(|n| std::ptr::eq(n, f)))
                        })
                    } else if let Some(ref lbl) = resolved_label {
                        SelectorQuery::parse_str(lbl).ok().and_then(|q| {
                            q.find_unique(&ax2.nodes, "tap target")
                                .ok()
                                .and_then(|f| ax2.nodes.iter().position(|n| std::ptr::eq(n, f)))
                        })
                    } else {
                        None
                    };
                    if let Some(idx) = re_idx {
                        let new_pt = pick_unoccluded_tap_point(&ax2.nodes, idx);
                        resolved_xy = Some(new_pt);
                        resolved_target_idx = Some(idx);
                    }
                    resolved_ax_nodes = ax2.nodes;
                }
                if let (Some((nx, ny)), Some(ib2)) = (resolved_xy, resolved_ime_bounds) {
                    if point_in_ax_bounds(nx, ny, ib2) {
                        return Err(CoreError::with_details(
                            "IME_OCCLUDED_TARGET",
                            format!(
                                "Target ({nx}, {ny}) remains occluded by soft keyboard after IME dismissal."
                            ),
                            None,
                            json!({ "target": [nx, ny], "ime_bounds": ib2 }),
                        ));
                    }
                }
            }
        }

        let exec_res: CoreResult<Value> = match act_name.as_str() {
            "tap" | "double_tap" | "long_press" => {
                let (x, y) = resolved_xy.ok_or_else(|| {
                    CoreError::coded(
                        "INVALID_PARAMS",
                        "tap requires coordinates (x, y), ref, selector, or label.",
                    )
                })?;
                let double = act_name == "double_tap";
                let hold = if act_name == "long_press" {
                    req.hold.unwrap_or(0.8)
                } else {
                    req.hold.unwrap_or(0.04)
                };
                self.backend
                    .tap(x, y, serial_opt, double, hold, req.display_id)
                    .await
            }
            "fill" => {
                let (x, y) = resolved_xy.ok_or_else(|| {
                    CoreError::coded(
                        "INVALID_PARAMS",
                        "fill requires target ref, selector, label, or (x, y).",
                    )
                })?;
                let raw_text = req
                    .text
                    .as_deref()
                    .ok_or_else(|| CoreError::coded("INVALID_PARAMS", "fill requires `text`."))?;
                let text = if req.no_clipboard_no_argv {
                    raw_text.to_string()
                } else {
                    self.pseudonyms
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .substitute_strict(raw_text)?
                };
                self.backend
                    .tap(x, y, serial_opt, false, 0.04, req.display_id)
                    .await?;
                tokio::time::sleep(Duration::from_millis(180)).await;
                let method = req.type_method.as_deref().unwrap_or("auto");
                if req.display_id.is_some()
                    || req.no_clipboard_no_argv
                    || (!req.clear && req.verify)
                {
                    self.backend
                        .type_text_with_options(
                            &text,
                            req.submit,
                            method,
                            req.display_id,
                            req.no_clipboard_no_argv,
                            serial_opt,
                        )
                        .await
                } else {
                    self.backend
                        .type_text(&text, serial_opt, method, req.clear, req.submit, req.verify)
                        .await
                }
            }
            "swipe" | "drag" => {
                let geom = self
                    .backend
                    .get_geometry(serial_opt, req.display_id)
                    .await?;
                let (x1, y1, x2, y2) =
                    if let (Some(a), Some(b), Some(c), Some(d)) = (req.x, req.y, req.x2, req.y2) {
                        let space =
                            CoordinateSpace::parse(req.coord_space.as_deref().unwrap_or("pixel"))?;
                        let ((px1, py1), _) = resolve_rotated_point(a, b, space, geom)?;
                        let ((px2, py2), _) = resolve_rotated_point(c, d, space, geom)?;
                        (px1, py1, px2, py2)
                    } else if let Some(ref dir) = req.direction {
                        if let Some(bounds) = self
                            .resolve_scroll_container_bounds(req, serial_opt, geom)
                            .await?
                        {
                            scoped_container_swipe_coords(dir, bounds, false)?
                        } else {
                            directional_swipe_coords(dir, geom)?
                        }
                    } else {
                        return Err(CoreError::coded(
                            "INVALID_PARAMS",
                            "swipe/drag requires direction or (x, y, x2, y2).",
                        ));
                    };
                let ime_dismissed = if req.dismiss_ime.unwrap_or(true) {
                    self.dismiss_keyboard_if_shown(serial_opt, req.display_id)
                        .await
                } else {
                    false
                };
                let dur = req.duration.unwrap_or_else(|| {
                    if act_name == "drag" {
                        0.55
                    } else {
                        adaptive_swipe_duration(x1, y1, x2, y2, geom)
                    }
                });
                let mut res = if act_name == "drag" {
                    self.backend
                        .smooth_drag(
                            x1,
                            y1,
                            x2,
                            y2,
                            req.steps.unwrap_or(16),
                            dur,
                            160,
                            req.display_id,
                            serial_opt,
                        )
                        .await?
                } else {
                    self.backend
                        .swipe(x1, y1, x2, y2, serial_opt, dur, req.display_id)
                        .await?
                };
                if let Some(obj) = res.as_object_mut() {
                    obj.insert("ime_dismissed".into(), Value::Bool(ime_dismissed));
                }
                Ok(res)
            }
            "pinch" => {
                let geom = self
                    .backend
                    .get_geometry(serial_opt, req.display_id)
                    .await?;
                let (cx, cy) = if let (Some(rx), Some(ry)) = (req.x, req.y) {
                    let space =
                        CoordinateSpace::parse(req.coord_space.as_deref().unwrap_or("pixel"))?;
                    let (pt, _) = resolve_rotated_point(rx, ry, space, geom)?;
                    pt
                } else {
                    ((geom.width / 2) as i32, (geom.height / 2) as i32)
                };
                let scale = req.scale.unwrap_or(1.5);
                let steps = req.steps.unwrap_or(16);
                let dur = req.duration.unwrap_or(0.36);
                self.backend
                    .pinch(cx, cy, scale, 0.0, steps, dur, req.display_id, serial_opt)
                    .await
            }
            "multi_touch" => {
                let mut plan = req.touch_plan.clone().ok_or_else(|| {
                    CoreError::coded(
                        "INVALID_PARAMS",
                        "multi_touch requires a `touch_plan` (`{ steps, display_id }`).",
                    )
                })?;
                if plan.display_id.is_none() {
                    plan.display_id = req.display_id;
                }
                plan.validate()
                    .map_err(|msg| CoreError::coded("TOUCH_PLAN_INVALID", msg))?;
                self.backend.inject_touch_plan(&plan, serial_opt).await
            }
            "set_slider" => {
                let target_pct = if let Some(p) = req.percent {
                    if !p.is_finite() {
                        return Err(CoreError::coded(
                            "INVALID_PARAMS",
                            "set_slider percent must be finite.",
                        ));
                    }
                    p.clamp(0.0, 100.0)
                } else if let Some(v) = req.value {
                    if !v.is_finite() {
                        return Err(CoreError::coded(
                            "INVALID_PARAMS",
                            "set_slider value must be finite.",
                        ));
                    }
                    if let Some(node) = resolved_target_idx.and_then(|i| resolved_ax_nodes.get(i)) {
                        if let (Some(min), Some(max)) = (node.range_min, node.range_max) {
                            let span = max - min;
                            if span.abs() > f64::EPSILON {
                                ((v - min) / span * 100.0).clamp(0.0, 100.0)
                            } else {
                                v.clamp(0.0, 100.0)
                            }
                        } else {
                            v.clamp(0.0, 100.0)
                        }
                    } else {
                        v.clamp(0.0, 100.0)
                    }
                } else if let Some(v) = req
                    .text
                    .as_deref()
                    .and_then(|s| s.trim().parse::<f64>().ok())
                {
                    if !v.is_finite() {
                        return Err(CoreError::coded(
                            "INVALID_PARAMS",
                            "set_slider text value must be finite.",
                        ));
                    }
                    v.clamp(0.0, 100.0)
                } else {
                    return Err(CoreError::coded(
                        "INVALID_PARAMS",
                        "set_slider requires `percent` (0..=100) or `value`.",
                    ));
                };

                let progress_val = if let Some(v) = req.value {
                    v
                } else if let Some(node) =
                    resolved_target_idx.and_then(|i| resolved_ax_nodes.get(i))
                {
                    if let (Some(min), Some(max)) = (node.range_min, node.range_max) {
                        min + (max - min) * (target_pct / 100.0)
                    } else {
                        target_pct
                    }
                } else {
                    target_pct
                };

                match self
                    .backend
                    .set_progress(resolved_xy, progress_val as f32, req.display_id, serial_opt)
                    .await
                {
                    Ok(mut resp) => {
                        if let Some(m) = resp.as_object_mut() {
                            m.entry("method").or_insert(json!("helper_set_progress"));
                            m.insert("target_pct".into(), json!(target_pct));
                        }
                        Ok(resp)
                    }
                    Err(first_err) => {
                        // Closed-loop `SliderController` drag fallback (0.5% tolerance)
                        let slider_node = resolved_target_idx
                            .and_then(|i| resolved_ax_nodes.get(i).cloned())
                            .or_else(|| {
                                resolved_xy.and_then(|(tx, ty)| {
                                    resolved_ax_nodes
                                        .iter()
                                        .filter(|n| point_in_ax_bounds(tx, ty, n.bounds))
                                        .min_by_key(|n| n.bounds.area())
                                        .cloned()
                                })
                            });
                        let slider_node = match slider_node {
                            Some(n) => n,
                            None => {
                                let (ax, _) = self
                                    .backend
                                    .dump_ax_tree(
                                        serial_opt,
                                        false,
                                        false,
                                        req.display_id,
                                        Some(Duration::from_secs(6)),
                                    )
                                    .await
                                    .map_err(|e| {
                                        CoreError::coded(
                                            first_err.code(),
                                            format!("{first_err}; fallback AX dump failed: {e}"),
                                        )
                                    })?;
                                ax.nodes
                                    .into_iter()
                                    .find(|n| {
                                        n.role == "slider"
                                            || n.class_name.contains("SeekBar")
                                            || n.range_max.is_some()
                                    })
                                    .ok_or(first_err)?
                            }
                        };
                        let geom = slider_geometry_from_bounds(slider_node.bounds);
                        let cfg = SliderConfig {
                            tolerance_pct: 0.5,
                            ..SliderConfig::default()
                        };
                        let mut ctrl = SliderController::new(cfg, geom, target_pct);
                        let mut cur_pct = ax_node_slider_pct(&slider_node).unwrap_or(0.0);
                        loop {
                            match ctrl.next_step(cur_pct) {
                                Ok(None) => {
                                    return Ok(json!({
                                        "ok": true,
                                        "outcome": Outcome::Done.as_str(),
                                        "method": "slider_controller_drag",
                                        "target_pct": target_pct,
                                        "final_pct": cur_pct,
                                        "steps": ctrl.steps(),
                                        "tolerance_pct": cfg.tolerance_pct,
                                    }));
                                }
                                Ok(Some(step)) => {
                                    self.backend
                                        .smooth_drag(
                                            step.drag_from.0,
                                            step.drag_from.1,
                                            step.drag_to.0,
                                            step.drag_to.1,
                                            req.steps.unwrap_or(10),
                                            req.duration.unwrap_or(0.25),
                                            60,
                                            req.display_id,
                                            serial_opt,
                                        )
                                        .await?;
                                    if !self.is_mock() {
                                        tokio::time::sleep(Duration::from_millis(120)).await;
                                    }
                                    let refreshed = if let Ok((ax2, _)) = self
                                        .backend
                                        .dump_ax_tree(
                                            serial_opt,
                                            false,
                                            false,
                                            req.display_id,
                                            Some(Duration::from_secs(5)),
                                        )
                                        .await
                                    {
                                        ax2.nodes
                                            .iter()
                                            .find(|n| {
                                                (!slider_node.resource_id.is_empty()
                                                    && n.resource_id == slider_node.resource_id)
                                                    || n.bounds == slider_node.bounds
                                                    || n.role == "slider"
                                            })
                                            .and_then(ax_node_slider_pct)
                                    } else {
                                        None
                                    };
                                    cur_pct = refreshed.unwrap_or_else(|| {
                                        estimate_pct_along_geometry(geom, step.drag_to)
                                    });
                                }
                                Err(outcome) => {
                                    let err_code = match outcome {
                                        SliderOutcome::Stalled { .. } => "SLIDER_STALLED",
                                        SliderOutcome::MaxSteps { .. } => "SLIDER_MAX_STEPS",
                                        SliderOutcome::Overshoot { .. } => "SLIDER_OVERSHOOT",
                                        SliderOutcome::Converged { .. } => "SLIDER_CONVERGED",
                                    };
                                    return Ok(json!({
                                        "ok": false,
                                        "outcome": Outcome::Done.as_str(),
                                        "method": "slider_controller_drag",
                                        "error": err_code,
                                        "slider_outcome": outcome,
                                        "target_pct": target_pct,
                                        "steps": ctrl.steps(),
                                    }));
                                }
                            }
                        }
                    }
                }
            }
            "uhid_key" => {
                let key = req.key.as_deref().ok_or_else(|| {
                    CoreError::coded("INVALID_PARAMS", "uhid_key requires `key`.")
                })?;
                let stroke = resolve_key_spec(key)?;
                self.backend
                    .uhid_key(
                        &stroke,
                        req.count.unwrap_or(1),
                        req.hold.unwrap_or(0.03),
                        req.display_id,
                        serial_opt,
                    )
                    .await
            }
            "uhid_mouse" => {
                let buttons = req.buttons.unwrap_or_else(|| {
                    match req
                        .button
                        .as_deref()
                        .map(|s| s.trim().to_ascii_lowercase())
                        .as_deref()
                    {
                        Some("left") => HID_MOUSE_BTN_LEFT,
                        Some("right") => HID_MOUSE_BTN_RIGHT,
                        Some("middle") => HID_MOUSE_BTN_MIDDLE,
                        Some("back") => HID_MOUSE_BTN_BACK,
                        Some("forward") => HID_MOUSE_BTN_FORWARD,
                        _ => 0,
                    }
                });
                let dx = req.dx.unwrap_or(0).clamp(-127, 127) as i8;
                let dy = req.dy.unwrap_or(0).clamp(-127, 127) as i8;
                let wheel = req.wheel.unwrap_or(0).clamp(-127, 127) as i8;
                let pan = req.pan.unwrap_or(0).clamp(-127, 127) as i8;
                self.backend
                    .uhid_mouse(buttons, dx, dy, wheel, pan, req.display_id, serial_opt)
                    .await
            }
            "scroll" => {
                let geom = self
                    .backend
                    .get_geometry(serial_opt, req.display_id)
                    .await?;
                let dir = req.direction.as_deref().unwrap_or("down");
                let (x1, y1, x2, y2) = if let Some(bounds) = self
                    .resolve_scroll_container_bounds(req, serial_opt, geom)
                    .await?
                {
                    scoped_container_swipe_coords(dir, bounds, true)?
                } else {
                    scroll_swipe_coords(dir, geom)?
                };
                let mut ime_dismissed = false;
                if let Some(ref until_sel) = req.until {
                    let q = SelectorQuery::parse_value(until_sel)?;
                    let max_steps = req.max_steps.unwrap_or(8).clamp(1, 30);
                    let mut prev_fingerprint: Option<String> = None;
                    let mut stagnant_steps = 0usize;
                    for step in 0..=max_steps {
                        if let Ok((ax, _)) = self
                            .backend
                            .dump_ax_tree(
                                serial_opt,
                                false,
                                false,
                                req.display_id,
                                Some(Duration::from_secs(8)),
                            )
                            .await
                        {
                            let found = q.find_matches(&ax.nodes);
                            if !found.is_empty() {
                                let mut matched_node = found[0].clone();
                                if privacy_mode_env_enabled() {
                                    let mut store =
                                        self.pseudonyms.lock().unwrap_or_else(|e| e.into_inner());
                                    let _ = redact_ax_nodes(
                                        std::slice::from_mut(&mut matched_node),
                                        RedactionMode::Irreversible,
                                        Some(&mut *store),
                                    );
                                }
                                return Ok(json!({
                                    "ok": true,
                                    "outcome": Outcome::Done.as_str(),
                                    "action": "scroll",
                                    "direction": dir,
                                    "found": true,
                                    "steps_taken": step,
                                    "ime_dismissed": ime_dismissed,
                                    "match": matched_node,
                                }));
                            }
                            let fp = ax_tree_scroll_fingerprint(&ax.nodes);
                            if step > 0 {
                                if prev_fingerprint.as_deref() == Some(fp.as_str()) {
                                    stagnant_steps += 1;
                                    if stagnant_steps >= 2 {
                                        return Ok(json!({
                                            "ok": false,
                                            "outcome": Outcome::Done.as_str(),
                                            "action": "scroll",
                                            "direction": dir,
                                            "found": false,
                                            "end_reached": true,
                                            "steps_taken": step,
                                            "ime_dismissed": ime_dismissed,
                                            "error": "SCROLL_END_REACHED",
                                        }));
                                    }
                                } else {
                                    stagnant_steps = 0;
                                }
                            }
                            prev_fingerprint = Some(fp);
                        }
                        if step < max_steps {
                            if step == 0 && req.dismiss_ime.unwrap_or(true) {
                                ime_dismissed = self
                                    .dismiss_keyboard_if_shown(serial_opt, req.display_id)
                                    .await;
                            }
                            self.backend
                                .smooth_drag(
                                    x1,
                                    y1,
                                    x2,
                                    y2,
                                    req.steps.unwrap_or(12),
                                    req.duration.unwrap_or(0.4),
                                    180,
                                    req.display_id,
                                    serial_opt,
                                )
                                .await?;
                            if !self.is_mock() {
                                tokio::time::sleep(Duration::from_millis(350)).await;
                            }
                        }
                    }
                    Ok(json!({
                        "ok": false,
                        "outcome": Outcome::Done.as_str(),
                        "action": "scroll",
                        "direction": dir,
                        "found": false,
                        "steps_taken": max_steps,
                        "ime_dismissed": ime_dismissed,
                        "error": "SCROLL_TARGET_NOT_FOUND",
                    }))
                } else {
                    if req.dismiss_ime.unwrap_or(true) {
                        ime_dismissed = self
                            .dismiss_keyboard_if_shown(serial_opt, req.display_id)
                            .await;
                    }
                    let mut res = self
                        .backend
                        .smooth_drag(
                            x1,
                            y1,
                            x2,
                            y2,
                            req.steps.unwrap_or(12),
                            req.duration.unwrap_or(0.35),
                            180,
                            req.display_id,
                            serial_opt,
                        )
                        .await?;
                    if let Some(obj) = res.as_object_mut() {
                        obj.insert("ime_dismissed".into(), Value::Bool(ime_dismissed));
                    }
                    Ok(res)
                }
            }
            "type_text" => {
                let raw_text = req.text.as_deref().ok_or_else(|| {
                    CoreError::coded("INVALID_PARAMS", "type_text requires `text`.")
                })?;
                let text = if req.no_clipboard_no_argv {
                    raw_text.to_string()
                } else {
                    self.pseudonyms
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .substitute_strict(raw_text)?
                };
                let method = req.type_method.as_deref().unwrap_or("auto");
                if req.display_id.is_some()
                    || req.no_clipboard_no_argv
                    || (!req.clear && req.verify)
                {
                    self.backend
                        .type_text_with_options(
                            &text,
                            req.submit,
                            method,
                            req.display_id,
                            req.no_clipboard_no_argv,
                            serial_opt,
                        )
                        .await
                } else {
                    self.backend
                        .type_text(&text, serial_opt, method, req.clear, req.submit, req.verify)
                        .await
                }
            }
            "press_key" => {
                let key = req.key.as_deref().ok_or_else(|| {
                    CoreError::coded("INVALID_PARAMS", "press_key requires `key`.")
                })?;
                let stroke = resolve_key_spec(key)?;
                self.backend
                    .press_key(
                        &stroke,
                        serial_opt,
                        req.count.unwrap_or(1),
                        req.hold.unwrap_or(0.03),
                        req.display_id,
                    )
                    .await
            }
            "press_button" => {
                let btn = req.button.as_deref().ok_or_else(|| {
                    CoreError::coded("INVALID_PARAMS", "press_button requires `button`.")
                })?;
                self.backend
                    .press_button(btn, serial_opt, req.hold.unwrap_or(0.04), req.display_id)
                    .await
            }
            "home" => {
                self.backend
                    .press_button("home", serial_opt, 0.04, req.display_id)
                    .await
            }
            "back" => {
                self.backend
                    .press_button("back", serial_opt, 0.04, req.display_id)
                    .await
            }
            "rotate" => {
                let dir = req.direction.as_deref().unwrap_or("portrait");
                if let Ok(target) = self.backend.resolve_serial(serial_opt).await {
                    let orig_accel = self
                        .backend
                        .get_setting("system", "accelerometer_rotation", Some(&target))
                        .await
                        .ok()
                        .flatten();
                    let orig_rot = self
                        .backend
                        .get_setting("system", "user_rotation", Some(&target))
                        .await
                        .ok()
                        .flatten();
                    let _ = self
                        .settings_journal
                        .record_rotation(&target, orig_accel, orig_rot);
                }
                self.backend.rotate_screen(dir, serial_opt).await
            }
            "vdisplay" => {
                let op = req.direction.as_deref().unwrap_or("create");
                self.backend
                    .vdisplay_op(
                        op,
                        req.display_id,
                        req.width.unwrap_or(1080),
                        req.height.unwrap_or(1920),
                        req.dpi.unwrap_or(320),
                        serial_opt,
                    )
                    .await
            }
            "launch_app" => {
                self.backend
                    .launch_app(
                        req.package.as_deref(),
                        req.component.as_deref(),
                        req.uri.as_deref(),
                        req.kill_existing,
                        req.clear_task,
                        req.display_id,
                        serial_opt,
                    )
                    .await
            }
            "terminate_app" => {
                let pkg = req.package.as_deref().ok_or_else(|| {
                    CoreError::coded("INVALID_PARAMS", "terminate_app requires `package`.")
                })?;
                self.backend.terminate_app(pkg, serial_opt).await
            }
            "push_file" => {
                let rp = req.remote_path.as_deref().ok_or_else(|| {
                    CoreError::coded("INVALID_PARAMS", "push_file requires `remote_path`.")
                })?;
                if let Some(ref confined) = confined_push_local_path {
                    self.backend.push_file(confined, rp, serial_opt).await
                } else {
                    let lp = req.local_path.as_deref().ok_or_else(|| {
                        CoreError::coded("INVALID_PARAMS", "push_file requires `local_path`.")
                    })?;
                    self.backend.push_file(Path::new(lp), rp, serial_opt).await
                }
            }
            "dnd" => {
                let mode = req
                    .direction
                    .as_deref()
                    .unwrap_or("off")
                    .trim()
                    .to_ascii_lowercase();
                let target = self.backend.resolve_serial(serial_opt).await?;
                if matches!(mode.as_str(), "on" | "priority" | "alarms" | "none") {
                    let cur = self.backend.get_dnd(Some(&target)).await?;
                    let zen = cur
                        .get("zen_mode")
                        .and_then(Value::as_str)
                        .unwrap_or("0")
                        .to_string();
                    self.prior_zen
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .entry(target.clone())
                        .or_insert_with(|| zen.clone());
                    let _ = self.settings_journal.record_zen_mode(&target, zen);
                    self.backend.set_dnd(&mode, Some(&target)).await
                } else if mode == "off" {
                    let prior = self
                        .prior_zen
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .remove(&target);
                    let _ = self.settings_journal.clear_zen_mode(&target);
                    let restore_mode = zen_mode_to_dnd_name(prior.as_deref().unwrap_or("0"));
                    self.backend.set_dnd(restore_mode, Some(&target)).await
                } else {
                    self.backend.set_dnd(&mode, Some(&target)).await
                }
            }
            "open_notifications" => self.backend.open_notifications(serial_opt).await,
            "display_power" => {
                let power_on = match req.power_on {
                    Some(v) => v,
                    None => match req
                        .direction
                        .as_deref()
                        .map(|s| s.trim().to_ascii_lowercase())
                        .as_deref()
                    {
                        Some("on" | "true" | "2") => true,
                        Some("off" | "false" | "0") => false,
                        Some(other) => {
                            return Err(CoreError::coded(
                                "INVALID_PARAMS",
                                format!(
                                    "Unsupported display_power value '{other}' (expected on|off|true|false|0|2)."
                                ),
                            ));
                        }
                        None => {
                            return Err(CoreError::coded(
                                "INVALID_PARAMS",
                                "display_power requires `power_on` (bool) or `direction` ('on'|'off').",
                            ));
                        }
                    },
                };
                let disp_id = req.display_id.unwrap_or(0);
                let resolved_target = self.backend.resolve_serial(serial_opt).await.ok();
                if !power_on {
                    if let Some(ref target) = resolved_target {
                        let _ = self.settings_journal.record_display_power(target, disp_id);
                    }
                }
                let res = self
                    .backend
                    .set_display_power(power_on, req.display_id, serial_opt)
                    .await?;
                if power_on {
                    if let Some(ref target) = resolved_target {
                        let _ = self
                            .settings_journal
                            .clear_display_power(target, Some(disp_id));
                    }
                }
                Ok(res)
            }
            other => Err(CoreError::coded(
                "INVALID_PARAMS",
                format!("Unsupported action '{other}'."),
            )),
        };

        match exec_res {
            Ok(mut data) => {
                req_id_guard.commit(Outcome::Done);
                // Arm post-action scrcpy frame freshness barrier before observe_after
                self.backend.arm_post_action_frame_barrier(serial_opt).await;
                if let Some(map) = data.as_object_mut() {
                    map.entry("ok").or_insert(Value::Bool(true));
                    map.entry("outcome")
                        .or_insert(Value::String(Outcome::Done.as_str().into()));
                    map.entry("action")
                        .or_insert(Value::String(act_name.clone()));
                }
                self.policy.record_audit_with_risk(
                    &act_name,
                    &sanitized_audit_params(req),
                    Outcome::Done.as_str(),
                    true,
                    None,
                    risk_assessment.category,
                    risk_assessment.level,
                );
                if req.observe_after {
                    let delay = req.observe_delay.unwrap_or(0.5).clamp(0.0, 10.0);
                    if delay > 0.0 {
                        tokio::time::sleep(Duration::from_secs_f64(delay)).await;
                    }
                    let obs_opts = ObserveOptions {
                        serial: req.serial.clone(),
                        output_path: req.observe_output_path.clone(),
                        restrict_output_to_runtime: req.restrict_output_to_runtime,
                        som: req.som,
                        display_id: req.display_id,
                        include_thumbnail: true,
                        privacy_redact: Some(true),
                        ..Default::default()
                    };
                    match self.observe_inner(&obs_opts, false).await {
                        Ok((obs, _)) => {
                            data["observation"] = obs;
                        }
                        Err(first_err) => {
                            // 1x retry before surfacing structured `observation_error`
                            tokio::time::sleep(Duration::from_millis(250)).await;
                            match self.observe_inner(&obs_opts, false).await {
                                Ok((obs, _)) => {
                                    data["observation"] = obs;
                                }
                                Err(retry_err) => {
                                    data["observation_error"] = json!({
                                        "error": retry_err.code(),
                                        "message": retry_err.to_string(),
                                        "first_error": first_err.code(),
                                    });
                                }
                            }
                        }
                    }
                }
                Ok(data)
            }
            Err(err) => {
                req_id_guard.commit(err.outcome());
                self.policy.record_audit_with_risk(
                    &act_name,
                    &sanitized_audit_params(req),
                    err.outcome().as_str(),
                    false,
                    Some(err.code()),
                    risk_assessment.category,
                    risk_assessment.level,
                );
                Err(err)
            }
        }
    }

    /// Zero-touch secret injection: resolve `req.alias` host-side and type it into the targeted
    /// field without ever exposing the raw value in responses, audit logs, journal entries or
    /// error strings.
    ///
    /// Fails closed with `CONTROL_DISABLED`, `PAUSED_BY_HUMAN`, `SESSION_TAINTED`,
    /// `CONTROL_LOCK_NOT_HELD` / `CONTROL_LOCKED`, `EPOCH_MISMATCH`, `BLOCKED_SENSITIVE_APP`
    /// (banking / payment / wallet / auth / keyguard / SystemUI — never bypassable),
    /// `SECRET_SCOPE_DENIED`, `OBSERVATION_REQUIRED` or `STALE_OBSERVATION`.
    pub async fn fill_secret(&self, req: FillSecretRequest) -> CoreResult<Value> {
        let started = Instant::now();
        let mut package: Option<String> = None;
        let res = self.fill_secret_inner(&req, &mut package).await;
        let target = Some(format!("secret:{}", req.alias.trim()));
        self.finish_mutation_for_serial(
            "fill_secret",
            target,
            package,
            req.serial.as_deref(),
            req.control_epoch,
            started,
            &res,
        );
        res
    }

    async fn fill_secret_inner(
        &self,
        req: &FillSecretRequest,
        package_out: &mut Option<String>,
    ) -> CoreResult<Value> {
        self.preflight_mutation_for_serial(
            req.serial.as_deref(),
            req.control_epoch,
            req.session_key.as_deref(),
        )?;
        if !self.policy.allow_control {
            return Err(CoreError::policy(
                "CONTROL_DISABLED",
                format!(
                    "Mutating action 'fill_secret' refused in read-only mode. Pass --allow-control or set {}=1.",
                    crate::policy::CONTROL_ENV_VAR
                ),
            ));
        }
        if self.policy.is_paused() {
            self.policy.record_policy_refusal();
            return Err(CoreError::policy_with_details(
                "PAUSED_BY_HUMAN",
                "AI control is paused for human takeover. Run `agent-android resume` in a local terminal when ready.",
                json!({ "reason": self.policy.pause_reason() }),
            ));
        }
        self.effective_assert_owner(req.session_key.as_deref())?;
        let alias = validate_secret_alias(&req.alias)?.to_string();

        let has_ref = req
            .target_ref
            .as_deref()
            .is_some_and(|r| !r.trim().is_empty());
        let has_selector = req
            .selector
            .as_deref()
            .is_some_and(|r| !r.trim().is_empty());
        let has_point = req.x.is_some() && req.y.is_some();
        if !has_ref && !has_selector && !has_point {
            return Err(CoreError::coded(
                "INVALID_PARAMS",
                "fill_secret requires a target: `ref`, `selector`, or (`x`, `y`).",
            ));
        }

        // Live foreground gate: the focused package must satisfy the secret scope, and no visible
        // package may be a financial / auth / wallet package (`AGENTS.md` §2.2 / §2.3).
        let serial_opt = self.eff_serial(req.serial.as_deref());
        let fg = self
            .backend
            .get_foreground_state(serial_opt)
            .await
            .map_err(|err| {
                CoreError::policy_with_details(
                    "SECRET_SCOPE_DENIED",
                    "Cannot inject secret: live foreground package check failed.",
                    json!({ "cause": err.code() }),
                )
            })?;
        let fg_pkg = fg
            .focused_package
            .clone()
            .or_else(|| fg.primary_package.clone())
            .unwrap_or_default();
        *package_out = (!fg_pkg.trim().is_empty()).then(|| fg_pkg.clone());
        let scope = SecretAccessScope {
            allowed_packages: req.allowed_packages.clone(),
            allow_any_non_sensitive: req.allow_any_non_sensitive,
        };
        if let Err(err) = scope.validate_package(&fg_pkg, &self.policy.blocked_prefixes) {
            self.policy.record_policy_refusal();
            return Err(err);
        }
        let mut visible = fg.visible_packages.clone();
        if !visible.iter().any(|p| p.eq_ignore_ascii_case(&fg_pkg)) {
            visible.push(fg_pkg.clone());
        }
        let open_scope = SecretAccessScope {
            allowed_packages: Vec::new(),
            allow_any_non_sensitive: true,
        };
        for pkg in &visible {
            if let Err(err) = open_scope.validate_package(pkg, &self.policy.blocked_prefixes) {
                self.policy.record_policy_refusal();
                return Err(err);
            }
        }
        // Remaining gates (read-only, pause, risk ladder, `--lock-package`, rate limit) are
        // enforced by the shared `fill` pipeline in `act_inner` below.
        let secure = self
            .backend
            .get_flag_secure_state(serial_opt)
            .await
            .map_err(|err| {
                CoreError::policy_with_details(
                    "SECRET_SCOPE_DENIED",
                    "Cannot inject secret: FLAG_SECURE state check failed.",
                    json!({ "cause": err.code() }),
                )
            })?;
        if secure.flag_secure {
            self.policy.record_policy_refusal();
            return Err(CoreError::policy(
                "SECURE_WINDOW_ACTIVE",
                "Refusing secret injection into a FLAG_SECURE window; hand this screen to the human owner (`pause` / `wait-auth`).",
            ));
        }

        // Fresh observation & takeover generation requirement.
        let (latest, obs_takeover_gen) = {
            let guard = self.last_obs.lock().unwrap_or_else(|e| e.into_inner());
            (
                guard.as_ref().map(|o| o.observation_id.clone()),
                guard.as_ref().map(|o| o.takeover_gen),
            )
        };
        match req.observation_id.as_deref() {
            Some(pinned) if latest.as_deref() != Some(pinned) => {
                return Err(CoreError::with_details(
                    "STALE_OBSERVATION",
                    format!(
                        "Pinned observation_id '{pinned}' does not match latest observation ({latest:?})."
                    ),
                    Some("Call `observe` again before injecting a secret.".into()),
                    json!({ "expected": pinned, "latest": latest }),
                ));
            }
            Some(_) => {
                if let Some(tg) = obs_takeover_gen {
                    self.takeover_guard.validate_observation_generation(tg)?;
                }
            }
            None if has_ref || has_selector => {
                if latest.is_none() {
                    return Err(CoreError::with_details(
                        "OBSERVATION_REQUIRED",
                        "fill_secret requires a recent `observe` before targeting a ref or selector.",
                        Some("Call `observe` first.".into()),
                        json!({}),
                    ));
                }
                if let Some(tg) = obs_takeover_gen {
                    self.takeover_guard.validate_observation_generation(tg)?;
                }
            }
            None => {
                return Err(CoreError::with_details(
                    "OBSERVATION_REQUIRED",
                    "fill_secret on raw (x, y) coordinates requires a pinned `observation_id`.",
                    Some("Call `observe` and pass its `observation_id`.".into()),
                    json!({}),
                ));
            }
        }

        // Host-side resolution into a zeroizing buffer via `spawn_blocking` so OS keychain /
        // vault CLI subprocesses never block tokio runtime worker threads; the value never
        // leaves this function except via the on-device typing path.
        let secret_provider = Arc::clone(&self.secret_provider);
        let alias_for_resolve = alias.clone();
        let provider_opt = req
            .provider
            .as_deref()
            .map(str::trim)
            .filter(|n| !n.is_empty())
            .map(ToString::to_string);
        let secret: ZeroizingSecret = tokio::task::spawn_blocking(move || match provider_opt {
            Some(name) => secret_provider.resolve_via(&alias_for_resolve, &name),
            None => secret_provider.resolve(&alias_for_resolve),
        })
        .await
        .map_err(|_| {
            CoreError::policy(
                "SECRET_DENIED",
                "Host secret resolution task failed to complete.",
            )
        })??;
        let provider_name = req
            .provider
            .as_deref()
            .map(str::trim)
            .filter(|n| !n.is_empty())
            .map_or_else(|| self.secret_provider.name().to_string(), str::to_string);
        let secret_len = secret.expose().chars().count();

        let mut fill = AndroidAction {
            action: "fill".into(),
            serial: req.serial.clone(),
            x: req.x,
            y: req.y,
            element_ref: req.target_ref.clone().filter(|r| !r.trim().is_empty()),
            selector: req
                .selector
                .clone()
                .filter(|r| !r.trim().is_empty())
                .map(Value::String),
            text: Some(secret.expose().to_string()),
            clear: req.clear,
            submit: req.submit,
            verify: false,
            observation_id: req.observation_id.clone(),
            session_key: req.session_key.clone(),
            control_epoch: req.control_epoch,
            no_clipboard_no_argv: true,
            ..Default::default()
        };
        let outcome = self.act_inner(&fill).await;
        if let Some(raw) = fill.text.take() {
            // Zeroize the transient plaintext copy handed to the typing path.
            drop(ZeroizingSecret::new(raw));
        }
        match outcome {
            Ok(data) => {
                let outcome_str = match data.get("outcome").and_then(Value::as_str) {
                    Some("unknown") => Outcome::Unknown,
                    Some("not_sent") => Outcome::NotSent,
                    _ => Outcome::Done,
                };
                Ok(json!({
                    "ok": outcome_str == Outcome::Done,
                    "outcome": outcome_str.as_str(),
                    "action": "fill_secret",
                    "alias": alias,
                    "provider": provider_name,
                    "redacted": true,
                    "length": secret_len,
                    "package": fg_pkg,
                }))
            }
            Err(err) => Err(scrub_secret_from_error(err, secret.expose())),
        }
    }

    /// Execute a batch of actions/sleeps/observes, expanding `{{arg}}` templates and
    /// **immediately halting on `Outcome::Unknown`** even if `stop_on_error == false`.
    #[allow(clippy::too_many_arguments)]
    pub async fn batch(
        &self,
        steps: &[Value],
        args: Option<&Map<String, Value>>,
        stop_on_error: bool,
        observe_after: bool,
        som: bool,
        serial: Option<&str>,
        session_key: Option<&str>,
    ) -> CoreResult<Value> {
        self.batch_with_options(
            steps,
            args,
            stop_on_error,
            observe_after,
            som,
            serial,
            session_key,
            None,
        )
        .await
    }

    /// Execute a batch with optional `control_epoch` fencing propagated to every mutating step.
    #[allow(clippy::too_many_arguments)]
    pub async fn batch_with_options(
        &self,
        steps: &[Value],
        args: Option<&Map<String, Value>>,
        stop_on_error: bool,
        observe_after: bool,
        som: bool,
        serial: Option<&str>,
        session_key: Option<&str>,
        control_epoch: Option<u64>,
    ) -> CoreResult<Value> {
        self.batch_with_full_options(
            steps,
            args,
            stop_on_error,
            observe_after,
            som,
            serial,
            session_key,
            control_epoch,
            false,
        )
        .await
    }

    /// Execute a batch with optional `control_epoch` fencing and `restrict_output_to_runtime`
    /// propagated to every `observe` and mutating step.
    #[allow(clippy::too_many_arguments)]
    pub async fn batch_with_full_options(
        &self,
        steps: &[Value],
        args: Option<&Map<String, Value>>,
        stop_on_error: bool,
        observe_after: bool,
        som: bool,
        serial: Option<&str>,
        session_key: Option<&str>,
        control_epoch: Option<u64>,
        restrict_output_to_runtime: bool,
    ) -> CoreResult<Value> {
        if let Some(ep) = control_epoch {
            if self.policy.allow_control {
                self.effective_validate_epoch(ep, session_key)?;
            }
        }
        let mut results = Vec::with_capacity(steps.len());
        let mut halted_reason: Option<String> = None;
        let mut final_outcome = Outcome::Done;

        for (idx, raw_step) in steps.iter().enumerate() {
            let expanded = expand_templates(raw_step, args);
            let step_action = expanded
                .get("action")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim()
                .to_ascii_lowercase();

            if step_action == "sleep" {
                let dur = expanded
                    .get("duration")
                    .or_else(|| expanded.get("seconds"))
                    .and_then(Value::as_f64)
                    .unwrap_or(0.3)
                    .clamp(0.0, 60.0);
                tokio::time::sleep(Duration::from_secs_f64(dur)).await;
                results.push(json!({ "step": idx, "action": "sleep", "ok": true, "outcome": "done", "duration": dur }));
                continue;
            }
            if step_action == "observe" {
                let mut opts: ObserveOptions = serde_json::from_value(expanded).unwrap_or_default();
                if opts.serial.is_none() {
                    opts.serial = serial.map(ToString::to_string);
                }
                if restrict_output_to_runtime {
                    opts.restrict_output_to_runtime = true;
                }
                match self.observe(&opts).await {
                    Ok((obs, _)) => results.push(json!({ "step": idx, "action": "observe", "ok": true, "outcome": "done", "observation": obs })),
                    Err(err) => {
                        results.push(json!({ "step": idx, "action": "observe", "ok": false, "error": err.code(), "message": err.to_string() }));
                        if stop_on_error {
                            halted_reason = Some(err.code().to_string());
                            break;
                        }
                    }
                }
                continue;
            }

            let mut act: AndroidAction = serde_json::from_value(expanded).map_err(|e| {
                CoreError::coded("INVALID_PARAMS", format!("Invalid batch step #{idx}: {e}"))
            })?;
            if act.serial.is_none() {
                act.serial = serial.map(ToString::to_string);
            }
            if act.session_key.is_none() {
                act.session_key = session_key.map(ToString::to_string);
            }
            if act.control_epoch.is_none() {
                act.control_epoch = control_epoch;
            }
            if restrict_output_to_runtime {
                act.restrict_output_to_runtime = true;
            }
            match self.act(&act).await {
                Ok(mut res) => {
                    if let Some(m) = res.as_object_mut() {
                        m.insert("step".into(), Value::Number(idx.into()));
                    }
                    results.push(res);
                }
                Err(err) => {
                    let mut env = err.to_json_envelope();
                    if let Some(m) = env.as_object_mut() {
                        m.insert("step".into(), Value::Number(idx.into()));
                        m.insert("action".into(), Value::String(act.action.clone()));
                    }
                    results.push(env);
                    if err.outcome() == Outcome::Unknown {
                        final_outcome = Outcome::Unknown;
                        halted_reason = Some(err.code().to_string());
                        break;
                    }
                    if stop_on_error {
                        halted_reason = Some(err.code().to_string());
                        break;
                    }
                }
            }
        }

        let ok = halted_reason.is_none();
        let mut out = json!({
            "ok": ok,
            "outcome": final_outcome.as_str(),
            "steps_executed": results.len(),
            "steps_total": steps.len(),
            "results": results,
        });
        if let Some(reason) = halted_reason {
            out["halted_reason"] = Value::String(reason.clone());
            out["error"] = Value::String(reason);
        }
        if ok && observe_after {
            if let Ok((obs, _)) = self
                .observe(&ObserveOptions {
                    serial: serial.map(ToString::to_string),
                    som,
                    restrict_output_to_runtime,
                    ..Default::default()
                })
                .await
            {
                out["observation"] = obs;
            }
        }
        Ok(out)
    }

    /// Resolve optional scroll/swipe container bounds from `element_ref`, `selector`, or `(x, y)`
    /// for element-scoped scrolling (`P1-CO-11`).
    pub(super) async fn resolve_scroll_container_bounds(
        &self,
        req: &AndroidAction,
        serial: Option<&str>,
        geom: ScreenGeometry,
    ) -> CoreResult<Option<AxBounds>> {
        if let Some(ref raw_ref) = req.element_ref {
            let (base_ref, _) = parse_generation_pinned_ref(raw_ref);
            let (found_bounds, obs_takeover_gen) = {
                let guard = self.last_obs.lock().unwrap_or_else(|e| e.into_inner());
                let tg = guard.as_ref().map(|o| o.takeover_gen);
                let bounds = guard
                    .as_ref()
                    .and_then(|o| {
                        o.elements
                            .iter()
                            .find(|e| e.element_ref.eq_ignore_ascii_case(base_ref))
                    })
                    .map(|el| {
                        AxBounds::new(el.bounds.x, el.bounds.y, el.bounds.width, el.bounds.height)
                    });
                (bounds, tg)
            };
            if let Some(tg) = obs_takeover_gen {
                self.takeover_guard.validate_observation_generation(tg)?;
            }
            if let Some(b) = found_bounds {
                return Ok(Some(b));
            }
        }
        if let Some(ref sel_val) = req.selector {
            let q = SelectorQuery::parse_value(sel_val)?;
            let (ax, _) = self
                .backend
                .dump_ax_tree(
                    serial,
                    false,
                    false,
                    req.display_id,
                    Some(Duration::from_secs(8)),
                )
                .await?;
            let matches = q.find_matches(&ax.nodes);
            if let Some(first) = matches.first() {
                return Ok(Some(first.bounds));
            }
            return Err(CoreError::with_details(
                "ELEMENT_NOT_FOUND",
                "No AX container matched scroll/swipe selector.",
                None,
                q.explain(&ax.nodes),
            ));
        }
        if let (Some(rx), Some(ry)) = (req.x, req.y) {
            if req.x2.is_none() && req.y2.is_none() {
                let space = CoordinateSpace::parse(req.coord_space.as_deref().unwrap_or("pixel"))?;
                let ((px, py), _) = resolve_rotated_point(rx, ry, space, geom)?;
                let nodes = self
                    .last_obs
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .as_ref()
                    .map(|o| o.ax_nodes.clone())
                    .unwrap_or_default();
                if let Some(c) = nodes
                    .iter()
                    .filter(|n| n.scrollable && point_in_ax_bounds(px, py, n.bounds))
                    .min_by_key(|n| n.bounds.area())
                    .or_else(|| {
                        nodes
                            .iter()
                            .filter(|n| point_in_ax_bounds(px, py, n.bounds) && n.bounds.area() > 0)
                            .min_by_key(|n| n.bounds.area())
                    })
                {
                    return Ok(Some(c.bounds));
                }
            }
        }
        Ok(None)
    }

    /// Dismiss the soft keyboard ONLY on display 0 (skipping when `display_id.is_some()` so
    /// VirtualDisplay gestures never leak `BACK` onto Display 0). Tries `KEYCODE_ESCAPE` (111)
    /// first with a 100ms check before falling back to `KEYCODE_BACK`.
    pub(super) async fn dismiss_keyboard_if_shown(
        &self,
        serial: Option<&str>,
        display_id: Option<u32>,
    ) -> bool {
        // Never leak display-0 IME dismissal during VirtualDisplay actions!
        if display_id.is_some() {
            return false;
        }
        let shown = self
            .backend
            .is_keyboard_shown(serial)
            .await
            .unwrap_or(false);
        if !shown {
            return false;
        }
        let esc = KeyStroke {
            keycode: KEYCODE_ESCAPE,
            metastate: 0,
            modifier_keycodes: Vec::new(),
            canonical: "escape".into(),
        };
        if self
            .backend
            .press_key(&esc, serial, 1, 0.03, None)
            .await
            .is_ok()
        {
            if !self.backend.is_mock() {
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            let still_shown = self
                .backend
                .is_keyboard_shown(serial)
                .await
                .unwrap_or(false);
            if !still_shown {
                return true;
            }
        }
        if self
            .backend
            .press_button("back", serial, 0.04, None)
            .await
            .is_err()
        {
            return false;
        }
        if !self.backend.is_mock() {
            tokio::time::sleep(Duration::from_millis(100)).await;
            if self
                .backend
                .is_keyboard_shown(serial)
                .await
                .unwrap_or(false)
            {
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
        }
        true
    }
}

fn slider_geometry_from_bounds(bounds: AxBounds) -> SliderGeometry {
    if bounds.width >= bounds.height {
        let inset = (bounds.width / 16).min(24);
        let cy = bounds.y + bounds.height / 2;
        SliderGeometry {
            track_start: (bounds.x + inset, cy),
            track_end: (bounds.x + bounds.width - inset, cy),
        }
    } else {
        let inset = (bounds.height / 16).min(24);
        let cx = bounds.x + bounds.width / 2;
        SliderGeometry {
            track_start: (cx, bounds.y + bounds.height - inset),
            track_end: (cx, bounds.y + inset),
        }
    }
}

fn ax_node_slider_pct(node: &AxNode) -> Option<f64> {
    if let (Some(min), Some(max), Some(cur)) = (node.range_min, node.range_max, node.range_current)
    {
        let span = max - min;
        if span.abs() > f64::EPSILON {
            return Some(((cur - min) / span * 100.0).clamp(0.0, 100.0));
        }
    }
    for s in [&node.state_desc, &node.label, &node.text] {
        let trimmed = s.trim();
        if let Some(num) = trimmed.strip_suffix('%') {
            if let Ok(v) = num.trim().parse::<f64>() {
                if v.is_finite() {
                    return Some(v.clamp(0.0, 100.0));
                }
            }
        }
    }
    None
}

fn estimate_pct_along_geometry(geom: SliderGeometry, pt: (i32, i32)) -> f64 {
    let dx = f64::from(geom.track_end.0 - geom.track_start.0);
    let dy = f64::from(geom.track_end.1 - geom.track_start.1);
    let len2 = dx * dx + dy * dy;
    if len2 <= f64::EPSILON {
        return 0.0;
    }
    let proj = (f64::from(pt.0 - geom.track_start.0) * dx
        + f64::from(pt.1 - geom.track_start.1) * dy)
        / len2;
    (proj * 100.0).clamp(0.0, 100.0)
}

/// Scrub `req.text` (zeroizing its buffer) and secret fields BEFORE `serde_json::to_value` so
/// raw typed text / secret payloads never enter an unzeroized `serde_json::Value`.
fn sanitized_audit_params(req: &AndroidAction) -> Value {
    let mut clean = req.clone();
    let text_len = clean.text.take().map(|raw| {
        let len = raw.chars().count();
        drop(ZeroizingSecret::new(raw));
        len
    });
    clean.approval_token = None;
    clean.approval_receipt = None;
    clean.session_key = None;
    let mut val = serde_json::to_value(&clean).unwrap_or(Value::Null);
    if let (Some(len), Some(obj)) = (text_len, val.as_object_mut()) {
        obj.insert("text".into(), Value::String("<REDACTED>".into()));
        obj.insert("text_len".into(), Value::Number(len.into()));
    }
    val
}

/// Re-verify a cached `@eN` reference against fresh live AX nodes, failing closed with `STALE_REF`
/// both when the element disappears and when it moves by more than 120px.
fn resolve_live_ref_match(
    raw_ref: &str,
    el: &agent_android_vision::UiElement,
    live_nodes: &[AxNode],
) -> CoreResult<((i32, i32), usize)> {
    let Some(live_idx) = find_matching_live_node(el, live_nodes) else {
        return Err(CoreError::with_details(
            "STALE_REF",
            format!(
                "Element ref '{raw_ref}' is no longer present in live AX tree; re-observe first."
            ),
            Some("Call `observe` again before retrying.".into()),
            json!({
                "stale_cause": "element_disappeared",
                "ref": raw_ref,
            }),
        ));
    };
    let live_pt = pick_unoccluded_tap_point(live_nodes, live_idx);
    let dx = (live_pt.0 - el.center.0).abs();
    let dy = (live_pt.1 - el.center.1).abs();
    if dx > 120 || dy > 120 {
        return Err(CoreError::with_details(
            "STALE_REF",
            format!(
                "Element ref '{raw_ref}' moved significantly ({:?} -> {:?}); re-observe first.",
                el.center, live_pt
            ),
            None,
            json!({
                "stale_cause": "element_moved",
                "ref": raw_ref,
                "old_center": el.center,
                "new_center": live_pt,
            }),
        ));
    }
    Ok((live_pt, live_idx))
}

fn node_display_label(n: &AxNode) -> Option<&str> {
    [n.label.trim(), n.text.trim(), n.content_desc.trim()]
        .into_iter()
        .find(|s| !s.is_empty())
}

/// Resolve the smallest live AX node containing `(x, y)` together with its effective label and package.
fn resolve_node_at_point(
    nodes: &[AxNode],
    x: i32,
    y: i32,
) -> (Option<usize>, Option<String>, Option<String>) {
    let smallest_idx = nodes
        .iter()
        .enumerate()
        .filter(|(_, n)| point_in_ax_bounds(x, y, n.bounds) && n.bounds.area() > 0)
        .min_by_key(|(_, n)| n.bounds.area())
        .map(|(i, _)| i);

    let label = smallest_idx
        .and_then(|i| node_display_label(&nodes[i]))
        .or_else(|| {
            nodes
                .iter()
                .filter(|n| {
                    point_in_ax_bounds(x, y, n.bounds)
                        && n.bounds.area() > 0
                        && node_display_label(n).is_some()
                })
                .min_by_key(|n| n.bounds.area())
                .and_then(node_display_label)
        })
        .map(ToString::to_string);

    let package = smallest_idx
        .map(|i| nodes[i].package.trim())
        .filter(|p| !p.is_empty())
        .or_else(|| {
            nodes
                .iter()
                .filter(|n| {
                    point_in_ax_bounds(x, y, n.bounds)
                        && n.bounds.area() > 0
                        && !n.package.trim().is_empty()
                })
                .min_by_key(|n| n.bounds.area())
                .map(|n| n.package.trim())
        })
        .map(ToString::to_string);

    (smallest_idx, label, package)
}

#[cfg(test)]
mod security_tests {
    use std::sync::Arc;

    use agent_android_vision::{BBox, UiElement};

    use super::*;
    use crate::backend::MockAndroidBackend;
    use crate::error::EXIT_POLICY;

    #[tokio::test]
    async fn push_file_confines_local_path_to_runtime_uploads_when_restricted() {
        let tmp = tempfile::tempdir().unwrap();
        let outside = tmp.path().join("secret_outside.txt");
        std::fs::write(&outside, b"host secret").unwrap();

        let runtime = tmp.path().join("rt");
        let mock = Arc::new(MockAndroidBackend::new());
        let client =
            AndroidClient::with_backend(mock, None, true, false, false, None, runtime.clone());

        // Outside path MUST fail closed with UNSAFE_OUTPUT_PATH when restricted.
        let err = client
            .act(&AndroidAction {
                action: "push_file".into(),
                local_path: Some(outside.display().to_string()),
                remote_path: Some("/sdcard/stolen.txt".into()),
                restrict_output_to_runtime: true,
                ..Default::default()
            })
            .await
            .unwrap_err();
        assert_eq!(err.code(), "UNSAFE_OUTPUT_PATH");
        assert_eq!(err.exit_code(), EXIT_POLICY);

        // Traversal out of uploads/ MUST fail closed.
        let trav = client
            .act(&AndroidAction {
                action: "push_file".into(),
                local_path: Some("../approvals.json".into()),
                remote_path: Some("/sdcard/stolen.json".into()),
                restrict_output_to_runtime: true,
                ..Default::default()
            })
            .await
            .unwrap_err();
        assert_eq!(trav.code(), "UNSAFE_OUTPUT_PATH");
        assert_eq!(trav.exit_code(), EXIT_POLICY);

        // Regular file inside runtime/uploads/ succeeds.
        let uploads = runtime.join("uploads");
        std::fs::create_dir_all(&uploads).unwrap();
        let allowed = uploads.join("photo.txt");
        std::fs::write(&allowed, b"hello").unwrap();
        let ok = client
            .act(&AndroidAction {
                action: "push_file".into(),
                local_path: Some("photo.txt".into()),
                remote_path: Some("/sdcard/Download/photo.txt".into()),
                restrict_output_to_runtime: true,
                ..Default::default()
            })
            .await
            .unwrap();
        assert_eq!(ok["ok"], true);
    }

    #[tokio::test]
    async fn broker_required_auto_enqueues_and_dedups_approval_card_and_enforces_rate_limit() {
        let tmp = tempfile::tempdir().unwrap();
        let mock = Arc::new(MockAndroidBackend::new());
        mock.state.lock().unwrap().custom_ax_xml = Some(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<hierarchy rotation="0">
  <node index="0" text="Confirm purchase" resource-id="com.example.shop:id/buy" class="android.widget.Button" package="com.example.shop" clickable="true" enabled="true" bounds="[40,300][500,420]" />
</hierarchy>"#
                .into(),
        );
        mock.state.lock().unwrap().foreground_package = "com.example.shop".into();

        let mut client = AndroidClient::with_backend(
            mock.clone(),
            None,
            true,
            false,
            false,
            None,
            tmp.path().join("rt"),
        )
        .with_approval_mode(ApprovalPolicyMode::BrokerRequired);
        client.policy.min_action_interval_ms = 5_000.0;

        let act_req = AndroidAction {
            action: "tap".into(),
            label: Some("Confirm purchase".into()),
            confirm_risky: true,
            ..Default::default()
        };

        // First call returns APPROVAL_RECEIPT_REQUIRED AND auto-enqueues a pending ApprovalCard!
        let err1 = client.act(&act_req).await.unwrap_err();
        assert_eq!(err1.code(), "APPROVAL_RECEIPT_REQUIRED");
        assert_eq!(err1.exit_code(), EXIT_POLICY);
        let env1 = err1.to_json_envelope();
        let card_id = env1["details"]["card_id"]
            .as_str()
            .expect("card_id in details")
            .to_string();
        assert_eq!(env1["details"]["expected_package"], "com.example.shop");
        assert!(env1["details"]["expires_at_ms"].as_u64().unwrap_or(0) > 0);
        assert_eq!(client.approval_broker().list_pending().len(), 1);

        // Second identical call deduplicates to the exact same pending card_id!
        let err2 = client.act(&act_req).await.unwrap_err();
        let env2 = err2.to_json_envelope();
        assert_eq!(env2["details"]["card_id"], card_id);
        assert_eq!(client.approval_broker().list_pending().len(), 1);

        // Operator approves the auto-enqueued card and mints a single-use receipt.
        client
            .approval_broker()
            .decide(
                &card_id,
                crate::ApprovalDecisionKind::AllowOnce,
                "operator",
                None,
            )
            .unwrap();
        let receipt = client
            .approval_broker()
            .issue_receipt_for_card(&card_id, "com.example.shop", 0)
            .unwrap();
        let mut with_rcpt = act_req.clone();
        with_rcpt.approval_receipt = Some(receipt);
        let ok = client.act(&with_rcpt).await.unwrap();
        assert_eq!(ok["ok"], true);

        // Immediate second receipt-bearing action MUST still hit RATE_LIMITED (not bypass rate limit).
        let err3 = client.act(&act_req).await.unwrap_err();
        let card2 = err3.to_json_envelope()["details"]["card_id"]
            .as_str()
            .unwrap()
            .to_string();
        client
            .approval_broker()
            .decide(
                &card2,
                crate::ApprovalDecisionKind::AllowOnce,
                "operator",
                None,
            )
            .unwrap();
        let receipt2 = client
            .approval_broker()
            .issue_receipt_for_card(&card2, "com.example.shop", 0)
            .unwrap();
        let mut with_rcpt2 = act_req.clone();
        with_rcpt2.approval_receipt = Some(receipt2);
        let rl_err = client.act(&with_rcpt2).await.unwrap_err();
        assert_eq!(rl_err.code(), "RATE_LIMITED");
        assert_eq!(rl_err.exit_code(), EXIT_POLICY);
    }

    #[tokio::test]
    async fn press_button_cannot_spoof_escape_label_to_bypass_strict_block() {
        let tmp = tempfile::tempdir().unwrap();
        let mock = Arc::new(MockAndroidBackend::new());
        mock.state.lock().unwrap().foreground_package = "viva.republica.toss".into();
        let client =
            AndroidClient::with_backend(mock, None, true, true, false, None, tmp.path().join("rt"))
                .with_blocked_prefixes(vec!["viva.republica.toss".into()]);

        // Attempt to spoof escape action `label: "home"` while pressing `button: "enter"` in Toss.
        let spoof_err = client
            .act(&AndroidAction {
                action: "press_button".into(),
                button: Some("enter".into()),
                label: Some("home".into()),
                ..Default::default()
            })
            .await
            .unwrap_err();
        assert_eq!(spoof_err.code(), "BLOCKED_SENSITIVE_APP");
        assert_eq!(spoof_err.exit_code(), EXIT_POLICY);

        // Actual `button: "home"` escape still works.
        let ok = client
            .act(&AndroidAction {
                action: "press_button".into(),
                button: Some("home".into()),
                ..Default::default()
            })
            .await
            .unwrap();
        assert_eq!(ok["ok"], true);
    }

    #[tokio::test]
    async fn raw_xy_launcher_tap_uses_live_ax_and_custom_policy_and_fill_triggers_tap_risk() {
        let tmp = tempfile::tempdir().unwrap();
        let mock = Arc::new(MockAndroidBackend::new());
        // First observe a benign screen to populate stale `last_obs`.
        mock.state.lock().unwrap().foreground_package = "com.example.notes".into();
        mock.state.lock().unwrap().custom_ax_xml = Some(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<hierarchy rotation="0">
  <node index="0" text="Hello" resource-id="com.example.notes:id/hello" class="android.widget.TextView" package="com.example.notes" clickable="true" enabled="true" bounds="[100,100][300,300]" />
</hierarchy>"#
                .into(),
        );
        let mut client = AndroidClient::with_backend(
            mock.clone(),
            None,
            true,
            true,
            false,
            None,
            tmp.path().join("rt"),
        );
        client.policy.min_action_interval_ms = 0.0;
        client
            .policy
            .blocked_prefixes
            .push("com.custom.vault".into());
        client
            .policy
            .blocked_prefixes
            .push("viva.republica.toss".into());
        client.observe(&ObserveOptions::default()).await.unwrap();

        // Screen switches to Launcher showing Toss (user-blocked package prefix) + custom blocked package icon.
        mock.state.lock().unwrap().foreground_package =
            "com.google.android.apps.nexuslauncher".into();
        mock.state.lock().unwrap().custom_ax_xml = Some(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<hierarchy rotation="0">
  <node index="0" text="viva.republica.toss" content-desc="viva.republica.toss" resource-id="com.google.android.apps.nexuslauncher:id/icon" class="android.widget.TextView" package="com.google.android.apps.nexuslauncher" clickable="true" enabled="true" bounds="[100,100][300,300]" />
  <node index="1" text="com.custom.vault" resource-id="com.google.android.apps.nexuslauncher:id/icon2" class="android.widget.TextView" package="com.google.android.apps.nexuslauncher" clickable="true" enabled="true" bounds="[400,100][600,300]" />
</hierarchy>"#
                .into(),
        );

        // Raw (x, y) tap over user-blocked icon MUST fail closed even with stale last_obs AND spoofed label!
        let err_toss = client
            .act(&AndroidAction {
                action: "tap".into(),
                x: Some(200.0),
                y: Some(200.0),
                label: Some("Calculator".into()),
                ..Default::default()
            })
            .await
            .unwrap_err();
        assert_eq!(err_toss.code(), "BLOCKED_APP_LAUNCHER_TAP");
        assert_eq!(err_toss.exit_code(), EXIT_POLICY);

        // Raw (x, y) tap over custom policy blocked_prefixes package MUST also be blocked!
        let err_custom = client
            .act(&AndroidAction {
                action: "tap".into(),
                x: Some(500.0),
                y: Some(200.0),
                ..Default::default()
            })
            .await
            .unwrap_err();
        assert_eq!(err_custom.code(), "BLOCKED_APP_LAUNCHER_TAP");
        assert_eq!(err_custom.exit_code(), EXIT_POLICY);

        // `fill` on a risky resource_id MUST trigger `tap_risk_triggered` (`APPROVAL_REQUIRED`).
        mock.state.lock().unwrap().foreground_package = "com.example.shop".into();
        mock.state.lock().unwrap().custom_ax_xml = Some(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<hierarchy rotation="0">
  <node index="0" text="" resource-id="com.example.shop:id/pay_amount_input" class="android.widget.EditText" package="com.example.shop" clickable="true" enabled="true" bounds="[100,400][600,500]" />
</hierarchy>"#
                .into(),
        );
        let fill_err = client
            .act(&AndroidAction {
                action: "fill".into(),
                x: Some(200.0),
                y: Some(450.0),
                text: Some("50000".into()),
                ..Default::default()
            })
            .await
            .unwrap_err();
        assert_eq!(fill_err.code(), "APPROVAL_REQUIRED");
        assert_eq!(fill_err.exit_code(), EXIT_POLICY);
    }

    #[test]
    fn live_ref_recheck_fails_closed_when_element_disappears() {
        let el = UiElement {
            element_ref: "@e1".into(),
            label: "Save".into(),
            role: "button".into(),
            source: "ax".into(),
            bounds: BBox::new(100, 100, 200, 80),
            center: (200, 140),
            resource_id: Some("com.example:id/save".into()),
            package: Some("com.example".into()),
            clickable: true,
            enabled: true,
            confidence: Some(1.0),
            focused: false,
            selected: false,
            checked: false,
        };
        let other_node = AxNode {
            label: "Delete Account".into(),
            text: "Delete Account".into(),
            resource_id: "com.example:id/delete".into(),
            package: "com.example".into(),
            bounds: AxBounds::new(100, 100, 200, 80),
            ..Default::default()
        };
        let err = resolve_live_ref_match("@e1", &el, &[other_node]).unwrap_err();
        assert_eq!(err.code(), "STALE_REF");
        assert_eq!(
            err.to_json_envelope()["details"]["stale_cause"],
            "element_disappeared"
        );
    }

    #[tokio::test]
    async fn observe_after_enables_privacy_redaction_and_audit_scrubs_text() {
        let tmp = tempfile::tempdir().unwrap();
        let mock = Arc::new(MockAndroidBackend::new());
        mock.state.lock().unwrap().foreground_package = "com.example.notes".into();
        mock.state.lock().unwrap().custom_ax_xml = Some(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<hierarchy rotation="0">
  <node index="0" text="Contact alice@example.com" resource-id="com.example.notes:id/body" class="android.widget.TextView" package="com.example.notes" clickable="true" enabled="true" bounds="[40,120][500,220]" />
</hierarchy>"#
                .into(),
        );
        let client = AndroidClient::with_backend(
            mock,
            None,
            true,
            false,
            false,
            None,
            tmp.path().join("rt"),
        );
        let res = client
            .act(&AndroidAction {
                action: "type_text".into(),
                text: Some("super-secret-typed-value".into()),
                observe_after: true,
                observe_delay: Some(0.0),
                ..Default::default()
            })
            .await
            .unwrap();
        assert_eq!(res["observation"]["privacy_redacted"], true);
        let audit = std::fs::read_to_string(tmp.path().join("rt").join("audit.jsonl")).unwrap();
        assert!(!audit.contains("super-secret-typed-value"));
        assert!(audit.contains("\"<REDACTED>\""));
    }
}
