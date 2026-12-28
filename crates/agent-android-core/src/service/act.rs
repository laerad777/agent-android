//! Mutating touch, text, gesture, and secret-injection actions plus batch execution.

use std::borrow::Cow;
use std::path::Path;
use std::time::Duration;

use agent_android_protocol::{
    AxBounds, AxDumpResult, AxNode, KEYCODE_ESCAPE, KeyStroke, ScreenGeometry, SliderConfig,
    SliderController, SliderGeometry, SliderOutcome, directional_swipe_coords,
    resolve_button_keycode, resolve_key_spec, scroll_swipe_coords,
};
use agent_android_vision::{CoordinateSpace, visual_top_banner_hint};
use serde_json::{Map, Value, json};
use super::approval_picture::{ApprovalPicture, PictureFrame, PictureLayout, point_box};
use super::*;
use crate::backend::{
    MASKED_STATE, SecretField, is_valid_android_component, redact_telling_apart, resolve_app_alias,
    short_secret_shape,
};
use crate::error::{CoreError, CoreResult, Outcome};
use crate::journal::{Dispatch, JournalRecordExtras};
use crate::policy::{
    ApprovalPolicyMode, BlockedAppTapGuard, ControlPolicy, ScreenContent, TapRisk,
    detect_hidden_secure_keypad, first_risk, focused_control, inspect_slide_risk,
    inspect_slider_risk, inspect_tap_risk_with_packages, inspect_untargeted_press_risk,
    is_on_silent_web_page, is_sensitive_screen, match_financial_action_label,
    match_irreversible_destructive_label, may_press_silent_web_page, pressed_control,
    screen_content, sensitive_packages_by_area,
};
use crate::press_gate::{self, PressAt, Resolved, ScreenPress, mouse_buttons};
use crate::privacy::{RedactionMode, privacy_mode_env_enabled, redact_ax_nodes};
use crate::runtime_paths::validate_mcp_output_path;
use crate::secrets::{
    SecretAccessScope, ZeroizingSecret, alias_packages_env_name, validate_secret_alias,
};
use crate::selector::SelectorQuery;
use crate::state_journal::zen_mode_to_dnd_name;
use agent_android_protocol::DeviceStatus;

/// A ref being acted on: as given, its element, and the screen it was observed on.
type PinnedRef<'a> = (
    &'a str,
    agent_android_vision::UiElement,
    Vec<AxNode>,
    Option<RedactionMode>,
);

impl AndroidClient {
    /// Describe unfinished work without copying a selector, label or observed credential to disk.
    fn aimed_at(&self, req: &AndroidAction) -> String {
        if req.element_ref.is_some() {
            return "an element reference".into();
        }
        if req.selector.is_some() {
            return "an accessibility selector".into();
        }
        if req.label.is_some() {
            return "an accessibility label".into();
        }
        match (req.x, req.y, &req.key, &req.button, &req.package) {
            (Some(x), Some(y), ..) => format!("point ({x}, {y})"),
            (_, _, Some(key), ..) => resolve_key_spec(key).map_or_else(|_| "a key".into(), |k| format!("key {}", k.canonical)),
            (_, _, _, Some(_), _) => "a hardware button".into(),
            (.., Some(package)) => package.clone(),
            _ => "the current screen".to_string(),
        }
    }

    /// `live`, redacted as the observation it is compared with was.
    fn as_observed<'a>(
        &self,
        live: &'a [AxNode],
        redaction: Option<RedactionMode>,
    ) -> Cow<'a, [AxNode]> {
        let Some(mode) = redaction else {
            return Cow::Borrowed(live);
        };
        let mut nodes = live.to_vec();
        let mut store = self.pseudonyms.lock().unwrap_or_else(|e| e.into_inner());
        redact_telling_apart(&mut nodes, mode, Some(&mut *store));
        Cow::Owned(nodes)
    }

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
        self.act_in_group(req, None).await
    }

    /// `act` as one step of a batch, which `group` keeps track of.
    async fn act_in_group(
        &self,
        req: &AndroidAction,
        group: Option<&mut PressGroup>,
    ) -> CoreResult<Value> {
        let started = Instant::now();
        let act_name = normalize_action_name(&req.action);
        let mut dispatch = None;
        let aim = self.aimed_at(req);
        self.identify_device(req.serial.as_deref()).await;
        let mut res = match self
            .preflight_mutation_for_serial(
                req.serial.as_deref(),
                req.control_epoch,
                req.session_key.as_deref(),
            )
            .await
        {
            Ok(recorded) => {
                dispatch = recorded;
                if let Some(dispatch) = &dispatch {
                    dispatch.describe(&act_name, &aim);
                }
                match self.owe_quarantine(&mut dispatch, &act_name, req.serial.as_deref()) {
                    Ok(()) => self.act_inner(req, None, group).await,
                    Err(err) => Err(err),
                }
            }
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
        self.finish_aimed_mutation(
            &act_name,
            target,
            Some(&aim),
            req.package.clone(),
            req.serial.as_deref(),
            req.control_epoch,
            started,
            &res,
            extras,
        );
        self.end_dispatch(dispatch);
        res
    }

    /// Inner `act` pipeline (policy gates + backend dispatch) without taint/journal bookkeeping.
    /// `secret_binding` is set when `text` is a secret: the packages its alias is bound to.
    pub(super) async fn act_inner(
        &self,
        req: &AndroidAction,
        secret_binding: Option<&SecretAccessScope>,
        group: Option<&mut PressGroup>,
    ) -> CoreResult<Value> {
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
        // Typed text is among the arguments and the digest goes to disk: keyed, and made only
        // for a request that is remembered.
        let args_sha256 = req.request_id.as_ref().map_or_else(String::new, |_| {
            self.approval_broker.keyed_digest(&hashed_action_args(req))
        });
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

        // Every gate below judges the app that would really start.
        let launch_package = if act_name == "launch_app" {
            launch_target(req)?
        } else {
            None
        };
        let target_package = launch_package.as_deref().or(req.package.as_deref());

        // Fail-closed static policy preflight BEFORE ANY backend call (`banner_guard`, IME,
        // `get_status`, `get_foreground_state`, `dump_ax_tree`, etc.): ZERO device mutations!
        if let Err(err) = self.policy.check_action_preflight(
            &act_name,
            target_package,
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
                    target_package,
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
        let fg_state = self.backend.get_foreground_state(serial_opt).await.ok();
        let fg_pkgs = fg_state
            .as_ref()
            .map(|fg| fg.visible_packages.clone())
            .unwrap_or_default();
        if let Err(err) = self.policy.check_action_preflight(
            &act_name,
            target_package,
            &fg_pkgs,
            initial_label.as_deref(),
            req.uri.as_deref(),
            effective_confirm,
        ) {
            if err.code() != "APPROVAL_RECEIPT_REQUIRED" {
                let fg_risk = self.policy.assess_action_risk_with_uri(
                    &act_name,
                    target_package,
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
        let mut screen_unreadable: Option<String> = None;
        // The ref, its element, and the screen it was observed on, for another look.
        let mut pinned_el_for_banner_recheck: Option<PinnedRef> = None;
        let mut multi_touch_points: Vec<(i32, i32)> = Vec::new();
        let req_display = req
            .touch_plan
            .as_ref()
            .and_then(|p| p.display_id)
            .or(req.display_id);
        let mut live_geometry = None;

        if matches!(
            act_name.as_str(),
            "tap" | "double_tap" | "long_press" | "fill" | "set_slider"
        ) {
            if let Some(ref raw_ref) = req.element_ref {
                // Support generation-pinned refs (`@e3-s2` -> base `@e3`, pinned gen `2`)
                // as well as plain `@e3`, failing closed on stale pinned generations!
                let (base_ref, pinned_gen) = parse_generation_pinned_ref(raw_ref);
                let (found, cached_nodes, actual_gen, obs_takeover_gen, cached_ime, redaction) = {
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
                    let redaction = guard.as_ref().and_then(|o| o.redaction);
                    (found, nodes, actual_gen, obs_takeover_gen, ime, redaction)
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
                if !self.is_mock() || req.display_id.is_some() {
                    match self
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
                        Ok((live_ax, _)) => {
                            resolved_ime_bounds = live_ax.ime_bounds;
                            let (live_pt, live_idx) = resolve_live_ref_match(
                                raw_ref,
                                &el,
                                &cached_nodes,
                                &self.as_observed(&live_ax.nodes, redaction),
                                &live_ax.nodes,
                            )?;
                            resolved_xy = Some(live_pt);
                            resolved_target_idx = Some(live_idx);
                            screen_unreadable = cut_short(&live_ax);
                            resolved_ax_nodes = live_ax.nodes;
                        }
                        // Where the element was is no longer known to be where it is.
                        Err(err) => {
                            return Err(unread_target(raw_ref, &err, &act_name, effective_confirm));
                        }
                    }
                } else {
                    if let Ok(idx) = find_matching_live_node(&el, &cached_nodes, &cached_nodes) {
                        resolved_xy = Some(pick_unoccluded_tap_point(&cached_nodes, idx));
                        resolved_target_idx = Some(idx);
                    } else {
                        resolved_xy = Some(el.center);
                    }
                    resolved_ax_nodes = cached_nodes.clone();
                    resolved_ime_bounds = cached_ime;
                }
                if resolved_label.is_none() {
                    resolved_label = Some(el.label.clone());
                }
                pinned_el_for_banner_recheck =
                    Some((raw_ref.as_str(), el, cached_nodes, redaction));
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
                screen_unreadable = cut_short(&ax);
                let first_idx = {
                    let matches = q.find_matches(&ax.nodes);
                    let first = matches.first().copied().ok_or_else(|| {
                        CoreError::with_details(
                            "ELEMENT_NOT_FOUND",
                            "No AX element matched selector.",
                            None,
                            q.explain(&ax.nodes),
                        )
                    })?;
                    ax.nodes.iter().position(|n| std::ptr::eq(n, first))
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
                    .press_display_geometry(serial_opt, req.display_id)
                    .await?;
                live_geometry = Some(geom);
                let space = CoordinateSpace::parse(req.coord_space.as_deref().unwrap_or("pixel"))?;
                let (pt, _phys_pt) = resolve_rotated_point(rx, ry, space, geom)?;
                resolved_xy = Some(pt);
                // Always fetch fresh live AX nodes before coordinate taps so `BlockedAppTapGuard`,
                // `inspect_tap_risk`, `detect_hidden_secure_keypad`, and IME-occlusion guard cannot
                // be bypassed by stale `last_obs`.
                let screen = self
                    .read_press_screen(serial_opt, req.display_id, false)
                    .await;
                resolved_ax_nodes = screen.nodes;
                resolved_ime_bounds = screen.ime_bounds;
                screen_unreadable = screen.unreadable;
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
                screen_unreadable = cut_short(&ax);
                let first_idx = {
                    let matches = q.find_matches(&ax.nodes);
                    let first = matches.first().copied().ok_or_else(|| {
                        CoreError::with_details(
                            "ELEMENT_NOT_FOUND",
                            format!("No element matched label '{lbl}'."),
                            None,
                            q.explain(&ax.nodes),
                        )
                    })?;
                    ax.nodes.iter().position(|n| std::ptr::eq(n, first))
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
                let geom = self.press_display_geometry(serial_opt, eff_display).await?;
                live_geometry = Some(geom);
                let space = CoordinateSpace::parse(req.coord_space.as_deref().unwrap_or("pixel"))?;
                let (pt, _) = resolve_rotated_point(rx, ry, space, geom)?;
                resolved_xy = Some(pt);
            }
            let screen = self.read_press_screen(serial_opt, eff_display, false).await;
            resolved_ax_nodes = screen.nodes;
            resolved_ime_bounds = screen.ime_bounds;
            screen_unreadable = screen.unreadable;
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
            if live_geometry.is_none() && req_display.is_some_and(|id| id != 0)
                && (act_name != "uhid_mouse" || mouse_buttons(req) != 0 || req.wheel.unwrap_or(0) != 0 || req.pan.unwrap_or(0) != 0)
            {
                live_geometry = Some(self.press_display_geometry(serial_opt, req_display).await?);
            }
            let (sw, sh) = live_geometry.map(|g| (g.width, g.height)).unwrap_or_else(|| self
                .last_obs
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .as_ref()
                .map(|o| (o.width, o.height))
                .filter(|&(w, h)| w > 0 && h > 0)
                .unwrap_or((1080, 2400)));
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
        let (mut tap_risk, scope_packages): (Option<TapRisk>, Vec<String>) =
            if act_name == "multi_touch" {
                points_risk(&resolved_ax_nodes, &multi_touch_points)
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
        let presses_point = matches!(
            act_name.as_str(),
            "tap" | "double_tap" | "long_press" | "fill" | "set_slider" | "multi_touch"
        );
        let clicks = act_name == "uhid_mouse" && mouse_buttons(req) != 0;
        let mut sensitive_screen = (presses_point || clicks)
            && (screen_unreadable.is_some() || is_sensitive_screen(&resolved_ax_nodes));
        if tap_risk.is_none() && clicks {
            tap_risk = inspect_untargeted_press_risk(&resolved_ax_nodes, false);
        }
        if tap_risk.is_none() && (presses_point || clicks) {
            // Two fingers zoom or scroll a page; only one finger presses something on it.
            let one_finger = req
                .touch_plan
                .as_ref()
                .is_none_or(|p| p.pointer_count() < 2);
            let on_silent_web_page = (one_finger
                && resolved_xy
                    .iter()
                    .chain(&multi_touch_points)
                    .any(|&(x, y)| is_on_silent_web_page(&resolved_ax_nodes, x, y)))
                || (clicks && may_press_silent_web_page(&resolved_ax_nodes, false));
            tap_risk = screen_unreadable
                .clone()
                .or_else(|| on_silent_web_page.then(|| SILENT_WEB_PAGE.to_string()))
                .map(TapRisk::screen_unreadable);
        }
        if act_name == "multi_touch"
            && tap_risk
                .as_ref()
                .is_none_or(|risk| risk.is_control() && !risk.payment)
        {
            let slide = req
                .touch_plan
                .as_ref()
                .and_then(|plan| touch_plan_slide_risk(plan, &resolved_ax_nodes));
            tap_risk = first_risk(tap_risk.into_iter().chain(slide));
        }
        if tap_risk.is_none() && act_name == "set_slider" {
            tap_risk = match resolved_xy {
                Some(point) => inspect_slider_risk(&resolved_ax_nodes, point),
                // Without a target the first slider on the screen moves.
                None => {
                    let screen = self
                        .read_press_screen(serial_opt, req.display_id, false)
                        .await;
                    let sliders = screen
                        .nodes
                        .iter()
                        .filter(|n| n.role == "slider" || n.range_max.is_some());
                    sliders
                        .map(AxNode::center)
                        .find_map(|point| inspect_slider_risk(&screen.nodes, point))
                        .or_else(|| screen.unreadable.map(TapRisk::screen_unreadable))
                }
            };
        }
        // Resolved once, so that the path sent is the path that was checked.
        let gesture = if matches!(act_name.as_str(), "swipe" | "drag" | "scroll") {
            let geom = self.press_display_geometry(serial_opt, req.display_id).await?;
            live_geometry = Some(geom);
            Some(self.gesture_path(&act_name, req, serial_opt, geom).await)
        } else {
            None
        };
        let mut stays_on_control = false;
        let mut control = None;
        let mut seen = None;
        if tap_risk.is_none() {
            let path = gesture.as_ref().and_then(|g| g.as_ref().ok());
            let press = self.indirect_press(&act_name, req, path, serial_opt).await;
            tap_risk = press.risk;
            sensitive_screen |= press.sensitive_screen;
            stays_on_control = press.stays_on_control;
            control = press.control;
            seen = press.screen;
        }
        let geometry = if act_name == "pinch" || (act_name == "uhid_mouse" && (
            mouse_buttons(req) != 0 || req.wheel.unwrap_or(0) != 0 || req.pan.unwrap_or(0) != 0
        )) {
            let geom = match live_geometry {
                Some(geom) => geom,
                None => self.press_display_geometry(serial_opt, req.display_id).await?,
            };
            live_geometry = Some(geom);
            Some(geom)
        } else {
            None
        };
        let pinch_center = geometry
            .filter(|_| act_name == "pinch")
            .map(|geom| pinch_center_of(req, geom))
            .transpose()?;
        // A slide that the checks above call a press is one, however far it goes.
        let slid = matches!(act_name.as_str(), "swipe" | "drag")
            && tap_risk.as_ref().is_some_and(TapRisk::is_control);
        let path = gesture.as_ref().and_then(|g| g.as_ref().ok());
        let presses = match path {
            Some(path) if slid => vec![PressAt::tap(path.from.0, path.from.1)],
            _ => press_gate::presses_of(
                &act_name,
                req,
                Resolved {
                    point: pinch_center.or(resolved_xy),
                    path: path.map(|path| (path.from, path.to)),
                    screen: geometry,
                },
            ),
        };
        // Keys, text and pinches name no target, so the screen has not been read for them yet.
        // A dangerous key (CALL, HEADSETHOOK) is no press to the gate, yet what it does depends on
        // the screen, so its approval is of that screen too.
        let dangerous = || {
            check_dangerous_key_or_messenger_submit(&act_name, req, &effective_fg_pkgs).is_some()
        };
        let unread = if resolved_ax_nodes.is_empty() && (!presses.is_empty() || dangerous()) {
            Some(match seen {
                Some(screen) => screen,
                None => {
                    self.read_press_screen(serial_opt, req.display_id, path.is_some())
                        .await
                }
            })
        } else {
            None
        };
        let mut screen_press = press_gate::inspect(
            unread
                .as_ref()
                .map_or(&resolved_ax_nodes, |screen| &screen.nodes),
            &presses,
        );
        // Only an unreadable screen has a risk without a label here.
        if let Some(reason) = tap_risk
            .as_ref()
            .filter(|risk| risk.label().is_none())
            .map(|risk| risk.matched.as_str())
            .or(screen_unreadable.as_deref())
            .or_else(|| {
                unread
                    .as_ref()
                    .and_then(|screen| screen.unreadable.as_deref())
            })
        {
            screen_press.unseen(&presses, reason);
        }
        // Digits on a code screen need approval, yet typing them is no press: the repeat guards do
        // not count it.
        let typing = tap_risk.is_none() && matches!(screen_press, ScreenPress::Typing(_));
        if tap_risk.is_none() {
            tap_risk = screen_press.risk().cloned();
        }
        sensitive_screen |= !typing && screen_press.risk().is_some();
        // An approved slide of such a control presses it, however far it goes.
        stays_on_control |= tap_risk.as_ref().is_some_and(|risk| risk.label().is_some());
        sensitive_screen |= (tap_risk.is_some() && !typing)
            || effective_fg_pkgs
                .iter()
                .any(|p| android_execution_kernel::replay::policy::is_financial_package(p));
        let mut press_target = self
            .press_target(
                req,
                &act_name,
                tap_risk.as_ref().filter(|_| !typing),
                group.is_some(),
                control,
                multi_touch_points.first().copied().or(resolved_xy),
                &resolved_ax_nodes,
            )
            .await;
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
            target_package,
            &effective_fg_pkgs,
            resolved_label.as_deref(),
            req.uri.as_deref(),
        );

        // Enforce ALL fail-closed ControlPolicy gates STRICTLY BEFORE any banner_guard or IME dismissal
        let mut policy_res = self.policy.check_action(
            &act_name,
            target_package,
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
        let tap_risk_triggered = tap_risk.is_some();
        let unread_reason = tap_risk
            .as_ref()
            .filter(|risk| risk.is_unreadable())
            .map(|risk| risk.matched.clone());
        // Additionally enforce AX container/child scope & Settings toggles when `!effective_confirm`
        if policy_res.is_ok()
            && matches!(self.policy.approval_mode, ApprovalPolicyMode::ConfirmFlag)
            && !effective_confirm
            && tap_risk_triggered
        {
            if let Some(risk) = &tap_risk {
                policy_res = Err(risk.approval_required(&act_name));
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
            policy_res = self.launcher_tap_blocked(
                req,
                &fg_pkgs,
                &resolved_ax_nodes,
                resolved_target_idx,
                resolved_label.as_deref(),
                resolved_xy.into_iter().chain(
                    multi_touch_points
                        .iter()
                        .copied()
                        .filter(|_| act_name == "multi_touch"),
                ),
            );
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
        // A screen that cannot be read or pictured has no evidence to approve.
        let screen_unreadable_now = tap_risk.as_ref().is_some_and(TapRisk::is_unreadable)
            || screen_unreadable.is_some()
            || unread
                .as_ref()
                .is_some_and(|screen| screen.unreadable.is_some());
        // The screen this read judged. A card asked now remembers it; a receipt presented now is
        // held to it. `shown` leaves out a clock, a battery, an animation frame and a tick.
        let asked_nodes = unread
            .as_ref()
            .map_or(&resolved_ax_nodes, |screen| &screen.nodes);
        // Where the press lands is part of the screen: the node under the point, or the one a
        // gesture starts on.
        let landing = |nodes: &[AxNode], target: Option<usize>| {
            target.or_else(|| {
                path.and_then(|path| resolve_node_at_point(nodes, path.from.0, path.from.1).0)
            })
        };
        let anchor_point = resolved_xy.or_else(|| path.map(|path| path.from));
        let binds_approval = self.policy.approval_mode == ApprovalPolicyMode::BrokerRequired
            && (action_is_risky || req.approval_receipt.is_some());
        let press_geometry = if policy_res.is_ok() && (binds_approval
            || (req_display.is_some_and(|id| id != 0) && !presses.is_empty())) {
            match live_geometry {
                Some(geometry) => Some(geometry),
                None => match self.press_display_geometry(serial_opt, req_display).await {
                    Ok(geometry) => Some(geometry),
                    // No coordinate or secondary-display geometry is invented for dispatch.
                    Err(_) if binds_approval && req_display.unwrap_or(0) == 0 => None,
                    Err(err) => return Err(err),
                },
            }
        } else {
            None
        };
        // A keyboard that this action closes is not part of what stays on the screen: what the
        // press lands on is read again behind it.
        let dismisses_keyboard = (path.is_some() && req.dismiss_ime.unwrap_or(true))
            || resolved_xy.is_some_and(|(x, y)| {
                resolved_ime_bounds.is_some_and(|b| super::helpers::point_in_ax_bounds(x, y, b))
            });
        let asked_ime = if dismisses_keyboard {
            None
        } else {
            unread
                .as_ref()
                .and_then(|screen| screen.ime_bounds)
                .or(resolved_ime_bounds)
        };
        let mut asked_screen = shown_for_press(
            asked_nodes,
            resolved_target_idx,
            landing(asked_nodes, resolved_target_idx),
            anchor_point,
            &effective_fg_pkgs,
            asked_ime,
            press_geometry,
            req_display,
        );
        if binds_approval && screen_unreadable_now {
            asked_screen.push(unreadable_context(fg_state.as_ref(), asked_nodes));
        }
        let picture_ime = unread.as_ref().and_then(|s| s.ime_bounds).or(resolved_ime_bounds);
        let picture_landings = |nodes: &[AxNode], target: Option<usize>, point: Option<(i32, i32)>, presses: &[PressAt]| {
            let mut boxes: Vec<_> = target.and_then(|i| nodes.get(i)).map(|n| n.bounds).into_iter().collect();
            boxes.extend(point.into_iter().map(|p| point_box(nodes, p)));
            for press in presses {
                match *press {
                    PressAt::Touch { from, to, .. } | PressAt::SecondFinger { from, to, .. } => {
                        boxes.extend([point_box(nodes, from), point_box(nodes, to)]);
                    }
                    PressAt::Submit(x, y) | PressAt::Digits(Some((x, y))) => boxes.push(point_box(nodes, (x, y))),
                    _ => {}
                }
            }
            if presses_focused_control(&act_name, req) {
                boxes.extend(focused_control(nodes));
            }
            boxes
        };
        let is_code_screen = crate::approval::screen_has_code_cue(&asked_screen);
        // What the card says is pressed: the words on the screen there, not the caller's.
        let pressed_name = || {
            // Screen context can identify a value as a credential even when the node
            // itself has no password flag (e.g. an OTP duplicated on a button).
            let node = landing(asked_nodes, resolved_target_idx)
                .and_then(|i| asked_nodes.get(i))
                .or_else(|| {
                    presses_focused_control(&act_name, req)
                        .then(|| asked_nodes.iter().find(|n| n.focused))
                        .flatten()
                });
            let key = req.key.as_deref().or(req.button.as_deref());
            let mut said = key.and_then(|k| resolve_key_spec(k).ok())
                .map(|k| format!(", key {}", k.canonical)).unwrap_or_default();
            if let Some(name) = node.filter(|n| !n.password).and_then(node_display_label) {
                let name = if is_code_screen && crate::approval::label_may_repeat_credential(name, &asked_screen) {
                    "****".to_string()
                } else {
                    crate::approval::mask_approval_text(name, is_code_screen)
                };
                said.push_str(&format!(", pressing \"{name}\""));
            }
            said
        };
        self.approval_broker.remember_last_screen(&asked_screen);
        let args_val = approval_args(req);
        let dev_id = self.effective_quarantine_serial(req.serial.as_deref());
        let lease_id = req.control_epoch.map(|e| e.to_string()).unwrap_or_default();
        let sess_id = req.session_key.as_deref().unwrap_or("");
        let expected_pkg = target_package
            .or_else(|| effective_fg_pkgs.first().map(String::as_str))
            .unwrap_or("");
        let binding = self
            .approval_broker
            .bind(sess_id, &dev_id, &lease_id, &act_name, &args_val);
        let expected_action_digest =
            crate::approval::approval_action_digest(&binding, expected_pkg);
        let current_epoch = req
            .control_epoch
            .unwrap_or_else(|| self.effective_current_epoch().unwrap_or(0));
        let changing = || {
            CoreError::policy_with_details(
                "APPROVAL_RECEIPT_REQUIRED",
                format!(
                    "Action '{act_name}' was not sent: its screen keeps changing. No new card was opened. Retry when the screen has stayed still, or let the person do it on the phone."
                ),
                json!({ "keeps_changing": true, "package": expected_pkg, "action_digest": expected_action_digest }),
            )
        };
        let receipt = req.approval_receipt.as_ref();
        let mut asked_picture = ApprovalPicture::Unavailable;
        let mut picture_notice = String::new();
        let mut approved_picture = None;
        let mut approved_matches = false;
        let mut asked_screen_digest = self.approval_broker.screen_digest(&asked_screen);
        if binds_approval && policy_res.is_ok() && !receipt.is_some_and(|r| r.screen_digest.is_empty()) {
            if let Some(r) = receipt {
                self.approval_broker.check_receipt_before_screen_mismatch(
                    r, &expected_action_digest, expected_pkg, current_epoch,
                )?;
                approved_picture = self.approval_broker.approval_picture_for(&r.screen_digest);
            }
            let landings = picture_landings(asked_nodes, landing(asked_nodes, resolved_target_idx), anchor_point, &presses);
            let layout = press_geometry.map(|geometry| PictureLayout {
                nodes: asked_nodes, geometry, unreadable: screen_unreadable_now,
                ime: picture_ime, dismisses_ime: dismisses_keyboard, landings: &landings,
            });
            let frame = self.press_picture(serial_opt, req_display, layout).await;
            let candidate = match (&frame, &approved_picture) {
                (Some(frame), Some(ApprovalPicture::Checked { moving, .. })) => frame.bind(moving, &self.approval_broker),
                (None, Some(ApprovalPicture::Unavailable)) => Some(ApprovalPicture::Unavailable),
                _ => None,
            };
            approved_matches = receipt.zip(candidate.as_ref()).is_some_and(|(r, p)| {
                r.screen_digest == self.approval_broker.press_screen_digest(&asked_screen, p)
            });
            if let Some(candidate) = candidate.filter(|_| approved_matches) {
                asked_picture = candidate;
            } else {
                // For a receipt that caught a picture-only change, observe for one banner dwell
                // when two short samples agree. This distinguishes a slow, cycling banner from
                // the still frame that started the first approval; never widen the old receipt.
                let compare_slow = frame.is_some() && receipt.zip(approved_picture.as_ref()).is_some_and(|(r, p)| {
                    matches!(p, ApprovalPicture::Checked { .. })
                        && r.screen_digest == self.approval_broker.press_screen_digest(&asked_screen, p)
                });
                (asked_picture, picture_notice) = self.sample_press_picture(
                    serial_opt, req_display, layout, frame, compare_slow, &changing,
                ).await?;
            }
            if screen_unreadable_now && asked_picture == ApprovalPicture::Unavailable {
                return Err(unreadable_picture_refusal());
            }
            asked_screen_digest = self.approval_broker.press_screen_digest(&asked_screen, &asked_picture);
        }
        // Only the exact screen on the receipt can press. Legacy receipts have no picture
        // record and cannot compare equal to the versioned screen digest above.
        if policy_res.is_ok()
            && let Some(receipt) = req.approval_receipt.as_ref()
        {
            if receipt.screen_digest.is_empty() {
                policy_res = Err(CoreError::policy(
                    "APPROVAL_RECEIPT_NO_SCREEN",
                    "This approval has no screen. It was given before the screen was recorded, so it cannot be pressed. Ask again for the screen that is up.",
                ));
            } else if binds_approval && !approved_matches || receipt.screen_digest != asked_screen_digest {
                let still_changing = self.approval_broker.wait_for_stable_screen(
                    &expected_action_digest,
                    &asked_screen_digest,
                    Some(&receipt.receipt_id),
                )?;
                let (changed, went, came) = self.describe_screen_change(
                    &receipt.screen_digest, &asked_screen, approved_picture.as_ref() != Some(&asked_picture),
                );
                if still_changing {
                    return Err(CoreError::policy_with_details(
                        "APPROVAL_RECEIPT_REQUIRED",
                        format!(
                            "The screen keeps changing ({changed}). Nothing was pressed and no new card was opened. Retry when it stays still, or let the person do it on the phone."
                        ),
                        json!({"keeps_changing": true, "went": went, "came": came}),
                    ));
                }
                // The receipt is not spent. A card for the screen that is up is opened now, so
                // the next approval is of that screen.
                let card = self.approval_broker.find_or_request_approval_for_screen(
                    sess_id,
                    &dev_id,
                    &lease_id,
                    &act_name,
                    &args_val,
                    format!(
                        "Approve '{act_name}' on the screen that is up now{} ({changed}){picture_notice}",
                        pressed_name()
                    ),
                    None,
                    false,
                    &asked_screen_digest,
                );
                self.approval_broker
                    .note_press_screen(&card.card_id, &asked_screen, asked_picture.clone());
                policy_res = Err(CoreError::policy_with_details(
                    "APPROVAL_RECEIPT_REQUIRED",
                    format!(
                        "The screen changed since this approval ({changed}). Nothing was pressed. Approve card '{}' for the screen that is up.",
                        card.card_id
                    ),
                    json!({ "card_id": card.card_id, "went": went, "came": came }),
                ));
            }
        }
        if policy_res.is_ok() && (action_is_risky || req.approval_receipt.is_some()) {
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
                    if self.approval_broker.wait_for_stable_screen(
                        &expected_action_digest,
                        &asked_screen_digest,
                        None,
                    )? {
                        return Err(changing());
                    }
                    let pkg_display = if expected_pkg.is_empty() {
                        "device"
                    } else {
                        expected_pkg
                    };
                    let summary = if let Some(matched) = &risk_assessment.matched {
                        let matched = if crate::approval::label_may_repeat_credential(matched, &asked_screen) {
                            "****".to_string()
                        } else {
                            crate::approval::mask_approval_text(matched, is_code_screen)
                        };
                        format!("Approve '{act_name}' ({matched}) on {pkg_display}")
                    } else if let Some(ref reason) = unread_reason {
                        format!(
                            "Approve '{act_name}' on {pkg_display}, whose screen could not be read ({reason})"
                        )
                    } else {
                        format!("Approve risky '{act_name}' on {pkg_display}")
                    };
                    let summary = summary + &pressed_name() + &picture_notice;
                    // The card remembers the screen this read judged, so the receipt minted from
                    // it can be held to that screen on the later call that presses.
                    let card = self.approval_broker.find_or_request_approval_for_screen(
                        sess_id,
                        &dev_id,
                        &lease_id,
                        &act_name,
                        &args_val,
                        summary,
                        None,
                        false,
                        &asked_screen_digest,
                    );
                    self.approval_broker
                        .note_press_screen(&card.card_id, &asked_screen, asked_picture.clone());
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
                let args_val = approval_args(req);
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

        // One approved call may press a sensitive control only once, whatever the request shape.
        let sensitive_call = tap_risk_triggered
            || dangerous_key_triggered
            || matches!(
                risk_assessment.level,
                crate::policy::RiskLevel::Confirm
                    | crate::policy::RiskLevel::TakeOver
                    | crate::policy::RiskLevel::Block
            );
        let multi_press_call = presses_sensitive_control_more_than_once(&act_name, req);
        // A touch plan spells out its whole gesture; a plan that presses twice is refused.
        if sensitive_call && multi_press_call && act_name == "multi_touch" {
            let err = CoreError::policy(
                "ACTION_GUARD_BLOCKED",
                "One call can press a sensitive control only once. Look at the screen, then press it again in a call of its own.",
            );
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
        // Double taps and repeated keys keep their intent but run as one press on a sensitive control.
        let mut single_press_only = sensitive_call && multi_press_call;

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
        // Whether the screen was read again after the gates.
        let mut looked_again = false;
        // What that shows has to pass the gates too. `--confirm-risky` approves it unseen under
        // `confirm_flag` only; otherwise an approval covers just the risk the first read showed.
        let flag_approves =
            req.confirm_risky && self.policy.approval_mode == ApprovalPolicyMode::ConfirmFlag;
        // An approval of "Pay ₩1,000" is none of "Pay ₩900,000", though "pay" is the risk of both:
        // it covers the same target beside the same sums.
        let first_shown = action_is_risky.then(|| asked_screen.clone());
        let judge_second = |risk: TapRisk, same_target: bool| -> CoreResult<()> {
            // Why a screen cannot be read is worded by whichever check saw it first.
            let same_risk = tap_risk.as_ref().is_some_and(|first| {
                *first == risk || first.is_unreadable() && risk.is_unreadable()
            });
            if flag_approves || (same_target && same_risk) {
                return Ok(());
            }
            let (code, next) = match self.policy.approval_mode {
                ApprovalPolicyMode::ConfirmFlag => return Err(risk.approval_required(&act_name)),
                ApprovalPolicyMode::BrokerRequired => (
                    "APPROVAL_RECEIPT_REQUIRED",
                    "No receipt covers it: send the action again to get an approval card for this screen.",
                ),
                ApprovalPolicyMode::DenyAll => (
                    "APPROVAL_DENIED_BY_POLICY",
                    "Approval policy mode `deny_all` refuses it.",
                ),
            };
            Err(CoreError::policy_with_details(
                code,
                format!(
                    "Action '{act_name}' was not sent: the screen read again before the press is risky ({}). {next}",
                    risk.kind
                ),
                json!({
                    "approval_mode": self.policy.approval_mode.as_str(),
                    "risk_kind": risk.kind,
                    "package": risk.package,
                }),
            ))
        };
        // The first match of the selector or label on another read of the screen.
        let found_again = |nodes: &[AxNode]| -> CoreResult<usize> {
            let query = match req.selector {
                Some(ref selector) => SelectorQuery::parse_value(selector)?,
                None => SelectorQuery::parse_str(req.label.as_deref().unwrap_or_default())?,
            };
            let first = query.find_matches(nodes).first().copied();
            first
                .and_then(|first| nodes.iter().position(|n| std::ptr::eq(n, first)))
                .ok_or_else(|| {
                    CoreError::coded(
                        "ELEMENT_NOT_FOUND",
                        "The target is not on the screen as it is read again before the press.",
                    )
                })
        };
        // Why the screen behind a banner could not be read for a gesture or a key.
        let mut unreadable_again: Option<String> = None;
        if req.banner_guard {
            let st_opt = match cached_status {
                Some(st) => Some(st),
                None => self.backend.get_status(serial_opt).await.ok(),
            };
            // State can still report cosmetic defaults; never use those to send a swipe.
            // A primary status-bar gesture cannot uncover a secondary display's target.
            if let Some(st) = st_opt
                && req_display.unwrap_or(0) == 0
                && let Ok(geom) = self.press_display_geometry(serial_opt, None).await
            {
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
            if let Some((raw_ref, ref el, ref seen, redaction)) = pinned_el_for_banner_recheck {
                let (live_ax, _) = self
                    .backend
                    .dump_ax_tree(
                        serial_opt,
                        false,
                        false,
                        req.display_id,
                        Some(Duration::from_secs(5)),
                    )
                    .await
                    .map_err(|err| unread_target(raw_ref, &err, &act_name, effective_confirm))?;
                resolved_ime_bounds = live_ax.ime_bounds;
                if let Some(reason) = cut_short(&live_ax) {
                    judge_second(TapRisk::screen_unreadable(reason), true)?;
                }
                // Closing a banner moves the page, so the element may be anywhere on it now.
                let live_idx =
                    find_matching_live_node(el, seen, &self.as_observed(&live_ax.nodes, redaction))
                        .map_err(|stale| gone_ref(raw_ref, stale))?;
                resolved_xy = Some(pick_unoccluded_tap_point(&live_ax.nodes, live_idx));
                resolved_target_idx = Some(live_idx);
                resolved_ax_nodes = live_ax.nodes;
                looked_again = true;
            } else if matches!(
                act_name.as_str(),
                "tap" | "double_tap" | "long_press" | "fill" | "set_slider"
            ) && let Some((x, y)) = resolved_xy
            {
                // A selector, label or point names something on the screen behind the banner too.
                let (ax, _) = self
                    .backend
                    .dump_ax_tree(
                        serial_opt,
                        false,
                        false,
                        req.display_id,
                        Some(Duration::from_secs(5)),
                    )
                    .await
                    .map_err(|err| {
                        unread_target("the target", &err, &act_name, effective_confirm)
                    })?;
                resolved_ime_bounds = ax.ime_bounds;
                if let Some(reason) = cut_short(&ax) {
                    judge_second(TapRisk::screen_unreadable(reason), true)?;
                }
                resolved_target_idx = if target_from_raw_coords {
                    resolve_node_at_point(&ax.nodes, x, y).0
                } else {
                    let idx = found_again(&ax.nodes)?;
                    resolved_xy = Some(pick_unoccluded_tap_point(&ax.nodes, idx));
                    Some(idx)
                };
                resolved_ax_nodes = ax.nodes;
                looked_again = true;
            } else if !presses.is_empty() {
                // So does a gesture or a key.
                let display = req
                    .touch_plan
                    .as_ref()
                    .and_then(|plan| plan.display_id)
                    .or(req.display_id);
                let screen = self
                    .read_press_screen(serial_opt, display, path.is_some())
                    .await;
                resolved_ime_bounds = screen.ime_bounds;
                unreadable_again = screen.unreadable;
                resolved_target_idx =
                    resolved_xy.and_then(|(x, y)| resolve_node_at_point(&screen.nodes, x, y).0);
                resolved_ax_nodes = screen.nodes;
                looked_again = true;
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
                let reread = self
                    .backend
                    .dump_ax_tree(
                        serial_opt,
                        false,
                        false,
                        req.display_id,
                        Some(Duration::from_secs(6)),
                    )
                    .await;
                // Closing the keyboard moves the page, so the target may be elsewhere now: without
                // a fresh look it is not pressed where it was.
                let (ax2, _) = reread.map_err(|err| {
                    let target = req.element_ref.as_deref().unwrap_or("the target");
                    unread_target(target, &err, &act_name, effective_confirm)
                })?;
                if let Some(reason) = cut_short(&ax2) {
                    judge_second(TapRisk::screen_unreadable(reason), true)?;
                }
                {
                    resolved_ime_bounds = ax2.ime_bounds;
                    let re_idx = if let Some((raw_ref, ref el, ref seen, redaction)) =
                        pinned_el_for_banner_recheck
                    {
                        Some(
                            find_matching_live_node(
                                el,
                                seen,
                                &self.as_observed(&ax2.nodes, redaction),
                            )
                            .map_err(|stale| gone_ref(raw_ref, stale))?,
                        )
                    } else if matches!(act_name.as_str(), "multi_touch" | "uhid_mouse") {
                        // These name a point, not a target.
                        resolve_node_at_point(&ax2.nodes, tx, ty).0
                    } else {
                        Some(found_again(&ax2.nodes)?)
                    };
                    if let Some(idx) = re_idx
                        .filter(|_| !matches!(act_name.as_str(), "multi_touch" | "uhid_mouse"))
                    {
                        resolved_xy = Some(pick_unoccluded_tap_point(&ax2.nodes, idx));
                    }
                    // An index into the first read says nothing about this one.
                    resolved_target_idx = re_idx;
                    resolved_ax_nodes = ax2.nodes;
                    looked_again = true;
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

        // A swipe, drag or scroll closes the keyboard before it goes, which moves the page: what
        // it goes over is read after that.
        let closed_ime = path.is_some()
            && req.dismiss_ime.unwrap_or(true)
            && self
                .dismiss_keyboard_if_shown(serial_opt, req.display_id)
                .await;
        if closed_ime {
            let screen = self
                .read_press_screen(serial_opt, req.display_id, true)
                .await;
            unreadable_again = screen.unreadable;
            resolved_target_idx = None;
            resolved_ime_bounds = screen.ime_bounds;
            resolved_ax_nodes = screen.nodes;
            looked_again = true;
        }

        // What is pressed is what that second read showed, so that has to pass the gates as well.
        if looked_again {
            let nodes = &resolved_ax_nodes;
            let judged_ime = if dismisses_keyboard {
                None
            } else {
                resolved_ime_bounds
            };
            let geometry_now = if binds_approval || press_geometry.is_some() {
                match self.press_display_geometry(serial_opt, req_display).await {
                    Ok(geometry) => Some(geometry),
                    Err(_) if binds_approval && req_display.unwrap_or(0) == 0 => None,
                    Err(err) => return Err(err),
                }
            } else {
                None
            };
            let point_now = resolved_xy.or_else(|| path.map(|path| path.from));
            let mut judged_screen_now = shown_for_press(
                nodes, resolved_target_idx, landing(nodes, resolved_target_idx), point_now,
                &effective_fg_pkgs, judged_ime, geometry_now, req_display,
            );
            let unreadable_now = screen_unreadable_now || unreadable_again.is_some();
            if binds_approval && unreadable_now {
                let fg_now = self.backend.get_foreground_state(serial_opt).await.ok();
                judged_screen_now.push(unreadable_context(fg_now.as_ref(), nodes));
            }
            // The acts the first read checks for a keypad.
            if matches!(
                act_name.as_str(),
                "tap"
                    | "double_tap"
                    | "long_press"
                    | "fill"
                    | "type_text"
                    | "set_slider"
                    | "multi_touch"
                    | "uhid_mouse"
            ) {
                detect_hidden_secure_keypad(nodes)?;
            }
            let target = resolved_target_idx.and_then(|i| nodes.get(i));
            let points: &[(i32, i32)] = match act_name.as_str() {
                "multi_touch" => &multi_touch_points,
                "tap" | "double_tap" | "long_press" | "fill" | "set_slider" | "uhid_mouse" => {
                    resolved_xy.as_slice()
                }
                _ => &[],
            };
            let presses = match path {
                Some(path) if slid => vec![PressAt::tap(path.from.0, path.from.1)],
                _ => press_gate::presses_of(
                    &act_name,
                    req,
                    Resolved {
                        point: pinch_center.or(resolved_xy),
                        path: path.map(|path| (path.from, path.to)),
                        screen: geometry,
                    },
                ),
            };
            let mut shown_now = press_gate::inspect(nodes, &presses);
            if let Some(reason) = &unreadable_again {
                shown_now.unseen(&presses, reason);
            }
            let (risk, mut packages) = match points {
                _ if act_name == "multi_touch" => points_risk(nodes, points),
                &[(x, y), ..] => inspect_tap_risk_with_packages(nodes, x, y, target),
                [] => (None, Vec::new()),
            };
            let one_finger = req
                .touch_plan
                .as_ref()
                .is_none_or(|p| p.pointer_count() < 2);
            let silent_read = unreadable_again.is_none();
            let risk = risk
                .or_else(|| {
                    clicks
                        .then(|| inspect_untargeted_press_risk(nodes, false))
                        .flatten()
                })
                .or_else(|| {
                    (one_finger
                        && points
                            .iter()
                            .any(|&(x, y)| is_on_silent_web_page(nodes, x, y))
                        || clicks && may_press_silent_web_page(nodes, false)
                        || silent_read
                            && presses_focused_control(&act_name, req)
                            && may_press_silent_web_page(nodes, true))
                    .then(|| TapRisk::screen_unreadable(SILENT_WEB_PAGE.to_string()))
                })
                .or_else(|| {
                    req.touch_plan
                        .as_ref()
                        .filter(|_| act_name == "multi_touch")
                        .and_then(|plan| touch_plan_slide_risk(plan, nodes))
                })
                .or_else(|| {
                    let mut sliders = nodes
                        .iter()
                        .filter(|n| n.role == "slider" || n.range_max.is_some());
                    match resolved_xy {
                        _ if act_name != "set_slider" => None,
                        Some(point) => inspect_slider_risk(nodes, point),
                        None => sliders.find_map(|n| inspect_slider_risk(nodes, n.center())),
                    }
                })
                .or_else(|| match path {
                    Some(path) => path.risk(nodes, unreadable_again.clone()),
                    None if presses_focused_control(&act_name, req) => {
                        inspect_untargeted_press_risk(nodes, true)
                    }
                    None => None,
                })
                .or_else(|| shown_now.risk().cloned());
            let mut picture_changed = false;
            let mut digest = self.approval_broker.screen_digest(&judged_screen_now);
            if binds_approval {
                let landings = picture_landings(nodes, landing(nodes, resolved_target_idx), point_now, &presses);
                let layout = geometry_now.map(|geometry| PictureLayout {
                    nodes, geometry, unreadable: unreadable_now,
                    ime: resolved_ime_bounds, dismisses_ime: dismisses_keyboard, landings: &landings,
                });
                let now = match self.press_picture(serial_opt, req_display, layout).await {
                    Some(frame) => frame.bind(asked_picture.moving(), &self.approval_broker).ok_or_else(changing)?,
                    None if unreadable_now => return Err(unreadable_picture_refusal()),
                    None => ApprovalPicture::Unavailable,
                };
                picture_changed = now != asked_picture;
                digest = self.approval_broker.press_screen_digest(&judged_screen_now, &now);
            }
            let same = !picture_changed && first_shown
                .as_ref()
                .is_some_and(|first| *first == judged_screen_now);
            if let Some(receipt) = req.approval_receipt.as_ref()
                && (picture_changed || judged_screen_now != asked_screen)
            {
                if self.approval_broker.wait_for_stable_screen(
                    &expected_action_digest,
                    &digest,
                    Some(&receipt.receipt_id),
                )? {
                    return Err(changing());
                }
                let (changed, went, came) =
                    self.describe_screen_change(&receipt.screen_digest, &judged_screen_now, picture_changed);
                return Err(CoreError::policy_with_details(
                    "APPROVAL_RECEIPT_REQUIRED",
                    format!(
                        "The screen read again before the press is not the one that was approved ({changed}). Nothing was pressed: send the action again to get an approval card for this screen."
                    ),
                    json!({ "went": went, "came": came }),
                ));
            }

            // The label gates and the block lists, for what is named there now.
            let mut label = if act_name == "press_button" {
                req.button.clone()
            } else {
                req.label
                    .clone()
                    .or_else(|| target.map(|n| n.label.clone()))
            };
            if let Some(found) = &risk
                && found.kind == "risky_label"
                && (label.is_none()
                    || match_irreversible_destructive_label(&found.matched).is_some()
                    || match_financial_action_label(&found.matched).is_some())
            {
                label = Some(found.matched.clone());
            }
            if matches!(
                act_name.as_str(),
                "tap"
                    | "double_tap"
                    | "long_press"
                    | "fill"
                    | "set_slider"
                    | "multi_touch"
                    | "uhid_mouse"
            ) {
                self.launcher_tap_blocked(
                    req,
                    &fg_pkgs,
                    nodes,
                    resolved_target_idx,
                    label.as_deref(),
                    points.iter().copied(),
                )?;
            }
            let (screen_w, screen_h) = self
                .last_obs
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .as_ref()
                .map(|o| (o.width, o.height))
                .filter(|&(w, h)| w > 0 && h > 0)
                .unwrap_or((1080, 2400));
            let by_area = sensitive_packages_by_area(&self.policy, nodes, screen_w, screen_h, 0.15);
            packages.extend(by_area.into_iter().map(|(package, _)| package));
            // A blocked app that the first read did not show is checked as if it had.
            let new_app = packages.iter().any(|package| {
                self.policy.is_sensitive_package(package)
                    && !effective_fg_pkgs
                        .iter()
                        .any(|p| p.eq_ignore_ascii_case(package))
            });
            let mut all = effective_fg_pkgs.clone();
            all.extend(packages);
            match self.policy.check_action_preflight(
                &act_name,
                target_package,
                &all,
                label.as_deref(),
                req.uri.as_deref(),
                if new_app {
                    flag_approves
                } else {
                    effective_confirm
                },
            ) {
                // The receipt for the first read covers it if this is the same.
                Err(err) if err.code() == "APPROVAL_RECEIPT_REQUIRED" && same => {}
                checked => checked?,
            }
            if let Some(risk) = &risk {
                judge_second(risk.clone(), same)?;
            }

            // The guards against pressing twice count what is pressed now.
            let typing = tap_risk.is_none() && matches!(shown_now, ScreenPress::Typing(_));
            sensitive_screen |= (presses_point || clicks) && is_sensitive_screen(nodes)
                || risk.is_some() && !typing;
            if let Some(risk) = risk.as_ref().filter(|_| !typing) {
                if multi_press_call && act_name == "multi_touch" {
                    return Err(CoreError::policy(
                        "ACTION_GUARD_BLOCKED",
                        "One call can press a sensitive control only once. Look at the screen, then press it again in a call of its own.",
                    ));
                }
                single_press_only = multi_press_call;
                press_target = self
                    .press_target(
                        req,
                        &act_name,
                        Some(risk),
                        group.is_some(),
                        control,
                        multi_touch_points.first().copied().or(resolved_xy),
                        nodes,
                    )
                    .await;
            }
            screen_press = shown_now;
        }

        let guard_serial = match req.serial.as_deref() {
            Some(s) => s.trim().to_string(),
            None => self.effective_quarantine_serial(None),
        };
        let mut guard_screen = super::verified_screen_context(&effective_fg_pkgs);
        let guard_action = match &gesture {
            // A slide along one button on such a screen presses it.
            Some(Ok(path)) if sensitive_screen && stays_on_control => {
                android_execution_kernel::replay::ActionKind::Tap {
                    x: path.from.0.max(0),
                    y: path.from.1.max(0),
                }
            }
            _ => action_kind_from_android_action(&act_name, req, resolved_xy),
        };
        let is_escape = matches!(
            guard_action,
            android_execution_kernel::replay::ActionKind::Home
                | android_execution_kernel::replay::ActionKind::Back
        );
        if (!self.policy.strict_block || is_escape) && !guard_screen.package.trim().is_empty() {
            guard_screen.package = "com.android.policy_exempt".to_string();
        }
        let detail = action_detail(&act_name, req, resolved_xy);
        let asked_again = match group {
            Some(group) if !dangerous_key_triggered => {
                group.admit(&guard_action, detail, press_target)?
            }
            _ => false,
        };
        self.fence_device_action_auto(
            &guard_serial,
            guard_action,
            detail,
            sensitive_screen,
            asked_again,
            &guard_screen,
        )?;
        self.admit_press(&guard_serial, &screen_press)?;

        let exec_res: CoreResult<Value> = match act_name.as_str() {
            "tap" | "double_tap" | "long_press" => {
                let (x, y) = resolved_xy.ok_or_else(|| {
                    CoreError::coded(
                        "INVALID_PARAMS",
                        "tap requires coordinates (x, y), ref, selector, or label.",
                    )
                })?;
                let double = act_name == "double_tap" && !single_press_only;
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
                if let Some(binding) = secret_binding {
                    self.require_secret_field(binding, &text, serial_opt, req.display_id)
                        .await?;
                }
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
                let path = resolved_gesture(gesture)?;
                let ((x1, y1), (x2, y2)) = (path.from, path.to);
                let ime_dismissed = closed_ime;
                let dur = req.duration.unwrap_or_else(|| {
                    if act_name == "drag" {
                        0.55
                    } else {
                        adaptive_swipe_duration(x1, y1, x2, y2, path.geom)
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
                let (cx, cy) = pinch_center.ok_or_else(|| {
                    CoreError::coded("GEOMETRY_UNAVAILABLE", "Could not resolve the pinch center.")
                })?;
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
                let count = if single_press_only {
                    1
                } else {
                    req.count.unwrap_or(1)
                };
                self.backend
                    .uhid_key(
                        &stroke,
                        count,
                        req.hold.unwrap_or(0.03),
                        req.display_id,
                        serial_opt,
                    )
                    .await
            }
            "uhid_mouse" => {
                let buttons = mouse_buttons(req);
                let dx = req.dx.unwrap_or(0).clamp(-127, 127) as i8;
                let dy = req.dy.unwrap_or(0).clamp(-127, 127) as i8;
                let wheel = req.wheel.unwrap_or(0).clamp(-127, 127) as i8;
                let pan = req.pan.unwrap_or(0).clamp(-127, 127) as i8;
                self.backend
                    .uhid_mouse(buttons, dx, dy, wheel, pan, req.display_id, serial_opt)
                    .await
            }
            "scroll" => {
                let dir = req.direction.as_deref().unwrap_or("down");
                let path = resolved_gesture(gesture)?;
                let ((x1, y1), (x2, y2)) = (path.from, path.to);
                let ime_dismissed = closed_ime;
                if let Some(ref until_sel) = req.until {
                    let q = SelectorQuery::parse_value(until_sel)?;
                    let max_steps = req.max_steps.unwrap_or(8).clamp(1, 30);
                    let mut prev_fingerprint: Option<String> = None;
                    let mut stagnant_steps = 0usize;
                    for step in 0..=max_steps {
                        let dump = self
                            .backend
                            .dump_ax_tree(
                                serial_opt,
                                false,
                                false,
                                req.display_id,
                                Some(Duration::from_secs(8)),
                            )
                            .await;
                        // Each step starts at the same point, but on whatever has moved there.
                        let step_risk = (step > 0)
                            .then(|| {
                                let (nodes, unread) = match &dump {
                                    Ok((ax, _)) => (&ax.nodes[..], None),
                                    Err(err) => (&[][..], Some(read_failure(err))),
                                };
                                path.risk(nodes, unread).or_else(|| {
                                    press_gate::inspect(nodes, &presses)
                                        .repeat_risk(effective_confirm)
                                        .cloned()
                                })
                            })
                            .flatten();
                        if let Ok((ax, _)) = dump {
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
                            if let Some(risk) = step_risk {
                                return Err(risk.approval_required(&act_name));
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
                let count = if single_press_only {
                    1
                } else {
                    req.count.unwrap_or(1)
                };
                self.backend
                    .press_key(
                        &stroke,
                        serial_opt,
                        count,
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
                if req.approval_receipt.is_some()
                    && data.get("ok").and_then(Value::as_bool) != Some(false)
                {
                    self.approval_broker
                        .clear_screen_instability(&expected_action_digest);
                }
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

    async fn press_display_geometry(
        &self,
        serial: Option<&str>,
        display_id: Option<u32>,
    ) -> CoreResult<ScreenGeometry> {
        let geometry = self.backend.get_verified_geometry(serial, display_id).await;
        if geometry.is_err() && display_id.is_some_and(|display| display != 0) {
            // Retry on the same display, never with primary or last-observed dimensions.
            return self.backend.get_verified_geometry(serial, display_id).await;
        }
        geometry
    }

    fn describe_screen_change(
        &self,
        approved_digest: &str,
        screen: &[String],
        picture_changed: bool,
    ) -> (String, Vec<String>, Vec<String>) {
        use crate::approval::{drop_comparison_tag, screen_change};
        let now = self.approval_broker.comparison_screen(screen);
        let (went, came) = self
            .approval_broker
            .comparison_screen_for(approved_digest)
            .map_or_else(
                || (Vec::new(), now.clone()),
                |approved| screen_change(&approved, &now),
            );
        let hidden: Vec<_> = came
            .iter()
            .filter_map(|new| {
                let visible = drop_comparison_tag(new);
                went.iter()
                    .any(|old| old != new && drop_comparison_tag(old) == visible)
                    .then_some(visible.to_owned())
            })
            .collect();
        let strip_tags = |rows: Vec<String>| {
            rows.into_iter()
                .map(|line| drop_comparison_tag(&line).to_owned())
                .collect::<Vec<_>>()
        };
        let went = strip_tags(went);
        let came = strip_tags(came);
        let changed = if went.is_empty() && came.is_empty() {
            "the order of the screen, or a number that is not shown".to_string()
        } else if hidden.is_empty() {
            format!(
                "went: {}; came: {}",
                screen_lines(&went),
                screen_lines(&came)
            )
        } else {
            format!(
                "a hidden number changed in: {}; went: {}; came: {}",
                screen_lines(&hidden),
                screen_lines(&went),
                screen_lines(&came)
            )
        };
        let changed = if picture_changed {
            if went.is_empty() && came.is_empty() {
                "the picture changed or could not be checked".to_string()
            } else {
                format!("the picture changed or could not be checked; {changed}")
            }
        } else {
            changed
        };
        (changed, went, came)
    }

    /// What a press would land on, read now. When that fails the nodes of the last observation stand
    /// in: they can still name a risk, but `unreadable` says that they cannot rule one out.
    pub(super) async fn read_press_screen(
        &self,
        serial: Option<&str>,
        display_id: Option<u32>,
        include_empty: bool,
    ) -> PressScreen {
        let dump = self
            .backend
            .dump_ax_tree(
                serial,
                false,
                include_empty,
                display_id,
                Some(Duration::from_secs(5)),
            )
            .await;
        let unreadable = match dump {
            Ok((ax, _)) => {
                let content = match screen_content(&ax.nodes) {
                    ScreenContent::App => Ok(false),
                    ScreenContent::Blank => Ok(true),
                    ScreenContent::SystemUi { top, bottom } => {
                        // Only known geometry can separate the bars from full-screen System UI.
                        self.press_display_geometry(serial, display_id).await.map(|g| {
                            let height = g.height as i32;
                            bottom <= height / 10 || top >= height - height / 10
                        })
                    }
                };
                let reason = cut_short(&ax).or_else(|| match content {
                    Ok(true) => Some("the app exposes no text or controls".to_string()),
                    Ok(false) => None,
                    Err(err) => Some(err.to_string()),
                });
                if !ax.nodes.is_empty() {
                    return PressScreen {
                        nodes: ax.nodes,
                        ime_bounds: ax.ime_bounds,
                        unreadable: reason,
                    };
                }
                reason
            }
            Err(err) => Some(read_failure(&err)),
        };
        let guard = self.last_obs.lock().unwrap_or_else(|e| e.into_inner());
        let cached = guard.as_ref().filter(|_| display_id.is_none());
        PressScreen {
            nodes: cached.map(|o| o.ax_nodes.clone()).unwrap_or_default(),
            ime_bounds: cached.and_then(|o| o.ime_bounds),
            unreadable,
        }
    }

    async fn press_picture(
        &self,
        serial: Option<&str>,
        display_id: Option<u32>,
        layout: Option<PictureLayout<'_>>,
    ) -> Option<PictureFrame> {
        let layout = layout?;
        let capture = self.backend.capture_approval_screen(serial, display_id).await.ok()?;
        if capture.capture_blocked || capture.flag_secure || capture.geometry != layout.geometry {
            return None;
        }
        PictureFrame::read(&capture.png_bytes, &layout, &self.approval_broker)
    }

    async fn sample_press_picture(
        &self,
        serial: Option<&str>,
        display_id: Option<u32>,
        layout: Option<PictureLayout<'_>>,
        first: Option<PictureFrame>,
        compare_slow: bool,
        changing: impl Fn() -> CoreError,
    ) -> CoreResult<(ApprovalPicture, String)> {
        let unavailable = || (ApprovalPicture::Unavailable, ". The picture could not be checked.".to_string());
        if layout.is_none() {
            return Ok(unavailable());
        }
        if !self.is_mock() {
            tokio::time::sleep(Duration::from_millis(120)).await;
        }
        let second = self.press_picture(serial, display_id, layout).await;
        let (first, second) = match (first, second) {
            (None, None) => return Ok(unavailable()),
            (Some(a), Some(b)) => (a, b),
            // Do not approve a transient failure as though the picture were always unavailable.
            _ => return Err(changing()),
        };
        let mut moving = first.moving_between(&second).ok_or_else(&changing)?;
        if moving.is_empty() && compare_slow {
            // A window spanning a three-second dwell, without sampling only at its endpoints.
            for _ in 0..2 {
                if !self.is_mock() {
                    tokio::time::sleep(Duration::from_millis(1500)).await;
                }
                let late = self.press_picture(serial, display_id, layout).await.ok_or_else(&changing)?;
                moving = first.moving_between(&late).ok_or_else(&changing)?;
                if !moving.is_empty() {
                    break;
                }
            }
        }
        let notice = if moving.is_empty() {
            String::new()
        } else {
            // Do not explain a transition as motion if the underlying accessibility screen
            // changed too. Only moving tiles, never their position or digest, reach the card.
            let layout = layout.expect("picture requires geometry");
            let reread = self.read_press_screen(serial, display_id, false).await;
            let screen = |nodes, ime| shown_for_press(nodes, None, None, None, &[], ime, Some(layout.geometry), display_id);
            if reread.unreadable.is_some() && !layout.unreadable
                || screen(layout.nodes, layout.ime) != screen(&reread.nodes, reread.ime_bounds)
            {
                return Err(changing());
            }
            format!(". The moving picture at the {} was not checked.", first.regions(&moving))
        };
        let picture = second.bind(&moving, &self.approval_broker).ok_or_else(changing)?;
        Ok((picture, notice))
    }

    /// Where a swipe, drag or scroll goes.
    async fn gesture_path(
        &self,
        act_name: &str,
        req: &AndroidAction,
        serial: Option<&str>,
        geom: ScreenGeometry,
    ) -> CoreResult<GesturePath> {
        let scrolls = act_name == "scroll";
        let (x1, y1, x2, y2) = if let (false, Some(a), Some(b), Some(c), Some(d)) =
            (scrolls, req.x, req.y, req.x2, req.y2)
        {
            let space = CoordinateSpace::parse(req.coord_space.as_deref().unwrap_or("pixel"))?;
            let ((x1, y1), _) = resolve_rotated_point(a, b, space, geom)?;
            let ((x2, y2), _) = resolve_rotated_point(c, d, space, geom)?;
            (x1, y1, x2, y2)
        } else {
            let direction = match req.direction.as_deref() {
                Some(direction) => direction,
                None if scrolls => "down",
                None => {
                    return Err(CoreError::coded(
                        "INVALID_PARAMS",
                        "swipe/drag requires direction or (x, y, x2, y2).",
                    ));
                }
            };
            match self
                .resolve_scroll_container_bounds(req, serial, geom)
                .await?
            {
                Some(bounds) => scoped_container_swipe_coords(direction, bounds, scrolls)?,
                None if scrolls => scroll_swipe_coords(direction, geom)?,
                None => directional_swipe_coords(direction, geom)?,
            }
        };
        Ok(GesturePath::new((x1, y1), (x2, y2), geom))
    }

    /// Refuse a tap on the home screen icon of a blocked app, by what is named there and by what
    /// `nodes` show at each of `points`, so that a caller's label cannot hide it.
    fn launcher_tap_blocked(
        &self,
        req: &AndroidAction,
        foreground: &[String],
        nodes: &[AxNode],
        target_idx: Option<usize>,
        label: Option<&str>,
        points: impl Iterator<Item = (i32, i32)>,
    ) -> CoreResult<()> {
        let guard = BlockedAppTapGuard::from_policy(&self.policy);
        let foreground = foreground.first().map(String::as_str);
        let node_package = target_idx
            .and_then(|i| nodes.get(i))
            .map(|n| n.package.as_str())
            .filter(|p| !p.is_empty());
        guard.check_launcher_tap_blocked(
            foreground,
            label,
            req.package.as_deref().or(node_package),
        )?;
        for (x, y) in points {
            let (_, label, package) = resolve_node_at_point(nodes, x, y);
            guard.check_launcher_tap_blocked(
                foreground,
                label.as_deref(),
                req.package.as_deref().or(package.as_deref()),
            )?;
        }
        Ok(())
    }

    /// What the guards against pressing twice count for a press with `risk`.
    #[allow(clippy::too_many_arguments)]
    async fn press_target(
        &self,
        req: &AndroidAction,
        act_name: &str,
        risk: Option<&TapRisk>,
        grouped: bool,
        control: Option<AxBounds>,
        point: Option<(i32, i32)>,
        nodes: &[AxNode],
    ) -> PressTarget {
        match risk {
            None => PressTarget::Plain,
            // Filling a field again presses nothing.
            Some(risk) if risk.is_control() && act_name == "fill" && !req.submit => {
                PressTarget::Plain
            }
            Some(risk) if risk.payment && grouped => {
                let display = req.display_id.unwrap_or(0);
                match (control, point) {
                    (None, Some(point)) => {
                        match self.press_display_geometry(self.eff_serial(req.serial.as_deref()), req.display_id).await {
                            Ok(screen) => PressTarget::payment_at(nodes, point, screen, display),
                            Err(_) => PressTarget::Risky,
                        }
                    }
                    (Some(control), _) => PressTarget::Payment(display, control),
                    (None, None) => PressTarget::Risky,
                }
            }
            Some(_) => PressTarget::Risky,
        }
    }

    /// Risk of actions that press a control without naming it: a swipe or scroll that stays on one
    /// button or slides a control, and ENTER / SPACE / D-pad center on the focused control.
    async fn indirect_press(
        &self,
        act_name: &str,
        req: &AndroidAction,
        path: Option<&GesturePath>,
        serial: Option<&str>,
    ) -> IndirectPress {
        let presses = path.is_some() || presses_focused_control(act_name, req);
        if !presses {
            return IndirectPress::default();
        }
        // The knob and the track of a slider are often nodes without any text.
        let screen = self
            .read_press_screen(serial, req.display_id, path.is_some())
            .await;
        let nodes = &screen.nodes;
        let unreadable = screen.unreadable.clone();
        let sensitive_screen = unreadable.is_some() || is_sensitive_screen(nodes);
        let risk = match path {
            None => inspect_untargeted_press_risk(nodes, true).or_else(|| {
                unreadable
                    .or_else(|| {
                        may_press_silent_web_page(nodes, true).then(|| SILENT_WEB_PAGE.to_string())
                    })
                    .map(TapRisk::screen_unreadable)
            }),
            Some(path) => path.risk(nodes, unreadable),
        };
        let control = match path {
            Some(path) => pressed_control(nodes, path.from, path.geom),
            None => focused_control(nodes),
        };
        let stays_on_control = path.is_some_and(|path| {
            control.is_some_and(|control| point_in_ax_bounds(path.to.0, path.to.1, control))
        });
        IndirectPress {
            risk,
            sensitive_screen,
            stays_on_control,
            control,
            screen: Some(screen),
        }
    }

    /// A secret goes only into a password field that holds input focus after the tap, in a
    /// package bound to its alias: the tap can miss the field or bring another app forward.
    /// The field is recorded for masking before anything is typed into it.
    async fn require_secret_field(
        &self,
        binding: &SecretAccessScope,
        secret: &str,
        serial_opt: Option<&str>,
        display_id: Option<u32>,
    ) -> CoreResult<()> {
        let (mut ax, _) = self
            .backend
            .dump_ax_tree(
                serial_opt,
                false,
                true,
                display_id,
                Some(Duration::from_secs(5)),
            )
            .await?;
        let focused: Vec<&AxNode> = ax
            .nodes
            .iter()
            .filter(|n| n.focused && (n.password || n.role == "input"))
            .collect();
        if !focused.is_empty()
            && focused.iter().all(|n| {
                // A field only masked as a password one is not one.
                n.password
                    && n.state_desc != MASKED_STATE
                    && binding.is_explicitly_allowlisted(&n.package)
            })
        {
            let targets: Vec<(String, String)> = focused
                .iter()
                .map(|n| (n.package.clone(), n.resource_id.clone()))
                .collect();
            let (pin, before) = short_secret_shape(secret, &mut ax.nodes);
            return self.record_secret_fields(targets.into_iter().map(|(package, resource_id)| {
                SecretField {
                    package,
                    resource_id,
                    pin,
                    before: before.clone(),
                    at: crate::service::unix_secs(),
                }
            }));
        }
        self.policy.record_policy_refusal();
        Err(CoreError::policy(
            "SECRET_FIELD_REQUIRED",
            "Refusing secret injection: the focused field is not a password field of a package bound to this alias. Hand other fields, such as a one-time code box, to the human.",
        ))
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
        let mut dispatch = None;
        let res = self
            .fill_secret_inner(&req, &mut package, &mut dispatch)
            .await;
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
        self.taint.end_dispatch(dispatch);
        res
    }

    async fn fill_secret_inner(
        &self,
        req: &FillSecretRequest,
        package_out: &mut Option<String>,
        dispatch: &mut Option<Dispatch>,
    ) -> CoreResult<Value> {
        self.identify_device(req.serial.as_deref()).await;
        *dispatch = self
            .preflight_mutation_for_serial(
                req.serial.as_deref(),
                req.control_epoch,
                req.session_key.as_deref(),
            )
            .await?;
        if let Some(dispatch) = dispatch {
            let field = format!("the field of secret {}", quoted(req.alias.trim()));
            dispatch.describe("fill_secret", &field);
        }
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
        // The request scope above can only narrow what the host has bound to this alias.
        let binding = SecretAccessScope {
            allowed_packages: self.secret_provider.allowed_packages(&alias),
            allow_any_non_sensitive: false,
        };
        if !binding.is_explicitly_allowlisted(&fg_pkg) {
            self.policy.record_policy_refusal();
            let setting = alias_packages_env_name(&alias);
            return Err(CoreError::policy_with_details(
                "SECRET_SCOPE_DENIED",
                format!(
                    "Secret alias '{alias}' is not bound to package '{fg_pkg}'. On the host running agent-android set {setting}=com.example.app (comma-separated names of the apps this secret belongs to), then restart it. With a daemon set it for the daemon; an MCP client passes it in the server's `env` block."
                ),
                json!({ "foreground_package": fg_pkg, "setting": setting }),
            ));
        }
        let provider_name = req
            .provider
            .as_deref()
            .map(str::trim)
            .filter(|n| !n.is_empty())
            .map_or_else(|| self.secret_provider.name().to_string(), str::to_string);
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
            secret_alias: Some(alias.clone()),
            confirm_risky: req.confirm_risky,
            approval_receipt: req.approval_receipt.clone(),
            ..Default::default()
        };
        let outcome = self.act_inner(&fill, Some(&binding), None).await;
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
                    "package": fg_pkg,
                }))
            }
            Err(err) => Err(scrub_secret_from_error(err, secret.expose())),
        }
    }

    /// Execute a batch of actions/sleeps/observes, expanding `{{arg}}` templates and
    /// **immediately halting on `Outcome::Unknown`** or a step that a safety check refuses, even
    /// if `stop_on_error == false`.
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
        press_gate::one_request(self.batch_steps(
            steps,
            args,
            stop_on_error,
            observe_after,
            som,
            serial,
            session_key,
            control_epoch,
            restrict_output_to_runtime,
        ))
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn batch_steps(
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
        let mut presses = PressGroup::default();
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
                        if stop_on_error || err.is_policy() {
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
            match self.act_in_group(&act, Some(&mut presses)).await {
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
                    // The steps after a refused one were planned on its having gone through:
                    // without this digit the amount is wrong, and the next step submits it.
                    if stop_on_error || err.is_policy() {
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

    /// Dismiss the soft keyboard on the display the gesture is on, so the screen behind it is what
    /// gets judged. A gesture that names no display is on the main one. Tries `KEYCODE_ESCAPE`
    /// (111) first with a 100ms check before falling back to `KEYCODE_BACK`, both on that display.
    pub(super) async fn dismiss_keyboard_if_shown(
        &self,
        serial: Option<&str>,
        display_id: Option<u32>,
    ) -> bool {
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
            .press_key(&esc, serial, 1, 0.03, display_id)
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
            .press_button("back", serial, 0.04, display_id)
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

/// The request as an approval binds to it. A secret is named by its alias, never by its text,
/// because the arguments are kept on the approval card.
fn approval_args(req: &AndroidAction) -> Value {
    let mut args = req.clone();
    args.approval_token = None;
    args.approval_receipt = None;
    if args.secret_alias.is_some() {
        args.text = None;
    }
    serde_json::to_value(&args).unwrap_or(Value::Null)
}

/// See [`AndroidClient::indirect_press`].
#[derive(Default)]
struct IndirectPress {
    risk: Option<TapRisk>,
    sensitive_screen: bool,
    /// The gesture begins and ends on one button.
    stays_on_control: bool,
    /// The button the gesture begins on, or the one that holds the focus.
    control: Option<AxBounds>,
    /// What was read to judge it, so that it is read once.
    screen: Option<PressScreen>,
}

/// See [`AndroidClient::read_press_screen`].
pub(super) struct PressScreen {
    pub(super) nodes: Vec<AxNode>,
    pub(super) ime_bounds: Option<AxBounds>,
    /// Why the nodes may not show what a press would land on.
    pub(super) unreadable: Option<String>,
}

pub(super) const SILENT_WEB_PAGE: &str = "the web page there exposes no content";

fn unreadable_picture_refusal() -> CoreError {
    CoreError::policy(
        "SCREEN_UNREADABLE",
        "This screen cannot be read or pictured here, so the person must do it on the phone.",
    )
}

fn unreadable_context(fg: Option<&agent_android_protocol::ForegroundState>, nodes: &[AxNode]) -> String {
    let package = fg.and_then(|f| f.focused_package.as_deref().or(f.primary_package.as_deref()))
        .or_else(|| nodes.iter().find(|n| !n.package.trim().is_empty() && n.package != "com.android.systemui").map(|n| n.package.as_str()))
        .unwrap_or_default();
    let activity = fg.and_then(|f| f.primary_activity.as_deref().or(f.focused_window.as_deref())).unwrap_or_default();
    format!("\u{1f}\u{1f}0\u{1f}{package}\u{1f}unreadable package={package} activity={activity}")
}

fn read_failure(err: &CoreError) -> String {
    format!("{}: {err}", err.code())
}

fn cut_short(dump: &AxDumpResult) -> Option<String> {
    dump.truncated
        .then(|| "the list of controls was cut short".to_string())
}

/// Resolved end points of a swipe, drag or scroll.
pub(super) struct GesturePath {
    from: (i32, i32),
    to: (i32, i32),
    geom: ScreenGeometry,
}

impl GesturePath {
    pub(super) fn new(from: (i32, i32), to: (i32, i32), geom: ScreenGeometry) -> Self {
        Self { from, to, geom }
    }

    /// Flat enough to stay on one button, or more across than up or down. The rest scrolls a page.
    fn is_sideways(&self) -> bool {
        let dx = i64::from(self.from.0).abs_diff(i64::from(self.to.0));
        let dy = i64::from(self.from.1).abs_diff(i64::from(self.to.1));
        dy <= u64::from(self.geom.height) / 10 || dx >= dy
    }

    pub(super) fn risk(&self, nodes: &[AxNode], unreadable: Option<String>) -> Option<TapRisk> {
        let sideways = self.is_sideways();
        inspect_slide_risk(nodes, self.from, self.to, sideways).or_else(|| {
            unreadable
                .or_else(|| {
                    is_on_silent_web_page(nodes, self.from.0, self.from.1)
                        .then(|| SILENT_WEB_PAGE.to_string())
                })
                .filter(|_| sideways)
                .map(TapRisk::screen_unreadable)
        })
    }
}

fn resolved_gesture(gesture: Option<CoreResult<GesturePath>>) -> CoreResult<GesturePath> {
    gesture.unwrap_or_else(|| {
        Err(CoreError::coded(
            "INVALID_PARAMS",
            "The gesture has no path.",
        ))
    })
}

/// Risk of the slides in a touch plan, finger by finger.
fn touch_plan_slide_risk(
    plan: &agent_android_protocol::TouchPlan,
    nodes: &[AxNode],
) -> Option<TapRisk> {
    let mut started: Vec<(u8, (i32, i32))> = Vec::new();
    plan.steps.iter().find_map(|step| {
        let point = (step.x, step.y);
        match started
            .iter()
            .find(|(finger, _)| *finger == step.pointer_id)
        {
            Some(&(_, from)) if from != point => {
                let sideways = from.0.abs_diff(point.0) >= from.1.abs_diff(point.1);
                inspect_slide_risk(nodes, from, point, sideways)
            }
            Some(_) => None,
            None => {
                started.push((step.pointer_id, point));
                None
            }
        }
    })
}

/// The riskiest place a touch plan goes down on, the same whichever read sees it, and the apps
/// there.
fn points_risk(nodes: &[AxNode], points: &[(i32, i32)]) -> (Option<TapRisk>, Vec<String>) {
    let mut best_risk: Option<TapRisk> = None;
    let mut best_prio = 0u8;
    let mut payment = false;
    let mut all_pkgs: Vec<String> = Vec::new();
    for &(px, py) in points {
        let (found, pkgs) = inspect_tap_risk_with_packages(nodes, px, py, None);
        for p in pkgs {
            if !all_pkgs.iter().any(|x| x.eq_ignore_ascii_case(&p)) {
                all_pkgs.push(p);
            }
        }
        if let Some(tr) = found {
            payment |= tr.payment;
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
    if let Some(risk) = &mut best_risk {
        risk.payment = payment;
    }
    (best_risk, all_pkgs)
}

fn pinch_center_of(req: &AndroidAction, geom: ScreenGeometry) -> CoreResult<(i32, i32)> {
    if let (Some(rx), Some(ry)) = (req.x, req.y) {
        let space = CoordinateSpace::parse(req.coord_space.as_deref().unwrap_or("pixel"))?;
        Ok(resolve_rotated_point(rx, ry, space, geom)?.0)
    } else {
        Ok(((geom.width / 2) as i32, (geom.height / 2) as i32))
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

/// Package that `launch_app` would start: the one of `component` when that is given, because it is
/// what `am start -n` runs. `None` for a bare link.
fn launch_target(req: &AndroidAction) -> CoreResult<Option<String>> {
    let package = req
        .package
        .as_deref()
        .map(str::trim)
        .filter(|p| !p.is_empty());
    // The backend starts friendly names ("설정") under the same package.
    let package = package.map(|p| {
        if p.contains('.') {
            p
        } else {
            resolve_app_alias(p).unwrap_or(p)
        }
    });
    let Some(component) = req.component.as_deref() else {
        return Ok(package.map(str::to_string));
    };
    let Some((started, _)) = component
        .split_once('/')
        .filter(|_| component.trim() == component && is_valid_android_component(component))
    else {
        return Err(CoreError::coded(
            "INVALID_PARAMS",
            format!("launch_app needs `component` as 'package/.Activity', got '{component}'."),
        ));
    };
    if let Some(package) = package.filter(|p| *p != started) {
        return Err(CoreError::coded(
            "INVALID_PARAMS",
            format!(
                "launch_app was not sent: `component` would start '{started}', but `package` names '{package}'."
            ),
        ));
    }
    Ok(Some(started.to_string()))
}

/// Scrub `req.text` (zeroizing its buffer) and secret fields BEFORE `serde_json::to_value` so
/// raw typed text / secret payloads never enter an unzeroized `serde_json::Value`.
fn sanitized_audit_params(req: &AndroidAction) -> Value {
    let mut clean = req.clone();
    // Not even the length of typed text is recorded.
    let typed = clean.text.take().map(|raw| drop(ZeroizingSecret::new(raw)));
    clean.approval_token = None;
    clean.approval_receipt = None;
    clean.session_key = None;
    let mut val = serde_json::to_value(&clean).unwrap_or(Value::Null);
    if let (Some(()), Some(obj)) = (typed, val.as_object_mut()) {
        obj.insert("text".into(), Value::String("<REDACTED>".into()));
    }
    val
}

fn gone_ref(raw_ref: &str, stale: Stale) -> CoreError {
    CoreError::with_details(
        "STALE_REF",
        format!("Element ref '{raw_ref}' was not pressed: {}.", stale.what),
        Some(
            "Call `observe` again for a new ref. Where that text keeps changing, name the target with --selector, --label or a point (x, y): those are matched on the screen as it is when pressed."
                .into(),
        ),
        json!({ "stale_cause": stale.cause, "ref": raw_ref }),
    )
}

/// The refusal to press where a target was when the screen cannot be read again. No approval
/// makes it pressable.
fn unread_target(target: &str, err: &CoreError, act_name: &str, confirmed: bool) -> CoreError {
    if !confirmed {
        return TapRisk::screen_unreadable(read_failure(err)).approval_required(act_name);
    }
    CoreError::with_details(
        "STALE_REF",
        format!(
            "'{target}' was not pressed: the screen could not be read again ({}).",
            read_failure(err)
        ),
        Some("Call `observe` again before retrying.".into()),
        json!({ "stale_cause": "screen_unread", "ref": target }),
    )
}

/// Re-verify a cached `@eN` reference against fresh live AX nodes, failing closed with `STALE_REF`
/// both when the element disappears and when it moves by more than 120px.
fn resolve_live_ref_match(
    raw_ref: &str,
    el: &agent_android_vision::UiElement,
    seen_nodes: &[AxNode],
    // `live_nodes` as the observation would have shown them.
    now_nodes: &[AxNode],
    live_nodes: &[AxNode],
) -> CoreResult<((i32, i32), usize)> {
    let live_idx = find_matching_live_node(el, seen_nodes, now_nodes)
        .map_err(|stale| gone_ref(raw_ref, stale))?;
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

/// Whether one call would press a sensitive control more than once (double tap, repeated key,
/// or a touch plan with more than one press).
fn presses_sensitive_control_more_than_once(act_name: &str, req: &AndroidAction) -> bool {
    match act_name {
        "double_tap" => true,
        "press_key" | "uhid_key" => {
            req.count.unwrap_or(1) > 1 && presses_focused_control(act_name, req)
        }
        "multi_touch" => req.touch_plan.as_ref().is_some_and(|plan| {
            plan.steps
                .iter()
                .filter(|step| matches!(step.action, agent_android_protocol::TouchAction::Down))
                .count()
                > 1
        }),
        _ => false,
    }
}

fn action_kind_from_android_action(
    act_name: &str,
    req: &AndroidAction,
    resolved_xy: Option<(i32, i32)>,
) -> android_execution_kernel::replay::ActionKind {
    use android_execution_kernel::replay::ActionKind;
    match act_name {
        "tap" | "double_tap" | "long_press" => {
            if let Some((x, y)) = resolved_xy {
                ActionKind::Tap { x, y }
            } else if let Some(ref r) = req.element_ref {
                ActionKind::TapNode {
                    node_id: r.clone(),
                    label: None,
                }
            } else if req.selector.is_some() {
                ActionKind::TapNode {
                    node_id: "selector".to_string(),
                    label: None,
                }
            } else {
                ActionKind::Tap { x: -1, y: -1 }
            }
        }
        "swipe" | "drag" | "pinch" | "set_slider" => {
            let x1 = req.x.unwrap_or(0.0).round() as i32;
            let y1 = req.y.unwrap_or(0.0).round() as i32;
            let x2 = req.x2.unwrap_or(f64::from(x1)).round() as i32;
            let y2 = req.y2.unwrap_or(f64::from(y1)).round() as i32;
            let duration_ms = (req.duration.unwrap_or(0.25) * 1000.0).round().max(0.0) as u32;
            ActionKind::Swipe {
                from: (x1, y1),
                to: (x2, y2),
                duration_ms,
            }
        }
        "scroll" => {
            // `scroll` is driven by `direction`; it carries no dx/dy of its own.
            let (dx, dy) = match req.direction.as_deref().unwrap_or("down") {
                "up" => (0, -1),
                "left" => (-1, 0),
                "right" => (1, 0),
                _ => (0, 1),
            };
            ActionKind::Scroll { dx, dy }
        }
        // `fill_secret` without ENTER only puts a value into a field, and what stops it there (the
        // field is not one it may type into) is no reason to count it: asking again is no repeat.
        "fill" if req.secret_alias.is_some() && !presses_focused_control(act_name, req) => {
            ActionKind::Command {
                name: "fill_secret".to_string(),
            }
        }
        "fill" | "type_text" => {
            // Empty text is a real action: it clears the field.
            let raw = req.text.as_deref().unwrap_or("");
            let text_meta = format!(
                "meta:{:016x}:len={}",
                super::fnv64_meta(raw.as_bytes()),
                raw.chars().count()
            );
            ActionKind::TextInput {
                field: req.element_ref.clone(),
                text: text_meta,
            }
        }
        "press_button" => {
            let btn = req
                .button
                .as_deref()
                .or(req.key.as_deref())
                .unwrap_or("")
                .trim()
                .to_ascii_lowercase();
            match resolve_button_keycode(&btn) {
                Ok(keycode) => key_action(keycode, format!("key:{keycode}")),
                Err(_) => ActionKind::KeyPress { key: btn },
            }
        }
        "press_key" | "uhid_key" => {
            let key = req
                .key
                .as_deref()
                .or(req.button.as_deref())
                .unwrap_or("")
                .trim();
            match resolve_key_spec(key) {
                Ok(stroke) => key_action(
                    stroke.keycode,
                    // Key aliases and casing press the same key; fingerprint only the effect.
                    format!("key:{}:meta:{}", stroke.keycode, stroke.metastate),
                ),
                Err(_) => ActionKind::KeyPress {
                    key: key.to_string(),
                },
            }
        }
        "uhid_mouse" => {
            let (dx, dy) = (req.dx.unwrap_or(0), req.dy.unwrap_or(0));
            let (wheel, pan) = (req.wheel.unwrap_or(0), req.pan.unwrap_or(0));
            let buttons = mouse_buttons(req);
            if buttons != 0 {
                ActionKind::KeyPress {
                    key: format!("mouse_button:{buttons}:{dx}:{dy}"),
                }
            } else if (wheel, pan) != (0, 0) {
                ActionKind::Scroll { dx: pan, dy: wheel }
            } else {
                ActionKind::Scroll { dx, dy }
            }
        }
        "multi_touch" => ActionKind::Tap { x: 0, y: 0 },
        "launch_app" => {
            match launch_target(req).ok().flatten() {
                Some(package) => ActionKind::OpenApp { package },
                // A link names no app; the URI policy has already judged it.
                None => ActionKind::Command {
                    name: act_name.to_string(),
                },
            }
        }
        "back" => ActionKind::Back,
        "home" => ActionKind::Home,
        "rotate" | "vdisplay" | "display_power" | "terminate_app" | "push_file" | "dnd"
        | "open_notifications" => ActionKind::Command {
            name: act_name.to_string(),
        },
        _ => ActionKind::KeyPress { key: String::new() },
    }
}

/// Hash of what makes this press, text, key or gesture differ in effect from another one.
/// Session bookkeeping, ignored arguments (hold/count on a tap) and how the target was addressed
/// are left out; `ActionKind` already carries the pressed control or key.
fn action_detail(act_name: &str, req: &AndroidAction, resolved_xy: Option<(i32, i32)>) -> u64 {
    let mut parts: Vec<String> = vec![act_name.to_string()];
    match act_name {
        "press_key" | "uhid_key" => {
            let count = req.count.unwrap_or(1);
            if count > 1 {
                parts.push(format!("x{count}"));
            }
        }
        "type_text" | "fill" => {
            if req.clear {
                parts.push("clear".into());
            }
            if req.submit {
                parts.push("submit".into());
            }
            if act_name == "fill" {
                parts.push(format!("{resolved_xy:?}"));
            }
        }
        "uhid_mouse" => {
            let buttons = mouse_buttons(req);
            if buttons != 0 {
                parts.push(format!("buttons:{buttons}"));
            }
        }
        "multi_touch" => {
            parts.push(serde_json::to_string(&req.touch_plan).unwrap_or_default());
        }
        "set_slider" => {
            if let Some(percent) = req.percent {
                parts.push(format!("percent:{percent}"));
            }
            if let Some(value) = req.value {
                parts.push(format!("value:{value}"));
            }
            parts.push(format!("{resolved_xy:?}"));
        }
        "swipe" | "drag" => {
            if let Some(duration) = req.duration {
                parts.push(format!("duration:{duration}"));
            }
            if let Some(steps) = req.steps {
                parts.push(format!("steps:{steps}"));
            }
        }
        "launch_app" => {
            parts.push(req.component.clone().unwrap_or_default());
            parts.push(req.uri.clone().unwrap_or_default());
            parts.push(req.kill_existing.to_string());
            parts.push(req.clear_task.to_string());
        }
        "terminate_app" | "push_file" => {
            parts.push(req.package.clone().unwrap_or_default());
            parts.push(req.local_path.clone().unwrap_or_default());
            parts.push(req.remote_path.clone().unwrap_or_default());
        }
        "rotate" | "vdisplay" | "display_power" | "dnd" => {
            parts.push(req.direction.clone().unwrap_or_default());
            parts.push(req.display_id.map(|d| d.to_string()).unwrap_or_default());
        }
        _ => {}
    }
    super::fnv64_meta(parts.join("|").as_bytes())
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
        let seen = AxNode {
            resource_id: "com.example:id/save".into(),
            package: "com.example".into(),
            role: el.role.clone(),
            label: el.label.clone(),
            bounds: AxBounds::new(el.bounds.x, el.bounds.y, el.bounds.width, el.bounds.height),
            ..Default::default()
        };
        let err = resolve_live_ref_match(
            "@e1",
            &el,
            &[seen],
            std::slice::from_ref(&other_node),
            std::slice::from_ref(&other_node),
        )
        .unwrap_err();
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
