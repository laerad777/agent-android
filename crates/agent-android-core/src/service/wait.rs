//! Composable waits, readiness / auth waits and task evaluation.

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use agent_android_protocol::LogcatFilter;
use agent_android_vision::UiElement;
use serde_json::{Value, json};

use super::*;
use crate::control_lock::WaitLockOptions;
use crate::error::{CoreError, CoreResult, Outcome};
use crate::eval::{
    EvalSnapshot, RequiredEvalProbes, TaskEvalSpec, collect_required_probes, content_query_key,
    evaluate_postcondition, evaluate_task, validate_postcondition_safety,
};
use crate::runtime_paths::ensure_private_dir;
use crate::selector::SelectorQuery;
use crate::sqlite_reader::query_sqlite_file;

fn validate_postcondition_selectors(cond: &Postcondition) -> CoreResult<()> {
    match cond {
        Postcondition::All { conditions } | Postcondition::Any { conditions } => {
            for c in conditions {
                validate_postcondition_selectors(c)?;
            }
            Ok(())
        }
        Postcondition::Not { condition } => validate_postcondition_selectors(condition),
        Postcondition::Selector { selector } => {
            SelectorQuery::parse_value(selector)?;
            Ok(())
        }
        _ => Ok(()),
    }
}

impl AndroidClient {
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn build_eval_snapshot(
        &self,
        serial: Option<String>,
        display_id: Option<u32>,
        since_id: Option<&str>,
        baseline_sha: Option<&str>,
        baseline_obs_id: Option<&str>,
        baseline_logcat_seq: u64,
        probes: &RequiredEvalProbes,
    ) -> CoreResult<EvalSnapshot> {
        let (snap, _errors) = self
            .build_eval_snapshot_with_errors(
                serial,
                display_id,
                since_id,
                baseline_sha,
                baseline_obs_id,
                baseline_logcat_seq,
                probes,
                None,
            )
            .await?;
        Ok(snap)
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) async fn build_eval_snapshot_with_errors(
        &self,
        serial: Option<String>,
        display_id: Option<u32>,
        since_id: Option<&str>,
        baseline_sha: Option<&str>,
        baseline_obs_id: Option<&str>,
        baseline_logcat_seq: u64,
        probes: &RequiredEvalProbes,
        pre_observed: Option<(Value, Vec<AxNode>)>,
    ) -> CoreResult<(EvalSnapshot, Vec<String>)> {
        let serial_ref = serial.as_deref();
        let mut probe_errors: Vec<String> = Vec::new();
        let (obs, ax_nodes, fg_res) = if let Some((obs, ax_nodes)) = pre_observed {
            let fg_res = self
                .backend
                .get_foreground_state(self.eff_serial(serial_ref))
                .await;
            (obs, ax_nodes, fg_res)
        } else {
            let eval_obs_opts = ObserveOptions {
                serial: serial.clone(),
                elements_mode: Some("auto".into()),
                display_id,
                ..Default::default()
            };
            let (obs_res, fg_res) = tokio::join!(
                self.observe(&eval_obs_opts),
                self.backend
                    .get_foreground_state(self.eff_serial(serial_ref)),
            );
            let (obs, _) = obs_res?;
            let ax_nodes = self
                .last_obs
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .as_ref()
                .map(|o| o.ax_nodes.clone())
                .unwrap_or_default();
            (obs, ax_nodes, fg_res)
        };
        let elems: Vec<UiElement> =
            serde_json::from_value(obs["elements"].clone()).unwrap_or_default();
        let toasts: Vec<String> = serde_json::from_value(obs["toasts"].clone()).unwrap_or_default();
        let cur_sha = obs["sha256"].as_str();
        let cur_obs_id = obs["observation_id"].as_str();
        let screen_changed = match since_id {
            Some(since) => {
                cur_obs_id != Some(since)
                    && (cur_sha != baseline_sha || baseline_obs_id != Some(since))
            }
            None => baseline_sha.is_some() && cur_sha != baseline_sha,
        };
        let mut fg_pkgs = obs["foreground_package"]
            .as_str()
            .map(|s| vec![s.to_string()])
            .unwrap_or_default();
        let mut foreground_activities: Vec<String> = Vec::new();
        match fg_res {
            Ok(fg) => {
                for p in fg.visible_packages {
                    if !fg_pkgs.iter().any(|e| e.eq_ignore_ascii_case(&p)) {
                        fg_pkgs.push(p);
                    }
                }
                if let Some(act) = fg.primary_activity {
                    foreground_activities.push(act);
                }
                if let Some(win) = fg.focused_window {
                    if !foreground_activities.contains(&win) {
                        foreground_activities.push(win);
                    }
                }
            }
            Err(e) => probe_errors.push(format!("foreground_state: {e}")),
        }
        let mut settings = BTreeMap::new();
        for (ns, key) in &probes.settings {
            match self
                .backend
                .get_setting(ns, key, self.eff_serial(serial_ref))
                .await
            {
                Ok(Some(val)) => {
                    settings.insert((ns.to_ascii_lowercase(), key.clone()), val);
                }
                Ok(None) => {}
                Err(e) => probe_errors.push(format!("setting({ns}/{key}): {e}")),
            }
        }
        let mut content_queries = BTreeMap::new();
        for (uri, proj, where_c) in &probes.content_queries {
            match self
                .backend
                .query_content_provider(uri, proj, where_c.as_deref(), self.eff_serial(serial_ref))
                .await
            {
                Ok(rows) => {
                    content_queries.insert(content_query_key(uri, proj, where_c.as_deref()), rows);
                }
                Err(e) => probe_errors.push(format!("content_query({uri}): {e}")),
            }
        }
        let mut device_files = BTreeMap::new();
        for (path, need_body) in &probes.device_files {
            match self
                .backend
                .inspect_device_file(path, *need_body, self.eff_serial(serial_ref))
                .await
            {
                Ok(probe) => {
                    device_files.insert(path.trim().to_string(), probe);
                }
                Err(e) => probe_errors.push(format!("device_file({path}): {e}")),
            }
        }
        let mut sqlite_results = BTreeMap::new();
        if !probes.sqlite_queries.is_empty() {
            let rt_dir = ensure_private_dir(&self.runtime_dir)?;
            for (db_path, sql) in &probes.sqlite_queries {
                let tmp_db = tempfile::Builder::new()
                    .prefix("eval_sqlite_")
                    .suffix(".db")
                    .tempfile_in(&rt_dir)?;
                match self
                    .backend
                    .pull_file(db_path, tmp_db.path(), self.eff_serial(serial_ref), true)
                    .await
                {
                    Ok(_) => {
                        let wal_local =
                            std::path::PathBuf::from(format!("{}-wal", tmp_db.path().display()));
                        let shm_local =
                            std::path::PathBuf::from(format!("{}-shm", tmp_db.path().display()));
                        let _ = self
                            .backend
                            .pull_file(
                                &format!("{db_path}-wal"),
                                &wal_local,
                                self.eff_serial(serial_ref),
                                true,
                            )
                            .await;
                        let _ = self
                            .backend
                            .pull_file(
                                &format!("{db_path}-shm"),
                                &shm_local,
                                self.eff_serial(serial_ref),
                                true,
                            )
                            .await;
                        match query_sqlite_file(tmp_db.path(), sql) {
                            Ok(res) => {
                                sqlite_results
                                    .insert((db_path.trim().to_string(), sql.clone()), res);
                            }
                            Err(e) => {
                                probe_errors.push(format!("sqlite_query({db_path}): {e}"));
                            }
                        }
                        let _ = std::fs::remove_file(&wal_local);
                        let _ = std::fs::remove_file(&shm_local);
                    }
                    Err(e) => {
                        probe_errors.push(format!("sqlite_pull({db_path}): {e}"));
                    }
                }
            }
        }
        let mut installed_packages = std::collections::BTreeSet::new();
        let mut has_installed_packages = false;
        if probes.need_installed_apps {
            match self
                .backend
                .list_apps(self.eff_serial(serial_ref), None, true)
                .await
            {
                Ok(apps) => {
                    for a in apps {
                        installed_packages.insert(a.package.to_ascii_lowercase());
                    }
                    has_installed_packages = true;
                }
                Err(e) => probe_errors.push(format!("list_apps: {e}")),
            }
        }
        let mut notifications = if probes.need_notifications {
            match self
                .backend
                .query_notifications(self.eff_serial(serial_ref))
                .await
            {
                Ok(notifs) => notifs,
                Err(e) => {
                    probe_errors.push(format!("notifications: {e}"));
                    Vec::new()
                }
            }
        } else {
            Vec::new()
        };
        // P0-CO-09: Pass `tail: true` + `baseline_logcat_seq` cursor so recent logcat lines are never blinded!
        let mut logcat_lines: Vec<String> = self
            .logcat
            .read(&LogcatFilter {
                after: baseline_logcat_seq,
                limit: 80,
                tail: true,
                ..Default::default()
            })
            .ok()
            .and_then(|v| {
                v.get("entries").and_then(Value::as_array).map(|arr| {
                    arr.iter()
                        .map(|e| {
                            let tag = e.get("tag").and_then(Value::as_str).unwrap_or("");
                            let msg = e.get("message").and_then(Value::as_str).unwrap_or("");
                            format!("{tag}: {msg}")
                        })
                        .collect()
                })
            })
            .unwrap_or_default();
        // An assertion that matches a secret would say what it is.
        self.backend.withhold_secrets(
            logcat_lines
                .iter_mut()
                .chain(
                    notifications
                        .iter_mut()
                        .flat_map(|n| [&mut n.title, &mut n.text]),
                )
                .collect(),
        )?;
        let mut visible_texts: Vec<String> = elems.into_iter().map(|e| e.label).collect();
        visible_texts.extend(toasts);
        Ok((
            EvalSnapshot {
                visible_texts,
                ax_nodes,
                foreground_packages: fg_pkgs,
                foreground_activities,
                settings,
                logcat_lines,
                screen_changed,
                policy_refusals: self.policy.policy_refusal_count(),
                content_queries,
                device_files,
                sqlite_results,
                installed_packages,
                has_installed_packages,
                notifications,
            },
            probe_errors,
        ))
    }

    /// Evaluate a deterministic [`TaskEvalSpec`] against live device state (fractional score in `[0.0, 1.0]`).
    pub async fn eval_task(&self, spec: &TaskEvalSpec, serial: Option<&str>) -> CoreResult<Value> {
        let mut probes = RequiredEvalProbes::default();
        for a in &spec.assertions {
            validate_postcondition_safety(&a.condition)?;
            validate_postcondition_selectors(&a.condition)?;
            collect_required_probes(&a.condition, &mut probes);
        }
        let (baseline_sha, baseline_obs_id) = {
            let guard = self.last_obs.lock().unwrap_or_else(|e| e.into_inner());
            (
                guard.as_ref().map(|o| o.sha256.clone()),
                guard.as_ref().map(|o| o.observation_id.clone()),
            )
        };
        let eff_ser = self.eff_serial(serial).map(ToString::to_string);
        let (snap, probe_errors) = self
            .build_eval_snapshot_with_errors(
                eff_ser,
                spec.display_id,
                None,
                baseline_sha.as_deref(),
                baseline_obs_id.as_deref(),
                0,
                &probes,
                None,
            )
            .await?;
        let report = evaluate_task(&spec.task_id, &spec.assertions, &snap);
        let mut out = serde_json::to_value(&report)?;
        if let Some(obj) = out.as_object_mut() {
            obj.insert("ok".into(), Value::Bool(true));
            obj.insert(
                "outcome".into(),
                Value::String(Outcome::Done.as_str().into()),
            );
            if !probe_errors.is_empty() {
                obj.insert("probe_errors".into(), json!(probe_errors));
            }
        }
        Ok(out)
    }

    /// Poll until text appears/disappears, selector matches, screen changes, or a composable
    /// `AND`/`OR`/`NOT` multi-signal `Postcondition` holds (`WAIT_TIMEOUT` -> exit 4).
    pub async fn wait(&self, opts: &WaitOptions) -> CoreResult<Value> {
        let timeout = Duration::from_secs_f64(opts.timeout.unwrap_or(15.0).clamp(0.1, 300.0));
        let interval = Duration::from_secs_f64(opts.interval.unwrap_or(0.4).clamp(0.05, 10.0));
        let start = Instant::now();

        // Fail fast on invalid selectors BEFORE entering the polling loop.
        let parsed_selector = match opts.selector.as_ref() {
            Some(sel) => Some(SelectorQuery::parse_value(sel)?),
            None => match opts.id.as_ref() {
                Some(id) => Some(SelectorQuery::parse_str(&format!("id={id}"))?),
                None => None,
            },
        };
        let mut probes = RequiredEvalProbes::default();
        if let Some(ref cond) = opts.condition {
            validate_postcondition_safety(cond)?;
            validate_postcondition_selectors(cond)?;
            collect_required_probes(cond, &mut probes);
        }

        let (mut baseline_sha, mut baseline_obs_id) = {
            let guard = self.last_obs.lock().unwrap_or_else(|e| e.into_inner());
            (
                guard.as_ref().map(|o| o.sha256.clone()),
                guard.as_ref().map(|o| o.observation_id.clone()),
            )
        };
        let baseline_logcat_seq = self
            .logcat
            .status()
            .get("latest_seq")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let since_id = opts.since_observation_id.as_deref();
        let need_elements = opts.condition.is_some()
            || opts.text.is_some()
            || opts.gone_text.is_some()
            || opts.package.is_some()
            || parsed_selector.is_some();

        let stable_dur = Duration::from_millis(opts.stable_ms.unwrap_or(0));
        let mut stable_since: Option<Instant> = None;
        let mut polls = 0u32;
        let mut last_ax_nodes: Vec<AxNode> = Vec::new();
        let mut last_visible_labels: Vec<String> = Vec::new();
        let mut last_probe_errors: Vec<String> = Vec::new();
        loop {
            polls += 1;
            let mut matched = true;

            // Single shared `observe()` per poll across condition + text/selector + screen_changed.
            let (obs, _) = self
                .observe(&ObserveOptions {
                    serial: opts.serial.clone(),
                    elements_mode: Some(if need_elements { "auto" } else { "none" }.into()),
                    display_id: opts.display_id,
                    ..Default::default()
                })
                .await?;
            let cur_sha = obs["sha256"].as_str().map(ToString::to_string);
            let cur_obs_id = obs["observation_id"].as_str().map(ToString::to_string);
            let ax_nodes = self
                .last_obs
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .as_ref()
                .map(|o| o.ax_nodes.clone())
                .unwrap_or_default();

            // Seed baseline SHA from poll 1 when no prior observation existed so
            // `screen_changed` / `Postcondition::ScreenChanged` waits for an actual change.
            let mut seeded_now = false;
            if baseline_sha.is_none() && since_id.is_none() {
                baseline_sha = cur_sha.clone();
                baseline_obs_id = cur_obs_id.clone();
                seeded_now = true;
            }

            let elems: Vec<UiElement> = if need_elements {
                serde_json::from_value(obs["elements"].clone()).unwrap_or_default()
            } else {
                Vec::new()
            };
            if need_elements {
                last_ax_nodes = ax_nodes.clone();
                last_visible_labels.clear();
                for e in &elems {
                    let lbl = e.label.trim();
                    if !lbl.is_empty() && !last_visible_labels.iter().any(|s| s == lbl) {
                        last_visible_labels.push(lbl.to_string());
                        if last_visible_labels.len() >= 15 {
                            break;
                        }
                    }
                }
            }

            if let Some(ref cond) = opts.condition {
                let (mut snap, probe_errors) = self
                    .build_eval_snapshot_with_errors(
                        opts.serial.clone(),
                        opts.display_id,
                        since_id,
                        baseline_sha.as_deref(),
                        baseline_obs_id.as_deref(),
                        baseline_logcat_seq,
                        &probes,
                        Some((obs.clone(), ax_nodes.clone())),
                    )
                    .await?;
                if seeded_now {
                    snap.screen_changed = false;
                }
                last_probe_errors = probe_errors;
                if !evaluate_postcondition(cond, &snap) {
                    matched = false;
                }
            }

            if matched
                && (opts.text.is_some()
                    || opts.gone_text.is_some()
                    || opts.package.is_some()
                    || parsed_selector.is_some())
            {
                let joined: String = elems
                    .iter()
                    .map(|e| e.label.as_str())
                    .collect::<Vec<_>>()
                    .join("\n")
                    .to_ascii_lowercase();

                if let Some(ref want) = opts.text {
                    if !joined.contains(&want.to_ascii_lowercase()) {
                        matched = false;
                    }
                }
                if let Some(ref gone) = opts.gone_text {
                    if joined.contains(&gone.to_ascii_lowercase()) {
                        matched = false;
                    }
                }
                if matched {
                    if let Some(ref query) = parsed_selector {
                        if query.find_matches(&ax_nodes).is_empty() {
                            matched = false;
                        }
                    }
                }
                if matched {
                    if let Some(ref want_pkg) = opts.package {
                        let fg = obs["foreground_package"].as_str().unwrap_or("");
                        let ok = fg == want_pkg
                            || fg
                                .strip_prefix(want_pkg.as_str())
                                .is_some_and(|r| r.starts_with('.'));
                        if !ok {
                            matched = false;
                        }
                    }
                }
            }

            if matched && opts.screen_changed.unwrap_or(false) {
                let unchanged = if seeded_now {
                    true
                } else {
                    match since_id {
                        Some(since) => {
                            cur_obs_id.as_deref() == Some(since)
                                || (baseline_sha.is_some() && cur_sha == baseline_sha)
                        }
                        None => baseline_sha.is_none() || cur_sha == baseline_sha,
                    }
                };
                if unchanged {
                    matched = false;
                }
            }

            if matched {
                if stable_dur.is_zero() {
                    return Ok(json!({
                        "ok": true,
                        "outcome": Outcome::Done.as_str(),
                        "matched": true,
                        "polls": polls,
                        "elapsed_s": (start.elapsed().as_secs_f64() * 1000.0).round() / 1000.0,
                        "stable_ms": 0,
                    }));
                }
                match stable_since {
                    None => stable_since = Some(Instant::now()),
                    Some(t0) if t0.elapsed() >= stable_dur => {
                        return Ok(json!({
                            "ok": true,
                            "outcome": Outcome::Done.as_str(),
                            "matched": true,
                            "polls": polls,
                            "elapsed_s": (start.elapsed().as_secs_f64() * 1000.0).round() / 1000.0,
                            "stable_ms": stable_dur.as_millis() as u64,
                        }));
                    }
                    _ => {}
                }
            } else {
                stable_since = None;
            }
            if start.elapsed() >= timeout {
                let mut details = serde_json::Map::new();
                details.insert("polls".into(), json!(polls));
                if !last_visible_labels.is_empty() {
                    details.insert("visible_labels".into(), json!(last_visible_labels));
                }
                if let Some(ref query) = parsed_selector {
                    details.insert("selector_explain".into(), query.explain(&last_ax_nodes));
                }
                if !last_probe_errors.is_empty() {
                    details.insert("probe_errors".into(), json!(last_probe_errors));
                }
                return Err(CoreError::with_details(
                    "WAIT_TIMEOUT",
                    format!(
                        "Timed out after {:.1}s waiting for condition.",
                        timeout.as_secs_f64()
                    ),
                    None,
                    Value::Object(details),
                ));
            }
            tokio::time::sleep(interval).await;
        }
    }

    /// Hand off Keyguard/BiometricPrompt/`FLAG_SECURE` screen to human owner and wait for completion.
    pub async fn wait_auth(&self, opts: &WaitAuthOptions) -> CoreResult<Value> {
        // Fail fast on invalid `expect_selector` BEFORE entering the polling loop.
        let parsed_expect_selector = match opts.expect_selector.as_ref() {
            Some(sel) => Some(SelectorQuery::parse_value(sel)?),
            None => None,
        };
        let timeout = Duration::from_secs_f64(opts.timeout.unwrap_or(120.0).clamp(0.5, 600.0));
        let interval = Duration::from_secs_f64(opts.interval.unwrap_or(0.6).clamp(0.1, 10.0));
        let settle = Duration::from_secs_f64(opts.settle.unwrap_or(1.0).clamp(0.1, 10.0));
        let start = Instant::now();
        let mut clear_since: Option<Instant> = None;

        loop {
            let st = self
                .backend
                .get_status(self.eff_serial(opts.serial.as_deref()))
                .await?;
            let mut blocked = if opts.until_unlocked {
                st.locked || st.biometric_prompt
            } else {
                st.locked || st.biometric_prompt || st.flag_secure
            };
            // P1-CO-15: optional post-unlock `expect_text` / `expect_selector` for in-app 2FA/PIN flows
            if !blocked && (opts.expect_text.is_some() || parsed_expect_selector.is_some()) {
                if let Ok((ax, _)) = self
                    .backend
                    .dump_ax_tree(
                        self.eff_serial(opts.serial.as_deref()),
                        false,
                        false,
                        None,
                        Some(Duration::from_secs(6)),
                    )
                    .await
                {
                    if let Some(ref want_text) = opts.expect_text {
                        let needle = want_text.trim().to_ascii_lowercase();
                        let found_text = !needle.is_empty()
                            && ax.nodes.iter().any(|n| {
                                n.label.to_ascii_lowercase().contains(&needle)
                                    || n.text.to_ascii_lowercase().contains(&needle)
                            });
                        if !found_text {
                            blocked = true;
                        }
                    }
                    if !blocked {
                        if let Some(ref query) = parsed_expect_selector {
                            if query.find_matches(&ax.nodes).is_empty() {
                                blocked = true;
                            }
                        }
                    }
                } else {
                    blocked = true;
                }
            }
            if !blocked {
                let cs = clear_since.get_or_insert_with(Instant::now);
                if cs.elapsed() >= settle {
                    return Ok(json!({
                        "ok": true,
                        "outcome": Outcome::Done.as_str(),
                        "authenticated": true,
                        "elapsed_s": (start.elapsed().as_secs_f64() * 1000.0).round() / 1000.0,
                        "foreground_package": st.foreground_package,
                    }));
                }
            } else {
                clear_since = None;
            }
            if start.elapsed() >= timeout {
                return Err(CoreError::coded(
                    "WAIT_TIMEOUT",
                    format!(
                        "Timed out after {:.1}s waiting for human authentication.",
                        timeout.as_secs_f64()
                    ),
                ));
            }
            tokio::time::sleep(interval).await;
        }
    }

    /// Zero-screenshot readiness wait: waits until control_lock is free, device unlocked,
    /// not paused, and foreground app is neither sensitive nor in `gone_packages`.
    pub async fn wait_ready(&self, opts: &WaitReadyOptions) -> CoreResult<Value> {
        if let Some(ep) = opts.control_epoch {
            let st = self
                .control_lock_op(
                    "status",
                    opts.session_key.as_deref(),
                    None,
                    None,
                    None,
                    false,
                )
                .await?;
            let active_epoch = st
                .control_lock
                .as_ref()
                .filter(|l| l.mine)
                .map(|l| l.epoch)
                .unwrap_or_else(|| st.control_epoch.unwrap_or(0));
            if st.control_lock.as_ref().is_none_or(|l| !l.mine) || active_epoch != ep {
                return Err(CoreError::policy(
                    "EPOCH_MISMATCH",
                    format!(
                        "Stale control_epoch {ep} does not match current control_lock epoch {active_epoch}."
                    ),
                ));
            }
        }
        let timeout_s = opts.timeout.unwrap_or(300.0).clamp(0.1, 3600.0);
        let interval = Duration::from_secs_f64(opts.interval.unwrap_or(0.5).clamp(0.05, 10.0));
        let start = Instant::now();

        let mut gone: Vec<String> = opts.gone_packages.clone();
        if let Some(ref g) = opts.gone_package {
            if !g.trim().is_empty() {
                gone.push(g.trim().to_string());
            }
        }

        loop {
            let elapsed = start.elapsed().as_secs_f64();
            let remaining = timeout_s - elapsed;

            // 1. Event-driven control_lock wait (zero screenshots!)
            if opts.wait_lock {
                let lock_st = self.effective_control_lock_status(opts.session_key.as_deref())?;
                if lock_st.as_ref().is_some_and(|l| !l.mine) {
                    let lr = self
                        .wait_control_lock(&WaitLockOptions {
                            session_key: opts.session_key.clone(),
                            owner: opts.owner.clone(),
                            reason: opts.reason.clone(),
                            ttl: opts.ttl,
                            auto_acquire: false,
                            timeout: Some(remaining.max(0.1)),
                            interval: Some(interval.as_secs_f64()),
                        })
                        .await?;
                    if lr.timed_out {
                        return Err(CoreError::coded(
                            "WAIT_TIMEOUT",
                            lr.message.unwrap_or_default(),
                        ));
                    }
                }
            }

            let mut waiting_for: Vec<String> = Vec::new();
            if opts.wait_unpaused && self.policy.is_paused() {
                waiting_for.push("paused".into());
            }

            // Read-only dumpsys status + binder readiness (ZERO screenshots taken!)
            let serial_arg = self.eff_serial(opts.serial.as_deref());
            let (st_res, binder_res) = tokio::join!(
                self.backend.get_status(serial_arg),
                self.backend.check_binder_ready(serial_arg),
            );
            let st = st_res?;
            if !binder_res.unwrap_or(true) {
                waiting_for.push("binder_boot".into());
            }
            if opts.wait_unlocked && (st.locked || st.biometric_prompt) {
                waiting_for.push("locked".into());
            }
            if opts.avoid_sensitive_apps
                && st
                    .visible_packages
                    .iter()
                    .any(|p| self.policy.is_sensitive_package(p))
            {
                waiting_for.push("sensitive_app".into());
            }
            if !gone.is_empty()
                && st
                    .visible_packages
                    .iter()
                    .any(|p| gone.iter().any(|g| p.eq_ignore_ascii_case(g)))
            {
                waiting_for.push("gone_package".into());
            }

            if waiting_for.is_empty() {
                let mut acquired_lock = None;
                if opts.auto_acquire {
                    let resp = self
                        .control_lock_op(
                            "acquire",
                            opts.session_key.as_deref(),
                            opts.owner.as_deref(),
                            opts.reason.as_deref(),
                            opts.ttl,
                            false,
                        )
                        .await?;
                    acquired_lock = resp.control_lock;
                }
                return Ok(json!({
                    "ok": true,
                    "outcome": Outcome::Done.as_str(),
                    "ready": true,
                    "waited_s": (start.elapsed().as_secs_f64() * 1000.0).round() / 1000.0,
                    "screenshots_taken": 0,
                    "foreground_package": st.foreground_package,
                    "locked": st.locked,
                    "paused": self.policy.is_paused(),
                    "acquired": opts.auto_acquire,
                    "control_lock": acquired_lock,
                }));
            }

            if start.elapsed().as_secs_f64() >= timeout_s {
                return Err(CoreError::with_details(
                    "WAIT_TIMEOUT",
                    format!(
                        "Timed out after {timeout_s:.1}s waiting for Android device readiness ({}).",
                        waiting_for.join(", ")
                    ),
                    None,
                    json!({ "waiting_for": waiting_for, "foreground_package": st.foreground_package }),
                ));
            }
            tokio::time::sleep(interval).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn wait_seeds_baseline_sha_validates_selectors_upfront_and_includes_explain_on_timeout() {
        let tmp = tempfile::tempdir().unwrap();
        let client = AndroidClient::mock(true, false, false, None, Some(tmp.path()));

        // 1. With no prior `last_obs`, `wait(screen_changed=true)` must seed baseline from poll 1
        //    and time out on an unchanged mock screen (NOT return matched=true on poll 1!).
        let err = client
            .wait(&WaitOptions {
                screen_changed: Some(true),
                timeout: Some(0.12),
                interval: Some(0.05),
                ..Default::default()
            })
            .await
            .unwrap_err();
        assert_eq!(err.code(), "WAIT_TIMEOUT");

        // 2. Invalid selector in `wait()` fails immediately with INVALID_SELECTOR (not WAIT_TIMEOUT)
        let started = Instant::now();
        let bad_wait = client
            .wait(&WaitOptions {
                selector: Some(json!("unknown_attr=foo")),
                timeout: Some(10.0),
                interval: Some(0.5),
                ..Default::default()
            })
            .await
            .unwrap_err();
        assert_eq!(bad_wait.code(), "INVALID_SELECTOR");
        assert!(started.elapsed() < Duration::from_secs(1));

        // 3. Invalid expect_selector in `wait_auth()` fails immediately with INVALID_SELECTOR
        let bad_auth = client
            .wait_auth(&WaitAuthOptions {
                expect_selector: Some(json!("label=/[unclosed/")),
                timeout: Some(10.0),
                interval: Some(0.5),
                settle: Some(0.1),
                ..Default::default()
            })
            .await
            .unwrap_err();
        assert_eq!(bad_auth.code(), "INVALID_SELECTOR");

        // 4. `WAIT_TIMEOUT` includes visible_labels and selector_explain details
        let timeout_err = client
            .wait(&WaitOptions {
                selector: Some(json!("label=\"Wi-Fi\" checked=false")),
                timeout: Some(0.12),
                interval: Some(0.05),
                ..Default::default()
            })
            .await
            .unwrap_err();
        assert_eq!(timeout_err.code(), "WAIT_TIMEOUT");
        let env = timeout_err.to_json_envelope();
        let details = &env["details"];
        assert!(!details["visible_labels"].as_array().unwrap().is_empty());
        assert!(details["selector_explain"].is_object());
    }

    #[tokio::test]
    async fn wait_ready_enforces_control_epoch_and_rejects_mismatch() {
        let tmp = tempfile::tempdir().unwrap();
        let client = AndroidClient::mock(true, false, false, None, Some(tmp.path()));
        let acq = client
            .control_lock_op(
                "acquire",
                Some("sess-ep"),
                Some("qa"),
                None,
                Some(60),
                false,
            )
            .await
            .unwrap();
        let cur_epoch = acq.control_epoch.unwrap();

        // Matching epoch succeeds
        let ok = client
            .wait_ready(&WaitReadyOptions {
                session_key: Some("sess-ep".into()),
                control_epoch: Some(cur_epoch),
                timeout: Some(1.0),
                interval: Some(0.05),
                ..Default::default()
            })
            .await
            .unwrap();
        assert_eq!(ok["ready"], true);

        // Stale epoch fails closed with EPOCH_MISMATCH (EXIT_POLICY = 3)
        let err = client
            .wait_ready(&WaitReadyOptions {
                session_key: Some("sess-ep".into()),
                control_epoch: Some(cur_epoch + 99),
                timeout: Some(1.0),
                interval: Some(0.05),
                ..Default::default()
            })
            .await
            .unwrap_err();
        assert_eq!(err.code(), "EPOCH_MISMATCH");
        assert_eq!(err.exit_code(), crate::error::EXIT_POLICY);
    }
}
