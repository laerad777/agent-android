//! `agent-android action-guard` CLI subcommand group.

use std::io::Read;

use agent_android_core::safety_wiring::{
    parse_action_event_json, parse_guard_config_json, parse_screen_context_json,
    run_action_guard_check,
};
use agent_android_core::{CoreError, CoreResult};
use android_execution_kernel::replay::ScreenContext;
use clap::Subcommand;
use serde_json::Value;

#[derive(Debug, Subcommand)]
pub enum ActionGuardCommand {
    /// Validate synthetic ActionEvent + ScreenContext stream against replay/policy/loop guards.
    Check {
        /// Stream file path (JSON array/object or JSONL), or `-` for stdin.
        #[arg(long)]
        stream: String,
        /// Input format: json | jsonl.
        #[arg(long, default_value = "json", value_parser = ["json", "jsonl"])]
        format: String,
        /// Optional GuardConfig JSON string.
        #[arg(long)]
        policy: Option<String>,
        /// Bounded audit ring capacity.
        #[arg(long, default_value_t = 256)]
        audit_capacity: usize,
    },
}

fn read_stream(spec: &str) -> CoreResult<String> {
    if spec == "-" {
        let mut buf = String::new();
        std::io::stdin().read_to_string(&mut buf)?;
        return Ok(buf);
    }
    std::fs::read_to_string(spec).map_err(|e| {
        CoreError::coded("INVALID_PARAMS", format!("Failed to read --stream '{spec}': {e}"))
    })
}

pub fn run_action_guard(cmd: &ActionGuardCommand) -> CoreResult<Value> {
    match cmd {
        ActionGuardCommand::Check {
            stream,
            format,
            policy,
            audit_capacity,
        } => {
            let raw = read_stream(stream)?;
            let policy_val: Option<Value> = match policy {
                Some(p) => Some(serde_json::from_str(p).map_err(|e| {
                    CoreError::coded("INVALID_PARAMS", format!("Invalid --policy JSON: {e}"))
                })?),
                None => None,
            };
            let cfg = parse_guard_config_json(policy_val.as_ref(), (*audit_capacity).clamp(1, 4096));

            let mut pairs = Vec::new();
            if format == "jsonl" {
                for line in raw.lines().map(str::trim).filter(|l| !l.is_empty()) {
                    let item: Value = serde_json::from_str(line).map_err(|e| {
                        CoreError::coded("INVALID_PARAMS", format!("Invalid JSONL line: {e}"))
                    })?;
                    let ev_val = item.get("event").unwrap_or(&item);
                    let ev = parse_action_event_json(ev_val)?;
                    let screen = match item.get("screen") {
                        Some(s) => parse_screen_context_json(s)?,
                        None => ScreenContext::default(),
                    };
                    pairs.push((ev, screen));
                }
            } else {
                let root: Value = serde_json::from_str(&raw).map_err(|e| {
                    CoreError::coded("INVALID_PARAMS", format!("Invalid --stream JSON: {e}"))
                })?;
                if let Some(arr) = root.as_array() {
                    for item in arr {
                        let ev_val = item.get("event").unwrap_or(item);
                        let ev = parse_action_event_json(ev_val)?;
                        let screen = match item.get("screen") {
                            Some(s) => parse_screen_context_json(s)?,
                            None => ScreenContext::default(),
                        };
                        pairs.push((ev, screen));
                    }
                } else {
                    let screen = match root.get("screen") {
                        Some(s) => parse_screen_context_json(s)?,
                        None => ScreenContext::default(),
                    };
                    let events = root
                        .get("events")
                        .and_then(Value::as_array)
                        .ok_or_else(|| {
                            CoreError::coded(
                                "INVALID_PARAMS",
                                "Stream JSON must be an array or {\"events\": [...], \"screen\": {...}}.",
                            )
                        })?;
                    for ev_val in events {
                        let ev = parse_action_event_json(ev_val)?;
                        pairs.push((ev, screen.clone()));
                    }
                }
            }

            let out = run_action_guard_check(&pairs, cfg);
            if out.get("allowed").and_then(Value::as_bool) != Some(true) {
                return Err(CoreError::policy_with_details(
                    "ACTION_GUARD_BLOCKED",
                    "Action guard blocked one or more synthetic events.",
                    out,
                ));
            }
            Ok(out)
        }
    }
}
