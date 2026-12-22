//! `agent-android screen` CLI subcommand group (`diff`, `guard`, `mask`).

use std::io::Read;

use agent_android_core::safety_wiring::{parse_ax_tree_json, run_screen_diff, run_screen_guard};
use agent_android_core::{CoreError, CoreResult};
use agent_android_protocol::{AxParseOptions, parse_uiautomator_dump_with_options};
use agent_android_screen_diff::{AxTreeNode, NodeData};
use android_core_platform::Redactor;
use clap::Subcommand;
use serde_json::{Value, json};

#[derive(Debug, Subcommand)]
pub enum ScreenCommand {
    /// Diff two synthetic AX trees and optionally run SensitiveScreenGuard (always redacted).
    Diff {
        /// Before AX tree JSON/XML file path, or `-` for stdin.
        #[arg(long)]
        before: String,
        /// After AX tree JSON/XML file path, or `-` for stdin.
        #[arg(long)]
        after: String,
        /// Input format: auto | json | xml.
        #[arg(long, default_value = "auto", value_parser = ["auto", "json", "xml"])]
        format: String,
        /// Redact all output text (default true; disabling is refused fail-closed).
        #[arg(long, default_value_t = true, action = clap::ArgAction::Set)]
        redact: bool,
        /// Include unchanged node count in output.
        #[arg(long)]
        include_unchanged: bool,
    },
    /// Evaluate synthetic screen signals/tree against SensitiveScreenGuard (exit 3 on halt).
    Guard {
        /// Optional AX tree JSON/XML file path, or `-` for stdin.
        #[arg(long)]
        tree: Option<String>,
        /// Repeatable text signal to evaluate.
        #[arg(long = "text")]
        texts: Vec<String>,
        /// Comma-separated signal strings.
        #[arg(long)]
        signals: Option<String>,
        /// Optional foreground Android package.
        #[arg(long)]
        package: Option<String>,
        /// Optional foreground Android activity.
        #[arg(long)]
        activity: Option<String>,
        #[arg(long, default_value = "auto", value_parser = ["auto", "json", "xml"])]
        format: String,
    },
    /// Redact PII and secrets using the canonical android-core-platform Redactor.
    Mask {
        /// Input text, `@FILE`, or `-` for stdin.
        #[arg(long)]
        text: String,
        /// Output format: json | text.
        #[arg(long, default_value = "json", value_parser = ["json", "text"])]
        format: String,
    },
}

fn read_input_source(spec: &str, flag: &str) -> CoreResult<String> {
    if spec == "-" {
        let mut buf = String::new();
        std::io::stdin().read_to_string(&mut buf)?;
        return Ok(buf);
    }
    if let Some(path) = spec.strip_prefix('@') {
        return std::fs::read_to_string(path).map_err(|e| {
            CoreError::coded("INVALID_PARAMS", format!("Failed to read {flag} '{path}': {e}"))
        });
    }
    std::fs::read_to_string(spec).map_err(|e| {
        CoreError::coded("INVALID_PARAMS", format!("Failed to read {flag} '{spec}': {e}"))
    })
}

fn parse_ax_input(raw: &str, format: &str) -> CoreResult<AxTreeNode> {
    let trimmed = raw.trim();
    let is_xml = match format {
        "xml" => true,
        "json" => false,
        _ => trimmed.starts_with('<'),
    };
    if !is_xml {
        let val: Value = serde_json::from_str(trimmed).map_err(|e| {
            CoreError::coded("INVALID_PARAMS", format!("Invalid AX JSON: {e}"))
        })?;
        return parse_ax_tree_json(&val);
    }
    // Every node counts here, drawn or not: a guard must not skip what it cannot place.
    let opts = AxParseOptions {
        interactive_only: false,
        include_empty: true,
        include_ime: true,
    };
    let dump = if trimmed.contains("<hierarchy") {
        parse_uiautomator_dump_with_options(trimmed, opts)
    } else {
        parse_uiautomator_dump_with_options(&format!("<hierarchy>{trimmed}</hierarchy>"), opts)
    }
    .map_err(|e| CoreError::coded("INVALID_PARAMS", format!("Invalid AX XML: {e}")))?;
    let children = dump
        .nodes
        .into_iter()
        .map(|node| {
            // The label repeats the text or description unless it comes from a hint.
            let repeats = node.label == node.text || node.label == node.content_desc;
            AxTreeNode::new(NodeData {
                label: if repeats { String::new() } else { node.label },
                text: node.text,
                content_desc: node.content_desc,
                resource_id: node.resource_id,
                class_name: node.class_name,
                package: node.package,
                password: node.password,
                clickable: node.clickable,
                enabled: node.enabled,
                checked: node.checked,
                selected: node.selected,
                ..NodeData::default()
            })
        })
        .collect();
    Ok(AxTreeNode::new(NodeData::default()).with_children(children))
}

pub fn run_screen(cmd: &ScreenCommand) -> CoreResult<Value> {
    match cmd {
        ScreenCommand::Diff {
            before,
            after,
            format,
            redact,
            include_unchanged,
        } => {
            if !*redact {
                return Err(CoreError::policy(
                    "REDACTION_REQUIRED",
                    "Redaction cannot be disabled on `screen diff`.",
                ));
            }
            let before_raw = read_input_source(before, "--before")?;
            let after_raw = read_input_source(after, "--after")?;
            let before_tree = parse_ax_input(&before_raw, format)?;
            let after_tree = parse_ax_input(&after_raw, format)?;
            Ok(run_screen_diff(&before_tree, &after_tree, true, *include_unchanged))
        }
        ScreenCommand::Guard {
            tree,
            texts,
            signals,
            package,
            activity,
            format,
        } => {
            let parsed_tree = if let Some(spec) = tree {
                let raw = read_input_source(spec, "--tree")?;
                Some(parse_ax_input(&raw, format)?)
            } else {
                None
            };
            let mut all_signals = texts.clone();
            if let Some(sig) = signals {
                for s in sig.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                    all_signals.push(s.to_string());
                }
            }
            let out = run_screen_guard(
                package.as_deref(),
                activity.as_deref(),
                &all_signals,
                parsed_tree.as_ref(),
            );
            if out.get("halted").and_then(Value::as_bool) == Some(true) {
                return Err(CoreError::policy_with_details(
                    "HALT_HUMAN_REQUIRED",
                    "Sensitive or human-verification screen detected; human confirmation required.",
                    out,
                ));
            }
            Ok(out)
        }
        ScreenCommand::Mask { text, format } => {
            let raw = if text == "-" || text.starts_with('@') {
                read_input_source(text, "--text")?
            } else {
                text.clone()
            };
            let redacted = Redactor::new().redact(&raw);
            Ok(json!({
                "ok": true,
                "format": format,
                "redacted_text": redacted,
                "redacted": true,
            }))
        }
    }
}
