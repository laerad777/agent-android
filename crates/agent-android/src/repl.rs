//! Pure-Rust interactive REPL (`agent-android repl`) with offline-testable async I/O.
//!
//! Strictly honors the read-only default (`CONTROL_DISABLED` unless `--allow-control` is set),
//! and never allows `resume` (`OPERATOR_ONLY`).

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;

use agent_android_core::{
    AndroidAction, AndroidClient, CoreError, CoreResult, FlowParseOptions, FlowRunOptions,
    ObserveOptions, parse_flow_file,
};
use serde_json::{Value, json};
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncWrite, AsyncWriteExt, BufReader};

/// Run the interactive REPL over process stdin/stdout.
pub async fn run_repl(
    client: Arc<AndroidClient>,
    initial_serial: Option<String>,
    session_key: Option<String>,
) -> CoreResult<()> {
    let reader = BufReader::new(tokio::io::stdin());
    let writer = tokio::io::stdout();
    run_repl_io(client, initial_serial, session_key, reader, writer).await
}

/// Run the interactive REPL over arbitrary async buffered reader/writer streams (offline-testable).
pub async fn run_repl_io<R, W>(
    client: Arc<AndroidClient>,
    initial_serial: Option<String>,
    session_key: Option<String>,
    mut reader: R,
    mut writer: W,
) -> CoreResult<()>
where
    R: AsyncBufRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut current_serial = initial_serial;
    let mut line = String::new();

    loop {
        let mode = if client.policy().allow_control {
            "rw"
        } else {
            "ro"
        };
        let target = current_serial.as_deref().unwrap_or("default");
        let prompt = format!("android[{mode}:{target}]> ");
        writer.write_all(prompt.as_bytes()).await?;
        writer.flush().await?;

        line.clear();
        let n = reader.read_line(&mut line).await?;
        if n == 0 {
            break;
        }
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }

        let tokens = match split_repl_tokens(trimmed) {
            Ok(t) => t,
            Err(msg) => {
                let err = CoreError::coded("INVALID_PARAMS", msg);
                write_json_line(&mut writer, &err.to_json_envelope()).await?;
                continue;
            }
        };
        if tokens.is_empty() {
            continue;
        }

        let cmd = tokens[0].to_ascii_lowercase();
        let rest = &tokens[1..];
        match cmd.as_str() {
            "quit" | "exit" | "\\q" => {
                write_json_line(&mut writer, &json!({ "ok": true, "bye": true })).await?;
                break;
            }
            "help" | "?" => {
                writer.write_all(repl_help_text().as_bytes()).await?;
                writer.flush().await?;
                continue;
            }
            "target" => {
                let res = handle_target(&mut current_serial, rest);
                write_result_line(&mut writer, res).await?;
                continue;
            }
            _ => {}
        }

        let res = dispatch_repl_command(
            &client,
            current_serial.as_deref(),
            session_key.as_deref(),
            &cmd,
            rest,
        )
        .await;
        write_result_line(&mut writer, res).await?;
    }

    Ok(())
}

async fn write_json_line<W: AsyncWrite + Unpin>(writer: &mut W, value: &Value) -> CoreResult<()> {
    let mut s = serde_json::to_string(value)?;
    s.push('\n');
    writer.write_all(s.as_bytes()).await?;
    writer.flush().await?;
    Ok(())
}

async fn write_result_line<W: AsyncWrite + Unpin>(
    writer: &mut W,
    res: CoreResult<Value>,
) -> CoreResult<()> {
    match res {
        Ok(val) => write_json_line(writer, &val).await,
        Err(err) => write_json_line(writer, &err.to_json_envelope()).await,
    }
}

fn handle_target(current_serial: &mut Option<String>, args: &[String]) -> CoreResult<Value> {
    if args.is_empty() {
        return Ok(json!({
            "ok": true,
            "target": current_serial.as_deref(),
        }));
    }
    let val = args[0].trim();
    if matches!(val, "clear" | "none" | "default" | "-") {
        *current_serial = None;
    } else {
        *current_serial = Some(val.to_string());
    }
    Ok(json!({
        "ok": true,
        "target": current_serial.as_deref(),
    }))
}

async fn dispatch_repl_command(
    client: &Arc<AndroidClient>,
    serial: Option<&str>,
    session_key: Option<&str>,
    cmd: &str,
    args: &[String],
) -> CoreResult<Value> {
    match cmd {
        "status" => client.status(serial, session_key).await,
        "apps" => {
            let mut query: Option<String> = None;
            let mut include_system = false;
            for a in args {
                if matches!(a.as_str(), "--system" | "--include-system" | "--all") {
                    include_system = true;
                } else if a.starts_with('-') {
                    return Err(CoreError::coded(
                        "INVALID_PARAMS",
                        format!("Unknown flag '{a}' for REPL `apps`."),
                    ));
                } else if query.is_none() {
                    query = Some(a.clone());
                } else {
                    return Err(CoreError::coded(
                        "INVALID_PARAMS",
                        format!("Unexpected argument '{a}' for REPL `apps`."),
                    ));
                }
            }
            client.apps(serial, query.as_deref(), include_system).await
        }
        "read" => {
            let mut app_only = false;
            let mut interactive = false;
            let mut raw = false;
            for a in args {
                match a.as_str() {
                    "--app" | "--app-only" => app_only = true,
                    "--interactive" => interactive = true,
                    "--raw" => raw = true,
                    other => {
                        return Err(CoreError::coded(
                            "INVALID_PARAMS",
                            format!("Unknown flag '{other}' for REPL `read`."),
                        ));
                    }
                }
            }
            client
                .read(serial, app_only, interactive, false, raw, None, None)
                .await
        }
        "observe" => {
            let mut som = false;
            let mut grid = false;
            let mut wireframe = false;
            let mut privacy_redact: Option<bool> = None;
            let mut display_id: Option<u32> = None;
            let mut i = 0;
            while i < args.len() {
                match args[i].as_str() {
                    "--som" => som = true,
                    "--grid" => grid = true,
                    "--wireframe" => wireframe = true,
                    "--privacy-redact" => privacy_redact = Some(true),
                    "--display-id" => {
                        let raw_id = args.get(i + 1).ok_or_else(|| {
                            CoreError::coded("INVALID_PARAMS", "observe --display-id requires u32.")
                        })?;
                        let id = raw_id.parse::<u32>().map_err(|_| {
                            CoreError::coded(
                                "INVALID_PARAMS",
                                format!("Invalid observe --display-id '{raw_id}'."),
                            )
                        })?;
                        display_id = Some(id);
                        i += 1;
                    }
                    other => {
                        return Err(CoreError::coded(
                            "INVALID_PARAMS",
                            format!("Unknown flag '{other}' for REPL `observe`."),
                        ));
                    }
                }
                i += 1;
            }
            let (obs, _) = client
                .observe(&ObserveOptions {
                    serial: serial.map(ToString::to_string),
                    som,
                    grid,
                    wireframe,
                    privacy_redact,
                    display_id,
                    include_diff: true,
                    ..Default::default()
                })
                .await?;
            Ok(obs)
        }
        "find" => {
            if args.is_empty() {
                return Err(CoreError::coded(
                    "INVALID_PARAMS",
                    "find requires a selector DSL query.",
                ));
            }
            let sel = args.join(" ");
            client
                .find(&Value::String(sel), serial, false, None, false, None)
                .await
        }
        "act" => {
            if !client.policy().allow_control {
                return Err(CoreError::policy(
                    "CONTROL_DISABLED",
                    "REPL `act` requires --allow-control or AGENT_ANDROID_ALLOW_CONTROL=1.",
                ));
            }
            let act = parse_repl_act(args, serial, session_key)?;
            client.act(&act).await
        }
        "flow" => {
            let mut file_path: Option<&str> = None;
            let mut vars = BTreeMap::new();
            let mut confirm_risky = false;
            let mut i = 0;
            while i < args.len() {
                if args[i] == "--var" {
                    let Some(kv) = args.get(i + 1) else {
                        return Err(CoreError::coded(
                            "INVALID_PARAMS",
                            "flow --var requires KEY=VAL.",
                        ));
                    };
                    let (k, v) = kv.split_once('=').ok_or_else(|| {
                        CoreError::coded("INVALID_PARAMS", format!("Invalid --var '{kv}'"))
                    })?;
                    vars.insert(k.to_string(), v.to_string());
                    i += 2;
                    continue;
                }
                if args[i] == "--confirm-risky" {
                    confirm_risky = true;
                    i += 1;
                    continue;
                }
                if args[i].starts_with('-') {
                    return Err(CoreError::coded(
                        "INVALID_PARAMS",
                        format!("Unknown flag '{}' for REPL `flow`.", args[i]),
                    ));
                }
                if file_path.is_none() && args[i] != "run" {
                    file_path = Some(&args[i]);
                } else if args[i] != "run" {
                    return Err(CoreError::coded(
                        "INVALID_PARAMS",
                        format!("Unexpected argument '{}' for REPL `flow`.", args[i]),
                    ));
                }
                i += 1;
            }
            let path = file_path.ok_or_else(|| {
                CoreError::coded(
                    "INVALID_PARAMS",
                    "flow requires a YAML/JSON flow file path.",
                )
            })?;
            let spec = parse_flow_file(
                Path::new(path),
                &FlowParseOptions {
                    env: vars,
                    ..Default::default()
                },
            )?;
            let report = client
                .run_flow(
                    &spec,
                    FlowRunOptions {
                        serial: serial.map(ToString::to_string),
                        session_key: session_key.map(ToString::to_string),
                        confirm_risky,
                        ..Default::default()
                    },
                )
                .await?;
            Ok(serde_json::to_value(report)?)
        }
        "qa" => client.run_qa_read_only(serial).await,
        "bench" => {
            let suite = args.first().map(String::as_str).unwrap_or("eval");
            client.run_bench(suite, None, None).await
        }
        "pause" => {
            let reason = if args.is_empty() {
                None
            } else {
                Some(args.join(" "))
            };
            Ok(client.pause(reason))
        }
        "resume" => Err(CoreError::policy(
            "OPERATOR_ONLY",
            "`resume` is restricted to `agent-android resume` in an interactive local terminal and cannot be run in the REPL.",
        )),
        "journal" => {
            let limit = args
                .first()
                .and_then(|s| s.parse::<usize>().ok())
                .unwrap_or(20)
                .clamp(1, 256);
            let entries = client.journal().recent(limit);
            Ok(json!({
                "ok": true,
                "count": entries.len(),
                "entries": entries,
            }))
        }
        other => Err(CoreError::coded(
            "UNKNOWN_COMMAND",
            format!("Unknown REPL command '{other}'. Type `help` for available commands."),
        )),
    }
}

fn parse_repl_act(
    args: &[String],
    serial: Option<&str>,
    session_key: Option<&str>,
) -> CoreResult<AndroidAction> {
    let Some(raw_action) = args.first() else {
        return Err(CoreError::coded(
            "INVALID_PARAMS",
            "act requires an action name (e.g. `act tap @e1`, `act home`, `act type \"hello\"`).",
        ));
    };
    let normalized_action = match raw_action.trim().to_ascii_lowercase().as_str() {
        "type" => "type_text".to_string(),
        "key" => "press_key".to_string(),
        "button" => "press_button".to_string(),
        "launch" => "launch_app".to_string(),
        "terminate" => "terminate_app".to_string(),
        other => other.to_string(),
    };
    let mut act = AndroidAction {
        action: normalized_action.clone(),
        serial: serial.map(ToString::to_string),
        session_key: session_key.map(ToString::to_string),
        ..Default::default()
    };

    let parse_bool = |k: &str, v: &str| -> CoreResult<bool> {
        match v.trim().to_ascii_lowercase().as_str() {
            "1" | "true" | "yes" => Ok(true),
            "0" | "false" | "no" => Ok(false),
            _ => Err(CoreError::coded(
                "INVALID_PARAMS",
                format!("Invalid boolean '{v}' for REPL `act` parameter '{k}'."),
            )),
        }
    };

    // Finite-only float parsing: Rust's `f64::from_str` accepts `NaN`/`inf`, which must
    // never reach device actuation as coordinates/dimensions.
    let parse_finite = |k: &str, v: &str| -> CoreResult<f64> {
        let n: f64 = v.parse().map_err(|_| {
            CoreError::coded("INVALID_PARAMS", format!("Invalid numeric {k}='{v}'."))
        })?;
        if n.is_finite() {
            Ok(n)
        } else {
            Err(CoreError::coded(
                "INVALID_PARAMS",
                format!("Invalid numeric {k}='{v}' (must be finite)."),
            ))
        }
    };

    let mut positional: Vec<String> = Vec::new();
    for tok in &args[1..] {
        if let Some((raw_k, v)) = tok.split_once('=') {
            let k = raw_k.trim();
            if k.is_empty()
                || !k
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
            {
                positional.push(tok.clone());
                continue;
            }
            match k.to_ascii_lowercase().as_str() {
                "x" => act.x = Some(parse_finite("x", v)?),
                "y" => act.y = Some(parse_finite("y", v)?),
                "x2" => act.x2 = Some(parse_finite("x2", v)?),
                "y2" => act.y2 = Some(parse_finite("y2", v)?),
                "ref" => act.element_ref = Some(v.to_string()),
                "selector" => act.selector = Some(Value::String(v.to_string())),
                "label" => act.label = Some(v.to_string()),
                "text" => act.text = Some(v.to_string()),
                "direction" => act.direction = Some(v.to_string()),
                "duration" => act.duration = Some(parse_finite("duration", v)?),
                "hold" => act.hold = Some(parse_finite("hold", v)?),
                "count" => {
                    act.count = Some(v.parse().map_err(|_| {
                        CoreError::coded("INVALID_PARAMS", format!("Invalid integer count='{v}'."))
                    })?);
                }
                "key" => act.key = Some(v.to_string()),
                "button" => act.button = Some(v.to_string()),
                "package" => act.package = Some(v.to_string()),
                "uri" => act.uri = Some(v.to_string()),
                "value" => act.value = Some(parse_finite("value", v)?),
                "percent" => act.percent = Some(parse_finite("percent", v)?),
                "display_id" | "display-id" => {
                    act.display_id = Some(v.parse().map_err(|_| {
                        CoreError::coded(
                            "INVALID_PARAMS",
                            format!("Invalid integer display_id='{v}'."),
                        )
                    })?);
                }
                "control_epoch" | "control-epoch" => {
                    act.control_epoch = Some(v.parse().map_err(|_| {
                        CoreError::coded(
                            "INVALID_PARAMS",
                            format!("Invalid integer control_epoch='{v}'."),
                        )
                    })?);
                }
                "clear" => act.clear = parse_bool(k, v)?,
                "submit" => act.submit = parse_bool(k, v)?,
                "verify" => act.verify = parse_bool(k, v)?,
                "confirm_risky" | "confirm-risky" => act.confirm_risky = parse_bool(k, v)?,
                "observe_after" | "observe-after" => act.observe_after = parse_bool(k, v)?,
                "call_guard" | "call-guard" => act.call_guard = parse_bool(k, v)?,
                "banner_guard" | "banner-guard" => act.banner_guard = parse_bool(k, v)?,
                "kill_existing" | "kill-existing" => act.kill_existing = parse_bool(k, v)?,
                "clear_task" | "clear-task" => act.clear_task = parse_bool(k, v)?,
                "local_path" | "local-path" => act.local_path = Some(v.to_string()),
                "remote_path" | "remote-path" => act.remote_path = Some(v.to_string()),
                "approval_token" | "approval-token" => act.approval_token = Some(v.to_string()),
                "approval_receipt" | "approval-receipt" => {
                    let json_text = if let Some(path) = v.strip_prefix('@') {
                        std::fs::read_to_string(path).map_err(|err| {
                            CoreError::coded(
                                "INVALID_PARAMS",
                                format!("Failed to read approval_receipt file '{path}': {err}"),
                            )
                        })?
                    } else {
                        v.to_string()
                    };
                    let rcpt =
                        serde_json::from_str::<agent_android_core::approval::ApprovalReceipt>(
                            &json_text,
                        )
                        .map_err(|err| {
                            CoreError::coded(
                                "INVALID_PARAMS",
                                format!("Invalid approval_receipt JSON: {err}"),
                            )
                        })?;
                    act.approval_receipt = Some(rcpt);
                }
                other => {
                    return Err(CoreError::coded(
                        "INVALID_PARAMS",
                        format!("Unknown REPL `act` parameter '{other}'."),
                    ));
                }
            }
        } else if tok.starts_with("--") {
            return Err(CoreError::coded(
                "INVALID_PARAMS",
                format!("Unknown flag '{tok}' for REPL `act` (use key=value syntax)."),
            ));
        } else {
            positional.push(tok.clone());
        }
    }

    match normalized_action.as_str() {
        "tap" | "double_tap" | "long_press" if !positional.is_empty() => {
            if positional.len() >= 2 {
                if let (Ok(x), Ok(y)) = (positional[0].parse::<f64>(), positional[1].parse::<f64>())
                {
                    act.x = Some(x);
                    act.y = Some(y);
                    return Ok(act);
                }
            }
            if positional[0].starts_with("@e") {
                act.element_ref = Some(positional[0].clone());
            } else {
                act.selector = Some(Value::String(positional.join(" ")));
            }
        }
        "swipe" | "scroll" | "rotate" if !positional.is_empty() => {
            if act.direction.is_none() {
                act.direction = Some(positional[0].clone());
            }
        }
        "type_text" if !positional.is_empty() => {
            if act.text.is_none() {
                act.text = Some(positional.join(" "));
            }
        }
        "fill" if positional.len() >= 2 => {
            if positional[0].starts_with("@e") {
                act.element_ref = Some(positional[0].clone());
            } else {
                act.selector = Some(Value::String(positional[0].clone()));
            }
            act.text = Some(positional[1..].join(" "));
        }
        "press_key" if !positional.is_empty() && act.key.is_none() => {
            act.key = Some(positional[0].clone());
        }
        "press_button" if !positional.is_empty() && act.button.is_none() => {
            act.button = Some(positional[0].clone());
        }
        "launch_app" | "terminate_app" if !positional.is_empty() && act.package.is_none() => {
            act.package = Some(positional[0].clone());
        }
        _ => {}
    }

    Ok(act)
}

fn split_repl_tokens(line: &str) -> Result<Vec<String>, String> {
    let mut tokens = Vec::new();
    let mut cur = String::new();
    let mut in_single = false;
    let mut in_double = false;
    let mut escape = false;
    let mut has_token = false;

    for ch in line.chars() {
        if escape {
            cur.push(ch);
            escape = false;
            has_token = true;
            continue;
        }
        if in_single {
            if ch == '\'' {
                in_single = false;
            } else {
                cur.push(ch);
            }
            has_token = true;
            continue;
        }
        if in_double {
            match ch {
                '\\' => escape = true,
                '"' => in_double = false,
                c => cur.push(c),
            }
            has_token = true;
            continue;
        }
        match ch {
            '#' if !has_token => break,
            c if c.is_whitespace() => {
                if has_token {
                    tokens.push(std::mem::take(&mut cur));
                    has_token = false;
                }
            }
            '\'' => {
                in_single = true;
                has_token = true;
            }
            '"' => {
                in_double = true;
                has_token = true;
            }
            '\\' => {
                escape = true;
                has_token = true;
            }
            c => {
                cur.push(c);
                has_token = true;
            }
        }
    }
    if escape || in_single || in_double {
        return Err("Unterminated quote or escape in REPL input.".into());
    }
    if has_token {
        tokens.push(cur);
    }
    Ok(tokens)
}

fn repl_help_text() -> &'static str {
    "Commands: status | apps [query] | read [--app] [--interactive] | observe [--som] [--grid] | find <selector> | act <action> [args...] | flow <file> [--var K=V] | qa | bench [eval|corpus|safety|all] | pause [reason] | journal [n] | target <serial|clear> | help | quit\n"
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::BufReader;

    #[tokio::test]
    async fn repl_enforces_read_only_and_supports_all_commands_offline() {
        let tmp = tempfile::tempdir().unwrap();
        let client = Arc::new(AndroidClient::mock(
            false,
            false,
            false,
            None,
            Some(tmp.path()),
        ));

        let input = concat!(
            "help\n",
            "status\n",
            "apps\n",
            "read --interactive\n",
            "observe --som\n",
            "find \"label~=\\\"Wi-Fi\\\"\"\n",
            "act home\n",
            "qa\n",
            "bench eval\n",
            "target emu-5554\n",
            "target\n",
            "target clear\n",
            "journal 5\n",
            "pause \"human check\"\n",
            "resume\n",
            "quit\n",
        );
        let reader = BufReader::new(input.as_bytes());
        let mut out = Vec::new();
        run_repl_io(client, None, Some("sess-ro".into()), reader, &mut out)
            .await
            .unwrap();

        let text = String::from_utf8(out).unwrap();
        assert!(text.contains("Commands: status | apps"));
        assert!(text.contains("\"foreground_package\":\"com.android.settings\""));
        assert!(text.contains("\"error\":\"CONTROL_DISABLED\""));
        assert!(text.contains("\"error\":\"OPERATOR_ONLY\""));
        assert!(text.contains("\"target\":\"emu-5554\""));
        assert!(text.contains("\"bye\":true"));
    }

    #[tokio::test]
    async fn repl_allows_act_and_flow_when_control_enabled() {
        let tmp = tempfile::tempdir().unwrap();
        let flow_path = tmp.path().join("smoke.yaml");
        std::fs::write(
            &flow_path,
            "appId: com.android.settings\n---\n- assertVisible: \"Wi-Fi\"\n- home\n",
        )
        .unwrap();

        let client = Arc::new(AndroidClient::mock(
            true,
            false,
            false,
            None,
            Some(tmp.path()),
        ));
        let input = format!("act home\nflow {}\njournal 10\nquit\n", flow_path.display());
        let reader = BufReader::new(input.as_bytes());
        let mut out = Vec::new();
        run_repl_io(client, None, Some("sess-rw".into()), reader, &mut out)
            .await
            .unwrap();

        let text = String::from_utf8(out).unwrap();
        assert!(text.contains("\"action\":\"home\""), "{text}");
        assert!(text.contains("\"total_steps\":2"), "{text}");
        assert!(text.contains("\"entries\""), "{text}");
    }

    #[tokio::test]
    async fn repl_resolves_relative_run_flow_validates_flags_and_extends_act_params() {
        let tmp = tempfile::tempdir().unwrap();
        let sub_dir = tmp.path().join("flows").join("sub");
        std::fs::create_dir_all(&sub_dir).unwrap();
        std::fs::write(
            sub_dir.join("child.yaml"),
            "---\n- assertVisible: \"Wi-Fi\"\n",
        )
        .unwrap();
        let parent_flow = tmp.path().join("flows").join("main.yaml");
        std::fs::write(
            &parent_flow,
            "appId: com.android.settings\n---\n- runFlow: sub/child.yaml\n",
        )
        .unwrap();

        let client = Arc::new(AndroidClient::mock(
            true,
            false,
            false,
            None,
            Some(tmp.path()),
        ));
        let input = format!(
            "flow {}\nobserve --bogus\nread --unknown\napps --unknown\nact tap bogus_key=123\nquit\n",
            parent_flow.display()
        );
        let reader = BufReader::new(input.as_bytes());
        let mut out = Vec::new();
        run_repl_io(client, None, Some("sess-repl".into()), reader, &mut out)
            .await
            .unwrap();
        let text = String::from_utf8(out).unwrap();
        assert!(text.contains("\"total_steps\":1"), "{text}");
        assert_eq!(text.matches("\"INVALID_PARAMS\"").count(), 4, "{text}");

        // Extended parse_repl_act fields
        let parsed = parse_repl_act(
            &[
                "fill".into(),
                "@e1".into(),
                "hello".into(),
                "display_id=2".into(),
                "clear=true".into(),
                "submit=true".into(),
                "approval_token=tok-123".into(),
            ],
            None,
            Some("s1"),
        )
        .unwrap();
        assert_eq!(parsed.action, "fill");
        assert_eq!(parsed.element_ref.as_deref(), Some("@e1"));
        assert_eq!(parsed.text.as_deref(), Some("hello"));
        assert_eq!(parsed.display_id, Some(2));
        assert!(parsed.clear);
        assert!(parsed.submit);
        assert_eq!(parsed.approval_token.as_deref(), Some("tok-123"));
    }

    // ----- hardening: synthetic boundary / fuzz-shaped cases -----

    #[test]
    fn tokenizer_edges_and_errors() {
        assert_eq!(split_repl_tokens("").unwrap(), Vec::<String>::new());
        assert_eq!(split_repl_tokens("   ").unwrap(), Vec::<String>::new());
        assert_eq!(split_repl_tokens("# comment only").unwrap(), Vec::<String>::new());
        assert_eq!(split_repl_tokens("a b\tc").unwrap(), ["a", "b", "c"]);
        assert_eq!(split_repl_tokens(r#"say "hello world""#).unwrap(), ["say", "hello world"]);
        assert_eq!(split_repl_tokens("say 'it is'").unwrap(), ["say", "it is"]);
        assert_eq!(split_repl_tokens(r"say a\ b").unwrap(), ["say", "a b"]);
        assert_eq!(split_repl_tokens("act tap @e1 # note").unwrap(), ["act", "tap", "@e1"]);
        assert_eq!(split_repl_tokens("a#b").unwrap(), ["a#b"], "mid-token # is literal");
        assert_eq!(split_repl_tokens("앱 버튼").unwrap(), ["앱", "버튼"]);
        assert_eq!(split_repl_tokens("''").unwrap(), [""]);
        assert!(split_repl_tokens("\"unterminated").is_err());
        assert!(split_repl_tokens("'unterminated").is_err());
        assert!(split_repl_tokens("trailing\\").is_err());
        // Round-trip: tokenizing must never reorder or drop unquoted words.
        let line = "observe --som --grid --display-id 4294967295";
        assert_eq!(split_repl_tokens(line).unwrap().join(" "), line);
    }

    #[test]
    fn parse_repl_act_rejects_bad_numbers_and_unknown_keys() {
        let bad = |args: &[&str]| {
            let owned: Vec<String> = args.iter().map(|s| (*s).to_string()).collect();
            parse_repl_act(&owned, None, None)
        };
        for args in [
            &[][..],
            &["tap", "x=abc"][..],
            &["tap", "y="][..],
            &["tap", "x=NaN"][..],
            &["tap", "x=inf"][..],
            &["tap", "duration=-inf"][..],
            &["tap", "percent=NaN"][..],
            &["tap", "count=-1"][..],
            &["tap", "display_id=-2"][..],
            &["tap", "bogus_key=1"][..],
            &["tap", "--bogus"][..],
            &["type", "clear=maybe"][..],
        ] {
            assert!(bad(args).is_err(), "args={args:?}");
        }
        // Empty action name and whitespace-only action are errors via core validation
        // downstream; the parser itself must at least not panic on them.
        let _ = bad(&[""]);
        let _ = bad(&["   "]);
        // Boundaries that must parse.
        let ok = bad(&["tap", "x=0", "y=4294967295"]).unwrap();
        assert_eq!(ok.x, Some(0.0));
        assert_eq!(ok.y, Some(4294967295.0));
        let big = bad(&["tap", "display_id=4294967295"]).unwrap();
        assert_eq!(big.display_id, Some(u32::MAX));
        assert!(bad(&["tap", "display_id=4294967296"]).is_err(), "u32 overflow must error");
        // Unicode positional text survives verbatim.
        let typed = bad(&["type", "한글 텍스트"]).unwrap();
        assert_eq!(typed.action, "type_text");
        assert_eq!(typed.text.as_deref(), Some("한글 텍스트"));
        // Non-finite float spellings are rejected before they can become coordinates.
        assert!(bad(&["tap", "x=NaN"]).is_err());
        assert!(bad(&["tap", "x=1e999"]).is_err(), "overflow-to-inf must error");
        // Finite but huge magnitudes still parse (range checks live in core actuation).
        let huge = bad(&["tap", "x=999999999999999999999999"]).unwrap();
        assert!(huge.x.is_some_and(f64::is_finite));
    }

    #[tokio::test]
    async fn repl_dispatch_rejects_malformed_flags_without_panic() {
        let tmp = tempfile::tempdir().unwrap();
        let client = Arc::new(AndroidClient::mock(true, false, false, None, Some(tmp.path())));
        let run = |line: &'static str| {
            let client = Arc::clone(&client);
            async move {
                let mut reader = BufReader::new(line.as_bytes());
                let mut out = Vec::new();
                run_repl_io(client, None, None, &mut reader, &mut out).await.unwrap();
                String::from_utf8(out).unwrap()
            }
        };
        // Missing option values and invalid integers are JSON errors, never panics.
        for (line, needle) in [
            ("observe --display-id\nquit\n", "\"INVALID_PARAMS\""),
            ("observe --display-id abc\nquit\n", "\"INVALID_PARAMS\""),
            ("observe --display-id -1\nquit\n", "\"INVALID_PARAMS\""),
            ("observe --display-id 4294967296\nquit\n", "\"INVALID_PARAMS\""),
            ("flow --var\nquit\n", "\"INVALID_PARAMS\""),
            ("flow --var NOEQUALS f.yaml\nquit\n", "\"INVALID_PARAMS\""),
            ("find\nquit\n", "\"INVALID_PARAMS\""),
            ("act\nquit\n", "\"INVALID_PARAMS\""),
            ("boguscmd\nquit\n", "\"UNKNOWN_COMMAND\""),
            ("journal notanumber\nquit\n", "\"ok\":true"),
            ("journal 0\nquit\n", "\"ok\":true"),
            ("journal 99999999999999999999\nquit\n", "\"ok\":true"),
        ] {
            let text = run(line).await;
            assert!(text.contains(needle), "line={line:?} needle={needle} text={text}");
        }
        // Unterminated quote surfaces as INVALID_PARAMS and the loop continues.
        let text = run("status \"oops\nstatus\nquit\n").await;
        assert!(text.contains("\"INVALID_PARAMS\""), "{text}");
        assert!(text.contains("com.android.settings"), "{text}");
    }
}
