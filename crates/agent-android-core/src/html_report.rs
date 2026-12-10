//! Pure-Rust self-contained dark-mode HTML diagnostic report generator.
//!
//! Renders `diagnose` JSON bundles into a standalone single-file HTML report with zero
//! external network/CDN dependencies and strict HTML entity escaping on every untrusted
//! string to prevent XSS from device titles, package names, or log lines.

use std::fmt::Write;

use serde_json::{Value, json};

use crate::error::Outcome;
use crate::journal::JournalEntry;

/// Escape HTML special characters (`&`, `<`, `>`, `"`, `'`) to neutralize untrusted input.
pub fn escape_html(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            other => out.push(other),
        }
    }
    out
}

fn value_preview(v: &Value) -> String {
    match v {
        Value::Null => "—".to_string(),
        Value::Bool(b) => b.to_string(),
        Value::Number(n) => n.to_string(),
        Value::String(s) => s.clone(),
        other => serde_json::to_string(other).unwrap_or_default(),
    }
}

fn status_badge(ok: Option<bool>, raw_label: Option<&str>) -> String {
    let (cls, text) = match (ok, raw_label) {
        (Some(true), _) => ("badge ok", "PASS"),
        (Some(false), _) => ("badge fail", "FAIL"),
        (None, Some(lbl)) => {
            let low = lbl.to_ascii_lowercase();
            if low == "ok" || low == "pass" || low == "passed" || low == "ready" {
                ("badge ok", lbl)
            } else if low == "fail" || low == "failed" || low == "error" {
                ("badge fail", lbl)
            } else {
                ("badge warn", lbl)
            }
        }
        (None, None) => ("badge info", "INFO"),
    };
    format!("<span class=\"{cls}\">{}</span>", escape_html(text))
}

fn render_kv_table(obj: &serde_json::Map<String, Value>) -> String {
    if obj.is_empty() {
        return "<p class=\"muted\">No entries recorded.</p>".to_string();
    }
    let mut html = String::from("<table><thead><tr><th>Key</th><th>Value</th></tr></thead><tbody>");
    for (k, v) in obj {
        let _ = write!(
            html,
            "<tr><td class=\"mono\">{}</td><td class=\"mono\">{}</td></tr>",
            escape_html(k),
            escape_html(&value_preview(v))
        );
    }
    html.push_str("</tbody></table>");
    html
}

fn render_checks_section(title: &str, value: Option<&Value>) -> String {
    let mut html = format!("<section class=\"card\"><h2>{}</h2>", escape_html(title));
    match value {
        Some(Value::Array(arr)) if !arr.is_empty() => {
            html.push_str(
                "<table><thead><tr><th>Check</th><th>Status</th><th>Detail</th></tr></thead><tbody>",
            );
            for item in arr {
                let name = item
                    .get("name")
                    .or_else(|| item.get("id"))
                    .or_else(|| item.get("check"))
                    .map(value_preview)
                    .unwrap_or_else(|| "check".into());
                let ok = item.get("ok").and_then(Value::as_bool);
                let status_str = item.get("status").and_then(Value::as_str);
                let detail = item
                    .get("detail")
                    .or_else(|| item.get("message"))
                    .or_else(|| item.get("version"))
                    .map(value_preview)
                    .unwrap_or_else(|| value_preview(item));
                let _ = write!(
                    html,
                    "<tr><td class=\"mono\">{}</td><td>{}</td><td class=\"mono\">{}</td></tr>",
                    escape_html(&name),
                    status_badge(ok, status_str),
                    escape_html(&detail)
                );
            }
            html.push_str("</tbody></table>");
        }
        Some(Value::Object(map)) => {
            html.push_str(&render_kv_table(map));
        }
        Some(other) if !other.is_null() => {
            let _ = write!(
                html,
                "<pre class=\"mono\">{}</pre>",
                escape_html(&value_preview(other))
            );
        }
        _ => {
            html.push_str("<p class=\"muted\">No check data present.</p>");
        }
    }
    html.push_str("</section>");
    html
}

fn render_events_section(title: &str, value: Option<&Value>) -> String {
    let mut html = format!("<section class=\"card\"><h2>{}</h2>", escape_html(title));
    match value {
        Some(Value::Array(arr)) if !arr.is_empty() => {
            html.push_str(
                "<table><thead><tr><th>Seq / Time</th><th>Action</th><th>Outcome</th><th>Package / Target</th><th>Duration / Error</th></tr></thead><tbody>",
            );
            for ev in arr {
                let seq_or_ts = ev
                    .get("seq")
                    .map(value_preview)
                    .or_else(|| ev.get("timestamp_ms").map(value_preview))
                    .or_else(|| ev.get("timestamp").map(value_preview))
                    .unwrap_or_else(|| "—".into());
                let action = ev
                    .get("action")
                    .or_else(|| ev.get("event"))
                    .map(value_preview)
                    .unwrap_or_else(|| "—".into());
                let outcome = ev
                    .get("outcome")
                    .and_then(Value::as_str)
                    .unwrap_or("unknown");
                let ok_opt = match outcome {
                    "done" => Some(true),
                    "unknown" => Some(false),
                    _ => None,
                };
                let pkg = ev.get("package").map(value_preview).unwrap_or_default();
                let tgt = ev.get("target").map(value_preview).unwrap_or_default();
                let scope = match (pkg.is_empty(), tgt.is_empty()) {
                    (false, false) => format!("{pkg} · {tgt}"),
                    (false, true) => pkg,
                    (true, false) => tgt,
                    (true, true) => "—".into(),
                };
                let dur = ev
                    .get("duration_ms")
                    .and_then(Value::as_u64)
                    .map(|d| format!("{d} ms"))
                    .unwrap_or_else(|| "—".into());
                let err = ev.get("error_code").and_then(Value::as_str).unwrap_or("");
                let dur_err = if err.is_empty() {
                    dur
                } else {
                    format!("{dur} ({err})")
                };
                let _ = write!(
                    html,
                    "<tr><td class=\"mono\">{}</td><td class=\"mono\">{}</td><td>{}</td><td class=\"mono\">{}</td><td class=\"mono\">{}</td></tr>",
                    escape_html(&seq_or_ts),
                    escape_html(&action),
                    status_badge(ok_opt, Some(outcome)),
                    escape_html(&scope),
                    escape_html(&dur_err),
                );
            }
            html.push_str("</tbody></table>");
        }
        Some(Value::Object(map)) => html.push_str(&render_kv_table(map)),
        _ => html.push_str("<p class=\"muted\">No events recorded.</p>"),
    }
    html.push_str("</section>");
    html
}

/// Render a redacted `diagnose` JSON bundle as a self-contained dark-mode HTML report.
///
/// All untrusted strings are strictly escaped via [`escape_html`] and no external assets or
/// inline `<script>` elements are emitted.
pub fn render_diagnose_html(bundle: &Value) -> String {
    let generated_at = bundle
        .get("generated_at")
        .and_then(Value::as_str)
        .unwrap_or("unknown");
    let adbd_pid = bundle
        .get("adbd_pid")
        .map(value_preview)
        .unwrap_or_else(|| "—".into());
    let doctor = bundle.get("doctor");
    let doctor_host = doctor.and_then(|d| d.get("host"));
    let doctor_checks = doctor.and_then(|d| d.get("checks"));
    let host_checks = doctor_host
        .or(doctor_checks)
        .or_else(|| bundle.get("host_checks"));
    let extra_doctor_checks = if doctor_host.is_some() {
        doctor_checks
    } else {
        None
    };
    let device_checks = doctor
        .and_then(|d| d.get("device"))
        .or_else(|| bundle.get("device_checks"))
        .or_else(|| bundle.get("helper_diagnostics"));
    let startup_timings = bundle.get("helper_startup_timings").or_else(|| {
        bundle
            .get("helper_diagnostics")
            .and_then(|h| h.get("helper_startup_timings"))
    });
    let settings_journal = bundle
        .get("settings_journal")
        .or_else(|| bundle.get("state_journal"));
    let recent_events = bundle
        .get("recent_events")
        .or_else(|| bundle.get("journal_entries"))
        .or_else(|| bundle.get("audit_events"));
    let capabilities = bundle.get("capabilities");

    let overall_ok = doctor
        .and_then(|d| d.get("ok"))
        .and_then(Value::as_bool)
        .or_else(|| bundle.get("ok").and_then(Value::as_bool));
    let event_count = recent_events
        .and_then(Value::as_array)
        .map(Vec::len)
        .unwrap_or(0);

    let pretty_json = serde_json::to_string_pretty(bundle).unwrap_or_else(|_| "{}".into());

    let mut out = String::with_capacity(4096);
    out.push_str(
        r#"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>agent-android Diagnostic Report</title>
<style>
  :root {
    color-scheme: dark;
    --bg: #0b0f14;
    --card: #121821;
    --border: #232d3b;
    --text: #e6edf3;
    --muted: #8b9bb0;
    --accent: #38bdf8;
    --ok-bg: #0d3324;
    --ok-fg: #34d399;
    --fail-bg: #3b1219;
    --fail-fg: #f87171;
    --warn-bg: #3b2a0f;
    --warn-fg: #fbbf24;
  }
  * { box-sizing: border-box; }
  body {
    margin: 0;
    padding: 24px;
    background: var(--bg);
    color: var(--text);
    font-family: ui-sans-serif, system-ui, -apple-system, Segoe UI, Roboto, sans-serif;
    line-height: 1.5;
  }
  .container { max-width: 1120px; margin: 0 auto; }
  header {
    display: flex;
    flex-wrap: wrap;
    justify-content: space-between;
    align-items: center;
    gap: 12px;
    margin-bottom: 20px;
    padding-bottom: 16px;
    border-bottom: 1px solid var(--border);
  }
  h1 { margin: 0; font-size: 1.4rem; letter-spacing: -0.01em; }
  h2 { margin: 0 0 12px 0; font-size: 1.05rem; color: var(--accent); }
  .summary-grid {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(210px, 1fr));
    gap: 12px;
    margin-bottom: 20px;
  }
  .stat {
    background: var(--card);
    border: 1px solid var(--border);
    border-radius: 10px;
    padding: 14px 16px;
  }
  .stat-label { font-size: 0.78rem; color: var(--muted); text-transform: uppercase; letter-spacing: 0.05em; }
  .stat-val { margin-top: 6px; font-size: 1.05rem; font-weight: 600; }
  .card {
    background: var(--card);
    border: 1px solid var(--border);
    border-radius: 10px;
    padding: 16px;
    margin-bottom: 16px;
    overflow-x: auto;
  }
  table { width: 100%; border-collapse: collapse; font-size: 0.88rem; }
  th, td { text-align: left; padding: 8px 10px; border-bottom: 1px solid var(--border); vertical-align: top; }
  th { color: var(--muted); font-weight: 600; font-size: 0.78rem; text-transform: uppercase; }
  .mono { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; word-break: break-word; }
  .muted { color: var(--muted); margin: 0; }
  .badge {
    display: inline-block;
    padding: 2px 8px;
    border-radius: 999px;
    font-size: 0.75rem;
    font-weight: 700;
    letter-spacing: 0.03em;
  }
  .badge.ok { background: var(--ok-bg); color: var(--ok-fg); }
  .badge.fail { background: var(--fail-bg); color: var(--fail-fg); }
  .badge.warn { background: var(--warn-bg); color: var(--warn-fg); }
  .badge.info { background: #172554; color: #93c5fd; }
  details summary { cursor: pointer; font-weight: 600; color: var(--accent); }
  pre {
    background: #070a0e;
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 12px;
    overflow-x: auto;
    font-size: 0.82rem;
  }
</style>
</head>
<body>
<div class="container">
"#,
    );

    let _ = write!(
        out,
        "<header><div><h1>agent-android Diagnostic Report</h1><div class=\"muted mono\">Generated: {}</div></div><div>{}</div></header>",
        escape_html(generated_at),
        status_badge(overall_ok, None),
    );

    let _ = write!(
        out,
        "<div class=\"summary-grid\">\
         <div class=\"stat\"><div class=\"stat-label\">Overall Status</div><div class=\"stat-val\">{}</div></div>\
         <div class=\"stat\"><div class=\"stat-label\">adbd PID</div><div class=\"stat-val mono\">{}</div></div>\
         <div class=\"stat\"><div class=\"stat-label\">Recent Events</div><div class=\"stat-val mono\">{event_count}</div></div>\
         <div class=\"stat\"><div class=\"stat-label\">Capabilities</div><div class=\"stat-val mono\">{}</div></div>\
         </div>",
        status_badge(overall_ok, None),
        escape_html(&adbd_pid),
        capabilities
            .and_then(Value::as_object)
            .map(|m| format!("{} keys", m.len()))
            .unwrap_or_else(|| "—".into()),
    );

    out.push_str(&render_checks_section("Host Checks", host_checks));
    if extra_doctor_checks.is_some() {
        out.push_str(&render_checks_section("Doctor Checks", extra_doctor_checks));
    }
    out.push_str(&render_checks_section(
        "Device & Helper Checks",
        device_checks,
    ));
    out.push_str(&render_checks_section(
        "Helper Startup Timings",
        startup_timings,
    ));
    out.push_str(&render_checks_section("Settings Journal", settings_journal));
    out.push_str(&render_events_section(
        "Recent Audit & Execution Journal Events",
        recent_events,
    ));

    let _ = write!(
        out,
        "<section class=\"card\"><details><summary>Raw Redacted JSON</summary><pre class=\"mono\">{}</pre></details></section>",
        escape_html(&pretty_json),
    );

    out.push_str("</div></body></html>\n");
    out
}

/// Escape JSON for safe embedding inside `<script>` tags (neutralizing `</script>`, `<`, `>`, `&`,
/// and Unicode line separators).
fn escape_json_for_script(raw_json: &str) -> String {
    let mut out = String::with_capacity(raw_json.len());
    for ch in raw_json.chars() {
        match ch {
            '<' => out.push_str("\\u003c"),
            '>' => out.push_str("\\u003e"),
            '&' => out.push_str("\\u0026"),
            '\u{2028}' => out.push_str("\\u2028"),
            '\u{2029}' => out.push_str("\\u2029"),
            other => out.push(other),
        }
    }
    out
}

fn format_hex_trace_id(entries: &[JournalEntry]) -> String {
    let seed = entries
        .first()
        .map_or(1u64, |e| e.timestamp_ms ^ e.seq.rotate_left(17));
    let tail = entries
        .last()
        .map_or(0u64, |e| e.seq ^ e.duration_ms.rotate_left(7));
    format!("{seed:016x}{tail:016x}")
}

/// Build an OTLP/JSON `resourceSpans` trace export from redacted [`JournalEntry`] items.
///
/// Safe for `--otel-out`: only redacted metadata (`action`, `outcome`, `target`, `package`,
/// `control_epoch`, `request_id`, `args_summary`, `ax_diff_summary`, `error_code`) is emitted;
/// raw typed text, secrets, and base64 thumbnails are never exported as trace attributes.
pub fn build_otel_trace_json(entries: &[JournalEntry], service_name: &str) -> Value {
    let trace_id = format_hex_trace_id(entries);
    let svc = if service_name.trim().is_empty() {
        "agent-android"
    } else {
        service_name.trim()
    };

    let spans: Vec<Value> = entries
        .iter()
        .map(|entry| {
            let start_ns = u128::from(entry.timestamp_ms) * 1_000_000;
            let end_ns = u128::from(entry.timestamp_ms.saturating_add(entry.duration_ms)) * 1_000_000;
            let span_id = format!("{:016x}", entry.seq.max(1));

            let mut attrs = vec![
                json!({ "key": "agent_android.seq", "value": { "intValue": entry.seq.to_string() } }),
                json!({ "key": "agent_android.outcome", "value": { "stringValue": entry.outcome.as_str() } }),
                json!({ "key": "agent_android.duration_ms", "value": { "intValue": entry.duration_ms.to_string() } }),
            ];
            if let Some(ref target) = entry.target {
                attrs.push(json!({ "key": "agent_android.target", "value": { "stringValue": target } }));
            }
            if let Some(ref pkg) = entry.package {
                attrs.push(json!({ "key": "agent_android.package", "value": { "stringValue": pkg } }));
            }
            if let Some(epoch) = entry.control_epoch {
                attrs.push(json!({ "key": "agent_android.control_epoch", "value": { "intValue": epoch.to_string() } }));
            }
            if let Some(ref req_id) = entry.request_id {
                attrs.push(json!({ "key": "agent_android.request_id", "value": { "stringValue": req_id } }));
            }
            if let Some(ref args_sum) = entry.args_summary {
                attrs.push(json!({ "key": "agent_android.args_summary", "value": { "stringValue": args_sum } }));
            }
            if let Some(ref diff_sum) = entry.ax_diff_summary {
                attrs.push(json!({ "key": "agent_android.ax_diff_summary", "value": { "stringValue": diff_sum } }));
            }
            if let Some(ref err_code) = entry.error_code {
                attrs.push(json!({ "key": "agent_android.error_code", "value": { "stringValue": err_code } }));
            }

            let status = match entry.outcome {
                Outcome::Done if entry.error_code.is_none() => json!({ "code": 1 }),
                _ => json!({
                    "code": 2,
                    "message": entry.error_code.as_deref().unwrap_or(entry.outcome.as_str()),
                }),
            };

            json!({
                "traceId": trace_id,
                "spanId": span_id,
                "name": entry.action,
                "kind": 3,
                "startTimeUnixNano": start_ns.to_string(),
                "endTimeUnixNano": end_ns.to_string(),
                "attributes": attrs,
                "status": status,
            })
        })
        .collect();

    json!({
        "resourceSpans": [{
            "resource": {
                "attributes": [
                    { "key": "service.name", "value": { "stringValue": svc } },
                    { "key": "service.version", "value": { "stringValue": env!("CARGO_PKG_VERSION") } }
                ]
            },
            "scopeSpans": [{
                "scope": {
                    "name": "agent-android",
                    "version": env!("CARGO_PKG_VERSION")
                },
                "spans": spans
            }]
        }]
    })
}

/// Render an interactive self-contained dark-mode step-replay timeline HTML report from redacted
/// [`JournalEntry`] items and an optional diagnostic `bundle`.
///
/// Features zero external CDN assets, interactive scrubber, outcome/action filter pills,
/// latency waterfall bars, redacted args drawer, and strict HTML + `</` JSON escaping.
pub fn render_timeline_html(entries: &[JournalEntry], bundle: Option<&Value>) -> String {
    let total = entries.len();
    let done_count = entries
        .iter()
        .filter(|e| e.outcome == Outcome::Done && e.error_code.is_none())
        .count();
    let unknown_count = entries
        .iter()
        .filter(|e| e.outcome == Outcome::Unknown)
        .count();
    let failure_count = entries
        .iter()
        .filter(|e| e.outcome != Outcome::Done || e.error_code.is_some())
        .count();
    let max_dur_ms = entries
        .iter()
        .map(|e| e.duration_ms)
        .max()
        .unwrap_or(1)
        .max(1);
    let generated_at = bundle
        .and_then(|b| b.get("generated_at"))
        .and_then(Value::as_str)
        .unwrap_or("live-session");

    let payload = json!({
        "generated_at": generated_at,
        "entries": entries,
        "bundle_summary": bundle.map(|b| json!({
            "taint": b.get("taint").cloned().unwrap_or(Value::Null),
            "adbd_pid": b.get("adbd_pid").cloned().unwrap_or(Value::Null),
        })),
    });
    let safe_json =
        escape_json_for_script(&serde_json::to_string(&payload).unwrap_or_else(|_| "{}".into()));

    let mut out = String::with_capacity(8192);
    out.push_str(
        r#"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>agent-android Execution Timeline</title>
<style>
  :root {
    color-scheme: dark;
    --bg: #0b0f14;
    --card: #121821;
    --border: #232d3b;
    --text: #e6edf3;
    --muted: #8b9bb0;
    --accent: #3A5CFF;
    --accent-soft: rgba(58, 92, 255, 0.18);
    --ok: #34d399;
    --ok-bg: #0d3324;
    --warn: #fbbf24;
    --warn-bg: #3b2a0f;
    --fail: #f87171;
    --fail-bg: #3b1219;
  }
  * { box-sizing: border-box; }
  body {
    margin: 0;
    padding: 20px;
    background: var(--bg);
    color: var(--text);
    font-family: ui-sans-serif, system-ui, -apple-system, Segoe UI, Roboto, sans-serif;
    line-height: 1.45;
  }
  .wrap { max-width: 1200px; margin: 0 auto; }
  header {
    display: flex;
    flex-wrap: wrap;
    justify-content: space-between;
    align-items: center;
    gap: 12px;
    margin-bottom: 16px;
    padding-bottom: 12px;
    border-bottom: 1px solid var(--border);
  }
  h1 { margin: 0; font-size: 1.35rem; }
  .mono { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; word-break: break-word; }
  .muted { color: var(--muted); }
  .card {
    background: var(--card);
    border: 1px solid var(--border);
    border-radius: 10px;
    padding: 14px 16px;
    margin-bottom: 14px;
  }
  .controls { display: flex; flex-wrap: wrap; gap: 10px; align-items: center; }
  .scrubber { flex: 1; min-width: 200px; accent-color: var(--accent); }
  .btn {
    background: #1b2432;
    color: var(--text);
    border: 1px solid var(--border);
    border-radius: 7px;
    padding: 6px 11px;
    cursor: pointer;
    font-size: 0.85rem;
  }
  .btn:hover { border-color: var(--accent); }
  .pills { display: flex; flex-wrap: wrap; gap: 6px; margin-top: 10px; }
  .pill {
    background: #161e2a;
    color: var(--muted);
    border: 1px solid var(--border);
    border-radius: 999px;
    padding: 4px 10px;
    font-size: 0.78rem;
    cursor: pointer;
  }
  .pill.active { background: var(--accent-soft); color: #dbeafe; border-color: var(--accent); }
  .grid { display: grid; grid-template-columns: 1.4fr 1fr; gap: 14px; }
  @media (max-width: 860px) { .grid { grid-template-columns: 1fr; } }
  .row {
    display: grid;
    grid-template-columns: 56px 46px 120px 84px 72px 1fr 72px;
    gap: 8px;
    align-items: center;
    padding: 7px 8px;
    border-bottom: 1px solid var(--border);
    cursor: pointer;
    font-size: 0.84rem;
  }
  .row:hover, .row.selected { background: rgba(58, 92, 255, 0.14); }
  .mini-thumb { width: 40px; height: 28px; object-fit: cover; border-radius: 4px; border: 1px solid var(--border); background: #0a0e14; }
  .diff-badge { display: inline-block; padding: 1px 6px; border-radius: 6px; font-size: 0.7rem; background: #161e2a; color: #93c5fd; border: 1px solid var(--border); }
  .sparkline-wrap { margin-bottom: 10px; padding: 8px 10px; background: #0a0e14; border: 1px solid var(--border); border-radius: 8px; }
  .kpi-row { display: flex; flex-wrap: wrap; gap: 10px; margin-top: 8px; font-size: 0.78rem; }
  .kpi { background: #161e2a; border: 1px solid var(--border); border-radius: 6px; padding: 3px 8px; }
  .bar-track { height: 10px; background: #0a0e14; border-radius: 5px; overflow: hidden; }
  .bar-fill { height: 100%; background: var(--accent); border-radius: 5px; }
  .bar-fill.unknown { background: var(--fail); }
  .bar-fill.not_sent { background: var(--warn); }
  .badge { display: inline-block; padding: 2px 7px; border-radius: 999px; font-size: 0.72rem; font-weight: 700; }
  .badge.done { background: var(--ok-bg); color: var(--ok); }
  .badge.not_sent { background: var(--warn-bg); color: var(--warn); }
  .badge.unknown { background: var(--fail-bg); color: var(--fail); }
  .kv { display: grid; grid-template-columns: 120px 1fr; gap: 6px 10px; font-size: 0.84rem; }
  .thumb { max-width: 100%; border-radius: 8px; border: 1px solid var(--border); margin-top: 10px; display: none; }
</style>
</head>
<body>
<div class="wrap">
"#,
    );

    let pass_rate_pct = if total == 0 {
        0.0
    } else {
        ((done_count as f64 / total as f64) * 1000.0).round() / 10.0
    };
    let thumb_count = entries.iter().filter(|e| e.thumbnail_b64.is_some()).count();
    let spark_svg = {
        let width = 320usize;
        let height = 38usize;
        let shown = if entries.len() > 80 {
            &entries[entries.len() - 80..]
        } else {
            entries
        };
        let n = shown.len().max(1);
        let max_d = shown
            .iter()
            .map(|e| e.duration_ms)
            .max()
            .unwrap_or(1)
            .max(1) as f64;
        let bar_w = ((width as f64) / (n as f64)).clamp(3.0, 24.0);
        let mut rects = String::new();
        for (idx, e) in shown.iter().enumerate() {
            let h = ((e.duration_ms as f64 / max_d) * (height as f64 - 4.0)).max(2.0);
            let x = (idx as f64) * bar_w;
            let y = (height as f64) - h;
            let fill = match e.outcome {
                Outcome::Done if e.error_code.is_none() => "#38bdf8",
                Outcome::Done => "#fbbf24",
                Outcome::NotSent => "#fbbf24",
                Outcome::Unknown => "#f87171",
            };
            let _ = write!(
                rects,
                "<rect x=\"{x:.1}\" y=\"{y:.1}\" width=\"{:.1}\" height=\"{h:.1}\" rx=\"1.5\" fill=\"{fill}\"/>",
                (bar_w - 1.5).max(1.5)
            );
        }
        format!(
            "<svg class=\"latency-sparkline\" viewBox=\"0 0 {width} {height}\" width=\"100%\" height=\"{height}\" role=\"img\" aria-label=\"Step latency sparkline\">{rects}</svg>"
        )
    };

    let _ = write!(
        out,
        "<header><div><h1>agent-android Step-Replay Timeline</h1><div class=\"muted mono\">Generated: {} · Steps: {total} (done: {done_count}, unknown: {unknown_count}, max: {max_dur_ms} ms)</div><div class=\"kpi-row mono\"><span class=\"kpi\">pass_rate={pass_rate_pct:.1}%</span><span class=\"kpi\">thumbnails={thumb_count}</span><span class=\"kpi\">junit_failures={failure_count}</span></div></div></header>",
        escape_html(generated_at)
    );

    out.push_str(
        r#"<section class="card">
  <div class="controls">
    <button type="button" class="btn" id="prev-btn">Prev</button>
    <button type="button" class="btn" id="play-btn">Play</button>
    <button type="button" class="btn" id="next-btn">Next</button>
    <input type="range" class="scrubber" id="scrubber" min="0" max="0" value="0">
    <span class="mono muted" id="step-counter">0 / 0</span>
  </div>
  <div class="pills" id="outcome-pills">
    <button type="button" class="pill active" data-outcome="all">All Outcomes</button>
    <button type="button" class="pill" data-outcome="done">done</button>
    <button type="button" class="pill" data-outcome="not_sent">not_sent</button>
    <button type="button" class="pill" data-outcome="unknown">unknown</button>
  </div>
  <div class="pills" id="action-pills"></div>
</section>
<div class="grid">
  <section class="card">
    <h2 style="margin:0 0 10px 0;font-size:1rem">Latency Waterfall</h2>
"#,
    );
    let _ = writeln!(out, "    <div class=\"sparkline-wrap\">{spark_svg}</div>");
    out.push_str(
        r#"    <div id="waterfall"></div>
  </section>
  <aside class="card" id="drawer">
    <h2 style="margin:0 0 10px 0;font-size:1rem">Redacted Step Inspector</h2>
    <div class="kv" id="drawer-kv"></div>
    <img id="drawer-thumb" class="thumb" alt="Step thumbnail">
  </aside>
</div>
"#,
    );

    let _ = writeln!(
        out,
        "<script id=\"timeline-data\" type=\"application/json\">{safe_json}</script>"
    );

    out.push_str(
        r##"<script>
(() => {
  const dataEl = document.getElementById("timeline-data");
  const payload = JSON.parse(dataEl.textContent || "{}");
  const allEntries = Array.isArray(payload.entries) ? payload.entries : [];
  let outcomeFilter = "all";
  let actionFilter = "all";
  let filtered = allEntries.slice();
  let selectedIdx = 0;
  let timer = null;

  const scrubber = document.getElementById("scrubber");
  const counter = document.getElementById("step-counter");
  const waterfall = document.getElementById("waterfall");
  const drawerKv = document.getElementById("drawer-kv");
  const drawerThumb = document.getElementById("drawer-thumb");
  const actionPills = document.getElementById("action-pills");
  const playBtn = document.getElementById("play-btn");

  const uniqueActions = Array.from(new Set(allEntries.map(e => String(e.action || "")).filter(Boolean)));
  const mkActionPill = (label, val) => {
    const b = document.createElement("button");
    b.type = "button";
    b.className = "pill" + (val === "all" ? " active" : "");
    b.dataset.action = val;
    b.textContent = label;
    b.addEventListener("click", () => {
      actionFilter = val;
      for (const p of actionPills.querySelectorAll(".pill")) {
        p.classList.toggle("active", p.dataset.action === val);
      }
      applyFilter();
    });
    actionPills.appendChild(b);
  };
  mkActionPill("All Actions", "all");
  for (const act of uniqueActions) mkActionPill(act, act);

  for (const p of document.getElementById("outcome-pills").querySelectorAll(".pill")) {
    p.addEventListener("click", () => {
      outcomeFilter = p.dataset.outcome;
      for (const o of document.getElementById("outcome-pills").querySelectorAll(".pill")) {
        o.classList.toggle("active", o.dataset.outcome === outcomeFilter);
      }
      applyFilter();
    });
  }

  function applyFilter() {
    filtered = allEntries.filter(e =>
      (outcomeFilter === "all" || e.outcome === outcomeFilter) &&
      (actionFilter === "all" || e.action === actionFilter)
    );
    selectedIdx = 0;
    scrubber.max = String(Math.max(0, filtered.length - 1));
    scrubber.value = "0";
    render();
  }

  function renderDrawer(entry) {
    drawerKv.textContent = "";
    drawerThumb.style.display = "none";
    drawerThumb.removeAttribute("src");
    if (!entry) {
      const m = document.createElement("div");
      m.className = "muted";
      m.textContent = "No steps match the active filter.";
      drawerKv.appendChild(m);
      return;
    }
    const fields = [
      ["seq", entry.seq],
      ["action", entry.action],
      ["outcome", entry.outcome],
      ["duration_ms", (entry.duration_ms ?? 0) + " ms"],
      ["target", entry.target || "—"],
      ["package", entry.package || "—"],
      ["control_epoch", entry.control_epoch ?? "—"],
      ["request_id", entry.request_id || "—"],
      ["args_summary", entry.args_summary || "—"],
      ["ax_diff_summary", entry.ax_diff_summary || "—"],
      ["error_code", entry.error_code || "—"]
    ];
    for (const [k, v] of fields) {
      const kd = document.createElement("div");
      kd.className = "muted mono";
      kd.textContent = String(k);
      const vd = document.createElement("div");
      vd.className = "mono";
      vd.textContent = String(v);
      drawerKv.appendChild(kd);
      drawerKv.appendChild(vd);
    }
    if (typeof entry.thumbnail_b64 === "string" && /^[A-Za-z0-9+/=]+$/.test(entry.thumbnail_b64)) {
      drawerThumb.src = "data:image/jpeg;base64," + entry.thumbnail_b64;
      drawerThumb.style.display = "block";
    }
  }

  function render() {
    waterfall.textContent = "";
    const maxDur = Math.max(1, ...filtered.map(e => Number(e.duration_ms || 0)));
    filtered.forEach((entry, idx) => {
      const row = document.createElement("div");
      row.className = "row" + (idx === selectedIdx ? " selected" : "");
      const seqEl = document.createElement("span");
      seqEl.className = "mono muted";
      seqEl.textContent = "#" + String(entry.seq);
      const thumbEl = document.createElement("span");
      if (typeof entry.thumbnail_b64 === "string" && /^[A-Za-z0-9+/=]+$/.test(entry.thumbnail_b64)) {
        const img = document.createElement("img");
        img.className = "mini-thumb";
        img.alt = "step #" + String(entry.seq);
        img.src = "data:image/jpeg;base64," + entry.thumbnail_b64;
        thumbEl.appendChild(img);
      } else {
        thumbEl.className = "mono muted";
        thumbEl.textContent = "—";
      }
      const actEl = document.createElement("span");
      actEl.className = "mono";
      actEl.textContent = String(entry.action || "");
      const outEl = document.createElement("span");
      outEl.className = "badge " + String(entry.outcome || "unknown");
      outEl.textContent = String(entry.outcome || "unknown");
      const diffEl = document.createElement("span");
      if (entry.ax_diff_summary) {
        diffEl.className = "diff-badge mono";
        diffEl.textContent = String(entry.ax_diff_summary);
      } else {
        diffEl.className = "mono muted";
        diffEl.textContent = "—";
      }
      const track = document.createElement("div");
      track.className = "bar-track";
      const fill = document.createElement("div");
      fill.className = "bar-fill " + String(entry.outcome || "done");
      const pct = Math.max(4, Math.min(100, Math.round((Number(entry.duration_ms || 0) / maxDur) * 100)));
      fill.style.width = pct + "%";
      track.appendChild(fill);
      const durEl = document.createElement("span");
      durEl.className = "mono muted";
      durEl.textContent = String(entry.duration_ms ?? 0) + "ms";
      row.append(seqEl, thumbEl, actEl, outEl, diffEl, track, durEl);
      row.addEventListener("click", () => {
        selectedIdx = idx;
        scrubber.value = String(idx);
        render();
      });
      waterfall.appendChild(row);
    });
    counter.textContent = filtered.length ? ((selectedIdx + 1) + " / " + filtered.length) : "0 / 0";
    renderDrawer(filtered[selectedIdx] || null);
  }

  scrubber.addEventListener("input", () => {
    selectedIdx = Number(scrubber.value) || 0;
    render();
  });
  document.getElementById("prev-btn").addEventListener("click", () => {
    if (selectedIdx > 0) { selectedIdx--; scrubber.value = String(selectedIdx); render(); }
  });
  document.getElementById("next-btn").addEventListener("click", () => {
    if (selectedIdx + 1 < filtered.length) { selectedIdx++; scrubber.value = String(selectedIdx); render(); }
  });
  playBtn.addEventListener("click", () => {
    if (timer) { clearInterval(timer); timer = null; playBtn.textContent = "Play"; return; }
    if (!filtered.length) return;
    playBtn.textContent = "Pause";
    timer = setInterval(() => {
      if (selectedIdx + 1 >= filtered.length) {
        clearInterval(timer); timer = null; playBtn.textContent = "Play"; return;
      }
      selectedIdx++;
      scrubber.value = String(selectedIdx);
      render();
    }, 650);
  });

  applyFilter();
})();
</script>
</div></body></html>
"##,
    );
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn html_report_renders_sections_and_escapes_xss_payloads() {
        let xss = "<script>alert('xss')</script><img src=x onerror=\"boom()\"> & 'quotes'";
        let bundle = json!({
            "generated_at": "2026-12-08T12:00:00Z",
            "adbd_pid": 4242,
            "doctor": {
                "ok": true,
                "host": [
                    { "name": xss, "ok": true, "detail": "host check ok" }
                ],
                "device": {
                    "model": xss,
                    "android_version": "14"
                }
            },
            "helper_startup_timings": {
                "dex_push_ms": 12,
                "ready_ms": 84
            },
            "settings_journal": {
                "stay_on_while_plugged_in": "7"
            },
            "recent_events": [
                {
                    "seq": 1,
                    "action": "tap",
                    "outcome": "done",
                    "package": "com.example.app",
                    "target": xss,
                    "duration_ms": 18
                }
            ],
            "capabilities": {
                "direct_adb": true
            }
        });

        let html = render_diagnose_html(&bundle);
        assert!(html.contains("<!DOCTYPE html>"));
        assert!(html.contains("Host Checks"));
        assert!(html.contains("Device &amp; Helper Checks"));
        assert!(html.contains("Helper Startup Timings"));
        assert!(html.contains("Settings Journal"));
        assert!(html.contains("Recent Audit &amp; Execution Journal Events"));
        assert!(html.contains("Raw Redacted JSON"));
        assert!(html.contains("4242"));

        // Crucial XSS guarantees: zero raw <script>, <img, or unescaped attributes/quotes
        assert!(!html.contains("<script>"));
        assert!(!html.contains("<img "));
        assert!(html.contains("&lt;script&gt;alert(&#39;xss&#39;)&lt;/script&gt;"));
        assert!(
            html.contains("&lt;img src=x onerror=&quot;boom()&quot;&gt; &amp; &#39;quotes&#39;")
        );
    }

    #[test]
    fn timeline_html_and_otel_trace_export_escape_xss_and_format_spans() {
        let xss_target = "</script><script>alert('xss')</script>";
        let entries = vec![
            JournalEntry {
                seq: 1,
                timestamp_ms: 1_700_000_000_000,
                action: "observe".into(),
                target: Some(xss_target.into()),
                package: Some("com.example.app".into()),
                outcome: Outcome::Done,
                control_epoch: Some(2),
                duration_ms: 45,
                error_code: None,
                request_id: Some("req-1".into()),
                args_summary: Some("elements_mode=auto".into()),
                ax_diff_summary: Some("+2/-0".into()),
                thumbnail_b64: None,
            },
            JournalEntry {
                seq: 2,
                timestamp_ms: 1_700_000_000_100,
                action: "tap".into(),
                target: Some("@e1".into()),
                package: Some("com.example.app".into()),
                outcome: Outcome::Unknown,
                control_epoch: Some(2),
                duration_ms: 120,
                error_code: Some("INPUT_TRANSPORT_ERROR".into()),
                request_id: Some("req-2".into()),
                args_summary: Some("ref=@e1".into()),
                ax_diff_summary: None,
                thumbnail_b64: None,
            },
        ];

        let html = render_timeline_html(&entries, Some(&json!({ "generated_at": xss_target })));
        assert!(html.contains("<!DOCTYPE html>"));
        assert!(html.contains("id=\"scrubber\""));
        assert!(html.contains("id=\"outcome-pills\""));
        assert!(html.contains("Latency Waterfall"));
        assert!(html.contains("Redacted Step Inspector"));
        assert!(html.contains("latency-sparkline"));
        assert!(html.contains("mini-thumb"));
        assert!(html.contains("diff-badge"));
        assert!(html.contains("pass_rate=50.0%"));
        // Embedded JSON and header must neutralize `</script>` breakout attempts
        assert!(!html.contains(xss_target));
        assert!(html.contains("\\u003c/script\\u003e\\u003cscript\\u003e"));
        assert!(!html.contains("https://"));

        let otel = build_otel_trace_json(&entries, "agent-android-test");
        let rs = otel["resourceSpans"].as_array().unwrap();
        assert_eq!(rs.len(), 1);
        assert_eq!(
            rs[0]["resource"]["attributes"][0]["value"]["stringValue"],
            "agent-android-test"
        );
        let spans = rs[0]["scopeSpans"][0]["spans"].as_array().unwrap();
        assert_eq!(spans.len(), 2);
        assert_eq!(spans[0]["name"], "observe");
        assert_eq!(spans[0]["status"]["code"], 1);
        assert_eq!(spans[1]["name"], "tap");
        assert_eq!(spans[1]["status"]["code"], 2);
        assert_eq!(spans[1]["status"]["message"], "INPUT_TRANSPORT_ERROR");
    }

    #[test]
    fn diagnose_html_renders_doctor_checks_alongside_doctor_host() {
        let bundle = json!({
            "generated_at": "2026-12-09T00:00:00Z",
            "doctor": {
                "ok": true,
                "host": { "os": "linux", "arch": "x86_64" },
                "checks": { "adb_found": true, "tesseract_found": false, "scrcpy_found": true }
            }
        });
        let html = render_diagnose_html(&bundle);
        assert!(html.contains("Host Checks"));
        assert!(html.contains("Doctor Checks"));
        assert!(html.contains("adb_found"));
        assert!(html.contains("tesseract_found"));
        assert!(html.contains("scrcpy_found"));
        assert!(html.contains("x86_64"));
    }

    #[test]
    fn timeline_sparkline_plots_latest_80_and_counts_not_sent_and_error_code_failures() {
        let mut entries = Vec::new();
        for i in 1..=100u64 {
            // First 20 entries are Done with 10ms; last 80 include NotSent and Done+error_code.
            let (outcome, error_code, dur) = if i == 99 {
                (Outcome::NotSent, Some("CONTROL_DISABLED".into()), 50)
            } else if i == 100 {
                (Outcome::Done, Some("SOFT_ERROR".into()), 200)
            } else {
                (Outcome::Done, None, 10)
            };
            entries.push(JournalEntry {
                seq: i,
                timestamp_ms: 1_700_000_000_000 + i * 10,
                action: "tap".into(),
                target: Some(format!("step-{i}")),
                package: Some("com.example.app".into()),
                outcome,
                control_epoch: Some(1),
                duration_ms: dur,
                error_code,
                request_id: None,
                args_summary: None,
                ax_diff_summary: None,
                thumbnail_b64: None,
            });
        }

        let html = render_timeline_html(&entries, None);
        // 2 failures: entry #99 (NotSent) and entry #100 (Done with error_code)
        assert!(html.contains("junit_failures=2"), "html={html}");
        assert!(html.contains("pass_rate=98.0%"), "html={html}");
        // Sparkline should have 80 rects with bar_w = 320 / 80 = 4.0 -> rect width = 2.5
        // and the last rect (#100, dur=200) at x = 79 * 4.0 = 316.0 with yellow fill
        assert_eq!(html.matches("<rect ").count(), 80);
        assert!(html.contains("x=\"316.0\""));
        assert!(html.contains("width=\"2.5\""));
        assert!(html.contains("fill=\"#fbbf24\""));
    }
}
