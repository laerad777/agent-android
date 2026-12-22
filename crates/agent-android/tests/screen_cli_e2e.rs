#![forbid(unsafe_code)]

use std::process::Command;

use serde_json::{Value, json};
use tempfile::TempDir;

fn cli_bin() -> &'static str {
    env!("CARGO_BIN_EXE_agent-android")
}

#[test]
fn screen_diff_redacts_pii_preserves_waybill_and_forbids_opt_out() {
    let tmp = TempDir::new().unwrap();
    let before = tmp.path().join("before.json");
    let after = tmp.path().join("after.json");

    std::fs::write(
        &before,
        json!({
            "class": "android.widget.FrameLayout",
            "children": [{ "text": "Order 60249-9434-7809" }]
        })
        .to_string(),
    )
    .unwrap();
    std::fs::write(
        &after,
        json!({
            "class": "android.widget.FrameLayout",
            "children": [
                { "text": "Order 60249-9434-7809" },
                { "text": "Phone 010-1234-5678 Safe 0507-0000-1234 Token sk-1234567890abcdef123456" }
            ]
        })
        .to_string(),
    )
    .unwrap();

    let out = Command::new(cli_bin())
        .env("AGENT_ANDROID_RUNTIME_DIR", tmp.path())
        .args([
            "screen",
            "diff",
            "--before",
            before.to_str().unwrap(),
            "--after",
            after.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(out.status.success(), "stdout: {}", String::from_utf8_lossy(&out.stdout));
    let v: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["redacted"], true);
    let diff_json = v["diff"].to_string();
    assert!(diff_json.contains("60249-9434-7809") || v["diff"]["added_count"] == 1, "diff: {diff_json}");
    assert!(!diff_json.contains("010-1234-5678"));
    assert!(!diff_json.contains("0507-0000-1234"));
    assert!(!diff_json.contains("sk-1234567890abcdef123456"));

    // Opt-out --redact false must fail closed
    let opt_out = Command::new(cli_bin())
        .env("AGENT_ANDROID_RUNTIME_DIR", tmp.path())
        .args([
            "screen",
            "diff",
            "--before",
            before.to_str().unwrap(),
            "--after",
            after.to_str().unwrap(),
            "--redact",
            "false",
        ])
        .output()
        .unwrap();
    assert_eq!(opt_out.status.code(), Some(3));
    let err_v: Value = serde_json::from_slice(&opt_out.stdout).unwrap();
    assert_eq!(err_v["error"], "REDACTION_REQUIRED");
}

#[test]
fn screen_guard_halts_on_human_verification_and_sensitive_screens() {
    let tmp = TempDir::new().unwrap();

    // Regression for feat/item287-policy-human-halt: human-verification / CAPTCHA halt
    for signal in [
        "Verify you are human",
        "Complete CAPTCHA challenge to continue",
        "Enter 6-digit OTP verification code",
    ] {
        let halt = Command::new(cli_bin())
            .env("AGENT_ANDROID_RUNTIME_DIR", tmp.path())
            .args(["screen", "guard", "--text", signal])
            .output()
            .unwrap();
        assert_eq!(
            halt.status.code(),
            Some(3),
            "expected exit 3 for '{signal}', got {:?}",
            halt.status.code()
        );
        let v: Value = serde_json::from_slice(&halt.stdout).unwrap();
        assert_eq!(v["error"], "HALT_HUMAN_REQUIRED");
    }

    // Benign screen passes
    let ok = Command::new(cli_bin())
        .env("AGENT_ANDROID_RUNTIME_DIR", tmp.path())
        .args(["screen", "guard", "--text", "Settings > Display > Brightness"])
        .output()
        .unwrap();
    assert!(ok.status.success());
    let ok_v: Value = serde_json::from_slice(&ok.stdout).unwrap();
    assert_eq!(ok_v["status"], "OK");
    assert_eq!(ok_v["halted"], false);
}

#[test]
fn screen_mask_enforces_ilux_parity() {
    let tmp = TempDir::new().unwrap();
    let out = Command::new(cli_bin())
        .env("AGENT_ANDROID_RUNTIME_DIR", tmp.path())
        .args([
            "screen",
            "mask",
            "--text",
            "Order 60249-9434-7809 | Authorization: Bearer tok123456789012 | 0507-0000-1234 | 900101-1234567",
        ])
        .output()
        .unwrap();
    assert!(out.status.success());
    let v: Value = serde_json::from_slice(&out.stdout).unwrap();
    let masked = v["redacted_text"].as_str().unwrap();
    assert!(masked.contains("60249-9434-7809"));
    assert!(!masked.contains("tok123456789012"));
    assert!(!masked.contains("0507-0000-1234"));
    assert!(!masked.contains("900101-1234567"));
}

/// Exit code of `screen guard` for a dump of `nodes`.
fn guard_xml(nodes: &str) -> Option<i32> {
    let tmp = TempDir::new().unwrap();
    let file = tmp.path().join("dump.xml");
    std::fs::write(&file, nodes).unwrap();
    Command::new(cli_bin())
        .env("AGENT_ANDROID_RUNTIME_DIR", tmp.path())
        .args(["screen", "guard", "--tree", file.to_str().unwrap()])
        .output()
        .unwrap()
        .status
        .code()
}

#[test]
fn screen_guard_reads_xml_as_strictly_as_json() {
    let field = r#"class="android.widget.EditText" package="com.example.app""#;
    let bounds = r#"bounds="[0,0][100,100]""#;
    for halted in [
        format!(r#"<hierarchy><node {field} password="true" {bounds}/></hierarchy>"#),
        format!(r#"<hierarchy><node {field} password="true"/></hierarchy>"#),
        format!(r#"<node {field} password="true"/>"#),
        format!(r#"<hierarchy><node {field} password='true' {bounds}/></hierarchy>"#),
        format!(r#"<hierarchy><node {field} text="&#44208;&#51228;" {bounds}/></hierarchy>"#),
        format!(r#"<hierarchy><node {field} text="&#xACB0;&#xC81C;" {bounds}/></hierarchy>"#),
        format!(r#"<hierarchy><node {field} content-desc="&#80;ay now" {bounds}/></hierarchy>"#),
        format!(r#"<hierarchy><node {field} hint="비밀번호" {bounds}/></hierarchy>"#),
        format!(r#"<hierarchy><node {field} text='결제' {bounds}/></hierarchy>"#),
        format!(
            r#"<hierarchy><node class="android.view.View" clickable="true" {bounds}><node {field} password="true" {bounds}/></node></hierarchy>"#
        ),
    ] {
        assert_eq!(guard_xml(&halted), Some(3), "{halted}");
    }
    let plain = format!(
        r#"<?xml version="1.0"?><hierarchy rotation="0"><node {field} password="false" text="Tom &amp; Jerry &#54648;" {bounds}/></hierarchy>"#
    );
    assert_eq!(guard_xml(&plain), Some(0));
    // A dump that cannot be read is an error, not a safe screen.
    assert_ne!(guard_xml(r#"<hierarchy><node text="unclosed"#), Some(0));
}

#[test]
fn screen_guard_joins_the_pieces_of_a_label_but_not_the_whole_screen() {
    let text = |t: &str, x: i32, y: i32| {
        format!(r#"<node text="{t}" class="android.widget.TextView" bounds="[{x},{y}][{},{}]"/>"#, x + 48, y + 60)
    };
    let row = |clickable: bool, texts: &str| {
        format!(r#"<node class="android.view.ViewGroup" clickable="{clickable}" bounds="[0,0][1080,2400]">{texts}</node>"#)
    };
    let button = row(true, &(text("결", 40, 300) + &text("제", 400, 300)));
    let word = row(false, &(text("송", 40, 300) + &text("금", 90, 300)));
    for page in [&button, &word] {
        let xml = format!("<hierarchy>{}</hierarchy>", row(false, &(text("홈", 40, 100) + page)));
        assert_eq!(guard_xml(&xml), Some(3), "{xml}");
    }
    let rows = row(true, &text("결", 40, 300)) + &row(true, &text("제", 40, 400));
    let columns = text("송", 40, 600) + &text("금", 600, 600);
    assert_eq!(guard_xml(&format!("<hierarchy>{}</hierarchy>", row(false, &(rows + &columns)))), Some(0));
}
