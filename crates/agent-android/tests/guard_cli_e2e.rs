#![forbid(unsafe_code)]

use std::process::Command;

use serde_json::{Value, json};
use tempfile::TempDir;

fn cli_bin() -> &'static str {
    env!("CARGO_BIN_EXE_agent-android")
}

#[test]
fn action_guard_allows_valid_and_blocks_replay_and_alternating_loops() {
    let tmp = TempDir::new().unwrap();

    // 1. Valid non-repeating sequence
    let valid_path = tmp.path().join("valid.json");
    std::fs::write(
        &valid_path,
        json!({
            "screen": { "package": "com.example.shop", "title": "Cart", "labels": ["Order history"] },
            "events": [
                { "sequence": 1, "timestamp_ms": 100, "kind": "tap", "x": 100, "y": 200 },
                { "sequence": 2, "timestamp_ms": 250, "kind": "scroll", "dx": 0, "dy": 300 },
                { "sequence": 3, "timestamp_ms": 400, "kind": "tap", "x": 150, "y": 250 }
            ]
        })
        .to_string(),
    )
    .unwrap();

    let ok = Command::new(cli_bin())
        .env("AGENT_ANDROID_RUNTIME_DIR", tmp.path())
        .args(["action-guard", "check", "--stream", valid_path.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(ok.status.success(), "stdout: {}", String::from_utf8_lossy(&ok.stdout));
    let ok_v: Value = serde_json::from_slice(&ok.stdout).unwrap();
    assert_eq!(ok_v["allowed"], true);

    // 2. Sequence replay regression blocked (exit 3)
    let replay_path = tmp.path().join("replay.json");
    std::fs::write(
        &replay_path,
        json!({
            "screen": { "package": "com.example.shop", "labels": [] },
            "events": [
                { "sequence": 5, "timestamp_ms": 100, "kind": "tap", "x": 10, "y": 20 },
                { "sequence": 5, "timestamp_ms": 200, "kind": "tap", "x": 30, "y": 40 }
            ]
        })
        .to_string(),
    )
    .unwrap();
    let rep = Command::new(cli_bin())
        .env("AGENT_ANDROID_RUNTIME_DIR", tmp.path())
        .args(["action-guard", "check", "--stream", replay_path.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(rep.status.code(), Some(3));

    // 3. A-B-A-B alternating oscillation loop blocked (exit 3)
    let alt_path = tmp.path().join("alternating.json");
    std::fs::write(
        &alt_path,
        json!({
            "screen": { "package": "com.example.shop", "labels": [] },
            "events": [
                { "sequence": 1, "timestamp_ms": 100, "kind": "tap", "x": 10, "y": 20 },
                { "sequence": 2, "timestamp_ms": 200, "kind": "tap", "x": 90, "y": 90 },
                { "sequence": 3, "timestamp_ms": 300, "kind": "tap", "x": 10, "y": 20 },
                { "sequence": 4, "timestamp_ms": 400, "kind": "tap", "x": 90, "y": 90 },
                { "sequence": 5, "timestamp_ms": 500, "kind": "tap", "x": 10, "y": 20 },
                { "sequence": 6, "timestamp_ms": 600, "kind": "tap", "x": 90, "y": 90 }
            ]
        })
        .to_string(),
    )
    .unwrap();
    let alt = Command::new(cli_bin())
        .env("AGENT_ANDROID_RUNTIME_DIR", tmp.path())
        .args(["action-guard", "check", "--stream", alt_path.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(alt.status.code(), Some(3));

    // 4. A checkout button on screen halts even for an otherwise valid sequence (exit 3)
    let checkout_path = tmp.path().join("checkout.json");
    std::fs::write(
        &checkout_path,
        json!({
            "screen": { "package": "com.example.shop", "title": "Cart", "labels": ["Checkout"] },
            "events": [{ "sequence": 1, "timestamp_ms": 100, "kind": "tap", "x": 100, "y": 200 }]
        })
        .to_string(),
    )
    .unwrap();
    let checkout = Command::new(cli_bin())
        .env("AGENT_ANDROID_RUNTIME_DIR", tmp.path())
        .args(["action-guard", "check", "--stream", checkout_path.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(checkout.status.code(), Some(3));

    // 5. Malformed JSON fails cleanly
    let bad_path = tmp.path().join("bad.json");
    std::fs::write(&bad_path, "{not-valid-json").unwrap();
    let bad = Command::new(cli_bin())
        .env("AGENT_ANDROID_RUNTIME_DIR", tmp.path())
        .args(["action-guard", "check", "--stream", bad_path.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(!bad.status.success());
}
