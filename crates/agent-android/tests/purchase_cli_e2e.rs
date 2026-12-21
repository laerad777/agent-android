#![forbid(unsafe_code)]

use std::process::Command;

use serde_json::{Value, json};
use tempfile::TempDir;

fn cli_bin() -> &'static str {
    env!("CARGO_BIN_EXE_agent-android")
}

#[test]
fn purchase_preflight_exact_and_plus_minus_one_won_and_idempotency() {
    let tmp = TempDir::new().unwrap();
    let ledger = tmp.path().join("idem.ledger");

    // 1. Exact won allows and writes confined 0600 ledger
    let allow = Command::new(cli_bin())
        .env("AGENT_ANDROID_RUNTIME_DIR", tmp.path())
        .args([
            "purchase",
            "preflight",
            "--ledger",
            ledger.to_str().unwrap(),
            "--target-won",
            "149000",
            "--ui-pay-won",
            "149000",
            "--buyer-id",
            "owner",
            "--device-serial",
            "S21-SYNTH",
            "--card-last4",
            "9905",
            "--card-label",
            "현대카드",
            "--safe-number-checked",
            "--quantity",
            "1",
            "--expected-quantity",
            "1",
            "--selected-option",
            "Black",
            "--expected-option",
            "Black",
            "--campaign-id",
            "camp-287",
            "--sku-option",
            "sku-black",
            "--line-seq",
            "1",
        ])
        .output()
        .unwrap();
    assert!(allow.status.success(), "stdout: {}", String::from_utf8_lossy(&allow.stdout));
    let v: Value = serde_json::from_slice(&allow.stdout).unwrap();
    assert_eq!(v["allowed"], true);
    assert!(ledger.is_file());

    // 2. Duplicate line_seq is blocked (exit 3)
    let dup = Command::new(cli_bin())
        .env("AGENT_ANDROID_RUNTIME_DIR", tmp.path())
        .args([
            "purchase",
            "preflight",
            "--ledger",
            ledger.to_str().unwrap(),
            "--target-won",
            "149000",
            "--ui-pay-won",
            "149000",
            "--buyer-id",
            "owner",
            "--device-serial",
            "S21-SYNTH",
            "--card-last4",
            "9905",
            "--card-label",
            "현대카드",
            "--safe-number-checked",
            "--quantity",
            "1",
            "--expected-quantity",
            "1",
            "--selected-option",
            "Black",
            "--expected-option",
            "Black",
            "--campaign-id",
            "camp-287",
            "--sku-option",
            "sku-black",
            "--line-seq",
            "1",
        ])
        .output()
        .unwrap();
    assert_eq!(dup.status.code(), Some(3));

    // 3. ±1 won mismatch is blocked (exit 3)
    for ui_won in ["148999", "149001"] {
        let mismatch = Command::new(cli_bin())
            .env("AGENT_ANDROID_RUNTIME_DIR", tmp.path())
            .args([
                "purchase",
                "preflight",
                "--dry-run",
                "--target-won",
                "149000",
                "--ui-pay-won",
                ui_won,
                "--buyer-id",
                "buyer_owner",
                "--device-serial",
                "S21-SYNTH",
                "--card-last4",
                "1234",
                "--safe-number-checked",
                "--quantity",
                "1",
                "--expected-quantity",
                "1",
                "--selected-option",
                "Black",
                "--expected-option",
                "Black",
                "--campaign-id",
                "camp-287",
                "--sku-option",
                "sku-black",
                "--line-seq",
                "2",
            ])
            .output()
            .unwrap();
        assert_eq!(mismatch.status.code(), Some(3), "ui_won={ui_won} must block");
    }
}

#[test]
fn purchase_classify_ui_and_attest_work_offline() {
    let tmp = TempDir::new().unwrap();
    let ui_file = tmp.path().join("ui.txt");
    std::fs::write(&ui_file, "인증번호를 입력하세요 OTP 123456").unwrap();

    let cls = Command::new(cli_bin())
        .env("AGENT_ANDROID_RUNTIME_DIR", tmp.path())
        .args([
            "purchase",
            "classify-ui",
            "--file",
            ui_file.to_str().unwrap(),
            "--strict-exit",
        ])
        .output()
        .unwrap();
    assert_eq!(cls.status.code(), Some(3));

    let att_file = tmp.path().join("att.json");
    std::fs::write(
        &att_file,
        json!({
            "buyer_id": "owner_1",
            "assigned_ids": ["owner_1"],
            "product": "Phone",
            "option": "Black",
            "qty": 1,
            "target_pay_krw": 100000,
            "actual_pay_button_krw": 100001,
            "has_safe_phone_number": true,
            "random_address_verified": true,
            "card_last4": "1234"
        })
        .to_string(),
    )
    .unwrap();
    let att = Command::new(cli_bin())
        .env("AGENT_ANDROID_RUNTIME_DIR", tmp.path())
        .args([
            "purchase",
            "attest",
            "--attestation-json",
            att_file.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(att.status.code(), Some(3));

    // Ledger outside runtime_dir is rejected with UNSAFE_OUTPUT_PATH
    let bad_ledger = Command::new(cli_bin())
        .env("AGENT_ANDROID_RUNTIME_DIR", tmp.path())
        .args([
            "purchase",
            "preflight",
            "--ledger",
            "../escape.ledger",
            "--target-won",
            "149000",
            "--ui-pay-won",
            "149000",
            "--buyer-id",
            "owner",
            "--device-serial",
            "S21-SYNTH",
            "--safe-number-checked",
            "--selected-option",
            "Black",
            "--expected-option",
            "Black",
            "--campaign-id",
            "camp-287",
            "--sku-option",
            "sku-black",
        ])
        .output()
        .unwrap();
    assert_eq!(bad_ledger.status.code(), Some(3));
    let bad_ledger_val: Value = serde_json::from_slice(&bad_ledger.stdout).unwrap();
    assert_eq!(bad_ledger_val["error"], "UNSAFE_OUTPUT_PATH");

    // Attest with missing/non-integer amounts is rejected with INVALID_PARAMS (no silent 0 default)
    let bad_att_file = tmp.path().join("bad_att.json");
    std::fs::write(
        &bad_att_file,
        json!({
            "buyer_id": "owner_1",
            "assigned_ids": ["owner_1"],
            "product": "Phone",
            "option": "Black",
            "qty": 1,
            "has_safe_phone_number": true,
            "random_address_verified": true,
            "card_last4": "1234"
        })
        .to_string(),
    )
    .unwrap();
    let bad_att = Command::new(cli_bin())
        .env("AGENT_ANDROID_RUNTIME_DIR", tmp.path())
        .args([
            "purchase",
            "attest",
            "--attestation-json",
            bad_att_file.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(!bad_att.status.success());
    let bad_att_val: Value = serde_json::from_slice(&bad_att.stdout).unwrap();
    assert_eq!(bad_att_val["error"], "INVALID_PARAMS");
}
