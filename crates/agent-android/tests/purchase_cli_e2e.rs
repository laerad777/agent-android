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

/// A passing preflight for `sku` on `ledger`, ready to spawn.
fn reserve(tmp: &TempDir, ledger: &str, sku: &str) -> Command {
    let mut cmd = Command::new(cli_bin());
    cmd.env("AGENT_ANDROID_RUNTIME_DIR", tmp.path())
        .args(["purchase", "preflight", "--target-won", "149000", "--ui-pay-won", "149000"])
        .args(["--buyer-id", "owner", "--device-serial", "S21-SYNTH", "--safe-number-checked"])
        .args(["--card-last4", "9905", "--card-label", "현대카드"])
        .args(["--selected-option", "Black", "--expected-option", "Black"])
        .args(["--campaign-id", "camp-287", "--sku-option", sku, "--ledger", ledger])
        .stdout(std::process::Stdio::piped());
    cmd
}

#[test]
fn concurrent_processes_reserve_a_line_once_and_lose_no_other_line() {
    let tmp = TempDir::new().unwrap();
    for round in 0..20 {
        let ledger = tmp.path().join(format!("same-{round}.ledger"));
        let children: Vec<_> = (0..8)
            .map(|_| reserve(&tmp, ledger.to_str().unwrap(), "sku-black").spawn().unwrap())
            .collect();
        let mut allowed = 0;
        for child in children {
            let out = child.wait_with_output().unwrap();
            let reply: Value = serde_json::from_slice(&out.stdout).unwrap();
            if out.status.success() {
                allowed += 1;
            } else {
                assert!(reply.to_string().contains("BLOCK_DUPLICATE_LINE"), "{reply}");
            }
        }
        assert_eq!(allowed, 1, "round {round}");

        let ledger = tmp.path().join(format!("distinct-{round}.ledger"));
        let skus: Vec<String> = (0..8).map(|n| format!("sku-{n}")).collect();
        let children: Vec<_> = skus
            .iter()
            .map(|sku| reserve(&tmp, ledger.to_str().unwrap(), sku).spawn().unwrap())
            .collect();
        for child in children {
            assert!(child.wait_with_output().unwrap().status.success(), "round {round}");
        }
        let saved = std::fs::read_to_string(&ledger).unwrap();
        for sku in &skus {
            assert!(saved.contains(sku.as_str()), "round {round}: {sku} is missing from {saved}");
        }
    }
}

#[test]
fn a_preflight_that_writes_no_ledger_does_not_claim_a_reservation() {
    let tmp = TempDir::new().unwrap();
    let ledger = tmp.path().join("dry.ledger");
    let out = reserve(&tmp, ledger.to_str().unwrap(), "sku-black").arg("--dry-run").output().unwrap();
    let reply: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(reply["allowed"], true, "{reply}");
    assert_eq!(reply["line_reserved"], false);
    assert!(!reply["detail"].as_str().unwrap().contains("line reserved"), "{reply}");
    assert!(!ledger.exists());
}

#[test]
fn classify_ui_halts_on_password_fields_and_encoded_text() {
    let tmp = TempDir::new().unwrap();
    let file = tmp.path().join("ui.xml");
    let classify = |node: &str| {
        std::fs::write(&file, format!("<hierarchy><node {node}/></hierarchy>")).unwrap();
        let out = Command::new(cli_bin())
            .env("AGENT_ANDROID_RUNTIME_DIR", tmp.path())
            .args(["purchase", "classify-ui", "--strict-exit", "--file", file.to_str().unwrap()])
            .output()
            .unwrap();
        out.status.code()
    };
    for halted in [
        r#"text="" password="true""#,
        r#"text="인증번호 입력""#,
        r#"text="&#51064;&#51613;&#48264;&#54840; 입력""#,
        r#"text="&#xC778;&#xC99D;&#xBC88;&#xD638; 입력""#,
    ] {
        assert_eq!(classify(halted), Some(3), "{halted}");
    }
    for plain in [r#"text="장바구니" password="false""#, r#"text="1 &#60; 2 &#999999999; &#""#] {
        assert_eq!(classify(plain), Some(0), "{plain}");
    }
}

#[test]
fn the_settlement_table_is_checked_whenever_it_is_given() {
    let tmp = TempDir::new().unwrap();
    let write = |name: &str, text: &str| {
        let path = tmp.path().join(name);
        std::fs::write(&path, text).unwrap();
        path.to_str().unwrap().to_string()
    };
    let per_model = write("models.txt", "기본금액 : 1,000\nS26 Ultra : 1,500\n");
    let base_only = write("base.txt", "기본금액 : 1,000\n");
    let preflight = |sheet: &str, won: &str, model: Option<&str>| {
        let mut cmd = Command::new(cli_bin());
        cmd.env("AGENT_ANDROID_RUNTIME_DIR", tmp.path())
            .args(["purchase", "preflight", "--target-won", won, "--ui-pay-won", won])
            .args(["--buyer-id", "owner", "--device-serial", "S21-SYNTH", "--safe-number-checked"])
            .args(["--card-last4", "9905", "--card-label", "현대카드"])
            .args(["--selected-option", "Black", "--expected-option", "Black"])
            .args(["--campaign-id", "camp-287", "--sku-option", "sku-black"])
            .args(["--settlement-file", sheet]);
        if let Some(model) = model {
            cmd.args(["--model", model]);
        }
        let out = cmd.output().unwrap();
        (out.status.code(), serde_json::from_slice::<Value>(&out.stdout).unwrap())
    };

    for (sheet, won, model, basis) in [
        (&per_model, "1500", Some("S26 Ultra"), "model"),
        (&per_model, "1500", Some("s26 ultra"), "model"),
        (&per_model, "1500", Some("S26ULTRA"), "model"),
        (&per_model, "1000", Some("S26"), "base"),
        (&base_only, "1000", None, "base"),
    ] {
        let (status, reply) = preflight(sheet, won, model);
        assert_eq!(status, Some(0), "{won} {model:?}: {reply}");
        assert_eq!(reply["settlement"]["basis"], basis, "{won} {model:?}: {reply}");
        assert_eq!(reply["settlement"]["amount_won"], won);
    }
    for (sheet, won, model, code) in [
        (&base_only, "500", None, "BLOCK_SETTLEMENT_MISMATCH"),
        (&base_only, "1001", None, "BLOCK_SETTLEMENT_MISMATCH"),
        (&per_model, "1499", Some("S26 Ultra"), "BLOCK_SETTLEMENT_MISMATCH"),
        (&per_model, "1000", Some("s26 ultra"), "BLOCK_SETTLEMENT_MISMATCH"),
        (&per_model, "1500", Some("S26"), "BLOCK_SETTLEMENT_MISMATCH"),
        (&per_model, "1000", None, "BLOCK_SETTLEMENT_MODEL_REQUIRED"),
        (&per_model, "1500", Some(" "), "BLOCK_SETTLEMENT_MODEL_REQUIRED"),
    ] {
        let (status, reply) = preflight(sheet, won, model);
        assert_eq!(status, Some(3), "{won} {model:?}: {reply}");
        assert!(reply.to_string().contains(code), "{won} {model:?}: {reply}");
    }
}
