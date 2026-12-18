use std::fs;
use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

use agent_android_purchase_guard::{
    BuyerGateRequest, BuyerPolicy, CardDiscount, ExactWonRequest, IdempotencyLedger, LineKey,
    PreflightRequest, PurchaseGuard,
};

const BIN: &str = env!("CARGO_BIN_EXE_purchase-guard");

fn temp_dir(label: &str) -> PathBuf {
    let unique = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "purchase-guard-{label}-{}-{unique}",
        std::process::id()
    ));
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn key(seq: u64) -> LineKey {
    LineKey::new("campaign-1", "owner", "S26 256GB", seq).unwrap()
}

fn owner_buyer<'a>() -> BuyerGateRequest<'a> {
    BuyerGateRequest {
        buyer_id: "owner",
        device_serial: "device-1",
        card_last4: Some("9905"),
        card_label: Some("현대카드"),
        safe_number_checked: true,
        quantity: 1,
        expected_quantity: 1,
        selected_option: "S26 256GB",
        expected_option: "S26 256GB",
    }
}

fn amount(target: i128, ui: i128) -> ExactWonRequest {
    ExactWonRequest {
        target_amount_won: target,
        ui_pay_button_after_card_discount_won: ui,
        listed_price_won: None,
        discount: None,
        ui_pay_button_before_discount_won: None,
    }
}

#[test]
fn guard_preflight_allows_once_and_blocks_duplicates() {
    let mut guard = PurchaseGuard::new(BuyerPolicy::builtin_default());
    let line = key(1);
    let buyer = owner_buyer();
    let request = PreflightRequest {
        line_key: &line,
        amount: amount(1_100_000, 1_100_000),
        buyer,
    };
    let first = guard.preflight(&request);
    assert!(first.allowed);
    assert_eq!(first.code, "ALLOW");
    assert_eq!(
        guard.ledger.state(&line),
        Some(agent_android_purchase_guard::LineState::InProgress)
    );

    let duplicate = guard.preflight(&request);
    assert!(!duplicate.allowed);
    assert_eq!(duplicate.code, "BLOCK_DUPLICATE_LINE");

    guard.mark_failed(&line).unwrap();
    let retry = guard.preflight(&request);
    assert!(retry.allowed);
    guard.mark_paid(&line).unwrap();
    let after_paid = guard.preflight(&request);
    assert!(!after_paid.allowed);
    assert_eq!(after_paid.code, "BLOCK_DUPLICATE_LINE");
}

#[test]
fn guard_preflight_blocks_under_and_over_by_one_won() {
    let mut guard = PurchaseGuard::new(BuyerPolicy::builtin_default());
    let buyer = owner_buyer();
    for (seq, ui) in [(1u64, 1_100_001_i128), (2, 1_099_999)] {
        let line = key(seq);
        let decision = guard.preflight(&PreflightRequest {
            line_key: &line,
            amount: amount(1_100_000, ui),
            buyer,
        });
        assert!(!decision.allowed);
        assert_eq!(decision.code, "BLOCK_AMOUNT_MISMATCH");
        assert_eq!(guard.ledger.state(&line), None);
    }
}

#[test]
fn guard_preflight_does_not_reserve_line_on_policy_or_discount_failure() {
    let mut guard = PurchaseGuard::new(BuyerPolicy::builtin_default());
    let line = key(3);
    let mut buyer = owner_buyer();
    buyer.safe_number_checked = false;
    let denied = guard.preflight(&PreflightRequest {
        line_key: &line,
        amount: amount(1_100_000, 1_100_000),
        buyer,
    });
    assert!(!denied.allowed);
    assert_eq!(denied.code, "DENY_SAFE_NUMBER_UNCHECKED");
    assert_eq!(guard.ledger.state(&line), None);

    let line2 = key(4);
    let discount = CardDiscount::bp(1_500).with_max(100_000);
    let bad_discount = guard.preflight(&PreflightRequest {
        line_key: &line2,
        amount: ExactWonRequest {
            target_amount_won: 1_200_000,
            ui_pay_button_after_card_discount_won: 1_200_000,
            listed_price_won: Some(1_200_000),
            discount: Some(discount),
            ui_pay_button_before_discount_won: None,
        },
        buyer: owner_buyer(),
    });
    assert!(!bad_discount.allowed);
    assert_eq!(bad_discount.code, "BLOCK_AMOUNT_MISMATCH");
    assert_eq!(guard.ledger.state(&line2), None);
}

fn run_bin(args: &[&str]) -> (i32, String, String) {
    let output = Command::new(BIN)
        .args(args)
        .output()
        .expect("failed to spawn purchase-guard");
    (
        output.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&output.stdout).into_owned(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
    )
}

fn attest_args<'a>(ledger: &'a str, line_seq: &'a str, ui_pay: &'a str) -> Vec<&'a str> {
    vec![
        "attest",
        "--target-won",
        "1,100,000",
        "--ui-pay-won",
        ui_pay,
        "--listed-won",
        "1,200,000",
        "--discount-bp",
        "1500",
        "--discount-max",
        "100000",
        "--buyer-id",
        "owner",
        "--device-serial",
        "device-1",
        "--card-last4",
        "9905",
        "--card-label",
        "현대카드",
        "--safe-number-checked",
        "--quantity",
        "1",
        "--expected-quantity",
        "1",
        "--option",
        "S26 256GB",
        "--expected-option",
        "S26 256GB",
        "--campaign-id",
        "campaign-1",
        "--sku-option",
        "S26 256GB",
        "--line-seq",
        line_seq,
        "--ledger",
        ledger,
    ]
}

#[test]
fn cli_attest_allows_records_ledger_and_blocks_duplicates_and_mismatches() {
    let dir = temp_dir("attest");
    let ledger_path = dir.join("ledger.tsv");
    let ledger = ledger_path.to_str().unwrap();

    let (code, stdout, stderr) = run_bin(&attest_args(ledger, "1", "1,100,000"));
    assert_eq!(code, 0, "stdout={stdout} stderr={stderr}");
    assert!(stdout.contains("decision=ALLOW"), "{stdout}");
    assert!(stdout.contains("computed_discount_won=100000"), "{stdout}");
    assert!(stdout.contains("expected_payable_won=1100000"), "{stdout}");
    assert!(stdout.contains("delta_won=0"), "{stdout}");
    let persisted = fs::read_to_string(&ledger_path).unwrap();
    assert!(persisted.contains("campaign-1\towner\tS26 256GB\t1\tIN_PROGRESS\t1"));

    let (code, stdout, _) = run_bin(&attest_args(ledger, "1", "1,100,000"));
    assert_eq!(code, 2);
    assert!(stdout.contains("decision=BLOCK_DUPLICATE_LINE"), "{stdout}");

    for (seq, ui) in [("2", "1,100,001"), ("3", "1,099,999")] {
        let (code, stdout, _) = run_bin(&attest_args(ledger, seq, ui));
        assert_eq!(code, 2);
        assert!(
            stdout.contains("decision=BLOCK_AMOUNT_MISMATCH"),
            "{stdout}"
        );
    }
    assert_eq!(
        fs::read_to_string(&ledger_path).unwrap().lines().count(),
        1,
        "blocked attempts must not reserve lines"
    );

    let mut denied_args = attest_args(ledger, "4", "1,100,000");
    let position = denied_args
        .iter()
        .position(|arg| *arg == "--safe-number-checked")
        .unwrap();
    denied_args.remove(position);
    let (code, stdout, _) = run_bin(&denied_args);
    assert_eq!(code, 2);
    assert!(
        stdout.contains("decision=DENY_SAFE_NUMBER_UNCHECKED"),
        "{stdout}"
    );

    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn cli_attest_supports_settlement_file_and_policy_file() {
    let dir = temp_dir("files");
    let settlement_path = dir.join("settlement.txt");
    fs::write(
        &settlement_path,
        "기본금액 : 1,299,000원\nS26 : 1,150,000원\n",
    )
    .unwrap();
    let policy_path = dir.join("policy.txt");
    fs::write(&policy_path, "alice|device-a|4321|신한카드\n").unwrap();

    let args = [
        "attest",
        "--settlement-file",
        settlement_path.to_str().unwrap(),
        "--model",
        "S26",
        "--ui-pay-won",
        "1,150,000",
        "--buyer-id",
        "alice",
        "--device-serial",
        "device-a",
        "--card-last4",
        "4321",
        "--card-label",
        "신한카드",
        "--safe-number-checked",
        "--quantity",
        "1",
        "--expected-quantity",
        "1",
        "--option",
        "S26 256GB",
        "--expected-option",
        "S26 256GB",
        "--policy-file",
        policy_path.to_str().unwrap(),
        "--campaign-id",
        "campaign-2",
        "--sku-option",
        "S26 256GB",
        "--line-seq",
        "1",
    ];
    let (code, stdout, stderr) = run_bin(&args);
    assert_eq!(code, 0, "stdout={stdout} stderr={stderr}");
    assert!(stdout.contains("decision=ALLOW"), "{stdout}");
    assert!(stdout.contains("target_amount_won=1150000"), "{stdout}");

    // Built-in sub preset binds only the designated device.
    let sub_args = [
        "attest",
        "--target-won",
        "1150000",
        "--ui-pay-won",
        "1150000",
        "--buyer-id",
        "sub",
        "--device-serial",
        "sub-device-001",
        "--safe-number-checked",
        "--quantity",
        "1",
        "--expected-quantity",
        "1",
        "--option",
        "x",
        "--expected-option",
        "x",
        "--campaign-id",
        "campaign-3",
        "--sku-option",
        "x",
        "--line-seq",
        "1",
    ];
    let (code, stdout, _) = run_bin(&sub_args);
    assert_eq!(code, 0, "{stdout}");
    assert!(stdout.contains("decision=ALLOW"), "{stdout}");

    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn cli_classify_ui_reports_payment_and_halt() {
    let dir = temp_dir("ui");
    let payment_path = dir.join("payment.xml");
    fs::write(
        &payment_path,
        r#"<hierarchy>
          <node text="결제수단" />
          <node text="현대카드" content-desc="현대카드 9905" selected="true" />
          <node text="안심번호 동의" checked="true" />
          <node text="결제하기 1,234,500원" />
        </hierarchy>"#,
    )
    .unwrap();
    let (code, stdout, stderr) =
        run_bin(&["classify-ui", "--file", payment_path.to_str().unwrap()]);
    assert_eq!(code, 0, "stdout={stdout} stderr={stderr}");
    assert!(stdout.contains("screen=PAYMENT_SHEET"), "{stdout}");
    assert!(stdout.contains("action=PROCEED"), "{stdout}");
    assert!(stdout.contains("pay_amount_won=1234500"), "{stdout}");
    assert!(stdout.contains("pay_amount_text=1,234,500"), "{stdout}");
    assert!(stdout.contains("card_label=현대카드"), "{stdout}");
    assert!(stdout.contains("card_last4=9905"), "{stdout}");
    assert!(stdout.contains("safe_number_checked=true"), "{stdout}");

    let captcha_path = dir.join("captcha.xml");
    fs::write(&captcha_path, r#"<node text="생체인증" />"#).unwrap();
    let (code, stdout, _) = run_bin(&["classify-ui", "--file", captcha_path.to_str().unwrap()]);
    assert_eq!(code, 0);
    assert!(stdout.contains("screen=CAPTCHA_OR_AUTH_BLOCK"), "{stdout}");
    assert!(stdout.contains("action=HALT_HUMAN_REQUIRED"), "{stdout}");

    let (code, stdout, _) = run_bin(&[
        "classify-ui",
        "--file",
        captcha_path.to_str().unwrap(),
        "--strict-exit",
    ]);
    assert_eq!(code, 3);
    assert!(stdout.contains("action=HALT_HUMAN_REQUIRED"), "{stdout}");

    // Plain stdin input.
    let mut child = Command::new(BIN)
        .args(["classify-ui", "--format", "plain"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(b"\xea\xb2\xb0\xec\xa0\x9c\xec\x88\x98\xeb\x8b\xa8\n\xea\xb2\xb0\xec\xa0\x9c\xed\x95\x98\xea\xb8\xb0 1,100,000\xec\x9b\x90\n")
        .unwrap();
    let output = child.wait_with_output().unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(output.status.success());
    assert!(stdout.contains("screen=PAYMENT_SHEET"), "{stdout}");
    assert!(stdout.contains("pay_amount_won=1100000"), "{stdout}");

    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn cli_bench_small_run_validates_and_reports_metrics() {
    let (code, stdout, stderr) = run_bin(&["bench", "--ui-nodes", "300", "--preflights", "200"]);
    assert_eq!(code, 0, "stdout={stdout} stderr={stderr}");
    assert!(stdout.contains("bench_ui_nodes=300"), "{stdout}");
    assert!(stdout.contains("bench_ui_screen=PAYMENT_SHEET"), "{stdout}");
    assert!(stdout.contains("bench_preflight_cases=200"), "{stdout}");
    assert!(stdout.contains("bench_preflight_allowed=180"), "{stdout}");
    assert!(stdout.contains("bench_preflight_blocked=20"), "{stdout}");
    assert!(stdout.contains("bench_result=PASS"), "{stdout}");
}

#[test]
fn cli_help_and_errors_are_fail_closed() {
    let (code, stdout, _) = run_bin(&["--help"]);
    assert_eq!(code, 0);
    assert!(stdout.contains("attest"));
    assert!(stdout.contains("classify-ui"));
    assert!(stdout.contains("bench"));

    let (code, _, stderr) = run_bin(&["attest", "--target-won", "1000"]);
    assert_eq!(code, 1);
    assert!(stderr.contains("missing required flag"), "{stderr}");

    let (code, _, _) = run_bin(&["bogus"]);
    assert_eq!(code, 1);

    let guard = PurchaseGuard::with_ledger(
        BuyerPolicy::builtin_default(),
        IdempotencyLedger::from_text("").unwrap(),
    );
    assert!(guard.ledger.is_empty());
    let _ = key(0);
}
