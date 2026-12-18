use std::collections::BTreeMap;
use std::env;
use std::fmt::Write as FmtWrite;
use std::fs;
use std::io::{self, Read};
use std::process::ExitCode;
use std::time::Instant;

use agent_android_purchase_guard::amount::{ExactWonRequest, SettlementTable};
use agent_android_purchase_guard::guard::{PreflightRequest, PurchaseGuard};
use agent_android_purchase_guard::idempotency::{IdempotencyLedger, LineKey};
use agent_android_purchase_guard::policy::{BuyerGateRequest, BuyerPolicy};
use agent_android_purchase_guard::ui::{ScreenKind, TriageAction, UiFormat, UiScreenClassifier};
use agent_android_purchase_guard::{parse_won, CardDiscount, CODE_BLOCK_AMOUNT_MISMATCH};

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    match run(&args) {
        Ok(code) => code,
        Err(message) => {
            eprintln!("error: {message}");
            ExitCode::from(1)
        }
    }
}

fn run(args: &[String]) -> Result<ExitCode, String> {
    let Some(command) = args.first() else {
        print_usage();
        return Ok(ExitCode::from(1));
    };
    let rest = &args[1..];
    match command.as_str() {
        "-h" | "--help" | "help" => {
            print_usage();
            Ok(ExitCode::from(0))
        }
        "attest" => run_attest(rest),
        "classify-ui" => run_classify_ui(rest),
        "bench" => run_bench(rest),
        other => Err(format!("unknown subcommand: {other}")),
    }
}

fn print_usage() {
    println!(
        "purchase-guard <command> [options]\n\n\
         Commands:\n  \
         attest        exact-won + buyer-policy + idempotency preflight\n  \
         classify-ui   zero-copy Android accessibility UI triage\n  \
         bench         100,000-node UI + 50,000-preflight benchmark\n\n\
         Run 'purchase-guard <command> --help' for command flags."
    );
}

fn parse_flags(
    args: &[String],
    value_flags: &[&str],
    bool_flags: &[&str],
) -> Result<BTreeMap<String, String>, String> {
    let mut parsed = BTreeMap::new();
    let mut index = 0;
    while index < args.len() {
        let arg = &args[index];
        if bool_flags.contains(&arg.as_str()) {
            parsed.insert(arg.clone(), "true".to_string());
            index += 1;
        } else if value_flags.contains(&arg.as_str()) {
            let value = args
                .get(index + 1)
                .ok_or_else(|| format!("missing value for {arg}"))?;
            if parsed.insert(arg.clone(), value.clone()).is_some() {
                return Err(format!("duplicate flag: {arg}"));
            }
            index += 2;
        } else {
            return Err(format!("unknown argument: {arg}"));
        }
    }
    Ok(parsed)
}

fn flag<'a>(flags: &'a BTreeMap<String, String>, name: &str) -> Option<&'a str> {
    flags.get(name).map(String::as_str)
}

fn require_flag<'a>(flags: &'a BTreeMap<String, String>, name: &str) -> Result<&'a str, String> {
    flag(flags, name).ok_or_else(|| format!("missing required flag {name}"))
}

fn parse_won_flag(flags: &BTreeMap<String, String>, name: &str) -> Result<Option<i128>, String> {
    match flag(flags, name) {
        None => Ok(None),
        Some(raw) => parse_won(raw)
            .map(Some)
            .map_err(|error| format!("{name}: {error}")),
    }
}

const ATTEST_VALUE_FLAGS: &[&str] = &[
    "--target-won",
    "--settlement-file",
    "--model",
    "--ui-pay-won",
    "--listed-won",
    "--discount-bp",
    "--discount-fixed",
    "--discount-max",
    "--discount-min-spend",
    "--ui-before-discount-won",
    "--buyer-id",
    "--device-serial",
    "--card-last4",
    "--card-label",
    "--quantity",
    "--expected-quantity",
    "--option",
    "--expected-option",
    "--policy-file",
    "--ledger",
    "--campaign-id",
    "--sku-option",
    "--line-seq",
];
const ATTEST_BOOL_FLAGS: &[&str] = &["--safe-number-checked", "--help"];

fn run_attest(args: &[String]) -> Result<ExitCode, String> {
    let flags = parse_flags(args, ATTEST_VALUE_FLAGS, ATTEST_BOOL_FLAGS)?;
    if flags.contains_key("--help") {
        println!(
            "purchase-guard attest [options]\n\
             Amount:   --target-won N | (--settlement-file PATH [--model NAME])\n\
             \x20         --ui-pay-won N [--listed-won N]\n\
             \x20         [--discount-bp BP | --discount-fixed N] [--discount-max N]\n\
             \x20         [--discount-min-spend N] [--ui-before-discount-won N]\n\
             Buyer:    --buyer-id ID --device-serial SERIAL --quantity N\n\
             \x20         --expected-quantity N --option TEXT --expected-option TEXT\n\
             \x20         [--card-last4 NNNN] [--card-label TEXT] [--safe-number-checked]\n\
             \x20         [--policy-file PATH]\n\
             Line:     --campaign-id ID --sku-option TEXT --line-seq N [--ledger PATH]\n\
             Exit:     0 = ALLOW, 2 = blocked/denied"
        );
        return Ok(ExitCode::from(0));
    }

    let target_from_flag = parse_won_flag(&flags, "--target-won")?;
    let settlement_file = flag(&flags, "--settlement-file");
    let model = flag(&flags, "--model");
    if target_from_flag.is_some() && settlement_file.is_some() {
        return Err("use either --target-won or --settlement-file, not both".to_string());
    }
    if target_from_flag.is_none() && settlement_file.is_none() {
        return Err("missing required flag --target-won or --settlement-file".to_string());
    }
    if target_from_flag.is_some() && model.is_some() {
        return Err("--model is only valid with --settlement-file".to_string());
    }
    let target_amount_won = match (target_from_flag, settlement_file) {
        (Some(value), None) => value,
        (None, Some(path)) => {
            let text = fs::read_to_string(path)
                .map_err(|error| format!("failed to read settlement file {path}: {error}"))?;
            SettlementTable::parse(&text)
                .map_err(|error| format!("settlement file {path}: {error}"))?
                .target_amount(model)
        }
        _ => unreachable!("validated target source above"),
    };

    let ui_pay_won = parse_won_flag(&flags, "--ui-pay-won")?
        .ok_or_else(|| "missing required flag --ui-pay-won".to_string())?;
    let listed_price_won = parse_won_flag(&flags, "--listed-won")?;
    let ui_before_won = parse_won_flag(&flags, "--ui-before-discount-won")?;

    let discount_bp_raw = flag(&flags, "--discount-bp");
    let discount_fixed_raw = flag(&flags, "--discount-fixed");
    if discount_bp_raw.is_some() && discount_fixed_raw.is_some() {
        return Err("use either --discount-bp or --discount-fixed, not both".to_string());
    }
    let discount_max_won = parse_won_flag(&flags, "--discount-max")?;
    let discount_min_spend_won = parse_won_flag(&flags, "--discount-min-spend")?;
    let mut discount = match (discount_bp_raw, discount_fixed_raw) {
        (Some(raw), None) => {
            let bp = raw
                .parse::<u32>()
                .map_err(|_| format!("--discount-bp is not a u32: {raw:?}"))?;
            Some(CardDiscount::bp(bp))
        }
        (None, Some(_)) => {
            let fixed = parse_won_flag(&flags, "--discount-fixed")?
                .ok_or_else(|| "missing value for --discount-fixed".to_string())?;
            Some(CardDiscount::fixed(fixed))
        }
        (None, None) => None,
        (Some(_), Some(_)) => unreachable!("checked above"),
    };
    if discount.is_none() && (discount_max_won.is_some() || discount_min_spend_won.is_some()) {
        return Err("--discount-max/--discount-min-spend require a discount rule".to_string());
    }
    if let Some(rule) = discount.as_mut() {
        if let Some(max) = discount_max_won {
            *rule = rule.with_max(max);
        }
        if let Some(min_spend) = discount_min_spend_won {
            *rule = rule.with_min_spend(min_spend);
        }
    }

    let buyer_id = require_flag(&flags, "--buyer-id")?;
    let device_serial = require_flag(&flags, "--device-serial")?;
    let card_last4 = flag(&flags, "--card-last4");
    let card_label = flag(&flags, "--card-label");
    let safe_number_checked = flags.contains_key("--safe-number-checked");
    let quantity = require_flag(&flags, "--quantity")?
        .parse::<u32>()
        .map_err(|_| "--quantity must be a u32".to_string())?;
    let expected_quantity = require_flag(&flags, "--expected-quantity")?
        .parse::<u32>()
        .map_err(|_| "--expected-quantity must be a u32".to_string())?;
    let option = require_flag(&flags, "--option")?;
    let expected_option = require_flag(&flags, "--expected-option")?;

    let policy = match flag(&flags, "--policy-file") {
        Some(path) => {
            let text = fs::read_to_string(path)
                .map_err(|error| format!("failed to read policy file {path}: {error}"))?;
            BuyerPolicy::parse_table(&text)
                .map_err(|error| format!("policy file {path}: {error}"))?
        }
        None => BuyerPolicy::builtin_default(),
    };

    let campaign_id = require_flag(&flags, "--campaign-id")?;
    let sku_option = require_flag(&flags, "--sku-option")?;
    let line_seq = require_flag(&flags, "--line-seq")?
        .parse::<u64>()
        .map_err(|_| "--line-seq must be a u64".to_string())?;

    let line_key = match LineKey::new(campaign_id, buyer_id, sku_option, line_seq) {
        Ok(key) => key,
        Err(error) => {
            println!("decision={}", error.code());
            println!("detail={error}");
            return Ok(ExitCode::from(2));
        }
    };

    let ledger_path = flag(&flags, "--ledger");
    let ledger = match ledger_path {
        Some(path) => match fs::read_to_string(path) {
            Ok(text) => IdempotencyLedger::from_text(&text)
                .map_err(|error| format!("ledger file {path}: {error}"))?,
            Err(error) if error.kind() == io::ErrorKind::NotFound => IdempotencyLedger::new(),
            Err(error) => return Err(format!("failed to read ledger file {path}: {error}")),
        },
        None => IdempotencyLedger::new(),
    };
    let mut guard = PurchaseGuard::with_ledger(policy, ledger);
    let gate_request = ExactWonRequest {
        target_amount_won,
        ui_pay_button_after_card_discount_won: ui_pay_won,
        listed_price_won,
        discount,
        ui_pay_button_before_discount_won: ui_before_won,
    };
    let buyer_request = BuyerGateRequest {
        buyer_id,
        device_serial,
        card_last4,
        card_label,
        safe_number_checked,
        quantity,
        expected_quantity,
        selected_option: option,
        expected_option,
    };
    let decision = guard.preflight(&PreflightRequest {
        line_key: &line_key,
        amount: gate_request,
        buyer: buyer_request,
    });

    if decision.allowed {
        if let Some(path) = ledger_path {
            let text = guard.ledger.to_text();
            let tmp_path = format!("{path}.tmp");
            fs::write(&tmp_path, text)
                .map_err(|error| format!("failed to write ledger temp {tmp_path}: {error}"))?;
            fs::rename(&tmp_path, path)
                .map_err(|error| format!("failed to replace ledger {path}: {error}"))?;
        }
    }
    let gate = decision.gate;
    println!("decision={}", decision.code);
    println!("target_amount_won={}", gate.target_amount_won);
    println!(
        "ui_pay_button_after_card_discount_won={}",
        gate.ui_amount_won
    );
    println!(
        "computed_discount_won={}",
        format_optional_i128(gate.computed_discount_won)
    );
    println!(
        "expected_payable_won={}",
        format_optional_i128(gate.expected_payable_won)
    );
    println!("delta_won={}", gate.delta_won);
    println!("detail={}", decision.detail);
    if decision.allowed {
        Ok(ExitCode::from(0))
    } else {
        Ok(ExitCode::from(2))
    }
}

fn format_optional_i128(value: Option<i128>) -> String {
    match value {
        Some(number) => number.to_string(),
        None => "-".to_string(),
    }
}

const CLASSIFY_VALUE_FLAGS: &[&str] = &["--file", "--format"];
const CLASSIFY_BOOL_FLAGS: &[&str] = &["--strict-exit", "--help"];

fn run_classify_ui(args: &[String]) -> Result<ExitCode, String> {
    let flags = parse_flags(args, CLASSIFY_VALUE_FLAGS, CLASSIFY_BOOL_FLAGS)?;
    if flags.contains_key("--help") {
        println!(
            "purchase-guard classify-ui [--file PATH|-] [--format auto|xml|plain] [--strict-exit]\n\
             Exit: 0 on classification; 3 when --strict-exit and HALT_HUMAN_REQUIRED."
        );
        return Ok(ExitCode::from(0));
    }
    let format = match flag(&flags, "--format").unwrap_or("auto") {
        "auto" => UiFormat::Auto,
        "xml" => UiFormat::Xml,
        "plain" => UiFormat::Plain,
        other => return Err(format!("invalid --format {other:?} (use auto|xml|plain)")),
    };
    let input = match flag(&flags, "--file") {
        Some("-") | None => {
            let mut buffer = String::new();
            io::stdin()
                .read_to_string(&mut buffer)
                .map_err(|error| format!("failed to read stdin: {error}"))?;
            buffer
        }
        Some(path) => fs::read_to_string(path)
            .map_err(|error| format!("failed to read UI file {path}: {error}"))?,
    };
    let result = UiScreenClassifier::classify_with(&input, format);
    println!("screen={}", result.screen.as_str());
    println!("action={}", result.action.as_str());
    println!(
        "pay_amount_won={}",
        format_optional_i128(result.pay_amount_won)
    );
    println!("pay_amount_text={}", result.pay_amount_text.unwrap_or("-"));
    println!("card_label={}", result.card_label.unwrap_or("-"));
    println!("card_last4={}", result.card_last4.unwrap_or("-"));
    println!(
        "safe_number_checked={}",
        if result.safe_number_checked {
            "true"
        } else {
            "false"
        }
    );
    println!("matched_signal={}", result.matched_signal.unwrap_or("-"));
    if flags.contains_key("--strict-exit") && result.action == TriageAction::HaltHumanRequired {
        Ok(ExitCode::from(3))
    } else {
        Ok(ExitCode::from(0))
    }
}

const BENCH_VALUE_FLAGS: &[&str] = &["--ui-nodes", "--preflights"];
const BENCH_BOOL_FLAGS: &[&str] = &["--help"];

fn run_bench(args: &[String]) -> Result<ExitCode, String> {
    let flags = parse_flags(args, BENCH_VALUE_FLAGS, BENCH_BOOL_FLAGS)?;
    if flags.contains_key("--help") {
        println!(
            "purchase-guard bench [--ui-nodes 100000] [--preflights 50000]\n\
             Runs zero-copy UI node classification and purchase preflight benchmarks."
        );
        return Ok(ExitCode::from(0));
    }
    let ui_nodes = match flag(&flags, "--ui-nodes") {
        Some(raw) => raw
            .parse::<usize>()
            .map_err(|_| "--ui-nodes must be a usize".to_string())?,
        None => 100_000,
    };
    let preflights = match flag(&flags, "--preflights") {
        Some(raw) => raw
            .parse::<usize>()
            .map_err(|_| "--preflights must be a usize".to_string())?,
        None => 50_000,
    };

    let mut xml = String::with_capacity(ui_nodes.saturating_mul(90).saturating_add(512));
    xml.push_str("<hierarchy>\n");
    for index in 0..ui_nodes {
        let _ = writeln!(
            xml,
            "<node text=\"상품 항목 {index}\" resource-id=\"com.example.shop:id/item_{index}\" class=\"android.widget.TextView\" />"
        );
    }
    xml.push_str(
        "<node text=\"결제수단\" resource-id=\"com.example.shop:id/payment_method\" />\n\
         <node text=\"현대카드\" content-desc=\"현대카드 9905\" resource-id=\"com.example.shop:id/card_item\" selected=\"true\" />\n\
         <node text=\"안심번호 동의\" resource-id=\"com.example.shop:id/agree_safe_number\" checked=\"true\" />\n\
         <node text=\"결제하기 1,234,500원\" resource-id=\"com.example.shop:id/pay_button\" />\n\
         </hierarchy>\n",
    );

    let ui_start = Instant::now();
    let classification = UiScreenClassifier::classify_with(&xml, UiFormat::Xml);
    let ui_elapsed = ui_start.elapsed();
    if classification.screen != ScreenKind::PaymentSheet
        || classification.pay_amount_won != Some(1_234_500)
        || classification.card_label != Some("현대카드")
        || classification.card_last4 != Some("9905")
        || !classification.safe_number_checked
    {
        return Err(format!(
            "UI benchmark validation failed: screen={} amount={:?} label={:?} last4={:?} safe={}",
            classification.screen.as_str(),
            classification.pay_amount_won,
            classification.card_label,
            classification.card_last4,
            classification.safe_number_checked
        ));
    }

    let discount = CardDiscount::bp(1_500)
        .with_max(100_000)
        .with_min_spend(500_000);
    let mut guard = PurchaseGuard::new(BuyerPolicy::builtin_default());
    let mut allowed = 0usize;
    let mut blocked = 0usize;
    let mut blocked_amount_mismatch = 0usize;
    let preflight_start = Instant::now();
    for index in 0..preflights {
        let listed = 1_200_000_i128 + (index as i128 % 1_000) * 100;
        let computed = discount
            .discount_for(listed)
            .map_err(|error| format!("bench discount error: {error}"))?;
        let target = listed - computed;
        let ui_amount = if index % 10 == 9 {
            if (index / 10) % 2 == 0 {
                target + 1
            } else {
                target - 1
            }
        } else {
            target
        };
        let key = LineKey::new("bench", "owner", "S26 256GB", index as u64)
            .map_err(|error| format!("bench key error: {error}"))?;
        let decision = guard.preflight(&PreflightRequest {
            line_key: &key,
            amount: ExactWonRequest {
                target_amount_won: target,
                ui_pay_button_after_card_discount_won: ui_amount,
                listed_price_won: Some(listed),
                discount: Some(discount),
                ui_pay_button_before_discount_won: None,
            },
            buyer: BuyerGateRequest {
                buyer_id: "owner",
                device_serial: "bench-device",
                card_last4: Some("9905"),
                card_label: Some("현대카드"),
                safe_number_checked: true,
                quantity: 1,
                expected_quantity: 1,
                selected_option: "S26 256GB",
                expected_option: "S26 256GB",
            },
        });
        if decision.allowed {
            allowed += 1;
        } else {
            blocked += 1;
            if decision.code == CODE_BLOCK_AMOUNT_MISMATCH {
                blocked_amount_mismatch += 1;
            }
        }
    }
    let preflight_elapsed = preflight_start.elapsed();
    let expected_blocked = (preflights + 1) / 10;
    let expected_allowed = preflights - expected_blocked;
    if allowed != expected_allowed
        || blocked != expected_blocked
        || blocked_amount_mismatch != expected_blocked
    {
        return Err(format!(
            "preflight benchmark validation failed: allowed={allowed} blocked={blocked} mismatch={blocked_amount_mismatch}"
        ));
    }

    let ui_nanos = ui_elapsed.as_nanos();
    let preflight_nanos = preflight_elapsed.as_nanos();
    let ui_ns_per_node = if ui_nodes == 0 {
        0
    } else {
        ui_nanos / ui_nodes as u128
    };
    let preflight_ns_per_op = if preflights == 0 {
        0
    } else {
        preflight_nanos / preflights as u128
    };

    println!("bench_ui_nodes={ui_nodes}");
    println!("bench_ui_elapsed_us={}", ui_nanos / 1_000);
    println!("bench_ui_ns_per_node={ui_ns_per_node}");
    println!("bench_ui_screen={}", classification.screen.as_str());
    println!("bench_preflight_cases={preflights}");
    println!("bench_preflight_elapsed_us={}", preflight_nanos / 1_000);
    println!("bench_preflight_ns_per_op={preflight_ns_per_op}");
    println!("bench_preflight_allowed={allowed}");
    println!("bench_preflight_blocked={blocked}");
    println!("bench_result=PASS");
    Ok(ExitCode::from(0))
}
