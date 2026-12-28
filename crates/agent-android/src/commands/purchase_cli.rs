//! `agent-android purchase` CLI subcommand group (`preflight`, `classify-ui`, `attest`).

use std::io::Read;
use std::path::{Path, PathBuf};

use agent_android_core::safety_wiring::{
    run_purchase_attest, run_purchase_classify_ui, run_purchase_preflight,
};
use agent_android_core::{CoreError, CoreResult};
use android_execution_kernel::purchase::{
    BuyerGateRequest, BuyerPolicy, CardDiscount, ExactWonRequest, LineKey, PreflightRequest,
    PurchaseAttestation, SettlementTable, UiFormat, parse_won,
};
use clap::Subcommand;
use serde_json::Value;

#[derive(Debug, Subcommand)]
#[allow(clippy::large_enum_variant)]
pub enum PurchaseCommand {
    /// Run exact-won purchase preflight (ExactWonGate -> BuyerPolicy -> IdempotencyLedger). Never initiates payment.
    Preflight {
        #[arg(long)]
        dry_run: bool,
        #[arg(long)]
        ledger: Option<PathBuf>,
        #[arg(long)]
        policy_file: Option<PathBuf>,
        #[arg(long)]
        settlement_file: Option<PathBuf>,
        #[arg(long)]
        model: Option<String>,
        #[arg(long)]
        target_won: Option<String>,
        #[arg(long)]
        ui_pay_won: String,
        #[arg(long)]
        listed_won: Option<String>,
        #[arg(long)]
        discount_bp: Option<u32>,
        #[arg(long)]
        discount_fixed: Option<String>,
        #[arg(long)]
        discount_max: Option<String>,
        #[arg(long)]
        discount_min_spend: Option<String>,
        #[arg(long)]
        buyer_id: String,
        #[arg(long)]
        device_serial: String,
        #[arg(long)]
        card_last4: Option<String>,
        #[arg(long)]
        card_label: Option<String>,
        #[arg(long)]
        safe_number_checked: bool,
        #[arg(long, default_value_t = 1)]
        quantity: u32,
        #[arg(long, default_value_t = 1)]
        expected_quantity: u32,
        #[arg(long)]
        selected_option: String,
        #[arg(long)]
        expected_option: String,
        #[arg(long)]
        campaign_id: String,
        #[arg(long)]
        sku_option: String,
        #[arg(long, default_value_t = 1)]
        line_seq: u64,
    },
    /// Classify synthetic checkout/UI text or XML (never emits raw unredacted node dumps).
    ClassifyUi {
        #[arg(long)]
        file: String,
        #[arg(long, default_value = "auto", value_parser = ["auto", "xml", "plain"])]
        format: String,
        #[arg(long)]
        strict_exit: bool,
    },
    /// Evaluate exact-won PurchaseAttestation JSON (pure, never initiates payment).
    Attest {
        #[arg(long)]
        attestation_json: String,
    },
}

fn read_file_or_stdin(spec: &str, flag: &str) -> CoreResult<String> {
    if spec == "-" {
        let mut buf = String::new();
        std::io::stdin().read_to_string(&mut buf)?;
        return Ok(buf);
    }
    let path = spec.strip_prefix('@').unwrap_or(spec);
    std::fs::read_to_string(path).map_err(|e| {
        CoreError::coded("INVALID_PARAMS", format!("Failed to read {flag} '{path}': {e}"))
    })
}

fn parse_won_arg(raw: &str, flag: &str) -> CoreResult<i128> {
    parse_won(raw).map_err(|e| {
        CoreError::coded("INVALID_PARAMS", format!("Invalid {flag} amount: {e}"))
    })
}

pub fn run_purchase(cmd: &PurchaseCommand, runtime_dir: &Path) -> CoreResult<Value> {
    match cmd {
        PurchaseCommand::Preflight {
            dry_run,
            ledger,
            policy_file,
            settlement_file,
            model,
            target_won,
            ui_pay_won,
            listed_won,
            discount_bp,
            discount_fixed,
            discount_max,
            discount_min_spend,
            buyer_id,
            device_serial,
            card_last4,
            card_label,
            safe_number_checked,
            quantity,
            expected_quantity,
            selected_option,
            expected_option,
            campaign_id,
            sku_option,
            line_seq,
        } => {
            let table = if let Some(path) = settlement_file {
                let raw = std::fs::read_to_string(path).map_err(|e| {
                    CoreError::coded(
                        "INVALID_PARAMS",
                        format!("Failed to read --settlement-file: {e}"),
                    )
                })?;
                Some(SettlementTable::parse(&raw).map_err(|e| {
                    CoreError::coded("INVALID_PARAMS", format!("Invalid settlement table: {e}"))
                })?)
            } else {
                None
            };

            let target_amount_won = if let Some(t_str) = target_won {
                parse_won_arg(t_str, "--target-won")?
            } else if let Some(ref tbl) = table {
                tbl.target_amount(model.as_deref())
            } else {
                return Err(CoreError::coded(
                    "INVALID_PARAMS",
                    "Provide either --target-won or --settlement-file.",
                ));
            };

            let ui_won = parse_won_arg(ui_pay_won, "--ui-pay-won")?;
            let listed = listed_won
                .as_deref()
                .map(|s| parse_won_arg(s, "--listed-won"))
                .transpose()?;
            let discount = if let Some(bp) = discount_bp {
                let mut d = CardDiscount::bp(*bp);
                if let Some(m) = discount_max.as_deref() {
                    d = d.with_max(parse_won_arg(m, "--discount-max")?);
                }
                if let Some(ms) = discount_min_spend.as_deref() {
                    d = d.with_min_spend(parse_won_arg(ms, "--discount-min-spend")?);
                }
                Some(d)
            } else if let Some(fx) = discount_fixed.as_deref() {
                let mut d = CardDiscount::fixed(parse_won_arg(fx, "--discount-fixed")?);
                if let Some(ms) = discount_min_spend.as_deref() {
                    d = d.with_min_spend(parse_won_arg(ms, "--discount-min-spend")?);
                }
                Some(d)
            } else {
                None
            };

            let policy = if let Some(path) = policy_file {
                let raw = std::fs::read_to_string(path).map_err(|e| {
                    CoreError::coded(
                        "INVALID_PARAMS",
                        format!("Failed to read --policy-file: {e}"),
                    )
                })?;
                BuyerPolicy::parse_table(&raw).map_err(|e| {
                    CoreError::coded("INVALID_PARAMS", format!("Invalid --policy-file: {e}"))
                })?
            } else {
                BuyerPolicy::builtin_default()
            };

            let line_key = LineKey::new(campaign_id, buyer_id, sku_option, *line_seq)
                .map_err(|e| CoreError::coded("INVALID_PARAMS", e.to_string()))?;
            let req = PreflightRequest {
                line_key: &line_key,
                amount: ExactWonRequest {
                    target_amount_won,
                    ui_pay_button_after_card_discount_won: ui_won,
                    listed_price_won: listed,
                    discount,
                    ui_pay_button_before_discount_won: None,
                },
                buyer: BuyerGateRequest {
                    buyer_id,
                    device_serial,
                    card_last4: card_last4.as_deref(),
                    card_label: card_label.as_deref(),
                    safe_number_checked: *safe_number_checked,
                    quantity: *quantity,
                    expected_quantity: *expected_quantity,
                    selected_option,
                    expected_option,
                },
            };

            let out = run_purchase_preflight(
                &req,
                &policy,
                table.as_ref(),
                model.as_deref(),
                ledger.as_deref(),
                runtime_dir,
                *dry_run,
                ledger.is_some(),
                true,
            )?;
            if out.get("allowed").and_then(Value::as_bool) != Some(true) {
                return Err(CoreError::policy_with_details(
                    "PURCHASE_BLOCKED",
                    "Purchase preflight blocked.",
                    out,
                ));
            }
            Ok(out)
        }
        PurchaseCommand::ClassifyUi {
            file,
            format,
            strict_exit,
        } => {
            let raw = read_file_or_stdin(file, "--file")?;
            let fmt = match format.as_str() {
                "xml" => UiFormat::Xml,
                "plain" => UiFormat::Plain,
                _ => {
                    if raw.trim_start().starts_with('<') {
                        UiFormat::Xml
                    } else {
                        UiFormat::Plain
                    }
                }
            };
            let out = run_purchase_classify_ui(&raw, fmt);
            if *strict_exit && out.get("halted").and_then(Value::as_bool) == Some(true) {
                return Err(CoreError::policy_with_details(
                    "HALT_HUMAN_REQUIRED",
                    "UI classifier halted for human confirmation.",
                    out,
                ));
            }
            Ok(out)
        }
        PurchaseCommand::Attest { attestation_json } => {
            let raw = read_file_or_stdin(attestation_json, "--attestation-json")?;
            let v: Value = serde_json::from_str(&raw).map_err(|e| {
                CoreError::coded("INVALID_PARAMS", format!("Invalid attestation JSON: {e}"))
            })?;
            let obj = v.as_object().ok_or_else(|| {
                CoreError::coded("INVALID_PARAMS", "Attestation JSON must be an object.")
            })?;
            let buyer_id = obj
                .get("buyer_id")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string();
            let assigned_ids = obj
                .get("assigned_ids")
                .and_then(Value::as_array)
                .map(|a| {
                    a.iter()
                        .filter_map(Value::as_str)
                        .map(ToString::to_string)
                        .collect()
                })
                .unwrap_or_default();
            let product = obj
                .get("product")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string();
            let option = obj
                .get("option")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string();
            let qty_u64 = obj.get("qty").and_then(Value::as_u64).ok_or_else(|| {
                CoreError::coded(
                    "INVALID_PARAMS",
                    "purchase attest requires explicit integer 'qty'.",
                )
            })?;
            let qty = u32::try_from(qty_u64).map_err(|_| {
                CoreError::coded("INVALID_PARAMS", "purchase attest 'qty' is out of range.")
            })?;
            let target_pay_krw = obj
                .get("target_pay_krw")
                .and_then(Value::as_i64)
                .map(i128::from)
                .ok_or_else(|| {
                    CoreError::coded(
                        "INVALID_PARAMS",
                        "purchase attest requires explicit integer 'target_pay_krw'.",
                    )
                })?;
            let actual_pay_button_krw = obj
                .get("actual_pay_button_krw")
                .and_then(Value::as_i64)
                .map(i128::from)
                .ok_or_else(|| {
                    CoreError::coded(
                        "INVALID_PARAMS",
                        "purchase attest requires explicit integer 'actual_pay_button_krw'.",
                    )
                })?;
            let has_safe_phone_number = obj
                .get("has_safe_phone_number")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let random_address_verified = obj
                .get("random_address_verified")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let card_last4 = obj
                .get("card_last4")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string();

            let att = PurchaseAttestation {
                buyer_id,
                assigned_ids,
                product,
                option,
                qty,
                target_pay_krw,
                actual_pay_button_krw,
                has_safe_phone_number,
                random_address_verified,
                card_last4,
            };
            let out = run_purchase_attest(&att);
            if out.get("allowed").and_then(Value::as_bool) != Some(true) {
                return Err(CoreError::policy_with_details(
                    "PURCHASE_ATTESTATION_BLOCKED",
                    "Purchase attestation blocked.",
                    out,
                ));
            }
            Ok(out)
        }
    }
}
