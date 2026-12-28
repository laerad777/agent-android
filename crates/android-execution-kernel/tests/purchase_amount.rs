use android_execution_kernel::purchase::amount::{
    AmountError, BP_DENOMINATOR, CODE_BLOCK_AMOUNT_MISMATCH, CODE_BLOCK_INVALID_AMOUNT,
};
use android_execution_kernel::{
    CardDiscount, DiscountKind, ExactWonGate, ExactWonRequest, GateCode, SettlementTable, parse_won,
};

#[test]
fn parse_won_accepts_canonical_formats() {
    assert_eq!(parse_won("1234500").unwrap(), 1_234_500);
    assert_eq!(parse_won("1,234,500").unwrap(), 1_234_500);
    assert_eq!(parse_won("1,234,500원").unwrap(), 1_234_500);
    assert_eq!(parse_won("₩1,234,500").unwrap(), 1_234_500);
    assert_eq!(parse_won(" 1,234,500 won ").unwrap(), 1_234_500);
    assert_eq!(parse_won("0").unwrap(), 0);
    assert_eq!(parse_won("999").unwrap(), 999);
}

#[test]
fn parse_won_rejects_malformed_inputs() {
    assert_eq!(parse_won("").unwrap_err(), AmountError::Empty);
    assert_eq!(parse_won("   ").unwrap_err(), AmountError::Empty);
    assert_eq!(parse_won("원").unwrap_err(), AmountError::Empty);
    assert_eq!(parse_won("1,23").unwrap_err(), AmountError::InvalidGrouping);
    assert_eq!(
        parse_won("1234,567").unwrap_err(),
        AmountError::InvalidGrouping
    );
    assert_eq!(
        parse_won("1,,234").unwrap_err(),
        AmountError::InvalidGrouping
    );
    assert_eq!(
        parse_won("12a").unwrap_err(),
        AmountError::InvalidCharacter('a')
    );
    assert_eq!(
        parse_won("-100").unwrap_err(),
        AmountError::InvalidCharacter('-')
    );
    assert_eq!(
        parse_won("1,234.50").unwrap_err(),
        AmountError::InvalidCharacter('.')
    );
    let overflow = "9".repeat(40);
    assert_eq!(parse_won(&overflow).unwrap_err(), AmountError::Overflow);
}

#[test]
fn settlement_table_applies_model_corrections() {
    let sheet = "\
# 2026-12 restock settlement
기본금액 : 1,299,000원
S26 : 990,000원
S26 Ultra : 1,150,000원
Fold7 : 1,799,000
";
    let table = SettlementTable::parse(sheet).unwrap();
    assert_eq!(table.base_amount_won, 1_299_000);
    assert_eq!(table.target_amount(None), 1_299_000);
    assert_eq!(table.target_amount(Some("S26")), 990_000);
    assert_eq!(table.target_amount(Some(" S26 Ultra ")), 1_150_000);
    assert_eq!(table.target_amount(Some("Fold7")), 1_799_000);
    assert_eq!(table.target_amount(Some("Unknown")), 1_299_000);
}

#[test]
fn settlement_table_rejects_ambiguous_sheets() {
    assert_eq!(
        SettlementTable::parse("S26 : 990,000").unwrap_err(),
        AmountError::MissingBaseAmount
    );
    assert_eq!(
        SettlementTable::parse("기본금액 : 1,299,000\n기본 : 1,200,000").unwrap_err(),
        AmountError::MalformedSettlement("duplicate base amount")
    );
    assert_eq!(
        SettlementTable::parse("기본금액 : 1,299,000\nS26 : 990,000\nS26 : 1,000,000").unwrap_err(),
        AmountError::DuplicateModel("S26".to_string())
    );
    assert!(SettlementTable::parse("기본금액 1299000").is_err());
    assert!(SettlementTable::parse("기본금액 : 0").is_err());
    assert!(SettlementTable::parse("기본금액 : -5").is_err());
    assert!(SettlementTable::parse("기본금액 : 1,299,000\n : 10").is_err());
}

#[test]
fn discount_basis_points_floors_exact_integer_math() {
    let rule = CardDiscount::bp(500); // 5%
    assert_eq!(rule.discount_for(1_200_000).unwrap(), 60_000);
    assert_eq!(rule.discount_for(333).unwrap(), 16); // 333 * 500 / 10000 = 16.65
    assert_eq!(rule.discount_for(0).unwrap(), 0);
    assert_eq!(BP_DENOMINATOR, 10_000);
    assert_eq!(rule.payable_for(1_200_000).unwrap(), 1_140_000);
}

#[test]
fn discount_fixed_cap_and_min_spend_are_exact() {
    let capped = CardDiscount::bp(1_500).with_max(100_000);
    assert_eq!(capped.discount_for(1_200_000).unwrap(), 100_000);
    assert_eq!(capped.payable_for(1_200_000).unwrap(), 1_100_000);

    let fixed = CardDiscount::fixed(70_000).with_max(50_000);
    assert_eq!(fixed.discount_for(900_000).unwrap(), 50_000);

    let threshold = CardDiscount::bp(1_000).with_min_spend(1_000_000);
    assert_eq!(threshold.discount_for(999_999).unwrap(), 0);
    assert_eq!(threshold.discount_for(1_000_000).unwrap(), 100_000);

    let full = CardDiscount::bp(10_000);
    assert_eq!(full.discount_for(990_000).unwrap(), 990_000);
    assert_eq!(full.payable_for(990_000).unwrap(), 0);
}

#[test]
fn discount_rejects_invalid_rules() {
    assert!(CardDiscount::bp(10_001).validate().is_err());
    assert!(CardDiscount::fixed(-1).validate().is_err());
    assert!(CardDiscount::bp(100).with_max(-1).validate().is_err());
    assert!(CardDiscount::bp(100).with_min_spend(-1).validate().is_err());
    let too_big_fixed = CardDiscount::fixed(2_000_000);
    assert_eq!(
        too_big_fixed.discount_for(1_000_000).unwrap_err(),
        AmountError::DiscountExceedsPrice
    );
    assert_eq!(
        CardDiscount::bp(500).discount_for(-1).unwrap_err(),
        AmountError::InvalidDiscount("price is negative")
    );
}

fn gate(
    target: i128,
    ui: i128,
    listed: Option<i128>,
    discount: Option<CardDiscount>,
    before: Option<i128>,
) -> GateCode {
    ExactWonGate::evaluate(&ExactWonRequest {
        target_amount_won: target,
        ui_pay_button_after_card_discount_won: ui,
        listed_price_won: listed,
        discount,
        ui_pay_button_before_discount_won: before,
    })
    .code
}

#[test]
fn exact_gate_allows_only_exact_match() {
    assert_eq!(
        gate(1_234_500, 1_234_500, None, None, None),
        GateCode::Allow
    );
    assert_eq!(
        gate(1_234_500, 1_234_500, Some(1_234_500), None, None),
        GateCode::Allow
    );
}

#[test]
fn exact_gate_blocks_over_and_under_by_one_won_with_same_code() {
    let over = gate(1_234_500, 1_234_501, None, None, None);
    let under = gate(1_234_500, 1_234_499, None, None, None);
    assert_eq!(over, GateCode::BlockAmountMismatch);
    assert_eq!(under, GateCode::BlockAmountMismatch);
    assert_eq!(over.as_str(), CODE_BLOCK_AMOUNT_MISMATCH);
    assert_eq!(under.as_str(), CODE_BLOCK_AMOUNT_MISMATCH);

    let decision = ExactWonGate::evaluate(&ExactWonRequest {
        target_amount_won: 1_234_500,
        ui_pay_button_after_card_discount_won: 1_234_501,
        listed_price_won: None,
        discount: None,
        ui_pay_button_before_discount_won: None,
    });
    assert!(!decision.allowed());
    assert_eq!(decision.delta_won, 1);
}

#[test]
fn exact_gate_verifies_card_discount_arithmetic() {
    let listed = 1_300_000;
    let discount = CardDiscount::bp(500).with_max(100_000); // 65,000 -> payable 1,235,000
    let target = 1_235_000;
    let allowed = ExactWonGate::evaluate(&ExactWonRequest {
        target_amount_won: target,
        ui_pay_button_after_card_discount_won: target,
        listed_price_won: Some(listed),
        discount: Some(discount),
        ui_pay_button_before_discount_won: Some(listed),
    });
    assert!(allowed.allowed());
    assert_eq!(allowed.computed_discount_won, Some(65_000));
    assert_eq!(allowed.expected_payable_won, Some(target));

    // UI matches target, but discount math does not land on the target.
    assert_eq!(
        gate(
            target,
            target,
            Some(listed),
            Some(CardDiscount::bp(600)),
            None
        ),
        GateCode::BlockAmountMismatch
    );
    // UI pre-discount amount differs from listed price.
    assert_eq!(
        gate(
            target,
            target,
            Some(listed),
            Some(discount),
            Some(listed - 1)
        ),
        GateCode::BlockAmountMismatch
    );
    // UI after discount differs by 1 won from the target.
    assert_eq!(
        gate(
            target,
            target - 1,
            Some(listed),
            Some(discount),
            Some(listed)
        ),
        GateCode::BlockAmountMismatch
    );
    // Capped discount math: 5% of 3,000,000 = 150,000 capped to 100,000.
    let capped = CardDiscount::bp(500).with_max(100_000);
    assert_eq!(
        gate(2_900_000, 2_900_000, Some(3_000_000), Some(capped), None),
        GateCode::Allow
    );
    assert_eq!(
        gate(2_899_999, 2_899_999, Some(3_000_000), Some(capped), None),
        GateCode::BlockAmountMismatch
    );
}

#[test]
fn exact_gate_blocks_invalid_amounts() {
    let cases = [
        (0, 1000, None, None, None),
        (1000, 0, None, None, None),
        (-1, 1000, None, None, None),
        (1000, 1000, Some(0), None, None),
        (1000, 1000, None, Some(CardDiscount::bp(500)), None),
        (1000, 1000, Some(1000), Some(CardDiscount::bp(20_000)), None),
        (
            1000,
            1000,
            Some(1000),
            Some(CardDiscount::fixed(2000)),
            None,
        ),
        (1000, 1000, Some(1000), None, Some(0)),
        (
            500_000,
            500_000,
            Some(1_000_000),
            Some(CardDiscount::bp(10_000)),
            None,
        ),
    ];
    for (target, ui, listed, discount, before) in cases {
        let code = gate(target, ui, listed, discount, before);
        assert_eq!(
            code,
            GateCode::BlockInvalidAmount,
            "case target={target} ui={ui} listed={listed:?}"
        );
        assert_eq!(code.as_str(), CODE_BLOCK_INVALID_AMOUNT);
    }
}

#[test]
fn discount_kind_is_explicit() {
    assert_eq!(CardDiscount::bp(10).kind, DiscountKind::BasisPoints(10));
    assert_eq!(CardDiscount::fixed(10).kind, DiscountKind::Fixed(10));
}
