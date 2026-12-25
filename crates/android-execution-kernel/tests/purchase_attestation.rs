use android_execution_kernel::purchase::attestation::{
    PurchaseAttestation, PurchaseVerdict, attestation_digest, digest_hex, evaluate_purchase_payment,
};
fn base_attestation() -> PurchaseAttestation {
    PurchaseAttestation {
        buyer_id: "buyer-1".to_string(),
        assigned_ids: vec!["buyer-1".to_string(), "buyer-2".to_string()],
        product: "이루리방 재고상품".to_string(),
        option: "기본".to_string(),
        qty: 1,
        target_pay_krw: 1_000,
        actual_pay_button_krw: 1_000,
        card_last4: "4242".to_string(),
        has_safe_phone_number: true,
        random_address_verified: true,
    }
}

fn purchase_allow(att: &PurchaseAttestation) -> u64 {
    match evaluate_purchase_payment(att) {
        PurchaseVerdict::AllowExactPayment { digest } => digest,
        other => panic!("expected allow, got {other:?}"),
    }
}

fn purchase_block(att: &PurchaseAttestation) -> PurchaseVerdict {
    let verdict = evaluate_purchase_payment(att);
    assert!(verdict.is_blocked(), "expected block, got {verdict:?}");
    verdict
}

fn mismatch_parts(verdict: &PurchaseVerdict) -> (i128, i128, i128) {
    match verdict {
        PurchaseVerdict::BlockAmountMismatch {
            expected,
            actual,
            diff,
        } => (*expected, *actual, *diff),
        other => panic!("expected amount mismatch, got {other:?}"),
    }
}

// ---------------------------------------------------------------------------
// Purchase gate (54 tests)
// ---------------------------------------------------------------------------

#[test]
fn purchase_exact_match_allows() {
    assert!(evaluate_purchase_payment(&base_attestation()).is_allowed());
}

#[test]
fn purchase_verdict_allowed_helpers() {
    let verdict = evaluate_purchase_payment(&base_attestation());
    assert!(verdict.is_allowed());
    assert!(!verdict.is_blocked());
    assert!(verdict.digest().is_some());
}

#[test]
fn purchase_verdict_blocked_helpers() {
    let mut att = base_attestation();
    att.actual_pay_button_krw = 1_001;
    let verdict = evaluate_purchase_payment(&att);
    assert!(verdict.is_blocked());
    assert!(!verdict.is_allowed());
    assert!(verdict.digest().is_none());
}

#[test]
fn purchase_verdict_digest_accessor_matches_allow_payload() {
    let att = base_attestation();
    let verdict = evaluate_purchase_payment(&att);
    assert_eq!(verdict.digest(), Some(attestation_digest(&att)));
}

#[test]
fn purchase_verdict_code_values() {
    assert_eq!(
        PurchaseVerdict::AllowExactPayment { digest: 1 }.code(),
        "ALLOW_EXACT_PAYMENT"
    );
    assert_eq!(
        PurchaseVerdict::BlockUnassignedBuyer.code(),
        "BLOCK_UNASSIGNED_BUYER"
    );
    assert_eq!(
        PurchaseVerdict::BlockAmountMismatch {
            expected: 1,
            actual: 2,
            diff: 1
        }
        .code(),
        "BLOCK_AMOUNT_MISMATCH"
    );
    assert_eq!(
        PurchaseVerdict::BlockInvalidQuantity { qty: 0 }.code(),
        "BLOCK_INVALID_QUANTITY"
    );
    assert_eq!(
        PurchaseVerdict::BlockNonPositiveAmount {
            target_pay_krw: 0,
            actual_pay_button_krw: 0
        }
        .code(),
        "BLOCK_NON_POSITIVE_AMOUNT"
    );
    assert_eq!(
        PurchaseVerdict::BlockMissingSafePhoneNumber.code(),
        "BLOCK_MISSING_SAFE_PHONE_NUMBER"
    );
    assert_eq!(
        PurchaseVerdict::BlockUnverifiedRandomAddress.code(),
        "BLOCK_UNVERIFIED_RANDOM_ADDRESS"
    );
}

#[test]
fn purchase_digest_is_deterministic() {
    let att = base_attestation();
    assert_eq!(attestation_digest(&att), attestation_digest(&att));
    assert_eq!(purchase_allow(&att), purchase_allow(&att));
}

#[test]
fn purchase_digest_hex_is_16_lowercase_hex() {
    let hex = digest_hex(attestation_digest(&base_attestation()));
    assert_eq!(hex.len(), 16);
    assert!(
        hex.chars()
            .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
    );
}

#[test]
fn purchase_digest_changes_with_buyer_id() {
    let mut att = base_attestation();
    att.buyer_id = "buyer-2".to_string();
    assert_ne!(
        attestation_digest(&base_attestation()),
        attestation_digest(&att)
    );
}

#[test]
fn purchase_digest_changes_with_assigned_ids_order() {
    let mut att = base_attestation();
    att.assigned_ids = vec!["buyer-2".to_string(), "buyer-1".to_string()];
    assert_ne!(
        attestation_digest(&base_attestation()),
        attestation_digest(&att)
    );
}

#[test]
fn purchase_digest_changes_with_product() {
    let mut att = base_attestation();
    att.product = "다른상품".to_string();
    assert_ne!(
        attestation_digest(&base_attestation()),
        attestation_digest(&att)
    );
}

#[test]
fn purchase_digest_changes_with_option() {
    let mut att = base_attestation();
    att.option = "옵션B".to_string();
    assert_ne!(
        attestation_digest(&base_attestation()),
        attestation_digest(&att)
    );
}

#[test]
fn purchase_digest_changes_with_qty() {
    let mut att = base_attestation();
    att.qty = 2;
    assert_ne!(
        attestation_digest(&base_attestation()),
        attestation_digest(&att)
    );
}

#[test]
fn purchase_digest_changes_with_target_amount() {
    let mut att = base_attestation();
    att.target_pay_krw = 1_001;
    assert_ne!(
        attestation_digest(&base_attestation()),
        attestation_digest(&att)
    );
}

#[test]
fn purchase_digest_changes_with_actual_amount() {
    let mut att = base_attestation();
    att.actual_pay_button_krw = 1_001;
    assert_ne!(
        attestation_digest(&base_attestation()),
        attestation_digest(&att)
    );
}

#[test]
fn purchase_digest_changes_with_card_last4() {
    let mut att = base_attestation();
    att.card_last4 = "1111".to_string();
    assert_ne!(
        attestation_digest(&base_attestation()),
        attestation_digest(&att)
    );
}

#[test]
fn purchase_digest_changes_with_safe_phone_flag() {
    let mut att = base_attestation();
    att.has_safe_phone_number = false;
    assert_ne!(
        attestation_digest(&base_attestation()),
        attestation_digest(&att)
    );
}

#[test]
fn purchase_digest_changes_with_address_flag() {
    let mut att = base_attestation();
    att.random_address_verified = false;
    assert_ne!(
        attestation_digest(&base_attestation()),
        attestation_digest(&att)
    );
}

#[test]
fn purchase_digest_changes_with_assigned_list_length() {
    let mut att = base_attestation();
    att.assigned_ids.push("buyer-3".to_string());
    assert_ne!(
        attestation_digest(&base_attestation()),
        attestation_digest(&att)
    );
}

#[test]
fn purchase_plus_one_won_blocked_mismatch() {
    let mut att = base_attestation();
    att.actual_pay_button_krw = 1_001;
    let verdict = purchase_block(&att);
    assert_eq!(mismatch_parts(&verdict), (1_000, 1_001, 1));
}

#[test]
fn purchase_minus_one_won_blocked_mismatch() {
    let mut att = base_attestation();
    att.actual_pay_button_krw = 999;
    let verdict = purchase_block(&att);
    assert_eq!(mismatch_parts(&verdict), (1_000, 999, -1));
}

#[test]
fn purchase_plus_large_blocked_mismatch() {
    let mut att = base_attestation();
    att.actual_pay_button_krw = 1_500;
    let verdict = purchase_block(&att);
    assert_eq!(mismatch_parts(&verdict), (1_000, 1_500, 500));
}

#[test]
fn purchase_minus_large_blocked_mismatch() {
    let mut att = base_attestation();
    att.actual_pay_button_krw = 500;
    let verdict = purchase_block(&att);
    assert_eq!(mismatch_parts(&verdict), (1_000, 500, -500));
}

#[test]
fn purchase_plus_one_large_amount_blocked() {
    let mut att = base_attestation();
    att.target_pay_krw = 987_654_321;
    att.actual_pay_button_krw = 987_654_322;
    let verdict = purchase_block(&att);
    assert_eq!(mismatch_parts(&verdict), (987_654_321, 987_654_322, 1));
}

#[test]
fn purchase_minus_one_large_amount_blocked() {
    let mut att = base_attestation();
    att.target_pay_krw = 987_654_321;
    att.actual_pay_button_krw = 987_654_320;
    let verdict = purchase_block(&att);
    assert_eq!(mismatch_parts(&verdict), (987_654_321, 987_654_320, -1));
}

#[test]
fn purchase_mismatch_diff_is_signed() {
    let mut att = base_attestation();
    att.actual_pay_button_krw = 1_100;
    assert_eq!(mismatch_parts(&purchase_block(&att)).2, 100);
    att.actual_pay_button_krw = 900;
    assert_eq!(mismatch_parts(&purchase_block(&att)).2, -100);
}

#[test]
fn purchase_mismatch_reports_expected_and_actual() {
    let mut att = base_attestation();
    att.target_pay_krw = 30_000;
    att.actual_pay_button_krw = 29_990;
    assert_eq!(mismatch_parts(&purchase_block(&att)), (30_000, 29_990, -10));
}

#[test]
fn purchase_mismatch_max_i128_no_overflow() {
    let mut att = base_attestation();
    att.target_pay_krw = i128::MAX;
    att.actual_pay_button_krw = i128::MAX - 1;
    assert_eq!(
        mismatch_parts(&purchase_block(&att)),
        (i128::MAX, i128::MAX - 1, -1)
    );
}

#[test]
fn purchase_zero_target_blocked_nonpositive() {
    let mut att = base_attestation();
    att.target_pay_krw = 0;
    assert!(matches!(
        purchase_block(&att),
        PurchaseVerdict::BlockNonPositiveAmount { .. }
    ));
}

#[test]
fn purchase_zero_actual_blocked_nonpositive() {
    let mut att = base_attestation();
    att.actual_pay_button_krw = 0;
    assert!(matches!(
        purchase_block(&att),
        PurchaseVerdict::BlockNonPositiveAmount { .. }
    ));
}

#[test]
fn purchase_negative_target_blocked() {
    let mut att = base_attestation();
    att.target_pay_krw = -1;
    assert!(matches!(
        purchase_block(&att),
        PurchaseVerdict::BlockNonPositiveAmount { .. }
    ));
}

#[test]
fn purchase_negative_actual_blocked() {
    let mut att = base_attestation();
    att.actual_pay_button_krw = -1;
    assert!(matches!(
        purchase_block(&att),
        PurchaseVerdict::BlockNonPositiveAmount { .. }
    ));
}

#[test]
fn purchase_both_negative_blocked() {
    let mut att = base_attestation();
    att.target_pay_krw = -100;
    att.actual_pay_button_krw = -100;
    assert!(matches!(
        purchase_block(&att),
        PurchaseVerdict::BlockNonPositiveAmount {
            target_pay_krw: -100,
            actual_pay_button_krw: -100
        }
    ));
}

#[test]
fn purchase_target_negative_actual_positive_blocked() {
    let mut att = base_attestation();
    att.target_pay_krw = -5_000;
    att.actual_pay_button_krw = 5_000;
    assert!(matches!(
        purchase_block(&att),
        PurchaseVerdict::BlockNonPositiveAmount { .. }
    ));
}

#[test]
fn purchase_target_positive_actual_negative_blocked() {
    let mut att = base_attestation();
    att.actual_pay_button_krw = -5_000;
    assert!(matches!(
        purchase_block(&att),
        PurchaseVerdict::BlockNonPositiveAmount { .. }
    ));
}

#[test]
fn purchase_zero_qty_blocked() {
    let mut att = base_attestation();
    att.qty = 0;
    assert_eq!(
        purchase_block(&att),
        PurchaseVerdict::BlockInvalidQuantity { qty: 0 }
    );
}

#[test]
fn purchase_qty_two_exact_allowed() {
    let mut att = base_attestation();
    att.qty = 2;
    assert!(evaluate_purchase_payment(&att).is_allowed());
}

#[test]
fn purchase_qty_max_exact_allowed() {
    let mut att = base_attestation();
    att.qty = u32::MAX;
    assert!(evaluate_purchase_payment(&att).is_allowed());
}

#[test]
fn purchase_zero_qty_precedes_amount_check() {
    let mut att = base_attestation();
    att.qty = 0;
    att.target_pay_krw = 0;
    assert_eq!(
        purchase_block(&att),
        PurchaseVerdict::BlockInvalidQuantity { qty: 0 }
    );
}

#[test]
fn purchase_unassigned_buyer_blocked() {
    let mut att = base_attestation();
    att.buyer_id = "intruder".to_string();
    assert_eq!(purchase_block(&att), PurchaseVerdict::BlockUnassignedBuyer);
}

#[test]
fn purchase_empty_buyer_blocked() {
    let mut att = base_attestation();
    att.buyer_id = String::new();
    assert_eq!(purchase_block(&att), PurchaseVerdict::BlockUnassignedBuyer);
}

#[test]
fn purchase_whitespace_buyer_blocked() {
    let mut att = base_attestation();
    att.buyer_id = "   ".to_string();
    att.assigned_ids = vec!["   ".to_string()];
    assert_eq!(purchase_block(&att), PurchaseVerdict::BlockUnassignedBuyer);
}

#[test]
fn purchase_empty_assigned_ids_blocked() {
    let mut att = base_attestation();
    att.assigned_ids.clear();
    assert_eq!(purchase_block(&att), PurchaseVerdict::BlockUnassignedBuyer);
}

#[test]
fn purchase_similar_buyer_id_not_accepted() {
    let mut att = base_attestation();
    att.buyer_id = "buyer-1 ".to_string();
    assert_eq!(purchase_block(&att), PurchaseVerdict::BlockUnassignedBuyer);
}

#[test]
fn purchase_buyer_in_second_assigned_id_allowed() {
    let mut att = base_attestation();
    att.buyer_id = "buyer-2".to_string();
    assert!(evaluate_purchase_payment(&att).is_allowed());
}

#[test]
fn purchase_duplicate_assigned_ids_still_allow() {
    let mut att = base_attestation();
    att.assigned_ids = vec![
        "buyer-1".to_string(),
        "buyer-1".to_string(),
        "buyer-1".to_string(),
    ];
    assert!(evaluate_purchase_payment(&att).is_allowed());
}

#[test]
fn purchase_unassigned_precedes_qty_check() {
    let mut att = base_attestation();
    att.buyer_id = "intruder".to_string();
    att.qty = 0;
    assert_eq!(purchase_block(&att), PurchaseVerdict::BlockUnassignedBuyer);
}

#[test]
fn purchase_missing_safe_phone_blocked() {
    let mut att = base_attestation();
    att.has_safe_phone_number = false;
    assert_eq!(
        purchase_block(&att),
        PurchaseVerdict::BlockMissingSafePhoneNumber
    );
}

#[test]
fn purchase_missing_address_blocked() {
    let mut att = base_attestation();
    att.random_address_verified = false;
    assert_eq!(
        purchase_block(&att),
        PurchaseVerdict::BlockUnverifiedRandomAddress
    );
}

#[test]
fn purchase_both_flags_missing_blocks_phone_first() {
    let mut att = base_attestation();
    att.has_safe_phone_number = false;
    att.random_address_verified = false;
    assert_eq!(
        purchase_block(&att),
        PurchaseVerdict::BlockMissingSafePhoneNumber
    );
}

#[test]
fn purchase_mismatch_precedes_missing_phone() {
    let mut att = base_attestation();
    att.actual_pay_button_krw = 1_001;
    att.has_safe_phone_number = false;
    assert_eq!(
        purchase_block(&att),
        PurchaseVerdict::BlockAmountMismatch {
            expected: 1_000,
            actual: 1_001,
            diff: 1
        }
    );
}

#[test]
fn purchase_exact_boundary_one_won_allowed() {
    let mut att = base_attestation();
    att.target_pay_krw = 1;
    att.actual_pay_button_krw = 1;
    assert!(evaluate_purchase_payment(&att).is_allowed());
}

#[test]
fn purchase_digest_matches_allow_payload() {
    let att = base_attestation();
    let verdict = evaluate_purchase_payment(&att);
    assert_eq!(
        verdict,
        PurchaseVerdict::AllowExactPayment {
            digest: attestation_digest(&att)
        }
    );
}

#[test]
fn purchase_digest_whitespace_sensitive() {
    let mut att = base_attestation();
    att.product = "이루리방 재고상품 ".to_string();
    assert_ne!(
        attestation_digest(&base_attestation()),
        attestation_digest(&att)
    );
}

#[test]
fn purchase_korean_fields_digest_deterministic() {
    let att = base_attestation();
    let first = attestation_digest(&att);
    let mut clone = att.clone();
    assert_eq!(first, attestation_digest(&clone));
    clone.buyer_id = "구매자-1".to_string();
    clone.assigned_ids.push("구매자-1".to_string());
    let mut att2 = clone.clone();
    assert_eq!(attestation_digest(&clone), attestation_digest(&att2));
    att2.option = "옵션".to_string();
    assert_ne!(attestation_digest(&clone), attestation_digest(&att2));
}

#[test]
fn purchase_verdict_equality_is_structural() {
    let a = PurchaseVerdict::BlockAmountMismatch {
        expected: 10,
        actual: 11,
        diff: 1,
    };
    let b = PurchaseVerdict::BlockAmountMismatch {
        expected: 10,
        actual: 11,
        diff: 1,
    };
    assert_eq!(a, b);
}

// ---------------------------------------------------------------------------
