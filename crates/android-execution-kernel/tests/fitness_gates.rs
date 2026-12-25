use android_execution_kernel::{
    ActionLoopBreaker, AdbLease, AdbLockError, AdbLockManager, LoopAuditOutcome, LoopBreach,
    LoopBreakerConfig, LoopVerdict, PurchaseAttestation, PurchaseVerdict, action_fingerprint,
    attestation_digest, digest_hex, evaluate_purchase_payment, mask_sensitive,
    mask_sensitive_with_count,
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
// ADB lock manager (60 tests)
// ---------------------------------------------------------------------------

fn mgr_with_lease(
    serial: &str,
    owner_pid: u32,
    now_ms: u64,
    lease_ms: u64,
) -> (AdbLockManager, AdbLease) {
    let mut mgr = AdbLockManager::new();
    let lease = mgr
        .acquire(serial, owner_pid, now_ms, lease_ms)
        .expect("lease should be granted");
    (mgr, lease)
}

#[test]
fn adb_acquire_grants_lease() {
    let (_, lease) = mgr_with_lease("R3CR409R71J", 101, 1_000, 5_000);
    assert_eq!(lease.owner_pid, 101);
    assert_eq!(lease.serial, "R3CR409R71J");
}

#[test]
fn adb_acquire_sets_deadline() {
    let (_, lease) = mgr_with_lease("R3CR409R71J", 101, 1_000, 5_000);
    assert_eq!(lease.acquired_at_ms, 1_000);
    assert_eq!(lease.lease_until_ms, 6_000);
}

#[test]
fn adb_acquire_same_owner_while_live_busy() {
    let (mut mgr, _) = mgr_with_lease("R3CR409R71J", 101, 0, 1_000);
    let err = mgr.acquire("R3CR409R71J", 101, 500, 1_000).unwrap_err();
    assert!(matches!(err, AdbLockError::DeviceBusy { .. }));
}

#[test]
fn adb_acquire_other_owner_busy() {
    let (mut mgr, _) = mgr_with_lease("R3CR409R71J", 101, 0, 1_000);
    let err = mgr.acquire("R3CR409R71J", 202, 500, 1_000).unwrap_err();
    assert!(matches!(err, AdbLockError::DeviceBusy { .. }));
}

#[test]
fn adb_busy_error_fields() {
    let (mut mgr, _) = mgr_with_lease("R3CR409R71J", 101, 0, 1_000);
    let err = mgr.acquire("R3CR409R71J", 202, 250, 1_000).unwrap_err();
    assert_eq!(
        err,
        AdbLockError::DeviceBusy {
            serial: "R3CR409R71J".to_string(),
            owner_pid: 101,
            lease_until_ms: 1_000
        }
    );
}

#[test]
fn adb_busy_leaves_existing_lease_intact() {
    let (mut mgr, lease) = mgr_with_lease("R3CR409R71J", 101, 0, 1_000);
    let _ = mgr.acquire("R3CR409R71J", 202, 400, 9_000);
    assert_eq!(mgr.active_lease("R3CR409R71J", 500).unwrap(), Some(lease));
}

#[test]
fn adb_release_owner_succeeds() {
    let (mut mgr, _) = mgr_with_lease("R3CR409R71J", 101, 0, 1_000);
    assert_eq!(mgr.release("R3CR409R71J", 101, 500), Ok(()));
    assert_eq!(mgr.active_lease("R3CR409R71J", 500).unwrap(), None);
}

#[test]
fn adb_release_then_reacquire_other_owner() {
    let (mut mgr, _) = mgr_with_lease("R3CR409R71J", 101, 0, 1_000);
    mgr.release("R3CR409R71J", 101, 100).unwrap();
    let lease = mgr.acquire("R3CR409R71J", 202, 200, 1_000).unwrap();
    assert_eq!(lease.owner_pid, 202);
}

#[test]
fn adb_release_other_owner_unauthorized() {
    let (mut mgr, _) = mgr_with_lease("R3CR409R71J", 101, 0, 1_000);
    let err = mgr.release("R3CR409R71J", 202, 500).unwrap_err();
    assert_eq!(
        err,
        AdbLockError::UnauthorizedRelease {
            serial: "R3CR409R71J".to_string(),
            owner_pid: 202,
            current_owner_pid: 101
        }
    );
}

#[test]
fn adb_unauthorized_release_error_fields() {
    let (mut mgr, _) = mgr_with_lease("emulator-5554", 7, 10, 500);
    match mgr.release("emulator-5554", 8, 20) {
        Err(AdbLockError::UnauthorizedRelease {
            serial,
            owner_pid,
            current_owner_pid,
        }) => {
            assert_eq!(serial, "emulator-5554");
            assert_eq!(owner_pid, 8);
            assert_eq!(current_owner_pid, 7);
        }
        other => panic!("expected unauthorized, got {other:?}"),
    }
}

#[test]
fn adb_unauthorized_release_keeps_lease() {
    let (mut mgr, leaf) = mgr_with_lease("R3CR409R71J", 101, 0, 1_000);
    let _ = mgr.release("R3CR409R71J", 202, 100);
    assert_eq!(mgr.active_lease("R3CR409R71J", 100).unwrap(), Some(leaf));
}

#[test]
fn adb_unauthorized_release_does_not_allow_reacquire() {
    let (mut mgr, _) = mgr_with_lease("R3CR409R71J", 101, 0, 1_000);
    let _ = mgr.release("R3CR409R71J", 202, 100);
    assert!(matches!(
        mgr.acquire("R3CR409R71J", 202, 100, 1_000),
        Err(AdbLockError::DeviceBusy { .. })
    ));
}

#[test]
fn adb_release_unknown_serial_not_held() {
    let mut mgr = AdbLockManager::new();
    assert_eq!(
        mgr.release("R3CR409R71J", 101, 0),
        Err(AdbLockError::NotHeld {
            serial: "R3CR409R71J".to_string()
        })
    );
}

#[test]
fn adb_release_twice_second_not_held() {
    let (mut mgr, _) = mgr_with_lease("R3CR409R71J", 101, 0, 1_000);
    mgr.release("R3CR409R71J", 101, 100).unwrap();
    assert!(matches!(
        mgr.release("R3CR409R71J", 101, 200),
        Err(AdbLockError::NotHeld { .. })
    ));
}

#[test]
fn adb_lease_expires_at_boundary() {
    let (mut mgr, _) = mgr_with_lease("R3CR409R71J", 101, 0, 1_000);
    assert_eq!(mgr.active_lease("R3CR409R71J", 1_000).unwrap(), None);
}

#[test]
fn adb_lease_live_one_ms_before_boundary() {
    let (mut mgr, _) = mgr_with_lease("R3CR409R71J", 101, 0, 1_000);
    assert!(mgr.active_lease("R3CR409R71J", 999).unwrap().is_some());
}

#[test]
fn adb_expired_lease_reclaimed_by_acquire() {
    let (mut mgr, _) = mgr_with_lease("R3CR409R71J", 101, 0, 1_000);
    let lease = mgr.acquire("R3CR409R71J", 202, 1_000, 1_000).unwrap();
    assert_eq!(lease.owner_pid, 202);
    assert_eq!(lease.acquired_at_ms, 1_000);
}

#[test]
fn adb_release_expired_lease_returns_lease_expired() {
    let (mut mgr, _) = mgr_with_lease("R3CR409R71J", 101, 0, 1_000);
    let err = mgr.release("R3CR409R71J", 101, 1_500).unwrap_err();
    assert_eq!(
        err,
        AdbLockError::LeaseExpired {
            serial: "R3CR409R71J".to_string(),
            owner_pid: 101,
            expired_at_ms: 1_000
        }
    );
}

#[test]
fn adb_release_expired_removes_record() {
    let (mut mgr, _) = mgr_with_lease("R3CR409R71J", 101, 0, 1_000);
    let _ = mgr.release("R3CR409R71J", 101, 1_500);
    assert!(mgr.is_empty());
    assert!(matches!(
        mgr.release("R3CR409R71J", 101, 1_600),
        Err(AdbLockError::NotHeld { .. })
    ));
}

#[test]
fn adb_renew_owner_extends_deadline() {
    let (mut mgr, _) = mgr_with_lease("R3CR409R71J", 101, 0, 1_000);
    let lease = mgr.renew("R3CR409R71J", 101, 500, 2_000).unwrap();
    assert_eq!(lease.lease_until_ms, 2_500);
    assert!(mgr.active_lease("R3CR409R71J", 2_400).unwrap().is_some());
}

#[test]
fn adb_renew_preserves_acquired_at() {
    let (mut mgr, _) = mgr_with_lease("R3CR409R71J", 101, 100, 1_000);
    let lease = mgr.renew("R3CR409R71J", 101, 500, 2_000).unwrap();
    assert_eq!(lease.acquired_at_ms, 100);
}

#[test]
fn adb_renew_other_owner_unauthorized() {
    let (mut mgr, _) = mgr_with_lease("R3CR409R71J", 101, 0, 1_000);
    assert!(matches!(
        mgr.renew("R3CR409R71J", 202, 100, 1_000),
        Err(AdbLockError::UnauthorizedRelease { .. })
    ));
}

#[test]
fn adb_renew_expired_lease_fails() {
    let (mut mgr, _) = mgr_with_lease("R3CR409R71J", 101, 0, 1_000);
    assert_eq!(
        mgr.renew("R3CR409R71J", 101, 1_000, 1_000),
        Err(AdbLockError::LeaseExpired {
            serial: "R3CR409R71J".to_string(),
            owner_pid: 101,
            expired_at_ms: 1_000
        })
    );
}

#[test]
fn adb_renew_zero_duration_invalid() {
    let (mut mgr, _) = mgr_with_lease("R3CR409R71J", 101, 0, 1_000);
    assert_eq!(
        mgr.renew("R3CR409R71J", 101, 100, 0),
        Err(AdbLockError::InvalidLeaseDuration)
    );
}

#[test]
fn adb_renew_unknown_serial_not_held() {
    let mut mgr = AdbLockManager::new();
    assert!(matches!(
        mgr.renew("R3CR409R71J", 101, 0, 1_000),
        Err(AdbLockError::NotHeld { .. })
    ));
}

#[test]
fn adb_active_lease_returns_live() {
    let (mut mgr, lease) = mgr_with_lease("R3CR409R71J", 101, 100, 1_000);
    assert_eq!(mgr.active_lease("R3CR409R71J", 200).unwrap(), Some(lease));
}

#[test]
fn adb_active_lease_reclaims_expired() {
    let (mut mgr, _) = mgr_with_lease("R3CR409R71J", 101, 0, 1_000);
    assert_eq!(mgr.active_lease("R3CR409R71J", 1_000).unwrap(), None);
    assert!(mgr.is_empty());
}

#[test]
fn adb_active_lease_none_for_unknown() {
    let mut mgr = AdbLockManager::new();
    assert_eq!(mgr.active_lease("unknown", 0).unwrap(), None);
}

#[test]
fn adb_active_lease_clock_regression() {
    let (mut mgr, _) = mgr_with_lease("R3CR409R71J", 101, 100, 1_000);
    assert_eq!(
        mgr.active_lease("R3CR409R71J", 99),
        Err(AdbLockError::ClockRegression {
            last_ms: 100,
            now_ms: 99
        })
    );
}

#[test]
fn adb_active_serials_sorted() {
    let mut mgr = AdbLockManager::new();
    mgr.acquire("zeta", 1, 0, 1_000).unwrap();
    mgr.acquire("alpha", 2, 0, 1_000).unwrap();
    mgr.acquire("R3CR409R71J", 3, 0, 1_000).unwrap();
    let serials = mgr.active_serials(10).unwrap();
    assert_eq!(serials, vec!["R3CR409R71J", "alpha", "zeta"]);
}

#[test]
fn adb_active_serials_reclaims_expired() {
    let mut mgr = AdbLockManager::new();
    mgr.acquire("short", 1, 0, 100).unwrap();
    mgr.acquire("long", 2, 0, 1_000).unwrap();
    assert_eq!(mgr.active_serials(100).unwrap(), vec!["long"]);
}

#[test]
fn adb_reclaim_expired_counts() {
    let mut mgr = AdbLockManager::new();
    mgr.acquire("a", 1, 0, 100).unwrap();
    mgr.acquire("b", 2, 0, 100).unwrap();
    mgr.acquire("c", 3, 0, 1_000).unwrap();
    assert_eq!(mgr.reclaim_expired(100).unwrap(), 2);
    assert_eq!(mgr.stored_len(), 1);
}

#[test]
fn adb_reclaim_expired_zero_when_live() {
    let (mut mgr, _) = mgr_with_lease("R3CR409R71J", 101, 0, 1_000);
    assert_eq!(mgr.reclaim_expired(999).unwrap(), 0);
}

#[test]
fn adb_clock_regression_acquire() {
    let (mut mgr, _) = mgr_with_lease("R3CR409R71J", 101, 100, 1_000);
    assert_eq!(
        mgr.acquire("other", 202, 99, 1_000),
        Err(AdbLockError::ClockRegression {
            last_ms: 100,
            now_ms: 99
        })
    );
}

#[test]
fn adb_clock_regression_release() {
    let (mut mgr, _) = mgr_with_lease("R3CR409R71J", 101, 100, 1_000);
    assert_eq!(
        mgr.release("R3CR409R71J", 101, 99),
        Err(AdbLockError::ClockRegression {
            last_ms: 100,
            now_ms: 99
        })
    );
}

#[test]
fn adb_clock_regression_renew() {
    let (mut mgr, _) = mgr_with_lease("R3CR409R71J", 101, 100, 1_000);
    assert_eq!(
        mgr.renew("R3CR409R71J", 101, 99, 1_000),
        Err(AdbLockError::ClockRegression {
            last_ms: 100,
            now_ms: 99
        })
    );
}

#[test]
fn adb_clock_regression_active_serials() {
    let (mut mgr, _) = mgr_with_lease("R3CR409R71J", 101, 100, 1_000);
    assert!(matches!(
        mgr.active_serials(99),
        Err(AdbLockError::ClockRegression { .. })
    ));
}

#[test]
fn adb_clock_regression_reclaim() {
    let (mut mgr, _) = mgr_with_lease("R3CR409R71J", 101, 100, 1_000);
    assert!(matches!(
        mgr.reclaim_expired(99),
        Err(AdbLockError::ClockRegression { .. })
    ));
}

#[test]
fn adb_equal_timestamps_allowed() {
    let mut mgr = AdbLockManager::new();
    mgr.acquire("a", 1, 100, 100).unwrap();
    assert_eq!(mgr.reclaim_expired(100).unwrap(), 0);
    assert_eq!(mgr.reclaim_expired(100).unwrap(), 0);
    assert_eq!(mgr.reclaim_expired(200).unwrap(), 1);
    assert_eq!(mgr.reclaim_expired(200).unwrap(), 0);
    assert_eq!(mgr.last_now_ms(), Some(200));
}

#[test]
fn adb_zero_lease_duration_invalid() {
    let mut mgr = AdbLockManager::new();
    assert_eq!(
        mgr.acquire("R3CR409R71J", 101, 0, 0),
        Err(AdbLockError::InvalidLeaseDuration)
    );
}

#[test]
fn adb_zero_owner_pid_invalid() {
    let mut mgr = AdbLockManager::new();
    assert_eq!(
        mgr.acquire("R3CR409R71J", 0, 0, 1_000),
        Err(AdbLockError::InvalidOwnerPid)
    );
}

#[test]
fn adb_empty_serial_invalid() {
    let mut mgr = AdbLockManager::new();
    assert_eq!(
        mgr.acquire("", 101, 0, 1_000),
        Err(AdbLockError::InvalidSerial)
    );
}

#[test]
fn adb_whitespace_serial_invalid() {
    let mut mgr = AdbLockManager::new();
    assert_eq!(
        mgr.acquire("R3CR 409R71J", 101, 0, 1_000),
        Err(AdbLockError::InvalidSerial)
    );
    assert_eq!(
        mgr.acquire(" ", 101, 0, 1_000),
        Err(AdbLockError::InvalidSerial)
    );
}

#[test]
fn adb_control_char_serial_invalid() {
    let mut mgr = AdbLockManager::new();
    assert_eq!(
        mgr.acquire("adb\nserial", 101, 0, 1_000),
        Err(AdbLockError::InvalidSerial)
    );
    assert_eq!(
        mgr.acquire("adb\t0", 101, 0, 1_000),
        Err(AdbLockError::InvalidSerial)
    );
}

#[test]
fn adb_lease_overflow_invalid() {
    let mut mgr = AdbLockManager::new();
    assert_eq!(
        mgr.acquire("R3CR409R71J", 101, u64::MAX, 1),
        Err(AdbLockError::LeaseOverflow)
    );
}

#[test]
fn adb_max_now_plus_positive_overflow() {
    let mut mgr = AdbLockManager::new();
    assert_eq!(
        mgr.acquire("R3CR409R71J", 101, u64::MAX - 5, 6),
        Err(AdbLockError::LeaseOverflow)
    );
}

#[test]
fn adb_valid_network_serial() {
    let mut mgr = AdbLockManager::new();
    assert!(mgr.acquire("192.168.0.25:5555", 101, 0, 1_000).is_ok());
}

#[test]
fn adb_valid_emulator_serial() {
    let mut mgr = AdbLockManager::new();
    assert!(mgr.acquire("emulator-5554", 101, 0, 1_000).is_ok());
}

#[test]
fn adb_s21_serial_supported() {
    let mut mgr = AdbLockManager::new();
    let lease = mgr.acquire("R3CR409R71J", 4_242, 0, 30_000).unwrap();
    assert_eq!(lease.serial, "R3CR409R71J");
}

#[test]
fn adb_multiple_devices_independent() {
    let mut mgr = AdbLockManager::new();
    let a = mgr.acquire("device-a", 101, 0, 1_000).unwrap();
    let b = mgr.acquire("device-b", 202, 0, 1_000).unwrap();
    assert_eq!(a.owner_pid, 101);
    assert_eq!(b.owner_pid, 202);
    assert_eq!(
        mgr.active_serials(10).unwrap(),
        vec!["device-a", "device-b"]
    );
}

#[test]
fn adb_release_one_keeps_other() {
    let mut mgr = AdbLockManager::new();
    mgr.acquire("device-a", 101, 0, 1_000).unwrap();
    mgr.acquire("device-b", 202, 0, 1_000).unwrap();
    mgr.release("device-a", 101, 100).unwrap();
    assert_eq!(mgr.active_serials(100).unwrap(), vec!["device-b"]);
}

#[test]
fn adb_same_owner_multiple_devices() {
    let mut mgr = AdbLockManager::new();
    assert!(mgr.acquire("device-a", 101, 0, 1_000).is_ok());
    assert!(mgr.acquire("device-b", 101, 0, 1_000).is_ok());
}

#[test]
fn adb_invalid_serial_does_not_advance_clock() {
    let mut mgr = AdbLockManager::new();
    let _ = mgr.acquire("bad serial", 101, 500, 1_000);
    assert_eq!(mgr.last_now_ms(), None);
    assert!(mgr.acquire("ok", 101, 100, 1_000).is_ok());
}

#[test]
fn adb_invalid_duration_does_not_advance_clock() {
    let mut mgr = AdbLockManager::new();
    let _ = mgr.acquire("R3CR409R71J", 101, 500, 0);
    assert_eq!(mgr.last_now_ms(), None);
}

#[test]
fn adb_busy_advances_clock_and_reclaims_other() {
    let mut mgr = AdbLockManager::new();
    mgr.acquire("a", 1, 0, 100).unwrap();
    mgr.acquire("b", 2, 0, 1_000).unwrap();
    let _ = mgr.acquire("b", 3, 200, 1_000);
    assert_eq!(mgr.active_serials(200).unwrap(), vec!["b"]);
}

#[test]
fn adb_expired_renew_removes_record() {
    let (mut mgr, _) = mgr_with_lease("R3CR409R71J", 101, 0, 100);
    let _ = mgr.renew("R3CR409R71J", 101, 200, 100);
    assert!(mgr.is_empty());
}

#[test]
fn adb_lease_remaining_ms() {
    let (_, lease) = mgr_with_lease("R3CR409R71J", 101, 100, 1_000);
    assert_eq!(lease.remaining_ms(100), 1_000);
    assert_eq!(lease.remaining_ms(600), 500);
    assert_eq!(lease.remaining_ms(1_100), 0);
    assert_eq!(lease.remaining_ms(9_999), 0);
}

#[test]
fn adb_lease_is_expired_boundary() {
    let (_, lease) = mgr_with_lease("R3CR409R71J", 101, 100, 1_000);
    assert!(!lease.is_expired(1_099));
    assert!(lease.is_expired(1_100));
    assert!(lease.is_expired(1_101));
}

#[test]
fn adb_stored_len_and_is_empty() {
    let mut mgr = AdbLockManager::new();
    assert!(mgr.is_empty());
    assert_eq!(mgr.stored_len(), 0);
    mgr.acquire("R3CR409R71J", 101, 0, 1_000).unwrap();
    assert!(!mgr.is_empty());
    assert_eq!(mgr.stored_len(), 1);
    mgr.release("R3CR409R71J", 101, 100).unwrap();
    assert!(mgr.is_empty());
}

#[test]
fn adb_error_codes_are_stable() {
    assert_eq!(AdbLockError::InvalidSerial.code(), "INVALID_SERIAL");
    assert_eq!(AdbLockError::InvalidOwnerPid.code(), "INVALID_OWNER_PID");
    assert_eq!(
        AdbLockError::InvalidLeaseDuration.code(),
        "INVALID_LEASE_DURATION"
    );
    assert_eq!(AdbLockError::LeaseOverflow.code(), "LEASE_OVERFLOW");
    assert_eq!(
        AdbLockError::ClockRegression {
            last_ms: 2,
            now_ms: 1
        }
        .code(),
        "CLOCK_REGRESSION"
    );
    assert_eq!(
        AdbLockError::DeviceBusy {
            serial: "s".to_string(),
            owner_pid: 1,
            lease_until_ms: 2
        }
        .code(),
        "DEVICE_BUSY"
    );
    assert_eq!(
        AdbLockError::UnauthorizedRelease {
            serial: "s".to_string(),
            owner_pid: 1,
            current_owner_pid: 2
        }
        .code(),
        "UNAUTHORIZED_RELEASE"
    );
    assert_eq!(
        AdbLockError::NotHeld {
            serial: "s".to_string()
        }
        .code(),
        "NOT_HELD"
    );
    assert_eq!(
        AdbLockError::LeaseExpired {
            serial: "s".to_string(),
            owner_pid: 1,
            expired_at_ms: 2
        }
        .code(),
        "LEASE_EXPIRED"
    );
}

#[test]
fn adb_collision_simulation_alternating_workers() {
    let mut mgr = AdbLockManager::new();
    mgr.acquire("R3CR409R71J", 1001, 0, 5_000).unwrap();
    for now in [1_000, 2_500, 4_999] {
        assert!(matches!(
            mgr.acquire("R3CR409R71J", 2002, now, 5_000),
            Err(AdbLockError::DeviceBusy { .. })
        ));
    }
    let second = mgr.acquire("R3CR409R71J", 2002, 5_000, 5_000).unwrap();
    assert_eq!(second.owner_pid, 2002);
    assert!(matches!(
        mgr.release("R3CR409R71J", 1001, 6_000),
        Err(AdbLockError::UnauthorizedRelease { .. })
    ));
    assert!(matches!(
        mgr.acquire("R3CR409R71J", 1001, 9_999, 5_000),
        Err(AdbLockError::DeviceBusy { .. })
    ));
    let third = mgr.acquire("R3CR409R71J", 1001, 10_000, 5_000).unwrap();
    assert_eq!(third.owner_pid, 1001);
}

// ---------------------------------------------------------------------------
// Loop breaker (80 tests)
// ---------------------------------------------------------------------------

fn breaker() -> ActionLoopBreaker {
    ActionLoopBreaker::default()
}

#[test]
fn loop_allows_first_action() {
    let mut b = breaker();
    assert_eq!(b.observe(0, "tap:buy"), LoopVerdict::Allow { step: 1 });
}

#[test]
fn loop_step_numbers_increment() {
    let mut b = breaker();
    assert_eq!(b.observe(0, "a"), LoopVerdict::Allow { step: 1 });
    assert_eq!(b.observe(1, "b"), LoopVerdict::Allow { step: 2 });
    assert_eq!(b.observe(2, "c"), LoopVerdict::Allow { step: 3 });
    assert_eq!(b.steps(), 3);
}

#[test]
fn loop_exact_repeat_blocks_third_default() {
    let mut b = breaker();
    assert!(b.observe(0, "tap:buy").is_allowed());
    assert!(b.observe(1, "tap:buy").is_allowed());
    assert!(matches!(
        b.observe(2, "tap:buy"),
        LoopVerdict::Block {
            breach: LoopBreach::ExactRepeat { count: 3, .. },
            ..
        }
    ));
}

#[test]
fn loop_exact_repeat_blocks_second_when_threshold_two() {
    let config = LoopBreakerConfig::new(10, 2, 2);
    let mut b = ActionLoopBreaker::new(config);
    assert!(b.observe(0, "tap").is_allowed());
    assert!(matches!(
        b.observe(1, "tap"),
        LoopVerdict::Block {
            breach: LoopBreach::ExactRepeat { count: 2, .. },
            ..
        }
    ));
}

#[test]
fn loop_exact_repeat_breach_fields() {
    let mut b = breaker();
    b.observe(0, "tap");
    b.observe(1, "tap");
    let verdict = b.observe(2, "tap");
    assert_eq!(
        verdict.breach(),
        Some(&LoopBreach::ExactRepeat {
            fingerprint: action_fingerprint("tap"),
            count: 3
        })
    );
}

#[test]
fn loop_different_actions_allowed() {
    let mut b = breaker();
    assert!(b.observe(0, "a").is_allowed());
    assert!(b.observe(1, "b").is_allowed());
    assert!(b.observe(2, "c").is_allowed());
    assert!(b.observe(3, "d").is_allowed());
}

#[test]
fn loop_exact_repeat_flag_fingerprint_matches() {
    let mut b = breaker();
    b.observe(0, "same");
    b.observe(1, "same");
    let verdict = b.observe(2, "same");
    match verdict {
        LoopVerdict::Block {
            breach: LoopBreach::ExactRepeat { fingerprint, .. },
            ..
        } => assert_eq!(fingerprint, action_fingerprint("same")),
        other => panic!("unexpected {other:?}"),
    }
}

#[test]
fn loop_exact_repeat_blocked_attempt_does_not_consume_step() {
    let mut b = breaker();
    b.observe(0, "x");
    b.observe(1, "x");
    b.observe(2, "x");
    assert_eq!(b.steps(), 2);
    assert_eq!(b.allowed_count(), 2);
    assert_eq!(b.blocked_count(), 1);
}

#[test]
fn loop_repeat_block_then_different_action_allowed() {
    let mut b = breaker();
    b.observe(0, "x");
    b.observe(1, "x");
    b.observe(2, "x");
    assert_eq!(b.observe(3, "y"), LoopVerdict::Allow { step: 3 });
}

#[test]
fn loop_repeated_block_after_threshold_stays_blocked() {
    let mut b = breaker();
    b.observe(0, "x");
    b.observe(1, "x");
    assert!(b.observe(2, "x").is_blocked());
    assert!(matches!(
        b.observe(3, "x"),
        LoopVerdict::Block {
            breach: LoopBreach::ExactRepeat { count: 4, .. },
            ..
        }
    ));
}

#[test]
fn loop_abab_blocks_on_fourth() {
    let mut b = breaker();
    b.observe(0, "A");
    b.observe(1, "B");
    b.observe(2, "A");
    let verdict = b.observe(3, "B");
    assert!(matches!(
        verdict,
        LoopVerdict::Block {
            breach: LoopBreach::AlternatingLoop { cycles: 2, .. },
            ..
        }
    ));
}

#[test]
fn loop_abab_breach_fields() {
    let mut b = breaker();
    b.observe(0, "A");
    b.observe(1, "B");
    b.observe(2, "A");
    let verdict = b.observe(3, "B");
    assert_eq!(
        verdict.breach(),
        Some(&LoopBreach::AlternatingLoop {
            first: action_fingerprint("A"),
            second: action_fingerprint("B"),
            cycles: 2
        })
    );
}

#[test]
fn loop_abab_config_three_allows_fifth() {
    let config = LoopBreakerConfig::new(20, 5, 3);
    let mut b = ActionLoopBreaker::new(config);
    assert!(b.observe(0, "A").is_allowed());
    assert!(b.observe(1, "B").is_allowed());
    assert!(b.observe(2, "A").is_allowed());
    assert!(b.observe(3, "B").is_allowed());
    assert!(b.observe(4, "A").is_allowed());
}

#[test]
fn loop_abab_config_three_blocks_sixth() {
    let config = LoopBreakerConfig::new(20, 5, 3);
    let mut b = ActionLoopBreaker::new(config);
    for (ts, action) in [(0, "A"), (1, "B"), (2, "A"), (3, "B"), (4, "A")] {
        assert!(b.observe(ts, action).is_allowed());
    }
    assert!(matches!(
        b.observe(5, "B"),
        LoopVerdict::Block {
            breach: LoopBreach::AlternatingLoop { cycles: 3, .. },
            ..
        }
    ));
}

#[test]
fn loop_aba_allowed() {
    let mut b = breaker();
    b.observe(0, "A");
    b.observe(1, "B");
    assert!(b.observe(2, "A").is_allowed());
}

#[test]
fn loop_abba_not_oscillation() {
    let mut b = breaker();
    b.observe(0, "A");
    b.observe(1, "B");
    b.observe(2, "B");
    assert!(b.observe(3, "A").is_allowed());
}

#[test]
fn loop_abca_not_oscillation() {
    let mut b = breaker();
    b.observe(0, "A");
    b.observe(1, "B");
    b.observe(2, "C");
    assert!(b.observe(3, "A").is_allowed());
}

#[test]
fn loop_abcba_not_oscillation() {
    let mut b = breaker();
    b.observe(0, "A");
    b.observe(1, "B");
    b.observe(2, "C");
    b.observe(3, "B");
    assert!(b.observe(4, "A").is_allowed());
}

#[test]
fn loop_aaab_not_oscillation() {
    let mut b = breaker();
    b.observe(0, "A");
    b.observe(1, "A");
    b.observe(2, "A");
    assert!(b.observe(3, "B").is_allowed());
}

#[test]
fn loop_abab_with_repeats_at_start_blocks() {
    let mut b = breaker();
    b.observe(0, "A");
    b.observe(1, "A");
    b.observe(2, "B");
    b.observe(3, "A");
    assert!(matches!(
        b.observe(4, "B"),
        LoopVerdict::Block {
            breach: LoopBreach::AlternatingLoop { .. },
            ..
        }
    ));
}

#[test]
fn loop_oscillation_after_block_different_action_allowed() {
    let mut b = breaker();
    b.observe(0, "A");
    b.observe(1, "B");
    b.observe(2, "A");
    assert!(b.observe(3, "B").is_blocked());
    assert_eq!(b.observe(4, "C"), LoopVerdict::Allow { step: 4 });
}

#[test]
fn loop_max_steps_zero_blocks_first() {
    let config = LoopBreakerConfig::new(0, 3, 2);
    let mut b = ActionLoopBreaker::new(config);
    assert_eq!(
        b.observe(0, "a"),
        LoopVerdict::Block {
            breach: LoopBreach::MaxStepsExceeded {
                max_steps: 0,
                attempted_step: 1
            },
            audit_seq: 1
        }
    );
}

#[test]
fn loop_max_steps_one_allows_first_blocks_second() {
    let config = LoopBreakerConfig::new(1, 3, 2);
    let mut b = ActionLoopBreaker::new(config);
    assert_eq!(b.observe(0, "a"), LoopVerdict::Allow { step: 1 });
    assert!(matches!(
        b.observe(1, "b"),
        LoopVerdict::Block {
            breach: LoopBreach::MaxStepsExceeded {
                max_steps: 1,
                attempted_step: 2
            },
            ..
        }
    ));
}

#[test]
fn loop_max_steps_breach_fields() {
    let config = LoopBreakerConfig::new(2, 3, 2);
    let mut b = ActionLoopBreaker::new(config);
    b.observe(0, "a");
    b.observe(1, "b");
    assert_eq!(
        b.observe(2, "c").breach(),
        Some(&LoopBreach::MaxStepsExceeded {
            max_steps: 2,
            attempted_step: 3
        })
    );
}

#[test]
fn loop_max_steps_allows_exact_budget() {
    let config = LoopBreakerConfig::new(3, 3, 2);
    let mut b = ActionLoopBreaker::new(config);
    assert!(b.observe(0, "a").is_allowed());
    assert!(b.observe(1, "b").is_allowed());
    assert!(b.observe(2, "c").is_allowed());
    assert_eq!(b.steps(), 3);
    assert_eq!(b.remaining_steps(), 0);
}

#[test]
fn loop_max_steps_blocked_does_not_increment_steps() {
    let config = LoopBreakerConfig::new(1, 3, 2);
    let mut b = ActionLoopBreaker::new(config);
    b.observe(0, "a");
    b.observe(1, "b");
    b.observe(2, "c");
    assert_eq!(b.steps(), 1);
    assert_eq!(b.blocked_count(), 2);
}

#[test]
fn loop_max_steps_after_loop_block_counts_only_allowed() {
    let config = LoopBreakerConfig::new(3, 3, 2);
    let mut b = ActionLoopBreaker::new(config);
    b.observe(0, "A");
    b.observe(1, "A");
    assert!(b.observe(2, "A").is_blocked());
    assert!(b.observe(3, "B").is_allowed());
    assert!(matches!(
        b.observe(4, "C"),
        LoopVerdict::Block {
            breach: LoopBreach::MaxStepsExceeded {
                max_steps: 3,
                attempted_step: 4
            },
            ..
        }
    ));
}

#[test]
fn loop_backward_timestamp_blocked() {
    let mut b = breaker();
    b.observe(1_000, "a");
    assert!(matches!(
        b.observe(999, "b"),
        LoopVerdict::Block {
            breach: LoopBreach::BackwardTimestamp { .. },
            ..
        }
    ));
}

#[test]
fn loop_backward_timestamp_fields() {
    let mut b = breaker();
    b.observe(1_000, "a");
    assert_eq!(
        b.observe(900, "b").breach(),
        Some(&LoopBreach::BackwardTimestamp {
            previous_ms: 1_000,
            current_ms: 900
        })
    );
}

#[test]
fn loop_backward_timestamp_preserves_state() {
    let mut b = breaker();
    b.observe(100, "a");
    let _ = b.observe(50, "b");
    assert_eq!(b.steps(), 1);
    assert_eq!(b.last_timestamp_ms(), Some(100));
}

#[test]
fn loop_backward_timestamp_does_not_consume_step() {
    let mut b = breaker();
    b.observe(100, "a");
    b.observe(50, "b");
    assert_eq!(b.observe(100, "c"), LoopVerdict::Allow { step: 2 });
}

#[test]
fn loop_equal_timestamp_allowed() {
    let mut b = breaker();
    assert!(b.observe(100, "a").is_allowed());
    assert!(b.observe(100, "b").is_allowed());
    assert!(b.observe(100, "c").is_allowed());
}

#[test]
fn loop_backward_then_previous_timestamp_allowed() {
    let mut b = breaker();
    b.observe(100, "a");
    assert!(b.observe(50, "b").is_blocked());
    assert!(b.observe(100, "c").is_allowed());
}

#[test]
fn loop_backward_then_newer_timestamp_allowed() {
    let mut b = breaker();
    b.observe(100, "a");
    assert!(b.observe(50, "b").is_blocked());
    assert!(b.observe(101, "c").is_allowed());
}

#[test]
fn loop_zero_timestamp_allowed() {
    let mut b = breaker();
    assert_eq!(b.observe(0, "a"), LoopVerdict::Allow { step: 1 });
}

#[test]
fn loop_timestamp_watermark_is_max_accepted() {
    let mut b = breaker();
    b.observe(500, "a");
    b.observe(400, "b");
    b.observe(300, "c");
    assert_eq!(b.last_timestamp_ms(), Some(500));
    assert!(b.observe(501, "d").is_allowed());
}

#[test]
fn loop_blocked_backward_keeps_repeat_history() {
    let mut b = breaker();
    b.observe(100, "A");
    assert!(b.observe(50, "A").is_blocked());
    assert!(b.observe(101, "A").is_allowed());
    assert!(matches!(
        b.observe(102, "A"),
        LoopVerdict::Block {
            breach: LoopBreach::ExactRepeat { count: 3, .. },
            ..
        }
    ));
}

#[test]
fn loop_blocked_backward_keeps_oscillation_history() {
    let mut b = breaker();
    b.observe(100, "A");
    b.observe(200, "B");
    assert!(b.observe(50, "X").is_blocked());
    assert!(b.observe(300, "A").is_allowed());
    assert!(matches!(
        b.observe(400, "B"),
        LoopVerdict::Block {
            breach: LoopBreach::AlternatingLoop { .. },
            ..
        }
    ));
}

#[test]
fn loop_verdict_helpers_allow() {
    let verdict = LoopVerdict::Allow { step: 1 };
    assert!(verdict.is_allowed());
    assert!(!verdict.is_blocked());
    assert!(verdict.breach().is_none());
    assert!(verdict.audit_seq().is_none());
}

#[test]
fn loop_verdict_helpers_block() {
    let verdict = LoopVerdict::Block {
        breach: LoopBreach::MaxStepsExceeded {
            max_steps: 0,
            attempted_step: 1,
        },
        audit_seq: 9,
    };
    assert!(verdict.is_blocked());
    assert!(!verdict.is_allowed());
    assert!(verdict.breach().is_some());
    assert_eq!(verdict.audit_seq(), Some(9));
}

#[test]
fn loop_breach_codes() {
    assert_eq!(
        LoopBreach::MaxStepsExceeded {
            max_steps: 1,
            attempted_step: 2
        }
        .code(),
        "MAX_STEPS_EXCEEDED"
    );
    assert_eq!(
        LoopBreach::ExactRepeat {
            fingerprint: 1,
            count: 3
        }
        .code(),
        "EXACT_REPEAT"
    );
    assert_eq!(
        LoopBreach::AlternatingLoop {
            first: 1,
            second: 2,
            cycles: 2
        }
        .code(),
        "ALTERNATING_LOOP"
    );
    assert_eq!(
        LoopBreach::BackwardTimestamp {
            previous_ms: 2,
            current_ms: 1
        }
        .code(),
        "BACKWARD_TIMESTAMP"
    );
}

#[test]
fn loop_breach_describe_hides_action_text() {
    let breach = LoopBreach::ExactRepeat {
        fingerprint: action_fingerprint("secret-action"),
        count: 3,
    };
    assert!(!breach.describe().contains("secret-action"));
}

#[test]
fn loop_breach_describe_exact_repeat() {
    let text = LoopBreach::ExactRepeat {
        fingerprint: 0xab,
        count: 4,
    }
    .describe();
    assert!(text.contains("exact_repeat"));
    assert!(text.contains("count=4"));
}

#[test]
fn loop_breach_describe_alternating() {
    let text = LoopBreach::AlternatingLoop {
        first: 1,
        second: 2,
        cycles: 2,
    }
    .describe();
    assert!(text.contains("alternating_loop"));
    assert!(text.contains("cycles=2"));
}

#[test]
fn loop_breach_describe_backward() {
    let text = LoopBreach::BackwardTimestamp {
        previous_ms: 100,
        current_ms: 90,
    }
    .describe();
    assert!(text.contains("backward_timestamp"));
    assert!(text.contains("previous_ms=100"));
}

#[test]
fn loop_breach_describe_max_steps() {
    let text = LoopBreach::MaxStepsExceeded {
        max_steps: 64,
        attempted_step: 65,
    }
    .describe();
    assert!(text.contains("max_steps=64"));
    assert!(text.contains("attempted_step=65"));
}

#[test]
fn loop_audit_seq_starts_at_one() {
    let mut b = breaker();
    let verdict = b.observe(0, "a");
    assert_eq!(verdict.audit_seq(), None);
    assert_eq!(b.audit_snapshot()[0].seq, 1);
}

#[test]
fn loop_audit_seq_monotonic() {
    let mut b = breaker();
    for i in 0..10u64 {
        b.observe(i, "unique");
    }
    let seqs: Vec<u64> = b.audit_entries().map(|entry| entry.seq).collect();
    assert_eq!(seqs, (1..=10).collect::<Vec<u64>>());
}

#[test]
fn loop_audit_capacity_evicts_oldest() {
    let config = LoopBreakerConfig::new(100, 3, 2).with_audit_capacity(3);
    let mut b = ActionLoopBreaker::new(config);
    for i in 0..5u64 {
        b.observe(i, "action");
        if i == 2 {
            b.observe(100 + i, "other");
        }
    }
    assert!(b.audit_len() <= 3);
    let seqs: Vec<u64> = b.audit_entries().map(|entry| entry.seq).collect();
    assert!(seqs.windows(2).all(|pair| pair[0] < pair[1]));
    assert!(*seqs.first().unwrap() > 1);
}

#[test]
fn loop_audit_dropped_count() {
    let config = LoopBreakerConfig::new(100, 3, 2).with_audit_capacity(2);
    let mut b = ActionLoopBreaker::new(config);
    b.observe(0, "a");
    b.observe(1, "b");
    b.observe(2, "c");
    b.observe(3, "d");
    assert_eq!(b.audit_len(), 2);
    assert_eq!(b.audit_dropped(), 2);
}

#[test]
fn loop_audit_capacity_clamped_to_one() {
    let config = LoopBreakerConfig {
        max_steps: 10,
        repeat_threshold: 3,
        oscillation_cycles: 2,
        audit_capacity: 0,
    };
    let b = ActionLoopBreaker::new(config);
    assert_eq!(b.audit_capacity(), 1);
}

#[test]
fn loop_audit_default_capacity() {
    let b = breaker();
    assert_eq!(b.audit_capacity(), 256);
}

#[test]
fn loop_audit_allowed_outcome() {
    let mut b = breaker();
    b.observe(0, "a");
    let entry = b.last_audit().unwrap();
    assert_eq!(entry.outcome, LoopAuditOutcome::Allowed);
    assert!(entry.message.contains("ALLOW"));
}

#[test]
fn loop_audit_blocked_outcome() {
    let mut b = breaker();
    b.observe(0, "a");
    b.observe(1, "a");
    b.observe(2, "a");
    let entry = b.last_audit().unwrap();
    assert_eq!(entry.outcome, LoopAuditOutcome::Blocked);
    assert!(entry.message.contains("BLOCK"));
}

#[test]
fn loop_audit_block_seq_matches_verdict() {
    let mut b = breaker();
    b.observe(0, "a");
    b.observe(1, "a");
    let verdict = b.observe(2, "a");
    assert_eq!(verdict.audit_seq(), Some(b.last_audit().unwrap().seq));
}

#[test]
fn loop_audit_entry_timestamp() {
    let mut b = breaker();
    b.observe(123_456, "a");
    assert_eq!(b.last_audit().unwrap().timestamp_ms, 123_456);
}

#[test]
fn loop_audit_masks_action_pii() {
    let mut b = breaker();
    b.observe(0, "tap Cookie: session=abc");
    let message = &b.last_audit().unwrap().message;
    assert!(!message.contains("session=abc"));
    assert!(!message.contains("abc"));
    assert!(message.contains("[REDACTED]"));
    assert!(b.last_audit().unwrap().redactions >= 1);
}

#[test]
fn loop_audit_masks_rrn_in_action() {
    let mut b = breaker();
    b.observe(0, "tap 900101-1234567");
    let message = &b.last_audit().unwrap().message;
    assert!(!message.contains("900101"));
    assert!(!message.contains("1234567"));
    assert!(message.contains("[REDACTED]"));
}

#[test]
fn loop_audit_masks_cookie_in_action() {
    let mut b = breaker();
    b.observe(0, "Cookie: sid=topsecret");
    let message = &b.last_audit().unwrap().message;
    assert!(!message.contains("topsecret"));
    assert!(message.contains("Cookie: [REDACTED]"));
}

#[test]
fn loop_audit_masks_api_key_in_action() {
    let mut b = breaker();
    b.observe(0, "api_key=60249-9434-7809");
    let message = &b.last_audit().unwrap().message;
    assert!(!message.contains("60249-9434-7809"));
    assert!(message.contains("api_key=[REDACTED]"));
}

#[test]
fn loop_audit_masks_url_userinfo_in_action() {
    let mut b = breaker();
    b.observe(0, "https://user:hunter2@example.com/x");
    let message = &b.last_audit().unwrap().message;
    assert!(!message.contains("hunter2"));
    assert!(message.contains("https://[REDACTED]@example.com/x"));
}

#[test]
fn loop_audit_masks_json_secret_in_action() {
    let mut b = breaker();
    b.observe(0, "{\"password\":\"hunter2\"}");
    let message = &b.last_audit().unwrap().message;
    assert!(!message.contains("hunter2"));
    assert!(message.contains("\"password\":\"[REDACTED]\""));
}

#[test]
fn loop_audit_preserves_postal_in_action() {
    let mut b = breaker();
    b.observe(0, "60249-9434-7809");
    let message = &b.last_audit().unwrap().message;
    assert!(message.contains("60249-9434-7809"));
}

#[test]
fn loop_reset_clears_steps_and_loop() {
    let mut b = breaker();
    b.observe(0, "a");
    b.observe(1, "a");
    b.reset();
    assert_eq!(b.steps(), 0);
    assert_eq!(b.last_timestamp_ms(), None);
    assert_eq!(b.observe(0, "a"), LoopVerdict::Allow { step: 1 });
}

#[test]
fn loop_reset_keeps_audit_and_seq() {
    let mut b = breaker();
    b.observe(0, "a");
    b.reset();
    let seq_before = b.audit_len();
    b.observe(0, "b");
    assert_eq!(b.audit_len(), seq_before + 1);
    let seqs: Vec<u64> = b.audit_entries().map(|entry| entry.seq).collect();
    assert_eq!(seqs, vec![1, 2]);
}

#[test]
fn loop_reset_allows_same_action_fresh() {
    let mut b = breaker();
    b.observe(0, "x");
    b.observe(1, "x");
    assert!(b.observe(2, "x").is_blocked());
    b.reset();
    assert!(b.observe(0, "x").is_allowed());
    assert!(b.observe(1, "x").is_allowed());
}

#[test]
fn loop_reset_clears_timestamp_watermark() {
    let mut b = breaker();
    b.observe(10_000, "a");
    b.reset();
    assert!(b.observe(5, "b").is_allowed());
}

#[test]
fn loop_config_clamps_repeat_threshold() {
    let config = LoopBreakerConfig::new(10, 0, 2);
    let b = ActionLoopBreaker::new(config);
    assert_eq!(b.config().repeat_threshold, 2);
    let config = LoopBreakerConfig::new(10, 1, 2);
    let b = ActionLoopBreaker::new(config);
    assert_eq!(b.config().repeat_threshold, 2);
}

#[test]
fn loop_config_clamps_oscillation() {
    let config = LoopBreakerConfig::new(10, 3, 0);
    let b = ActionLoopBreaker::new(config);
    assert_eq!(b.config().oscillation_cycles, 2);
    let config = LoopBreakerConfig::new(10, 3, 1);
    let b = ActionLoopBreaker::new(config);
    assert_eq!(b.config().oscillation_cycles, 2);
}

#[test]
fn loop_config_clamps_audit_capacity() {
    let config = LoopBreakerConfig::new(10, 3, 2).with_audit_capacity(0);
    assert_eq!(config.audit_capacity, 1);
}

#[test]
fn loop_config_new_defaults_capacity() {
    let config = LoopBreakerConfig::new(10, 3, 2);
    assert_eq!(config.audit_capacity, 256);
}

#[test]
fn loop_config_with_audit_capacity() {
    let config = LoopBreakerConfig::default().with_audit_capacity(12);
    assert_eq!(config.audit_capacity, 12);
}

#[test]
fn loop_default_config_values() {
    let config = LoopBreakerConfig::default();
    assert_eq!(config.max_steps, 64);
    assert_eq!(config.repeat_threshold, 3);
    assert_eq!(config.oscillation_cycles, 2);
    assert_eq!(config.audit_capacity, 256);
}

#[test]
fn loop_default_breaker() {
    let b = ActionLoopBreaker::default();
    assert_eq!(b.config(), &LoopBreakerConfig::default());
    assert_eq!(b.steps(), 0);
    assert_eq!(b.audit_len(), 0);
}

#[test]
fn loop_remaining_steps_tracks() {
    let config = LoopBreakerConfig::new(3, 3, 2);
    let mut b = ActionLoopBreaker::new(config);
    assert_eq!(b.remaining_steps(), 3);
    b.observe(0, "a");
    assert_eq!(b.remaining_steps(), 2);
    b.observe(1, "b");
    assert_eq!(b.remaining_steps(), 1);
}

#[test]
fn loop_allowed_blocked_counts() {
    let mut b = breaker();
    b.observe(0, "a");
    b.observe(1, "b");
    b.observe(2, "a");
    b.observe(3, "b");
    assert_eq!(b.allowed_count(), 3);
    assert_eq!(b.blocked_count(), 1);
}

#[test]
fn loop_fingerprint_deterministic() {
    assert_eq!(action_fingerprint("tap:buy"), action_fingerprint("tap:buy"));
    assert_eq!(action_fingerprint(""), 0xcbf2_9ce4_8422_2325);
}

#[test]
fn loop_fingerprint_differs() {
    assert_ne!(action_fingerprint("a"), action_fingerprint("b"));
    assert_ne!(action_fingerprint("tap:1"), action_fingerprint("tap:2"));
}

#[test]
fn loop_fingerprint_empty_action() {
    let mut b = breaker();
    assert!(b.observe(0, "").is_allowed());
    assert!(b.observe(1, "").is_allowed());
    assert!(b.observe(2, "").is_blocked());
}

#[test]
fn loop_long_unique_run_within_budget() {
    let config = LoopBreakerConfig::new(100, 3, 2);
    let mut b = ActionLoopBreaker::new(config);
    for i in 0..50u64 {
        let action = format!("tap:{i}");
        assert!(b.observe(i, &action).is_allowed());
    }
    assert_eq!(b.steps(), 50);
    assert_eq!(b.blocked_count(), 0);
}

#[test]
fn loop_max_steps_exhausted_blocks_all_further() {
    let config = LoopBreakerConfig::new(2, 5, 2);
    let mut b = ActionLoopBreaker::new(config);
    b.observe(0, "a");
    b.observe(1, "b");
    assert!(b.observe(2, "c").is_blocked());
    assert!(b.observe(3, "d").is_blocked());
    assert_eq!(b.steps(), 2);
}

#[test]
fn loop_audit_entries_iteration_order() {
    let mut b = breaker();
    b.observe(0, "a");
    b.observe(1, "b");
    b.observe(2, "c");
    let snapshot = b.audit_snapshot();
    assert_eq!(snapshot.len(), 3);
    assert_eq!(snapshot[0].message, "ALLOW step=1 action=a");
    assert_eq!(snapshot[1].message, "ALLOW step=2 action=b");
}

// ---------------------------------------------------------------------------
// Redaction (85+ tests)
// ---------------------------------------------------------------------------

fn assert_redacted(input: &str, forbidden: &[&str]) {
    let output = mask_sensitive(input);
    for token in forbidden {
        assert!(
            !output.contains(token),
            "token {token:?} leaked in {output:?} from {input:?}"
        );
    }
    assert!(
        output.contains("[REDACTED]"),
        "expected redaction marker in {output:?}"
    );
}

#[test]
fn redact_rrn_dash() {
    assert_redacted("고객 900101-1234567 확인", &["900101", "1234567"]);
    assert_eq!(
        mask_sensitive("고객 900101-1234567 확인"),
        "고객 [REDACTED] 확인"
    );
}

#[test]
fn redact_rrn_en_dash() {
    assert_eq!(mask_sensitive("900101\u{2013}1234567"), "[REDACTED]");
}

#[test]
fn redact_rrn_em_dash() {
    assert_eq!(mask_sensitive("900101\u{2014}1234567"), "[REDACTED]");
}

#[test]
fn redact_rrn_tilde() {
    assert_eq!(mask_sensitive("900101~1234567"), "[REDACTED]");
}

#[test]
fn redact_rrn_wave_dash() {
    assert_eq!(mask_sensitive("900101\u{301C}1234567"), "[REDACTED]");
}

#[test]
fn redact_rrn_fullwidth_tilde() {
    assert_eq!(mask_sensitive("900101\u{FF5E}1234567"), "[REDACTED]");
}

#[test]
fn redact_rrn_tilde_operator() {
    assert_eq!(mask_sensitive("900101\u{223C}1234567"), "[REDACTED]");
}

#[test]
fn redact_rrn_small_tilde() {
    assert_eq!(mask_sensitive("900101\u{02DC}1234567"), "[REDACTED]");
}

#[test]
fn redact_rrn_dot() {
    assert_eq!(mask_sensitive("900101.1234567"), "[REDACTED]");
}

#[test]
fn redact_rrn_space() {
    assert_eq!(mask_sensitive("900101 1234567"), "[REDACTED]");
}

#[test]
fn redact_rrn_nbsp() {
    assert_eq!(mask_sensitive("900101\u{00A0}1234567"), "[REDACTED]");
}

#[test]
fn redact_rrn_contiguous_13_digits() {
    assert_eq!(mask_sensitive("9001011234567"), "[REDACTED]");
}

#[test]
fn redact_rrn_embedded_in_sentence() {
    let output = mask_sensitive("A 800101-0234567 B 900101-1234567 C");
    assert_eq!(output, "A [REDACTED] B [REDACTED] C");
}

#[test]
fn redact_cookie_colon_masks_line() {
    assert_eq!(mask_sensitive("Cookie: a=1; b=2"), "Cookie: [REDACTED]");
}

#[test]
fn redact_cookie_equals_masks_line() {
    assert_eq!(mask_sensitive("Cookie=a=1; b=2"), "Cookie=[REDACTED]");
}

#[test]
fn redact_authorization_colon() {
    assert_eq!(
        mask_sensitive("Authorization: Bearer tok123"),
        "Authorization: [REDACTED]"
    );
}

#[test]
fn redact_authorization_equals() {
    assert_eq!(
        mask_sensitive("Authorization=Bearer tok123"),
        "Authorization=[REDACTED]"
    );
}

#[test]
fn redact_x_api_key_colon() {
    assert_eq!(mask_sensitive("X-Api-Key: secret"), "X-Api-Key: [REDACTED]");
}

#[test]
fn redact_x_api_key_equals() {
    assert_eq!(mask_sensitive("X-Api-Key=secret"), "X-Api-Key=[REDACTED]");
}

#[test]
fn redact_header_case_insensitive() {
    assert_eq!(mask_sensitive("cOoKiE: sid=abc"), "cOoKiE: [REDACTED]");
    assert_eq!(
        mask_sensitive("aUtHoRiZaTiOn: Bearer x"),
        "aUtHoRiZaTiOn: [REDACTED]"
    );
    assert_eq!(mask_sensitive("x-aPi-KeY: z"), "x-aPi-KeY: [REDACTED]");
}

#[test]
fn redact_set_cookie_and_proxy_authorization() {
    assert_eq!(
        mask_sensitive("Set-Cookie: sid=abc; Path=/"),
        "Set-Cookie: [REDACTED]"
    );
    assert_eq!(
        mask_sensitive("Proxy-Authorization: Basic abc"),
        "Proxy-Authorization: [REDACTED]"
    );
}

#[test]
fn redact_cookie_and_authorization_without_value() {
    assert_eq!(mask_sensitive("Cookie:"), "Cookie:");
    assert_eq!(mask_sensitive("Authorization: "), "Authorization: ");
}

#[test]
fn redact_cookie_preserves_trailing_5_4_4() {
    assert_eq!(
        mask_sensitive("Cookie: a=1; b=2 60249-9434-7809"),
        "Cookie: [REDACTED] 60249-9434-7809"
    );
}

#[test]
fn redact_authorization_preserves_trailing_5_4_4() {
    assert_eq!(
        mask_sensitive("Authorization: Bearer tok 60249-9434-7809"),
        "Authorization: [REDACTED] 60249-9434-7809"
    );
}

#[test]
fn redact_equals_header_preserves_trailing_5_4_4() {
    assert_eq!(
        mask_sensitive("Cookie=a=1; b=2 60249-9434-7809"),
        "Cookie=[REDACTED] 60249-9434-7809"
    );
    assert_eq!(
        mask_sensitive("Authorization=Bearer tok 60249-9434-7809"),
        "Authorization=[REDACTED] 60249-9434-7809"
    );
}

#[test]
fn redact_x_api_key_preserves_trailing_postal_only_with_prefix() {
    assert_eq!(
        mask_sensitive("X-Api-Key: abc 60249-9434-7809"),
        "X-Api-Key: [REDACTED] 60249-9434-7809"
    );
    assert_eq!(
        mask_sensitive("X-Api-Key: 60249-9434-7809"),
        "X-Api-Key: [REDACTED]"
    );
}

#[test]
fn redact_cookie_postal_only_masked() {
    assert_eq!(
        mask_sensitive("Cookie: 60249-9434-7809"),
        "Cookie: [REDACTED]"
    );
}

#[test]
fn redact_cookie_postal_then_extra_masks_all() {
    assert_eq!(
        mask_sensitive("Cookie: a=1; b=2 60249-9434-7809 extra"),
        "Cookie: [REDACTED]"
    );
}

#[test]
fn redact_header_does_not_cross_newline() {
    assert_eq!(
        mask_sensitive("Cookie: a=1\nnext=2"),
        "Cookie: [REDACTED]\nnext=2"
    );
}

#[test]
fn redact_header_multiline_with_postal() {
    assert_eq!(
        mask_sensitive("Cookie: a=1; b=2 60249-9434-7809\nx=2"),
        "Cookie: [REDACTED] 60249-9434-7809\nx=2"
    );
}

#[test]
fn redact_api_key_5_4_4_without_semicolon() {
    assert_eq!(
        mask_sensitive("api_key=60249-9434-7809"),
        "api_key=[REDACTED]"
    );
}

#[test]
fn redact_api_key_5_4_4_with_trailing_semicolon() {
    assert_eq!(
        mask_sensitive("api_key=60249-9434-7809;"),
        "api_key=[REDACTED];"
    );
}

#[test]
fn redact_api_key_uppercase() {
    assert_eq!(mask_sensitive("API_KEY=abc123"), "API_KEY=[REDACTED]");
}

#[test]
fn redact_api_key_hyphenated() {
    assert_eq!(mask_sensitive("api-key=abc123"), "api-key=[REDACTED]");
    assert_eq!(mask_sensitive("apikey=abc123"), "apikey=[REDACTED]");
}

#[test]
fn redact_api_key_spaces_around_equals() {
    assert_eq!(mask_sensitive("api_key = abc123"), "api_key = [REDACTED]");
}

#[test]
fn redact_api_key_quoted_value() {
    assert_eq!(
        mask_sensitive("api_key=\"abc123\""),
        "api_key=\"[REDACTED]\""
    );
}

#[test]
fn redact_api_key_single_quoted_value() {
    assert_eq!(mask_sensitive("api_key='abc123'"), "api_key='[REDACTED]'");
}

#[test]
fn redact_key_value_ampersand() {
    assert_eq!(
        mask_sensitive("api_key=abc&token=xyz"),
        "api_key=[REDACTED]&token=[REDACTED]"
    );
}

#[test]
fn redact_key_value_comma() {
    assert_eq!(
        mask_sensitive("api_key=abc, token=xyz"),
        "api_key=[REDACTED], token=[REDACTED]"
    );
}

#[test]
fn redact_key_value_semicolon() {
    assert_eq!(
        mask_sensitive("token=abc; secret=xyz"),
        "token=[REDACTED]; secret=[REDACTED]"
    );
}

#[test]
fn redact_password_colon() {
    assert_eq!(mask_sensitive("password: hunter2"), "password: [REDACTED]");
}

#[test]
fn redact_password_equals() {
    assert_eq!(mask_sensitive("password=hunter2"), "password=[REDACTED]");
}

#[test]
fn redact_secret_and_token_assignments() {
    assert_eq!(mask_sensitive("secret=shh"), "secret=[REDACTED]");
    assert_eq!(mask_sensitive("token=tok"), "token=[REDACTED]");
    assert_eq!(mask_sensitive("session=abc"), "session=[REDACTED]");
    assert_eq!(mask_sensitive("credential=abc"), "credential=[REDACTED]");
}

#[test]
fn redact_session_id_assignments() {
    assert_eq!(mask_sensitive("session_id=abc"), "session_id=[REDACTED]");
    assert_eq!(mask_sensitive("sessionid=abc"), "sessionid=[REDACTED]");
}

#[test]
fn redact_access_refresh_tokens() {
    assert_eq!(
        mask_sensitive("access_token=abc refresh_token=xyz"),
        "access_token=[REDACTED] refresh_token=[REDACTED]"
    );
}

#[test]
fn redact_url_postgres_userinfo() {
    assert_eq!(
        mask_sensitive("postgresql://u:hunter2@localhost/db"),
        "postgresql://[REDACTED]@localhost/db"
    );
}

#[test]
fn redact_url_https_userinfo() {
    assert_eq!(
        mask_sensitive("https://user:pass@example.com/path"),
        "https://[REDACTED]@example.com/path"
    );
}

#[test]
fn redact_url_user_only() {
    assert_eq!(
        mask_sensitive("https://token@example.com"),
        "https://[REDACTED]@example.com"
    );
}

#[test]
fn redact_url_userinfo_with_port() {
    assert_eq!(
        mask_sensitive("https://u:p@example.com:8443/x"),
        "https://[REDACTED]@example.com:8443/x"
    );
}

#[test]
fn redact_url_at_in_path_not_touched() {
    assert_eq!(
        mask_sensitive("https://example.com/?email=a@b.com"),
        "https://example.com/?email=a@b.com"
    );
}

#[test]
fn redact_multiple_urls() {
    assert_eq!(
        mask_sensitive("a https://u1:p1@h1/x b http://u2:p2@h2/y"),
        "a https://[REDACTED]@h1/x b http://[REDACTED]@h2/y"
    );
}

#[test]
fn redact_json_password() {
    assert_eq!(
        mask_sensitive("{\"password\":\"hunter2\"}"),
        "{\"password\":\"[REDACTED]\"}"
    );
}

#[test]
fn redact_json_token() {
    assert_eq!(
        mask_sensitive("{\"token\":\"abc\"}"),
        "{\"token\":\"[REDACTED]\"}"
    );
}

#[test]
fn redact_json_api_key() {
    assert_eq!(
        mask_sensitive("{\"api_key\":\"abc\"}"),
        "{\"api_key\":\"[REDACTED]\"}"
    );
}

#[test]
fn redact_json_authorization_and_cookie() {
    assert_eq!(
        mask_sensitive("{\"authorization\":\"Bearer x\",\"cookie\":\"a=1\"}"),
        "{\"authorization\":\"[REDACTED]\",\"cookie\":\"[REDACTED]\"}"
    );
}

#[test]
fn redact_json_access_and_refresh_tokens() {
    assert_eq!(
        mask_sensitive("{\"access_token\":\"a\",\"refresh_token\":\"b\"}"),
        "{\"access_token\":\"[REDACTED]\",\"refresh_token\":\"[REDACTED]\"}"
    );
}

#[test]
fn redact_json_number_value() {
    assert_eq!(
        mask_sensitive("{\"api_key\": 12345678}"),
        "{\"api_key\": [REDACTED]}"
    );
}

#[test]
fn redact_json_nested_object_secret() {
    assert_eq!(
        mask_sensitive("{\"credentials\":{\"password\":\"x\",\"token\":\"y\"}}"),
        "{\"credentials\":[REDACTED]}"
    );
}

#[test]
fn redact_json_array_secret() {
    assert_eq!(
        mask_sensitive("{\"token\":[\"a\",\"b\"]}"),
        "{\"token\":[REDACTED]}"
    );
}

#[test]
fn redact_json_nested_non_sensitive_scans_inner_secret() {
    assert_eq!(
        mask_sensitive("{\"data\":{\"password\":\"hunter2\"}}"),
        "{\"data\":{\"password\":\"[REDACTED]\"}}"
    );
}

#[test]
fn redact_json_non_sensitive_preserved() {
    assert_eq!(
        mask_sensitive("{\"user\":\"alice\",\"note\":\"hello\"}"),
        "{\"user\":\"alice\",\"note\":\"hello\"}"
    );
}

#[test]
fn redact_json_preserves_non_sensitive_postal() {
    assert_eq!(
        mask_sensitive("{\"postal\":\"60249-9434-7809\"}"),
        "{\"postal\":\"60249-9434-7809\"}"
    );
}

#[test]
fn redact_json_masks_sensitive_postal() {
    assert_eq!(
        mask_sensitive("{\"api_key\":\"60249-9434-7809\"}"),
        "{\"api_key\":\"[REDACTED]\"}"
    );
}

#[test]
fn redact_json_escaped_quote() {
    assert_eq!(
        mask_sensitive("{\"password\":\"a\\\"b\"}"),
        "{\"password\":\"[REDACTED]\"}"
    );
}

#[test]
fn redact_json_email_and_phone_keys() {
    assert_eq!(
        mask_sensitive("{\"email\":\"a@b.com\",\"phone\":\"010-1234-5678\"}"),
        "{\"email\":\"[REDACTED]\",\"phone\":\"[REDACTED]\"}"
    );
}

#[test]
fn redact_json_creates_marker_with_empty_value() {
    let output = mask_sensitive("{\"password\":\"\"}");
    assert_eq!(output, "{\"password\":\"\"}");
}

#[test]
fn redact_contiguous_card_16() {
    assert_eq!(mask_sensitive("4111111111111111"), "[REDACTED]");
}

#[test]
fn redact_contiguous_card_15() {
    assert_eq!(mask_sensitive("378282246310005"), "[REDACTED]");
}

#[test]
fn redact_contiguous_card_19() {
    assert_eq!(mask_sensitive("1234567890123456789"), "[REDACTED]");
}

#[test]
fn redact_contiguous_card_13() {
    assert_eq!(mask_sensitive("1234567890123"), "[REDACTED]");
}

#[test]
fn redact_contiguous_card_20_preserved() {
    assert_eq!(
        mask_sensitive("12345678901234567890"),
        "12345678901234567890"
    );
}

#[test]
fn redact_contiguous_12_digits_preserved() {
    assert_eq!(mask_sensitive("123456789012"), "123456789012");
}

#[test]
fn redact_grouped_card_4_4_4_4() {
    assert_eq!(mask_sensitive("4111-1111-1111-1111"), "[REDACTED]");
}

#[test]
fn redact_grouped_card_4_6_5() {
    assert_eq!(mask_sensitive("4111-111111-11111"), "[REDACTED]");
}

#[test]
fn redact_grouped_card_spaces() {
    assert_eq!(mask_sensitive("4111 1111 1111 1111"), "[REDACTED]");
}

#[test]
fn redact_grouped_3_groups_13_digits() {
    assert_eq!(mask_sensitive("4111-1111-11111"), "[REDACTED]");
}

#[test]
fn redact_grouped_12_digits_preserved() {
    assert_eq!(mask_sensitive("1234-5678-9012"), "1234-5678-9012");
}

#[test]
fn redact_5_4_4_postal_preserved() {
    assert_eq!(mask_sensitive("60249-9434-7809"), "60249-9434-7809");
}

#[test]
fn redact_5_4_4_postal_in_sentence_preserved() {
    assert_eq!(
        mask_sensitive("주소 60249-9434-7809 끝"),
        "주소 60249-9434-7809 끝"
    );
}

#[test]
fn redact_mobile_phone_dash() {
    assert_eq!(mask_sensitive("010-1234-5678"), "[REDACTED]");
}

#[test]
fn redact_mobile_phone_contiguous() {
    assert_eq!(mask_sensitive("01012345678"), "[REDACTED]");
}

#[test]
fn redact_landline_phone() {
    assert_eq!(mask_sensitive("02-123-4567"), "[REDACTED]");
    assert_eq!(mask_sensitive("031-1234-5678"), "[REDACTED]");
}

#[test]
fn redact_multiple_phones() {
    assert_eq!(
        mask_sensitive("010-1234-5678, 011-9876-5432"),
        "[REDACTED], [REDACTED]"
    );
}

#[test]
fn redact_empty_input() {
    let masked = mask_sensitive_with_count("");
    assert_eq!(masked.text, "");
    assert_eq!(masked.redactions, 0);
}

#[test]
fn redact_benign_text_unchanged() {
    let text = "tap buy now 123 items";
    let masked = mask_sensitive_with_count(text);
    assert_eq!(masked.text, text);
    assert_eq!(masked.redactions, 0);
}

#[test]
fn redact_single_secret_span_count() {
    let masked = mask_sensitive_with_count("api_key=abc");
    assert_eq!(masked.text, "api_key=[REDACTED]");
    assert_eq!(masked.redactions, 1);
}

#[test]
fn redact_two_secret_span_count() {
    let masked = mask_sensitive_with_count("api_key=abc token=xyz");
    assert_eq!(masked.text, "api_key=[REDACTED] token=[REDACTED]");
    assert_eq!(masked.redactions, 2);
}

#[test]
fn redact_mixed_pii_multiline_zero_leak() {
    let input = "RRN 900101-1234567\nCookie: sid=topsecret\nAuthorization: Bearer tok\nhttps://u:p@host/x\napi_key=60249-9434-7809";
    let output = mask_sensitive(input);
    for forbidden in [
        "900101",
        "1234567",
        "topsecret",
        "Bearer tok",
        "u:p",
        "60249-9434-7809",
    ] {
        assert!(
            !output.contains(forbidden),
            "leaked {forbidden} in {output:?}"
        );
    }
    assert!(output.contains("api_key=[REDACTED]"));
}

#[test]
fn redact_mixed_pii_keeps_postal_on_header_line() {
    let output = mask_sensitive("Cookie: sid=abc 60249-9434-7809");
    assert_eq!(output, "Cookie: [REDACTED] 60249-9434-7809");
}

#[test]
fn redact_rrn_next_to_punctuation() {
    assert_eq!(mask_sensitive("(900101-1234567),"), "([REDACTED]),");
}

#[test]
fn redact_rrn_with_6_and_7_digits_only() {
    assert_eq!(mask_sensitive("900101-123456"), "900101-123456");
    assert_eq!(mask_sensitive("90010-1234567"), "90010-1234567");
}

#[test]
fn redact_header_trailing_postal_with_tab() {
    assert_eq!(
        mask_sensitive("Cookie: a=1\t60249-9434-7809"),
        "Cookie: [REDACTED]\t60249-9434-7809"
    );
}

#[test]
fn redact_json_masks_nested_url_userinfo() {
    let output = mask_sensitive("{\"endpoint\":\"https://u:p@host/x\"}");
    assert!(!output.contains("u:p"));
    assert!(output.contains("https://[REDACTED]@host/x"));
}

#[test]
fn redact_json_preserves_structure_outside_value() {
    let output = mask_sensitive("{\"user\":\"alice\",\"password\":\"hunter2\",\"ok\":true}");
    assert_eq!(
        output,
        "{\"user\":\"alice\",\"password\":\"[REDACTED]\",\"ok\":true}"
    );
}

#[test]
fn redact_nbsp_postal_not_confused_with_rrn() {
    assert_eq!(mask_sensitive("60249-9434-7809"), "60249-9434-7809");
}

#[test]
fn redact_authorization_no_space_after_colon() {
    assert_eq!(
        mask_sensitive("Authorization:Bearer x"),
        "Authorization:[REDACTED]"
    );
}

#[test]
fn redact_cookie_no_space_after_colon() {
    assert_eq!(mask_sensitive("Cookie:sid=abc"), "Cookie:[REDACTED]");
}

#[test]
fn redact_x_api_key_no_space_after_colon() {
    assert_eq!(mask_sensitive("X-Api-Key:secret"), "X-Api-Key:[REDACTED]");
}

#[test]
fn redact_key_value_does_not_mask_key_name() {
    assert_eq!(mask_sensitive("api_key=abc"), "api_key=[REDACTED]");
}

#[test]
fn redact_rrn_all_separators_loop() {
    let separators = [
        '-', '\u{2013}', '\u{2014}', '~', '\u{301C}', '\u{FF5E}', '\u{223C}', '\u{02DC}', '.', ' ',
        '\u{00A0}',
    ];
    assert_eq!(separators.len(), 11);
    for separator in separators {
        let input = format!("x 900101{separator}1234567 y");
        assert_eq!(mask_sensitive(&input), "x [REDACTED] y");
    }
}

#[test]
fn redact_5_4_4_never_matches_card_group() {
    let output = mask_sensitive("60249-9434-7809");
    assert_eq!(output, "60249-9434-7809");
    assert!(!output.contains("[REDACTED]"));
}

#[test]
fn redact_headers_case_variants_no_leak() {
    for header in [
        "Cookie: value",
        "cookie: value",
        "COOKIE: value",
        "Cookie=value",
        "cookie=value",
        "COOKIE=value",
        "Authorization: value",
        "authorization: value",
        "Authorization=value",
        "X-Api-Key: value",
        "x-api-key: value",
        "X-Api-Key=value",
    ] {
        let output = mask_sensitive(header);
        assert!(!output.contains("value"), "leaked in {output:?}");
    }
}

#[test]
fn redact_url_schemes_variants() {
    for input in [
        "http://u:p@h/x",
        "redis://u:p@h:6379/0",
        "amqp://u:p@h/vhost",
        "ftp://u:p@h/file",
    ] {
        let output = mask_sensitive(input);
        assert!(!output.contains("u:p"), "leaked in {output:?}");
        assert!(output.contains("[REDACTED]@h"));
    }
}

// ---------------------------------------------------------------------------
// Static source gates (10 tests)
// ---------------------------------------------------------------------------

const LIB_SRC: &str = include_str!("../src/lib.rs");
const PURCHASE_SRC: &str = include_str!("../src/purchase_gate.rs");
const ADB_SRC: &str = include_str!("../src/adb_lock.rs");
const LOOP_SRC: &str = include_str!("../src/loop_breaker.rs");
const CRATE_TOML: &str = include_str!("../Cargo.toml");
const ROOT_TOML: &str = include_str!("../../../Cargo.toml");
const ADR_DOC: &str =
    include_str!("../../../docs/architecture/ADR-002-android-execution-safety-kernel.md");

#[test]
fn gate_no_unsafe_attribute_in_lib() {
    assert!(LIB_SRC.contains("#![forbid(unsafe_code)]"));
}

#[test]
fn gate_no_unsafe_code_in_sources() {
    for src in [LIB_SRC, PURCHASE_SRC, ADB_SRC, LOOP_SRC] {
        assert!(!src.contains("unsafe {"));
        assert!(!src.contains("unsafe fn"));
        assert!(!src.contains("unsafe impl"));
        assert!(!src.contains("unsafe trait"));
        assert!(!src.contains("extern \"C\""));
    }
}

#[test]
fn gate_no_extern_crate() {
    for src in [LIB_SRC, PURCHASE_SRC, ADB_SRC, LOOP_SRC] {
        assert!(!src.contains("extern crate"));
    }
}

#[test]
fn gate_no_external_dependencies_in_use_statements() {
    for src in [LIB_SRC, PURCHASE_SRC, ADB_SRC, LOOP_SRC] {
        for line in src.lines() {
            let trimmed = line.trim();
            if let Some(rest) = trimmed.strip_prefix("use ") {
                let root = rest
                    .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
                    .next()
                    .unwrap_or("");
                assert!(
                    matches!(root, "std" | "crate" | "super" | "self"),
                    "external or unexpected import root {root:?} in {trimmed:?}"
                );
            }
        }
    }
}

#[test]
fn gate_no_fs_net_process_usage() {
    for src in [LIB_SRC, PURCHASE_SRC, ADB_SRC, LOOP_SRC] {
        assert!(!src.contains("std::fs"));
        assert!(!src.contains("std::net"));
        assert!(!src.contains("std::process"));
        assert!(!src.contains("std::env"));
        assert!(!src.contains("Command::new"));
    }
}

#[test]
fn gate_crate_toml_has_no_workspace_section() {
    assert!(!CRATE_TOML.contains("[workspace]"));
    assert!(!CRATE_TOML.contains("[workspace."));
}

#[test]
fn gate_crate_toml_dependencies_empty() {
    let (_, after) = CRATE_TOML
        .split_once("[dependencies]")
        .expect("dependencies section must exist");
    assert!(
        after.trim().is_empty(),
        "unexpected dependency entries: {after:?}"
    );
}

#[test]
fn gate_crate_toml_rust_version_188() {
    assert!(CRATE_TOML.contains("rust-version = \"1.88\""));
    assert!(CRATE_TOML.contains("edition = \"2024\""));
}

#[test]
fn gate_root_workspace_still_glob_members() {
    assert!(ROOT_TOML.contains("members = [\"crates/*\"]"));
}

#[test]
fn gate_adr_documents_required_invariants() {
    for token in [
        "ADR-002",
        "이루리방",
        "1원",
        "R3CR409R71J",
        "A-B-A-B",
        "DeviceBusy",
        "UnauthorizedRelease",
        "api_key=60249-9434-7809",
        "Cookie: a=1; b=2 60249-9434-7809",
        "postgresql://[REDACTED]@localhost/db",
        "forbid(unsafe_code)",
    ] {
        assert!(ADR_DOC.contains(token), "ADR missing {token:?}");
    }
}
