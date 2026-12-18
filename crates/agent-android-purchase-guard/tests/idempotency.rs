use agent_android_purchase_guard::{
    IdemError, IdempotencyLedger, LineKey, LineState, CODE_BLOCK_DUPLICATE_LINE,
};

fn key(seq: u64) -> LineKey {
    LineKey::new("campaign-1", "owner", "S26 256GB", seq).unwrap()
}

#[test]
fn reserve_is_one_shot_while_in_progress() {
    let mut ledger = IdempotencyLedger::new();
    let line = key(1);
    assert!(ledger.reserve(&line).is_ok());
    assert_eq!(ledger.state(&line), Some(LineState::InProgress));
    assert!(ledger.is_blocked(&line));
    assert_eq!(ledger.entry(&line).unwrap().attempts, 1);

    let error = ledger.reserve(&line).unwrap_err();
    assert_eq!(error, IdemError::DuplicateInProgress);
    assert_eq!(error.code(), CODE_BLOCK_DUPLICATE_LINE);
    assert!(error.is_duplicate());
    assert_eq!(ledger.entry(&line).unwrap().attempts, 1);
}

#[test]
fn paid_line_is_blocked_forever() {
    let mut ledger = IdempotencyLedger::new();
    let line = key(2);
    ledger.reserve(&line).unwrap();
    ledger.mark_paid(&line).unwrap();
    assert_eq!(ledger.state(&line), Some(LineState::Paid));
    assert!(ledger.is_blocked(&line));

    let error = ledger.reserve(&line).unwrap_err();
    assert_eq!(error, IdemError::AlreadyPaid);
    assert_eq!(error.code(), CODE_BLOCK_DUPLICATE_LINE);
    assert_eq!(ledger.mark_paid(&line).unwrap_err(), IdemError::AlreadyPaid);
    assert!(matches!(
        ledger.mark_failed(&line).unwrap_err(),
        IdemError::InvalidTransition { .. }
    ));
}

#[test]
fn failed_line_can_be_retried_and_counts_attempts() {
    let mut ledger = IdempotencyLedger::new();
    let line = key(3);
    ledger.reserve(&line).unwrap();
    ledger.mark_failed(&line).unwrap();
    assert_eq!(ledger.state(&line), Some(LineState::Failed));
    assert!(!ledger.is_blocked(&line));

    ledger.reserve(&line).unwrap();
    assert_eq!(ledger.state(&line), Some(LineState::InProgress));
    assert_eq!(ledger.entry(&line).unwrap().attempts, 2);

    ledger.mark_failed(&line).unwrap();
    ledger.reserve(&line).unwrap();
    assert_eq!(ledger.entry(&line).unwrap().attempts, 3);

    ledger.mark_paid(&line).unwrap();
    assert_eq!(ledger.state(&line), Some(LineState::Paid));
}

#[test]
fn transitions_on_unknown_lines_fail_closed() {
    let mut ledger = IdempotencyLedger::new();
    let missing = key(9);
    assert_eq!(
        ledger.mark_paid(&missing).unwrap_err(),
        IdemError::UnknownLine
    );
    assert_eq!(
        ledger.mark_failed(&missing).unwrap_err(),
        IdemError::UnknownLine
    );
    assert_eq!(ledger.state(&missing), None);
    assert!(!ledger.is_blocked(&missing));
}

#[test]
fn every_key_component_matters() {
    let mut ledger = IdempotencyLedger::new();
    let base = LineKey::new("campaign-1", "owner", "S26 256GB", 1).unwrap();
    let other_campaign = LineKey::new("campaign-2", "owner", "S26 256GB", 1).unwrap();
    let other_buyer = LineKey::new("campaign-1", "sub", "S26 256GB", 1).unwrap();
    let other_option = LineKey::new("campaign-1", "owner", "S26 512GB", 1).unwrap();
    let other_seq = LineKey::new("campaign-1", "owner", "S26 256GB", 2).unwrap();

    ledger.reserve(&base).unwrap();
    for distinct in [&other_campaign, &other_buyer, &other_option, &other_seq] {
        assert!(ledger.reserve(distinct).is_ok());
        assert_ne!(distinct, &base);
    }
    assert_eq!(ledger.len(), 5);
}

#[test]
fn invalid_keys_are_rejected() {
    assert!(matches!(
        LineKey::new("", "owner", "sku", 1),
        Err(IdemError::InvalidKey(_))
    ));
    assert!(matches!(
        LineKey::new("campaign", " ", "sku", 1),
        Err(IdemError::InvalidKey(_))
    ));
    assert!(matches!(
        LineKey::new("campaign", "owner", "sku\tx", 1),
        Err(IdemError::InvalidKey(_))
    ));
    assert!(matches!(
        LineKey::new("campaign\nx", "owner", "sku", 1),
        Err(IdemError::InvalidKey(_))
    ));
    assert_eq!(
        LineKey::new(" campaign ", " owner ", " sku ", 7).unwrap(),
        LineKey::new("campaign", "owner", "sku", 7).unwrap()
    );
}

#[test]
fn ledger_text_roundtrip_preserves_entries() {
    let mut ledger = IdempotencyLedger::new();
    let paid = key(1);
    let failed = LineKey::new("campaign-1", "owner", "S26 512GB", 2).unwrap();
    ledger.reserve(&paid).unwrap();
    ledger.mark_paid(&paid).unwrap();
    ledger.reserve(&failed).unwrap();
    ledger.mark_failed(&failed).unwrap();

    let text = ledger.to_text();
    let restored = IdempotencyLedger::from_text(&text).unwrap();
    assert_eq!(restored, ledger);
    assert_eq!(restored.state(&paid), Some(LineState::Paid));
    assert_eq!(restored.state(&failed), Some(LineState::Failed));
    assert_eq!(restored.entry(&failed).unwrap().attempts, 1);
}

#[test]
fn malformed_ledger_payloads_are_rejected() {
    assert!(matches!(
        IdempotencyLedger::from_text("a\tb\tc"),
        Err(IdemError::MalformedLedger(_))
    ));
    assert!(IdempotencyLedger::from_text("c\tb\tsku\tnotnum\tPAID\t1").is_err());
    assert!(IdempotencyLedger::from_text("c\tb\tsku\t1\tBOGUS\t1").is_err());
    assert!(IdempotencyLedger::from_text("c\tb\tsku\t1\tPAID\t0").is_err());
    assert!(IdempotencyLedger::from_text("c\tb\tsku\t1\tPAID\t1\nc\tb\tsku\t1\tPAID\t2").is_err());
    assert_eq!(
        IdempotencyLedger::from_text("").unwrap(),
        IdempotencyLedger::new()
    );
}
