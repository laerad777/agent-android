use android_action_replay_guard::{
    ActionEvent, ActionGuard, ActionKind, ActionViolation, AuditKind, AuditLog, GuardConfig,
    GuardReason, LoopDetector, LoopKind, LoopPolicy, MAX_COORDINATE, PolicyDecision, PolicyEngine,
    ScreenContext, SensitiveCategory, SequenceConfig, SequenceValidator, SequenceViolation,
    TextSource, mask_sensitive, mask_sensitive_with_count, normalize_for_matching, validate_action,
    validate_sequence,
};

fn tap(x: i32, y: i32) -> ActionKind {
    ActionKind::Tap { x, y }
}

fn ev(seq: u64, ts: u64, action: ActionKind) -> ActionEvent {
    ActionEvent::new(seq, ts, action)
}

fn benign(package: &str) -> ScreenContext {
    ScreenContext::new(package)
}

fn blocked(policy: &PolicyEngine, screen: &ScreenContext, action: &ActionKind) -> PolicyDecision {
    let decision = policy.evaluate(screen, action);
    assert!(decision.is_blocked(), "expected block for {:?}", action);
    decision
}

fn allowed(policy: &PolicyEngine, screen: &ScreenContext, action: &ActionKind) {
    let decision = policy.evaluate(screen, action);
    assert!(
        decision.is_allowed(),
        "expected allow, got {:?}",
        decision.reasons()
    );
}

fn has_sequence_violation(
    violations: &[SequenceViolation],
    predicate: impl Fn(&SequenceViolation) -> bool,
) -> bool {
    violations.iter().any(predicate)
}

// ---------------------------------------------------------------------------
// Action validation
// ---------------------------------------------------------------------------

#[test]
fn action_validation_accepts_boundary_coordinates() {
    assert!(validate_action(&tap(0, 0)).is_ok());
    assert!(validate_action(&tap(MAX_COORDINATE, MAX_COORDINATE)).is_ok());
}

#[test]
fn action_validation_rejects_negative_coordinates() {
    assert_eq!(
        validate_action(&tap(-1, 5)),
        Err(ActionViolation::CoordinateOutOfRange { x: -1, y: 5 })
    );
}

#[test]
fn action_validation_rejects_overflow_coordinates() {
    assert_eq!(
        validate_action(&tap(MAX_COORDINATE + 1, 0)),
        Err(ActionViolation::CoordinateOutOfRange {
            x: MAX_COORDINATE + 1,
            y: 0
        })
    );
}

#[test]
fn action_validation_rejects_swipe_out_of_bounds() {
    let action = ActionKind::Swipe {
        from: (0, 0),
        to: (10, -4),
        duration_ms: 100,
    };
    assert_eq!(
        validate_action(&action),
        Err(ActionViolation::CoordinateOutOfRange { x: 10, y: -4 })
    );
}

#[test]
fn action_validation_rejects_empty_text_and_keys() {
    assert_eq!(
        validate_action(&ActionKind::TextInput {
            field: None,
            text: String::new()
        }),
        Err(ActionViolation::EmptyText)
    );
    assert_eq!(
        validate_action(&ActionKind::KeyPress {
            key: "   ".to_string()
        }),
        Err(ActionViolation::EmptyKey)
    );
    assert_eq!(
        validate_action(&ActionKind::TapNode {
            node_id: " ".to_string(),
            label: None
        }),
        Err(ActionViolation::EmptyNodeId)
    );
}

#[test]
fn action_validation_rejects_bad_package_names() {
    for bad in [
        "",
        ".leading",
        "trailing.",
        "two..dots",
        "has space",
        "bad/slash",
        "한글",
    ] {
        let action = ActionKind::OpenApp {
            package: bad.to_string(),
        };
        assert!(
            matches!(
                validate_action(&action),
                Err(ActionViolation::InvalidPackage { .. })
            ),
            "package {bad:?} should be invalid"
        );
    }
    assert!(
        validate_action(&ActionKind::OpenApp {
            package: "com.example.app_1".to_string()
        })
        .is_ok()
    );
}

#[test]
fn action_validation_rejects_scroll_overflow() {
    let action = ActionKind::Scroll {
        dx: MAX_COORDINATE + 1,
        dy: 0,
    };
    assert!(matches!(
        validate_action(&action),
        Err(ActionViolation::CoordinateOutOfRange { .. })
    ));
}

// ---------------------------------------------------------------------------
// Sequence validator / replay window
// ---------------------------------------------------------------------------

#[test]
fn sequence_accepts_monotonic_stream() {
    let mut validator = SequenceValidator::default();
    assert!(validator.validate(&ev(1, 1_000, tap(1, 1))).is_ok());
    assert!(validator.validate(&ev(2, 1_100, tap(2, 2))).is_ok());
    assert_eq!(validator.last_sequence(), Some(2));
    assert_eq!(validator.last_timestamp(), Some(1_100));
}

#[test]
fn sequence_rejects_duplicate_sequence() {
    let mut validator = SequenceValidator::default();
    validator.validate(&ev(5, 1_000, tap(1, 1))).unwrap();
    let err = validator.validate(&ev(5, 2_000, tap(2, 2))).unwrap_err();
    assert!(has_sequence_violation(&err, |v| matches!(
        v,
        SequenceViolation::SequenceNotIncreasing {
            previous: 5,
            current: 5
        }
    )));
}

#[test]
fn sequence_rejects_backward_sequence() {
    let mut validator = SequenceValidator::default();
    validator.validate(&ev(10, 1_000, tap(1, 1))).unwrap();
    let err = validator.validate(&ev(9, 2_000, tap(2, 2))).unwrap_err();
    assert!(has_sequence_violation(&err, |v| matches!(
        v,
        SequenceViolation::SequenceNotIncreasing {
            previous: 10,
            current: 9
        }
    )));
}

#[test]
fn sequence_rejects_regressing_timestamp() {
    let mut validator = SequenceValidator::default();
    validator.validate(&ev(1, 2_000, tap(1, 1))).unwrap();
    let err = validator.validate(&ev(2, 1_999, tap(2, 2))).unwrap_err();
    assert!(has_sequence_violation(&err, |v| matches!(
        v,
        SequenceViolation::TimestampRegressed {
            previous: 2_000,
            current: 1_999
        }
    )));
}

#[test]
fn sequence_rejects_equal_timestamp_by_default() {
    let mut validator = SequenceValidator::default();
    validator.validate(&ev(1, 2_000, tap(1, 1))).unwrap();
    let err = validator.validate(&ev(2, 2_000, tap(2, 2))).unwrap_err();
    assert!(has_sequence_violation(&err, |v| matches!(
        v,
        SequenceViolation::TimestampRegressed {
            previous: 2_000,
            current: 2_000
        }
    )));
}

#[test]
fn sequence_can_allow_equal_timestamps() {
    let config = SequenceConfig {
        allow_equal_timestamp: true,
        ..SequenceConfig::default()
    };
    let mut validator = SequenceValidator::new(config);
    validator.validate(&ev(1, 2_000, tap(1, 1))).unwrap();
    assert!(validator.validate(&ev(2, 2_000, tap(2, 2))).is_ok());
    let err = validator.validate(&ev(3, 1_999, tap(3, 3))).unwrap_err();
    assert!(has_sequence_violation(&err, |v| matches!(
        v,
        SequenceViolation::TimestampRegressed { .. }
    )));
}

#[test]
fn sequence_rejects_timestamp_gap_beyond_limit() {
    let config = SequenceConfig {
        max_timestamp_gap_ms: Some(1_000),
        ..SequenceConfig::default()
    };
    let mut validator = SequenceValidator::new(config);
    validator.validate(&ev(1, 10_000, tap(1, 1))).unwrap();
    let err = validator.validate(&ev(2, 12_001, tap(2, 2))).unwrap_err();
    assert!(has_sequence_violation(&err, |v| matches!(
        v,
        SequenceViolation::TimestampGapExceeded {
            previous: 10_000,
            current: 12_001,
            max_gap_ms: 1_000
        }
    )));
}

#[test]
fn sequence_gap_check_exact_boundary_passes() {
    let config = SequenceConfig {
        max_timestamp_gap_ms: Some(1_000),
        ..SequenceConfig::default()
    };
    let mut validator = SequenceValidator::new(config);
    validator.validate(&ev(1, 10_000, tap(1, 1))).unwrap();
    assert!(validator.validate(&ev(2, 11_000, tap(2, 2))).is_ok());
}

#[test]
fn sequence_gap_check_can_be_disabled() {
    let config = SequenceConfig {
        max_timestamp_gap_ms: None,
        ..SequenceConfig::default()
    };
    let mut validator = SequenceValidator::new(config);
    validator.validate(&ev(1, 0, tap(1, 1))).unwrap();
    assert!(validator.validate(&ev(2, u64::MAX, tap(2, 2))).is_ok());
}

#[test]
fn sequence_detects_exact_replay_inside_window() {
    let mut validator = SequenceValidator::default();
    let first = ev(1, 1_000, tap(10, 20));
    validator.validate(&first).unwrap();
    let err = validator.validate(&first).unwrap_err();
    assert!(has_sequence_violation(&err, |v| matches!(
        v,
        SequenceViolation::ReplayDetected { .. }
    )));
}

#[test]
fn sequence_replay_window_evicts_old_triples() {
    let config = SequenceConfig {
        replay_window: 1,
        ..SequenceConfig::default()
    };
    let mut validator = SequenceValidator::new(config);
    let first = ev(1, 1_000, tap(10, 20));
    let second = ev(2, 2_000, tap(30, 40));
    validator.validate(&first).unwrap();
    validator.validate(&second).unwrap();

    let replay_first = validator.validate(&first).unwrap_err();
    assert!(!has_sequence_violation(&replay_first, |v| matches!(
        v,
        SequenceViolation::ReplayDetected { .. }
    )));
    assert!(has_sequence_violation(&replay_first, |v| matches!(
        v,
        SequenceViolation::SequenceNotIncreasing { .. }
    )));

    let replay_second = validator.validate(&second).unwrap_err();
    assert!(has_sequence_violation(&replay_second, |v| matches!(
        v,
        SequenceViolation::ReplayDetected { .. }
    )));
}

#[test]
fn sequence_replay_window_zero_disables_replay_history() {
    let config = SequenceConfig {
        replay_window: 0,
        ..SequenceConfig::default()
    };
    let mut validator = SequenceValidator::new(config);
    let first = ev(1, 1_000, tap(10, 20));
    validator.validate(&first).unwrap();
    let err = validator.validate(&first).unwrap_err();
    assert!(!has_sequence_violation(&err, |v| matches!(
        v,
        SequenceViolation::ReplayDetected { .. }
    )));
}

#[test]
fn sequence_collects_multiple_violations_deterministically() {
    let mut validator = SequenceValidator::default();
    validator.validate(&ev(5, 5_000, tap(1, 1))).unwrap();
    let err = validator.validate(&ev(4, 4_000, tap(1, 1))).unwrap_err();
    assert_eq!(err.len(), 2);
    assert!(matches!(
        err[0],
        SequenceViolation::SequenceNotIncreasing { .. }
    ));
    assert!(matches!(
        err[1],
        SequenceViolation::TimestampRegressed { .. }
    ));
}

#[test]
fn sequence_invalid_action_does_not_advance_state() {
    let mut validator = SequenceValidator::default();
    let err = validator.validate(&ev(1, 1_000, tap(-1, 0))).unwrap_err();
    assert!(matches!(
        err.as_slice(),
        [SequenceViolation::InvalidAction(
            ActionViolation::CoordinateOutOfRange { .. }
        )]
    ));
    assert_eq!(validator.last_sequence(), None);
    assert!(validator.validate(&ev(1, 1_000, tap(0, 0))).is_ok());
}

#[test]
fn sequence_reset_clears_state() {
    let mut validator = SequenceValidator::default();
    validator.validate(&ev(100, 10_000, tap(1, 1))).unwrap();
    validator.reset();
    assert_eq!(validator.last_sequence(), None);
    assert_eq!(validator.last_timestamp(), None);
    assert!(validator.validate(&ev(1, 0, tap(1, 1))).is_ok());
}

#[test]
fn sequence_helper_assigns_synthetic_time() {
    let mut validator = SequenceValidator::default();
    validator.validate_action_sequence(&tap(1, 1)).unwrap();
    validator.validate_action_sequence(&tap(2, 2)).unwrap();
    assert_eq!(validator.last_sequence(), Some(2));
    assert_eq!(validator.last_timestamp(), Some(100));
}

#[test]
fn one_shot_sequence_validation_reports_indices() {
    let events = [
        ev(1, 1_000, tap(1, 1)),
        ev(2, 900, tap(2, 2)),
        ev(3, 2_000, tap(3, 3)),
    ];
    let err = validate_sequence(SequenceConfig::default(), &events).unwrap_err();
    assert!(!err.is_empty());
    assert!(err.iter().all(|(index, _)| *index == 1));
}

#[test]
fn one_shot_sequence_validation_accepts_clean_stream() {
    let events = [
        ev(1, 100, tap(1, 1)),
        ev(2, 200, tap(2, 2)),
        ev(3, 300, tap(3, 3)),
    ];
    assert!(validate_sequence(SequenceConfig::default(), &events).is_ok());
}

// ---------------------------------------------------------------------------
// Loop detector
// ---------------------------------------------------------------------------

#[test]
fn loop_detects_third_identical_action() {
    let mut detector = LoopDetector::default();
    assert!(detector.observe(&tap(1, 1)).is_none());
    assert!(detector.observe(&tap(1, 1)).is_none());
    let finding = detector.observe(&tap(1, 1)).unwrap();
    assert!(matches!(finding, LoopKind::ExactRepeat { count: 3, .. }));
}

#[test]
fn loop_exact_threshold_is_configurable() {
    let mut detector = LoopDetector::new(LoopPolicy::new(2, 2));
    assert!(detector.observe(&tap(1, 1)).is_none());
    assert!(matches!(
        detector.observe(&tap(1, 1)),
        Some(LoopKind::ExactRepeat { count: 2, .. })
    ));
}

#[test]
fn loop_policy_clamps_thresholds_to_two() {
    let policy = LoopPolicy::new(0, 0);
    assert_eq!(policy.exact_repeat_threshold, 2);
    assert_eq!(policy.oscillation_cycles, 2);
}

#[test]
fn loop_detects_abab_oscillation() {
    let mut detector = LoopDetector::default();
    assert!(detector.observe(&tap(1, 1)).is_none());
    assert!(detector.observe(&tap(2, 2)).is_none());
    assert!(detector.observe(&tap(1, 1)).is_none());
    let finding = detector.observe(&tap(2, 2)).unwrap();
    assert!(matches!(
        finding,
        LoopKind::Oscillation {
            cycles: 2,
            length: 4,
            ..
        }
    ));
}

#[test]
fn loop_aba_does_not_trigger_oscillation() {
    let mut detector = LoopDetector::default();
    detector.observe(&tap(1, 1));
    detector.observe(&tap(2, 2));
    assert!(detector.observe(&tap(1, 1)).is_none());
}

#[test]
fn loop_oscillation_cycles_configurable() {
    let mut detector = LoopDetector::new(LoopPolicy::new(10, 3));
    let actions = [tap(1, 1), tap(2, 2), tap(1, 1), tap(2, 2), tap(1, 1)];
    for action in &actions {
        assert!(detector.observe(action).is_none());
    }
    let finding = detector.observe(&tap(2, 2)).unwrap();
    assert!(matches!(
        finding,
        LoopKind::Oscillation {
            cycles: 3,
            length: 6,
            ..
        }
    ));
}

#[test]
fn loop_oscillation_continues_after_first_finding() {
    let mut detector = LoopDetector::default();
    detector.observe(&tap(1, 1));
    detector.observe(&tap(2, 2));
    detector.observe(&tap(1, 1));
    assert!(detector.observe(&tap(2, 2)).is_some());
    let finding = detector.observe(&tap(1, 1)).unwrap();
    assert!(matches!(
        finding,
        LoopKind::Oscillation {
            cycles: 2,
            length: 5,
            ..
        }
    ));
}

#[test]
fn loop_break_resets_alternation() {
    let mut detector = LoopDetector::default();
    detector.observe(&tap(1, 1));
    detector.observe(&tap(2, 2));
    detector.observe(&tap(1, 1));
    detector.observe(&tap(3, 3));
    assert!(detector.observe(&tap(2, 2)).is_none());
    assert!(detector.observe(&tap(3, 3)).is_none());
    let finding = detector.observe(&tap(2, 2)).unwrap();
    assert!(matches!(finding, LoopKind::Oscillation { .. }));
}

#[test]
fn loop_exact_repeat_after_other_actions() {
    let mut detector = LoopDetector::default();
    detector.observe(&tap(1, 1));
    detector.observe(&tap(2, 2));
    detector.observe(&tap(2, 2));
    let finding = detector.observe(&tap(2, 2)).unwrap();
    assert!(matches!(finding, LoopKind::ExactRepeat { count: 3, .. }));
}

#[test]
fn loop_fingerprints_distinguish_action_shapes() {
    let mut detector = LoopDetector::default();
    detector.observe(&tap(1, 1));
    detector.observe(&tap(1, 2));
    assert!(detector.observe(&tap(2, 1)).is_none());
}

#[test]
fn loop_reset_clears_detector_state() {
    let mut detector = LoopDetector::default();
    detector.observe(&tap(1, 1));
    detector.observe(&tap(1, 1));
    detector.reset();
    assert!(detector.observe(&tap(1, 1)).is_none());
    assert!(detector.observe(&tap(1, 1)).is_none());
    assert!(detector.observe(&tap(1, 1)).is_some());
}

// ---------------------------------------------------------------------------
// Policy engine and homoglyph folding
// ---------------------------------------------------------------------------

#[test]
fn policy_allows_benign_screen_and_action() {
    let policy = PolicyEngine::new();
    let screen = benign("com.example.notes").with_labels(["Save", "Share", "Shopping"]);
    allowed(&policy, &screen, &tap(10, 10));
    allowed(
        &policy,
        &screen,
        &ActionKind::TextInput {
            field: Some("title".to_string()),
            text: "hello".to_string(),
        },
    );
}

#[test]
fn policy_blocks_korean_payment_button() {
    let policy = PolicyEngine::new();
    let screen = benign("com.example.shop").with_labels(["결제"]);
    let decision = blocked(&policy, &screen, &tap(1, 1));
    assert!(decision.reasons().iter().any(|r| matches!(
        r,
        android_action_replay_guard::BlockReason::SensitiveText {
            category: SensitiveCategory::Payment,
            ..
        }
    )));
}

#[test]
fn policy_blocks_spaced_payment_label() {
    let policy = PolicyEngine::new();
    let screen = benign("com.example.shop").with_title("결제 하기");
    blocked(&policy, &screen, &tap(1, 1));
}

#[test]
fn policy_blocks_korean_transfer_actions() {
    let policy = PolicyEngine::new();
    for label in ["송금", "이체", "입금", "출금", "구매하기", "주문하기"] {
        let screen = benign("com.example.app").with_labels([label]);
        blocked(&policy, &screen, &tap(1, 1));
    }
}

#[test]
fn policy_blocks_english_payment_labels() {
    let policy = PolicyEngine::new();
    for label in [
        "Pay now",
        "Confirm payment",
        "Place order",
        "Buy now",
        "Checkout",
        "Send money",
        "Withdraw",
    ] {
        let screen = benign("com.example.app").with_labels([label]);
        blocked(&policy, &screen, &tap(1, 1));
    }
}

#[test]
fn policy_blocks_fullwidth_payment_homoglyph() {
    let policy = PolicyEngine::new();
    let screen = benign("com.example.shop").with_labels(["Ｐａｙ ｎｏｗ"]);
    blocked(&policy, &screen, &tap(1, 1));
}

#[test]
fn policy_blocks_zero_width_payment_homoglyph() {
    let policy = PolicyEngine::new();
    let screen = benign("com.example.shop").with_labels(["P\u{200B}ay"]);
    blocked(&policy, &screen, &tap(1, 1));
}

#[test]
fn policy_blocks_cyrillic_payment_homoglyph() {
    let policy = PolicyEngine::new();
    // Cyrillic р, а, у visually match p, a, y.
    let screen = benign("com.example.shop").with_labels(["рау"]);
    blocked(&policy, &screen, &tap(1, 1));
}

#[test]
fn policy_blocks_greek_payment_homoglyph() {
    let policy = PolicyEngine::new();
    // Greek rho looks like p.
    let screen = benign("com.example.shop").with_labels(["ρay"]);
    blocked(&policy, &screen, &tap(1, 1));
}

#[test]
fn policy_blocks_math_bold_payment_homoglyph() {
    let policy = PolicyEngine::new();
    let screen = benign("com.example.shop").with_labels(["𝐏𝐚𝐲"]);
    blocked(&policy, &screen, &tap(1, 1));
}

#[test]
fn policy_blocks_accented_payment_homoglyph() {
    let policy = PolicyEngine::new();
    let screen = benign("com.example.shop").with_labels(["Páy"]);
    blocked(&policy, &screen, &tap(1, 1));
}

#[test]
fn policy_blocks_leetspeak_payment_bypass() {
    let policy = PolicyEngine::new();
    for label in ["p4y", "p@y", "pay"] {
        let screen = benign("com.example.shop").with_labels([label]);
        blocked(&policy, &screen, &tap(1, 1));
    }
}

#[test]
fn policy_blocks_punctuation_split_payment_label() {
    let policy = PolicyEngine::new();
    let screen = benign("com.example.shop").with_labels(["p-a-y n.o.w"]);
    blocked(&policy, &screen, &tap(1, 1));
}

#[test]
fn policy_blocks_credential_labels() {
    let policy = PolicyEngine::new();
    for label in [
        "비밀번호",
        "간편비밀번호",
        "Password",
        "Pаssword",
        "Enter PIN",
    ] {
        let screen = benign("com.example.app").with_labels([label]);
        let decision = blocked(&policy, &screen, &tap(1, 1));
        assert!(decision.reasons().iter().any(|r| matches!(
            r,
            android_action_replay_guard::BlockReason::SensitiveText {
                category: SensitiveCategory::Credential,
                ..
            }
        )));
    }
}

#[test]
fn policy_pin_token_rule_does_not_match_shopping() {
    let policy = PolicyEngine::new();
    let screen = benign("com.example.app").with_labels(["Shopping"]);
    allowed(&policy, &screen, &tap(1, 1));
    let screen = benign("com.example.app").with_labels(["PIN"]);
    blocked(&policy, &screen, &tap(1, 1));
}

#[test]
fn policy_allows_author_word_without_false_positive() {
    let policy = PolicyEngine::new();
    let screen = benign("com.example.app").with_labels(["Author note", "Display settings"]);
    allowed(&policy, &screen, &tap(1, 1));
}

#[test]
fn policy_blocks_otp_and_2fa_labels() {
    let policy = PolicyEngine::new();
    for label in [
        "OTP 입력",
        "인증번호",
        "Verification code",
        "2FA",
        "Authenticator",
        "one-time password",
    ] {
        let screen = benign("com.example.app").with_labels([label]);
        let decision = blocked(&policy, &screen, &tap(1, 1));
        assert!(decision.reasons().iter().any(|r| matches!(
            r,
            android_action_replay_guard::BlockReason::SensitiveText {
                category: SensitiveCategory::Otp,
                ..
            }
        )));
    }
}

#[test]
fn policy_blocks_biometric_labels() {
    let policy = PolicyEngine::new();
    for label in [
        "지문 인식",
        "생체인증",
        "Fingerprint",
        "Face ID",
        "Touch ID",
    ] {
        let screen = benign("com.example.app").with_labels([label]);
        let decision = blocked(&policy, &screen, &tap(1, 1));
        assert!(decision.reasons().iter().any(|r| matches!(
            r,
            android_action_replay_guard::BlockReason::SensitiveText {
                category: SensitiveCategory::Biometric,
                ..
            }
        )));
    }
}

#[test]
fn policy_blocks_financial_packages_fail_closed() {
    let policy = PolicyEngine::new();
    for package in [
        "com.kbstar.kbbank",
        "com.epost.psf.smartbank",
        "com.paypal.android.p2pmobile",
        "com.samsung.android.spay",
        "viva.republica.toss",
        "com.kakaobank.channel",
        "com.google.android.apps.nbu.paisa",
        "com.shinhan.sbanking",
    ] {
        let screen = benign(package);
        let decision = blocked(&policy, &screen, &tap(1, 1));
        assert!(decision.reasons().iter().any(|r| matches!(
            r,
            android_action_replay_guard::BlockReason::SensitivePackage {
                category: SensitiveCategory::FinancialApp,
                ..
            }
        )));
    }
}

#[test]
fn policy_allows_benign_packages() {
    for package in [
        "com.example.notes",
        "com.android.chrome",
        "com.example.shopping",
    ] {
        let policy = PolicyEngine::new();
        allowed(&policy, &benign(package), &tap(1, 1));
    }
}

#[test]
fn policy_blocks_empty_package_context() {
    let policy = PolicyEngine::new();
    let screen = ScreenContext::new("");
    let decision = blocked(&policy, &screen, &tap(1, 1));
    assert_eq!(
        decision.reasons(),
        &[android_action_replay_guard::BlockReason::UnknownContext]
    );
}

#[test]
fn policy_can_relax_unknown_package_but_keeps_hard_blocks() {
    let policy = PolicyEngine::new().with_strict_unknown_package(false);
    allowed(&policy, &ScreenContext::new(""), &tap(1, 1));
    blocked(
        &policy,
        &ScreenContext::new("").with_labels(["Password"]),
        &tap(1, 1),
    );
}

#[test]
fn policy_blocks_all_action_types_on_sensitive_package() {
    let policy = PolicyEngine::new();
    let screen = benign("com.kbstar.kbbank");
    let actions = [
        tap(1, 1),
        ActionKind::Back,
        ActionKind::Home,
        ActionKind::Recents,
        ActionKind::Wait { ms: 1 },
        ActionKind::Swipe {
            from: (0, 0),
            to: (10, 10),
            duration_ms: 10,
        },
        ActionKind::TextInput {
            field: Some("amount".to_string()),
            text: "100".to_string(),
        },
    ];
    for action in &actions {
        blocked(&policy, &screen, action);
    }
}

#[test]
fn policy_blocks_financial_open_app_action() {
    let policy = PolicyEngine::new();
    let screen = benign("com.example.launcher");
    let decision = blocked(
        &policy,
        &screen,
        &ActionKind::OpenApp {
            package: "com.kbstar.kbbank".to_string(),
        },
    );
    assert!(decision.reasons().iter().any(|r| matches!(
        r,
        android_action_replay_guard::BlockReason::SensitivePackage { .. }
    )));
    allowed(
        &policy,
        &screen,
        &ActionKind::OpenApp {
            package: "com.example.notes".to_string(),
        },
    );
}

#[test]
fn policy_scans_action_node_label_and_id() {
    let policy = PolicyEngine::new();
    let screen = benign("com.example.app");
    let by_label = ActionKind::TapNode {
        node_id: "btn_confirm".to_string(),
        label: Some("Pay now".to_string()),
    };
    blocked(&policy, &screen, &by_label);
    let by_id = ActionKind::TapNode {
        node_id: "btn_pay".to_string(),
        label: None,
    };
    blocked(&policy, &screen, &by_id);
}

#[test]
fn policy_scans_text_input_field_name() {
    let policy = PolicyEngine::new();
    let screen = benign("com.example.app");
    let blocked_action = ActionKind::TextInput {
        field: Some("password".to_string()),
        text: "x".to_string(),
    };
    let decision = blocked(&policy, &screen, &blocked_action);
    assert!(decision.reasons().iter().any(|r| matches!(
        r,
        android_action_replay_guard::BlockReason::SensitiveText {
            source: TextSource::ActionField,
            category: SensitiveCategory::Credential,
            ..
        }
    )));
    allowed(
        &policy,
        &screen,
        &ActionKind::TextInput {
            field: Some("username".to_string()),
            text: "abc".to_string(),
        },
    );
}

#[test]
fn policy_scans_screen_title() {
    let policy = PolicyEngine::new();
    let screen = benign("com.example.app").with_title("Enter your OTP");
    blocked(&policy, &screen, &ActionKind::Back);
}

#[test]
fn normalize_folds_confusables_deterministically() {
    assert_eq!(normalize_for_matching("Ｐａｙ Ｎｏｗ"), "paynow");
    assert_eq!(normalize_for_matching("P\u{200B}ay"), "pay");
    assert_eq!(normalize_for_matching("рау"), "pay");
    assert_eq!(normalize_for_matching("𝐏𝐚𝐲"), "pay");
    assert_eq!(normalize_for_matching("Páy"), "pay");
    assert_eq!(normalize_for_matching("p4y"), "pay");
    assert_eq!(normalize_for_matching("결제 하기"), "결제하기");
}

// ---------------------------------------------------------------------------
// Masking
// ---------------------------------------------------------------------------

#[test]
fn mask_rrn_with_hyphen() {
    assert_eq!(
        mask_sensitive("주민번호 900101-1234567"),
        "주민번호 ******-*******"
    );
}

#[test]
fn mask_rrn_with_any_separator() {
    let separators = [
        " ", "  ", ".", "/", "_", "+", ":", ",", "|", "~", "-", "--", " - ", "\t", "·", "\\",
    ];
    for sep in separators {
        let input = format!("id 900101{sep}1234567 end");
        let output = mask_sensitive(&input);
        assert!(
            !output.chars().any(|c| c.is_ascii_digit()),
            "separator {sep:?} leaked: {output}"
        );
    }
}

#[test]
fn mask_rrn_with_unicode_separator() {
    let output = mask_sensitive("900101\u{00B7}1234567");
    assert!(!output.chars().any(|c| c.is_ascii_digit()));
    assert!(output.contains('*'));
}

#[test]
fn mask_phone_korean_mobile_with_hyphens() {
    assert_eq!(
        mask_sensitive("연락처 010-1234-5678"),
        "연락처 ***-****-****"
    );
}

#[test]
fn mask_phone_korean_mobile_contiguous() {
    assert_eq!(mask_sensitive("01012345678"), "***********");
}

#[test]
fn mask_phone_korean_mobile_spaced() {
    assert_eq!(mask_sensitive("010 1234 5678"), "*** **** ****");
}

#[test]
fn mask_phone_korean_landline() {
    assert_eq!(mask_sensitive("02-123-4567"), "**-***-****");
    assert_eq!(mask_sensitive("02-1234-5678"), "**-****-****");
}

#[test]
fn mask_phone_korean_area_code() {
    assert_eq!(mask_sensitive("031-123-4567"), "***-***-****");
    assert_eq!(mask_sensitive("064-1234-5678"), "***-****-****");
}

#[test]
fn mask_phone_international() {
    let kr = mask_sensitive("+82 10-1234-5678");
    assert!(!kr.chars().any(|c| c.is_ascii_digit()));
    let us = mask_sensitive("call +1-555-867-5309");
    assert!(!us.chars().any(|c| c.is_ascii_digit()));
    let compact = mask_sensitive("+821012345678");
    assert_eq!(compact, "+************");
}

#[test]
fn mask_card_grouped_with_hyphens() {
    assert_eq!(mask_sensitive("4111-1111-1111-1111"), "****-****-****-****");
}

#[test]
fn mask_card_grouped_with_spaces() {
    assert_eq!(mask_sensitive("4111 1111 1111 1111"), "**** **** **** ****");
}

#[test]
fn mask_card_contiguous() {
    assert_eq!(mask_sensitive("4111111111111111"), "****************");
}

#[test]
fn mask_card_amex_and_nineteen_digits() {
    assert_eq!(mask_sensitive("3782-822463-10005"), "****-******-*****");
    assert_eq!(mask_sensitive("6222021234567890123"), "*******************");
}

#[test]
fn mask_card_preserves_following_year() {
    assert_eq!(
        mask_sensitive("4111-1111-1111-1111 2024"),
        "****-****-****-**** 2024"
    );
}

#[test]
fn mask_preserves_postal_code_five_digits() {
    assert_eq!(mask_sensitive("우체국 03154"), "우체국 03154");
}

#[test]
fn mask_preserves_five_four_four_pattern() {
    assert_eq!(
        mask_sensitive("우체국 12345-6789-0123"),
        "우체국 12345-6789-0123"
    );
}

#[test]
fn mask_preserves_four_four_pattern() {
    assert_eq!(mask_sensitive("1234-5678"), "1234-5678");
}

#[test]
fn mask_otp_six_digits() {
    assert_eq!(mask_sensitive("OTP 123456"), "OTP ******");
    assert_eq!(mask_sensitive("인증코드: 654321"), "인증코드: ******");
}

#[test]
fn mask_otp_does_not_touch_five_digits() {
    assert_eq!(mask_sensitive("code 12345"), "code 12345");
}

#[test]
fn mask_fullwidth_digits_phone_and_otp() {
    assert_eq!(mask_sensitive("０１０-１２３４-５６７８"), "***-****-****");
    assert_eq!(mask_sensitive("ＯＴＰ １２３４５６"), "ＯＴＰ ******");
}

#[test]
fn mask_contiguous_thirteen_digit_rrn_or_card() {
    assert_eq!(mask_sensitive("9001011234567"), "*************");
}

#[test]
fn mask_authorization_header() {
    let output = mask_sensitive("Authorization: Bearer abc.def.ghi");
    assert!(output.starts_with("Authorization: "));
    assert!(!output.contains("abc"));
    assert!(!output.contains("Bearer"));
}

#[test]
fn mask_auth_header_variant() {
    let output = mask_sensitive("Auth: topsecret\nnext line");
    assert_eq!(output.lines().next().unwrap(), "Auth: *********");
    assert!(output.contains("next line"));
}

#[test]
fn mask_cookie_header() {
    let output = mask_sensitive("Cookie: session=abc123; csrf=zzz");
    assert!(output.starts_with("Cookie: "));
    assert!(!output.contains("session"));
    assert!(!output.contains("abc123"));
    assert!(!output.contains("csrf"));
}

#[test]
fn mask_set_cookie_header() {
    let output = mask_sensitive("Set-Cookie: sid=xyz; HttpOnly");
    assert!(output.starts_with("Set-Cookie: "));
    assert!(!output.contains("sid=xyz"));
    assert!(!output.contains("HttpOnly"));
}

#[test]
fn mask_sensitive_key_value_pairs() {
    let output = mask_sensitive("GET /cb?access_token=SECRET&state=ok");
    assert!(output.contains("access_token=******&state=ok"));
    let output = mask_sensitive("session_id=abc123; x=1");
    assert_eq!(output, "session_id=******; x=1");
}

#[test]
fn mask_standalone_bearer_token() {
    let output = mask_sensitive("Bearer eyJhbGciOiJIUzI1NiJ9.payload.sig");
    assert!(output.starts_with("Bearer "));
    assert!(!output.contains("eyJhbGci"));
}

#[test]
fn mask_basic_credentials_but_not_basic_word() {
    let masked = mask_sensitive("Basic dXNlcjpwYXNz");
    assert!(!masked.contains("dXNlcjpwYXNz"));
    assert_eq!(mask_sensitive("Basic plan"), "Basic plan");
}

#[test]
fn mask_mixed_pii_message() {
    let input = "고객 900101-1234567 연락처 010-1234-5678 카드 4111-1111-1111-1111 OTP 123456 Authorization: Bearer zzz";
    let output = mask_sensitive(input);
    for secret in [
        "900101", "1234567", "010-1234", "4111", "123456", "zzz", "Bearer",
    ] {
        assert!(!output.contains(secret), "leaked {secret}: {output}");
    }
    assert!(output.contains('*'));
}

#[test]
fn mask_is_idempotent() {
    let input = "Authorization: Bearer secret 900101-1234567 010-1234-5678 4111-1111-1111-1111 123456 Cookie: a=b";
    let once = mask_sensitive(input);
    let twice = mask_sensitive(&once);
    assert_eq!(once, twice);
}

#[test]
fn mask_reports_redaction_count() {
    let masked = mask_sensitive_with_count("900101-1234567");
    assert_eq!(masked.text, "******-*******");
    assert_eq!(masked.redactions, 13);
    let clean = mask_sensitive_with_count("plain text 12345");
    assert_eq!(clean.text, "plain text 12345");
    assert_eq!(clean.redactions, 0);
}

#[test]
fn mask_handles_multiple_secrets_in_one_line() {
    let output = mask_sensitive("900101-1234567 / 010-9876-5432 / 5555555555554444");
    assert!(!output.chars().any(|c| c.is_ascii_digit()));
}

// ---------------------------------------------------------------------------
// Audit log
// ---------------------------------------------------------------------------

#[test]
fn audit_log_is_bounded_and_tracks_dropped() {
    let mut log = AuditLog::new(3);
    for i in 0..5 {
        log.record(i, AuditKind::Info, &format!("message {i}"));
    }
    assert_eq!(log.len(), 3);
    assert_eq!(log.capacity(), 3);
    assert_eq!(log.dropped(), 2);
    let entries = log.snapshot();
    assert_eq!(entries.len(), 3);
    assert_eq!(entries[0].seq, 3);
    assert_eq!(entries[2].seq, 5);
    assert_eq!(entries[0].message, "message 2");
    assert_eq!(entries[2].message, "message 4");
    assert_eq!(log.oldest().unwrap().seq, 3);
    assert_eq!(log.newest().unwrap().seq, 5);
}

#[test]
fn audit_log_masks_every_recorded_message() {
    let mut log = AuditLog::new(8);
    log.record(
        10,
        AuditKind::Info,
        "Authorization: Bearer secret 900101-1234567 010-1234-5678 123456",
    );
    let entry = log.newest().unwrap();
    for secret in ["secret", "900101", "010-1234", "123456"] {
        assert!(!entry.message.contains(secret), "leaked {secret}");
    }
    assert!(entry.redactions > 0);
}

#[test]
fn audit_log_zero_capacity_clamps_to_one() {
    let mut log = AuditLog::new(0);
    assert_eq!(log.capacity(), 1);
    log.record(0, AuditKind::Info, "a");
    log.record(1, AuditKind::Info, "b");
    assert_eq!(log.len(), 1);
    assert_eq!(log.dropped(), 1);
    assert_eq!(log.newest().unwrap().message, "b");
}

#[test]
fn audit_log_clear_preserves_monotonic_sequence() {
    let mut log = AuditLog::new(4);
    let first = log.record(0, AuditKind::Info, "a");
    let second = log.record(1, AuditKind::Info, "b");
    assert_eq!((first, second), (1, 2));
    log.clear();
    assert!(log.is_empty());
    assert_eq!(log.capacity(), 4);
    let third = log.record(2, AuditKind::Info, "c");
    assert_eq!(third, 3);
}

#[test]
fn audit_log_bounded_under_load() {
    let mut log = AuditLog::new(64);
    for i in 0..10_000 {
        log.record(i, AuditKind::Info, "event 010-1234-5678");
    }
    assert_eq!(log.len(), 64);
    assert_eq!(log.dropped(), 10_000 - 64);
    assert_eq!(log.newest().unwrap().seq, 10_000);
}

// ---------------------------------------------------------------------------
// Integrated guard
// ---------------------------------------------------------------------------

#[test]
fn guard_allows_benign_stream() {
    let mut guard = ActionGuard::default();
    let screen = benign("com.example.notes").with_labels(["Save"]);
    for i in 0..5u64 {
        let action = tap(i32::try_from(i).unwrap() * 10, 20);
        let decision = guard.process(&ev(i + 1, 1_000 + i * 100, action), &screen);
        assert!(decision.is_allowed());
    }
    assert_eq!(guard.allowed_count(), 5);
    assert_eq!(guard.blocked_count(), 0);
    assert_eq!(guard.audit().len(), 5);
}

#[test]
fn guard_blocks_regressing_timestamp() {
    let mut guard = ActionGuard::default();
    let screen = benign("com.example.notes");
    assert!(
        guard
            .process(&ev(1, 2_000, tap(1, 1)), &screen)
            .is_allowed()
    );
    let decision = guard.process(&ev(2, 1_000, tap(2, 2)), &screen);
    assert!(decision.is_blocked());
    assert!(decision.reasons().iter().any(|r| matches!(
        r,
        GuardReason::Sequence(SequenceViolation::TimestampRegressed { .. })
    )));
    assert_eq!(
        guard.audit().newest().unwrap().kind,
        AuditKind::SequenceBlock
    );
}

#[test]
fn guard_blocks_invalid_action_structurally() {
    let mut guard = ActionGuard::default();
    let screen = benign("com.example.notes");
    let decision = guard.process(&ev(1, 1_000, tap(-5, 0)), &screen);
    assert!(decision.is_blocked());
    assert!(matches!(
        decision.reasons(),
        [GuardReason::Sequence(SequenceViolation::InvalidAction(_))]
    ));
}

#[test]
fn guard_blocks_sensitive_screen_and_audits_policy() {
    let mut guard = ActionGuard::default();
    let screen = benign("com.example.shop").with_labels(["결제하기"]);
    let decision = guard.process(&ev(1, 1_000, tap(10, 10)), &screen);
    assert!(decision.is_blocked());
    assert!(
        decision
            .reasons()
            .iter()
            .all(|r| matches!(r, GuardReason::Policy(_)))
    );
    assert_eq!(guard.audit().newest().unwrap().kind, AuditKind::PolicyBlock);
}

#[test]
fn guard_blocks_exact_repeat_loop() {
    let mut guard = ActionGuard::default();
    let screen = benign("com.example.notes");
    assert!(guard.process(&ev(1, 100, tap(5, 5)), &screen).is_allowed());
    assert!(guard.process(&ev(2, 200, tap(5, 5)), &screen).is_allowed());
    let decision = guard.process(&ev(3, 300, tap(5, 5)), &screen);
    assert!(decision.is_blocked());
    assert!(matches!(
        decision.reasons(),
        [GuardReason::Loop(LoopKind::ExactRepeat { .. })]
    ));
    assert_eq!(guard.allowed_count(), 2);
    assert_eq!(guard.blocked_count(), 1);
    assert_eq!(guard.audit().newest().unwrap().kind, AuditKind::LoopBlock);
}

#[test]
fn guard_blocks_abab_oscillation_loop() {
    let mut guard = ActionGuard::default();
    let screen = benign("com.example.notes");
    assert!(guard.process(&ev(1, 100, tap(1, 1)), &screen).is_allowed());
    assert!(guard.process(&ev(2, 200, tap(9, 9)), &screen).is_allowed());
    assert!(guard.process(&ev(3, 300, tap(1, 1)), &screen).is_allowed());
    let decision = guard.process(&ev(4, 400, tap(9, 9)), &screen);
    assert!(decision.is_blocked());
    assert!(matches!(
        decision.reasons(),
        [GuardReason::Loop(LoopKind::Oscillation { .. })]
    ));
}

#[test]
fn guard_policy_blocks_do_not_feed_loop_detector() {
    let mut guard = ActionGuard::default();
    let screen = benign("com.example.shop").with_labels(["Pay"]);
    for i in 0..4u64 {
        let decision = guard.process(&ev(i + 1, 100 + i * 100, tap(5, 5)), &screen);
        assert!(decision.is_blocked());
        assert!(
            decision
                .reasons()
                .iter()
                .all(|r| matches!(r, GuardReason::Policy(_)))
        );
    }
    assert_eq!(guard.blocked_count(), 4);
    assert_eq!(guard.allowed_count(), 0);
}

#[test]
fn guard_audit_never_logs_raw_text_input() {
    let mut guard = ActionGuard::default();
    let screen = benign("com.example.notes");
    let action = ActionKind::TextInput {
        field: Some("note".to_string()),
        text: "4111-1111-1111-1111 900101-1234567".to_string(),
    };
    assert!(guard.process(&ev(1, 1_000, action), &screen).is_allowed());
    let message = &guard.audit().newest().unwrap().message;
    assert!(!message.contains("4111"));
    assert!(!message.contains("900101"));
    assert!(message.contains("TextInput"));
}

#[test]
fn guard_audit_capacity_is_bounded() {
    let config = GuardConfig {
        audit_capacity: 4,
        ..GuardConfig::default()
    };
    let mut guard = ActionGuard::new(config);
    let screen = benign("com.example.notes");
    for i in 0..25u64 {
        let action = tap(i32::try_from(i % 4).unwrap() * 10, 5);
        assert!(
            guard
                .process(&ev(i + 1, 100 + i * 100, action), &screen)
                .is_allowed()
        );
    }
    assert_eq!(guard.audit().len(), 4);
    assert_eq!(guard.audit().dropped(), 21);
    assert_eq!(guard.allowed_count(), 25);
}

#[test]
fn guard_100k_step_simulation() {
    let config = GuardConfig {
        audit_capacity: 32,
        ..GuardConfig::default()
    };
    let mut guard = ActionGuard::new(config);
    let screen = benign("com.example.notes").with_labels(["Note"]);
    for i in 0..100_000u64 {
        let x = i32::try_from((i % 4) * 10).unwrap();
        let action = if i % 11 == 0 {
            ActionKind::Scroll { dx: 0, dy: 60 }
        } else {
            tap(x, 20)
        };
        let event = ev(i + 1, 1_000 + i * 100, action);
        let decision = guard.process(&event, &screen);
        assert!(
            decision.is_allowed(),
            "blocked at step {i}: {:?}",
            decision.reasons()
        );
    }
    assert_eq!(guard.allowed_count(), 100_000);
    assert_eq!(guard.blocked_count(), 0);
    assert_eq!(guard.audit().len(), 32);
    assert_eq!(guard.audit().dropped(), 100_000 - 32);
    assert_eq!(guard.audit().newest().unwrap().seq, 100_000);
}
