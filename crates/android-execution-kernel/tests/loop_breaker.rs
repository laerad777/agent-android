use android_execution_kernel::loop_breaker::{
    ActionLoopBreaker, LoopAuditOutcome, LoopBreach, LoopBreakerConfig, LoopVerdict,
    action_fingerprint,
};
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
    assert!(message.contains("[REDACTED:RRN]"));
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
