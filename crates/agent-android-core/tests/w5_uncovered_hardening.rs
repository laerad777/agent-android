#![forbid(unsafe_code)]

use std::sync::Arc;

use agent_android_core::{
    AndroidClient, FillSecretRequest, LogcatFilter,
    policy::{
        match_financial_action_label, match_irreversible_destructive_label, match_risky_label,
    },
    privacy::{RedactionMode, redact_text},
    runtime_paths::validate_mcp_output_path,
    secrets::InMemorySecretProvider,
};
use tempfile::TempDir;

#[test]
fn w5_p0_1_long_korean_payment_and_factory_reset_labels_cannot_bypass_policy_gate() {
    let long_pay = "네이버페이 현대카드 삼성스토어 간편결제 최종 결제하기 249,000원 즉시 승인 확인";
    assert!(long_pay.chars().count() > 40);
    assert!(
        match_financial_action_label(long_pay).is_some(),
        "long Korean payment label must still match financial gate"
    );
    assert!(
        match_risky_label(long_pay).is_some(),
        "long Korean payment label must still match risky gate"
    );

    let long_factory_reset =
        "주의: 모든 기기 데이터를 영구 삭제하고 공장 초기화 진행 확인 버튼입니다";
    assert!(long_factory_reset.chars().count() > 40);
    assert!(
        match_irreversible_destructive_label(long_factory_reset).is_some(),
        "long factory reset label must still match irreversible gate"
    );
    assert!(
        match_risky_label(long_factory_reset).is_some(),
        "long factory reset label must still match risky gate"
    );

    // Extremely long non-button prose (> 200 chars) still avoids false positives
    let prose = "pay ".repeat(100);
    assert_eq!(match_risky_label(&prose), None);
}

#[tokio::test]
async fn w5_p1_2_fill_secret_selector_path_enforces_takeover_guard() {
    let tmp = TempDir::new().unwrap();
    let mem = InMemorySecretProvider::new();
    mem.insert("demo_pass", "s3cr3t-value").unwrap();
    let client = AndroidClient::mock(true, false, false, None, Some(tmp.path()))
        .with_secret_provider(Arc::new(mem));

    // Acquire control lock for our session, then simulate human takeover epoch increment
    let _ = client
        .control_lock_op(
            "acquire",
            Some("w5-session"),
            Some("w5-test"),
            None,
            None,
            false,
        )
        .await
        .unwrap();
    // 1. Selector path with no prior observation must fail closed with OBSERVATION_REQUIRED
    let no_obs_err = client
        .fill_secret(FillSecretRequest {
            alias: "demo_pass".to_string(),
            allow_any_non_sensitive: true,
            selector: Some("role=input".to_string()),
            session_key: Some("w5-session".to_string()),
            ..FillSecretRequest::default()
        })
        .await
        .unwrap_err();
    assert_eq!(
        no_obs_err.code(),
        "OBSERVATION_REQUIRED",
        "got: {no_obs_err}"
    );

    // 2. After an observation + human takeover increment, selector path must fail closed with STALE_OBSERVATION
    let _ = client
        .observe(&agent_android_core::ObserveOptions::default())
        .await
        .unwrap();
    let _ = client.takeover_guard().increment().unwrap();
    let err = client
        .fill_secret(FillSecretRequest {
            alias: "demo_pass".to_string(),
            allow_any_non_sensitive: true,
            selector: Some("role=input".to_string()),
            session_key: Some("w5-session".to_string()),
            ..FillSecretRequest::default()
        })
        .await
        .unwrap_err();
    assert_eq!(err.code(), "STALE_OBSERVATION", "got: {err}");
}

#[test]
fn w5_p1_4_privacy_redact_text_matches_canonical_ilux_redactor_and_preserves_order_ref() {
    let vectors = [
        ("api_key=TOPSECRET9999", "TOPSECRET9999"),
        (
            "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.SECRET99.sig",
            "SECRET99",
        ),
        ("https://admin:DbPass99@127.0.0.1/api", "DbPass99"),
        ("Cookie: session_id=SESS9999", "SESS9999"),
        ("api_key\u{ff1d}FWEQ9999", "FWEQ9999"),
        ("t\u{0585}ken=ARM9999", "ARM9999"),
        (
            "\u{0660}\u{0661}\u{0660}-\u{0661}\u{0662}\u{0663}\u{0664}-\u{0665}\u{0666}\u{0667}\u{0668}",
            "\u{0665}\u{0666}\u{0667}\u{0668}",
        ),
        ("db_password=DBPASS9999", "DBPASS9999"),
    ];
    for (raw, secret) in vectors {
        let (out, changed) = redact_text(raw, false, RedactionMode::Irreversible, None);
        assert!(changed, "expected redaction for {raw:?}");
        assert!(
            !out.contains(secret),
            "privacy::redact_text leaked {secret:?} in {raw:?} -> {out:?}"
        );
        let (twice, _) = redact_text(&out, false, RedactionMode::Irreversible, None);
        assert_eq!(twice, out, "privacy::redact_text not idempotent on {raw:?}");
    }

    // Order reference with negative card cue + waybill + benign Basic phrase preserved
    let (ord_out, ord_changed) = redact_text(
        "주문번호 4532015112830366 배송 조회",
        false,
        RedactionMode::Irreversible,
        None,
    );
    assert!(!ord_changed, "order ref must not be redacted: {ord_out}");
    assert_eq!(ord_out, "주문번호 4532015112830366 배송 조회");

    let (wb_out, wb_changed) =
        redact_text("60249-9434-7809", false, RedactionMode::Irreversible, None);
    assert!(!wb_changed, "waybill must not be redacted: {wb_out}");
    assert_eq!(wb_out, "60249-9434-7809");

    let (basic_out, basic_changed) = redact_text(
        "Basic auth failed",
        false,
        RedactionMode::Irreversible,
        None,
    );
    assert!(
        !basic_changed,
        "benign phrase must not be redacted: {basic_out}"
    );
    assert_eq!(basic_out, "Basic auth failed");
}

#[tokio::test]
async fn w5_p1_5_logcat_start_enforces_control_and_pause_gates() {
    let ro_tmp = TempDir::new().unwrap();
    let ro = AndroidClient::mock(false, false, false, None, Some(ro_tmp.path()));
    let ro_err = ro
        .logcat("start", None, &LogcatFilter::default(), None, true)
        .await
        .unwrap_err();
    assert_eq!(ro_err.code(), "CONTROL_DISABLED", "got: {ro_err}");

    let ctl_tmp = TempDir::new().unwrap();
    let ctl = AndroidClient::mock(true, false, false, None, Some(ctl_tmp.path()));
    let _ = ctl.pause(Some("w5 test pause".to_string()));
    let paused_err = ctl
        .logcat("start", None, &LogcatFilter::default(), None, true)
        .await
        .unwrap_err();
    assert_eq!(paused_err.code(), "PAUSED_BY_HUMAN", "got: {paused_err}");
}

#[test]
fn w5_r5_29_ilux_lease_json_is_in_control_plane_denylist() {
    let tmp = TempDir::new().unwrap();
    for bad in ["ilux_lease.json", "sub/ilux_lease.json", "ILUX_LEASE.JSON"] {
        let err = validate_mcp_output_path(bad, tmp.path(), "").unwrap_err();
        assert_eq!(err.code(), "UNSAFE_OUTPUT_PATH", "path={bad} err={err}");
    }
}
