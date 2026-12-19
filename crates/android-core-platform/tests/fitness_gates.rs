use android_core_platform::{
    evaluate_screen_safety, ActionSeq, AuditError, BoundedAuditRing, MonotonicMs, Redacted,
    Redactor, ScreenSafetyVerdict, REDACTION_MARKER,
};
use std::fs;
use std::path::Path;

const BENIGN_PKG: &str = "com.example.notes";
const BENIGN_ACTIVITY: &str = "com.example.notes.MainActivity";

macro_rules! halt_text_case {
    ($name:ident, $text:expr) => {
        #[test]
        fn $name() {
            let texts = [$text];
            let verdict = evaluate_screen_safety(BENIGN_PKG, BENIGN_ACTIVITY, &texts);
            assert!(
                matches!(verdict, ScreenSafetyVerdict::HaltHumanRequired(_)),
                "expected halt for {:?}, got {:?}",
                $text,
                verdict
            );
        }
    };
}

macro_rules! halt_pkg_case {
    ($name:ident, $pkg:expr) => {
        #[test]
        fn $name() {
            let texts = ["홈"];
            let verdict = evaluate_screen_safety($pkg, "com.example.MainActivity", &texts);
            assert!(
                matches!(verdict, ScreenSafetyVerdict::HaltHumanRequired(_)),
                "expected halt for package {:?}, got {:?}",
                $pkg,
                verdict
            );
        }
    };
}

macro_rules! halt_activity_case {
    ($name:ident, $activity:expr) => {
        #[test]
        fn $name() {
            let texts = ["홈"];
            let verdict = evaluate_screen_safety(BENIGN_PKG, $activity, &texts);
            assert!(
                matches!(verdict, ScreenSafetyVerdict::HaltHumanRequired(_)),
                "expected halt for activity {:?}, got {:?}",
                $activity,
                verdict
            );
        }
    };
}

macro_rules! allow_case {
    ($name:ident, $pkg:expr, $activity:expr, [$($text:expr),* $(,)?]) => {
        #[test]
        fn $name() {
            let texts = [$($text),*];
            let verdict = evaluate_screen_safety($pkg, $activity, &texts);
            assert_eq!(verdict, ScreenSafetyVerdict::Allow, "expected allow for {:?}", texts);
        }
    };
}

macro_rules! redact_exact {
    ($name:ident, $input:expr, $expected:expr) => {
        #[test]
        fn $name() {
            let redactor = Redactor::new();
            assert_eq!(redactor.redact($input), $expected);
        }
    };
}

macro_rules! redact_unchanged {
    ($name:ident, $input:expr) => {
        #[test]
        fn $name() {
            let redactor = Redactor::new();
            assert_eq!(redactor.redact($input), $input);
        }
    };
}

// ---------------------------------------------------------------------------
// Policy: package, activity, keyword halts
// ---------------------------------------------------------------------------

halt_pkg_case!(pkg_kakaobank_app, "com.kakaobank.app");
halt_pkg_case!(pkg_kakaobank_root, "com.kakaobank");
halt_pkg_case!(pkg_kakaobank_channel, "com.kakaobank.channel");
halt_pkg_case!(pkg_shinhan_sol, "com.shinhan.sol");
halt_pkg_case!(pkg_shinhan_root, "com.shinhan");
halt_pkg_case!(pkg_shinhanbank, "com.shinhanbank.mobile");
halt_pkg_case!(pkg_kbcard_mobile, "com.kbcard.mobile");
halt_pkg_case!(pkg_kbcard_root, "com.kbcard");
halt_pkg_case!(pkg_samsung_spay, "com.samsung.android.spay");
halt_pkg_case!(pkg_samsung_spay_ui, "com.samsung.android.spay.ui");
halt_pkg_case!(pkg_kakaopay_money, "com.kakaopay.money");
halt_pkg_case!(pkg_toss, "com.toss");
halt_pkg_case!(pkg_toss_viva, "viva.republica.toss");
halt_pkg_case!(pkg_samsungpass, "com.samsung.android.samsungpass");
halt_pkg_case!(pkg_bankapp, "com.example.bankapp");
halt_pkg_case!(pkg_payapp, "com.example.payapp");
halt_pkg_case!(pkg_passapp, "com.example.passapp");
halt_pkg_case!(pkg_wallet, "com.example.wallet");
halt_pkg_case!(pkg_finance, "com.example.finance.core");
halt_pkg_case!(
    pkg_kakaobank_fullwidth,
    "ｃｏｍ．ｋａｋａｏｂａｎｋ．ａｐｐ"
);
halt_pkg_case!(pkg_kakaobank_zwsp, "com.kakao\u{200B}bank.app");
halt_pkg_case!(pkg_shinhan_cyrillic, "com.shinhаn.sol");

halt_activity_case!(activity_payment, "com.example.app.PaymentActivity");
halt_activity_case!(activity_transfer, "com.example.app.TransferActivity");
halt_activity_case!(activity_otp, "com.example.app.OtpActivity");
halt_activity_case!(activity_pin, "com.example.app.PinActivity");
halt_activity_case!(activity_password, "com.example.app.PasswordActivity");
halt_activity_case!(activity_biometric, "com.example.app.BiometricActivity");
halt_activity_case!(
    activity_verification,
    "com.example.app.VerificationActivity"
);
halt_activity_case!(activity_checkout, "com.example.app.CheckoutActivity");
halt_activity_case!(activity_purchase, "com.example.app.PurchaseActivity");
halt_activity_case!(activity_login, "com.example.app.LoginActivity");
halt_activity_case!(activity_korean, "com.example.app.결제Activity");

halt_text_case!(text_korean_payment, "결제");
halt_text_case!(text_korean_transfer, "송금");
halt_text_case!(text_korean_password, "비밀번호");
halt_text_case!(text_korean_auth_number, "인증번호");
halt_text_case!(text_korean_security_card, "보안카드");
halt_text_case!(text_korean_simple_password, "간편비밀번호");
halt_text_case!(text_korean_biometric, "생체인증");
halt_text_case!(text_korean_account_transfer, "이체");
halt_text_case!(text_korean_fingerprint, "지문");
halt_text_case!(text_korean_iris, "홍채");
halt_text_case!(text_korean_face, "얼굴인식");
halt_text_case!(text_korean_security_code, "보안코드");
halt_text_case!(text_korean_auth_generic, "본인인증");
halt_text_case!(text_korean_payment_sentence, "결제를 진행하시겠습니까?");
halt_text_case!(text_pin_plain, "PIN");
halt_text_case!(text_otp_plain, "OTP");
halt_text_case!(text_password_english, "Password");
halt_text_case!(text_passcode, "passcode");
halt_text_case!(text_payment_english, "Payment");
halt_text_case!(text_transfer_english, "Transfer");
halt_text_case!(text_verification_english, "Verification code");
halt_text_case!(text_biometric_english, "Biometric");
halt_text_case!(text_fingerprint_english, "Fingerprint");
halt_text_case!(text_pay_english, "Pay now");
halt_text_case!(text_kakaopay_english, "Open kakaopay");
halt_text_case!(text_fullwidth_pin, "ＰＩＮ");
halt_text_case!(text_fullwidth_otp, "ＯＴＰ");
halt_text_case!(text_fullwidth_payment, "ｐａｙｍｅｎｔ");
halt_text_case!(text_fullwidth_biotmetric, "Ｂｉｏｍｅｔｒｉｃ");
halt_text_case!(text_cyrillic_p, "рin");
halt_text_case!(text_cyrillic_i, "pіn");
halt_text_case!(text_cyrillic_a, "pаssword");
halt_text_case!(text_cyrillic_e, "paymеnt");
halt_text_case!(text_greek_alpha, "pαyment");
halt_text_case!(text_greek_omicron, "οtp");
halt_text_case!(text_greek_rho, "ρin");
halt_text_case!(text_greek_epsilon, "paymεnt");
halt_text_case!(text_zwsp_korean, "결\u{200B}제");
halt_text_case!(text_zwj_korean, "비\u{200D}밀번호");
halt_text_case!(text_zwnj_pin, "P\u{200C}I\u{200C}N");
halt_text_case!(text_zwsp_pin, "P\u{200B}I\u{200B}N");
halt_text_case!(text_soft_hyphen_otp, "OT\u{00AD}P");
halt_text_case!(text_bom_pin, "\u{FEFF}PIN");
halt_text_case!(text_bidi_payment, "pay\u{202E}ment");
halt_text_case!(text_variation_selector_pin, "PI\u{FE0F}N");
halt_text_case!(text_leet_pin, "P1N");
halt_text_case!(text_leet_otp, "0TP");
halt_text_case!(text_leet_password, "P4SSW0RD");
halt_text_case!(text_spaced_pin, "P I N");
halt_text_case!(text_dotted_pin, "P.I.N");
halt_text_case!(text_hyphen_pin, "P-I-N");
halt_text_case!(text_spaced_payment, "p a y m e n t");
halt_text_case!(text_fullwidth_leet_pin, "Ｐ１Ｎ");
halt_text_case!(text_zwsp_korean_auth, "인증\u{200B}번호");
halt_text_case!(text_mixed_cyrillic_zwsp_pin, "P\u{200B}І\u{200B}N");

allow_case!(
    allow_benign_notes,
    BENIGN_PKG,
    BENIGN_ACTIVITY,
    ["메모", "Hello world"]
);
allow_case!(
    allow_android_settings,
    "com.android.settings",
    "com.android.settings.Settings",
    ["Wi-Fi", "Bluetooth"]
);
allow_case!(
    allow_shopping_cart,
    "com.example.shopping",
    "com.example.shopping.CartActivity",
    ["장바구니", "총 2개"]
);
allow_case!(
    allow_shipping_info,
    "com.example.parcel",
    "com.example.parcel.ParcelActivity",
    ["shipping info", "배송 조회"]
);
allow_case!(
    allow_shipping_activity,
    "com.example.parcel",
    "com.example.parcel.ShippingActivity",
    ["배송"]
);
allow_case!(
    allow_pinball_game,
    "com.example.pinball",
    "com.example.pinball.GameActivity",
    ["pinball score 100"]
);
allow_case!(
    allow_display_activity,
    "com.example.gallery",
    "com.example.gallery.DisplayActivity",
    ["사진"]
);
allow_case!(
    allow_compass_app,
    "com.example.compass",
    "com.example.compass.CompassActivity",
    ["방위 180"]
);
allow_case!(
    allow_nhn_search_benign,
    "com.nhn.android.search",
    "com.nhn.android.search.SearchActivity",
    ["날씨", "뉴스"]
);
allow_case!(
    allow_korean_settings,
    "com.example.settings",
    "com.example.settings.SettingsActivity",
    ["설정", "홈 화면"]
);

// ---------------------------------------------------------------------------
// Policy: Naver/PASS payment screen halts
// ---------------------------------------------------------------------------

#[test]
fn nhn_search_payment_text_halts() {
    let texts = ["결제"];
    assert!(evaluate_screen_safety("com.nhn.android.search", "SearchActivity", &texts).is_halted());
}

#[test]
fn nhn_search_payment_activity_halts() {
    let texts = ["날씨"];
    assert!(
        evaluate_screen_safety("com.nhn.android.search", "PaymentActivity", &texts).is_halted()
    );
}

#[test]
fn nhn_search_pay_activity_halts() {
    let texts = ["검색"];
    assert!(evaluate_screen_safety("com.nhn.android.search", "PayActivity", &texts).is_halted());
}

#[test]
fn verdict_helpers_match_variants() {
    let allow = evaluate_screen_safety(BENIGN_PKG, BENIGN_ACTIVITY, &["메모"]);
    assert!(allow.is_allowed());
    assert!(!allow.is_halted());
    let halt = evaluate_screen_safety(BENIGN_PKG, BENIGN_ACTIVITY, &["결제"]);
    assert!(halt.is_halted());
    assert!(!halt.is_allowed());
}

#[test]
fn reason_display_is_descriptive() {
    let verdict = evaluate_screen_safety(BENIGN_PKG, BENIGN_ACTIVITY, &["결제"]);
    match verdict {
        ScreenSafetyVerdict::HaltHumanRequired(reason) => {
            let rendered = format!("{reason}");
            assert!(rendered.contains("결제"));
        }
        ScreenSafetyVerdict::Allow => panic!("must halt"),
    }
}

// ---------------------------------------------------------------------------
// Redaction: RRN with 11 separators
// ---------------------------------------------------------------------------

redact_exact!(rrn_hyphen, "주민번호 900101-1234567", "주민번호 [REDACTED]");
redact_exact!(rrn_en_dash, "900101–1234567", "[REDACTED]");
redact_exact!(rrn_em_dash, "900101—1234567", "[REDACTED]");
redact_exact!(rrn_tilde, "900101~1234567", "[REDACTED]");
redact_exact!(rrn_wave_dash, "900101〜1234567", "[REDACTED]");
redact_exact!(rrn_fullwidth_tilde, "900101～1234567", "[REDACTED]");
redact_exact!(rrn_math_tilde, "900101∼1234567", "[REDACTED]");
redact_exact!(rrn_small_tilde, "900101˜1234567", "[REDACTED]");
redact_exact!(rrn_dot, "900101.1234567", "[REDACTED]");
redact_exact!(rrn_space, "900101 1234567", "[REDACTED]");
redact_exact!(rrn_nbsp, "900101\u{00A0}1234567", "[REDACTED]");
redact_exact!(
    rrn_in_sentence,
    "내 주민등록번호는 900101-1234567 입니다",
    "내 주민등록번호는 [REDACTED] 입니다"
);
redact_exact!(
    rrn_two_values,
    "900101-1234567 / 900101–1234567",
    "[REDACTED] / [REDACTED]"
);
redact_unchanged!(rrn_long_digits_unchanged, "123456789012345678901");

// ---------------------------------------------------------------------------
// Redaction: card, phone
// ---------------------------------------------------------------------------

redact_exact!(card_dashed, "카드 4111-1111-1111-1111", "카드 [REDACTED]");
redact_exact!(card_spaced, "4111 1111 1111 1111", "[REDACTED]");
redact_exact!(card_amex, "3782-822463-10005", "[REDACTED]");
redact_exact!(card_contiguous_16, "4111111111111111", "[REDACTED]");
redact_exact!(card_contiguous_13, "1234567890123", "[REDACTED]");

redact_exact!(phone_mobile_dash, "전화 010-1234-5678", "전화 [REDACTED]");
redact_exact!(phone_mobile_space, "010 1234 5678", "[REDACTED]");
redact_exact!(phone_mobile_contiguous, "01012345678", "[REDACTED]");
redact_exact!(phone_plus82_space, "+82 10-1234-5678", "[REDACTED]");
redact_exact!(phone_plus82_dash, "+82-10-1234-5678", "[REDACTED]");
redact_exact!(phone_seoul, "02-1234-5678", "[REDACTED]");
redact_exact!(phone_area, "031-123-4567", "[REDACTED]");

// ---------------------------------------------------------------------------
// Redaction: context-based OTP
// ---------------------------------------------------------------------------

redact_exact!(otp_otp_label, "OTP: 123456", "OTP: [REDACTED]");
redact_exact!(otp_otp_space, "OTP 1234", "OTP [REDACTED]");
redact_exact!(otp_korean_auth, "인증번호 482913", "인증번호 [REDACTED]");
redact_exact!(
    otp_korean_auth_colon,
    "인증번호: 1234",
    "인증번호: [REDACTED]"
);
redact_exact!(otp_korean_code, "인증코드 567890", "인증코드 [REDACTED]");
redact_exact!(
    otp_verification_phrase,
    "verification code is 123456",
    "verification code is [REDACTED]"
);
redact_exact!(otp_passcode, "passcode 987654", "passcode [REDACTED]");
redact_exact!(otp_2fa, "2FA code: 12345678", "2FA code: [REDACTED]");
redact_exact!(otp_security_code, "보안코드 1234", "보안코드 [REDACTED]");
redact_exact!(otp_pin_context, "pin: 1234", "pin: [REDACTED]");
redact_exact!(otp_fullwidth_context, "ＯＴＰ 123456", "ＯＴＰ [REDACTED]");
redact_exact!(
    otp_zwsp_context,
    "OT\u{200B}P 123456",
    "OT\u{200B}P [REDACTED]"
);
redact_unchanged!(otp_no_context_order, "주문번호 123456");
redact_unchanged!(otp_no_context_year, "연도 2024");
redact_unchanged!(otp_nine_digits_unchanged, "OTP 123456789");

// ---------------------------------------------------------------------------
// Redaction: headers and assignment keys
// ---------------------------------------------------------------------------

redact_exact!(
    header_authorization,
    "Authorization: Bearer tok",
    "Authorization: [REDACTED]"
);
redact_exact!(
    header_authorization_lower,
    "authorization: Basic dXNlcjpwYXNz",
    "authorization: [REDACTED]"
);
redact_exact!(
    header_cookie,
    "Cookie: session=abc; theme=dark",
    "Cookie: [REDACTED]"
);
redact_exact!(
    header_set_cookie,
    "Set-Cookie: sid=xyz; HttpOnly",
    "Set-Cookie: [REDACTED]"
);
redact_exact!(
    header_x_api_key_colon,
    "X-Api-Key: secret123",
    "X-Api-Key: [REDACTED]"
);
redact_exact!(
    header_x_api_key_eq,
    "X-Api-Key=secret123",
    "X-Api-Key=[REDACTED]"
);
redact_exact!(
    assignment_api_key_544,
    "api_key=60249-9434-7809",
    "api_key=[REDACTED]"
);
redact_exact!(
    assignment_api_key_semicolon,
    "api_key=60249-9434-7809; next=1",
    "api_key=[REDACTED]; next=1"
);
redact_exact!(
    header_cookie_preserves_544,
    "Cookie: a=1; b=2 60249-9434-7809",
    "Cookie: [REDACTED] 60249-9434-7809"
);
redact_exact!(
    header_auth_preserves_544,
    "Authorization: Bearer tok 60249-9434-7809",
    "Authorization: [REDACTED] 60249-9434-7809"
);
redact_exact!(
    header_set_cookie_preserves_544,
    "Set-Cookie: s=1 60249-9434-7809",
    "Set-Cookie: [REDACTED] 60249-9434-7809"
);
redact_exact!(
    header_x_api_key_preserves_544,
    "X-Api-Key: k 60249-9434-7809",
    "X-Api-Key: [REDACTED] 60249-9434-7809"
);
redact_exact!(
    header_crlf,
    "Authorization: Bearer tok\r\nNext: ok",
    "Authorization: [REDACTED]\r\nNext: ok"
);
redact_exact!(
    headers_multiline_544,
    "Cookie: a=1; b=2 60249-9434-7809\nAuthorization: Bearer tok 60249-9434-7809",
    "Cookie: [REDACTED] 60249-9434-7809\nAuthorization: [REDACTED] 60249-9434-7809"
);
redact_exact!(
    header_leading_space,
    "  Authorization: Bearer tok",
    "  Authorization: [REDACTED]"
);
redact_exact!(
    header_proxy_authorization,
    "Proxy-Authorization: Basic abc",
    "Proxy-Authorization: [REDACTED]"
);
redact_exact!(
    header_cookie_rrn_value,
    "Cookie: a=900101-1234567",
    "Cookie: [REDACTED]"
);

// ---------------------------------------------------------------------------
// Redaction: JSON, URL userinfo, mixed
// ---------------------------------------------------------------------------

redact_exact!(
    json_password,
    r#"{"password":"hunter2"}"#,
    r#"{"password":"[REDACTED]"}"#
);
redact_exact!(
    json_token_spaced,
    r#"{"token": "tok123"}"#,
    r#"{"token": "[REDACTED]"}"#
);
redact_exact!(
    json_api_key,
    r#"{"api_key":"abc"}"#,
    r#"{"api_key":"[REDACTED]"}"#
);
redact_exact!(
    json_escaped_quote,
    r#"{"password" : "a\"b"}"#,
    r#"{"password" : "[REDACTED]"}"#
);
redact_exact!(
    json_primitive_value,
    r#"{"api_key": 12345678}"#,
    r#"{"api_key": [REDACTED]}"#
);
redact_exact!(
    json_preserves_544_note,
    r#"{"secret":"s","note":"60249-9434-7809"}"#,
    r#"{"secret":"[REDACTED]","note":"60249-9434-7809"}"#
);
redact_exact!(
    json_uppercase_key,
    r#"{"PASSWORD":"uppercase"}"#,
    r#"{"PASSWORD":"[REDACTED]"}"#
);
redact_exact!(
    json_mixed_keys,
    r#"{"token":"tok","user":"bob"}"#,
    r#"{"token":"[REDACTED]","user":"bob"}"#
);

redact_exact!(
    url_postgres,
    "postgresql://u:hunter2@localhost/db",
    "postgresql://[REDACTED]@localhost/db"
);
redact_exact!(
    url_https,
    "https://alice:pw@example.com/path?x=1",
    "https://[REDACTED]@example.com/path?x=1"
);
redact_exact!(
    url_redis_password_only,
    "redis://:secret@cache:6379/0",
    "redis://[REDACTED]@cache:6379/0"
);
redact_unchanged!(url_without_userinfo, "https://example.com/path");
redact_unchanged!(
    url_preserves_544_path,
    "https://example.com/60249-9434-7809"
);
redact_exact!(
    url_two,
    "a://u:p@h/x b://v:q@h/y",
    "a://[REDACTED]@h/x b://[REDACTED]@h/y"
);

redact_exact!(
    mixed_544_and_rrn,
    "60249-9434-7809 900101-1234567",
    "60249-9434-7809 [REDACTED]"
);
redact_exact!(
    mixed_rrn_and_card,
    "주민번호 900101-1234567 카드 4111-1111-1111-1111",
    "주민번호 [REDACTED] 카드 [REDACTED]"
);

#[test]
fn mixed_document_never_leaks_secrets() {
    let input = "Authorization: Bearer tok 60249-9434-7809\npostgresql://u:hunter2@localhost/db\n{\"password\":\"p@ss\"}\n주민번호 900101-1234567";
    let out = Redactor::new().redact(input);
    assert!(out.contains("60249-9434-7809"));
    assert!(!out.contains("tok"));
    assert!(!out.contains("hunter2"));
    assert!(!out.contains("p@ss"));
    assert!(!out.contains("900101-1234567"));
    assert!(out.contains(REDACTION_MARKER));
}

#[test]
fn redaction_is_idempotent() {
    let redactor = Redactor::new();
    let inputs = [
        "Cookie: a=1; b=2 60249-9434-7809",
        "Authorization: Bearer tok 60249-9434-7809",
        "주민번호 900101-1234567",
        "postgresql://u:hunter2@localhost/db",
        "{\"password\":\"hunter2\"}",
        "OTP: 123456",
    ];
    for input in inputs {
        let once = redactor.redact(input);
        let twice = redactor.redact(&once);
        assert_eq!(once, twice, "not idempotent for {input:?}");
    }
}

#[test]
fn redacted_wrapper_exposes_only_redacted_text() {
    let wrapped: Redacted<String> = Redactor::new().redact_value("900101-1234567");
    assert_eq!(wrapped.as_str(), "[REDACTED]");
    assert_eq!(wrapped.as_inner(), "[REDACTED]");
    assert_eq!(format!("{wrapped}"), "[REDACTED]");
    assert_eq!(format!("{wrapped:?}"), "Redacted(\"[REDACTED]\")");
    assert_eq!(&*wrapped, "[REDACTED]");
    let owned = wrapped.into_inner();
    assert_eq!(owned, "[REDACTED]");
}

// ---------------------------------------------------------------------------
// Audit ring invariants
// ---------------------------------------------------------------------------

#[test]
fn action_seq_order_and_display() {
    assert_eq!(ActionSeq::new(7).get(), 7);
    assert_eq!(ActionSeq::new(7).value(), 7);
    assert_eq!(format!("{}", ActionSeq(9)), "9");
    assert_eq!(ActionSeq::new(4).next(), Ok(ActionSeq(5)));
    assert!(ActionSeq::new(4) < ActionSeq::new(5));
}

#[test]
fn action_seq_overflow_rejected() {
    assert_eq!(
        ActionSeq::new(u64::MAX).next(),
        Err(AuditError::SequenceOverflow)
    );
}

#[test]
fn action_seq_ensure_after_rejects_equal_and_lower() {
    let prev = Some(ActionSeq(10));
    assert_eq!(
        ActionSeq::ensure_after(prev, ActionSeq(11)),
        Ok(ActionSeq(11))
    );
    assert_eq!(
        ActionSeq::ensure_after(prev, ActionSeq(10)),
        Err(AuditError::NonMonotonicSequence {
            previous: 10,
            proposed: 10
        })
    );
    assert_eq!(
        ActionSeq::ensure_after(prev, ActionSeq(4)),
        Err(AuditError::NonMonotonicSequence {
            previous: 10,
            proposed: 4
        })
    );
    assert_eq!(
        ActionSeq::ensure_after(None, ActionSeq(0)),
        Ok(ActionSeq(0))
    );
}

#[test]
fn monotonic_ms_ensure_after_allows_equal_and_rejects_backwards() {
    let prev = Some(MonotonicMs(100));
    assert_eq!(MonotonicMs::new(100).get(), 100);
    assert_eq!(format!("{}", MonotonicMs(123)), "123");
    assert_eq!(
        MonotonicMs::ensure_after(prev, MonotonicMs(100)),
        Ok(MonotonicMs(100))
    );
    assert_eq!(
        MonotonicMs::ensure_after(prev, MonotonicMs(101)),
        Ok(MonotonicMs(101))
    );
    assert_eq!(
        MonotonicMs::ensure_after(prev, MonotonicMs(99)),
        Err(AuditError::NonMonotonicTimestamp {
            previous: 100,
            proposed: 99
        })
    );
    assert_eq!(
        MonotonicMs::ensure_after(None, MonotonicMs(0)),
        Ok(MonotonicMs(0))
    );
}

#[test]
fn audit_error_display_is_descriptive() {
    let seq = AuditError::NonMonotonicSequence {
        previous: 2,
        proposed: 1,
    };
    assert!(format!("{seq}").contains("non-monotonic sequence"));
    let ts = AuditError::NonMonotonicTimestamp {
        previous: 5,
        proposed: 4,
    };
    assert!(format!("{ts}").contains("non-monotonic timestamp"));
    assert!(format!("{}", AuditError::SequenceOverflow).contains("overflow"));
}

#[test]
fn ring_redacts_before_storing() {
    let mut ring = BoundedAuditRing::new(4);
    ring.push(
        ActionSeq(1),
        MonotonicMs(10),
        "Authorization: Bearer secret-tok",
    )
    .unwrap();
    let stored = ring.entries()[0].message();
    assert_eq!(stored, "Authorization: [REDACTED]");
    assert!(!stored.contains("secret-tok"));
}

#[test]
fn ring_redacts_all_pii_classes() {
    let mut ring = BoundedAuditRing::new(8);
    ring.push(
        ActionSeq(1),
        MonotonicMs(1),
        "RRN 900101-1234567 card 4111-1111-1111-1111 phone 010-1234-5678",
    )
    .unwrap();
    ring.push(
        ActionSeq(2),
        MonotonicMs(2),
        "postgresql://u:hunter2@localhost/db OTP: 123456",
    )
    .unwrap();
    let all: String = ring
        .iter()
        .map(|e| e.message().to_string())
        .collect::<Vec<_>>()
        .join("\n");
    assert!(!all.contains("900101-1234567"));
    assert!(!all.contains("4111-1111-1111-1111"));
    assert!(!all.contains("010-1234-5678"));
    assert!(!all.contains("hunter2"));
    assert!(!all.contains("123456"));
}

#[test]
fn ring_fifo_overwrite_keeps_newest() {
    let mut ring = BoundedAuditRing::new(2);
    ring.push(ActionSeq(1), MonotonicMs(1), "one").unwrap();
    ring.push(ActionSeq(2), MonotonicMs(2), "two").unwrap();
    ring.push(ActionSeq(3), MonotonicMs(3), "three").unwrap();
    assert_eq!(ring.len(), 2);
    assert_eq!(ring.capacity(), 2);
    let seqs: Vec<u64> = ring.iter().map(|e| e.seq.get()).collect();
    assert_eq!(seqs, vec![2, 3]);
    let messages: Vec<&str> = ring.iter().map(|e| e.message()).collect();
    assert_eq!(messages, vec!["two", "three"]);
}

#[test]
fn ring_rejects_equal_sequence_without_mutation() {
    let mut ring = BoundedAuditRing::new(3);
    ring.push(ActionSeq(5), MonotonicMs(10), "first").unwrap();
    let err = ring.push(ActionSeq(5), MonotonicMs(11), "dup").unwrap_err();
    assert_eq!(
        err,
        AuditError::NonMonotonicSequence {
            previous: 5,
            proposed: 5
        }
    );
    assert_eq!(ring.len(), 1);
    assert_eq!(ring.entries()[0].message(), "first");
    assert_eq!(ring.last_seq(), Some(ActionSeq(5)));
    assert_eq!(ring.last_timestamp(), Some(MonotonicMs(10)));
}

#[test]
fn ring_rejects_lower_sequence_without_mutation() {
    let mut ring = BoundedAuditRing::new(3);
    ring.push(ActionSeq(5), MonotonicMs(10), "first").unwrap();
    let err = ring
        .push(ActionSeq(4), MonotonicMs(12), "older")
        .unwrap_err();
    assert_eq!(
        err,
        AuditError::NonMonotonicSequence {
            previous: 5,
            proposed: 4
        }
    );
    assert_eq!(ring.len(), 1);
    assert_eq!(ring.last_seq(), Some(ActionSeq(5)));
}

#[test]
fn ring_rejects_backwards_timestamp_without_mutation() {
    let mut ring = BoundedAuditRing::new(3);
    ring.push(ActionSeq(1), MonotonicMs(100), "first").unwrap();
    let err = ring
        .push(ActionSeq(2), MonotonicMs(99), "back")
        .unwrap_err();
    assert_eq!(
        err,
        AuditError::NonMonotonicTimestamp {
            previous: 100,
            proposed: 99
        }
    );
    assert_eq!(ring.len(), 1);
    assert_eq!(ring.entries()[0].message(), "first");
    assert_eq!(ring.last_seq(), Some(ActionSeq(1)));
    assert_eq!(ring.last_timestamp(), Some(MonotonicMs(100)));
}

#[test]
fn ring_accepts_equal_timestamp_with_higher_sequence() {
    let mut ring = BoundedAuditRing::new(3);
    ring.push(ActionSeq(1), MonotonicMs(100), "a").unwrap();
    ring.push(ActionSeq(2), MonotonicMs(100), "b").unwrap();
    assert_eq!(ring.len(), 2);
    assert_eq!(ring.last_timestamp(), Some(MonotonicMs(100)));
}

#[test]
fn ring_rejected_push_does_not_evict() {
    let mut ring = BoundedAuditRing::new(1);
    ring.push(ActionSeq(1), MonotonicMs(10), "keep").unwrap();
    assert!(ring.push(ActionSeq(2), MonotonicMs(9), "drop").is_err());
    assert_eq!(ring.len(), 1);
    assert_eq!(ring.entries()[0].seq, ActionSeq(1));
    assert_eq!(ring.entries()[0].message(), "keep");
}

#[test]
fn ring_capacity_zero_clamps_to_one() {
    let mut ring = BoundedAuditRing::new(0);
    assert_eq!(ring.capacity(), 1);
    assert!(ring.is_empty());
    ring.push(ActionSeq(1), MonotonicMs(1), "one").unwrap();
    ring.push(ActionSeq(2), MonotonicMs(2), "two").unwrap();
    assert_eq!(ring.len(), 1);
    assert_eq!(ring.entries()[0].message(), "two");
}

#[test]
fn ring_bounded_under_long_run() {
    let mut ring = BoundedAuditRing::new(8);
    for i in 1..=10_000u64 {
        ring.push(ActionSeq(i), MonotonicMs(i), &format!("entry {i}"))
            .unwrap();
        assert!(ring.len() <= 8);
    }
    assert_eq!(ring.len(), 8);
    let seqs: Vec<u64> = ring.iter().map(|e| e.seq.get()).collect();
    assert_eq!(seqs, (9993..=10_000).collect::<Vec<u64>>());
}

#[test]
fn ring_entries_accessors_consistent() {
    let mut ring = BoundedAuditRing::new(2);
    ring.push(ActionSeq(10), MonotonicMs(50), "first").unwrap();
    ring.push(ActionSeq(20), MonotonicMs(60), "second").unwrap();
    assert_eq!(ring.entries().len(), 2);
    assert_eq!(ring.entries()[0].seq, ActionSeq(10));
    assert_eq!(ring.entries()[0].timestamp, MonotonicMs(50));
    assert_eq!(ring.entries()[1].message(), "second");
    assert_eq!(ring.last_seq(), Some(ActionSeq(20)));
    assert_eq!(ring.last_timestamp(), Some(MonotonicMs(60)));
}

// ---------------------------------------------------------------------------
// Static fitness gates
// ---------------------------------------------------------------------------

fn manifest_dir() -> &'static Path {
    Path::new(env!("CARGO_MANIFEST_DIR"))
}

fn source_files() -> Vec<(String, String)> {
    let mut files = Vec::new();
    let src = manifest_dir().join("src");
    for entry in fs::read_dir(&src).expect("read src dir") {
        let entry = entry.expect("read src entry");
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) == Some("rs") {
            let content = fs::read_to_string(&path).expect("read source");
            files.push((path.display().to_string(), content));
        }
    }
    assert!(!files.is_empty());
    files
}

#[test]
fn static_no_unsafe_attribute_present() {
    let lib = fs::read_to_string(manifest_dir().join("src/lib.rs")).unwrap();
    assert!(lib.contains("#![forbid(unsafe_code)]"));
}

#[test]
fn static_no_unsafe_token_in_sources() {
    for (path, content) in source_files() {
        let scrubbed = content.replace("unsafe_code", "");
        assert!(
            !scrubbed.contains("unsafe"),
            "unexpected unsafe token in {path}"
        );
    }
}

#[test]
fn static_no_workspace_section_in_cargo_toml() {
    let cargo = fs::read_to_string(manifest_dir().join("Cargo.toml")).unwrap();
    assert!(!cargo.contains("[workspace]"));
}

#[test]
fn static_dependencies_section_is_empty() {
    let cargo = fs::read_to_string(manifest_dir().join("Cargo.toml")).unwrap();
    let mut in_deps = false;
    let mut entries = Vec::new();
    for line in cargo.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with('[') {
            in_deps = trimmed == "[dependencies]";
            continue;
        }
        if in_deps && !trimmed.is_empty() && !trimmed.starts_with('#') {
            entries.push(trimmed.to_string());
        }
    }
    assert!(entries.is_empty(), "unexpected dependencies: {entries:?}");
}

#[test]
fn static_only_package_and_empty_dependencies_sections() {
    let cargo = fs::read_to_string(manifest_dir().join("Cargo.toml")).unwrap();
    for line in cargo.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with('[') {
            assert!(
                trimmed == "[package]" || trimmed == "[dependencies]" || trimmed == "[lints]",
                "unexpected Cargo section: {trimmed}"
            );
        }
    }
    assert!(cargo.contains("rust-version = \"1.88\""));
}

#[test]
fn static_uses_only_std_and_local_paths() {
    for (path, content) in source_files() {
        for line in content.lines() {
            let trimmed = line.trim_start();
            if let Some(rest) = trimmed.strip_prefix("use ") {
                let root = rest.split([':', ';', ' ']).next().unwrap_or("");
                assert!(
                    matches!(root, "" | "std" | "crate" | "super" | "self"),
                    "external use in {path}: {trimmed}"
                );
            }
        }
    }
}

#[test]
fn static_adr_exists_and_covers_required_topics() {
    let adr = fs::read_to_string(
        manifest_dir().join("../../docs/architecture/ADR-001-android-core-platform.md"),
    )
    .expect("ADR must exist");
    for needle in [
        "fail-closed",
        "homoglyph",
        "5-4-4",
        "BoundedAuditRing",
        "MonotonicMs",
        "ActionSeq",
    ] {
        assert!(adr.contains(needle), "ADR missing {needle}");
    }
}
