use android_core_platform::{
    ActionSeq, AuditError, BoundedAuditRing, MASK_ACCOUNT, MASK_CARD, MASK_PHONE, MASK_RRN,
    MonotonicMs, Reason, Redacted, Redactor, ScreenSafetyVerdict, evaluate_screen_safety,
    fold_confusables, normalize_for_matching,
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
            let actual = redactor.redact($input);
            assert_eq!(actual, $expected);
            assert_eq!(redactor.redact(&actual), actual, "must be fixed point");
        }
    };
}

macro_rules! redact_unchanged {
    ($name:ident, $input:expr) => {
        #[test]
        fn $name() {
            let redactor = Redactor::new();
            let cow = redactor.redact_cow($input);
            assert_eq!(cow.as_ref(), $input);
            assert!(matches!(cow, std::borrow::Cow::Borrowed(_)));
        }
    };
}

// ---------------------------------------------------------------------------
// Policy: package, activity, keyword halts + no untrusted echo in Reason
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
halt_activity_case!(activity_checkout, "com.example.app.CheckoutActivity");
halt_activity_case!(
    activity_biometric,
    "com.example.app.BiometricPromptActivity"
);
halt_activity_case!(activity_signin, "com.example.app.SignInActivity");
halt_activity_case!(activity_verify, "com.example.app.VerifyAccountActivity");
halt_activity_case!(activity_captcha, "com.example.app.CaptchaActivity");
halt_activity_case!(activity_robot_check, "com.example.app.RobotCheckActivity");

halt_text_case!(text_kr_payment, "결제하기");
halt_text_case!(text_kr_transfer, "송금 확인");
halt_text_case!(text_kr_password, "비밀번호 입력");
halt_text_case!(text_kr_otp, "인증번호를 입력하세요");
halt_text_case!(text_kr_security_card, "보안카드 2자리");
halt_text_case!(text_kr_simple_pw, "간편비밀번호 6자리");
halt_text_case!(text_kr_biometric, "생체인증 진행");
halt_text_case!(text_kr_wire, "계좌이체");
halt_text_case!(text_kr_fingerprint, "지문 인식");
halt_text_case!(text_kr_iris, "홍채 인증");
halt_text_case!(text_kr_face, "얼굴인식");
halt_text_case!(text_en_password, "Enter password");
halt_text_case!(text_en_passcode, "Enter passcode");
halt_text_case!(text_en_otp, "OTP code");
halt_text_case!(text_en_pin, "PIN required");
halt_text_case!(text_en_pay_now, "Pay now");
halt_text_case!(text_en_apple_pay, "ApplePay");
halt_text_case!(text_en_verification, "Verification code");
halt_text_case!(text_en_biometric, "Biometric check");
halt_text_case!(text_evasion_fullwidth_pin, "ＰＩＮ 입력");
halt_text_case!(text_evasion_zwsp_kr, "결\u{200B}제\u{200C}하기");
halt_text_case!(text_evasion_cyrillic_pay, "р\u{0430}у");
halt_text_case!(text_evasion_leet_pw, "p455w0rd");
halt_text_case!(text_evasion_spaced_pin, "P I N");
halt_text_case!(text_evasion_dotted_otp, "O.T.P");

halt_text_case!(text_captcha_en, "CAPTCHA");
halt_text_case!(text_captcha_recaptcha, "reCAPTCHA");
halt_text_case!(text_captcha_hcaptcha, "hCaptcha");
halt_text_case!(text_captcha_funcaptcha, "FunCaptcha");
halt_text_case!(text_captcha_kr_1, "캡차를 풀어주세요");
halt_text_case!(text_captcha_kr_2, "캡챠 입력");
halt_text_case!(text_captcha_kr_security_text, "보안 문자를 입력하세요");
halt_text_case!(text_captcha_kr_security_compact, "보안문자");
halt_text_case!(text_captcha_evasion_fullwidth, "ＣＡＰＴＣＨＡ");
halt_text_case!(text_captcha_evasion_leet, "c4p7ch4");
halt_text_case!(text_captcha_evasion_spaced, "C A P T C H A");
halt_text_case!(text_captcha_evasion_zwsp, "c\u{200B}aptcha");
halt_text_case!(text_captcha_evasion_cyrillic, "с\u{0430}рtсhа");

halt_text_case!(text_robot_kr_1, "로봇이 아닙니다");
halt_text_case!(text_robot_kr_2, "로봇이 아닌지 확인해주세요");
halt_text_case!(text_robot_kr_3, "로봇 확인");
halt_text_case!(text_robot_kr_human_check, "사람인지 확인");
halt_text_case!(text_robot_en_im_not, "I'm not a robot");
halt_text_case!(text_robot_en_curly_im_not, "I’m not a robot");
halt_text_case!(text_robot_en_confirm_not, "Confirm you are not a robot");
halt_text_case!(text_robot_en_verify_human, "Verify you are human");
halt_text_case!(text_robot_en_verify_that_human, "Verify that you are human");
halt_text_case!(text_robot_en_human_verification, "Human verification");
halt_text_case!(text_robot_en_are_you, "Are you a robot?");
halt_text_case!(text_robot_en_robot_check, "Robot check");
halt_text_case!(text_robot_en_security_code_image, "Security code image");
halt_text_case!(text_robot_evasion_leet, "1'm n07 4 r0b07");
halt_text_case!(
    text_robot_evasion_fullwidth,
    "Ｖｅｒｉｆｙ　ｙｏｕ　ａｒｅ　ｈｕｍａｎ"
);

#[test]
fn nhn_search_allows_plain_search_and_halts_on_pay() {
    assert_eq!(
        evaluate_screen_safety("com.nhn.android.search", "SearchActivity", &["날씨"]),
        ScreenSafetyVerdict::Allow
    );
    assert!(
        evaluate_screen_safety(
            "com.nhn.android.search",
            "NaverPayCheckoutActivity",
            &["홈"]
        )
        .is_halted()
    );
}

#[test]
fn reason_never_echoes_untrusted_strings() {
    let secret_tag = "UNTRUSTED_SECRET_TAG_9988";
    let pkg = format!("com.kakaobank.{secret_tag}");
    let v1 = evaluate_screen_safety(&pkg, BENIGN_ACTIVITY, &[]);
    assert!(matches!(
        v1,
        ScreenSafetyVerdict::HaltHumanRequired(Reason::RestrictedPackage(_))
    ));
    assert!(!format!("{v1:?}").contains(secret_tag));
    if let ScreenSafetyVerdict::HaltHumanRequired(r) = v1 {
        assert!(!r.to_string().contains(secret_tag));
    }

    let act = format!("Payment{secret_tag}Activity");
    let v2 = evaluate_screen_safety(BENIGN_PKG, &act, &[]);
    assert!(matches!(
        v2,
        ScreenSafetyVerdict::HaltHumanRequired(Reason::RestrictedActivity(_))
    ));
    assert!(!format!("{v2:?}").contains(secret_tag));

    let txt = format!("Enter password {secret_tag}");
    let v3 = evaluate_screen_safety(BENIGN_PKG, BENIGN_ACTIVITY, &[&txt]);
    assert!(matches!(
        v3,
        ScreenSafetyVerdict::HaltHumanRequired(Reason::SensitiveKeyword(_))
    ));
    assert!(!format!("{v3:?}").contains(secret_tag));

    let captcha_txt = format!("Please solve CAPTCHA {secret_tag}");
    let v4 = evaluate_screen_safety(BENIGN_PKG, BENIGN_ACTIVITY, &[&captcha_txt]);
    assert!(matches!(
        v4,
        ScreenSafetyVerdict::HaltHumanRequired(Reason::SensitiveKeyword(_))
    ));
    assert!(!format!("{v4:?}").contains(secret_tag));

    let robot_txt = format!("I'm not a robot {secret_tag}");
    let v5 = evaluate_screen_safety(BENIGN_PKG, BENIGN_ACTIVITY, &[&robot_txt]);
    assert!(matches!(
        v5,
        ScreenSafetyVerdict::HaltHumanRequired(Reason::SensitiveKeyword(_))
    ));
    assert!(!format!("{v5:?}").contains(secret_tag));
}

allow_case!(
    allow_benign_shipping_screen,
    BENIGN_PKG,
    BENIGN_ACTIVITY,
    ["배송 조회", "Shipping status", "payload ok", "compass"]
);

allow_case!(
    allow_benign_robot_and_human_prose,
    BENIGN_PKG,
    BENIGN_ACTIVITY,
    [
        "Robot vacuum cleaner",
        "로봇 청소기",
        "Human resources",
        "Robotics club",
        "사람이 많아요",
        "보안 설정"
    ]
);

// ---------------------------------------------------------------------------
// Normalization
// ---------------------------------------------------------------------------

#[test]
fn normalization_folds_confusables_and_whitespace() {
    assert_eq!(normalize_for_matching("P\u{200B}IN 번호"), "pin 번호");
    assert_eq!(normalize_for_matching("ＣＡＰＴＣＨＡ"), "captcha");
    assert_eq!(
        normalize_for_matching("  로봇이\u{00AD}  아닙니다 "),
        "로봇이 아닙니다"
    );
    assert_eq!(fold_confusables("р\u{0430}у—1"), "pay-1");
}

// ---------------------------------------------------------------------------
// Redaction: §3.2 Mandatory Parity Vectors (synthetic only)
// ---------------------------------------------------------------------------

// 1. 5-4-4 post-office preservation
redact_unchanged!(waybill_544_standalone, "60249-9434-7809");
redact_unchanged!(waybill_544_korean_wrap, "운송장(60249-9434-7809)");
redact_exact!(
    waybill_544_after_cookie,
    "Cookie: a=1; b=2 60249-9434-7809",
    "Cookie: [REDACTED] 60249-9434-7809"
);
redact_exact!(
    waybill_544_after_auth_bearer,
    "Authorization: Bearer tok 60249-9434-7809",
    "Authorization: [REDACTED] 60249-9434-7809"
);
redact_exact!(
    waybill_544_inside_api_key_is_redacted,
    "api_key=60249-9434-7809",
    "api_key=[REDACTED]"
);
redact_exact!(
    waybill_544_after_empty_cookie_sid,
    "Cookie: sid= 60249-9434-7809",
    "Cookie: [REDACTED]"
);
redact_exact!(
    waybill_544_after_bare_bearer,
    "Authorization: Bearer 60249-9434-7809",
    "Authorization: [REDACTED]"
);

// 2. RRN across separator variants (shape-based, no date pre-check)
redact_exact!(
    rrn_hyphen,
    "주민번호 900101-1234567",
    "주민번호 [REDACTED:RRN]"
);
redact_exact!(rrn_en_dash, "900101–1234567", MASK_RRN);
redact_exact!(rrn_em_dash, "900101—1234567", MASK_RRN);
redact_exact!(rrn_tilde, "900101~1234567", MASK_RRN);
redact_exact!(rrn_wave_dash, "900101〜1234567", MASK_RRN);
redact_exact!(rrn_fullwidth_tilde, "900101～1234567", MASK_RRN);
redact_exact!(rrn_math_tilde, "900101∼1234567", MASK_RRN);
redact_exact!(rrn_small_tilde, "900101˜1234567", MASK_RRN);
redact_exact!(rrn_dot, "900101.1234567", MASK_RRN);
redact_exact!(rrn_space, "900101 1234567", MASK_RRN);
redact_exact!(rrn_nbsp, "900101\u{00A0}1234567", MASK_RRN);
redact_exact!(rrn_slash, "900101/1234567", MASK_RRN);
redact_exact!(rrn_backslash, "900101\\1234567", MASK_RRN);
redact_exact!(rrn_underscore, "900101_1234567", MASK_RRN);
redact_exact!(rrn_combining_tilde, "900101\u{0303}1234567", MASK_RRN);
redact_exact!(
    rrn_fullwidth_digits,
    "９００１０１-１２３４５６７",
    MASK_RRN
);
redact_exact!(rrn_zwsp, "900101-\u{200B}1234567", MASK_RRN);
redact_exact!(rrn_invalid_month_still_masked, "999999-1234567", MASK_RRN);

// 3. Cards (no Luhn gate)
redact_exact!(
    card_dashed,
    "카드 4111-1111-1111-1111",
    "카드 [REDACTED:CARD]"
);
redact_exact!(card_spaced, "4111 1111 1111 1111", MASK_CARD);
redact_exact!(card_amex, "3782-822463-10005", MASK_CARD);
redact_exact!(card_contiguous_16, "4111111111111111", MASK_CARD);
redact_exact!(card_non_luhn_still_masked, "4111-1111-1111-1112", MASK_CARD);
redact_exact!(
    card_fullwidth,
    "４１１１－１１１１－１１１１－１１１１",
    MASK_CARD
);
redact_exact!(card_zwsp, "4111-1111-\u{200B}1111-1111", MASK_CARD);

// 4. Phones
redact_exact!(
    phone_mobile_dash,
    "전화 010-1234-5678",
    "전화 [REDACTED:PHONE]"
);
redact_exact!(phone_mobile_space, "010 1234 5678", MASK_PHONE);
redact_exact!(phone_mobile_contiguous, "01012345678", MASK_PHONE);
redact_exact!(phone_plus82_space, "+82 10-1234-5678", MASK_PHONE);
redact_exact!(phone_0082, "0082-10-1234-5678", MASK_PHONE);
redact_exact!(phone_parenthesized, "(010) 1234-5678", MASK_PHONE);
redact_exact!(phone_dot, "010.1234.5678", MASK_PHONE);
redact_exact!(phone_seoul, "02-1234-5678", MASK_ACCOUNT);
redact_exact!(phone_area, "031-123-4567", MASK_ACCOUNT);

// 5. Safe numbers (050*)
redact_exact!(
    safe_phone_0507_masked_as_account,
    "0507-0000-1234",
    MASK_ACCOUNT
);
redact_exact!(
    safe_phone_not_eaten_by_otp,
    "OTP safe 0507-0000-1234",
    "OTP safe [REDACTED:ACCOUNT]"
);

// 6. Headers / credentials / confusable keys / allowlist
redact_exact!(
    header_x_api_key,
    "X-Api-Key: synth_key_12345",
    "X-Api-Key: [REDACTED]"
);
redact_exact!(
    header_set_cookie,
    "Set-Cookie: session=abc; HttpOnly",
    "Set-Cookie: [REDACTED]"
);
redact_exact!(
    header_obs_fold,
    "Authorization: Bearer part1\r\n part2",
    "Authorization: [REDACTED]"
);
redact_exact!(
    query_url_encoded_api_key,
    "https://example.com/p?api_key%3Dsynth_secret%26ok=1",
    "https://example.com/p?api_key%3D[REDACTED]%26ok=1"
);
redact_exact!(
    confusable_cyrillic_api_key,
    "\u{0430}pi_key=synth_val_123",
    "\u{0430}pi_key=[REDACTED]"
);
redact_unchanged!(
    non_secret_allowlist_keys,
    "model_key=m1&order_key=o1&lease_key=l1&idempotency_key=i1&fencing_token=f1&sort_key=s1"
);

// 7. Authorization schemes
redact_exact!(
    standalone_bearer_token,
    "Bearer synth_tok_12345678",
    "Bearer [REDACTED]"
);
redact_exact!(
    standalone_basic_token,
    "Basic dXNlcjpwYXNz",
    "Basic [REDACTED]"
);
redact_unchanged!(prose_basic_auth_failed, "Basic auth failed");

// 8. JSON secrets
redact_exact!(
    json_numeric_password,
    r#"{"password":654321,"ok":true}"#,
    r#"{"password":"[REDACTED]","ok":true}"#
);
redact_exact!(
    json_nested_secret,
    r#"{"credentials":{"token":"synth_tok_1"}}"#,
    r#"{"credentials":{"token":"[REDACTED]"}}"#
);
redact_exact!(
    json_unicode_escaped_key,
    r#"{"\u0070assword":"synth_pw"}"#,
    r#"{"\u0070assword":"[REDACTED]"}"#
);

// 9. URL userinfo
redact_exact!(
    url_userinfo_masked,
    "https://synthuser:synthpass@example.com/path",
    "https://[REDACTED]@example.com/path"
);
redact_exact!(
    protocol_relative_userinfo_masked,
    "//synthuser:synthpass@example.com/path",
    "//[REDACTED]@example.com/path"
);
redact_unchanged!(at_in_path_untouched, "https://example.com/@handle/profile");

// 10. Provider tokens & JWT
redact_exact!(
    provider_token_sk_proj,
    "key sk-proj-1234567890abcdef1234",
    "key [REDACTED]"
);
redact_exact!(
    provider_token_ghp,
    "tok ghp_1234567890abcdefghij",
    "tok [REDACTED]"
);
redact_exact!(
    provider_token_github_pat,
    "tok github_pat_1234567890abcdefghij",
    "tok [REDACTED]"
);
redact_exact!(
    provider_token_akia,
    "aws AKIA1234567890ABCDEF",
    "aws [REDACTED]"
);
redact_exact!(
    provider_token_xoxb,
    "slack xoxb-1234567890-abcdef",
    "slack [REDACTED]"
);
redact_exact!(
    provider_token_jwt,
    "jwt eyJabcdefgh.eyJabcdefgh.sig123456",
    "jwt [REDACTED]"
);

// 11. Context-gated OTP / PIN
redact_exact!(otp_otp_label, "OTP: 123456", "OTP: [REDACTED]");
redact_exact!(otp_korean_auth, "인증번호 482913", "인증번호 [REDACTED]");
redact_exact!(otp_pin_label, "PIN 1234", "PIN [REDACTED]");
redact_exact!(otp_glued_to_its_label, "PIN1234", "PIN[REDACTED]");
redact_unchanged!(otp_not_triggered_by_shipping, "shipping 1234");
redact_unchanged!(otp_waybill_not_eaten_on_otp_line, "OTP 60249-9434-7809");

#[test]
fn labelled_order_numbers_and_amounts_survive_on_a_one_time_code_line() {
    for line in [
        "주문번호 20261221 인증번호 발송",
        "주문번호: 20261221 / 인증번호 발송 완료",
        "주문번호는 20261221, 인증번호를 보냈습니다",
        "주문 번호 20261221 인증번호 발송",
        "결제금액 15000원 인증번호 발송",
        "수량 1000개 인증번호 발송",
        "인증번호 요청, 총 15000원을 결제",
        "₩15000 verification sent",
        "Order no. 20261221, verification code sent",
        "order #20261221 verification sent",
        r#"{"order_id":"20261221","totalAmount":15000,"qty":1000,"otp":true}"#,
    ] {
        assert_eq!(Redactor::new().redact(line), line);
    }
    for (line, code) in [
        ("주문번호 20261221 인증번호 482913", "482913"),
        ("인증번호 482913 주문번호 20261221", "482913"),
        ("주문번호 20261221, 482913 인증번호를 입력하세요", "482913"),
        ("인증번호(주문용) 482913", "482913"),
        ("주문 인증번호 482913", "482913"),
        ("인증번호는 [482913]입니다", "482913"),
        ("482913 is your verification code", "482913"),
        ("인증번호 482913개인정보 보호", "482913"),
        (r#"{"pin":"482913","amount":15000,"qty":1000}"#, "482913"),
        (r#"{"type":"verification","code":"482913","amount":15000}"#, "482913"),
    ] {
        let redacted = Redactor::new().redact(line);
        assert!(!redacted.contains(code), "{line} -> {redacted}");
        for kept in ["20261221", "15000", "1000"] {
            assert_eq!(line.contains(kept), redacted.contains(kept), "{line} -> {redacted}");
        }
    }
}

#[test]
fn a_long_line_full_of_numbers_is_redacted_in_linear_time() {
    // Folding the whole line again for each number took over a minute here.
    let line = format!("인증번호 {}", "1234 ab ".repeat(11_000));
    let started = std::time::Instant::now();
    let redacted = Redactor::new().redact(&line);
    assert!(started.elapsed().as_secs() < 10, "{:?}", started.elapsed());
    assert!(!redacted.contains("1234"));
}

#[test]
fn redactor_fixed_point_and_no_legacy_markers() {
    let redactor = Redactor::new();
    let samples = [
        "",
        "plain benign text",
        "4111-2222-3333-4444900101-1234567",
        "010-1234-5678 0507-0000-1234 sk-proj-1234567890abcdef1234",
        "Authorization: Bearer tok123 60249-9434-7809",
        "OTP: 123456 \u{200B}PIN: 4321",
        "\u{0000}\u{FFFF}🦀",
    ];
    let banned = [
        "[MASKED]",
        "[REDACTED_RRN]",
        "[MASKED:RRN]",
        "[MASKED:CARD]",
        "[MASKED:TOKEN]",
    ];
    for sample in samples {
        let once = redactor.redact(sample);
        let twice = redactor.redact(&once);
        assert_eq!(once, twice, "fixed-point violated for {sample:?}");
        for marker in banned {
            assert!(
                !once.contains(marker),
                "banned legacy marker {marker} in {once:?}"
            );
        }
    }
}

#[test]
fn redacted_wrapper_displays_redacted_text() {
    let redactor = Redactor::new();
    let wrapped: Redacted<String> = redactor.redact_value("card 4111-1111-1111-1111");
    assert_eq!(wrapped.to_string(), "card [REDACTED:CARD]");
    assert_eq!(
        format!("{wrapped:?}"),
        r#"Redacted("card [REDACTED:CARD]")"#
    );
}

// ---------------------------------------------------------------------------
// Audit ring: monotonicity, capacity, redaction
// ---------------------------------------------------------------------------

#[test]
fn audit_ring_monotonic_and_fail_closed() {
    let mut ring = BoundedAuditRing::new(2);
    ring.push(ActionSeq(1), MonotonicMs(100), "010-1234-5678")
        .unwrap();
    assert_eq!(
        ring.push(ActionSeq(1), MonotonicMs(200), "dup seq"),
        Err(AuditError::NonMonotonicSequence {
            previous: 1,
            proposed: 1
        })
    );
    assert_eq!(
        ring.push(ActionSeq(2), MonotonicMs(99), "backwards ts"),
        Err(AuditError::NonMonotonicTimestamp {
            previous: 100,
            proposed: 99
        })
    );
    assert_eq!(ring.len(), 1);
    assert_eq!(ring.last_seq(), Some(ActionSeq(1)));
    assert_eq!(ring.last_timestamp(), Some(MonotonicMs(100)));
    assert_eq!(ring.entries()[0].message(), MASK_PHONE);
}

#[test]
fn audit_seq_overflow_rejected() {
    assert_eq!(
        ActionSeq(u64::MAX).next(),
        Err(AuditError::SequenceOverflow)
    );
}

#[test]
fn ring_zero_capacity_clamps_to_one() {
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
    assert!(cargo.contains("edition = \"2024\""));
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
fn static_no_banned_legacy_markers_in_sources() {
    for (path, content) in source_files() {
        for marker in [
            "[MASKED]",
            "[REDACTED_RRN]",
            "[MASKED:RRN]",
            "[MASKED:CARD]",
            "[MASKED:TOKEN]",
        ] {
            assert!(
                !content.contains(marker),
                "banned legacy marker {marker} in {path}"
            );
        }
    }
}

#[test]
fn static_adrs_exist_and_cover_required_topics() {
    let adr1 = fs::read_to_string(
        manifest_dir().join("../../docs/architecture/ADR-001-android-core-platform.md"),
    )
    .expect("ADR-001 must exist");
    for needle in [
        "fail-closed",
        "homoglyph",
        "5-4-4",
        "BoundedAuditRing",
        "MonotonicMs",
        "ActionSeq",
    ] {
        assert!(adr1.contains(needle), "ADR-001 missing {needle}");
    }

    let adr2 = fs::read_to_string(
        manifest_dir().join("../../docs/architecture/ADR-002-android-execution-safety-kernel.md"),
    )
    .expect("ADR-002 must exist");
    assert!(
        adr2.contains("ADR-001"),
        "ADR-002 missing ADR-001 reference"
    );
}
