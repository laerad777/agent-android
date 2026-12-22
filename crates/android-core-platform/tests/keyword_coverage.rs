//! Keyword coverage of the consolidated screen policy.
//!
//! The PR #5 and PR #6 guards each blocked labels the first consolidated policy
//! let through. Their full keyword tables are replayed here so the shared policy
//! can never again be weaker than either guard, next to everyday shop screens
//! that must stay usable.

use android_core_platform::{Reason, ScreenSafetyVerdict, SensitiveKind, evaluate_screen_safety};

fn verdict(label: &str) -> ScreenSafetyVerdict {
    evaluate_screen_safety("com.example.shop", "com.example.shop.MainActivity", &[label])
}

fn assert_kind(labels: &[&str], kind: SensitiveKind) {
    let wrong: Vec<_> = labels
        .iter()
        .map(|label| (label, verdict(label)))
        .filter(|(_, verdict)| {
            !matches!(
                verdict,
                ScreenSafetyVerdict::HaltHumanRequired(Reason::SensitiveKeyword(keyword))
                    if keyword.kind == kind
            )
        })
        .collect();
    assert!(wrong.is_empty(), "expected {kind:?} halt: {wrong:#?}");
}

fn assert_halts(labels: &[&str]) {
    let allowed: Vec<_> = labels
        .iter()
        .filter(|label| verdict(label).is_allowed())
        .collect();
    assert!(allowed.is_empty(), "must halt: {allowed:#?}");
}

fn assert_allows(labels: &[&str]) {
    let halted: Vec<_> = labels
        .iter()
        .map(|label| (label, verdict(label)))
        .filter(|(_, verdict)| verdict.is_halted())
        .collect();
    assert!(halted.is_empty(), "must stay usable: {halted:#?}");
}

#[test]
fn halts_on_every_pr6_payment_keyword() {
    assert_kind(
        &[
            "결제", "결제하기", "결제수단", "결제완료", "구매", "구매하기", "송금", "송금하기",
            "이체", "이체하기", "입금", "출금", "충전하기", "카드등록", "주문", "주문하기", "pay",
            "paynow", "payment", "checkout", "placeorder", "buynow", "purchase", "confirmorder",
            "sendmoney", "transfer", "withdraw", "deposit", "topup", "billing", "subscribe",
            "donate",
        ],
        SensitiveKind::Payment,
    );
}

#[test]
fn halts_on_every_pr6_credential_otp_and_biometric_keyword() {
    assert_halts(&[
        "비밀번호", "간편비밀번호", "암호", "패스워드", "패스코드", "비번", "password", "passcode",
        "passphrase", "loginpassword", "enterpin", "yourpin", "pin번호", "pin", "otp", "인증번호",
        "인증코드", "본인인증", "일회용비밀번호", "일회용코드", "보안코드", "verificationcode",
        "verifycode", "2fa", "twofactor", "twofactorauthentication", "multifactor",
        "authenticator", "smscode", "onetimepassword", "onetimecode", "authcode",
    ]);
    assert_kind(
        &[
            "생체인증", "생체", "지문인식", "지문", "홍채", "얼굴인식", "얼굴", "안면인식",
            "faceid", "touchid", "fingerprint", "biometric", "biometrics", "facialrecognition",
            "iris", "passkey", "syncedpasskeys",
        ],
        SensitiveKind::Biometric,
    );
}

#[test]
fn halts_on_pr5_phrases() {
    assert_halts(&[
        "confirm purchase", "purchase confirmation", "complete purchase", "pay now", "핀 번호",
        "핀번호", "pass code", "sms code", "sms auth", "sms authentication", "phone auth",
        "phone authentication", "verify your phone", "verify phone number", "send code",
        "send auth code", "send authentication code", "resend code", "request code", "생체 인식",
        "생체 정보", "안면 인식", "얼굴 인식", "face id", "face unlock", "touch id", "iris scan",
    ]);
}

#[test]
fn halts_on_spaced_obfuscated_and_embedded_purchase_labels() {
    assert_halts(&[
        "Buy now",
        "Buy Now!",
        "Place your order",
        "Order",
        "Check out",
        "Proceed to checkout",
        "Checkout (3)",
        "15,000원 구매하기",
        "바로 구매",
        "구매 확정",
        "구 매 하 기",
        "구.매",
        "주문 완료",
        "주문/결제",
        "주문서 작성",
        "𝐏𝐚𝐲",
        "ℙay",
        "Pa\u{0301}y",
        "Páy",
        "p@y",
        "p!n",
        "b-u-y n.o.w",
        "Ｆａｃｅ　ＩＤ",
        "com.example.shop:id/btn_buy_now",
        "com.example.shop:id/btnBuyNow",
        "com.example.shop:id/btnbuynow",
        "com.example.shop:id/faceIdButton",
    ]);
}

#[test]
fn a_benign_compound_does_not_excuse_an_action_in_the_same_label() {
    assert_halts(&[
        "주문 내역 확인 후 주문하기",
        "구매 후기 보고 바로 구매",
        "구매내역 구매",
        "Purchase history - Purchase",
        "내 주문 확정",
        "암호화된 암호 입력",
    ]);
}

#[test]
fn everyday_shop_and_settings_screens_stay_usable() {
    assert_allows(&[
        "주문 내역",
        "주문내역 조회",
        "주문/배송 조회",
        "주문/배송",
        "주문 상세 보기",
        "주문번호 12345",
        "최근 주문",
        "내 주문",
        "주문하신 상품이 배송 중입니다",
        "구매 후기",
        "구매내역",
        "구매 목록",
        "구매후기 1,234",
        "1,234명이 구매했어요",
        "Order history",
        "My orders",
        "Order status",
        "Sort order",
        "In order to continue",
        "Purchase history",
        "Recent purchases",
        "Check out our new arrivals",
        "Subscriptions",
        "Unsubscribe",
        "surface id",
        "com.example.shop:id/surface_id",
        "Stop upload",
        "Buyer reviews",
        "암호화 설정",
        "암호화된 연결",
        "얼굴 필터",
        "생체 리듬",
        "매출 금액",
        "지출 금액",
        "장바구니",
        "배송 조회",
        "Settings > Display > Brightness",
    ]);
}

#[test]
fn restores_finance_and_authenticator_packages() {
    for package in [
        "com.kbstar.star",
        "com.wooriwm.txsmart",
        "com.google.android.apps.nbu.paisa.user",
        "com.google.android.apps.authenticator2",
        "com.azure.authenticator",
        "com.revolut.revolut",
        "com.phonepe.app",
        "net.one97.paytm",
        "com.stripe.android.dashboard",
        "com.epost.psf.sdsi",
    ] {
        assert!(
            evaluate_screen_safety(package, "", &[]).is_halted(),
            "{package}"
        );
    }
    for package in ["com.example.notes", "com.android.settings", "com.example.shop"] {
        assert!(
            evaluate_screen_safety(package, "", &[]).is_allowed(),
            "{package}"
        );
    }
}
