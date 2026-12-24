//! Keyword coverage of the consolidated screen policy.
//!
//! The PR #5 and PR #6 guards each blocked labels the first consolidated policy
//! let through. Their full keyword tables are replayed here so the shared policy
//! can never again be weaker than either guard, next to everyday shop screens
//! that must stay usable.

use android_core_platform::{
    Reason, ScreenSafetyVerdict, SensitiveKind, evaluate_screen_safety, fold_confusables,
};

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

/// Split precomposed Hangul into conjoining jamo, as Unicode NFD does.
fn decompose(text: &str) -> String {
    let mut out = String::new();
    for ch in text.chars() {
        let u = ch as u32;
        if (0xAC00..=0xD7A3).contains(&u) {
            let index = u - 0xAC00;
            let trailing = index % 28;
            out.extend(char::from_u32(0x1100 + index / 588));
            out.extend(char::from_u32(0x1161 + index % 588 / 28));
            if trailing > 0 {
                out.extend(char::from_u32(0x11A7 + trailing));
            }
        } else {
            out.push(ch);
        }
    }
    out
}

fn separate(text: &str, separator: &str) -> String {
    let letters: Vec<String> = text.chars().map(String::from).collect();
    letters.join(separator)
}

fn fullwidth(text: &str) -> String {
    text.chars()
        .map(|c| match c {
            ' ' => '\u{3000}',
            '!'..='~' => char::from_u32(c as u32 + 0xFEE0).unwrap(),
            _ => c,
        })
        .collect()
}

/// The same label in every spelling that looks alike on screen.
fn disguises(label: &str) -> Vec<String> {
    let decomposed = decompose(label);
    vec![
        fullwidth(label),
        separate(label, "\u{200B}"),
        separate(label, "\u{3164}"),
        separate(label, "\u{1}"),
        separate(&decomposed, "\u{200D}"),
        decomposed,
    ]
}

#[test]
fn disguised_labels_get_the_same_verdict_as_plain_ones() {
    let halting = [
        "결제", "결제하기", "구매하기", "바로 구매", "주문하기", "15,000원 결제하기", "송금",
        "비밀번호", "본인인증", "얼굴 인식", "캡차", "로봇이 아닙니다", "Pay now", "Buy now",
        "Checkout", "Face ID", "2FA", "Authenticator",
    ];
    assert_halts(&halting);
    let usable = [
        "주문 내역", "주문/배송 조회", "배송 조회", "구매 후기", "구매 목록", "내 주문",
        "장바구니", "암호화 설정", "얼굴 필터", "매출 금액", "Order history", "Purchase history",
        "Check out our new arrivals", "surface id",
    ];
    assert_allows(&usable);
    for label in halting.iter().chain(&usable) {
        for disguised in disguises(label) {
            assert_eq!(verdict(&disguised), verdict(label), "{label}: {disguised:?}");
        }
    }
}

#[test]
fn halts_on_labels_spelled_one_letter_at_a_time() {
    for label in [
        "결제하기", "구매하기", "주문하기", "비밀번호", "캡차", "Buy now", "Pay now", "Face ID",
        "Checkout", "Authenticator",
    ] {
        for separator in [" ", "\u{2003}", "."] {
            assert_halts(&[
                separate(label, separator).as_str(),
                separate(&decompose(label), separator).as_str(),
            ]);
        }
    }
    assert_allows(&["주 문 내 역", "배 송 조 회", "구 매 후 기"]);
}

#[test]
fn standalone_letters_form_syllables_but_chat_letters_do_not() {
    assert_halts(&[
        "ㄱㅕㄹㅈㅔㅎㅏㄱㅣ",
        "ㄱㅜㅁㅐㅎㅏㄱㅣ",
        "\u{FFA1}\u{FFCA}\u{FFA9}\u{FFB8}\u{FFC7}",
        "결제ㅋㅋ",
    ]);
    assert_allows(&["네ㅋㅋㅋ", "ㅠㅠ", "ㅇㅇ", "ㅎㅏㅎㅏ", "후기ㅎㅎ"]);
    assert_eq!(fold_confusables("결제ㅋㅋ"), "결제ㅋㅋ");
    assert_eq!(fold_confusables("ㄷㅏㄹㄱㅏㄴ"), "달간");
    assert_eq!(fold_confusables(&decompose("값 닭 가각힣")), "값 닭 가각힣");
}

#[test]
fn neighbouring_words_do_not_spell_a_keyword_but_split_keywords_do() {
    assert_allows(&[
        "상품 페이지 문의",
        "배송 금액 안내",
        "제주 문화 여행",
        "연결 제품 보기",
        "준비 번들 상품",
        "이미지 문제 신고",
    ]);
    assert_halts(&[
        "구 매하기",
        "바로구 매하기",
        "총결 제하기",
        "비밀 번호",
        "배송 금액 송금",
        "배송 금액 송 금",
        "매출 금액 출금",
        "주문 내역 주 문",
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
        "com.epost.psf.ss",
        "com.epost.insu",
        "com.samsung.android.samsungpass",
        "com.sktelecom.tauth.pass",
        "com.example.mypasswallet",
        "com.example.flashcardpay",
        "com.passenger.bank",
    ] {
        assert!(
            evaluate_screen_safety(package, "", &[]).is_halted(),
            "{package}"
        );
    }
    for package in [
        "com.example.notes",
        "com.android.settings",
        "com.example.shop",
        "kr.go.epost.app.findZip",
        "kr.go.epost.postok",
        "kr.go.epost.mobile.app",
        "com.example.flashcards",
        "com.passenger.app",
        "com.example.compass",
        "com.example.passportphoto",
        "com.example.scorecard",
        "com.example.cardiotrainer",
    ] {
        assert!(
            evaluate_screen_safety(package, "", &[]).is_allowed(),
            "{package}"
        );
    }
}

#[test]
fn registering_money_and_proving_identity_halt_but_looking_them_up_does_not() {
    assert_kind(
        &["Add card", "Add new card", "Add credit card", "btn_add_card", "포인트 충전", "포인트 충전하기", "상품권 등록", "상품권 등록하기"],
        SensitiveKind::Payment,
    );
    assert_kind(&["Verify your identity", "Verify identity", "Confirm your identity"], SensitiveKind::Otp);
    for label in [
        "포인트 충전 내역",
        "포인트 충전 안내",
        "포인트 내역",
        "상품권 등록 내역",
        "상품권 등록 방법",
        "상품권",
        "충전 중",
        "무선 충전",
        "Add a card",
        "Add to list",
        "Card view",
        // Shown on order pages too. The button that uses it says 결제, 주문 or 입금.
        "가상계좌",
        "가상계좌 번호",
    ] {
        assert!(verdict(label).is_allowed(), "{label}: {:?}", verdict(label));
    }
}

#[test]
fn a_word_that_only_begins_like_pay_is_not_a_payment() {
    for label in [
        "Paylaş",
        "Paylaşımlar",
        "Payne",
        "Payton",
        "Payudara",
        "Payung",
        "Pays / Région",
        "Choisir le pays",
        "Paysages",
    ] {
        assert!(verdict(label).is_allowed(), "{label}: {:?}", verdict(label));
    }
    assert_kind(
        &[
            "Pay",
            "Payment",
            "Payments",
            "Paying",
            "Payee",
            "Payroll",
            "Payout",
            "paybutton",
            "paynow",
            "Paypal",
        ],
        SensitiveKind::Payment,
    );
}

#[test]
fn using_encryption_is_not_a_password() {
    assert!(verdict("암호화 사용").is_allowed());
    assert_kind(
        &["암호화 사용 안 함", "암호화 사용 중지", "암호 화면", "암호 사용", "암호", "암호화 사용 암호 입력"],
        SensitiveKind::Credential,
    );
}
