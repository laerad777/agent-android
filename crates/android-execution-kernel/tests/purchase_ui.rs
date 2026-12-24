use android_execution_kernel::purchase::ui::{
    ScreenKind, TriageAction, UiClassification, UiFormat, UiScreenClassifier,
};

fn assert_borrowed_from(input: &str, slice: &str) {
    let base = input.as_ptr() as usize;
    let end = base + input.len();
    let start = slice.as_ptr() as usize;
    assert!(
        start >= base && start + slice.len() <= end,
        "slice {slice:?} is not borrowed from input"
    );
}

const PAYMENT_XML: &str = r#"<hierarchy>
  <node text="결제수단" resource-id="com.shop:id/payment_title" />
  <node text="현대카드" content-desc="현대카드 9905" resource-id="com.shop:id/card_item" selected="true" />
  <node text="안심번호 동의" resource-id="com.shop:id/agree_safe_number" checked="true" />
  <node text="결제하기 1,234,500원" resource-id="com.shop:id/pay_button" />
</hierarchy>"#;

#[test]
fn classifies_payment_sheet_and_extracts_fields_zero_copy() {
    let result: UiClassification<'_> = UiScreenClassifier::classify(PAYMENT_XML);
    assert_eq!(result.screen, ScreenKind::PaymentSheet);
    assert_eq!(result.screen.as_str(), "PAYMENT_SHEET");
    assert_eq!(result.action, TriageAction::Proceed);
    assert_eq!(result.action.as_str(), "PROCEED");
    assert_eq!(result.pay_amount_won, Some(1_234_500));
    assert_eq!(result.pay_amount_text, Some("1,234,500"));
    assert_eq!(result.card_label, Some("현대카드"));
    assert_eq!(result.card_last4, Some("9905"));
    assert!(result.safe_number_checked);
    assert_eq!(result.matched_signal, Some("결제수단"));

    assert_borrowed_from(PAYMENT_XML, result.pay_amount_text.unwrap());
    assert_borrowed_from(PAYMENT_XML, result.card_label.unwrap());
    assert_borrowed_from(PAYMENT_XML, result.card_last4.unwrap());
    assert_borrowed_from(PAYMENT_XML, result.matched_signal.unwrap());
}

#[test]
fn classifies_product_page_and_extracts_purchase_button_amount() {
    let xml = r#"<hierarchy>
      <node text="상품정보" />
      <node text="장바구니 담기" />
      <node text="구매하기 1,299,000원" resource-id="com.shop:id/buy_now" />
    </hierarchy>"#;
    let result = UiScreenClassifier::classify(xml);
    assert_eq!(result.screen, ScreenKind::ProductPage);
    assert_eq!(result.pay_amount_won, Some(1_299_000));
    assert_eq!(result.action, TriageAction::Proceed);
}

#[test]
fn cart_keyword_ignores_add_to_cart_button() {
    let product = r#"<node text="장바구니 담기" /><node text="구매하기 1,299,000원" />"#;
    assert_eq!(
        UiScreenClassifier::classify(product).screen,
        ScreenKind::ProductPage
    );

    let cart = r#"<node text="장바구니" /><node text="주문하기" />"#;
    assert_eq!(UiScreenClassifier::classify(cart).screen, ScreenKind::Cart);

    let cart_alt = r#"<node text="장바구니에서 삭제" />"#;
    assert_eq!(
        UiScreenClassifier::classify(cart_alt).screen,
        ScreenKind::Cart
    );
}

#[test]
fn classifies_option_selector_order_form_sold_out_and_complete() {
    let option = r#"<node text="옵션 선택" /><node text="색상 블랙" />"#;
    assert_eq!(
        UiScreenClassifier::classify(option).screen,
        ScreenKind::OptionSelector
    );

    let order_form = r#"<hierarchy>
      <node text="주문/결제" />
      <node text="배송지" />
      <node text="결제하기 1,234,500원" />
    </hierarchy>"#;
    let form = UiScreenClassifier::classify(order_form);
    assert_eq!(form.screen, ScreenKind::OrderForm);
    assert_eq!(form.pay_amount_won, Some(1_234_500));

    let sold_out = r#"<hierarchy>
      <node text="품절" />
      <node text="구매하기 1,299,000원" />
    </hierarchy>"#;
    assert_eq!(
        UiScreenClassifier::classify(sold_out).screen,
        ScreenKind::SoldOut
    );

    let complete = r#"<node text="결제가 완료되었습니다" /><node text="주문번호 20261218-1" />"#;
    assert_eq!(
        UiScreenClassifier::classify(complete).screen,
        ScreenKind::OrderComplete
    );

    let unknown = r#"<node text="홈" /><node text="메뉴" />"#;
    let result = UiScreenClassifier::classify(unknown);
    assert_eq!(result.screen, ScreenKind::Unknown);
    assert_eq!(result.matched_signal, None);
    assert_eq!(result.pay_amount_won, None);
}

#[test]
fn strong_payment_signal_wins_over_order_form_overlay() {
    let xml = r#"<hierarchy>
      <node text="배송지" />
      <node text="결제수단" />
      <node text="결제하기 1,234,500원" />
    </hierarchy>"#;
    assert_eq!(
        UiScreenClassifier::classify(xml).screen,
        ScreenKind::PaymentSheet
    );
}

#[test]
fn captcha_biometric_and_password_screens_halt_immediately() {
    let cases = [
        (r#"<node text="보안문자 입력" />"#, "보안문자"),
        (r#"<node text="생체인증으로 본인 확인" />"#, "생체인증"),
        (r#"<node text="카드 비밀번호를 입력하세요" />"#, "비밀번호"),
        (r#"<node content-desc="CAPTCHA" />"#, "CAPTCHA"),
        (
            r#"<node text="인증" resource-id="com.shop:id/password_input" />"#,
            "password",
        ),
        (
            r#"<node text="지문 인증" resource-id="com.shop:id/biometric_prompt" />"#,
            "지문 인증",
        ),
    ];
    for (xml, expected_signal) in cases {
        let result = UiScreenClassifier::classify(xml);
        assert_eq!(result.screen, ScreenKind::CaptchaOrAuthBlock, "{xml}");
        assert_eq!(result.action, TriageAction::HaltHumanRequired, "{xml}");
        assert_eq!(result.action.as_str(), "HALT_HUMAN_REQUIRED");
        assert_eq!(result.matched_signal, Some(expected_signal), "{xml}");
    }
}

#[test]
fn mixed_script_auth_keywords_match_ascii_case_insensitively() {
    let cases = [
        ("<node text=\"SMS 인증\" />", "SMS 인증"),
        ("<node text=\"sms 인증\" />", "sms 인증"),
        ("<node text=\"PIN 번호\" />", "PIN 번호"),
        ("<node text=\"pin 번호\" />", "pin 번호"),
        ("<node content-desc=\"pIn 번호\" />", "pIn 번호"),
        ("<node text=\"Captcha\" />", "Captcha"),
    ];
    for (xml, expected_signal) in cases {
        let result = UiScreenClassifier::classify(xml);
        assert_eq!(result.screen, ScreenKind::CaptchaOrAuthBlock, "{xml}");
        assert_eq!(result.action, TriageAction::HaltHumanRequired, "{xml}");
        assert_eq!(result.matched_signal, Some(expected_signal), "{xml}");
        assert_borrowed_from(xml, result.matched_signal.unwrap());
    }
}

#[test]
fn korean_auth_and_captcha_phrases_halt() {
    let cases = [
        ("<node text=\"휴대폰 인증\" />", "휴대폰 인증"),
        ("<node text=\"인증번호 발송\" />", "인증번호 발송"),
        ("<node text=\"로봇이 아닙니다\" />", "로봇이 아닙니다"),
        ("<node text=\"자동입력 방지\" />", "자동입력 방지"),
        ("<node text=\"보안문자\" />", "보안문자"),
        ("<node text=\"본인인증\" />", "본인인증"),
        ("<node text=\"생체인증\" />", "생체인증"),
        ("<node text=\"결제 비밀번호\" />", "결제 비밀번호"),
    ];
    for (xml, expected_signal) in cases {
        let result = UiScreenClassifier::classify(xml);
        assert_eq!(result.screen, ScreenKind::CaptchaOrAuthBlock, "{xml}");
        assert_eq!(result.action, TriageAction::HaltHumanRequired, "{xml}");
        assert_eq!(result.matched_signal, Some(expected_signal), "{xml}");
    }
}

#[test]
fn auth_halt_returns_before_later_payment_nodes_are_scanned() {
    let xml = r#"<hierarchy>
      <node text="캡챠" />
      <node text="결제수단" />
      <node text="결제하기 1,234,500원" />
    </hierarchy>"#;
    let result = UiScreenClassifier::classify(xml);
    assert_eq!(result.screen, ScreenKind::CaptchaOrAuthBlock);
    assert_eq!(result.action, TriageAction::HaltHumanRequired);
    assert_eq!(result.pay_amount_won, None);
    assert_eq!(result.card_label, None);
    assert!(!result.safe_number_checked);
}

#[test]
fn plain_stream_extracts_tabs_selected_and_checked_markers() {
    let plain = "결제수단\n현대카드\t현대카드 9905\tselected=true\n안심번호 동의\t\tchecked=true\n결제하기 1,234,500원\n";
    let result = UiScreenClassifier::classify_with(plain, UiFormat::Plain);
    assert_eq!(result.screen, ScreenKind::PaymentSheet);
    assert_eq!(result.pay_amount_won, Some(1_234_500));
    assert_eq!(result.card_label, Some("현대카드"));
    assert_eq!(result.card_last4, Some("9905"));
    assert!(result.safe_number_checked);

    let unchecked = "결제수단\n현대카드 9905\n안심번호 동의\n결제하기 1,234,500원\n";
    let result = UiScreenClassifier::classify_with(unchecked, UiFormat::Auto);
    assert_eq!(result.screen, ScreenKind::PaymentSheet);
    assert_eq!(result.card_last4, Some("9905"));
    assert!(!result.safe_number_checked);
}

#[test]
fn extracts_masked_card_last4_currency_prefix_and_card_label_variants() {
    let plain = "결제수단\n현대카드 ****-****-****-9905\n안심번호 동의\tchecked=true\n결제하기 ₩1,234,500\n";
    let result = UiScreenClassifier::classify_with(plain, UiFormat::Plain);
    assert_eq!(result.card_label, Some("현대카드"));
    assert_eq!(result.card_last4, Some("9905"));
    assert_eq!(result.pay_amount_won, Some(1_234_500));
    assert_eq!(result.pay_amount_text, Some("1,234,500"));
    assert!(result.safe_number_checked);

    let selected_unknown = "결제수단\n법인카드\tselected=true\n결제하기 1,200,000원\n";
    let result = UiScreenClassifier::classify_with(selected_unknown, UiFormat::Plain);
    assert_eq!(result.card_label, Some("법인카드"));
    assert_eq!(result.card_last4, None);
}

#[test]
fn card_label_keeps_product_name_and_strips_last4_or_status_text() {
    let plain = "결제수단\n현대카드 9905\n현대카드 M\tselected=true\n결제하기 1,234,500원\n";
    let result = UiScreenClassifier::classify_with(plain, UiFormat::Plain);
    assert_eq!(result.card_label, Some("현대카드 M"));
    assert_eq!(result.card_last4, Some("9905"));

    let plain = "결제수단\n현대카드 M 선택됨\n결제하기 1,234,500원\n";
    let result = UiScreenClassifier::classify_with(plain, UiFormat::Plain);
    assert_eq!(result.card_label, Some("현대카드 M"));
}

#[test]
fn pay_button_amount_beats_header_amount() {
    let xml = r#"<hierarchy>
      <node text="결제수단" />
      <node text="결제 금액 1,000,000원" />
      <node text="결제하기 1,234,500원" />
    </hierarchy>"#;
    let result = UiScreenClassifier::classify(xml);
    assert_eq!(result.pay_amount_won, Some(1_234_500));
    assert_eq!(result.pay_amount_text, Some("1,234,500"));
}

#[test]
fn amount_parser_ignores_non_currency_numbers() {
    let plain = "결제수단\nS26 256GB 2026년 모델\n결제하기 1,234,500원\n";
    let result = UiScreenClassifier::classify_with(plain, UiFormat::Plain);
    assert_eq!(result.pay_amount_won, Some(1_234_500));
}

#[test]
fn format_detection_supports_explicit_xml_and_plain() {
    let xml = "<hierarchy><node text=\"결제수단\" /></hierarchy>";
    assert_eq!(
        UiScreenClassifier::classify_with(xml, UiFormat::Xml).screen,
        ScreenKind::PaymentSheet
    );
    let plain_as_xml = "결제수단";
    assert_eq!(
        UiScreenClassifier::classify_with(plain_as_xml, UiFormat::Plain).screen,
        ScreenKind::PaymentSheet
    );
}

#[test]
fn disguised_text_is_classified_like_plain_text() {
    let screen = |label: &str| {
        let result = UiScreenClassifier::classify_with(label, UiFormat::Plain);
        (result.screen, result.action)
    };
    let halt = (
        ScreenKind::CaptchaOrAuthBlock,
        TriageAction::HaltHumanRequired,
    );
    let payment = (ScreenKind::PaymentSheet, TriageAction::Proceed);
    let product = (ScreenKind::ProductPage, TriageAction::Proceed);
    for (label, expected) in [
        // 비밀번호: decomposed, zero-width, letter-spaced, regrouped
        ("\u{1107}\u{1175}\u{1106}\u{1175}\u{11AF}\u{1107}\u{1165}\u{11AB}\u{1112}\u{1169}", halt),
        ("비\u{200B}밀\u{200B}번\u{200B}호", halt),
        ("비 밀 번 호", halt),
        ("비밀 번호", halt),
        ("지 문", halt),
        ("ｃａｐｔｃｈａ", halt),
        ("F a c e  I D", halt),
        // 결제하기
        ("\u{1100}\u{1167}\u{11AF}\u{110C}\u{1166}\u{1112}\u{1161}\u{1100}\u{1175}", payment),
        ("결 제 하 기", payment),
        ("Ｐａｙ　ｎｏｗ", payment),
        ("구\u{2060}매\u{2060}하기", product),
        ("구 매 하 기", product),
    ] {
        assert_eq!(screen(label), expected, "{label:?}");
    }
}

#[test]
fn neighbouring_words_do_not_spell_a_sensitive_keyword() {
    for (label, expected) in [
        ("상품 페이지 문의", ScreenKind::Unknown),
        ("이미지 문제 신고", ScreenKind::Unknown),
        ("주문 내역", ScreenKind::Unknown),
        ("배송 조회", ScreenKind::Unknown),
        ("구매 후기", ScreenKind::Unknown),
        ("장바구니에 담기", ScreenKind::Unknown),
    ] {
        let result = UiScreenClassifier::classify_with(label, UiFormat::Plain);
        assert_eq!(result.action, TriageAction::Proceed, "{label}");
        assert_eq!(result.screen, expected, "{label}");
    }
}

#[test]
fn a_disguised_button_still_yields_its_amount_but_never_a_card_label() {
    let button = UiScreenClassifier::classify_with(
        "총액 10,000원\n결\u{200B}제\u{200B}하기 15,000원",
        UiFormat::Plain,
    );
    assert_eq!(button.pay_amount_won, Some(15_000));
    assert_eq!(button.pay_amount_text, Some("15,000"));

    let card = UiScreenClassifier::classify_with("현\u{200B}대카\u{200B}드", UiFormat::Plain);
    assert_eq!(card.card_label, None);
}
