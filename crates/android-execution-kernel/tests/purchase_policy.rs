use android_execution_kernel::{
    BuyerGateRequest, BuyerPolicy, BuyerRule, DEFAULT_OWNER_CARD_LABEL, DEFAULT_OWNER_CARD_LAST4,
    DEFAULT_SUB_DEVICE_SERIAL, PolicyCode,
};

fn owner_request<'a>() -> BuyerGateRequest<'a> {
    BuyerGateRequest {
        buyer_id: "owner",
        device_serial: "any-device",
        card_last4: Some(DEFAULT_OWNER_CARD_LAST4),
        card_label: Some(DEFAULT_OWNER_CARD_LABEL),
        safe_number_checked: true,
        quantity: 1,
        expected_quantity: 1,
        selected_option: "S26 256GB",
        expected_option: "S26 256GB",
    }
}

fn sub_request<'a>() -> BuyerGateRequest<'a> {
    BuyerGateRequest {
        buyer_id: "sub",
        device_serial: DEFAULT_SUB_DEVICE_SERIAL,
        card_last4: None,
        card_label: None,
        safe_number_checked: true,
        quantity: 1,
        expected_quantity: 1,
        selected_option: "S26 512GB",
        expected_option: "S26 512GB",
    }
}

#[test]
fn builtin_owner_preset_validates_card_last4_and_label() {
    let policy = BuyerPolicy::builtin_default();
    let decision = policy.check(&owner_request());
    assert!(decision.allowed());
    assert_eq!(decision.code, PolicyCode::Allow);
    assert_eq!(decision.code.as_str(), "ALLOW");

    let mut wrong_last4 = owner_request();
    wrong_last4.card_last4 = Some("9904");
    let decision = policy.check(&wrong_last4);
    assert_eq!(decision.code, PolicyCode::DenyCardMismatch);
    assert_eq!(decision.code.as_str(), "DENY_CARD_MISMATCH");

    let mut wrong_label = owner_request();
    wrong_label.card_label = Some("삼성카드");
    assert_eq!(
        policy.check(&wrong_label).code,
        PolicyCode::DenyCardLabelMismatch
    );

    let mut missing_last4 = owner_request();
    missing_last4.card_last4 = None;
    assert_eq!(
        policy.check(&missing_last4).code,
        PolicyCode::DenyMissingField
    );

    let mut empty_label = owner_request();
    empty_label.card_label = Some("   ");
    assert_eq!(
        policy.check(&empty_label).code,
        PolicyCode::DenyMissingField
    );
}

#[test]
fn builtin_sub_preset_binds_designated_device() {
    let policy = BuyerPolicy::builtin_default();
    assert!(policy.check(&sub_request()).allowed());

    let mut wrong_device = sub_request();
    wrong_device.device_serial = "other-device";
    assert_eq!(
        policy.check(&wrong_device).code,
        PolicyCode::DenyDeviceMismatch
    );

    let mut missing_device = sub_request();
    missing_device.device_serial = "  ";
    assert_eq!(
        policy.check(&missing_device).code,
        PolicyCode::DenyMissingField
    );
}

#[test]
fn unregistered_buyer_is_denied_fail_closed() {
    let policy = BuyerPolicy::builtin_default();
    let mut request = owner_request();
    request.buyer_id = "stranger";
    assert_eq!(
        policy.check(&request).code,
        PolicyCode::DenyUnregisteredBuyer
    );

    let empty_policy = BuyerPolicy::new();
    assert!(empty_policy.is_empty());
    assert!(empty_policy.rule("owner").is_none());
    assert_eq!(
        empty_policy.check(&owner_request()).code,
        PolicyCode::DenyUnregisteredBuyer
    );
}

#[test]
fn owner_preset_does_not_constrain_device_but_sub_does_not_constrain_card() {
    let policy = BuyerPolicy::builtin_default();
    let mut owner = owner_request();
    owner.device_serial = "";
    assert!(policy.check(&owner).allowed());

    let mut sub = sub_request();
    sub.card_last4 = Some("1111");
    sub.card_label = Some("아무카드");
    assert!(policy.check(&sub).allowed());
}

#[test]
fn safe_number_quantity_and_option_are_fail_closed() {
    let policy = BuyerPolicy::builtin_default();

    let mut unchecked = owner_request();
    unchecked.safe_number_checked = false;
    assert_eq!(
        policy.check(&unchecked).code,
        PolicyCode::DenySafeNumberUnchecked
    );

    let mut quantity_mismatch = owner_request();
    quantity_mismatch.expected_quantity = 2;
    assert_eq!(
        policy.check(&quantity_mismatch).code,
        PolicyCode::DenyQuantityMismatch
    );

    let mut quantity_zero = owner_request();
    quantity_zero.quantity = 0;
    quantity_zero.expected_quantity = 0;
    assert_eq!(
        policy.check(&quantity_zero).code,
        PolicyCode::DenyQuantityMismatch
    );

    let mut option_mismatch = owner_request();
    option_mismatch.selected_option = "S26 512GB";
    assert_eq!(
        policy.check(&option_mismatch).code,
        PolicyCode::DenyOptionMismatch
    );

    let mut option_empty = owner_request();
    option_empty.selected_option = "  ";
    assert_eq!(
        policy.check(&option_empty).code,
        PolicyCode::DenyOptionMismatch
    );

    let mut option_whitespace = owner_request();
    option_whitespace.selected_option = "s26  256gb";
    assert!(policy.check(&option_whitespace).allowed());
}

#[test]
fn custom_policy_table_parses_and_enforces_all_four_fields() {
    let policy = BuyerPolicy::parse_table(
        "\
# buyer|device|last4|label
alice|device-a|1234|신한카드
bob|*|*|*
",
    )
    .unwrap();
    assert_eq!(policy.len(), 2);
    assert_eq!(
        policy
            .rule("alice")
            .unwrap()
            .allowed_device_serial
            .as_deref(),
        Some("device-a")
    );
    assert_eq!(policy.rule("bob").unwrap().required_card_last4, None);

    let mut alice = BuyerGateRequest {
        buyer_id: "alice",
        device_serial: "device-a",
        card_last4: Some("1234"),
        card_label: Some(" 신한카드 "),
        safe_number_checked: true,
        quantity: 2,
        expected_quantity: 2,
        selected_option: "Black",
        expected_option: "black",
    };
    assert!(policy.check(&alice).allowed());

    alice.device_serial = "device-b";
    assert_eq!(policy.check(&alice).code, PolicyCode::DenyDeviceMismatch);
    alice.device_serial = "device-a";
    alice.card_last4 = Some("4321");
    assert_eq!(policy.check(&alice).code, PolicyCode::DenyCardMismatch);
    alice.card_last4 = Some("1234");
    alice.card_label = Some("현대카드");
    assert_eq!(policy.check(&alice).code, PolicyCode::DenyCardLabelMismatch);

    let bob = BuyerGateRequest {
        buyer_id: "bob",
        device_serial: "whatever",
        card_last4: None,
        card_label: None,
        safe_number_checked: true,
        quantity: 1,
        expected_quantity: 1,
        selected_option: "x",
        expected_option: "x",
    };
    assert!(policy.check(&bob).allowed());
}

#[test]
fn policy_configuration_errors_are_clear() {
    let mut policy = BuyerPolicy::new();
    assert!(policy.add_rule(BuyerRule::new("  ")).is_err());
    assert!(
        policy
            .add_rule(BuyerRule::new("a").with_card_last4("123"))
            .is_err()
    );
    assert!(
        policy
            .add_rule(BuyerRule::new("a").with_card_last4("12a4"))
            .is_err()
    );
    assert!(
        policy
            .add_rule(BuyerRule::new("a").with_device_serial("   "))
            .is_err()
    );
    assert!(
        policy
            .add_rule(BuyerRule::new("a").with_card_label(""))
            .is_err()
    );
    assert!(
        policy
            .add_rule(BuyerRule::new("a").with_card_last4("9905"))
            .is_ok()
    );
    assert!(
        policy
            .add_rule(BuyerRule::new("a").with_card_last4("1234"))
            .is_err()
    );

    assert!(BuyerPolicy::parse_table("a|b|c").is_err());
    assert!(BuyerPolicy::parse_table("a|b|12x4|label").is_err());
    assert!(BuyerPolicy::parse_table("*|b|1234|label").is_err());
}

#[test]
fn presets_can_be_overridden() {
    let policy = BuyerPolicy::new()
        .with_owner_preset(&["boss"], "삼성카드", "4321")
        .unwrap()
        .with_sub_preset(&["helper"], "helper-phone")
        .unwrap();
    let mut boss = owner_request();
    boss.buyer_id = "boss";
    boss.card_label = Some("삼성카드");
    boss.card_last4 = Some("4321");
    assert!(policy.check(&boss).allowed());

    let mut helper = sub_request();
    helper.buyer_id = "helper";
    helper.device_serial = "helper-phone";
    assert!(policy.check(&helper).allowed());
    helper.device_serial = "wrong";
    assert_eq!(policy.check(&helper).code, PolicyCode::DenyDeviceMismatch);
}

#[test]
fn empty_buyer_id_is_missing_field() {
    let policy = BuyerPolicy::builtin_default();
    let mut request = owner_request();
    request.buyer_id = "   ";
    assert_eq!(policy.check(&request).code, PolicyCode::DenyMissingField);
}
