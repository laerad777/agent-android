use agent_android_screen_diff::{
    AxTreeNode, NodeData, ScreenTreeDiff, SensitiveCategory, SensitiveScreenGuard,
    HALT_HUMAN_REQUIRED,
};

fn leaf(text: &str, resource_id: &str) -> AxTreeNode {
    AxTreeNode::new(NodeData::new(text).with_resource_id(resource_id))
}

#[test]
fn screen_tree_diff_exports_are_usable() {
    let tree = AxTreeNode::new(NodeData::new("root")).with_children(vec![leaf("A", "id/a")]);
    let screen = ScreenTreeDiff::hash(&tree);
    assert_eq!(screen.nodes.len(), 2);
    let diff = ScreenTreeDiff::diff(&tree, &tree);
    assert!(diff.is_empty());
    assert_eq!(diff.changed_count(), 0);
}

#[test]
fn sensitive_screen_guard_returns_halt_code_for_payment_and_is_ok_for_neutral_screen() {
    let payment_tree = AxTreeNode::new(NodeData::new("주문 화면")).with_children(vec![
        leaf("총 결제 금액 12,000원", ""),
        leaf("결제 확인", "checkout/confirm_payment"),
    ]);
    let verdict = SensitiveScreenGuard::evaluate_tree(&payment_tree);
    assert!(verdict.is_halted());
    assert_eq!(verdict.status_code(), HALT_HUMAN_REQUIRED);
    assert_eq!(verdict.categories(), vec![SensitiveCategory::Payment]);
    assert!(SensitiveScreenGuard::check_tree(&payment_tree).is_err());

    let safe_tree = AxTreeNode::new(NodeData::new("설정"))
        .with_children(vec![leaf("알림 소리 켜기", "settings/sound")]);
    let verdict = SensitiveScreenGuard::evaluate_tree(&safe_tree);
    assert!(!verdict.is_halted());
    assert_eq!(verdict.status_code(), "OK");
    assert!(SensitiveScreenGuard::check_tree(&safe_tree).is_ok());
}
