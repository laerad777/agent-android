use agent_android_screen_diff::{
    AxTreeNode, DiffError, DiffLimits, GUARD_STATUS_OK, HALT_HUMAN_REQUIRED, NodeData,
    ScreenTreeDiff, SensitiveCategory, SensitiveScreenGuard,
};
use android_core_platform::policy::{ScreenSafetyVerdict, evaluate_screen_safety};

fn assert_parity(text: &str) {
    let core_verdict = evaluate_screen_safety("", "", &[text]);
    let guard_verdict = SensitiveScreenGuard::evaluate(text);
    assert_eq!(
        guard_verdict.is_halted(),
        core_verdict.is_halted(),
        "parity mismatch for {text:?}: core={core_verdict:?}, guard={guard_verdict:?}"
    );
    if core_verdict.is_halted() {
        assert_eq!(guard_verdict.status_code(), HALT_HUMAN_REQUIRED);
        assert!(SensitiveScreenGuard::check(text).is_err());
    } else {
        assert_eq!(guard_verdict.status_code(), GUARD_STATUS_OK);
        assert!(SensitiveScreenGuard::check(text).is_ok());
    }
}

#[test]
fn guard_agrees_with_core_platform_on_pr5_and_evasion_vectors() {
    let vectors = [
        // Payment
        "결제 확인",
        "결제를 진행하시겠습니까?",
        "결제 승인 요청",
        "Payment Confirmation",
        "CONFIRM PAYMENT NOW",
        "Confirm your payment details",
        // PIN / Password
        "PIN 번호를 입력하세요",
        "PIN번호 입력",
        "비밀번호 입력",
        "간편 비밀번호",
        "보안카드",
        "Payment password",
        "Enter your PIN",
        "Passcode required",
        // SMS / Phone / OTP / Verification
        "SMS 인증",
        "sms인증번호 입력",
        "SMS verification code",
        "휴대폰 인증",
        "전화번호 인증",
        "Phone verification required",
        "인증번호 발송",
        "Send verification code",
        "Send OTP",
        "OTP",
        "Verification code",
        // Biometric
        "생체인증",
        "지문 인식",
        "얼굴인식",
        "홍채 인식",
        "Fingerprint required",
        "Biometric login",
        // Obfuscation / homoglyph / leetspeak / invisible / fullwidth
        "ＰＩＮ 번호",
        "ＰＡＹＭＥＮＴ",
        "결제\u{200B}확인",
        "생체\u{200D}인증",
        "pаssw0rd",
        "b10m3tr1c",
        "P I N",
        "O.T.P",
        // Safe screens & boundary negatives
        "",
        "설정",
        "홈 화면",
        "알림 소리",
        "Wi-Fi 연결됨",
        "배터리 85%",
        "쇼핑 목록 보기",
        "spin the wheel",
        "pinned message",
        "shipping address",
        "contact list",
        "payload size",
    ];

    for text in vectors {
        assert_parity(text);
    }
}

#[test]
fn package_and_activity_tree_signals_match_core_policy() {
    let restricted_packages = [
        "com.kakaobank.v2",
        "viva.republica.toss",
        "viva.republica.toss.home",
        "com.shinhan.sol",
        "com.kbcard.app",
        "com.samsung.android.spay",
        "com.kakaopay",
        "com.wooribank.one",
        "com.hanabank.app",
        "com.ibk.ibkapp",
    ];

    for pkg in restricted_packages {
        assert!(matches!(
            evaluate_screen_safety(pkg, "", &["홈"]),
            ScreenSafetyVerdict::HaltHumanRequired(_)
        ));
        let tree = AxTreeNode::new(NodeData {
            package: pkg.to_string(),
            ..NodeData::new("홈")
        });
        let verdict = SensitiveScreenGuard::evaluate_tree(&tree);
        assert!(verdict.is_halted(), "expected halt for {pkg}");
        assert_eq!(verdict.status_code(), HALT_HUMAN_REQUIRED);
    }

    let safe_tree = AxTreeNode::new(NodeData {
        package: "com.example.notes".to_string(),
        class_name: "com.example.notes.MainActivity".to_string(),
        ..NodeData::new("메모")
    });
    assert!(!SensitiveScreenGuard::evaluate_tree(&safe_tree).is_halted());

    let activity_tree = AxTreeNode::new(NodeData {
        package: "com.example.shop".to_string(),
        class_name: "com.example.shop.CheckoutActivity".to_string(),
        ..NodeData::new("주문")
    });
    assert!(SensitiveScreenGuard::evaluate_tree(&activity_tree).is_halted());
}

#[test]
fn guard_errors_and_rendered_diffs_never_leak_raw_sensitive_text() {
    let raw_secret = "비밀번호 sk-1234567890abcdef123456 010-9876-5432 900101-1234567";
    let halt = SensitiveScreenGuard::check(raw_secret).expect_err("must halt");
    let err_msg = halt.to_string();
    assert!(err_msg.starts_with(HALT_HUMAN_REQUIRED));
    assert!(!err_msg.contains("sk-1234567890abcdef123456"));
    assert!(!err_msg.contains("010-9876-5432"));
    assert!(!err_msg.contains("900101-1234567"));

    let before = AxTreeNode::new(NodeData::new("root").with_resource_id("root"));
    let mut sensitive_node = NodeData::new("item");
    sensitive_node.label = "010-9876-5432".to_string();
    let mut rrn_node = NodeData::new("rrn");
    rrn_node.label = "900101-1234567".to_string();
    let after =
        AxTreeNode::new(NodeData::new("root").with_resource_id("root")).with_children(vec![
            AxTreeNode::new(sensitive_node),
            AxTreeNode::new(rrn_node),
        ]);

    let diff = ScreenTreeDiff::diff(&before, &after);
    let compact = diff.render_compact();
    assert!(!compact.contains("010-9876-5432"));
    assert!(!compact.contains("900101-1234567"));
    assert!(compact.contains("[REDACTED:PHONE]"));
    assert!(compact.contains("[REDACTED:RRN]"));
}

#[test]
fn diff_detects_child_order_and_id_changes_deterministically() {
    let child = |id: &str, text: &str| AxTreeNode::new(NodeData::new(text).with_resource_id(id));
    let before = AxTreeNode::new(NodeData::new("root"))
        .with_children(vec![child("a", "1"), child("b", "2")]);
    let reordered = AxTreeNode::new(NodeData::new("root"))
        .with_children(vec![child("b", "2"), child("a", "1")]);
    let diff = ScreenTreeDiff::diff(&before, &reordered);
    assert!(diff.root_changed);
    assert!(!diff.is_empty());

    let renamed = AxTreeNode::new(NodeData::new("root"))
        .with_children(vec![child("a_new", "1"), child("b", "2")]);
    let diff_id = ScreenTreeDiff::diff(&before, &renamed);
    assert_eq!(diff_id.removed.len(), 1);
    assert_eq!(diff_id.added.len(), 1);
}

#[test]
fn tree_bounds_and_deep_traversal_work_without_stack_overflow() {
    let depth = 5_000;
    let mut node = AxTreeNode::new(NodeData {
        package: "com.kakaobank.app".to_string(),
        ..NodeData::new("leaf")
    });
    for _ in 0..depth {
        node = AxTreeNode::new(NodeData::new("node")).with_children(vec![node]);
    }
    let verdict = SensitiveScreenGuard::evaluate_tree(&node);
    assert!(verdict.is_halted());
    assert_eq!(verdict.categories(), vec![SensitiveCategory::Payment]);

    let bounded_err = SensitiveScreenGuard::try_evaluate_tree(
        &node,
        DiffLimits {
            max_nodes: 100,
            max_depth: 100,
        },
    )
    .expect_err("bounded traversal must fail");
    assert!(matches!(
        bounded_err,
        DiffError::MaxDepthExceeded { .. } | DiffError::MaxNodesExceeded { .. }
    ));

    let diff_err = ScreenTreeDiff::try_diff(
        &node,
        &node,
        DiffLimits {
            max_nodes: 10,
            max_depth: 10,
        },
    )
    .expect_err("bounded diff must fail");
    assert!(matches!(
        diff_err,
        DiffError::MaxDepthExceeded { .. } | DiffError::MaxNodesExceeded { .. }
    ));
}

type Bounds = (i32, i32, i32, i32);

fn text(text: &str, bounds: Bounds) -> AxTreeNode {
    AxTreeNode::new(NodeData::new(text).with_bounds(bounds))
}

fn view(clickable: bool, children: Vec<AxTreeNode>) -> AxTreeNode {
    AxTreeNode::new(NodeData { clickable, ..NodeData::default() }).with_children(children)
}

/// Texts of 48 px letters on one line, `gap` px apart.
fn line(texts: &[&str], y: i32, gap: i32) -> Vec<AxTreeNode> {
    let mut x = 40;
    texts
        .iter()
        .map(|t| {
            let width = 48 * t.chars().count() as i32;
            let node = text(t, (x, y, width, 60));
            x += width + gap;
            node
        })
        .collect()
}

#[test]
fn a_keyword_drawn_in_pieces_halts() {
    for pieces in [
        &["결", "제"][..],
        &["결", "제하기"],
        &["카드로 결", "제"],
        &["송", "금"],
        &["이", "체"],
        &["입", "금"],
        &["비밀", "번호"],
        &["충", "전", "하기"],
        &["보안", "코드"],
        &["지", "문"],
        &["Touch", "ID"],
        &["Face", "ID"],
        &["Check", "out"],
        &["Send", "money"],
        &["One-time", "code"],
        &["P", "I", "N"],
    ] {
        let unplaced = pieces.iter().map(|t| AxTreeNode::new(NodeData::new(*t))).collect();
        for (how, tree) in [
            ("touching", view(false, line(pieces, 900, 4))),
            ("in one button", view(true, line(pieces, 900, 200))),
            ("in one button, nested", view(true, vec![view(false, line(pieces, 900, 200))])),
            ("without positions", view(false, unplaced)),
        ] {
            let tree = view(false, vec![text("안녕하세요", (40, 100, 400, 60)), tree]);
            assert!(SensitiveScreenGuard::evaluate_tree(&tree).is_halted(), "{pieces:?} {how}");
        }
    }
}

#[test]
fn unrelated_neighbours_do_not_make_a_keyword() {
    let rows = |rows: &[&[&str]]| -> Vec<AxTreeNode> {
        rows.iter()
            .enumerate()
            .map(|(i, texts)| view(true, line(texts, 200 + 120 * i as i32, 300)))
            .collect()
    };
    let screens = [
        ("body data", line(&["나이", "체중", "체온", "키"], 300, 60)),
        ("body data, touching", line(&["나이", "체중"], 300, 0)),
        ("week", line(&["월", "화", "수", "목", "금", "토", "일"], 300, 90)),
        ("schedule", line(&["생방송", "금", "8:00"], 300, 60)),
        ("shipping fee", line(&["배송", "금액", "무료"], 300, 0)),
        ("this week", line(&["이번 주", "문서", "이번 주", "문의"], 300, 0)),
        ("series", line(&["완결", "제품", "제목"], 300, 0)),
        ("settings", rows(&[&["보안"], &["문자"], &["비밀"], &["번호"], &["화면", "밝기"]])),
        ("list", rows(&[&["친구", "매일 연락"], &["와이파이", "체크"], &["Check", "In"]])),
        ("columns", [line(&["대결", "결과"], 300, 0), line(&["제품", "금액"], 400, 0)].concat()),
        ("tabs", ["P", "I", "N"].map(|t| view(true, vec![text(t, (0, 0, 40, 40))])).into()),
    ];
    for (name, children) in screens {
        let verdict = SensitiveScreenGuard::evaluate_tree(&view(false, children));
        assert!(!verdict.is_halted(), "{name}: {verdict:?}");
    }
    // A flat list without positions is a whole screen, not one line.
    let labels = ["보안", "문자", "이", "체중", "Face", "ID", "송", "금", "홈"];
    let flat = labels.map(|t| AxTreeNode::new(NodeData::new(t))).into();
    assert!(!SensitiveScreenGuard::evaluate_tree(&view(false, flat)).is_halted());
}
