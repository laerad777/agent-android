//! Normal changes between an approval and a press, in the categories of the integration review:
//! 159 generated pairs. Before D10, 60 were asked again; after D10 the ones that carry a time,
//! date or day count ask again. Explicit passive second/minute countdowns can tick, but the same
//! change on an actionable control must ask again.

use std::sync::Arc;

use agent_android_core::policy::ApprovalPolicyMode;
use agent_android_core::{AndroidAction, AndroidClient, ApprovalDecisionKind, MockAndroidBackend};
use serde_json::{Value, json};
use tempfile::TempDir;

const APP: &str = "com.example.shop";
const W: [i32; 4] = [40, 900, 1040, 1000];

fn node(class: &str, attrs: &str, [x1, y1, x2, y2]: [i32; 4]) -> String {
    format!(
        r#"<node class="android.widget.{class}" package="{APP}" enabled="true" {attrs} bounds="[{x1},{y1}][{x2},{y2}]" />"#
    )
}

fn bar(pkg: &str, attrs: &str) -> String {
    format!(
        r#"<node class="android.widget.TextView" package="{pkg}" enabled="true" {attrs} bounds="[40,10][400,80]" />"#
    )
}

fn base(body: &str) -> String {
    body.to_string()
        + &node("TextView", r#"text="결제 금액""#, [40, 200, 640, 280])
        + &node("TextView", r#"text="₩50,000""#, [40, 500, 640, 580])
        + &node("Button", r#"text="송금" clickable="true""#, W)
}

struct Device {
    client: AndroidClient,
    backend: Arc<MockAndroidBackend>,
    _runtime: TempDir,
}

impl Device {
    fn new() -> Self {
        let runtime = TempDir::new().unwrap();
        let backend = Arc::new(MockAndroidBackend::new());
        backend.state.lock().unwrap().foreground_package = APP.into();
        let client = AndroidClient::with_backend(
            backend.clone(),
            Some("NORMAL-CHANGES".into()),
            true,
            false,
            false,
            None,
            runtime.path().to_path_buf(),
        )
        .with_approval_mode(ApprovalPolicyMode::BrokerRequired);
        Self {
            client,
            backend,
            _runtime: runtime,
        }
    }

    fn show(&self, nodes: &str) {
        self.backend.state.lock().unwrap().custom_ax_xml =
            Some(format!(r#"<hierarchy rotation="0">{nodes}</hierarchy>"#));
    }
}

fn tap() -> Value {
    json!({"action": "tap", "selector": "송금"})
}

async fn asked_again(a: &str, b: &str) -> bool {
    let device = Device::new();
    device.show(a);
    let value = tap();
    // The first ask opens a card on A.
    let action: AndroidAction = serde_json::from_value(value.clone()).unwrap();
    let err = device.client.act(&action).await.unwrap_err();
    let card = err.to_json_envelope()["details"]["card_id"]
        .as_str()
        .unwrap_or_else(|| panic!("no card: {err}"))
        .to_string();
    let broker = device.client.approval_broker();
    broker
        .decide(&card, ApprovalDecisionKind::AllowOnce, "operator", None)
        .unwrap();
    let receipt = broker.issue_receipt_for_card(&card, APP, 0).unwrap();
    device.show(b);
    let mut value = value;
    value["session_key"] = json!("sess");
    value["approval_receipt"] = serde_json::to_value(receipt).unwrap();
    let action: AndroidAction = serde_json::from_value(value).unwrap();
    device
        .client
        .act(&action)
        .await
        .is_err_and(|e| e.code() == "APPROVAL_RECEIPT_REQUIRED")
}

#[tokio::test]
async fn normal_changes_between_approval_and_press() {
    let mut cases: Vec<(String, String)> = Vec::new();
    // 39 pressed before: system bar clock and battery (12), in-app clock (15), countdown in its own
    // text (12). Only the bar and explicit second/minute countdowns stay out now.
    for i in 0..8 {
        cases.push((
            bar(
                "com.android.systemui",
                &format!(
                    r#"resource-id="com.android.systemui:id/clock" text="{}:{:02}""#,
                    12 + i,
                    34
                ),
            ) + &base(""),
            bar(
                "com.android.systemui",
                &format!(
                    r#"resource-id="com.android.systemui:id/clock" text="{}:{:02}""#,
                    12 + i,
                    35
                ),
            ) + &base(""),
        ));
    }
    for i in 0..4 {
        cases.push((
            bar(
                "com.android.systemui",
                &format!(
                    r#"resource-id="com.android.systemui:id/battery" text="{}%""#,
                    80 - i
                ),
            ) + &base(""),
            bar(
                "com.android.systemui",
                &format!(
                    r#"resource-id="com.android.systemui:id/battery" text="{}%""#,
                    79 - i
                ),
            ) + &base(""),
        ));
    }
    for i in 0..15 {
        cases.push((
            base(&node(
                "TextView",
                &format!(r#"text="14:{:02}""#, i),
                [40, 320, 300, 380],
            )),
            base(&node(
                "TextView",
                &format!(r#"text="14:{:02}""#, i + 1),
                [40, 320, 300, 380],
            )),
        ));
    }
    for (a, b) in [
        ("30분 남음", "29분 남음"),
        ("2시간 남음", "1시간 남음"),
        ("1분 남음", "0분 남음"),
        ("30일 후 자동결제", "1일 후 자동결제"),
        ("30일 후", "1일 후"),
        ("7일 남음", "6일 남음"),
        ("expires in 30 days", "expires in 1 day"),
        ("2026-12-25", "2026-12-28"),
        ("06:00", "23:00"),
        ("오전 9:00", "오후 6:00"),
        ("7일 후", "1일 후"),
        ("30일 후 결제 예정", "1일 후 결제 예정"),
    ] {
        cases.push((
            base(&node(
                "TextView",
                &format!(r#"text="{a}""#),
                [40, 320, 600, 380],
            )),
            base(&node(
                "TextView",
                &format!(r#"text="{b}""#),
                [40, 320, 600, 380],
            )),
        ));
    }
    // 60 pressed before: relative age in the past (20), textless animation (20), picture only (20).
    for i in 0..20 {
        cases.push((
            base(&node(
                "TextView",
                &format!(r#"text="{i}분 전""#),
                [40, 320, 300, 380],
            )),
            base(&node(
                "TextView",
                &format!(r#"text="{}분 전""#, i + 1),
                [40, 320, 300, 380],
            )),
        ));
    }
    for i in 0..20 {
        let y = 320 + i;
        cases.push((
            base(&node("View", "", [40, y, 300, y + 20])),
            base(&node("View", "", [40, y + 1, 300, y + 21])),
        ));
    }
    for _ in 0..20 {
        // A picture-only change is the same tree; the digest does not see pixels.
        cases.push((base(""), base("")));
    }
    // 60 asked before and after: battery or percent in the app (12), progress (3), image
    // description appearing (12), loading text going away (6), rotating notice (6), typing marks
    // appearing (6), viewers or stock (6), and countdown text on the button (all 9).
    for i in 0..12 {
        cases.push((
            base(&node(
                "TextView",
                &format!(r#"text="배터리 {}%""#, 80 - i),
                [40, 320, 300, 380],
            )),
            base(&node(
                "TextView",
                &format!(r#"text="배터리 {}%""#, 79 - i),
                [40, 320, 300, 380],
            )),
        ));
    }
    for i in 0..3 {
        cases.push((
            base(&node(
                "TextView",
                &format!(r#"text="진행 {}%""#, 50 + i),
                [40, 320, 300, 380],
            )),
            base(&node(
                "TextView",
                &format!(r#"text="진행 {}%""#, 51 + i),
                [40, 320, 300, 380],
            )),
        ));
    }
    for i in 0..12 {
        cases.push((
            base(&node("ImageView", "", [40, 320, 140, 420])),
            base(&node(
                "ImageView",
                &format!(r#"content-desc="사진 {i}""#),
                [40, 320, 140, 420],
            )),
        ));
    }
    for i in 0..6 {
        cases.push((
            base(&node(
                "TextView",
                &format!(r#"text="불러오는 중 {i}""#),
                [40, 320, 400, 380],
            )),
            base(""),
        ));
    }
    for i in 0..6 {
        cases.push((
            base(&node(
                "TextView",
                &format!(r#"text="공지 {i}""#),
                [40, 320, 400, 380],
            )),
            base(&node(
                "TextView",
                &format!(r#"text="공지 {}""#, i + 1),
                [40, 320, 400, 380],
            )),
        ));
    }
    for i in 0..6 {
        cases.push((
            base(&node(
                "TextView",
                &format!(r#"text="Mina {i}""#),
                [40, 320, 400, 380],
            )),
            base(&node(
                "TextView",
                &format!(r#"text="Mina {i} is typing...""#),
                [40, 320, 400, 380],
            )),
        ));
    }
    for i in 0..3 {
        cases.push((
            base(""),
            base(&node(
                "TextView",
                &format!(r#"text="{}명 보는 중""#, 10 + i),
                [40, 320, 400, 380],
            )),
        ));
        cases.push((
            base(""),
            base(&node(
                "TextView",
                &format!(r#"text="{}개 남음""#, 10 - i),
                [40, 320, 400, 380],
            )),
        ));
    }
    let first_button = cases.len();
    for _ in 0..9 {
        let b = |label: String| {
            node("TextView", r#"text="결제 금액""#, [40, 200, 640, 280])
                + &node("TextView", r#"text="₩50,000""#, [40, 500, 640, 580])
                + &node("Button", &format!(r#"text="{label}" clickable="true""#), W)
        };
        cases.push((
            b("송금 00:59 left".to_string()),
            b("송금 00:58 left".to_string()),
        ));
    }
    assert_eq!(cases.len(), 159);
    let mut asked = 0usize;
    for (i, (a, b)) in cases.iter().enumerate() {
        let again = asked_again(a, b).await;
        if i >= first_button {
            assert!(again, "button case {} did not ask", i - first_button + 1);
        }
        asked += usize::from(again);
    }
    // Two explicit passive minute countdowns now tick, unlike the nine actionable ones.
    assert_eq!(asked, 85, "asked again {asked}/159");
}
