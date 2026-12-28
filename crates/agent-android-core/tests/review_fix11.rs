//! A receipt is bound to the screen it was given for, not only to the request and the app.
//!
//! Contract
//!
//! Fields. An `ApprovalReceipt` carries `screen_digest`: a keyed digest (HMAC-SHA256) of
//! `agent-android.approval-screen.v1` over the screen the gate judged when it asked for
//! approval. That screen is `shown`: the target's name, then every text, description and hidden
//! digest of the app, ticks left out, in the order the tree draws them. A target named by a
//! selector, label or ref is the first match of that name, so a button keeps its place in a row
//! or a dialog. The recipient and the sum are texts of that screen. The digest is stored on the
//! card and copied into the receipt; the MAC covers it. A card asked for without a screen (a
//! hand-made card, or one whose screen could not be read) carries no digest.
//!
//! Comparison. Before a press that presents a receipt, the screen is read again and digested the
//! same way. Equal digests: the receipt stands. A clock, a battery, an animation frame or a tick
//! (`shown` already drops those) does not change the digest, so the same screen still passes.
//! Anything else, a recipient, a sum, a row that moved, a dialog that replaced the screen, does
//! not. The press is not sent. The error is `APPROVAL_RECEIPT_REQUIRED` and names what changed:
//! `shown` of the approved screen against `shown` of the screen now, the lines that came and the
//! lines that went. The same call also opens a new card for the screen now, so the next approval
//! is of that screen.
//!
//! Lifetime. A receipt is still single-use and still expires with the card (30s, and never past
//! the card). A receipt minted before this field existed has no `screen_digest`: it is refused
//! with `APPROVAL_RECEIPT_NO_SCREEN`, "This approval has no screen.", and nothing is pressed. It
//! is not burned, so it cannot be retried into a press either. Two programs that share one
//! runtime share the cards, and a process started again reads the same file: the digest is on
//! the card, so both still compare it.

use std::sync::Arc;
use std::time::Duration;

use agent_android_core::policy::ApprovalPolicyMode;
use agent_android_core::{
    AndroidAction, AndroidClient, ApprovalDecisionKind, ApprovalReceipt, MockAndroidBackend,
    ScriptRunOptions, run_script,
};
use serde_json::{Value, json};
use tempfile::TempDir;

const APP: &str = "com.example.shop";

struct Device {
    client: AndroidClient,
    backend: Arc<MockAndroidBackend>,
    runtime: TempDir,
}

fn node(class: &str, attrs: &str, [x1, y1, x2, y2]: [i32; 4]) -> String {
    format!(
        r#"<node class="android.widget.{class}" package="{APP}" enabled="true" {attrs} bounds="[{x1},{y1}][{x2},{y2}]" />"#
    )
}

fn text(label: &str, y: i32) -> String {
    node(
        "TextView",
        &format!(r#"text="{label}""#),
        [40, y, 640, y + 80],
    )
}

fn button(label: &str, [x1, y1, x2, y2]: [i32; 4]) -> String {
    node(
        "Button",
        &format!(r#"text="{label}" clickable="true""#),
        [x1, y1, x2, y2],
    )
}

const WIDE: [i32; 4] = [40, 900, 1040, 1000];

fn client_on(backend: &Arc<MockAndroidBackend>, runtime: &TempDir) -> AndroidClient {
    AndroidClient::with_backend(
        backend.clone(),
        Some("REVIEW-FIX11".into()),
        true,
        false,
        false,
        None,
        runtime.path().to_path_buf(),
    )
    .with_approval_mode(ApprovalPolicyMode::BrokerRequired)
}

impl Device {
    fn new() -> Self {
        let backend = Arc::new(MockAndroidBackend::new());
        backend.state.lock().unwrap().foreground_package = APP.into();
        let runtime = TempDir::new().unwrap();
        Self {
            client: client_on(&backend, &runtime),
            backend,
            runtime,
        }
    }

    fn show(&self, nodes: &str) {
        self.backend.state.lock().unwrap().custom_ax_xml =
            Some(format!(r#"<hierarchy rotation="0">{nodes}</hierarchy>"#));
    }

    fn presses(&self) -> usize {
        self.backend.state.lock().unwrap().action_log.len()
    }

    /// Ask, approve, and take the receipt, on the screen that is up.
    async fn approve(&self, value: &Value) -> ApprovalReceipt {
        let mut value = value.clone();
        value["session_key"] = json!("sess");
        let action: AndroidAction = serde_json::from_value(value).unwrap();
        let err = self.client.act(&action).await.unwrap_err();
        assert_eq!(err.code(), "APPROVAL_RECEIPT_REQUIRED", "{err}");
        let card_id = err.to_json_envelope()["details"]["card_id"]
            .as_str()
            .expect("card_id")
            .to_string();
        self.client
            .approval_broker()
            .decide(
                &card_id,
                ApprovalDecisionKind::AllowOnce,
                "operator",
                None,
            )
            .unwrap();
        self.client
            .approval_broker()
            .issue_receipt_for_card(&card_id, APP, 0)
            .unwrap()
    }

    async fn act(&self, mut value: Value, receipt: &ApprovalReceipt) -> Result<Value, String> {
        tokio::time::sleep(Duration::from_millis(60)).await;
        value["session_key"] = json!("sess");
        value["approval_receipt"] = serde_json::to_value(receipt).unwrap();
        let action: AndroidAction = serde_json::from_value(value).unwrap();
        self.client.act(&action).await.map_err(|e| {
            let envelope = e.to_json_envelope();
            format!(
                "{} | {} | {}",
                e.code(),
                e,
                envelope["details"]
            )
        })
    }
}

/// A transfer: who is paid, how much, and the button that sends it.
fn transfer(who: &str, sum: &str) -> String {
    text("받는 분", 200) + &text(who, 300) + &text(sum, 500) + &button("송금", WIDE)
}

fn tap_send() -> Value {
    json!({"action": "tap", "selector": "송금"})
}

/// The screen the receipt was given for is gone: the press is not sent, and the error says what
/// changed and asks for that screen.
#[tokio::test]
async fn a_receipt_does_not_press_a_screen_it_was_not_given_for() {
    let device = Device::new();
    let approved = transfer("김민수", "₩50,000");
    device.show(&approved);
    let receipt = device.approve(&tap_send()).await;
    assert!(
        !receipt.screen_digest.is_empty(),
        "a receipt of a judged screen carries its digest"
    );

    let cases = [
        ("other recipient", transfer("이영희", "₩50,000"), "이영희"),
        ("other sum", transfer("김민수", "₩900,000"), "900,000"),
        (
            "rows traded",
            text("Lee", 200)
                + &text("₩900,000", 280)
                + &button("Pay", [760, 200, 1040, 280])
                + &text("Kim", 400)
                + &text("₩1,000", 480)
                + &button("송금", [760, 400, 1040, 480]),
            "Lee",
        ),
        ("dialog", button("확인", WIDE) + &text("정말 송금할까요?", 400), "확인"),
    ];
    for (name, screen, gone_in) in cases {
        device.show(&screen);
        let before = device.presses();
        let got = device.act(tap_send(), &receipt).await;
        let err = got.expect_err(name);
        assert!(err.starts_with("APPROVAL_RECEIPT_REQUIRED"), "{name}: {err}");
        assert!(
            err.contains(gone_in) || err.contains("김민수") || err.contains("50,000"),
            "{name}: the error does not say what changed: {err}"
        );
        assert_eq!(device.presses(), before, "{name} was pressed");
    }

    // A clock in the app stays part of the screen (D10), so a different one asks again.
    let before = device.presses();
    device.show(&(approved + &text("15:02", 40)));
    let got = device.act(tap_send(), &receipt).await;
    assert!(got.is_err(), "a different clock is another screen: {got:?}");
    assert_eq!(device.presses(), before);
}

/// Every way of pressing is held to the same screen.
#[tokio::test]
async fn every_press_is_held_to_the_screen_of_its_receipt() {
    let pay = text("결제 금액", 200) + &text("₩1,000", 320) + &button("결제하기", WIDE);
    let other = text("결제 금액", 200) + &text("₩900,000", 320) + &button("결제하기", WIDE);
    let presses = [
        ("tap", json!({"action": "tap", "selector": "결제하기"})),
        ("key", json!({"action": "press_key", "key": "enter"})),
        ("uhid key", json!({"action": "uhid_key", "key": "enter"})),
        (
            "type submit",
            json!({"action": "type_text", "text": "x", "submit": true}),
        ),
        (
            "swipe",
            json!({"action": "swipe", "x": 100, "y": 950, "x2": 1000, "y2": 950}),
        ),
        (
            "mouse",
            json!({"action": "uhid_mouse", "x": 540, "y": 950, "button": "left"}),
        ),
    ];
    for (name, value) in presses {
        let device = Device::new();
        device.show(&pay);
        let receipt = device.approve(&value).await;
        device.show(&other);
        let got = device.act(value, &receipt).await;
        let err = got.expect_err(name);
        assert!(
            err.starts_with("APPROVAL_RECEIPT_REQUIRED"),
            "{name}: {err}"
        );
        assert!(err.contains("900,000"), "{name}: {err}");
        assert_eq!(device.presses(), 0, "{name} was pressed");
    }
}

/// A receipt minted by hand, with no screen on it, is refused by name and presses nothing.
#[tokio::test]
async fn a_receipt_without_a_screen_is_refused() {
    let device = Device::new();
    device.show(&transfer("김민수", "₩50,000"));
    let value = tap_send();
    let mut asked = value.clone();
    asked["session_key"] = json!("sess");
    let action: AndroidAction = serde_json::from_value(asked).unwrap();
    let broker = device.client.approval_broker();
    let card = broker.request_approval(
        "sess",
        "REVIEW-FIX11",
        "",
        &action.action,
        &serde_json::to_value(&action).unwrap(),
        "Approve",
        Some(60),
        false,
    );
    broker
        .decide(&card.card_id, ApprovalDecisionKind::AllowOnce, "operator", None)
        .unwrap();
    let receipt = broker.issue_receipt_for_card(&card.card_id, APP, 0).unwrap();
    assert!(receipt.screen_digest.is_empty());
    let got = device.act(value, &receipt).await;
    let err = got.expect_err("old receipt");
    assert!(err.starts_with("APPROVAL_RECEIPT_NO_SCREEN"), "{err}");
    assert!(err.contains("no screen"), "{err}");
    assert_eq!(device.presses(), 0);
}

/// Two programs share one runtime file, and a program started again reads the same cards: the
/// screen of the receipt is checked either way.
#[tokio::test]
async fn two_programs_and_a_restart_keep_the_screen_of_the_receipt() {
    let backend = Arc::new(MockAndroidBackend::new());
    backend.state.lock().unwrap().foreground_package = APP.into();
    let runtime = TempDir::new().unwrap();
    let first = client_on(&backend, &runtime);
    let screen = transfer("김민수", "₩50,000");
    backend.state.lock().unwrap().custom_ax_xml =
        Some(format!(r#"<hierarchy rotation="0">{screen}</hierarchy>"#));
    let err = first
        .act(&AndroidAction {
            action: "tap".into(),
            selector: Some(json!("송금")),
            session_key: Some("sess".into()),
            ..Default::default()
        })
        .await
        .unwrap_err();
    let card_id = err.to_json_envelope()["details"]["card_id"]
        .as_str()
        .unwrap()
        .to_string();

    // A second program, sharing the file, approves it.
    let second = client_on(&backend, &runtime);
    second
        .approval_broker()
        .decide(&card_id, ApprovalDecisionKind::AllowOnce, "operator", None)
        .unwrap();
    let receipt = second
        .approval_broker()
        .issue_receipt_for_card(&card_id, APP, 0)
        .unwrap();

    // The first program is started again, and the screen has changed.
    drop(first);
    let restarted = client_on(&backend, &runtime);
    backend.state.lock().unwrap().custom_ax_xml = Some(format!(
        r#"<hierarchy rotation="0">{}</hierarchy>"#,
        transfer("이영희", "₩50,000")
    ));
    tokio::time::sleep(Duration::from_millis(60)).await;
    let err = restarted
        .act(&AndroidAction {
            action: "tap".into(),
            selector: Some(json!("송금")),
            session_key: Some("sess".into()),
            approval_receipt: Some(receipt),
            ..Default::default()
        })
        .await
        .unwrap_err();
    assert_eq!(err.code(), "APPROVAL_RECEIPT_REQUIRED");
    let message = err.to_string();
    assert!(
        message.contains("이영희") || message.contains("김민수"),
        "{message}"
    );
    assert_eq!(backend.state.lock().unwrap().action_log.len(), 0);
}

/// A script and a batch press through the same gate.
#[tokio::test]
async fn a_script_and_a_batch_do_not_press_another_screen() {
    let device = Device::new();
    device.show(&transfer("김민수", "₩50,000"));
    let step = json!({"action": "tap", "selector": "송금"});
    let receipt = device.approve(&step).await;
    device.show(&transfer("이영희", "₩50,000"));

    let mut step = step;
    step["session_key"] = json!("sess");
    step["approval_receipt"] = serde_json::to_value(&receipt).unwrap();
    let batch = device
        .client
        .batch(&[step], None, false, false, false, None, Some("sess"))
        .await
        .unwrap();
    let batch_text = batch.to_string();
    assert!(
        batch_text.contains("APPROVAL_RECEIPT_REQUIRED"),
        "{batch_text}"
    );

    let code = format!(
        "android.act({})",
        serde_json::to_string(&json!({
            "action": "tap",
            "selector": "송금",
            "approval_receipt": receipt,
        }))
        .unwrap()
    );
    let ran = run_script(
        Arc::new(client_on(&device.backend, &device.runtime)),
        code,
        ScriptRunOptions {
            session_key: Some("sess".into()),
            ..Default::default()
        },
    )
    .await;
    let ran_text = format!("{ran:?}");
    assert!(
        ran_text.contains("APPROVAL_RECEIPT_REQUIRED"),
        "{ran_text}"
    );
    assert_eq!(device.presses(), 0);
}
