//! An approval of one screen presses no other: what the integration review got through.

use std::path::Path;
use std::process::Command;
use std::sync::Arc;
use std::time::Duration;

use agent_android_core::policy::ApprovalPolicyMode;
use agent_android_core::{
    AndroidAction, AndroidClient, ApprovalDecisionKind, ApprovalReceipt, FillSecretRequest,
    InMemorySecretProvider, MockAndroidBackend, ObserveOptions,
};
use agent_android_protocol::AxBounds;
use serde_json::{Value, json};
use tempfile::TempDir;

const APP: &str = "com.example.shop";
const WIDE: [i32; 4] = [40, 900, 1040, 1000];

fn node_of(package: &str, class: &str, attrs: &str, [x1, y1, x2, y2]: [i32; 4]) -> String {
    format!(
        r#"<node class="android.widget.{class}" package="{package}" enabled="true" {attrs} bounds="[{x1},{y1}][{x2},{y2}]" />"#
    )
}

fn node(class: &str, attrs: &str, bounds: [i32; 4]) -> String {
    node_of(APP, class, attrs, bounds)
}

fn text(label: &str, y: i32) -> String {
    node(
        "TextView",
        &format!(r#"text="{label}""#),
        [40, y, 640, y + 80],
    )
}

fn button(label: &str, bounds: [i32; 4]) -> String {
    node(
        "Button",
        &format!(r#"text="{label}" clickable="true""#),
        bounds,
    )
}

struct Device {
    client: AndroidClient,
    backend: Arc<MockAndroidBackend>,
    _runtime: Option<TempDir>,
}

impl Device {
    fn new() -> Self {
        let runtime = TempDir::new().unwrap();
        let mut device = Self::on(runtime.path());
        device._runtime = Some(runtime);
        device
    }

    fn on(runtime: &Path) -> Self {
        let backend = Arc::new(MockAndroidBackend::new());
        backend.state.lock().unwrap().foreground_package = APP.into();
        let secrets = InMemorySecretProvider::new();
        secrets.insert("shop", "correct-horse-battery").unwrap();
        secrets.bind("shop", &[APP]).unwrap();
        let client = AndroidClient::with_backend(
            backend.clone(),
            Some("REVIEW-INT".into()),
            true,
            false,
            false,
            None,
            runtime.to_path_buf(),
        )
        .with_approval_mode(ApprovalPolicyMode::BrokerRequired)
        .with_secret_provider(Arc::new(secrets));
        Self {
            client,
            backend,
            _runtime: None,
        }
    }

    fn show(&self, nodes: &str) {
        self.backend.state.lock().unwrap().custom_ax_xml =
            Some(format!(r#"<hierarchy rotation="0">{nodes}</hierarchy>"#));
    }

    /// Presses that reached the device; closing a banner or a keyboard is none.
    fn presses(&self) -> usize {
        let log = self.backend.state.lock().unwrap().action_log.clone();
        log.iter()
            .filter(|sent| sent["action"] != "collapse_statusbar" && sent["keycode"] != 111)
            .count()
    }

    async fn act(&self, value: &Value, receipt: Option<&ApprovalReceipt>) -> Result<(), Value> {
        tokio::time::sleep(Duration::from_millis(60)).await;
        let mut value = value.clone();
        value["session_key"] = json!("sess");
        if let Some(receipt) = receipt {
            value["approval_receipt"] = serde_json::to_value(receipt).unwrap();
        }
        let action: AndroidAction = serde_json::from_value(value).unwrap();
        self.client
            .act(&action)
            .await
            .map(drop)
            .map_err(|e| e.to_json_envelope())
    }

    async fn ask(&self, value: &Value) -> String {
        let refused = self.act(value, None).await.unwrap_err();
        refused["details"]["card_id"]
            .as_str()
            .unwrap_or_else(|| panic!("no card: {refused}"))
            .to_string()
    }

    fn approve(&self, card: &str, epoch: u64) -> ApprovalReceipt {
        let broker = self.client.approval_broker();
        broker
            .decide(card, ApprovalDecisionKind::AllowOnce, "operator", None)
            .unwrap();
        broker.issue_receipt_for_card(card, APP, epoch).unwrap()
    }

    /// Approve `value` on `first`, then press it with that receipt while `second` is up.
    async fn swapped(&self, value: &Value, first: &str, second: &str) -> Result<(), Value> {
        self.show(first);
        let receipt = self.approve(&self.ask(value).await, 0);
        self.show(second);
        self.act(value, Some(&receipt)).await
    }
}

/// A choice, the focus, a row or a system dialog can change where a press goes without a word of
/// the screen changing.
#[tokio::test]
async fn the_same_words_with_another_meaning_are_not_pressed() {
    let choice = |first: bool| {
        let radio = |name: &str, y: i32, on: bool| {
            node(
                "RadioButton",
                &format!(r#"text="{name}" checkable="true" checked="{on}""#),
                [40, y, 1040, y + 80],
            )
        };
        radio("생활비 통장", 300, first) + &radio("전세 통장", 400, !first) + &button("송금", WIDE)
    };
    let ticked = |on: bool| {
        node(
            "CheckBox",
            &format!(r#"checkable="true" checked="{on}""#),
            [40, 300, 120, 380],
        ) + &text("원본도 삭제", 300)
            + &button("삭제", WIDE)
    };
    let focus = |first: bool| {
        let to = |name: &str, y: i32, on: bool| {
            node(
                "Button",
                &format!(r#"text="{name}에게 송금" clickable="true" focused="{on}""#),
                [40, y, 1040, y + 100],
            )
        };
        to("김민수", 500, first) + &to("이영희", 700, !first)
    };
    let rows = |top: i32| -> String {
        ["김민수", "이영희", "박철수"]
            .iter()
            .zip(0..)
            .map(|(who, i)| {
                let y = top + 200 * i;
                text(who, y) + &button("송금", [760, y, 1040, y + 100])
            })
            .collect()
    };
    let icon = |id: &str| {
        text("보관함", 300)
            + &node(
                "ImageButton",
                &format!(r#"resource-id="{APP}:id/{id}" clickable="true""#),
                WIDE,
            )
            + &button("송금", [40, 1100, 1040, 1200])
    };
    let dialog = text("사진을 삭제할까요?", 700) + &button("삭제", WIDE);
    let dialog_only = dialog.clone();
    let covered_whole = dialog.clone()
        + &node_of(
            "com.android.systemui",
            "Button",
            r#"text="모두 지우기" clickable="true""#,
            [0, 700, 1080, 1300],
        );
    let covered = dialog.clone()
        + &node_of(
            "com.android.systemui",
            "Button",
            r#"text="삭제" clickable="true""#,
            [500, 930, 600, 970],
        );
    for (value, first, second) in [
        (
            json!({"action": "tap", "selector": "송금"}),
            choice(true),
            choice(false),
        ),
        (
            json!({"action": "tap", "selector": "삭제"}),
            ticked(false),
            ticked(true),
        ),
        (
            json!({"action": "press_key", "key": "enter"}),
            focus(true),
            focus(false),
        ),
        (
            json!({"action": "tap", "x": 900, "y": 650}),
            rows(400),
            rows(600),
        ),
        (
            json!({"action": "swipe", "x": 780, "y": 650, "x2": 1030, "y2": 650}),
            rows(400),
            rows(600),
        ),
        (
            json!({"action": "tap", "x": 540, "y": 950}),
            dialog,
            covered,
        ),
        (
            json!({"action": "tap", "x": 540, "y": 950}),
            icon("delete_one"),
            icon("delete_all"),
        ),
        (
            json!({"action": "tap", "selector": "삭제"}),
            dialog_only.clone(),
            covered_whole,
        ),
    ] {
        let device = Device::new();
        let got = device.swapped(&value, &first, &second).await;
        assert!(got.is_err(), "{value} was pressed on another screen");
        assert_eq!(device.presses(), 0, "{value}");
    }
}

/// CALL dials whatever number is up.
#[tokio::test]
async fn a_dangerous_key_is_approved_for_one_screen() {
    let dial = |number: &str| text(number, 300) + &button("통화", WIDE);
    let device = Device::new();
    let value = json!({"action": "press_key", "key": "5"});
    let got = device
        .swapped(&value, &dial("010-1111-2222"), &dial("060-999-0000"))
        .await;
    assert!(got.is_err());
    assert_eq!(device.presses(), 0);
}

/// The screen read again after a banner or a keyboard holds no risky word, and is still not the one
/// that was approved.
#[tokio::test]
async fn a_receipt_does_not_press_another_screen_behind_a_banner_or_keyboard() {
    let hierarchy = |nodes: &str| format!(r#"<hierarchy rotation="0">{nodes}</hierarchy>"#);
    let approved = text("받는 분 김민수", 300) + &text("₩50,000", 500) + &button("송금", WIDE);
    let other = text("앨범을 모두에게 공개합니다", 300) + &button("확인", WIDE);
    for (value, keyboard) in [
        (
            json!({"action": "tap", "x": 540, "y": 950, "banner_guard": true}),
            false,
        ),
        (
            json!({"action": "swipe", "x": 100, "y": 950, "x2": 1000, "y2": 950}),
            true,
        ),
    ] {
        let device = Device::new();
        device.show(&approved);
        let receipt = device.approve(&device.ask(&value).await, 0);
        {
            let mut state = device.backend.state.lock().unwrap();
            state.next_ax_xml = [hierarchy(&approved), hierarchy(&other)].into();
            state.keyboard_shown = keyboard;
            state.shade_expanded = !keyboard;
            state.ime_bounds = keyboard.then(|| AxBounds::new(0, 1200, 1080, 1200));
        }
        let got = device.act(&value, Some(&receipt)).await.unwrap_err();
        assert_eq!(got["error"], "APPROVAL_RECEIPT_REQUIRED", "{got}");
        assert_eq!(device.presses(), 0, "{value}");
    }
}

/// A card asked again after the screen changed is a new card, of the new screen.
#[tokio::test]
async fn a_card_is_not_reused_for_a_later_screen() {
    let to = |who: &str| text(who, 300) + &button("송금", WIDE);
    let value = json!({"action": "tap", "selector": "송금"});
    let device = Device::new();
    device.show(&to("김민수"));
    let first = device.ask(&value).await;
    device.show(&to("이영희"));
    let second = device.ask(&value).await;
    assert_ne!(first, second);
    let receipt = device.approve(&second, 0);
    assert_eq!(device.act(&value, Some(&receipt)).await, Ok(()));
}

/// Neither the file nor the refusal holds a whole account number; the last four digits tell which.
#[tokio::test]
async fn account_numbers_are_not_kept_or_told_whole() {
    let to = |account: &str| text(&format!("받는 계좌 {account}"), 300) + &button("송금", WIDE);
    let value = json!({"action": "tap", "selector": "송금"});
    let device = Device::new();
    let got = device
        .swapped(&value, &to("110-123-456789"), &to("333-22-7654321"))
        .await
        .unwrap_err();
    let dir = device._runtime.as_ref().unwrap().path();
    let file = std::fs::read_to_string(dir.join("approvals.json")).unwrap();
    for told in [got.to_string(), file] {
        assert!(!told.contains("110-123-456789"), "{told}");
        assert!(!told.contains("333-22-7654321"), "{told}");
        assert!(told.contains("6789") && told.contains("4321"), "{told}");
    }
}

const PHASE: &str = "REVIEW_INT_PHASE";

/// One program of [`a_receipt_outlives_the_program_that_asked_after_a_secret`].
#[tokio::test]
async fn program_after_a_secret() {
    let Ok(phase) = std::env::var(PHASE) else {
        return;
    };
    let dir = std::path::PathBuf::from(std::env::var("REVIEW_INT_DIR").unwrap());
    let device = Device::on(&dir.join("runtime"));
    // The password field is hidden from every later read once a secret was typed into it.
    let login = node(
        "EditText",
        r#"content-desc="Entry box" password="true" focused="true" clickable="true""#,
        [40, 200, 1040, 300],
    ) + &button("로그인", WIDE);
    device.show(&login);
    let file = dir.join("receipt.json");
    if phase == "fill" {
        let client = &device.client;
        client
            .control_lock_op("acquire", Some("sess"), Some("qa"), None, Some(600), false)
            .await
            .unwrap();
        let observed = client.observe(&ObserveOptions::default()).await.unwrap().0;
        let request: FillSecretRequest = serde_json::from_value(json!({
            "alias": "shop",
            "allow_any_non_sensitive": true,
            "selector": "Entry box",
            "observation_id": observed["observation_id"],
            "session_key": "sess",
            "confirm_risky": true,
        }))
        .unwrap();
        client.fill_secret(request).await.unwrap();
        return;
    }
    let value = json!({"action": "tap", "selector": "로그인"});
    if phase == "ask" {
        let card = device.ask(&value).await;
        let status = device
            .client
            .control_lock_op("status", Some("sess"), None, None, None, false)
            .await
            .unwrap();
        let epoch = serde_json::to_value(status).unwrap()["control_lock"]["epoch"]
            .as_u64()
            .expect("lock epoch");
        let receipt = device.approve(&card, epoch);
        std::fs::write(file, serde_json::to_vec(&receipt).unwrap()).unwrap();
        return;
    }
    let receipt = serde_json::from_slice(&std::fs::read(file).unwrap()).unwrap();
    assert_eq!(device.act(&value, Some(&receipt)).await, Ok(()));
}

/// Hidden text is told apart the same way by the program that asked and the one that presses.
#[test]
fn a_receipt_outlives_the_program_that_asked_after_a_secret() {
    let dir = TempDir::new().unwrap();
    for phase in ["fill", "ask", "press"] {
        let ran = Command::new(std::env::current_exe().unwrap())
            .args(["program_after_a_secret", "--exact", "--nocapture"])
            .env(PHASE, phase)
            .env("REVIEW_INT_DIR", dir.path())
            .output()
            .unwrap();
        assert!(
            ran.status.success(),
            "{phase}: {}",
            String::from_utf8_lossy(&ran.stdout)
        );
    }
}

/// The same words in another app are another screen, whatever package the caller names.
#[tokio::test]
async fn the_same_words_in_another_app_are_not_pressed() {
    let other = "com.other.app";
    let screen = |package: &str| {
        node_of(package, "TextView", r#"text="김민수""#, [40, 300, 640, 380])
            + &node_of(package, "Button", r#"text="송금" clickable="true""#, WIDE)
    };
    let value = json!({"action": "tap", "selector": "송금", "package": APP});
    let device = Device::new();
    device.show(&screen(APP));
    let receipt = device.approve(&device.ask(&value).await, 0);
    device.backend.state.lock().unwrap().foreground_package = other.into();
    device.show(&screen(other));
    assert!(device.act(&value, Some(&receipt)).await.is_err());
    assert_eq!(device.presses(), 0);
}

/// The card names what is pressed, and a press that needs no approval leaves no screen on disk.
#[tokio::test]
async fn the_card_names_the_press_and_only_a_card_keeps_a_screen() {
    let device = Device::new();
    let dir = device
        ._runtime
        .as_ref()
        .unwrap()
        .path()
        .join("approvals.json");
    device.show(&(text("내 메모 살구나무", 100) + &button("도움말", WIDE)));
    device
        .act(&json!({"action": "tap", "selector": "도움말"}), None)
        .await
        .unwrap();
    let file = std::fs::read_to_string(&dir).unwrap_or_default();
    assert!(!file.contains("살구나무"), "{file}");
    device.show(&(text("₩50,000", 500) + &button("김민수에게 송금", WIDE)));
    let card = device
        .ask(&json!({"action": "tap", "x": 540, "y": 950}))
        .await;
    let summary = device
        .client
        .approval_broker()
        .get_card(&card)
        .unwrap()
        .summary;
    assert!(summary.contains("김민수에게 송금"), "{summary}");
    // A screen that was read is not called unreadable.
    let device = Device::new();
    device.show(
        &(node(
            "EditText",
            r#"password="true" focused="true""#,
            [40, 200, 1040, 300],
        ) + &button("로그인", WIDE)),
    );
    let card = device
        .ask(&json!({"action": "tap", "selector": "로그인"}))
        .await;
    let summary = device
        .client
        .approval_broker()
        .get_card(&card)
        .unwrap()
        .summary;
    assert!(!summary.contains("could not be read"), "{summary}");
}

/// Whoever mints a receipt binds it to the epoch a press is checked against, which is not zero once
/// the control lock was held.
#[tokio::test]
async fn a_receipt_of_the_current_epoch_presses_after_the_lock_was_held() {
    let device = Device::new();
    let client = &device.client;
    client
        .control_lock_op("acquire", Some("sess"), Some("qa"), None, Some(600), false)
        .await
        .unwrap();
    client
        .control_lock_op("release", Some("sess"), Some("qa"), None, None, false)
        .await
        .unwrap();
    let epoch = client.current_control_epoch().unwrap();
    assert_ne!(epoch, 0);
    device.show(&(text("₩50,000", 500) + &button("송금", WIDE)));
    let value = json!({"action": "tap", "selector": "송금"});
    let receipt = device.approve(&device.ask(&value).await, epoch);
    assert_eq!(device.act(&value, Some(&receipt)).await, Ok(()));
}

#[tokio::test]
async fn picture_only_change_behind_a_dismissed_keyboard_needs_a_new_approval() {
    use image::{DynamicImage, ImageFormat, Rgba, RgbaImage};
    use std::io::Cursor;

    let picture = |width: u32| {
        let mut frame = RgbaImage::from_pixel(270, 600, Rgba([240, 240, 240, 255]));
        for y in 440..450 {
            for x in 81..81 + width {
                frame.put_pixel(x, y, Rgba([30, 40, 50, 255]));
            }
        }
        let mut png = Cursor::new(Vec::new());
        DynamicImage::ImageRgba8(frame).write_to(&mut png, ImageFormat::Png).unwrap();
        png.into_inner()
    };
    let device = Device::new();
    device.show(&(text("받는 분 김민수", 300) + &button("송금", WIDE)));
    let action = json!({"action": "swipe", "x": 100, "y": 950, "x2": 1000, "y2": 950});
    {
        let mut state = device.backend.state.lock().unwrap();
        state.keyboard_shown = true;
        state.ime_bounds = Some(AxBounds::new(0, 1200, 1080, 1200));
        state.mock_png_override = Some(picture(15));
    }
    let first = device.ask(&action).await;
    let receipt = device.approve(&first, 0);
    device.backend.state.lock().unwrap().next_approval_png = [picture(15), picture(35)].into();
    let err = device.act(&action, Some(&receipt)).await.unwrap_err();
    assert_eq!(err["error"], "APPROVAL_RECEIPT_REQUIRED", "{err}");
    assert!(err["message"].as_str().unwrap().contains("picture changed"), "{err}");
    assert_eq!(device.presses(), 0);
    let second = device.ask(&action).await;
    assert_ne!(first, second);
    assert_eq!(device.act(&action, Some(&device.approve(&second, 0))).await, Ok(()));
    assert_eq!(device.presses(), 1);
}

/// A date stays readable where account numbers are masked.
#[test]
fn a_date_is_not_masked() {
    let lines = ["2026-12-24 14:00".to_string(), "110-123-456789".to_string()];
    assert_eq!(
        agent_android_core::approval::masked_screen(&lines),
        ["2026-12-24 14:00", "***-***-**6789"]
    );
}

/// Closing the keyboard may show more of the page. That costs one more approval, not one each time.
#[tokio::test]
async fn a_keyboard_that_hid_text_costs_one_more_approval() {
    let hierarchy = |nodes: &str| format!(r#"<hierarchy rotation="0">{nodes}</hierarchy>"#);
    let above = text("받는 분 김민수", 300) + &button("송금", WIDE);
    let whole = above.clone() + &text("수수료 안내", 1800);
    let value = json!({"action": "swipe", "x": 100, "y": 950, "x2": 1000, "y2": 950});
    let device = Device::new();
    device.show(&above);
    let receipt = device.approve(&device.ask(&value).await, 0);
    {
        let mut state = device.backend.state.lock().unwrap();
        state.next_ax_xml = [hierarchy(&above), hierarchy(&whole)].into();
        state.keyboard_shown = true;
        state.ime_bounds = Some(AxBounds::new(0, 1200, 1080, 1200));
    }
    assert!(device.act(&value, Some(&receipt)).await.is_err());
    // The keyboard is closed now, so the next card is of the whole page.
    let receipt = device.approve(&device.ask(&value).await, 0);
    assert_eq!(device.act(&value, Some(&receipt)).await, Ok(()));
    assert_eq!(device.presses(), 1);
}
