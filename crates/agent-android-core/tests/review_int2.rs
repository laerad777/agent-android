//! Part A and D10/D11 checks on the integration branch: receipts across every way a screen can
//! differ, old files, secrets kept out of approvals, and unreadable screens.

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use agent_android_core::policy::ApprovalPolicyMode;
use agent_android_core::{
    AndroidAction, AndroidClient, ApprovalDecisionKind, ApprovalReceipt, MockAndroidBackend,
};
use serde_json::{Value, json};
use tempfile::TempDir;

const APP: &str = "com.example.shop";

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

fn machine_screen_digest() -> String {
    String::new()
}

struct Device {
    client: AndroidClient,
    backend: Arc<MockAndroidBackend>,
    runtime: TempDir,
}

impl Device {
    fn new() -> Self {
        let runtime = TempDir::new().unwrap();
        let backend = Arc::new(MockAndroidBackend::new());
        backend.state.lock().unwrap().foreground_package = APP.into();
        let client = Self::on_runtime(backend.clone(), runtime.path());
        Self {
            client,
            backend,
            runtime,
        }
    }

    fn on_runtime(backend: Arc<MockAndroidBackend>, runtime: &Path) -> AndroidClient {
        AndroidClient::with_backend(
            backend,
            Some("REVIEW-INT-2".into()),
            true,
            false,
            false,
            None,
            runtime.to_path_buf(),
        )
        .with_approval_mode(ApprovalPolicyMode::BrokerRequired)
    }

    fn show(&self, nodes: &str) {
        self.backend.state.lock().unwrap().custom_ax_xml =
            Some(format!(r#"<hierarchy rotation="0">{nodes}</hierarchy>"#));
    }

    fn presses(&self) -> usize {
        self.backend
            .state
            .lock()
            .unwrap()
            .action_log
            .iter()
            .filter(|sent| sent["action"] != "collapse_statusbar" && sent["keycode"] != 111)
            .count()
    }

    async fn act(&self, value: &Value, receipt: Option<&ApprovalReceipt>) -> Result<(), Value> {
        tokio::time::sleep(Duration::from_millis(20)).await;
        let mut value = value.clone();
        value["session_key"] = json!("sess");
        if let Some(r) = receipt {
            value["approval_receipt"] = serde_json::to_value(r).unwrap();
        }
        let action: AndroidAction = serde_json::from_value(value).unwrap();
        self.client
            .act(&action)
            .await
            .map(drop)
            .map_err(|e| e.to_json_envelope())
    }

    async fn ask(&self, value: &Value) -> String {
        let r = self.act(value, None).await.unwrap_err();
        r["details"]["card_id"]
            .as_str()
            .unwrap_or_else(|| panic!("no card: {r}"))
            .to_string()
    }

    fn approve(&self, card: &str) -> ApprovalReceipt {
        let b = self.client.approval_broker();
        b.decide(card, ApprovalDecisionKind::AllowOnce, "operator", None)
            .unwrap();
        b.issue_receipt_for_card(card, APP, 0).unwrap()
    }

    async fn swapped(&self, value: &Value, a: &str, b: &str) -> Result<(), Value> {
        self.show(a);
        let receipt = self.approve(&self.ask(value).await);
        self.show(b);
        self.act(value, Some(&receipt)).await
    }
}

const W: [i32; 4] = [40, 900, 1040, 1000];

fn send_screen() -> String {
    text("받는 분 김민수", 300)
        + &text("₩50,000", 500)
        + &node("Button", r#"text="송금" clickable="true""#, W)
}

#[tokio::test]
async fn a_receipt_presses_only_the_screen_it_was_asked_on() {
    let state_tick = |on: bool| {
        node(
            "CheckBox",
            &format!(r#"checkable="true" checked="{on}""#),
            [40, 700, 120, 780],
        ) + &text("원본도 삭제", 700)
            + &text("받는 분 김민수", 300)
            + &node("Button", r#"text="삭제" clickable="true""#, W)
    };
    let focus = |a: bool| {
        let btn = |name: &str, y: i32, on: bool| {
            node(
                "Button",
                &format!(r#"text="{name}에게 송금" clickable="true" focused="{on}""#),
                [40, y, 1040, y + 100],
            )
        };
        btn("김민수", 500, a) + &btn("이영희", 700, !a)
    };
    let display = |d: i32| {
        node_of(
            APP,
            "Button",
            &format!(r#"text="송금" clickable="true" display-id="{d}""#),
            W,
        )
    };
    let overlay = |shown: bool, no_words: bool| {
        let attrs = if no_words {
            r#"clickable="true""#
        } else {
            r#"text="삭제" clickable="true""#
        };
        send_screen()
            + &if shown {
                node_of(
                    "com.android.systemui",
                    "Button",
                    attrs,
                    [500, 930, 600, 970],
                )
            } else {
                String::new()
            }
    };
    let other_pkg = |pkg: &str| {
        node_of(
            pkg,
            "TextView",
            r#"text="받는 분 김민수""#,
            [40, 300, 640, 380],
        ) + &node_of(pkg, "TextView", r#"text="₩50,000""#, [40, 500, 640, 580])
            + &node_of(pkg, "Button", r#"text="송금" clickable="true""#, W)
    };
    let keyboard = |open: bool| {
        send_screen()
            + &if open {
                node_of(
                    "com.google.android.inputmethod.latin",
                    "FrameLayout",
                    r#"text="qwerty" clickable="true""#,
                    [0, 1600, 1080, 2400],
                )
            } else {
                String::new()
            }
    };
    let scrolled = |by: i32| {
        text("받는 분 김민수", 300 + by)
            + &text("₩50,000", 500 + by)
            + &node(
                "Button",
                r#"text="송금" clickable="true""#,
                [40, 900 + by, 1040, 1000 + by],
            )
    };
    let case = [
        (
            json!({"action": "tap", "x": 540, "y": 950}),
            state_tick(false),
            state_tick(true),
        ),
        (
            json!({"action": "press_key", "key": "enter"}),
            focus(true),
            focus(false),
        ),
        (
            json!({"action": "press_key", "key": "5"}),
            text("010-1111-2222", 300) + &node("Button", r#"text="통화" clickable="true""#, W),
            text("060-999-0000", 300) + &node("Button", r#"text="통화" clickable="true""#, W),
        ),
        (
            json!({"action": "tap", "x": 540, "y": 950}),
            display(0),
            display(3),
        ),
        (
            json!({"action": "tap", "x": 540, "y": 950}),
            overlay(false, false),
            overlay(true, true),
        ),
        (
            json!({"action": "swipe", "x": 780, "y": 440, "x2": 1030, "y2": 440}),
            {
                let rows = |top: i32| {
                    ["김민수", "이영희"]
                        .iter()
                        .zip(0..)
                        .map(|(w, i)| {
                            text(w, top + 150 * i)
                                + &node(
                                    "Button",
                                    r#"text="송금" clickable="true""#,
                                    [760, top + 150 * i, 1040, top + 150 * i + 80],
                                )
                        })
                        .collect::<String>()
                };
                rows(400)
            },
            {
                let rows = |top: i32| {
                    ["이영희", "김민수"]
                        .iter()
                        .zip(0..)
                        .map(|(w, i)| {
                            text(w, top + 150 * i)
                                + &node(
                                    "Button",
                                    r#"text="송금" clickable="true""#,
                                    [760, top + 150 * i, 1040, top + 150 * i + 80],
                                )
                        })
                        .collect::<String>()
                };
                rows(400)
            },
        ),
        (
            json!({"action": "tap", "x": 540, "y": 950}),
            keyboard(false),
            keyboard(true),
        ),
        (
            json!({"action": "tap", "x": 540, "y": 950}),
            scrolled(0),
            scrolled(120),
        ),
    ];
    for (value, a, b) in case {
        let device = Device::new();
        let got = device.swapped(&value, &a, &b).await;
        assert!(got.is_err(), "{value} pressed another screen {b}");
        assert_eq!(device.presses(), 0, "{value}");
    }
    for (a, b) in [
        (other_pkg(APP), other_pkg("com.other.app")),
        (
            send_screen(),
            text("받는 분 김민수", 300)
                + &text("₩50,001", 500)
                + &node("Button", r#"text="송금" clickable="true""#, W),
        ),
        (
            send_screen(),
            send_screen()
                + &node_of(
                    "com.other.app",
                    "Button",
                    r#"text="삭제" clickable="true""#,
                    [500, 930, 600, 970],
                ),
        ),
    ] {
        let device = Device::new();
        let value = json!({"action": "tap", "x": 540, "y": 950});
        assert!(device.swapped(&value, &a, &b).await.is_err());
        assert_eq!(device.presses(), 0);
    }
}

#[tokio::test]
async fn a_receipt_still_presses_its_unchanged_screen_everywhere() {
    let screen = send_screen();
    let value = json!({"action": "tap", "x": 540, "y": 950});
    // Same program.
    let device = Device::new();
    device.show(&screen);
    let receipt = device.approve(&device.ask(&value).await);
    assert!(device.act(&value, Some(&receipt)).await.is_ok());
    assert_eq!(device.presses(), 1);

    // Another program on the same runtime, and a program started again.
    let backend = Arc::new(MockAndroidBackend::new());
    backend.state.lock().unwrap().foreground_package = APP.into();
    let runtime = TempDir::new().unwrap();
    backend.state.lock().unwrap().custom_ax_xml =
        Some(format!(r#"<hierarchy rotation="0">{screen}</hierarchy>"#));
    let first = Device::on_runtime(backend.clone(), runtime.path());
    let a: AndroidAction = serde_json::from_value(value.clone()).unwrap();
    let err = first.act(&a).await.unwrap_err();
    let card = err.to_json_envelope()["details"]["card_id"]
        .as_str()
        .unwrap()
        .to_string();
    let b = first.approval_broker();
    b.decide(&card, ApprovalDecisionKind::AllowOnce, "operator", None)
        .unwrap();
    let receipt = b.issue_receipt_for_card(&card, APP, 0).unwrap();
    drop(first);
    let second = Device::on_runtime(backend.clone(), runtime.path());
    let mut act: AndroidAction = serde_json::from_value(value.clone()).unwrap();
    act.approval_receipt = Some(receipt);
    second.act(&act).await.unwrap();
    assert_eq!(backend.state.lock().unwrap().action_log.len(), 1);

    // Key mode is 0600.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let key = runtime.path().join("approval_digest.key");
        let mode = std::fs::metadata(&key).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "digest key mode");
    }
}

#[tokio::test]
async fn old_approvals_and_cards_do_not_crash_or_press() {
    let dir = TempDir::new().unwrap();
    let backend = Arc::new(MockAndroidBackend::new());
    backend.state.lock().unwrap().foreground_package = APP.into();
    backend.state.lock().unwrap().custom_ax_xml = Some(format!(
        r#"<hierarchy rotation="0">{}</hierarchy>"#,
        send_screen()
    ));
    let client = Device::on_runtime(backend.clone(), dir.path());
    let value = json!({"action": "tap", "x": 540, "y": 950});
    let act: AndroidAction = serde_json::from_value(value.clone()).unwrap();
    let err = client.act(&act).await.unwrap_err();
    let card = err.to_json_envelope()["details"]["card_id"]
        .as_str()
        .unwrap()
        .to_string();
    let b = client.approval_broker();
    b.decide(&card, ApprovalDecisionKind::AllowOnce, "operator", None)
        .unwrap();
    let old = b.issue_receipt_for_card(&card, APP, 0).unwrap();
    drop(client);

    // Rewrite approvals.json as the older version wrote it: a card with no screen digest, the
    // whole screen kept, the old plain digest and last_asked_screen.
    let path = dir.path().join("approvals.json");
    let mut file: Value = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    // value map keys; find the card.
    let cards = file["cards"].as_object_mut().unwrap();
    let card_obj = cards.get_mut(&card).unwrap();
    card_obj.as_object_mut().unwrap().remove("screen_digest");
    file["last_asked_screen"] = json!([
        "받는 분 김민수\u{1f}\u{1f}0\u{1f}com.example.shop\u{1f}",
        "110-123-456789"
    ]);
    file["shown_screens"] =
        json!({ "old-digest": ["받는 분 김민수", "인증번호", "123456", "계좌 110-123-456789"] });
    std::fs::write(&path, serde_json::to_vec(&file).unwrap()).unwrap();

    // A new program reads it without crashing; an old hand-minted receipt has no screen and is refused.
    let client = Device::on_runtime(backend.clone(), dir.path());
    let pending = client.approval_broker().list_pending();
    assert!(pending.is_empty(), "old consumed card is not pending");
    let mut old_receipt = old;
    old_receipt.screen_digest = machine_screen_digest();
    let mut act: AndroidAction = serde_json::from_value(value).unwrap();
    act.approval_receipt = Some(old_receipt);
    let err = client.act(&act).await.unwrap_err();
    assert_eq!(err.code(), "APPROVAL_RECEIPT_NO_SCREEN", "{err}");
    assert_eq!(backend.state.lock().unwrap().action_log.len(), 0);
    // A file read by the new program loses the old kept screen and the whole numbers in it.
    let broker = client.approval_broker();
    assert!(broker.shown_for("old-digest").is_none());
    let file = std::fs::read_to_string(&path).unwrap();
    for secret in ["110-123-456789", "123456"] {
        assert!(!file.contains(secret), "{secret} still in {file}");
    }
    // A refusal for the old screen shows what changed, masked.
    let lines = agent_android_core::approval::masked_screen(&[
        "인증번호".into(),
        "123456".into(),
        "계좌 110-123-456789".into(),
    ]);
    let text = lines.join(" ");
    assert!(!text.contains("110-123-456789"), "{text}");
    assert!(!text.contains("123456"), "{text}");
}

#[tokio::test]
async fn codes_and_resident_numbers_stay_out_of_cards_refusals_and_the_file() {
    let first = text("인증번호", 300)
        + &text("123456", 380)
        + &text("주민 900101-1234567", 460)
        + &text("계좌 110-123-456789", 540)
        + &node("Button", r#"text="송금" clickable="true""#, W);
    let other = text("인증번호", 300)
        + &text("654321", 380)
        + &text("주민 900101-1234567", 460)
        + &text("계좌 110-123-456789", 540)
        + &node("Button", r#"text="송금" clickable="true""#, W);
    let value = json!({"action": "tap", "x": 540, "y": 950});
    let device = Device::new();
    let got = device.swapped(&value, &first, &other).await.unwrap_err();
    let file = std::fs::read_to_string(device.runtime.path().join("approvals.json")).unwrap();
    for told in [got.to_string(), file] {
        for secret in ["123456", "654321", "900101-1234567", "110-123-456789"] {
            assert!(!told.contains(secret), "{secret} in {told}");
        }
    }
}

#[tokio::test]
async fn an_unreadable_screen_is_bound_to_its_picture_or_refused() {
    let value = json!({"action": "tap", "x": 540, "y": 950});
    let light = |rgb: [u8; 3]| {
        let mut img =
            image::RgbaImage::from_pixel(540, 1200, image::Rgba([rgb[0], rgb[1], rgb[2], 255]));
        for x in 40..200 {
            for y in 400..460 {
                img.put_pixel(x, y, image::Rgba([10, 20, 30, 255]));
            }
        }
        let mut out = Vec::new();
        image::DynamicImage::ImageRgba8(img)
            .write_to(&mut std::io::Cursor::new(&mut out), image::ImageFormat::Png)
            .unwrap();
        out
    };
    let blank = |rgb: [u8; 3]| {
        let img =
            image::RgbaImage::from_pixel(540, 1200, image::Rgba([rgb[0], rgb[1], rgb[2], 255]));
        let mut out = Vec::new();
        image::DynamicImage::ImageRgba8(img)
            .write_to(&mut std::io::Cursor::new(&mut out), image::ImageFormat::Png)
            .unwrap();
        out
    };
    // Same unreadable screen, same picture: the receipt presses.
    let device = Device::new();
    device.backend.state.lock().unwrap().mock_ax_fail = true;
    device.backend.state.lock().unwrap().mock_png_override = Some(light([248, 249, 252]));
    let receipt = device.approve(&device.ask(&value).await);
    assert!(
        device.act(&value, Some(&receipt)).await.is_ok(),
        "same picture"
    );
    // Another picture on an unreadable screen: asks again.
    let device = Device::new();
    device.backend.state.lock().unwrap().mock_ax_fail = true;
    device.backend.state.lock().unwrap().mock_png_override = Some(light([250, 250, 250]));
    let receipt = device.approve(&device.ask(&value).await);
    device.backend.state.lock().unwrap().mock_png_override = Some(light([200, 100, 50]));
    let got = device.act(&value, Some(&receipt)).await.unwrap_err();
    assert_eq!(got["error"], "APPROVAL_RECEIPT_REQUIRED", "{got}");
    assert_eq!(device.presses(), 0);
    // A receipt bound to the old package cannot open a new card for the new package.
    let device = Device::new();
    device.backend.state.lock().unwrap().mock_ax_fail = true;
    device.backend.state.lock().unwrap().mock_png_override = Some(light([248, 249, 252]));
    let receipt = device.approve(&device.ask(&value).await);
    device.backend.state.lock().unwrap().foreground_package = "com.other.app".into();
    let got = device.act(&value, Some(&receipt)).await.unwrap_err();
    assert_eq!(got["error"], "APPROVAL_RECEIPT_BINDING_MISMATCH", "{got}");
    assert_eq!(device.presses(), 0);
    assert!(got["details"]["card_id"].is_null());
    tokio::time::sleep(Duration::from_millis(55)).await;
    assert_ne!(device.ask(&value).await, receipt.card_id);
    // Another activity of the same app: asks again.
    let device = Device::new();
    device.backend.state.lock().unwrap().mock_ax_fail = true;
    device.backend.state.lock().unwrap().mock_png_override = Some(light([248, 249, 252]));
    let receipt = device.approve(&device.ask(&value).await);
    device.backend.state.lock().unwrap().foreground_activity =
        Some("com.example.shop/.OtherActivity".into());
    let got = device.act(&value, Some(&receipt)).await.unwrap_err();
    assert_eq!(got["error"], "APPROVAL_RECEIPT_REQUIRED", "{got}");
    assert_eq!(device.presses(), 0);
    // No picture or a blank protected one: refused, saying the person must do it on the phone.
    for (name, png, secure) in [
        ("empty", Some(Vec::new()), false),
        ("blank", Some(blank([0, 0, 0])), false),
        ("secure", None, true),
    ] {
        let device = Device::new();
        {
            let mut st = device.backend.state.lock().unwrap();
            st.mock_ax_fail = true;
            st.mock_png_override = png;
            st.flag_secure = secure;
        }
        let got = device.act(&value, None).await.unwrap_err();
        assert_eq!(got["error"], "SCREEN_UNREADABLE", "{name}: {got}");
        let message = got["message"].as_str().unwrap();
        assert!(message.contains("on the phone"), "{name}: {message}");
        assert_eq!(device.presses(), 0, "{name}");
    }
}

/// D10: clocks, times of something, dates and day counts stay; relative ages and countdowns that
/// show seconds go.
#[tokio::test]
async fn times_that_mean_something_are_part_of_the_screen() {
    let screen = |said: &str| {
        text(said, 300)
            + &text("₩50,000", 500)
            + &node("Button", r#"text="송금" clickable="true""#, W)
    };
    let pairs = [
        ("06:00", "23:00"),
        ("오전 9:00", "오후 6:00"),
        ("30일 후", "1일 후"),
        ("expires in 30 days", "1 day"),
        ("2026-12-25", "2026-12-28"),
        ("2 hours ago", "1 hour ago"),
    ];
    // In one node, and with the label in a neighbouring node.
    let labelled = |label: &str, value: &str| {
        text("출발", 220)
            + &text(label, 280)
            + &text(value, 360)
            + &text("₩50,000", 500)
            + &node("Button", r#"text="송금" clickable="true""#, W)
    };
    for (a, b) in pairs {
        for (value, insn) in [
            (json!({"action": "tap", "x": 540, "y": 950}), "tap"),
            (json!({"action": "press_key", "key": "enter"}), "key"),
            (
                json!({"action": "swipe", "x": 100, "y": 950, "x2": 1000, "y2": 950}),
                "swipe",
            ),
        ] {
            let device = Device::new();
            let got = device
                .swapped(&value, &labelled("출발", a), &labelled("출발", b))
                .await;
            assert!(got.is_err(), "neighbour {insn}: {a} -> {b} pressed");
            assert_eq!(device.presses(), 0, "neighbour {insn}: {a} -> {b}");
        }
    }
    for (a, b) in pairs {
        for (value, insn) in [
            (json!({"action": "tap", "x": 540, "y": 950}), "tap"),
            (json!({"action": "press_key", "key": "enter"}), "key"),
            (
                json!({"action": "swipe", "x": 100, "y": 950, "x2": 1000, "y2": 950}),
                "swipe",
            ),
        ] {
            let device = Device::new();
            let got = device.swapped(&value, &screen(a), &screen(b)).await;
            assert!(got.is_err(), "{insn}: {a} -> {b} pressed");
            assert_eq!(device.presses(), 0, "{insn}: {a} -> {b}");
        }
    }
    // A clock of the system bar is left out.
    let bar = |clock: &str| {
        node_of(
            "com.android.systemui",
            "TextView",
            &format!(r#"resource-id="com.android.systemui:id/clock" text="{clock}""#),
            [40, 10, 200, 80],
        ) + &screen("₩50,000")
    };
    let device = Device::new();
    device.show(&bar("12:34"));
    let value = json!({"action": "tap", "x": 540, "y": 950});
    let receipt = device.approve(&device.ask(&value).await);
    device.show(&bar("12:35"));
    assert!(
        device.act(&value, Some(&receipt)).await.is_ok(),
        "a system bar clock is not part of the screen"
    );
    // Only short, explicit relative ages and countdowns can tick.
    for (a, b) in [
        ("3분 전", "2분 전"),
        ("2 minutes ago", "1 minute ago"),
        ("00:59 left", "00:58 left"),
    ] {
        let device = Device::new();
        device.show(&screen(a));
        let value = json!({"action": "tap", "x": 540, "y": 950});
        let receipt = device.approve(&device.ask(&value).await);
        device.show(&screen(b));
        assert!(
            device.act(&value, Some(&receipt)).await.is_ok(),
            "{a} -> {b}"
        );
    }
}
