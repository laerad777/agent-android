//! Follow-up checks on the second integration branch: display-dependent system bars, ticks inside
//! words, an all-black picture with drawn bars, spaced or boxed codes, and readable amounts/dates.

use std::sync::Arc;
use std::time::Duration;

use agent_android_core::policy::ApprovalPolicyMode;
use agent_android_core::{
    AndroidAction, AndroidClient, ApprovalDecisionKind, ApprovalReceipt, MockAndroidBackend,
    ObserveOptions,
};
use agent_android_protocol::{AxBounds, AxNode, ScreenGeometry};
use serde_json::{Value, json};
use tempfile::TempDir;

const APP: &str = "com.example.shop";
const W: [i32; 4] = [40, 900, 1040, 1000];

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

fn screen(extra: &str) -> String {
    extra.to_string()
        + &text("받는 분 김민수", 300)
        + &text("₩50,000", 500)
        + &node("Button", r#"text="송금" clickable="true""#, W)
}

fn system_ui(class: &str, attrs: &str, bounds: [i32; 4]) -> String {
    node_of("com.android.systemui", class, attrs, bounds)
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
        let client = AndroidClient::with_backend(
            backend.clone(),
            Some("REVIEW-INT-2-FOLLOWUP".into()),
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
            runtime,
        }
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

/// A landscape status bar clock is left out (a clock asks no more at 90 degrees), while a system
/// dialog an inch below it still counts wherever the press lands.
#[tokio::test]
async fn a_landscape_bar_is_a_bar_and_a_dialog_below_it_is_not() {
    let value = json!({"action": "tap", "x": 540, "y": 950});
    let landscape = || {
        let device = Device::new();
        device.backend.state.lock().unwrap().geometry = ScreenGeometry::new(2400, 1080, 420, 90);
        device
    };
    // The status bar clock at 420 dpi is about 84 px tall in landscape too.
    let clock = |said: &str| {
        screen("") + &system_ui("TextView", &format!(r#"text="{said}""#), [20, 0, 300, 84])
    };
    let device = landscape();
    device
        .client
        .observe(&ObserveOptions::default())
        .await
        .unwrap();
    assert!(
        device
            .swapped(&value, &clock("12:34"), &clock("12:35"))
            .await
            .is_ok(),
        "a landscape status bar clock is not part of the screen"
    );
    assert_eq!(device.presses(), 1);

    // A heads-up notification or dialog sits just below the bar: its words are the screen's.
    let notice = |said: &str| {
        screen("")
            + &system_ui(
                "TextView",
                &format!(r#"text="{said}""#),
                [300, 100, 700, 140],
            )
    };
    let device = landscape();
    device
        .client
        .observe(&ObserveOptions::default())
        .await
        .unwrap();
    assert!(
        device
            .swapped(&value, &notice("수신 허용"), &notice("거절"))
            .await
            .is_err(),
        "a system notice below the status bar was dropped as a bar"
    );
    assert_eq!(device.presses(), 0);

    // A clickable system button at the top edge is never a bar, even inside the bar's height.
    let button = |said: &str| {
        screen("")
            + &system_ui(
                "Button",
                &format!(r#"text="{said}" clickable="true""#),
                [300, 5, 700, 60],
            )
    };
    let device = landscape();
    device
        .client
        .observe(&ObserveOptions::default())
        .await
        .unwrap();
    assert!(
        device
            .swapped(&value, &button("허용"), &button("거부"))
            .await
            .is_err(),
        "a clickable system button at the top edge was dropped as a bar"
    );
    assert_eq!(device.presses(), 0);

    // An app's own node drawn over the status bar is never a bar either.
    let app_over_bar =
        |said: &str| screen("") + &node("TextView", &format!(r#"text="{said}""#), [40, 5, 640, 60]);
    let device = landscape();
    device
        .client
        .observe(&ObserveOptions::default())
        .await
        .unwrap();
    assert!(
        device
            .swapped(
                &value,
                &app_over_bar("잔액 50,000원"),
                &app_over_bar("잔액 60,000원")
            )
            .await
            .is_err(),
        "an app node over the status bar is part of the screen"
    );
    assert_eq!(device.presses(), 0);
}

/// The bars of a second display are measured on that display, not on the primary one.
#[tokio::test]
async fn a_system_dialog_on_a_second_display_is_not_a_bar() {
    let device = Device::new();
    {
        let mut st = device.backend.state.lock().unwrap();
        st.vdisplay_geometries
            .insert(2, ScreenGeometry::new(1080, 1080, 480, 0));
    }
    device
        .client
        .observe(&ObserveOptions::default())
        .await
        .unwrap();
    let value = json!({"action": "tap", "x": 540, "y": 950, "display_id": 2});
    let dialog = |said: &str| {
        screen("")
            + &system_ui(
                "Button",
                &format!(r#"text="{said}" clickable="true""#),
                [100, 15, 900, 120],
            )
    };
    assert!(
        device
            .swapped(&value, &dialog("허용"), &dialog("거부"))
            .await
            .is_err(),
        "a dialog on the second display was measured against the primary display's height"
    );
    assert_eq!(device.presses(), 0);
}

/// "3분 전화 걸기", "10:30 후원" and "30초 후원하기" do not hold an age or a countdown; an age
/// standing by itself ("3분 전") still ticks.
#[tokio::test]
async fn an_age_or_countdown_inside_another_word_is_part_of_the_screen() {
    let value = json!({"action": "tap", "x": 540, "y": 950});
    for (a, b) in [
        ("3분 전화 걸기", "10분 전화 걸기"),
        ("3분 전송 완료", "10분 전송 완료"),
        ("10:30 후원", "11:30 후원"),
        ("30초 후원하기", "31초 후원하기"),
        ("06:00", "23:00"),
        ("10:30 송금", "11:30 송금"),
        ("10:30 후 송금", "11:30 후 송금"),
        ("10:30 후에 송금", "11:30 후에 송금"),
    ] {
        let device = Device::new();
        let got = device
            .swapped(&value, &screen(&text(a, 200)), &screen(&text(b, 200)))
            .await;
        assert!(got.is_err(), "{a} -> {b} was pressed as a tick");
        assert_eq!(device.presses(), 0, "{a} -> {b}");
    }
    for (a, b) in [
        ("3분 전", "2분 전"),
        ("3분 전 50,000원", "4분 전 50,000원"),
        ("00:59 left", "00:58 left"),
        ("10:30 남음", "11:30 남음"),
        ("10:30 후", "11:30 후"),
        ("10:30 후에", "11:30 후에"),
        ("00:15", "00:14"),
        ("00:15 광고", "00:14 광고"),
        ("0:05 / 1:30", "0:06 / 1:30"),
        ("10:30:45", "10:30:46"),
    ] {
        let device = Device::new();
        let got = device
            .swapped(&value, &screen(&text(a, 200)), &screen(&text(b, 200)))
            .await;
        assert!(got.is_ok(), "{a} -> {b} asked again: {got:?}");
    }
}

/// A screen whose content is protected (all black) but whose bars are drawn is still refused.
#[tokio::test]
async fn a_black_screen_with_drawn_system_bars_is_refused() {
    let png = |img: image::RgbaImage| {
        let mut out = Vec::new();
        image::DynamicImage::ImageRgba8(img)
            .write_to(&mut std::io::Cursor::new(&mut out), image::ImageFormat::Png)
            .unwrap();
        out
    };
    for (name, [x1, y1], [x2, y2]) in [
        ("status bar", [0, 0], [540, 40]),
        ("navigation bar", [0, 1150], [540, 1200]),
    ] {
        let img = {
            let mut img = image::RgbaImage::from_pixel(540, 1200, image::Rgba([0, 0, 0, 255]));
            for x in x1..x2 {
                for y in y1..y2 {
                    img.put_pixel(x, y, image::Rgba([240, 240, 240, 255]));
                }
            }
            img
        };
        let device = Device::new();
        {
            let mut st = device.backend.state.lock().unwrap();
            st.mock_ax_fail = true;
            st.mock_png_override = Some(png(img));
        }
        let value = json!({"action": "tap", "x": 540, "y": 950});
        let got = device.act(&value, None).await.unwrap_err();
        assert_eq!(got["error"], "SCREEN_UNREADABLE", "{name}: {got}");
        assert_eq!(device.presses(), 0, "{name}");
    }
}

/// An unreadable landscape screen's status bar clock is not part of its picture, as it is not of
/// a readable screen; a change in the app's picture still asks again.
#[tokio::test]
async fn an_unreadable_landscape_screen_leaves_its_status_bar_out_of_the_picture() {
    let frame = |clock_x: u32| {
        let mut img = image::RgbaImage::from_pixel(2400, 1080, image::Rgba([248, 249, 252, 255]));
        for y in 0..84 {
            for x in 0..2400 {
                img.put_pixel(x, y, image::Rgba([30, 30, 30, 255]));
            }
        }
        for y in 30..54 {
            for x in clock_x..clock_x + 120 {
                img.put_pixel(x, y, image::Rgba([240, 240, 240, 255]));
            }
        }
        for y in 400..460 {
            for x in 300..360 {
                img.put_pixel(x, y, image::Rgba([10, 20, 30, 255]));
            }
        }
        let mut out = Vec::new();
        image::DynamicImage::ImageRgba8(img)
            .write_to(&mut std::io::Cursor::new(&mut out), image::ImageFormat::Png)
            .unwrap();
        out
    };
    let value = json!({"action": "tap", "x": 1000, "y": 500});
    // The clock moves inside the status bar; the app between the bars is the same.
    let device = Device::new();
    {
        let mut st = device.backend.state.lock().unwrap();
        st.geometry = ScreenGeometry::new(2400, 1080, 420, 90);
        st.mock_ax_fail = true;
        st.mock_png_override = Some(frame(160));
    }
    let receipt = device.approve(&device.ask(&value).await);
    device.backend.state.lock().unwrap().mock_png_override = Some(frame(200));
    let got = device.act(&value, Some(&receipt)).await;
    assert!(
        got.is_ok(),
        "the status bar clock changed the picture: {got:?}"
    );
    assert_eq!(device.presses(), 1);

    // The app's own picture changes: asks again.
    let device = Device::new();
    {
        let mut st = device.backend.state.lock().unwrap();
        st.geometry = ScreenGeometry::new(2400, 1080, 420, 90);
        st.mock_ax_fail = true;
        st.mock_png_override = Some(frame(160));
    }
    let receipt = device.approve(&device.ask(&value).await);
    let mut other = image::RgbaImage::from_pixel(2400, 1080, image::Rgba([248, 249, 252, 255]));
    for y in 0..84 {
        for x in 0..2400 {
            other.put_pixel(x, y, image::Rgba([30, 30, 30, 255]));
        }
    }
    for y in 30..54 {
        for x in 160..280 {
            other.put_pixel(x, y, image::Rgba([240, 240, 240, 255]));
        }
    }
    let mut png = Vec::new();
    image::DynamicImage::ImageRgba8(other)
        .write_to(&mut std::io::Cursor::new(&mut png), image::ImageFormat::Png)
        .unwrap();
    device.backend.state.lock().unwrap().mock_png_override = Some(png);
    let got = device.act(&value, Some(&receipt)).await;
    assert!(got.is_err(), "another picture was pressed");
    assert_eq!(device.presses(), 0);
}

/// A file an older version wrote keeps `last_asked_screen` whole; loading it drops that field
/// (masked) even when nothing else in the file changes, and a card from before the screen
/// digest is on it is refused rather than pressing another screen.
#[test]
fn an_old_files_whole_last_screen_and_old_card_are_handled() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("approvals.json");
    // What d6d0621 wrote: whole screens in last_asked_screen and shown_screens, no digest key.
    let old = json!({
        "cards": {},
        "last_asked_screen": [
            "받는 분 김민수\u{1f}\u{1f}0\u{1f}com.example.shop\u{1f}",
            "계좌 110-123-456789\u{1f}\u{1f}0\u{1f}com.example.shop\u{1f}",
            "인증번호\u{1f}\u{1f}0\u{1f}com.example.shop\u{1f}",
            "123456\u{1f}\u{1f}0\u{1f}com.example.shop\u{1f}"
        ],
        "shown_screens": {}
    });
    std::fs::write(&path, serde_json::to_vec(&old).unwrap()).unwrap();
    let broker = agent_android_core::ApprovalBroker::new("t").with_disk_path(path.clone());
    drop(broker);
    let file = std::fs::read_to_string(&path).unwrap();
    assert!(
        !file.contains("last_asked_screen"),
        "the old whole screen stays in the file: {file}"
    );
    for secret in ["110-123-456789", "123456"] {
        assert!(!file.contains(secret), "{secret} in {file}");
    }
    // A pending card from before the screen digest has none: the receipt from it is refused.
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("approvals.json");
    let seed = agent_android_core::ApprovalBroker::new("t").with_disk_path(path.clone());
    let card = seed.request_approval(
        "sess",
        "dev",
        "",
        "tap",
        &json!({"action": "tap", "x": 1, "y": 2}),
        "Approve 'tap' on com.example.shop",
        None,
        false,
    );
    seed.decide(&card.card_id, ApprovalDecisionKind::AllowOnce, "op", None)
        .unwrap();
    drop(seed);
    let mut file: Value = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    file["cards"][&card.card_id]
        .as_object_mut()
        .unwrap()
        .remove("screen_digest");
    std::fs::write(&path, serde_json::to_vec(&file).unwrap()).unwrap();
    let broker = agent_android_core::ApprovalBroker::new("t").with_disk_path(path.clone());
    assert_eq!(
        broker.list_pending().len(),
        0,
        "a decided card is not pending"
    );
    let receipt = broker
        .issue_receipt_for_card(&card.card_id, APP, 0)
        .unwrap();
    assert!(receipt.screen_digest.is_empty(), "an old card has a screen");
}

/// A code written in one field with a space ("123 456") or in one box per digit is a whole code,
/// not four digits with three shown; amounts and dates beside it stay readable.
#[tokio::test]
async fn a_spaced_or_boxed_code_stays_out_of_refusals_and_the_file() {
    let value = json!({"action": "tap", "x": 540, "y": 950});
    // Spaced code.
    let spaced = |code: &str, sum: &str| {
        text("인증번호를 입력하세요", 200)
            + &text(code, 300)
            + &text(sum, 400)
            + &node("Button", r#"text="확인" clickable="true""#, W)
    };
    let shown_text = |lines: &Value| -> Vec<String> {
        lines
            .as_array()
            .map(|lines| {
                lines
                    .iter()
                    .filter_map(Value::as_str)
                    .map(|line| line.split('\u{1f}').next().unwrap_or("").to_string())
                    .collect()
            })
            .unwrap_or_default()
    };
    let device = Device::new();
    let got = device
        .swapped(
            &value,
            &spaced("123 456", "송금 금액 50,000원"),
            &spaced("654 321", "송금 금액 60,000원"),
        )
        .await
        .unwrap_err();
    let details_text = [
        shown_text(&got["details"]["went"]),
        shown_text(&got["details"]["came"]),
    ]
    .concat()
    .join(" ");
    let message = got["message"].as_str().unwrap();
    for told in [message, details_text.as_str()] {
        for secret in ["123 456", "654 321", "321", "456"] {
            assert!(!told.contains(secret), "{secret} in {told}");
        }
        assert!(told.contains("50,000원"), "the amount was masked: {told}");
        assert!(told.contains("60,000원"), "the amount was masked: {told}");
    }
    let file: Value = serde_json::from_str(
        &std::fs::read_to_string(device.runtime.path().join("approvals.json")).unwrap(),
    )
    .unwrap();
    let kept: Vec<String> = file["shown_screens"]
        .as_object()
        .unwrap()
        .values()
        .flat_map(shown_text)
        .collect();
    let kept = kept.join(" ");
    for secret in ["123 456", "654 321", "321", "456"] {
        assert!(!kept.contains(secret), "{secret} in {kept}");
    }
    assert!(kept.contains("50,000원"), "the amount was masked: {kept}");
    assert!(kept.contains("60,000원"), "the amount was masked: {kept}");
    // One box per digit.
    let boxed = |digits: &[&str], sum: &str| {
        let mut screen = text("인증번호를 입력하세요", 200) + &text(sum, 300);
        for (i, digit) in digits.iter().enumerate() {
            let x = 100 + 140 * i as i32;
            screen += &node(
                "EditText",
                &format!(r#"text="{digit}" clickable="true" focusable="true""#),
                [x, 600, x + 120, 700],
            );
        }
        screen + &node("Button", r#"text="확인" clickable="true""#, W)
    };
    let device = Device::new();
    let got = device
        .swapped(
            &value,
            &boxed(&["1", "2", "3", "4", "5", "6"], "금액 50,000원"),
            &boxed(&["1", "2", "3", "9", "5", "6"], "금액 60,000원"),
        )
        .await
        .unwrap_err();
    let message = got["message"].as_str().unwrap();
    assert!(!message.contains("went: 4"), "{message}");
    assert!(!message.contains("came: 9"), "{message}");
    assert!(
        message.contains("50,000원"),
        "the amount was masked: {message}"
    );
    assert!(
        message.contains("60,000원"),
        "the amount was masked: {message}"
    );
    let file: Value = serde_json::from_str(
        &std::fs::read_to_string(device.runtime.path().join("approvals.json")).unwrap(),
    )
    .unwrap();
    let kept: Vec<String> = file["shown_screens"]
        .as_object()
        .unwrap()
        .values()
        .flat_map(shown_text)
        .collect();
    assert!(
        !kept.iter().any(|said| said == "4" || said == "9"),
        "a box digit is kept: {kept:?}"
    );
    let kept = kept.join(" ");
    assert!(kept.contains("50,000원"), "the amount was masked: {kept}");
    assert!(kept.contains("60,000원"), "the amount was masked: {kept}");
}

/// An empty field's placeholder is what the person reads there; a field's error and a link's
/// target are part of the screen the helper layer reports.
#[test]
fn a_placeholder_a_field_error_and_a_link_target_are_part_of_the_screen() {
    let node = |f: fn(&mut AxNode)| {
        let mut n = AxNode {
            package: APP.into(),
            class_name: "android.widget.EditText".into(),
            role: "input".into(),
            bounds: AxBounds::new(40, 600, 1040, 700),
            enabled: true,
            clickable: true,
            ..AxNode::default()
        };
        f(&mut n);
        agent_android_core::service::shown(&[n], None).join("\n")
    };
    assert_ne!(
        node(|n| n.hint = "금액 입력".into()),
        node(|n| n.hint = "계좌 입력".into()),
        "an empty field's placeholder is not in the digest"
    );
    assert_ne!(
        node(|n| n.error = "금액 오류".into()),
        node(|n| n.error = "계좌 오류".into()),
        "a field's error is not in the digest"
    );
    assert_ne!(
        node(|n| n.target_url = "https://pay.example/one".into()),
        node(|n| n.target_url = "https://pay.example/two".into()),
        "a link's target is not in the digest"
    );
}

/// An empty field's placeholder changing between ask and press asks again.
#[tokio::test]
async fn an_empty_fields_placeholder_is_part_of_the_screen() {
    let field = |hint: &str| {
        node(
            "EditText",
            &format!(r#"text="" hint="{hint}" clickable="true""#),
            [40, 600, 1040, 700],
        ) + &text("받는 분 김민수", 300)
            + &text("₩50,000", 500)
            + &node("Button", r#"text="송금" clickable="true""#, W)
    };
    let device = Device::new();
    let value = json!({"action": "tap", "x": 540, "y": 950});
    let got = device
        .swapped(&value, &field("금액 입력"), &field("계좌 입력"))
        .await;
    assert!(got.is_err(), "a different placeholder was pressed");
    assert_eq!(device.presses(), 0);
}

/// The last four digits of a long number are kept; dates, times and amounts the person has to
/// judge by stay readable, on an ordinary screen and beside a code label.
#[tokio::test]
async fn amounts_and_dates_stay_readable_while_codes_are_hidden() {
    let one = |said: &str| {
        let lines = vec![format!("{said}\u{1f}\u{1f}0\u{1f}{APP}\u{1f}")];
        agent_android_core::approval::masked_screen(&lines)[0]
            .split('\u{1f}')
            .next()
            .unwrap()
            .to_string()
    };
    for keep in [
        "2026-12-25",
        "20261225",
        "2026.12.25",
        "2026년 12월 25일",
        "12:30",
        "10:30:45",
        "금액 500000",
        "500000원",
        "₩500,000",
        "잔액 50000",
        "50,000",
    ] {
        assert_eq!(one(keep), keep, "masked a value the person has to judge");
    }
    for (said, hidden) in [
        ("인증번호 123456", "456"),
        ("계좌 110-123-456789", "110-123"),
        ("주민 900101-1234567", "900101"),
        ("카드 4532-0151-1283-0366", "4532-0151"),
    ] {
        let got = one(said);
        assert!(!got.contains(hidden), "{said} -> {got}");
    }
    // Beside a code label the code goes, the date and the amount stay.
    let code_screen: Vec<String> = [
        "인증번호 입력",
        "123456",
        "123 456",
        "2026-12-25",
        "20261225",
        "금액 500,000원",
        "50,000원",
        "2026년 12월 25일",
    ]
    .iter()
    .map(|said| format!("{said}\u{1f}\u{1f}0\u{1f}{APP}\u{1f}"))
    .collect();
    let masked = agent_android_core::approval::masked_screen(&code_screen);
    let said: Vec<&str> = masked
        .iter()
        .map(|line| line.split('\u{1f}').next().unwrap())
        .collect();
    for (i, want) in [
        (1, "****"),
        (2, "****"),
        (3, "2026-12-25"),
        (4, "20261225"),
        (5, "금액 500,000원"),
        (6, "50,000원"),
        (7, "2026년 12월 25일"),
    ] {
        assert_eq!(said[i], want, "line {i}: {said:?}");
    }
}

/// A blinking text cursor on an unreadable screen is not a different screen: the same picture
/// with and without the cursor presses; the app's own change still asks again.
#[tokio::test]
async fn a_blinking_cursor_does_not_change_an_unreadable_screens_picture() {
    let frame = |cursor_on: bool, block_x: u32| {
        let mut img = image::RgbaImage::from_pixel(540, 1200, image::Rgba([248, 249, 252, 255]));
        for y in 400..460 {
            for x in block_x..block_x + 60 {
                img.put_pixel(x, y, image::Rgba([10, 20, 30, 255]));
            }
        }
        if cursor_on {
            for y in 700..740 {
                for x in 300..304 {
                    img.put_pixel(x, y, image::Rgba([0, 0, 0, 255]));
                }
            }
        }
        let mut out = Vec::new();
        image::DynamicImage::ImageRgba8(img)
            .write_to(&mut std::io::Cursor::new(&mut out), image::ImageFormat::Png)
            .unwrap();
        out
    };
    let value = json!({"action": "tap", "x": 540, "y": 950});
    // Cursor appears between ask and press.
    let device = Device::new();
    {
        let mut st = device.backend.state.lock().unwrap();
        st.mock_ax_fail = true;
        st.mock_png_override = Some(frame(false, 40));
    }
    let receipt = device.approve(&device.ask(&value).await);
    device.backend.state.lock().unwrap().mock_png_override = Some(frame(true, 40));
    let got = device.act(&value, Some(&receipt)).await;
    assert!(
        got.is_ok(),
        "the blinking cursor changed the picture: {got:?}"
    );
    assert_eq!(device.presses(), 1);
    // Cursor disappears between ask and press.
    let device = Device::new();
    {
        let mut st = device.backend.state.lock().unwrap();
        st.mock_ax_fail = true;
        st.mock_png_override = Some(frame(true, 40));
    }
    let receipt = device.approve(&device.ask(&value).await);
    device.backend.state.lock().unwrap().mock_png_override = Some(frame(false, 40));
    let got = device.act(&value, Some(&receipt)).await;
    assert!(
        got.is_ok(),
        "the cursor going away changed the picture: {got:?}"
    );
    assert_eq!(device.presses(), 1);
    // The app's own picture changes: asks again.
    let device = Device::new();
    {
        let mut st = device.backend.state.lock().unwrap();
        st.mock_ax_fail = true;
        st.mock_png_override = Some(frame(false, 40));
    }
    let receipt = device.approve(&device.ask(&value).await);
    device.backend.state.lock().unwrap().mock_png_override = Some(frame(false, 120));
    let got = device.act(&value, Some(&receipt)).await;
    assert!(got.is_err(), "another picture was pressed");
    assert_eq!(device.presses(), 0);
}

/// An app clock tick between approval and press asks once more with the change named, and the
/// press goes through on the next card within the same minute.
#[tokio::test]
async fn an_app_clock_tick_asks_once_more_with_what_changed() {
    let value = json!({"action": "tap", "x": 540, "y": 950});
    let device = Device::new();
    device.show(&screen(&text("14:02", 200)));
    let first = device.approve(&device.ask(&value).await);
    device.show(&screen(&text("14:03", 200)));
    let got = device.act(&value, Some(&first)).await.unwrap_err();
    assert_eq!(got["error"], "APPROVAL_RECEIPT_REQUIRED", "{got}");
    let message = got["message"].as_str().unwrap();
    assert!(message.contains("went: 14:02"), "{message}");
    assert!(message.contains("came: 14:03"), "{message}");
    let card = got["details"]["card_id"]
        .as_str()
        .unwrap_or_else(|| panic!("no card for the new screen: {got}"));
    let second = device.approve(card);
    device.act(&value, Some(&second)).await.unwrap();
    assert_eq!(device.presses(), 1);
}

/// An ordinary press on a screen that keeps changing (a badge, an ad, a video) asks once more and
/// then is refused without another card; a screen that stays still may be asked about again.
#[tokio::test]
async fn a_screen_that_keeps_changing_is_refused_without_asking_for_ever() {
    let value = json!({"action": "tap", "x": 540, "y": 950});
    let badge = |n: &str| screen(&text(&format!("알림 {n}"), 200));
    let device = Device::new();
    device.show(&badge("3"));
    let first = device.approve(&device.ask(&value).await);
    device.show(&badge("4"));
    let got = device.act(&value, Some(&first)).await.unwrap_err();
    assert_eq!(got["error"], "APPROVAL_RECEIPT_REQUIRED", "{got}");
    let card = got["details"]["card_id"]
        .as_str()
        .unwrap_or_else(|| panic!("the first change opens one card: {got}"))
        .to_string();
    let second = device.approve(&card);
    device.show(&badge("5"));
    let got = device.act(&value, Some(&second)).await.unwrap_err();
    assert_eq!(got["error"], "APPROVAL_RECEIPT_REQUIRED", "{got}");
    assert!(
        got["details"]["card_id"].is_null(),
        "another card was opened for a screen that keeps changing: {got}"
    );
    assert_eq!(got["details"]["keeps_changing"], true, "{got}");
    assert!(
        got["message"].as_str().unwrap().contains("keeps changing"),
        "{got}"
    );
    assert_eq!(device.presses(), 0);
    // While the badge is still moving no new card is opened.
    let got = device.act(&value, None).await.unwrap_err();
    assert_eq!(got["error"], "APPROVAL_RECEIPT_REQUIRED", "{got}");
    assert!(got["details"]["card_id"].is_null(), "{got}");
    // Once the screen has stayed still, a card is opened and the press goes through.
    tokio::time::sleep(Duration::from_millis(1700)).await;
    let card = device.ask(&value).await;
    let receipt = device.approve(&card);
    device.act(&value, Some(&receipt)).await.unwrap();
    assert_eq!(device.presses(), 1);
}

/// An unreadable screen showing a moving animation or video asks once more and then stops asking.
#[tokio::test]
async fn an_unreadable_screen_that_keeps_moving_is_refused_without_asking_for_ever() {
    let frame = |block_x: u32| {
        let mut img = image::RgbaImage::from_pixel(540, 1200, image::Rgba([248, 249, 252, 255]));
        for y in 400..460 {
            for x in block_x..block_x + 60 {
                img.put_pixel(x, y, image::Rgba([10, 20, 30, 255]));
            }
        }
        let mut out = Vec::new();
        image::DynamicImage::ImageRgba8(img)
            .write_to(&mut std::io::Cursor::new(&mut out), image::ImageFormat::Png)
            .unwrap();
        out
    };
    let value = json!({"action": "tap", "x": 540, "y": 950});
    let device = Device::new();
    {
        let mut st = device.backend.state.lock().unwrap();
        st.mock_ax_fail = true;
        st.mock_png_override = Some(frame(40));
    }
    let first = device.approve(&device.ask(&value).await);
    device.backend.state.lock().unwrap().mock_png_override = Some(frame(80));
    let got = device.act(&value, Some(&first)).await.unwrap_err();
    let card = got["details"]["card_id"]
        .as_str()
        .unwrap_or_else(|| panic!("the first change opens one card: {got}"))
        .to_string();
    let second = device.approve(&card);
    device.backend.state.lock().unwrap().mock_png_override = Some(frame(120));
    let got = device.act(&value, Some(&second)).await.unwrap_err();
    assert_eq!(got["error"], "APPROVAL_RECEIPT_REQUIRED", "{got}");
    assert!(got["details"]["card_id"].is_null(), "{got}");
    assert_eq!(got["details"]["keeps_changing"], true, "{got}");
    assert_eq!(device.presses(), 0);
}

/// An amount beside a relative age is kept, so a change of the amount asks again.
#[tokio::test]
async fn an_amount_beside_an_age_is_not_dropped_with_the_age() {
    let value = json!({"action": "tap", "x": 540, "y": 950});
    let device = Device::new();
    let got = device
        .swapped(
            &value,
            &screen(&text("3분 전 50,000원 송금", 200)),
            &screen(&text("3분 전 60,000원 송금", 200)),
        )
        .await;
    assert!(got.is_err(), "the amount beside an age was dropped");
    assert_eq!(device.presses(), 0);
    let device = Device::new();
    let got = device
        .swapped(
            &value,
            &screen(&text("3분 전 50,000원 송금", 200)),
            &screen(&text("4분 전 50,000원 송금", 200)),
        )
        .await;
    assert!(got.is_ok(), "the age alone asked again: {got:?}");
}
