//! Approve, swap the mock Android screen, and assert both the policy result and input count.

use std::sync::Arc;
use std::time::Duration;

use agent_android_core::policy::ApprovalPolicyMode;
use agent_android_core::{
    AndroidAction, AndroidClient, ApprovalDecisionKind, ApprovalReceipt, MockAndroidBackend,
    ObserveOptions,
};
use agent_android_protocol::ScreenGeometry;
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
    _runtime: TempDir,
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
            _runtime: runtime,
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

#[tokio::test]
async fn an_accessibility_notice_in_a_clock_node_requires_a_new_approval() {
    let device = Device::new();
    let frame = |notice| screen(&system_ui("TextView", &format!(
        r#"text="12:35" content-desc="{notice}" resource-id="com.android.systemui:id/clock""#), [30, 0, 300, 65]));
    let action = json!({"action": "tap", "x": 540, "y": 950});
    let before = frame("USB device disconnected");
    let after = frame("USB device connected");
    assert_eq!(device.swapped(&action, &before, &after).await.unwrap_err()["error"], "APPROVAL_RECEIPT_REQUIRED");
    assert_eq!(device.presses(), 0);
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
    // The status bar clock at 420 dpi is about 112 px tall in landscape too.
    let clock = |said: &str| {
        screen("")
            + &system_ui(
                "TextView",
                &format!(r#"text="{said}" resource-id="com.android.systemui:id/clock""#),
                [20, 0, 300, 112],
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

/// The window's actual top edge strip can be taller than the fallback band.
#[tokio::test]
async fn measured_inset_on_secondary_display_and_unidentified_system_text() {
    let value = json!({"action": "tap", "x": 540, "y": 950, "display_id": 2});
    for (id, expected_press) in [
        ("com.android.systemui:id/clock", true),
        ("com.android.systemui:id/notification", false),
    ] {
        let device = Device::new();
        device
            .backend
            .state
            .lock()
            .unwrap()
            .vdisplay_geometries
            .insert(2, ScreenGeometry::new(1700, 1080, 320, 90));
        let top = |said: &str| {
            screen("")
                + &system_ui(
                    "TextView",
                    &format!(
                        r#"text="{said}" resource-id="{id}" window-bounds="[0,0][1700,160]" display-id="2""#
                    ),
                    [20, 0, 300, 155],
                )
        };
        assert_eq!(
            device
                .swapped(&value, &top("12:34"), &top("12:35"))
                .await
                .is_ok(),
            expected_press,
            "{id}"
        );
        assert_eq!(device.presses(), usize::from(expected_press));
    }
}

#[tokio::test]
async fn manually_classified_text_pairs_in_both_orientations() {
    check_text_pairs(include_str!("approval_text_cases.tsv"), 73).await;
}

#[tokio::test]
async fn review_text_pairs_in_both_orientations() {
    check_text_pairs(include_str!("review_pairs.tsv"), 40).await;
}

async fn check_text_pairs(table: &str, expected_pairs: usize) {
    let mut cases = 0;
    let mut errors = Vec::new();
    let value = json!({"action": "tap", "x": 540, "y": 950});
    for row in table.lines().filter(|s| !s.starts_with('#')) {
        let fields: Vec<_> = row.split('\t').collect();
        let [approved, changed, plain, button, seek] = fields[..] else {
            panic!("bad case: {row}");
        };
        for (class, attrs, expected) in [
            ("TextView", "", plain),
            ("Button", "clickable=\"true\"", button),
            ("SeekBar", "", seek),
        ] {
            assert!(matches!(expected, "ask" | "press"));
            for (width, height, rotation) in [(1080, 2400, 0), (2400, 1080, 90)] {
                cases += 1;
                let device = Device::new();
                device.backend.state.lock().unwrap().geometry =
                    ScreenGeometry::new(width, height, 420, rotation);
                let extra = |said: &str| {
                    screen(&node(
                        class,
                        &format!(r#"text="{said}" {attrs}"#),
                        [40, 160, 800, 250],
                    ))
                };
                let result = device
                    .swapped(&value, &extra(approved), &extra(changed))
                    .await;
                let matches = if expected == "press" {
                    result.is_ok() && device.presses() == 1
                } else {
                    device.presses() == 0
                        && result.as_ref().is_err_and(|r| {
                            r["error"] == "APPROVAL_RECEIPT_REQUIRED"
                                && r["details"]["card_id"].is_string()
                        })
                };
                if !matches {
                    errors.push(format!("{approved:?} -> {changed:?}, {class} @ {rotation}: expected {expected}, got {result:?}"));
                }
            }
        }
    }
    assert_eq!(cases, expected_pairs * 6);
    assert!(
        errors.is_empty(),
        "{} of {cases} failed:\n{}",
        errors.len(),
        errors.join("\n")
    );
}

#[tokio::test]
async fn a_new_picture_restarts_the_quiet_period_and_then_can_be_approved() {
    let value = json!({"action": "tap", "x": 540, "y": 950});
    let badge = |n| screen(&text(&format!("알림 {n}"), 200));
    let device = Device::new();
    device.show(&badge(3));
    let first = device.approve(&device.ask(&value).await);
    device.show(&badge(4));
    let changed = device.act(&value, Some(&first)).await.unwrap_err();
    assert!(
        changed["message"]
            .as_str()
            .unwrap()
            .contains("came: 알림 4")
    );
    let second = device.approve(changed["details"]["card_id"].as_str().unwrap());
    device.show(&badge(5));
    let refused = device.act(&value, Some(&second)).await.unwrap_err();
    assert_eq!(refused["details"]["keeps_changing"], true);
    assert!(refused["details"]["card_id"].is_null());
    tokio::time::sleep(Duration::from_millis(1550)).await;
    device.show(&badge(6));
    let refused = device.act(&value, None).await.unwrap_err();
    assert_eq!(refused["details"]["keeps_changing"], true);
    assert!(refused["details"]["card_id"].is_null());
    assert_eq!(device.presses(), 0);
    tokio::time::sleep(Duration::from_millis(1550)).await;
    let third = device.approve(&device.ask(&value).await);
    device.act(&value, Some(&third)).await.unwrap();
    assert_eq!(device.presses(), 1);
    device.show(&badge(7));
    let fourth = device.approve(&device.ask(&value).await);
    device.show(&badge(8));
    let changed_after_success = device.act(&value, Some(&fourth)).await.unwrap_err();
    assert!(changed_after_success["details"]["card_id"].is_string());
    assert_eq!(device.presses(), 1);
}

fn png(img: image::RgbaImage) -> Vec<u8> {
    let mut out = std::io::Cursor::new(Vec::new());
    image::DynamicImage::ImageRgba8(img)
        .write_to(&mut out, image::ImageFormat::Png)
        .unwrap();
    out.into_inner()
}

#[tokio::test]
async fn black_content_with_visible_system_bars_is_not_approvable() {
    let value = json!({"action": "tap", "x": 540, "y": 950});
    for (first, last) in [(0, 42), (1150, 1200)] {
        let mut img = image::RgbaImage::from_pixel(540, 1200, image::Rgba([0, 0, 0, 255]));
        for y in first..last {
            for x in 0..540 {
                img.put_pixel(x, y, image::Rgba([242, 242, 242, 255]));
            }
        }
        let device = Device::new();
        {
            let mut st = device.backend.state.lock().unwrap();
            st.mock_ax_fail = true;
            st.mock_png_override = Some(png(img));
        }
        let refusal = device.act(&value, None).await.unwrap_err();
        assert_eq!(refusal["error"], "SCREEN_UNREADABLE", "{refusal}");
        assert!(refusal["details"]["card_id"].is_null());
        assert_eq!(device.presses(), 0);
    }
}

#[tokio::test]
async fn an_unidentified_pixel_header_is_part_of_the_approved_screen() {
    let device = Device::new();
    let frame = |changed: bool| {
        let mut picture = image::RgbaImage::from_pixel(270, 600, image::Rgba([228, 229, 231, 255]));
        for (_, y, pixel) in picture.enumerate_pixels_mut() {
            if y < 22 {
                *pixel = image::Rgba([88, 104, 121, 255]);
            }
        }
        if changed {
            picture.put_pixel(210, 10, image::Rgba([10, 20, 30, 255]));
        }
        png(picture)
    };
    let show = |changed| {
        let mut state = device.backend.state.lock().unwrap();
        state.mock_ax_fail = true;
        state.mock_png_override = Some(frame(changed));
    };
    let action = json!({"action": "tap", "x": 540, "y": 950});
    show(false);
    let approval = device.approve(&device.ask(&action).await);
    show(true);
    assert_eq!(device.act(&action, Some(&approval)).await.unwrap_err()["error"], "APPROVAL_RECEIPT_REQUIRED");
    assert_eq!(device.presses(), 0);
}

#[tokio::test]
async fn a_pixel_only_vertical_stroke_is_not_assumed_to_be_a_caret() {
    let value = json!({"action": "tap", "x": 540, "y": 950});
    let frame = |caret: bool, content_x: u32| {
        let mut img = image::RgbaImage::from_pixel(540, 1200, image::Rgba([248, 249, 252, 255]));
        for y in 400..460 {
            for x in content_x..content_x + 60 {
                img.put_pixel(x, y, image::Rgba([10, 20, 30, 255]));
            }
        }
        if caret {
            for y in 700..740 {
                for x in 300..304 {
                    img.put_pixel(x, y, image::Rgba([0, 0, 0, 255]));
                }
            }
        }
        png(img)
    };
    // The isolated stroke alone could be a real caret, a | or l, or a drawn numeral 1.
    for (before, after, offset, press) in [
        (false, false, 40, true),
        (false, true, 40, false),
        (true, false, 40, false),
        (false, true, 120, false),
    ] {
        let device = Device::new();
        {
            let mut st = device.backend.state.lock().unwrap();
            st.mock_ax_fail = true;
            st.mock_png_override = Some(frame(before, 40));
        }
        let approval = device.approve(&device.ask(&value).await);
        device.backend.state.lock().unwrap().mock_png_override = Some(frame(after, offset));
        let result = device.act(&value, Some(&approval)).await;
        assert_eq!(result.is_ok(), press, "{result:?}");
        assert_eq!(device.presses(), usize::from(press));
    }
}

#[tokio::test]
async fn codes_never_reach_refusals_cards_or_disk_but_amounts_and_dates_do() {
    let value = json!({"action": "tap", "x": 540, "y": 950});
    let fixture = |code: &str, total: &str| {
        text("인증번호를 입력하세요", 200)
            + &text(code, 350)
            + &text(total, 500)
            + &text("Date: 20261225", 660)
            + &node(
                "Button",
                &format!(r#"text="송금 {code}" clickable="true""#),
                W,
            )
    };
    for (before, after) in [
        ("123 456", "654 321"),
        ("123.456", "654.321"),
        ("123-456", "654-321"),
        ("1 2 3 4 5 6", "6 5 4 3 2 1"),
    ] {
        let device = Device::new();
        let err = device
            .swapped(
                &value,
                &fixture(before, "금액 500000"),
                &fixture(after, "금액 600000"),
            )
            .await
            .unwrap_err();
        assert_eq!(device.presses(), 0);
        let path = device._runtime.path().join("approvals.json");
        let file: Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
        let shown = [
            err["message"].as_str().unwrap().to_string(),
            err["details"].to_string(),
            file["cards"].to_string(),
            file["shown_screens"].to_string(),
        ];
        for text in shown {
            assert!(!text.contains(before) && !text.contains(after));
            assert!(!text.contains("**3 456") && !text.contains("**4 321"));
        }
        let msg = err["message"].as_str().unwrap();
        assert!(msg.contains("금액 500000") && msg.contains("금액 600000"));
        assert!(file["shown_screens"].to_string().contains("20261225"));
    }
    let boxed = |parts: &[&str]| {
        let mut nodes = text("Verification code", 200) + &text("₩50,000", 380);
        for (i, part) in parts.iter().enumerate() {
            let x = 20 + 120 * i as i32;
            nodes += &node(
                if i % 2 == 0 { "EditText" } else { "TextView" },
                &format!(r#"text="{part}""#),
                [x, 600, x + 110, 660],
            );
        }
        nodes + &node("Button", r#"text="송금" clickable="true""#, W)
    };
    for (before, after) in [
        (
            vec!["1", "2", "3", "4", "5", "6"],
            vec!["1", "2", "3", "9", "5", "6"],
        ),
        (vec!["123", "456"], vec!["654", "321"]),
    ] {
        let device = Device::new();
        let err = device
            .swapped(&value, &boxed(&before), &boxed(&after))
            .await
            .unwrap_err();
        assert_eq!(err["error"], "APPROVAL_RECEIPT_REQUIRED");
        assert_eq!(device.presses(), 0);
        let file: Value = serde_json::from_slice(
            &std::fs::read(device._runtime.path().join("approvals.json")).unwrap(),
        )
        .unwrap();
        for lines in file["shown_screens"].as_object().unwrap().values() {
            let shown: Vec<_> = lines
                .as_array()
                .unwrap()
                .iter()
                .map(|v| v.as_str().unwrap().split('\u{1f}').next().unwrap())
                .collect();
            assert!(shown.contains(&"****"));
            assert!(shown.contains(&"₩50,000"));
            assert!(
                !before
                    .iter()
                    .chain(after.iter())
                    .any(|part| shown.contains(part))
            );
        }
    }
}

#[tokio::test]
async fn transfer_details_are_visible_beside_password_and_otp_fields() {
    for cue in ["비밀번호 입력", "인증번호"] {
        for account in ["계좌 110-123-456789", "110-123-456789"] {
            let device = Device::new();
            device.show(&screen(&(
                text(cue, 100) + &text("735192", 180) + &text(account, 400) + &text("50,000원", 600)
            )));
            let card = device.ask(&json!({"action": "tap", "x": 540, "y": 950})).await;
            let broker = device.client.approval_broker();
            let shown = broker.list_pending_for_operator().into_iter().find(|c| c.card_id == card).unwrap().summary;
            assert!(shown.contains("6789") && shown.contains("받는 분 김민수") && shown.contains("50,000원"), "{shown}");
            assert!(!shown.contains("735192") && !shown.contains("110-123-456789"));
            assert!(!broker.get_card(&card).unwrap().summary.contains("김민수"));
        }
    }
}

#[test]
fn loading_legacy_whole_screen_removes_it_and_keeps_human_readable_values() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("approvals.json");
    std::fs::write(
        &path,
        serde_json::to_vec(&json!({"last_asked_screen": ["코드 123456", "110-123-456789"]}))
            .unwrap(),
    )
    .unwrap();
    let _broker = agent_android_core::ApprovalBroker::new("test").with_disk_path(path.clone());
    let result = std::fs::read_to_string(path).unwrap();
    assert!(!result.contains("last_asked_screen") && !result.contains("123456"));
    use agent_android_core::approval::masked_screen;
    for keep in [
        "2026-12-25",
        "2026.12.25",
        "Date: 20261225",
        "2026년 12월 25일",
        "12:30",
        "금액 500000",
        "50,000원",
        "₩50,000",
        "Price 500000",
    ] {
        let masked = masked_screen(&["인증번호를 입력하세요".to_string(), keep.to_string()]);
        assert_eq!(masked[1], keep);
    }
    assert_eq!(
        masked_screen(&["인증 코드 123456".into()])[0],
        "인증 코드 ****"
    );
    assert_eq!(masked_screen(&["코드 123456".into()])[0], "코드 **3456");
}
