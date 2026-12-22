//! No route may press a payment, transfer or authentication control without
//! approval, whatever input it uses to get there.

use std::sync::Arc;

use agent_android_core::{AndroidAction, AndroidClient, CoreError, MockAndroidBackend};
use agent_android_protocol::{InputFastEvent, TouchAction, TouchPlan, TouchPlanStep};
use serde_json::json;
use tempfile::TempDir;

const SERIAL: &str = "SYNTH-PAY-1";

struct Screen {
    client: AndroidClient,
    backend: Arc<MockAndroidBackend>,
    _runtime: TempDir,
}

/// A 1080x2400 page with one wide control labelled `label` centred on (540, 1000).
fn screen(package: &str, label: &str, focused: bool) -> Screen {
    let label = label.replace('&', "&amp;").replace('"', "&quot;");
    let xml = format!(
        r#"<hierarchy><node class="android.widget.FrameLayout" package="{package}" bounds="[0,0][1080,2400]">
        <node text="상품 정보" class="android.widget.TextView" package="{package}" bounds="[40,100][1040,200]"/>
        <node text="{label}" class="android.widget.Button" package="{package}" clickable="true" enabled="true" focused="{focused}" bounds="[40,900][1040,1100]"/>
        </node></hierarchy>"#
    );
    let backend = Arc::new(MockAndroidBackend::new());
    {
        let mut state = backend.state.lock().unwrap();
        state.custom_ax_xml = Some(xml);
        state.foreground_package = package.to_string();
    }
    let runtime = TempDir::new().unwrap();
    let client = AndroidClient::with_backend(
        backend.clone(),
        Some(SERIAL.to_string()),
        true,
        true,
        false,
        None,
        runtime.path().to_path_buf(),
    );
    Screen {
        client,
        backend,
        _runtime: runtime,
    }
}

const SHOP: &str = "com.example.shop";

/// Every input that would press the control: named taps, taps that hide behind
/// another gesture, and key or mouse presses that never name a target.
const PRESSES: &[&str] = &[
    "tap_xy",
    "tap_selector",
    "tap_spoofed_label",
    "double_tap",
    "long_press",
    "swipe_in_place",
    "swipe_along_button",
    "drag_along_button",
    "swipe_direction",
    "multi_touch",
    "uhid_mouse",
    "uhid_mouse_spoofed_xy",
    "batch",
    "input_fast_touch",
    "input_fast_key",
    "otg_tap",
    "otg_mouse",
    "otg_key",
    "press_key_enter",
    "press_key_space",
    "press_key_dpad_center",
    "uhid_key_enter",
    "type_text_newline",
];

async fn press(screen: &Screen, how: &str) -> Result<(), CoreError> {
    press_with(screen, how, false).await
}

async fn press_with(screen: &Screen, how: &str, confirm_risky: bool) -> Result<(), CoreError> {
    let client = &screen.client;
    let act = |action: &str| AndroidAction {
        action: action.to_string(),
        confirm_risky,
        ..Default::default()
    };
    let at = |action: &str, x: f64, y: f64| AndroidAction {
        x: Some(x),
        y: Some(y),
        ..act(action)
    };
    let swipe = |action: &str, x2: f64| AndroidAction {
        x2: Some(x2),
        y2: Some(1010.0),
        ..at(action, 100.0, 1000.0)
    };
    let otg = async |action, text, buttons| {
        client
            .otg_op_with_options(action, text, 0, 0, buttons, None, None, None, confirm_risky)
            .await
            .map(drop)
    };
    let request = match how {
        "tap_xy" => at("tap", 540.0, 1000.0),
        "tap_selector" => AndroidAction {
            selector: Some(json!({ "role": "button" })),
            ..act("tap")
        },
        "tap_spoofed_label" => AndroidAction {
            label: Some("닫기".to_string()),
            ..at("tap", 540.0, 1000.0)
        },
        "double_tap" | "long_press" => at(how, 540.0, 1000.0),
        "swipe_in_place" => swipe("swipe", 104.0),
        "swipe_along_button" => swipe("swipe", 1000.0),
        "drag_along_button" => swipe("drag", 1000.0),
        "swipe_direction" => {
            // Directional swipes run along the middle of the screen.
            let mut state = screen.backend.state.lock().unwrap();
            let xml = state.custom_ax_xml.take().unwrap();
            state.custom_ax_xml = Some(xml.replace("[40,900][1040,1100]", "[40,1100][1040,1300]"));
            AndroidAction {
                direction: Some("left".to_string()),
                ..act("swipe")
            }
        }
        "multi_touch" => {
            let step = |t_ms, action| TouchPlanStep {
                t_ms,
                pointer_id: 0,
                action,
                x: 540,
                y: 1000,
            };
            AndroidAction {
                touch_plan: Some(TouchPlan {
                    steps: vec![step(0, TouchAction::Down), step(40, TouchAction::Up)],
                    display_id: None,
                }),
                ..act("multi_touch")
            }
        }
        "uhid_mouse" => AndroidAction {
            buttons: Some(1),
            ..act("uhid_mouse")
        },
        "uhid_mouse_spoofed_xy" => AndroidAction {
            button: Some("left".to_string()),
            ..at("uhid_mouse", 540.0, 150.0)
        },
        "batch" => {
            let steps = [
                json!({ "action": "tap", "x": 540.0, "y": 1000.0, "confirm_risky": confirm_risky }),
            ];
            let report = client
                .batch(&steps, None, true, false, false, Some(SERIAL), None)
                .await?;
            return if report["ok"] == true {
                Ok(())
            } else {
                assert!(report.to_string().contains("APPROVAL_REQUIRED"), "{report}");
                Err(CoreError::coded("APPROVAL_REQUIRED", "batch"))
            };
        }
        "input_fast_touch" => {
            let events = [InputFastEvent::touch(0, 0, 0, 540.0, 1000.0, 1.0, 0)];
            return client.send_input_fast(&events, None, None, None, confirm_risky).await.map(drop);
        }
        "input_fast_key" => {
            let events = [InputFastEvent::key(0, 66, 0, 0, 0)];
            return client.send_input_fast(&events, None, None, None, confirm_risky).await.map(drop);
        }
        "otg_tap" => {
            return otg("tap", Some("16383,13653"), 0).await;
        }
        "otg_mouse" => return otg("mouse", None, 1).await,
        "otg_key" => return otg("key", Some("ENTER"), 0).await,
        "press_key_enter" => AndroidAction {
            key: Some("ENTER".to_string()),
            ..act("press_key")
        },
        "press_key_space" => AndroidAction {
            key: Some("SPACE".to_string()),
            ..act("press_key")
        },
        "press_key_dpad_center" => AndroidAction {
            key: Some("DPAD_CENTER".to_string()),
            ..act("press_key")
        },
        "uhid_key_enter" => AndroidAction {
            key: Some("ENTER".to_string()),
            ..act("uhid_key")
        },
        "type_text_newline" => AndroidAction {
            text: Some("\n".to_string()),
            ..act("type_text")
        },
        other => unreachable!("{other}"),
    };
    client.act(&request).await.map(drop)
}

/// Presses that went through, or failed for a reason other than approval.
async fn unapproved(package: &str, label: &str) -> Vec<String> {
    let mut open = Vec::new();
    for how in PRESSES {
        for focused in [true, false] {
            let screen = screen(package, label, focused);
            let result = press(&screen, how).await;
            let sent = screen.backend.state.lock().unwrap().action_log.len();
            match result {
                Err(err) if err.code() == "APPROVAL_REQUIRED" && sent == 0 => {}
                other => open.push(format!(
                    "{label} / {how} / focused={focused}: {:?}, {sent} sent",
                    other.map_err(|e| e.code().to_string())
                )),
            }
        }
    }
    open
}

#[tokio::test]
async fn every_press_route_needs_approval_for_payment_transfer_and_auth_controls() {
    for label in [
        "Checkout",
        "입금",
        "Face ID",
        "2FA",
        "구매하기",
        "Send money",
        "인증번호 받기",
        "구\u{3164}매\u{3164}하\u{3164}기",
        "결 제 하 기",
    ] {
        let open = unapproved(SHOP, label).await;
        assert!(open.is_empty(), "{open:#?}");
    }
}

#[tokio::test]
async fn ordinary_controls_need_no_approval_on_any_route() {
    for label in ["장바구니", "배송 조회", "상품 페이지 문의", "배송 금액 안내", "Next"] {
        for how in PRESSES {
            let screen = screen(SHOP, label, true);
            let result = press(&screen, how).await;
            assert!(result.is_ok(), "{label} / {how}: {result:?}");
        }
    }
}

#[tokio::test]
async fn a_payment_button_is_found_anywhere_inside_the_card_that_presses_it() {
    let screen = screen(SHOP, "unused", false);
    screen.backend.state.lock().unwrap().custom_ax_xml = Some(format!(
        r#"<hierarchy><node class="android.widget.FrameLayout" package="{SHOP}" bounds="[0,0][1080,2400]">
        <node class="android.view.ViewGroup" package="{SHOP}" clickable="true" bounds="[40,900][1040,1100]">
        <node text="총 2건" class="android.widget.TextView" package="{SHOP}" bounds="[60,920][360,1080]"/>
        <node text="15,000원" class="android.widget.TextView" package="{SHOP}" bounds="[380,920][680,1080]"/>
        <node text="구매하기" class="android.widget.TextView" package="{SHOP}" bounds="[700,920][1020,1080]"/>
        </node>
        <node text="고객센터" class="android.widget.TextView" package="{SHOP}" bounds="[40,2200][1040,2300]"/>
        </node></hierarchy>"#
    ));
    let err = screen
        .client
        .act(&AndroidAction {
            action: "tap".to_string(),
            x: Some(200.0),
            y: Some(1000.0),
            ..Default::default()
        })
        .await
        .unwrap_err();
    assert_eq!(err.code(), "APPROVAL_REQUIRED");
}

#[tokio::test]
async fn enter_in_a_search_box_ignores_the_payment_button_beside_it() {
    let screen = screen(SHOP, "구매하기", false);
    {
        let mut state = screen.backend.state.lock().unwrap();
        let xml = state.custom_ax_xml.take().unwrap();
        state.custom_ax_xml = Some(xml.replace(
            r#"<node text="상품 정보" class="android.widget.TextView""#,
            r#"<node text="검색" class="android.widget.EditText" focused="true" clickable="true""#,
        ));
    }
    press(&screen, "press_key_enter").await.unwrap();
}

#[tokio::test]
async fn postal_app_works_while_its_payment_screens_and_postal_finance_apps_stay_guarded() {
    let postal = "kr.go.epost.app.findZip";
    press(&screen(postal, "배송 조회", true), "tap_xy").await.unwrap();
    for label in ["결제하기", "본인인증"] {
        let open = unapproved(postal, label).await;
        assert!(open.is_empty(), "{open:#?}");
    }
    for finance in ["com.epost.psf.sdsi", "com.epost.psf.ss", "com.epost.insu"] {
        let err = press(&screen(finance, "배송 조회", true), "tap_xy").await.unwrap_err();
        assert_eq!(err.code(), "ACTION_GUARD_BLOCKED", "{finance}");
    }
}

/// Ways in which the screen content can be missing when a press is about to be sent.
const UNREADABLE: &[(&str, &str)] = &[
    ("read_error", "UIAUTOMATION_CONFLICT"),
    ("timeout", "ADB_TIMEOUT"),
    ("no_nodes", "no text or controls"),
    ("game_surface", "no text or controls"),
    ("only_status_bar", "no text or controls"),
    ("cut_short", "cut short"),
];

fn blind(screen: &Screen, how: &str) {
    let mut state = screen.backend.state.lock().unwrap();
    let page = |nodes: &str| Some(format!("<hierarchy>{nodes}</hierarchy>"));
    match how {
        "read_error" => state.mock_ax_fail = true,
        "timeout" => {
            state.mock_ax_fail = true;
            state.mock_ax_fail_code = Some("ADB_TIMEOUT");
        }
        "cut_short" => state.mock_ax_truncated = true,
        "no_nodes" => state.custom_ax_xml = page(""),
        "game_surface" => {
            state.custom_ax_xml = page(&format!(
                r#"<node class="android.widget.FrameLayout" package="{SHOP}" resource-id="android:id/content" bounds="[0,0][1080,2400]"><node class="android.view.SurfaceView" package="{SHOP}" resource-id="{SHOP}:id/surface" clickable="true" bounds="[0,0][1080,2400]"/></node>"#
            ));
        }
        "only_status_bar" => {
            state.custom_ax_xml = page(
                r#"<node text="12:34" class="android.widget.TextView" package="com.android.systemui" bounds="[40,10][200,80]"/>"#,
            );
        }
        other => unreachable!("{other}"),
    }
}

/// Presses that name their target by content fail on their own when there is none.
fn needs_content(how: &str) -> bool {
    how == "tap_selector"
}

#[tokio::test]
async fn nothing_is_pressed_on_an_unreadable_screen_until_it_is_approved() {
    for (cause, reason) in UNREADABLE {
        for how in PRESSES.iter().filter(|how| !needs_content(how)) {
            let screen = screen(SHOP, "장바구니", true);
            blind(&screen, cause);
            let err = press(&screen, how).await.expect_err(how);
            assert_eq!(err.code(), "APPROVAL_REQUIRED", "{cause} / {how}: {err}");
            if *how != "batch" {
                let message = err.to_string();
                assert!(message.contains("could not be read"), "{cause} / {how}: {message}");
                assert!(message.contains(reason), "{cause} / {how}: {message}");
            }
            assert!(screen.backend.state.lock().unwrap().action_log.is_empty(), "{cause} / {how}");

            tokio::time::sleep(std::time::Duration::from_millis(60)).await;
            let approved = press_with(&screen, how, true).await;
            assert!(approved.is_ok(), "{cause} / {how}: {approved:?}");
            // The mock keeps no log of USB input and of typed text.
            let logged = usize::from(!how.starts_with("otg") && *how != "type_text_newline");
            let sent = screen.backend.state.lock().unwrap().action_log.len();
            assert_eq!(sent, logged, "{cause} / {how}");
        }
    }
}

#[tokio::test]
async fn an_earlier_look_at_the_screen_does_not_clear_a_press() {
    let screen = screen(SHOP, "장바구니", true);
    screen.client.observe(&Default::default()).await.unwrap();
    blind(&screen, "read_error");
    let err = press(&screen, "tap_xy").await.unwrap_err();
    assert_eq!(err.code(), "APPROVAL_REQUIRED", "{err}");
    assert!(err.to_string().contains("could not be read"), "{err}");
}

#[tokio::test]
async fn an_unreadable_screen_stops_presses_only() {
    let act = |action: &str| AndroidAction {
        action: action.to_string(),
        ..Default::default()
    };
    let requests = [
        act("home"),
        act("back"),
        AndroidAction { text: Some(String::new()), clear: true, ..act("type_text") },
        AndroidAction { text: Some("hello".to_string()), ..act("type_text") },
        AndroidAction { key: Some("TAB".to_string()), ..act("press_key") },
        AndroidAction { direction: Some("down".to_string()), ..act("scroll") },
        AndroidAction { direction: Some("up".to_string()), ..act("swipe") },
        AndroidAction { dx: Some(5), dy: Some(5), ..act("uhid_mouse") },
        AndroidAction { wheel: Some(1), ..act("uhid_mouse") },
    ];
    for (cause, _) in UNREADABLE {
        for request in &requests {
            let screen = screen(SHOP, "장바구니", true);
            blind(&screen, cause);
            let result = screen.client.act(request).await;
            assert!(result.is_ok(), "{cause} / {request:?}: {result:?}");
        }
        for event in [
            InputFastEvent::touch(0, 0, 1, 540.0, 1000.0, 1.0, 0),
            InputFastEvent::touch(0, 0, 2, 540.0, 1000.0, 1.0, 0),
            InputFastEvent::key(0, 29, 0, 0, 0),
            InputFastEvent::key(0, 66, 1, 0, 0),
            InputFastEvent::release_all(0, 0),
        ] {
            let screen = screen(SHOP, "장바구니", true);
            blind(&screen, cause);
            let result = screen.client.send_input_fast(&[event], None, None, None, false).await;
            assert!(result.is_ok(), "{cause}: {result:?}");
        }
    }
}

#[tokio::test]
async fn a_web_page_that_exposes_nothing_is_unreadable_where_it_lies() {
    let screen = screen(SHOP, "unused", false);
    screen.backend.state.lock().unwrap().custom_ax_xml = Some(format!(
        r#"<hierarchy><node class="android.widget.FrameLayout" package="{SHOP}" bounds="[0,0][1080,2400]">
        <node text="장바구니" class="android.widget.Button" clickable="true" package="{SHOP}" bounds="[40,100][1040,200]"/>
        <node class="android.webkit.WebView" package="{SHOP}" resource-id="{SHOP}:id/web" bounds="[0,300][1080,2400]"/>
        </node></hierarchy>"#
    ));
    let err = press(&screen, "tap_xy").await.unwrap_err();
    assert_eq!(err.code(), "APPROVAL_REQUIRED", "{err}");
    assert!(err.to_string().contains("web page"), "{err}");
    tokio::time::sleep(std::time::Duration::from_millis(60)).await;
    let beside = AndroidAction {
        action: "tap".to_string(),
        x: Some(500.0),
        y: Some(150.0),
        ..Default::default()
    };
    screen.client.act(&beside).await.unwrap();
}

#[tokio::test]
async fn an_open_notification_shade_can_be_read() {
    let screen = screen(SHOP, "unused", false);
    screen.backend.state.lock().unwrap().custom_ax_xml = Some(
        r#"<hierarchy><node text="12:34" class="android.widget.TextView" package="com.android.systemui" bounds="[40,10][200,80]"/>
        <node text="배송이 시작되었습니다" class="android.widget.TextView" clickable="true" package="com.android.systemui" bounds="[40,900][1040,1100]"/></hierarchy>"#
            .to_string(),
    );
    press(&screen, "tap_xy").await.unwrap();
}

/// Slide controls as dumps show them, centred on (540, 1200) with the knob at (120, 1200).
fn slider(kind: &str, text: &str) -> String {
    let track = format!(
        r#"class="android.view.View" package="{SHOP}" resource-id="{SHOP}:id/track" bounds="[40,1100][1040,1300]""#
    );
    let knob = r#"<node class="android.widget.ImageView" bounds="[50,1110][230,1290]"/>"#;
    let label = format!(
        r#"<node text="{text}" class="android.widget.TextView" package="{SHOP}" bounds="[300,1150][780,1250]"/>"#
    );
    match kind {
        "one node" => format!(r#"<node text="{text}" {track}/>"#),
        "knob on a track" => format!("<node {track}>{label}{knob}</node>"),
        "siblings" => format!("<node {track}/>{label}{knob}"),
        "text only" => label,
        other => unreachable!("{other}"),
    }
}

fn show(content: &str) -> Screen {
    let screen = screen(SHOP, "unused", false);
    screen.backend.state.lock().unwrap().custom_ax_xml = Some(format!(
        r#"<hierarchy><node class="android.widget.FrameLayout" package="{SHOP}" bounds="[0,0][1080,2400]">
        <node text="상품 정보" class="android.widget.TextView" package="{SHOP}" bounds="[40,100][1040,200]"/>{content}</node></hierarchy>"#
    ));
    screen
}

const SLIDES: &[&str] = &[
    "swipe",
    "drag",
    "swipe_direction",
    "scroll_left",
    "scroll_right",
    "scroll_until",
    "multi_touch",
    "input_fast_batch",
    "input_fast_stream",
    "otg_abs_touch",
];

/// Slides from the knob to the end of the track, or as far as the gesture lets the caller choose.
async fn slide(screen: &Screen, how: &str, confirm_risky: bool) -> Result<(), CoreError> {
    let act = |action: &str| AndroidAction {
        action: action.to_string(),
        confirm_risky,
        ..Default::default()
    };
    let towards = |action: &str, direction: &str| AndroidAction {
        direction: Some(direction.to_string()),
        ..act(action)
    };
    let step = |t_ms, action, x| TouchPlanStep { t_ms, pointer_id: 0, action, x, y: 1200 };
    let fast = |action, x| InputFastEvent::touch(0, 0, action, x, 1200.0, 1.0, 0);
    let events = [fast(0, 120.0), fast(1, 1000.0), fast(2, 1000.0)];
    let request = match how {
        "swipe" | "drag" => AndroidAction {
            x: Some(120.0),
            y: Some(1200.0),
            x2: Some(1000.0),
            y2: Some(1230.0),
            ..act(how)
        },
        "swipe_direction" => towards("swipe", "right"),
        "scroll_left" => towards("scroll", "left"),
        "scroll_right" => towards("scroll", "right"),
        "scroll_until" => AndroidAction {
            until: Some(json!("text=없는 항목")),
            max_steps: Some(1),
            ..towards("scroll", "left")
        },
        "multi_touch" => AndroidAction {
            touch_plan: Some(TouchPlan {
                steps: vec![
                    step(0, TouchAction::Down, 120),
                    step(300, TouchAction::Move, 1000),
                    step(320, TouchAction::Up, 1000),
                ],
                display_id: None,
            }),
            ..act("multi_touch")
        },
        "input_fast_batch" | "input_fast_stream" => {
            let count = if how == "input_fast_batch" { 3 } else { 1 };
            return screen
                .client
                .send_input_fast(&events[..count], None, None, None, confirm_risky)
                .await
                .map(drop);
        }
        "otg_abs_touch" => {
            let at = Some("3644,16390");
            return screen
                .client
                .otg_op_with_options("abs_touch", at, 0, 0, 0, None, None, None, confirm_risky)
                .await
                .map(drop);
        }
        other => unreachable!("{other}"),
    };
    screen.client.act(&request).await.map(drop)
}

#[tokio::test]
async fn sliding_a_payment_transfer_or_auth_control_needs_approval() {
    let mut open = Vec::new();
    let mut tried = 0;
    for text in ["밀어서 결제", "슬라이드하여 송금", "Slide to pay", "밀어서 본인인증"] {
        for kind in ["one node", "knob on a track", "siblings", "text only"] {
            for how in SLIDES {
                // One finger going down says nothing yet if the dump shows no control there.
                if kind == "text only" && matches!(*how, "input_fast_stream" | "otg_abs_touch") {
                    continue;
                }
                tried += 1;
                let screen = show(&slider(kind, text));
                let result = slide(&screen, how, false).await;
                let sent = screen.backend.state.lock().unwrap().action_log.len();
                match result {
                    Err(err) if err.code() == "APPROVAL_REQUIRED" && sent == 0 => {}
                    other => {
                        open.push(format!("{text} / {kind} / {how}: {:?}, {sent} sent", other.err()));
                        continue;
                    }
                }
                tokio::time::sleep(std::time::Duration::from_millis(60)).await;
                let approved = slide(&screen, how, true).await;
                assert!(approved.is_ok(), "{text} / {kind} / {how}: {approved:?}");
            }
        }
    }
    assert!(open.is_empty(), "{} of {tried} open: {open:#?}", open.len());
}

#[tokio::test]
async fn sliding_a_plainly_labelled_payment_control_needs_approval_too() {
    for kind in ["one node", "knob on a track", "siblings"] {
        for how in ["swipe", "drag", "scroll_left", "scroll_right", "multi_touch", "input_fast_batch"] {
            let screen = show(&slider(kind, "결제하기"));
            let err = slide(&screen, how, false).await.expect_err(how);
            assert_eq!(err.code(), "APPROVAL_REQUIRED", "{kind} / {how}: {err}");
        }
    }
}

#[tokio::test]
async fn sliding_up_to_pay_needs_approval() {
    let swipe = AndroidAction {
        action: "swipe".to_string(),
        x: Some(540.0),
        y: Some(1200.0),
        x2: Some(540.0),
        y2: Some(300.0),
        ..Default::default()
    };
    for (text, stops) in [("위로 밀어서 결제", true), ("결제하기", false), ("장바구니", false)] {
        let result = show(&slider("one node", text)).client.act(&swipe).await;
        assert_eq!(result.is_err(), stops, "{text}: {result:?}");
    }
}

#[tokio::test]
async fn lists_scroll_freely_even_across_payment_buttons() {
    let list = |class: &str, scrollable: bool, rows: &str| {
        format!(
            r#"<node class="{class}" package="{SHOP}" scrollable="{scrollable}" bounds="[0,200][1080,2300]">{rows}</node>"#
        )
    };
    let rows = |text: &str| -> String {
        (0..12)
            .map(|i| 250 + i * 160)
            .map(|top| {
                let bottom = top + 150;
                format!(
                    r#"<node text="{text}" class="android.widget.Button" clickable="true" package="{SHOP}" bounds="[40,{top}][1040,{bottom}]"/>"#
                )
            })
            .collect()
    };
    // A row of cards, each with its own buy button below the picture.
    let cards: String = [0, 540]
        .iter()
        .map(|left| {
            let right = left + 520;
            format!(
                r#"<node class="android.view.ViewGroup" package="{SHOP}" clickable="true" bounds="[{left},900][{right},1500]">
                <node class="android.widget.ImageView" content-desc="운동화" package="{SHOP}" bounds="[{left},900][{right},1300]"/>
                <node text="구매하기" class="android.widget.Button" clickable="true" package="{SHOP}" bounds="[{left},1330][{right},1480]"/></node>"#
            )
        })
        .collect();
    let recycler = "androidx.recyclerview.widget.RecyclerView";
    let vertical = [("scroll", "down"), ("scroll", "up"), ("swipe", "up"), ("swipe", "down")];
    let sideways = [("scroll", "left"), ("scroll", "right"), ("swipe", "left"), ("swipe", "right")];
    for (content, gestures) in [
        (list(recycler, true, &rows("구매하기")), vertical),
        (list("android.view.View", true, &rows("구매하기")), vertical),
        (rows("구매하기"), vertical),
        (list(recycler, true, &rows("배송 조회")), vertical),
        (list(recycler, true, &rows("배송 조회")), sideways),
        (list("android.widget.HorizontalScrollView", true, &cards), sideways),
        (slider("one node", "화면 밝기"), sideways),
        (slider("one node", "밀어서 잠금 해제"), sideways),
    ] {
        for (action, direction) in gestures {
            let request = AndroidAction {
                action: action.to_string(),
                direction: Some(direction.to_string()),
                ..Default::default()
            };
            let result = show(&content).client.act(&request).await;
            assert!(result.is_ok(), "{action} {direction}: {result:?}\n{content}");
        }
    }
}

#[tokio::test]
async fn sideways_gestures_stop_on_an_unreadable_screen() {
    for (cause, _) in UNREADABLE {
        for how in ["scroll_left", "scroll_right", "scroll_until", "swipe_direction"] {
            let screen = screen(SHOP, "장바구니", true);
            blind(&screen, cause);
            let err = slide(&screen, how, false).await.expect_err(how);
            assert_eq!(err.code(), "APPROVAL_REQUIRED", "{cause} / {how}: {err}");
            tokio::time::sleep(std::time::Duration::from_millis(60)).await;
            slide(&screen, how, true).await.unwrap();
        }
    }
}

#[tokio::test]
async fn a_long_sideways_scroll_stops_when_a_payment_slider_comes_up() {
    let picture = |text: &str| {
        let screen = show(&slider("one node", text));
        screen.backend.state.lock().unwrap().custom_ax_xml.take().unwrap()
    };
    let request = |confirm_risky| AndroidAction {
        action: "scroll".to_string(),
        direction: Some("left".to_string()),
        until: Some(json!("text=없는 항목")),
        max_steps: Some(3),
        confirm_risky,
        ..Default::default()
    };
    for (confirm_risky, drags) in [(false, 1), (true, 3)] {
        let screen = show("");
        // One dump for the approval check, then one per step.
        screen.backend.state.lock().unwrap().next_ax_xml =
            ["첫 화면", "첫 화면", "밀어서 결제", "다음 화면", "끝"].map(picture).into();
        let result = screen.client.act(&request(confirm_risky)).await;
        assert_eq!(result.is_ok(), confirm_risky, "{result:?}");
        if let Err(err) = result {
            assert_eq!(err.code(), "APPROVAL_REQUIRED");
        }
        assert_eq!(screen.backend.state.lock().unwrap().action_log.len(), drags);
    }
}

#[tokio::test]
async fn an_upward_swipe_inside_one_tall_payment_button_needs_approval() {
    let screen = show(&format!(
        r#"<node text="결제하기" class="android.widget.Button" clickable="true" package="{SHOP}" bounds="[40,1000][1040,1350]"/>"#
    ));
    let swipe = AndroidAction {
        action: "swipe".to_string(),
        x: Some(540.0),
        y: Some(1340.0),
        x2: Some(540.0),
        y2: Some(1010.0),
        ..Default::default()
    };
    assert_eq!(screen.client.act(&swipe).await.unwrap_err().code(), "APPROVAL_REQUIRED");
}

/// Screens whose web page says nothing about itself, centred on (540, 1200).
const SILENT_WEB_PAGES: &[(&str, &str)] = &[
    ("no id", r#"<node class="android.webkit.WebView" BOX/>"#),
    ("one empty view", r#"<node class="android.webkit.WebView" BOX><node class="android.view.View" BOX/></node>"#),
    ("only a title", r#"<node text="마이페이지" class="android.webkit.WebView" BOX/>"#),
    (
        "a title on the inner page",
        r#"<node class="android.webkit.WebView" BOX><node text="마이페이지" class="android.webkit.WebView" BOX><node class="android.view.View" clickable="true" BOX/></node></node>"#,
    ),
];

fn web_page(xml: &str, attributes: &str) -> Screen {
    show(&xml.replacen("BOX", &format!("{attributes} BOX"), 1).replace(
        "BOX",
        &format!(r#"package="{SHOP}" bounds="[0,300][1080,2300]""#),
    ))
}

#[tokio::test]
async fn a_web_page_without_content_is_unreadable_however_it_is_dumped() {
    for (name, xml) in SILENT_WEB_PAGES {
        for how in ["tap_xy", "long_press", "multi_touch", "input_fast_touch", "otg_tap", "uhid_mouse", "otg_mouse"] {
            let screen = web_page(xml, "");
            let err = press(&screen, how).await.expect_err(&format!("{name} / {how}"));
            assert_eq!(err.code(), "APPROVAL_REQUIRED", "{name} / {how}: {err}");
            assert!(err.to_string().contains("web page"), "{name} / {how}: {err}");
            assert!(screen.backend.state.lock().unwrap().action_log.is_empty());
        }
        for how in ["press_key_enter", "press_key_space", "input_fast_key", "otg_key"] {
            let screen = web_page(xml, r#"focused="true""#);
            let err = press(&screen, how).await.expect_err(&format!("{name} / {how}"));
            assert!(err.to_string().contains("web page"), "{name} / {how}: {err}");
        }
        let screen = web_page(xml, "");
        let slide = AndroidAction {
            action: "swipe".to_string(),
            x: Some(100.0),
            y: Some(1200.0),
            x2: Some(1000.0),
            y2: Some(1200.0),
            ..Default::default()
        };
        let err = screen.client.act(&slide).await.expect_err(name);
        assert!(err.to_string().contains("web page"), "{name}: {err}");
        let screen = web_page(xml, "");
        let page_down = AndroidAction { action: "scroll".to_string(), ..Default::default() };
        screen.client.act(&page_down).await.unwrap();
    }
}

#[tokio::test]
async fn a_web_page_with_content_and_buttons_over_a_web_page_stay_free() {
    let page = r#"<node text="마이페이지" class="android.webkit.WebView" BOX><node class="android.view.View" BOX><node text="배송 조회" class="android.widget.Button" clickable="true" package="com.example.shop" bounds="[40,400][1040,500]"/></node></node>"#;
    for how in ["tap_xy", "input_fast_touch", "otg_tap", "uhid_mouse", "press_key_enter"] {
        let result = press(&web_page(page, r#"focused="true""#), how).await;
        assert!(result.is_ok(), "{how}: {result:?}");
    }
    let covered = r#"<node class="android.webkit.WebView" BOX/><node text="닫기" class="android.widget.Button" clickable="true" package="com.example.shop" bounds="[400,900][700,1100]"/>"#;
    press(&web_page(covered, ""), "tap_xy").await.unwrap();
}

#[tokio::test]
async fn a_ref_on_another_display_is_read_again_before_it_is_pressed() {
    let tap = AndroidAction {
        action: "tap".to_string(),
        element_ref: Some("@e1".to_string()),
        display_id: Some(2),
        ..Default::default()
    };
    let screen = screen(SHOP, "장바구니", true);
    let look = agent_android_core::ObserveOptions { display_id: Some(2), ..Default::default() };
    screen.client.observe(&look).await.unwrap();
    screen.client.act(&tap).await.unwrap();
    for cause in ["read_error", "cut_short"] {
        tokio::time::sleep(std::time::Duration::from_millis(60)).await;
        screen.backend.state.lock().unwrap().mock_ax_fail = false;
        blind(&screen, cause);
        let err = screen.client.act(&tap).await.unwrap_err();
        assert_eq!(err.code(), "APPROVAL_REQUIRED", "{cause}: {err}");
        assert!(err.to_string().contains("could not be read"), "{cause}: {err}");
    }
}

/// Keys that Android turns into D-pad center when the app ignores them (AOSP `Virtual.kcm` and
/// `Generic.kcm`): numpad 5 and the gamepad buttons.
#[tokio::test]
async fn keys_that_fall_back_to_a_press_need_approval_too() {
    let keycodes = [149, 96, 98, 99, 100, 101, 106, 107, 108].into_iter().chain(188..=203);
    for keycode in keycodes {
        for (label, unreadable) in [("Checkout", false), ("장바구니", true)] {
            let new_screen = || {
                let screen = screen(SHOP, label, true);
                if unreadable {
                    blind(&screen, "read_error");
                }
                screen
            };
            for action in ["press_key", "uhid_key"] {
                let request = AndroidAction {
                    action: action.to_string(),
                    key: Some(keycode.to_string()),
                    ..Default::default()
                };
                let err = new_screen().client.act(&request).await.expect_err(&format!("{action} {keycode}"));
                assert_eq!(err.code(), "APPROVAL_REQUIRED", "{action} {keycode}: {err}");
            }
            let down = [InputFastEvent::key(0, keycode, 0, 0, 0)];
            let result = new_screen().client.send_input_fast(&down, None, None, None, false).await;
            assert_eq!(result.unwrap_err().code(), "APPROVAL_REQUIRED", "input_fast {keycode}");
        }
        let request = AndroidAction {
            action: "press_key".to_string(),
            key: Some(keycode.to_string()),
            ..Default::default()
        };
        screen(SHOP, "장바구니", true).client.act(&request).await.unwrap();
    }
}

#[tokio::test]
async fn input_events_are_judged_by_the_display_they_go_to() {
    let on = |display, y| InputFastEvent::touch(display, 0, 0, 540.0, y, 1.0, 0);
    let send = async |unreadable, events: &[InputFastEvent]| {
        let screen = screen(SHOP, "장바구니", true);
        screen.backend.state.lock().unwrap().mock_ax_fail_display = Some(unreadable);
        screen.client.send_input_fast(events, None, None, None, false).await
    };
    send(3, &[on(0, 1000.0)]).await.unwrap();
    send(3, &[on(2, 1000.0)]).await.unwrap();
    for events in [vec![on(3, 1000.0)], vec![InputFastEvent::key(3, 66, 0, 0, 0)], vec![on(0, 150.0), on(2, 1000.0)]] {
        let err = send(3, &events).await.unwrap_err();
        assert_eq!(err.code(), "APPROVAL_REQUIRED", "{events:?}: {err}");
        assert!(err.to_string().contains("could not be read"), "{events:?}: {err}");
    }
}

#[tokio::test]
async fn a_button_drawn_in_pieces_needs_approval() {
    let piece = |text: &str, left: i32| {
        let right = left + 60;
        format!(r#"<node text="{text}" class="android.widget.TextView" package="{SHOP}" bounds="[{left},950][{right},1050]"/>"#)
    };
    let button = |pieces: String| {
        show(&format!(
            r#"<node class="android.view.ViewGroup" clickable="true" focused="true" package="{SHOP}" bounds="[40,900][1040,1100]">{pieces}</node>"#
        ))
    };
    for [a, b] in [["결", "제"], ["송", "금"], ["Touch", "ID"], ["비밀", "번호"]] {
        for how in ["tap_xy", "long_press", "input_fast_touch", "otg_tap", "press_key_enter", "uhid_mouse"] {
            let err = press(&button(piece(a, 440) + &piece(b, 560)), how).await.expect_err(how);
            assert_eq!(err.code(), "APPROVAL_REQUIRED", "{a}+{b} / {how}: {err}");
        }
    }
    for [a, b] in [["배송", "금액"], ["나이", "체중"], ["이번 주", "문의"]] {
        press(&button(piece(a, 440) + &piece(b, 560)), "tap_xy").await.unwrap();
    }
}
