//! Sensitive-screen press gate: every effective press on a payment, transfer, sign-in or
//! destructive screen needs approval, one request presses once, and spelling a press differently
//! does not get a third one through. All screens are synthetic and run on the mock backend.

use std::sync::Arc;
use std::time::Duration;

use agent_android_core::{
    AndroidAction, AndroidClient, FillSecretRequest, FlowRunOptions, InMemorySecretProvider,
    MockAndroidBackend, ObserveOptions, execute_flow, parse_flow_str,
};
use agent_android_protocol::InputFastEvent;
use serde_json::{Value, json};
use tempfile::TempDir;

const SERIAL: &str = "PRESS-GATE";
/// Dumps drop empty containers, so something at the bottom gives the screen its real height.
const FOOTER: &str = r#"<node text="안내" class="android.widget.TextView" package="com.example.shop" bounds="[40,2300][1040,2400]"/>"#;

struct Device {
    client: AndroidClient,
    backend: Arc<MockAndroidBackend>,
    _runtime: TempDir,
}

fn device(body: &str) -> Device {
    let backend = Arc::new(MockAndroidBackend::new());
    {
        let mut state = backend.state.lock().unwrap();
        state.foreground_package = "com.example.shop".into();
        state.custom_ax_xml = Some(format!(
            r#"<hierarchy><node class="android.widget.FrameLayout" package="com.example.shop" bounds="[0,0][1080,2400]">{body}{FOOTER}</node></hierarchy>"#
        ));
    }
    let runtime = TempDir::new().unwrap();
    let client = AndroidClient::with_backend(
        backend.clone(),
        Some(SERIAL.into()),
        true,
        true,
        false,
        None,
        runtime.path().to_path_buf(),
    );
    Device {
        client,
        backend,
        _runtime: runtime,
    }
}

fn text(label: &str) -> String {
    format!(
        r#"<node text="{label}" class="android.widget.TextView" package="com.example.shop" bounds="[40,100][1040,200]"/>"#
    )
}

fn button(attrs: &str) -> String {
    format!(
        r#"<node {attrs} class="android.widget.Button" clickable="true" focused="true" package="com.example.shop" bounds="[40,900][1040,1380]"/>"#
    )
}

fn field(attrs: &str, focused: bool) -> String {
    format!(
        r#"<node {attrs} class="android.widget.EditText" clickable="true" focused="{focused}" package="com.example.shop" bounds="[40,300][1040,400]"/>"#
    )
}

/// A title above one focused button.
fn screen(title: &str, label: &str) -> Device {
    device(&(text(title) + &button(&format!(r#"text="{label}""#))))
}

fn pay_screen() -> Device {
    screen("주문서", "결제하기")
}

async fn tick() {
    tokio::time::sleep(Duration::from_millis(60)).await;
}

fn log(device: &Device) -> Vec<Value> {
    device.backend.state.lock().unwrap().action_log.clone()
}

/// Injections that press something: pointer moves, swipes (`x1`..`y2`) and BACK are left out.
fn presses(device: &Device) -> usize {
    log(device)
        .iter()
        .filter(|e| {
            e.get("x1").is_none()
                && e["button"] != "back"
                && (e["action"] != "uhid_mouse" || e["buttons"] != 0)
        })
        .count()
}

fn action(value: Value) -> AndroidAction {
    serde_json::from_value(value).unwrap()
}

fn tap(confirm_risky: bool) -> AndroidAction {
    action(json!({ "action": "tap", "x": 540, "y": 1000, "confirm_risky": confirm_risky }))
}

async fn act(device: &Device, value: Value) -> Result<Value, String> {
    tick().await;
    device
        .client
        .act(&action(value))
        .await
        .map_err(|e| e.code().to_string())
}

async fn assert_needs_approval(device: &Device, value: Value, what: &str) {
    let got = act(device, value).await;
    assert_eq!(
        got.as_ref().err().map(String::as_str),
        Some("APPROVAL_REQUIRED"),
        "{what}: {got:?}"
    );
    assert_eq!(presses(device), 0, "{what}");
}

#[tokio::test]
async fn a1_every_button_on_a_sensitive_screen_needs_approval() {
    let mut cases = Vec::new();
    for title in ["이체 금액", "주문서"] {
        for label in [
            "다음으로",
            "다음 단계",
            "계속하기",
            "입력 완료",
            "완료하기",
            "다음 >",
            "로그인",
            "Confirm and continue",
        ] {
            cases.push((title, label));
        }
    }
    cases.extend([
        ("Enter verification code", "Verify"),
        ("Enter your password", "Sign in"),
        ("Log in", "Continue"),
        ("Payment details", "Review and continue"),
        ("Checkout", "Go"),
        ("Transfer amount", "Continue"),
    ]);
    for (title, label) in cases {
        let what = format!("{title} / {label}");
        let device = screen(title, label);
        assert_needs_approval(
            &device,
            json!({"action": "tap", "x": 540, "y": 1000}),
            &what,
        )
        .await;
        tick().await;
        let approved = device.client.act(&tap(true)).await;
        assert!(approved.is_ok(), "{what}: {approved:?}");
        assert_eq!(presses(&device), 1, "{what}");
    }

    let icon =
        device(&(text("이체 금액") + &button(r#"resource-id="com.example.shop:id/btn_next""#)));
    assert_needs_approval(
        &icon,
        json!({"action": "tap", "x": 540, "y": 1000}),
        "icon button",
    )
    .await;
}

#[tokio::test]
async fn a2_submit_keys_from_a_focused_field_need_approval() {
    for title in ["이체 금액", "인증번호 입력", "Enter your password"] {
        let body = text(title) + &field(r#"text="""#, true);
        for value in [
            json!({"action": "press_key", "key": "ENTER"}),
            json!({"action": "uhid_key", "key": "ENTER", "count": 3}),
            json!({"action": "type_text", "text": "5000\n"}),
            json!({"action": "type_text", "text": "5000", "submit": true}),
            json!({"action": "fill", "x": 540, "y": 350, "text": "5000\n"}),
        ] {
            let device = device(&body);
            assert_needs_approval(&device, value.clone(), &format!("{title}: {value}")).await;
        }

        let device = device(&body);
        tick().await;
        let fast = device
            .client
            .send_input_fast(
                &[InputFastEvent::key(0, 66, 0, 0, 0)],
                None,
                None,
                None,
                false,
            )
            .await;
        assert!(fast.is_err(), "{title}: input_fast {fast:?}");
        tick().await;
        let otg = device
            .client
            .otg_op("key", Some("enter"), 0, 0, 0, None)
            .await;
        assert!(otg.is_err(), "{title}: otg {otg:?}");
        assert_eq!(presses(&device), 0, "{title}");

        // Focusing the field and typing press nothing. A secret code is the exception: the
        // screen may act on it as soon as the last digit is in.
        let typed = act(
            &device,
            json!({"action": "fill", "x": 540, "y": 350, "text": "5000"}),
        )
        .await;
        if title == "이체 금액" {
            assert!(typed.is_ok(), "{title}: {typed:?}");
        } else {
            assert_eq!(typed.err().as_deref(), Some("APPROVAL_REQUIRED"), "{title}");
        }
    }
}

#[tokio::test]
async fn a3_screens_named_by_a_question_an_amount_or_a_password_field() {
    for (title, label) in [
        ("얼마를 보낼까요?", "다음"),
        ("보내는 금액", "확인"),
        ("총 상품금액 12,000원", "다음"),
    ] {
        let device = screen(title, label);
        assert_needs_approval(
            &device,
            json!({"action": "tap", "x": 540, "y": 1000}),
            title,
        )
        .await;
    }
    let password = device(&(field(r#"password="true""#, false) + &button(r#"text="확인""#)));
    assert_needs_approval(
        &password,
        json!({"action": "tap", "x": 540, "y": 1000}),
        "password field",
    )
    .await;
}

#[tokio::test]
async fn c1_c2_ordinary_screens_are_not_gated() {
    for (title, label) in [
        ("이용약관을 확인해 주세요", "다음"),
        ("업데이트를 확인하는 중", "확인"),
        ("앱이 설치되었습니다", "확인"),
        ("Sort order", "OK"),
        ("Please confirm your language", "Next"),
        ("Road sign quiz", "Next"),
        ("Send feedback anytime from the menu", "Continue"),
    ] {
        let device = screen(title, label);
        let got = act(&device, json!({"action": "tap", "x": 540, "y": 1000})).await;
        assert!(got.is_ok(), "{title} / {label}: {got:?}");
        let got = act(&device, json!({"action": "press_key", "key": "ENTER"})).await;
        assert!(got.is_ok(), "ENTER {title} / {label}: {got:?}");
    }
    for title in [
        "메일 주소를 확인해 주세요",
        "최근 주문 내역",
        "구매 후기 모음",
    ] {
        let device = device(&(text(title) + &field(r#"text="검색""#, true)));
        let got = act(
            &device,
            json!({"action": "fill", "x": 540, "y": 350, "text": "memo", "submit": true}),
        )
        .await;
        assert!(got.is_ok(), "search on {title}: {got:?}");
    }
    for id in ["voice_search", "upload_tip", "call_history"] {
        let device = device(
            &(format!(
                r#"<node resource-id="com.example.shop:id/{id}" class="android.widget.ImageView" package="com.example.shop" bounds="[40,100][140,200]"/>"#
            ) + &button(r#"text="확인""#)),
        );
        let got = act(&device, json!({"action": "tap", "x": 540, "y": 1000})).await;
        assert!(got.is_ok(), "{id}: {got:?}");
    }
}

#[tokio::test]
async fn navigation_on_a_sensitive_screen_needs_no_approval() {
    let device = pay_screen();
    for value in [
        json!({"action": "back"}),
        json!({"action": "scroll", "direction": "down"}),
        json!({"action": "swipe", "x": 540, "y": 1300, "x2": 540, "y2": 500}),
        json!({"action": "press_key", "key": "TAB"}),
    ] {
        let got = act(&device, value.clone()).await;
        assert!(got.is_ok(), "{value}: {got:?}");
    }
}

#[tokio::test]
async fn c3_fill_secret_submit_can_be_approved() {
    let body = text("Enter your password") + &field(r#"password="true""#, true);
    for (confirm_risky, expected) in [(false, Some("APPROVAL_REQUIRED")), (true, None)] {
        let secrets = InMemorySecretProvider::new();
        secrets.insert("pw", "s3cr3t-value").unwrap();
        secrets.bind("pw", &["com.example.shop"]).unwrap();
        let mut device = device(&body);
        device.client = device.client.with_secret_provider(Arc::new(secrets));
        device
            .client
            .control_lock_op("acquire", Some("sess"), Some("qa"), None, None, false)
            .await
            .unwrap();
        let (observation, _) = device
            .client
            .observe(&ObserveOptions::default())
            .await
            .unwrap();
        let request: FillSecretRequest = serde_json::from_value(json!({
            "alias": "pw",
            "allow_any_non_sensitive": true,
            "x": 540,
            "y": 350,
            "submit": true,
            "observation_id": observation["observation_id"],
            "session_key": "sess",
            "confirm_risky": confirm_risky,
        }))
        .unwrap();
        tick().await;
        let got = device.client.fill_secret(request).await;
        assert_eq!(got.as_ref().err().map(|e| e.code()), expected, "{got:?}");
    }
}

async fn run_flow(device: &Device, flow: &str) -> bool {
    tick().await;
    let spec = parse_flow_str(flow).unwrap();
    let opts = FlowRunOptions {
        confirm_risky: true,
        ..Default::default()
    };
    execute_flow(&device.client, &spec, &opts).await.ok
}

#[tokio::test]
async fn b0_one_approved_flow_presses_once() {
    for (title, label) in [("주문서", "결제하기"), ("인증번호 입력", "확인")] {
        let device = screen(title, label);
        let flow = format!(
            "appId: com.example.shop\n---\n- tapOn: \"{label}\"\n- sleep: 200\n- tapOn: \"{label}\"\n"
        );
        assert!(!run_flow(&device, &flow).await, "{title}");
        assert_eq!(presses(&device), 1, "{title}");
    }
}

#[tokio::test]
async fn b0b_one_call_cannot_type_several_enters() {
    for value in [
        json!({"action": "type_text", "text": "\n\n\n", "confirm_risky": true}),
        json!({"action": "type_text", "text": "\n", "submit": true, "confirm_risky": true}),
    ] {
        let device = pay_screen();
        let got = act(&device, value.clone()).await;
        assert_eq!(
            got.err().as_deref(),
            Some("ACTION_GUARD_BLOCKED"),
            "{value}"
        );
        assert_eq!(presses(&device), 0, "{value}");
    }
}

#[tokio::test]
async fn b0c_b0d_one_batch_presses_once() {
    let tap = json!({"action": "tap", "x": 540, "y": 1000, "confirm_risky": true});
    let tap_beside = json!({"action": "tap", "x": 541, "y": 1000, "confirm_risky": true});
    let enter = json!({"action": "press_key", "key": "ENTER", "confirm_risky": true});
    let click = json!({"action": "uhid_mouse", "buttons": 1, "confirm_risky": true});
    for (title, label) in [("주문서", "결제하기"), ("인증번호 입력", "확인")] {
        for pair in [
            [&tap, &tap],
            [&enter, &enter],
            [&click, &click],
            [&click, &tap],
            [&tap, &tap_beside],
        ] {
            let device = screen(title, label);
            let steps = vec![
                pair[0].clone(),
                json!({"action": "sleep", "duration": 0.06}),
                pair[1].clone(),
            ];
            tick().await;
            device
                .client
                .batch(&steps, None, false, false, false, None, None)
                .await
                .unwrap();
            assert_eq!(presses(&device), 1, "{title}: {pair:?}");
        }
    }
}

#[tokio::test]
async fn b0d_one_raw_input_call_cannot_press_twice() {
    let enter = |action| InputFastEvent::key(0, 66, action, 0, 0);
    let touch = |action| InputFastEvent::touch(0, 0, action, 540.0, 1000.0, 1.0, 0);
    for events in [
        [enter(0), enter(2), enter(0), enter(2)],
        [touch(0), touch(2), touch(0), touch(2)],
    ] {
        let device = screen("인증번호 입력", "확인");
        tick().await;
        let got = device
            .client
            .send_input_fast(&events, None, None, None, true)
            .await;
        assert!(got.is_err(), "{got:?}");
        assert_eq!(presses(&device), 0);
    }
    let device = pay_screen();
    tick().await;
    let got = device
        .client
        .otg_op("key", Some("a\n\n\nb"), 0, 0, 0, None)
        .await;
    assert!(got.is_err(), "{got:?}");
}

/// Send each call on its own, approved, and count what reaches the payment button.
async fn approved_presses(calls: &[Value]) -> usize {
    let device = pay_screen();
    for value in calls {
        let mut value = value.clone();
        value["confirm_risky"] = json!(true);
        let _ = act(&device, value).await;
    }
    presses(&device)
}

#[tokio::test]
async fn b1_b2_count_and_gesture_name_do_not_reset_the_third_press_stop() {
    let by_count: Vec<Value> = (1..=6)
        .map(|count| json!({"action": "press_key", "key": "ENTER", "count": count}))
        .collect();
    assert!(approved_presses(&by_count).await <= 2);
    let by_gesture: Vec<Value> = [
        "tap",
        "long_press",
        "double_tap",
        "tap",
        "long_press",
        "double_tap",
    ]
    .iter()
    .map(|name| json!({"action": name, "x": 540, "y": 1000}))
    .collect();
    assert!(approved_presses(&by_gesture).await <= 2);
}

#[tokio::test]
async fn b3_b4_spelling_the_press_differently_does_not_reset_the_third_press_stop() {
    let tap = |x: i32| json!({"action": "tap", "x": x, "y": 1000});
    let key = |name: &str| json!({"action": "press_key", "key": name});
    let click = |dx: i32| json!({"action": "uhid_mouse", "buttons": 1, "dx": dx});
    let typed = |text: &str| json!({"action": "type_text", "text": text});
    for calls in [
        vec![
            key("ENTER"),
            json!({"action": "uhid_key", "key": "ENTER"}),
            key("ENTER"),
        ],
        vec![key("ENTER"), key("DPAD_CENTER"), key("SPACE")],
        vec![tap(540), tap(541), tap(542)],
        vec![click(1), click(2), click(3)],
        vec![typed("\n"), typed("\r"), typed(" ")],
        vec![tap(540), key("ENTER"), click(0)],
        vec![
            tap(540),
            json!({"action": "uhid_mouse", "dx": 1}),
            tap(540),
            json!({"action": "swipe", "x": 540, "y": 1300, "x2": 540, "y2": 500}),
            tap(540),
            json!({"action": "back"}),
            tap(540),
        ],
    ] {
        assert!(approved_presses(&calls).await <= 2, "{calls:?}");
    }

    let device = pay_screen();
    for x in 540..=543 {
        tick().await;
        let _ = device
            .client
            .send_input_fast(
                &[InputFastEvent::touch(0, 0, 0, x as f32, 1000.0, 1.0, 0)],
                None,
                None,
                None,
                true,
            )
            .await;
    }
    assert!(presses(&device) <= 2);
}

#[tokio::test]
async fn a_changed_screen_allows_pressing_again() {
    let device = pay_screen();
    let show = |title: &str| {
        let body = text(title) + &button(r#"text="결제하기""#);
        device.backend.state.lock().unwrap().custom_ax_xml = Some(format!(
            r#"<hierarchy><node class="android.widget.FrameLayout" package="com.example.shop" bounds="[0,0][1080,2400]">{body}{FOOTER}</node></hierarchy>"#
        ));
    };
    for expected in [1, 2, 2] {
        tick().await;
        let _ = device.client.act(&tap(true)).await;
        assert_eq!(presses(&device), expected);
    }
    show("주문서 배송지");
    tick().await;
    // Another point on the button: the older exact-repeat guard does not judge the screen.
    let moved = json!({ "action": "tap", "x": 600, "y": 1000, "confirm_risky": true });
    assert!(device.client.act(&action(moved)).await.is_ok());
    assert_eq!(presses(&device), 3);
}

#[tokio::test]
async fn past_events_and_swipes_through_a_list_are_not_presses() {
    // Ordinary: nothing here asks for approval.
    let chat = screen("어제 송금했어요", "확인");
    for x in [540, 560] {
        let got = act(&chat, json!({"action": "tap", "x": x, "y": 1000})).await;
        assert!(got.is_ok(), "{got:?}");
    }

    // Two product cards, each with its buy button under the picture. The swipe stays above.
    let card = |left: u32| {
        let right = left + 500;
        format!(
            r#"<node class="android.view.ViewGroup" clickable="true" package="com.example.shop" bounds="[{left},900][{right},1500]"><node content-desc="운동화" class="android.widget.ImageView" package="com.example.shop" bounds="[{left},900][{right},1300]"/><node text="구매하기" class="android.widget.Button" clickable="true" package="com.example.shop" bounds="[{left},1330][{right},1480]"/></node>"#
        )
    };
    let list = device(&format!(
        r#"<node class="android.widget.HorizontalScrollView" package="com.example.shop" scrollable="true" bounds="[0,800][1080,1500]">{}{}</node>"#,
        card(0),
        card(560)
    ));
    let got = act(
        &list,
        json!({"action": "swipe", "x": 900, "y": 1000, "x2": 100, "y2": 1000}),
    )
    .await;
    assert!(got.is_ok(), "swipe: {got:?}");
}

#[tokio::test]
async fn a_running_countdown_does_not_reset_the_third_press_stop() {
    let device = pay_screen();
    for second in ["02:59", "02:58", "02:57"] {
        let body = text(second) + &text("주문서") + &button(r#"text="결제하기""#);
        device.backend.state.lock().unwrap().custom_ax_xml = Some(format!(
            r#"<hierarchy><node class="android.widget.FrameLayout" package="com.example.shop" bounds="[0,0][1080,2400]">{body}{FOOTER}</node></hierarchy>"#
        ));
        tick().await;
        let _ = device.client.act(&tap(true)).await;
    }
    assert_eq!(presses(&device), 2);
}

#[tokio::test]
async fn a_slider_moved_without_a_target_needs_approval_on_a_sensitive_screen() {
    let device = device(
        &(text("송금 금액")
            + r#"<node content-desc="금액 조절" class="android.widget.SeekBar" clickable="true" package="com.example.shop" bounds="[40,600][1040,700]"/>"#),
    );
    assert_needs_approval(
        &device,
        json!({"action": "set_slider", "percent": 100}),
        "set_slider",
    )
    .await;
}
