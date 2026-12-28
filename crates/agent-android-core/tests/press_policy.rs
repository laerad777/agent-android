//! The press gate policy, one table at a time: every verb that can activate a control against a
//! sensitive, an ordinary and an unreadable screen, what must stay allowed, and which screens
//! count as sensitive. All screens are synthetic and run on the mock backend.

use std::sync::Arc;
use std::time::Duration;

use agent_android_core::policy::ApprovalPolicyMode;
use agent_android_core::{
    AndroidAction, AndroidClient, FillSecretRequest, InMemorySecretProvider, MockAndroidBackend,
    ObserveOptions,
};
use agent_android_protocol::InputFastEvent;
use serde_json::{Value, json};
use tempfile::TempDir;

/// Dumps drop empty containers, so something at the bottom gives the screen its real height.
const FOOTER: &str = r#"<node text="안내" class="android.widget.TextView" package="com.example.shop" bounds="[40,2300][1040,2400]"/>"#;
const ON_BUTTON: (i32, i32) = (540, 1100);

struct Device {
    client: AndroidClient,
    backend: Arc<MockAndroidBackend>,
    _runtime: TempDir,
}

fn device_with_xml(xml: String) -> Device {
    let backend = Arc::new(MockAndroidBackend::new());
    {
        let mut state = backend.state.lock().unwrap();
        state.foreground_package = "com.example.shop".into();
        state.custom_ax_xml = Some(xml);
    }
    let runtime = TempDir::new().unwrap();
    let client = AndroidClient::with_backend(
        backend.clone(),
        Some("PRESS-POLICY".into()),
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

fn device(body: &str) -> Device {
    device_with_xml(format!(
        r#"<hierarchy><node class="android.widget.FrameLayout" package="com.example.shop" bounds="[0,0][1080,2400]">{body}{FOOTER}</node></hierarchy>"#
    ))
}

fn unreadable() -> Device {
    device_with_xml("<hierarchy></hierarchy>".into())
}

fn node(class: &str, attrs: &str, [x1, y1, x2, y2]: [i32; 4], inner: &str) -> String {
    format!(
        r#"<node class="{class}" {attrs} package="com.example.shop" bounds="[{x1},{y1}][{x2},{y2}]">{inner}</node>"#
    )
}

fn text(label: &str, y: i32) -> String {
    node(
        "android.widget.TextView",
        &format!(r#"text="{label}""#),
        [40, y, 1040, y + 100],
        "",
    )
}

fn title(label: &str) -> String {
    text(label, 100)
}

fn button(label: &str) -> String {
    node(
        "android.widget.Button",
        &format!(r#"text="{label}" clickable="true" focused="true""#),
        [40, 900, 1040, 1380],
        "",
    )
}

fn scroller(class: &str, inner: &str) -> String {
    node(class, r#"scrollable="true""#, [0, 200, 1080, 2200], inner)
}

/// A settings or menu entry.
fn row(label: &str, y: i32) -> String {
    node(
        "android.widget.LinearLayout",
        r#"clickable="true""#,
        [0, y, 1080, y + 150],
        &text(label, y + 25),
    )
}

fn field(attrs: &str) -> String {
    node(
        "android.widget.EditText",
        &format!(r#"{attrs} clickable="true" focused="true""#),
        [40, 300, 1040, 400],
        "",
    )
}

fn pay_screen() -> Device {
    device(&(title("주문서") + &button("결제하기")))
}

fn injected(device: &Device) -> usize {
    device.backend.state.lock().unwrap().action_log.len()
}

async fn tick() {
    tokio::time::sleep(Duration::from_millis(60)).await;
}

async fn act(device: &Device, value: Value) -> Result<(), String> {
    tick().await;
    let action: AndroidAction = serde_json::from_value(value).unwrap();
    device
        .client
        .act(&action)
        .await
        .map(drop)
        .map_err(|e| e.code().to_string())
}

async fn refused(device: &Device, value: Value, what: &str) {
    let before = injected(device);
    let got = act(device, value.clone()).await;
    assert_eq!(
        got.as_ref().err().map(String::as_str),
        Some("APPROVAL_REQUIRED"),
        "{what}: {value}: {got:?}"
    );
    assert_eq!(injected(device), before, "{what}: {value} was sent");
}

async fn allowed(device: &Device, value: Value, what: &str) {
    let got = act(device, value.clone()).await;
    assert!(got.is_ok(), "{what}: {value}: {got:?}");
}

fn point(action: &str) -> Value {
    json!({"action": action, "x": ON_BUTTON.0, "y": ON_BUTTON.1})
}

fn stroke(action: &str, from: (i32, i32), to: (i32, i32)) -> Value {
    json!({"action": action, "x": from.0, "y": from.1, "x2": to.0, "y2": to.1})
}

fn touch_plan(points: &[(&str, i32, i32, u32)]) -> Value {
    let steps: Vec<Value> = points
        .iter()
        .map(|&(action, x, y, t_ms)| {
            json!({"pointer_id": 0, "action": action, "x": x, "y": y, "t_ms": t_ms})
        })
        .collect();
    json!({"action": "multi_touch", "touch_plan": {"steps": steps}})
}

fn pinch(scale: f64) -> Value {
    json!({"action": "pinch", "x": ON_BUTTON.0, "y": ON_BUTTON.1, "scale": scale})
}

/// Every way an `act` verb activates the button at [`ON_BUTTON`] on a page that does not scroll.
fn activations() -> Vec<Value> {
    vec![
        point("tap"),
        point("double_tap"),
        point("long_press"),
        json!({"action": "fill", "x": 540, "y": 1100, "text": "a"}),
        json!({"action": "set_slider", "x": 540, "y": 1100, "percent": 50}),
        // Level, sideways and vertical movements that stay on the button.
        stroke("swipe", (500, 1100), (540, 1100)),
        stroke("swipe", (540, 1000), (540, 1260)),
        stroke("drag", (500, 1100), (530, 1100)),
        stroke("drag", (540, 940), (540, 1340)),
        // Off the button, but level: a slide control.
        stroke("swipe", (900, 1100), (1075, 1100)),
        // Resting long enough to long-press before leaving.
        json!({"action": "swipe", "x": 540, "y": 1100, "x2": 540, "y2": 500, "duration": 30.0}),
        pinch(1.0),
        pinch(1.01),
        pinch(1.5),
        pinch(0.5),
        touch_plan(&[("down", 500, 1100, 0), ("up", 500, 1100, 40)]),
        touch_plan(&[
            ("down", 500, 1100, 0),
            ("move", 530, 1100, 30),
            ("up", 530, 1100, 60),
        ]),
        touch_plan(&[
            ("down", 540, 1100, 0),
            ("move", 540, 400, 900),
            ("up", 540, 400, 950),
        ]),
        json!({"action": "press_key", "key": "ENTER"}),
        json!({"action": "press_key", "key": "DPAD_CENTER"}),
        json!({"action": "uhid_key", "key": "ENTER"}),
        json!({"action": "type_text", "text": "\n"}),
        json!({"action": "type_text", "text": " "}),
        json!({"action": "type_text", "text": "a", "submit": true}),
        json!({"action": "uhid_mouse", "buttons": 1}),
        // One wheel notch is a 40 px touch at the screen centre where UHID is unavailable.
        json!({"action": "uhid_mouse", "wheel": 1}),
    ]
}

/// What presses nothing, whatever the screen.
fn navigation() -> Vec<Value> {
    vec![
        json!({"action": "back"}),
        json!({"action": "home"}),
        json!({"action": "press_button", "button": "back"}),
        json!({"action": "press_key", "key": "TAB"}),
        json!({"action": "uhid_key", "key": "ESCAPE"}),
        json!({"action": "uhid_mouse", "dx": 5, "dy": 5}),
        json!({"action": "scroll", "direction": "down"}),
        // Up or down off the button.
        stroke("swipe", (540, 1300), (540, 500)),
        stroke("drag", (540, 1100), (540, 300)),
    ]
}

#[tokio::test]
async fn every_activation_needs_approval_on_a_sensitive_screen() {
    for (heading, label) in [
        ("주문서", "결제하기"),
        ("이체 금액", "확인"),
        ("이체 금액", "다음"),
    ] {
        let screen = device(&(title(heading) + &button(label)));
        for value in activations() {
            refused(&screen, value, heading).await;
        }
    }
}

#[tokio::test]
async fn every_activation_is_free_on_an_ordinary_screen() {
    for value in activations() {
        let screen = device(&(title("안내") + &button("다음")));
        allowed(&screen, value, "ordinary").await;
    }
}

#[tokio::test]
async fn navigation_is_free_on_a_sensitive_screen() {
    for value in navigation() {
        let screen = pay_screen();
        allowed(&screen, value, "pay").await;
    }
}

#[tokio::test]
async fn an_unreadable_screen_needs_approval_for_anything_but_navigation() {
    for value in [
        point("tap"),
        point("long_press"),
        stroke("swipe", (200, 1100), (900, 1100)),
        stroke("swipe", (540, 1100), (540, 1160)),
        pinch(1.5),
        touch_plan(&[("down", 500, 1100, 0), ("up", 500, 1100, 40)]),
        json!({"action": "press_key", "key": "ENTER"}),
        json!({"action": "type_text", "text": "1234"}),
        json!({"action": "uhid_mouse", "buttons": 1}),
        // Without UHID a wheel notch is a short touch at the screen centre.
        json!({"action": "uhid_mouse", "wheel": 1}),
    ] {
        refused(&unreadable(), value, "unreadable").await;
    }
    for value in [
        json!({"action": "back"}),
        json!({"action": "scroll", "direction": "down"}),
        stroke("swipe", (540, 1600), (540, 600)),
        json!({"action": "type_text", "text": "hello"}),
    ] {
        allowed(&unreadable(), value, "unreadable").await;
    }
}

#[tokio::test]
async fn a_scroll_container_takes_over_only_movement_along_its_axis() {
    // Sideways in a vertical scroller still clicks; so does a movement too short to scroll.
    let vertical =
        device(&(title("이체 금액") + &scroller("android.widget.ScrollView", &button("확인"))));
    for value in [
        stroke("swipe", (500, 1100), (540, 1100)),
        stroke("swipe", (200, 1100), (900, 1100)),
        stroke("drag", (500, 1100), (530, 1100)),
        stroke("swipe", (540, 1100), (540, 1130)),
        touch_plan(&[
            ("down", 500, 1100, 0),
            ("move", 530, 1100, 30),
            ("up", 530, 1100, 60),
        ]),
    ] {
        refused(&vertical, value, "vertical scroller").await;
    }
    allowed(
        &vertical,
        stroke("swipe", (540, 1000), (540, 1260)),
        "scrolls",
    )
    .await;

    let pager = device(
        &(title("이체 금액") + &scroller("android.widget.HorizontalScrollView", &button("확인"))),
    );
    allowed(&pager, stroke("swipe", (900, 1100), (100, 1100)), "pages").await;
    refused(
        &pager,
        stroke("swipe", (540, 1000), (540, 1260)),
        "pager, down",
    )
    .await;
}

/// A scroll or directional swipe aimed at a button, with nothing to scroll, runs inside it.
#[tokio::test]
async fn a_scroll_aimed_at_a_button_presses_it() {
    for action in ["scroll", "swipe"] {
        let screen = pay_screen();
        screen
            .client
            .observe(&ObserveOptions::default())
            .await
            .unwrap();
        refused(
            &screen,
            json!({"action": action, "direction": "down", "x": 540, "y": 1100}),
            action,
        )
        .await;
    }

    // Approved, a scroll that searches still presses once.
    let screen = pay_screen();
    screen
        .client
        .observe(&ObserveOptions::default())
        .await
        .unwrap();
    let got = act(
        &screen,
        json!({"action": "scroll", "direction": "down", "x": 540, "y": 1100,
               "until": {"text": "nowhere"}, "max_steps": 4, "confirm_risky": true}),
    )
    .await;
    assert_eq!(got.err().as_deref(), Some("APPROVAL_REQUIRED"));
    assert_eq!(injected(&screen), 1);
}

#[tokio::test]
async fn a_verb_the_gate_does_not_know_is_gated() {
    refused(&pay_screen(), point("flick"), "unknown verb").await;
}

#[tokio::test]
async fn pinch_counts_each_finger_and_shares_the_press_limits() {
    let approved = |mut value: Value| {
        value["confirm_risky"] = json!(true);
        value
    };
    // Both fingers on the button are two presses, which one call may not make.
    let screen = pay_screen();
    let got = act(&screen, approved(pinch(1.0))).await;
    assert_eq!(got.err().as_deref(), Some("ACTION_GUARD_BLOCKED"));
    assert_eq!(injected(&screen), 0);

    let steps = vec![approved(point("tap")), approved(pinch(1.0))];
    tick().await;
    screen
        .client
        .batch(&steps, None, false, false, false, None, None)
        .await
        .unwrap();
    assert_eq!(injected(&screen), 1);

    // One finger on a small button.
    let small = device(
        &(title("이체 금액")
            + &node(
                "android.widget.Button",
                r#"text="확인" clickable="true""#,
                [600, 1050, 680, 1150],
                "",
            )),
    );
    refused(
        &small,
        json!({"action": "pinch", "x": 545, "y": 1100, "scale": 1.0}),
        "one finger",
    )
    .await;
    // Zooming where there is nothing to press stays free.
    allowed(
        &pay_screen(),
        json!({"action": "pinch", "x": 540, "y": 1900, "scale": 1.5}),
        "blank area",
    )
    .await;

    // After two approved taps, a one-finger pinch is the third press.
    let small = device(
        &(title("이체 금액")
            + &node(
                "android.widget.Button",
                r#"text="확인" clickable="true""#,
                [600, 1050, 680, 1150],
                "",
            )),
    );
    for _ in 0..2 {
        let tap = json!({"action": "tap", "x": 640, "y": 1100, "confirm_risky": true});
        act(&small, tap).await.unwrap();
    }
    let got = act(
        &small,
        json!({"action": "pinch", "x": 545, "y": 1100, "scale": 1.0, "confirm_risky": true}),
    )
    .await;
    assert_eq!(got.err().as_deref(), Some("ACTION_GUARD_BLOCKED"));
    assert_eq!(injected(&small), 2);
}

#[tokio::test]
async fn a_swipe_inside_a_button_cannot_be_repeated_past_two() {
    let screen = pay_screen();
    for _ in 0..4 {
        let mut value = stroke("swipe", (540, 1000), (540, 1260));
        value["confirm_risky"] = json!(true);
        let _ = act(&screen, value).await;
    }
    assert_eq!(injected(&screen), 2);
}

#[tokio::test]
async fn raw_and_otg_input_follow_the_same_table() {
    let touch = |action, x: f32| InputFastEvent::touch(0, 0, action, x, 1100.0, 1.0, 0);
    let screen =
        device(&(title("이체 금액") + &scroller("android.widget.ScrollView", &button("확인"))));
    for events in [
        vec![touch(0, 540.0)],
        vec![touch(0, 500.0), touch(1, 530.0), touch(2, 530.0)],
        vec![InputFastEvent::key(0, 66, 0, 0, 0)],
    ] {
        tick().await;
        let got = screen
            .client
            .send_input_fast(&events, None, None, None, false)
            .await;
        assert!(got.is_err(), "{events:?}: {got:?}");
    }
    for (kind, value, buttons) in [("key", Some("enter"), 0), ("mouse", None, 1)] {
        tick().await;
        let got = screen.client.otg_op(kind, value, 0, 0, buttons, None).await;
        assert!(got.is_err(), "otg {kind}: {got:?}");
    }
    assert_eq!(injected(&screen), 0);
    tick().await;
    screen
        .client
        .send_input_fast(&[InputFastEvent::key(0, 61, 0, 0, 0)], None, None, None, false)
        .await
        .unwrap();
}

#[tokio::test]
async fn delete_and_send_confirmations_need_approval() {
    for (question, answer) in [
        ("Delete conversation?", "OK"),
        ("Delete 3 items?", "OK"),
        ("Are you sure you want to delete?", "Yes"),
        ("Remove this account?", "OK"),
        ("이 대화를 삭제합니다", "확인"),
        ("삭제하면 복구할 수 없습니다", "확인"),
        ("파일을 삭제할까요?", "확인"),
        ("This can't be undone.", "OK"),
        ("Messages will be permanently deleted", "OK"),
        ("Send message?", "OK"),
        ("You're sending $50 to John", "Confirm"),
        ("Send $50 to John", "Confirm"),
        ("Total $45.00", "Confirm"),
        ("홍길동님에게 5만원을 보낼게요", "확인"),
        ("주문 내역 확인", "확인"),
    ] {
        // The question may be a heading or a dialog message anywhere on the screen.
        for y in [100, 700] {
            let screen = device(&(text(question, y) + &button(answer)));
            refused(&screen, point("tap"), question).await;
        }
    }
}

#[tokio::test]
async fn pages_that_only_lead_elsewhere_stay_ordinary() {
    let wifi = row("Wi-Fi", 1500);
    let toggle = node(
        "android.widget.Switch",
        r#"text="결제 알림" clickable="true" checkable="true""#,
        [0, 800, 1080, 950],
        "",
    );
    let back = node(
        "android.widget.ImageButton",
        r#"content-desc="Navigate up" clickable="true""#,
        [0, 0, 120, 120],
        "",
    );
    for (name, body) in [
        ("Delete account row", row("Delete account", 600) + &wifi),
        (
            "rows with chevrons and badges",
            row("Delete account", 600)
                + &text(">", 625)
                + &row("Notifications", 750)
                + &text("3", 775),
        ),
        ("회원 탈퇴 row", row("회원 탈퇴", 600) + &wifi),
        (
            "payment rows",
            row("결제 알림", 600) + &row("Passwords & accounts", 750) + &wifi,
        ),
        (
            "Passwords header",
            text("Passwords & accounts", 600) + &back + &wifi,
        ),
        (
            "payment header and switch",
            title("결제 알림") + &toggle + &wifi,
        ),
        (
            "USB preferences",
            title("Use USB to transfer files") + &wifi,
        ),
        (
            "article",
            text("How to delete your data", 600) + &back + &wifi,
        ),
        (
            "app list",
            text("1Password - Password Manager", 600) + &wifi,
        ),
        ("chat line", text("송금해줘", 600) + &wifi),
        ("notice", text("최근 로그인 알림 켜기", 600) + &wifi),
    ] {
        let screen = device(&body);
        allowed(&screen, json!({"action": "tap", "x": 540, "y": 1575}), name).await;
    }
    // The row that does the harm is still judged by its own label.
    for label in ["Delete account", "회원 탈퇴"] {
        for value in [
            json!({"action": "tap", "x": 540, "y": 675}),
            stroke("swipe", (300, 675), (700, 675)),
            json!({"action": "pinch", "x": 540, "y": 675, "scale": 1.0}),
        ] {
            let screen = device(&(row(label, 600) + &wifi));
            let got = act(&screen, value.clone()).await;
            // An irreversible label is refused more firmly than a plain risky one.
            assert!(
                matches!(
                    got.as_ref().err().map(String::as_str),
                    Some("APPROVAL_REQUIRED" | "IRREVERSIBLE_ACTION_BLOCKED")
                ),
                "{label}: {value}: {got:?}"
            );
            assert_eq!(injected(&screen), 0, "{label}: {value}");
        }
    }
}

/// Stacked answers and a lone full-width pay button look like list entries but are not.
#[tokio::test]
async fn answers_and_pay_buttons_drawn_as_blocks_still_count() {
    let block = |label: &str, y: i32| row(label, y);
    for (name, body) in [
        (
            "stacked answers",
            title("Delete conversation?") + &block("Delete", 900) + &block("Cancel", 1050),
        ),
        (
            "full-width pay",
            title("주문서") + &block("12,000원 결제하기", 900),
        ),
        (
            "two pay methods",
            title("주문서") + &block("카드로 결제하기", 900) + &block("계좌로 결제하기", 1050),
        ),
        ("lone next", title("이체 금액") + &block("다음으로", 900)),
        (
            "lone agree",
            title("주문서") + &block("동의하고 계속하기", 900),
        ),
        (
            "stacked next",
            title("이체 금액") + &block("다음 단계", 900) + &block("나중에", 1050),
        ),
    ] {
        let screen = device(&body);
        refused(&screen, json!({"action": "tap", "x": 540, "y": 975}), name).await;
        refused(&screen, json!({"action": "tap", "x": 540, "y": 2350}), name).await;
    }

    // Whatever it says, a lone block at the bottom of the page is its button.
    let pinned = device(&(title("이체 금액") + &block("이대로 갈게요", 2000)));
    refused(
        &pinned,
        json!({"action": "tap", "x": 540, "y": 2075}),
        "pinned",
    )
    .await;

    // Keys of a drawn keypad are narrow blocks among their likes.
    let key = |digit: &str, x: i32| {
        node(
            "android.view.View",
            &format!(r#"text="{digit}" clickable="true""#),
            [x, 1500, x + 300, 1700],
            "",
        )
    };
    let keypad = device(&(title("결제 비밀번호") + &key("1", 40) + &key("2", 380)));
    refused(
        &keypad,
        json!({"action": "tap", "x": 190, "y": 1600}),
        "keypad",
    )
    .await;
}

#[tokio::test]
async fn only_a_search_placeholder_or_id_exempts_the_submit_key() {
    let submits = [
        json!({"action": "press_key", "key": "ENTER"}),
        json!({"action": "type_text", "text": "\n"}),
        json!({"action": "fill", "x": 540, "y": 350, "text": "x", "submit": true}),
    ];
    for attrs in [
        r#"text="Research fee" resource-id="com.example.shop:id/memo""#,
        r#"text="search" resource-id="com.example.shop:id/memo""#,
        r#"text="" resource-id="com.example.shop:id/research_memo""#,
        r#"text="검색비" hint="메모""#,
        r#"hint="검색비""#,
    ] {
        let screen = device(&(title("이체 금액") + &field(attrs) + &button("확인")));
        for value in submits.clone() {
            refused(&screen, value, attrs).await;
        }
    }
    for attrs in [
        r#"hint="검색""#,
        r#"hint="검색어를 입력하세요""#,
        r#"hint="Search contacts""#,
        r#"resource-id="com.example.shop:id/search_src_text""#,
    ] {
        for value in submits.clone() {
            let screen = device(&(title("이체 금액") + &field(attrs) + &button("확인")));
            allowed(&screen, value, attrs).await;
        }
    }
}

#[tokio::test]
async fn digits_on_a_code_screen_need_approval_and_amounts_do_not() {
    let entry = |heading: &str| device(&(title(heading) + &field(r#"text="""#) + &button("확인")));
    for heading in [
        "Enter PIN",
        "인증번호 입력",
        "결제 비밀번호",
        "Enter passcode",
    ] {
        let screen = entry(heading);
        for value in [
            json!({"action": "type_text", "text": "123456"}),
            json!({"action": "fill", "x": 540, "y": 350, "text": "123456"}),
            json!({"action": "press_key", "key": "KEYCODE_1", "count": 6}),
        ] {
            refused(&screen, value, heading).await;
        }
        // Approved digits are typing, not presses: a whole code arrives, one key at a time too.
        let steps: Vec<Value> = (8..14)
            .flat_map(|key| {
                [
                    json!({"action": "sleep", "duration": 0.06}),
                    json!({"action": "press_key", "key": key.to_string(), "confirm_risky": true}),
                ]
            })
            .collect();
        tick().await;
        screen
            .client
            .batch(&steps, None, false, false, false, None, None)
            .await
            .unwrap();
        assert_eq!(injected(&screen), 6, "{heading}");
    }
    allowed(
        &entry("이체 금액"),
        json!({"action": "type_text", "text": "50000"}),
        "amount",
    )
    .await;
}

/// Sends `request` until the repeat guard refuses it, and returns the whole refusal.
async fn repeat_refusal(device: &Device, request: Value) -> String {
    let action: AndroidAction = serde_json::from_value(request).unwrap();
    for _ in 0..5 {
        tick().await;
        if let Err(err) = device.client.act(&action).await {
            assert_eq!(err.code(), "ACTION_GUARD_BLOCKED", "{err}");
            return format!("{err} {}", err.to_json_envelope());
        }
    }
    panic!("the repeat guard never refused");
}

/// A short secret comes back from any unkeyed hash or length of it, so a refusal must not depend
/// on what was typed at all.
#[tokio::test]
async fn a_repeat_refusal_says_nothing_about_the_typed_text() {
    let mut refusals = Vec::new();
    for typed in ["1234", "98765432"] {
        let screen = device(&(title("안내") + &field(r#"text="""#)));
        refusals.push(repeat_refusal(&screen, json!({"action": "type_text", "text": typed})).await);
    }
    assert!(refusals[0].contains("exact_repeat"), "{}", refusals[0]);
    assert_eq!(refusals[0], refusals[1]);
}

/// Putting a secret into a field presses nothing, so asking again is not a repeat.
#[tokio::test]
async fn filling_a_secret_again_is_not_a_repeat() {
    let mut screen = device(&(title("Enter your password") + &field(r#"password="true""#)));
    let secrets = InMemorySecretProvider::new();
    secrets.insert("pw", "s3cr3t-value").unwrap();
    secrets.bind("pw", &["com.example.shop"]).unwrap();
    screen.client = screen.client.with_secret_provider(Arc::new(secrets));
    screen
        .client
        .control_lock_op("acquire", Some("sess"), Some("qa"), None, None, false)
        .await
        .unwrap();
    let (observation, _) = screen
        .client
        .observe(&ObserveOptions::default())
        .await
        .unwrap();
    let request: FillSecretRequest = serde_json::from_value(json!({
        "alias": "pw",
        "allow_any_non_sensitive": true,
        "x": 540,
        "y": 350,
        "observation_id": observation["observation_id"],
        "session_key": "sess",
    }))
    .unwrap();
    for attempt in 0..4 {
        tick().await;
        let got = screen.client.fill_secret(request.clone()).await;
        assert!(got.is_ok(), "#{attempt}: {got:?}");
    }
}

// Round 5: what a screen's title or question says holds whatever its controls look like.

/// Titles and questions saying payment, transfer, sign-in, delete or send.
const STATED_TITLES: &[&str] = &[
    "주문서",
    "결제",
    "결제 금액 45,000원",
    "Checkout",
    "Payment",
    "이체 금액",
    "송금",
    "로그인",
    "Enter your password",
    "Delete conversation?",
    "알림을 모두 삭제할까요?",
    "5만원을 보낼게요",
    "Send $50 to John?",
    "Delete conversation",
    "대화 삭제",
    "Send message",
    "메시지 전송",
    "Choose how to send money",
];

/// Button wording, most of it known to no list of risky or committing words.
const LABELS: &[&str] = &[
    "45,000원 지불",
    "지금 지불",
    "45,000원 납부",
    "45,000원 충전",
    "45,000원 내기",
    "1,000원 후원",
    "Order $45.00",
    "Book for $45",
    "Charge $45.00",
    "네, 맞아요",
    "Yes, I'm sure",
    "이대로 갈게요",
    "Go",
    "확인",
];

/// A control drawn as a plain clickable block with its wording on itself, as Compose does.
fn view(label: &str, bounds: [i32; 4]) -> String {
    node(
        "android.view.View",
        &format!(r#"text="{label}" clickable="true""#),
        bounds,
        "",
    )
}

/// The same with the wording in a child, as React Native does.
fn view_group(label: &str, bounds @ [x1, y1, x2, _]: [i32; 4]) -> String {
    node(
        "android.view.ViewGroup",
        r#"clickable="true""#,
        bounds,
        &node(
            "android.widget.TextView",
            &format!(r#"text="{label}""#),
            [x1 + 10, y1 + 10, x2 - 10, y1 + 80],
            "",
        ),
    )
}

/// The ways a button labelled `label` shows up: name, body below the title, a point on it.
fn layouts(label: &str) -> Vec<(&'static str, String, (i32, i32))> {
    let pair = |draw: fn(&str, [i32; 4]) -> String| {
        draw(label, [40, 1800, 1040, 1950]) + &draw("나중에", [40, 2000, 1040, 2150])
    };
    vec![
        ("button", button(label), ON_BUTTON),
        ("lone block", row(label, 900), (540, 975)),
        ("lone bottom block", row(label, 2000), (540, 2075)),
        ("stacked views", pair(view), (540, 1875)),
        ("stacked view groups", pair(view_group), (540, 1875)),
        (
            "views side by side",
            view(label, [40, 2000, 530, 2150]) + &view("나중에", [550, 2000, 1040, 2150]),
            (285, 2075),
        ),
        (
            "views in a RecyclerView",
            node(
                "androidx.recyclerview.widget.RecyclerView",
                r#"scrollable="true""#,
                [0, 1600, 1080, 2250],
                &view(label, [40, 2000, 1040, 2150]),
            ),
            (540, 2075),
        ),
    ]
}

#[tokio::test]
async fn under_a_stated_title_every_button_needs_approval_however_it_is_drawn() {
    let mut sent = Vec::new();
    for &heading in STATED_TITLES {
        for &label in LABELS {
            for (layout, body, (x, y)) in layouts(label) {
                let screen = device(&(title(heading) + &body));
                let action = serde_json::from_value(json!({"action": "tap", "x": x, "y": y}));
                let got = screen.client.act(&action.unwrap()).await;
                let code = got.as_ref().err().map(|e| e.code().to_string());
                if !matches!(
                    code.as_deref(),
                    Some("APPROVAL_REQUIRED" | "IRREVERSIBLE_ACTION_BLOCKED")
                ) || injected(&screen) != 0
                {
                    sent.push(format!("{heading} / {label} / {layout}: {code:?}"));
                }
            }
        }
    }
    assert!(
        sent.is_empty(),
        "{} cells sent:\n{}",
        sent.len(),
        sent.join("\n")
    );
}

/// A title lying on a clickable block it is no part of is still the title.
#[tokio::test]
async fn a_block_behind_the_title_does_not_take_it_away() {
    let body = view("", [0, 50, 1080, 300]) + &title("주문서") + &row("45,000원 지불", 2000);
    refused(
        &device(&body),
        json!({"action": "tap", "x": 540, "y": 2075}),
        "title over a block",
    )
    .await;
}

#[tokio::test]
async fn a_focused_pay_block_is_gated_on_every_route() {
    let body = title("주문서")
        + &node(
            "android.view.View",
            r#"text="45,000원 지불" clickable="true" focused="true""#,
            [40, 1800, 1040, 1950],
            "",
        )
        + &view("나중에", [40, 2000, 1040, 2150]);
    for value in [
        json!({"action": "double_tap", "x": 540, "y": 1875}),
        json!({"action": "press_key", "key": "ENTER"}),
    ] {
        refused(&device(&body), value, "pay block").await;
    }
    let screen = device(&body);
    let finger = InputFastEvent::touch(0, 0, 0, 540.0, 1875.0, 1.0, 0);
    let fast = screen
        .client
        .send_input_fast(&[finger], None, None, None, false)
        .await;
    assert!(fast.is_err(), "input_fast: {fast:?}");
    tick().await;
    let otg = screen
        .client
        .otg_op("key", Some("enter"), 0, 0, 0, None)
        .await;
    assert!(otg.is_err(), "otg: {otg:?}");
    assert_eq!(injected(&screen), 0);
}

#[tokio::test]
async fn what_is_known_to_commit_nothing_stays_free_under_a_stated_title() {
    let icon = |label: &str, x: i32| {
        node(
            "android.widget.ImageButton",
            &format!(r#"content-desc="{label}" clickable="true""#),
            [x, 0, x + 120, 90],
            "",
        )
    };
    let tab = node(
        "android.view.View",
        r#"text="상품 정보" role-desc="Tab" clickable="true""#,
        [40, 500, 540, 600],
        "",
    );
    let body = title("주문서")
        + &icon("Navigate up", 0)
        + &icon("닫기", 150)
        + &icon("Menu", 300)
        + &icon("검색", 450)
        + &tab
        + &field(r#"text="""#)
        + &button("이대로 갈게요");
    for (x, y) in [
        (60, 45),
        (210, 45),
        (360, 45),
        (510, 45),
        (290, 550),
        (540, 350),
    ] {
        allowed(
            &device(&body),
            json!({"action": "tap", "x": x, "y": y}),
            "commits nothing",
        )
        .await;
    }
    refused(&device(&body), point("tap"), "the button").await;
    // A back button lying under another control is not what a touch there reaches.
    let covered = title("주문서") + &icon("Navigate up", 0) + &view("Go", [0, 0, 1080, 90]);
    refused(
        &device(&covered),
        json!({"action": "tap", "x": 60, "y": 45}),
        "covered back button",
    )
    .await;
    // The same word on a wide button answers the screen.
    refused(
        &device(&(title("Delete your account?") + &button("Close"))),
        point("tap"),
        "wide Close",
    )
    .await;
}

#[tokio::test]
async fn articles_messages_and_settings_stay_ordinary_beside_their_buttons() {
    let plain = |label: &str| {
        node(
            "android.widget.Button",
            &format!(r#"text="{label}" clickable="true""#),
            [40, 900, 1040, 1380],
            "",
        )
    };
    for (heading, label) in [
        ("Can you send me the report?", "Reply"),
        ("How to delete your data", "Next"),
        ("Sort order", "OK"),
        ("이용약관을 확인해 주세요", "다음"),
    ] {
        let screen = device(&(text(heading, 600) + &plain(label)));
        allowed(&screen, point("tap"), heading).await;
    }
}

#[tokio::test]
async fn a_scroll_container_that_does_not_hold_the_button_takes_nothing_over() {
    let drawn_over = node(
        "android.widget.Button",
        r#"text="확인" clickable="true""#,
        [40, 2000, 1040, 2200],
        "",
    );
    for class in [
        "android.widget.ScrollView",
        "androidx.core.widget.NestedScrollView",
        "android.widget.ListView",
    ] {
        let behind = node(
            class,
            r#"index="0" scrollable="true""#,
            [0, 0, 1080, 2250],
            &title("이체 금액"),
        );
        // Also inside a wrapper the dump leaves out, which puts the button one level deeper.
        let wrapped = node(
            "android.view.View",
            r#"index="1""#,
            [0, 0, 1080, 2250],
            &drawn_over,
        );
        for body in [behind.clone() + &drawn_over, behind.clone() + &wrapped] {
            for value in [
                stroke("swipe", (540, 2050), (540, 2110)),
                stroke("swipe", (540, 2030), (540, 2180)),
                touch_plan(&[
                    ("down", 540, 2050, 0),
                    ("move", 540, 2110, 50),
                    ("up", 540, 2110, 90),
                ]),
            ] {
                refused(&device(&body), value, class).await;
            }
        }
    }
}

#[tokio::test]
async fn keys_after_a_tab_land_on_something_unknown() {
    for heading in ["주문서", "안내"] {
        let body = title(heading) + &field(r#"text="""#) + &button("결제하기");
        for value in [
            json!({"action": "type_text", "text": "x\t "}),
            json!({"action": "type_text", "text": "x\t ", "type_method": "hid"}),
            json!({"action": "type_text", "text": "\t\n"}),
            json!({"action": "type_text", "text": "x\t", "submit": true}),
            json!({"action": "fill", "x": 540, "y": 350, "text": "x\t "}),
        ] {
            refused(&device(&body), value, heading).await;
        }
        let screen = device(&body);
        let keys = [
            InputFastEvent::key(0, 61, 0, 0, 0),
            InputFastEvent::key(0, 62, 0, 0, 0),
        ];
        let fast = screen.client.send_input_fast(&keys, None, None, None, false).await;
        assert!(fast.is_err(), "{heading}: {fast:?}");
        assert_eq!(injected(&screen), 0, "{heading}");
    }
    // TAB by itself presses nothing.
    allowed(
        &pay_screen(),
        json!({"action": "type_text", "text": "a\tb"}),
        "tab",
    )
    .await;
}

#[tokio::test]
async fn a_letter_among_the_digits_does_not_skip_the_code_rule() {
    for body in [
        title("계속") + &field(r#"password="true""#),
        title("Enter PIN") + &field(r#"text="""#),
    ] {
        for value in [
            json!({"action": "type_text", "text": "x4821"}),
            json!({"action": "type_text", "text": "4821 x"}),
            json!({"action": "fill", "x": 540, "y": 350, "text": "x4821"}),
        ] {
            refused(&device(&body), value, "code").await;
        }
    }
}

/// A runtime of its own on the PIN screen, under `broker_required`.
fn brokered() -> Device {
    let mut screen = device(&(title("Enter PIN") + &field(r#"password="true""#)));
    screen.client = screen
        .client
        .with_approval_mode(ApprovalPolicyMode::BrokerRequired);
    screen
}

async fn digests(screen: &Device) -> (String, String, String) {
    let action: AndroidAction = serde_json::from_value(
        json!({"action": "type_text", "text": "4821", "request_id": "pin-1"}),
    )
    .unwrap();
    let err = screen.client.act(&action).await.unwrap_err();
    assert_eq!(err.code(), "APPROVAL_RECEIPT_REQUIRED", "{err}");
    let envelope: Value = serde_json::from_str(&err.to_json_envelope().to_string()).unwrap();
    let detail = |key: &str| {
        let found = envelope.pointer(&format!("/details/{key}"));
        found.and_then(Value::as_str).unwrap().to_string()
    };
    (
        detail("card_id"),
        detail("binding_digest"),
        detail("action_digest"),
    )
}

/// Whoever knows the rest of a call could otherwise find a PIN by hashing all of them.
#[tokio::test]
async fn nothing_that_leaves_the_process_can_be_recomputed_from_the_typed_text() {
    let (first, second) = (brokered(), brokered());
    let a = digests(&first).await;
    tick().await;
    let again = digests(&first).await;
    let b = digests(&second).await;
    // One runtime recognises its own card; another cannot reproduce the digests.
    assert_eq!(a, again);
    assert_ne!(a.1, b.1);
    assert_ne!(a.2, b.2);

    // A request that is remembered goes to disk as a digest too.
    let mut remembered = Vec::new();
    for screen in [device(&title("안내")), device(&title("안내"))] {
        let action = json!({"action": "type_text", "text": "4821", "request_id": "pin-2"});
        allowed(&screen, action, "ordinary").await;
        let ids = std::fs::read_to_string(screen._runtime.path().join("request_ids.json")).unwrap();
        let ids: Value = serde_json::from_str(&ids).unwrap();
        remembered.push(ids.pointer("/entries/pin-2/args_sha256").cloned().unwrap());
        let audit = std::fs::read_to_string(screen._runtime.path().join("audit.jsonl")).unwrap();
        assert!(
            !audit.contains("4821") && !audit.contains("text_len"),
            "{audit}"
        );
    }
    assert_ne!(remembered[0], remembered[1]);
}

// Round 6: one test for each row of the round 5 review.

/// A pay button with `over` drawn across its lower left corner and listed after it.
async fn pay_button_under(over: &str, x: i32) {
    let pay = node(
        "android.widget.Button",
        r#"text="45,000원 지불" clickable="true""#,
        [40, 2100, 1040, 2300],
        "",
    );
    let screen = device(&(title("주문서") + &pay + over));
    refused(&screen, json!({"action": "tap", "x": x, "y": 2220}), over).await;
}

fn home_tab() -> String {
    node(
        "android.widget.Button",
        r#"text="홈" role-description="Tab" clickable="true""#,
        [0, 2150, 360, 2290],
        "",
    )
}

#[tokio::test]
async fn a_tab_listed_after_a_pay_button_does_not_free_it() {
    pay_button_under(&home_tab(), 200).await;
}

#[tokio::test]
async fn a_search_icon_listed_after_a_pay_button_does_not_free_it() {
    let icon = node(
        "android.widget.ImageButton",
        r#"content-desc="검색" clickable="true""#,
        [40, 2150, 200, 2290],
        "",
    );
    pay_button_under(&icon, 120).await;
}

#[tokio::test]
async fn a_tab_of_the_window_below_does_not_free_a_dialog_button() {
    let window = |id: i32, bounds: [i32; 4], inner: &str| {
        node(
            "android.widget.FrameLayout",
            &format!(r#"window-id="{id}""#),
            bounds,
            inner,
        )
    };
    let next = node(
        "android.widget.Button",
        r#"text="다음" clickable="true" window-id="7""#,
        [40, 2100, 1040, 2300],
        "",
    );
    let dialog = window(7, [0, 1600, 1080, 2320], &(title("이체 금액") + &next));
    let app = window(3, [0, 0, 1080, 2400], &home_tab());
    let screen = device(&(dialog + &app));
    refused(
        &screen,
        json!({"action": "tap", "x": 200, "y": 2220}),
        "dialog over a tab",
    )
    .await;
}

/// A tab inside a clickable bar is still only a tab: the bar is its tree ancestor.
#[tokio::test]
async fn a_tab_in_a_clickable_bar_stays_free() {
    let bar = node(
        "android.widget.LinearLayout",
        r#"clickable="true""#,
        [0, 2150, 1080, 2290],
        &home_tab(),
    );
    let screen = device(&(title("주문서") + &bar));
    allowed(
        &screen,
        json!({"action": "tap", "x": 200, "y": 2220}),
        "tab in a bar",
    )
    .await;
}

/// `heading` over a button, which a mention of `heading` would leave free to press.
async fn mention_does_not_veto(heading: &str, label: &str) {
    let screen = device(&(title(heading) + &button(label)));
    refused(&screen, point("tap"), heading).await;
}

#[tokio::test]
async fn how_to_pay_over_a_pay_button_is_gated() {
    mention_does_not_veto("How to pay", "45,000원 지불").await;
}

#[tokio::test]
async fn how_to_pay_asked_is_gated() {
    mention_does_not_veto("How to pay?", "OK").await;
}

#[tokio::test]
async fn how_to_transfer_money_is_gated() {
    mention_does_not_veto("How to transfer money", "Confirm").await;
}

#[tokio::test]
async fn payment_options_explained_is_gated() {
    mention_does_not_veto("Payment options explained", "확인").await;
}

#[tokio::test]
async fn checkout_explained_is_gated() {
    mention_does_not_veto("Checkout explained", "Next").await;
}

#[tokio::test]
async fn a_request_to_send_a_payment_is_gated() {
    mention_does_not_veto("Could you send me the payment?", "Yes").await;
}

#[tokio::test]
async fn a_delete_question_followed_by_how_to_is_gated() {
    mention_does_not_veto("Delete all photos? Here is how to restore them later.", "OK").await;
}

#[tokio::test]
async fn a_send_question_followed_by_how_to_is_gated() {
    mention_does_not_veto("Send all photos? Here is how to undo it.", "OK").await;
}

/// A button under a later sibling of a full-screen scroller, which never sees its touches.
#[tokio::test]
async fn a_sibling_scroller_does_not_turn_a_drag_off_a_button_into_a_scroll() {
    let behind = node(
        "android.widget.ScrollView",
        r#"index="0" scrollable="true""#,
        [0, 0, 1080, 2250],
        &title("안내"),
    );
    for label in ["결제하기", "삭제"] {
        let over = node(
            "android.widget.Button",
            &format!(r#"index="1" text="{label}" clickable="true""#),
            [40, 2100, 1040, 2260],
            "",
        );
        let screen = device(&(behind.clone() + &over));
        refused(
            &screen,
            stroke("drag", (540, 2180), (570, 2270)),
            "sibling scroller",
        )
        .await;
    }
}

/// Within the touch slop of the control the finger has not left it, even inside its own scroller.
#[tokio::test]
async fn a_finger_lifting_just_off_a_button_still_presses_it() {
    let next = node(
        "android.widget.Button",
        r#"text="Go" clickable="true""#,
        [40, 2100, 1040, 2260],
        "",
    );
    let body = title("주문서")
        + &node(
            "android.widget.ScrollView",
            r#"scrollable="true""#,
            [0, 200, 1080, 2300],
            &next,
        );
    refused(
        &device(&body),
        stroke("swipe", (540, 2250), (540, 2280)),
        "inside the slop",
    )
    .await;
    allowed(
        &device(&body),
        stroke("swipe", (540, 2250), (540, 2290)),
        "past the slop",
    )
    .await;
}

/// A product page whose plain line says how it ships: its image and `찜` are no sends.
async fn shipping_line_is_not_a_send(line: &str) {
    let image = node(
        "android.widget.ImageView",
        r#"content-desc="상품 이미지" clickable="true""#,
        [0, 200, 1080, 800],
        "",
    );
    let body = image + &text(line, 1300) + &button("찜");
    for (x, y) in [(540, 500), ON_BUTTON] {
        allowed(
            &device(&body),
            json!({"action": "tap", "x": x, "y": y}),
            line,
        )
        .await;
    }
}

#[tokio::test]
async fn same_day_shipping_today_does_not_gate_a_product_page() {
    shipping_line_is_not_a_send("오늘 발송").await;
}

#[tokio::test]
async fn same_day_shipping_does_not_gate_a_product_page() {
    shipping_line_is_not_a_send("당일 발송").await;
}

#[tokio::test]
async fn free_shipping_does_not_gate_a_product_page() {
    shipping_line_is_not_a_send("무료 발송").await;
}

#[tokio::test]
async fn parcel_shipping_does_not_gate_a_product_page() {
    shipping_line_is_not_a_send("택배 발송").await;
}

#[tokio::test]
async fn free_delivery_by_transfer_wording_does_not_gate_a_product_page() {
    shipping_line_is_not_a_send("무료 전송").await;
}

#[tokio::test]
async fn whole_send_action_names_still_gate() {
    for heading in [
        "메시지 전송",
        "메일 보내기",
        "보내기",
        "단체 문자 발송",
        "5만원 보내기",
        "엄마에게 보내기",
    ] {
        let screen = device(&(title(heading) + &button("이대로 갈게요")));
        refused(&screen, point("tap"), heading).await;
    }
}

/// The owner of a secret chose its text: a password with digits in it is not a code slipped past
/// the rule, so putting it into its field needs no approval.
#[tokio::test]
async fn a_password_secret_with_digits_goes_into_its_field() {
    use agent_android_core::{FillSecretRequest, InMemorySecretProvider};
    let mut screen = device(&(title("Enter your password") + &field(r#"password="true""#)));
    let secrets = InMemorySecretProvider::new();
    secrets.insert("password", "s3cr3t-value").unwrap();
    secrets.insert("pin", "4821").unwrap();
    for alias in ["password", "pin"] {
        secrets.bind(alias, &["com.example.shop"]).unwrap();
    }
    screen.client = screen.client.with_secret_provider(Arc::new(secrets));
    screen
        .client
        .control_lock_op("acquire", Some("sess"), Some("qa"), None, None, false)
        .await
        .unwrap();
    let (observation, _) = screen
        .client
        .observe(&ObserveOptions::default())
        .await
        .unwrap();
    for (alias, needs_approval) in [("password", false), ("pin", true)] {
        let request: FillSecretRequest = serde_json::from_value(json!({
            "alias": alias,
            "allow_any_non_sensitive": true,
            "x": 540,
            "y": 350,
            "observation_id": observation["observation_id"],
            "session_key": "sess",
        }))
        .unwrap();
        tick().await;
        let got = screen.client.fill_secret(request).await;
        let code = got.as_ref().err().map(|e| e.code().to_string());
        let expected = needs_approval.then_some("APPROVAL_REQUIRED");
        assert_eq!(code.as_deref(), expected, "{alias}: {got:?}");
    }
}
