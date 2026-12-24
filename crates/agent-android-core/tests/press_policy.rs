//! The press gate policy, one table at a time: every verb that can activate a control against a
//! sensitive, an ordinary and an unreadable screen, what must stay allowed, and which screens
//! count as sensitive. All screens are synthetic and run on the mock backend.

use std::sync::Arc;
use std::time::Duration;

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
        touch_plan(&[("down", 540, 1100, 0), ("move", 540, 400, 900), ("up", 540, 400, 950)]),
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
    let vertical = device(
        &(title("이체 금액") + &scroller("android.widget.ScrollView", &button("확인"))),
    );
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
    allowed(&vertical, stroke("swipe", (540, 1000), (540, 1260)), "scrolls").await;

    let pager = device(
        &(title("이체 금액")
            + &scroller("android.widget.HorizontalScrollView", &button("확인"))),
    );
    allowed(&pager, stroke("swipe", (900, 1100), (100, 1100)), "pages").await;
    refused(&pager, stroke("swipe", (540, 1000), (540, 1260)), "pager, down").await;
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
    let screen = device(&(title("이체 금액") + &scroller("android.widget.ScrollView", &button("확인"))));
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
        let got = screen
            .client
            .otg_op(kind, value, 0, 0, buttons, None)
            .await;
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
        ("payment rows", row("결제 알림", 600) + &row("Passwords & accounts", 750) + &wifi),
        ("Passwords header", text("Passwords & accounts", 600) + &back + &wifi),
        ("payment header and switch", title("결제 알림") + &toggle + &wifi),
        ("USB preferences", title("Use USB to transfer files") + &wifi),
        ("article", text("How to delete your data", 600) + &back + &wifi),
        ("git article", text("git checkout explained", 600) + &wifi),
        ("app list", text("1Password - Password Manager", 600) + &wifi),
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
        ("full-width pay", title("주문서") + &block("12,000원 결제하기", 900)),
        (
            "two pay methods",
            title("주문서") + &block("카드로 결제하기", 900) + &block("계좌로 결제하기", 1050),
        ),
        ("lone next", title("이체 금액") + &block("다음으로", 900)),
        ("lone agree", title("주문서") + &block("동의하고 계속하기", 900)),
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
    refused(&pinned, json!({"action": "tap", "x": 540, "y": 2075}), "pinned").await;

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
    refused(&keypad, json!({"action": "tap", "x": 190, "y": 1600}), "keypad").await;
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
    for heading in ["Enter PIN", "인증번호 입력", "결제 비밀번호", "Enter passcode"] {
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
