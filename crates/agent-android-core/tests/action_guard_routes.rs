//! The repeat guard stops a stuck press, text or key. It must not stop
//! different actions, releases, or an ordinary first call.

use std::sync::Arc;
use std::time::Duration;

use agent_android_core::{AndroidAction, AndroidClient, CoreError, MockAndroidBackend};
use agent_android_protocol::{InputFastEvent, TouchAction, TouchPlan, TouchPlanStep};
use serde_json::{Value, json};
use tempfile::TempDir;

const SERIAL: &str = "SYNTH-GUARD-1";

struct Device {
    client: AndroidClient,
    backend: Arc<MockAndroidBackend>,
    _runtime: TempDir,
}

fn device() -> Device {
    device_with(true)
}

fn device_with(strict_block: bool) -> Device {
    let backend = Arc::new(MockAndroidBackend::new());
    {
        let mut state = backend.state.lock().unwrap();
        state.foreground_package = "com.example.notes".to_string();
        state.custom_ax_xml = Some(
            r#"<hierarchy><node text="Home" class="android.widget.TextView" package="com.example.notes" bounds="[0,0][1080,2400]"/></hierarchy>"#
                .to_string(),
        );
    }
    let runtime = TempDir::new().unwrap();
    let client = AndroidClient::with_backend(
        backend.clone(),
        Some(SERIAL.to_string()),
        true,
        strict_block,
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

impl Device {
    /// Runs past the minimum interval between actions.
    async fn act(&self, request: &AndroidAction) -> Result<Value, CoreError> {
        tokio::time::sleep(Duration::from_millis(60)).await;
        self.client.act(request).await
    }

    /// Sends one event per call, as the mirror does.
    async fn stream(&self, events: &[InputFastEvent]) {
        for (index, event) in events.iter().enumerate() {
            tokio::time::sleep(Duration::from_millis(60)).await;
            let result = self.client.send_input_fast(std::slice::from_ref(event), None, None, None, false).await;
            assert!(result.is_ok(), "event #{index} {event:?}: {result:?}");
        }
    }

    /// `[kind, action]` of every input event that reached the device.
    fn delivered(&self) -> Vec<Value> {
        let state = self.backend.state.lock().unwrap();
        state
            .action_log
            .iter()
            .filter_map(|entry| entry["events"].as_array())
            .flatten()
            .cloned()
            .collect()
    }
}

fn action(name: &str) -> AndroidAction {
    AndroidAction {
        action: name.to_string(),
        ..Default::default()
    }
}

#[tokio::test]
async fn different_arguments_are_not_a_repeat() {
    let pinch_at = |x: i32| AndroidAction {
        touch_plan: Some(TouchPlan {
            steps: vec![
                TouchPlanStep { t_ms: 0, pointer_id: 0, action: TouchAction::Down, x, y: 800 },
                TouchPlanStep { t_ms: 40, pointer_id: 0, action: TouchAction::Up, x, y: 800 },
            ],
            display_id: None,
        }),
        ..action("multi_touch")
    };
    let terminate = |package: &str| AndroidAction {
        package: Some(package.to_string()),
        ..action("terminate_app")
    };
    let toggle = |name: &str, direction: &str| AndroidAction {
        direction: Some(direction.to_string()),
        ..action(name)
    };
    let wheel = |wheel: i32| AndroidAction {
        wheel: Some(wheel),
        ..action("uhid_mouse")
    };
    let click = |button: &str| AndroidAction {
        button: Some(button.to_string()),
        ..action("uhid_mouse")
    };
    let press_at = |name: &str| AndroidAction {
        x: Some(500.0),
        y: Some(900.0),
        ..action(name)
    };
    let source = TempDir::new().unwrap();
    let push = |name: &str| {
        let local = source.path().join(name);
        std::fs::write(&local, b"x").unwrap();
        AndroidAction {
            local_path: Some(local.display().to_string()),
            remote_path: Some(format!("/sdcard/Download/{name}")),
            ..action("push_file")
        }
    };
    let sequences = [
        vec![push("a.txt"), push("b.txt"), push("c.txt")],
        vec![terminate("com.a.one"), terminate("com.b.two"), terminate("com.c.three")],
        vec![
            toggle("rotate", "landscape"),
            toggle("rotate", "portrait"),
            toggle("rotate", "landscape"),
            toggle("rotate", "portrait"),
        ],
        vec![toggle("dnd", "on"), toggle("dnd", "off"), toggle("dnd", "on"), toggle("dnd", "off")],
        vec![
            toggle("display_power", "off"),
            toggle("display_power", "on"),
            toggle("display_power", "off"),
            toggle("display_power", "on"),
        ],
        vec![pinch_at(100), pinch_at(200), pinch_at(300)],
        vec![wheel(1), wheel(1), wheel(1), wheel(-1), wheel(-1)],
        vec![click("left"), click("right"), click("middle")],
        vec![press_at("tap"), press_at("double_tap"), press_at("long_press")],
    ];
    for sequence in sequences {
        let device = device();
        for (index, request) in sequence.iter().enumerate() {
            let result = device.act(request).await;
            assert!(result.is_ok(), "{} #{index}: {result:?}", request.action);
        }
    }
}

#[tokio::test]
async fn the_third_identical_press_text_or_key_still_stops() {
    let repeated = [
        AndroidAction { x: Some(500.0), y: Some(900.0), ..action("tap") },
        AndroidAction { text: Some("hello".to_string()), ..action("type_text") },
        AndroidAction { key: Some("ENTER".to_string()), ..action("press_key") },
        AndroidAction { button: Some("left".to_string()), ..action("uhid_mouse") },
    ];
    for request in repeated {
        let device = device();
        for attempt in 0..3 {
            // A new request id or epoch does not make the same press a new one.
            let result = device
                .act(&AndroidAction {
                    request_id: Some(format!("request-{attempt}")),
                    observe_after: attempt == 1,
                    ..request.clone()
                })
                .await;
            if attempt < 2 {
                assert!(result.is_ok(), "{} #{attempt}: {result:?}", request.action);
            } else {
                assert_eq!(result.unwrap_err().code(), "ACTION_GUARD_BLOCKED", "{}", request.action);
            }
        }
    }
}

const DOWN: u8 = 0;
const MOVE: u8 = 1;
const UP: u8 = 2;
const CANCEL: u8 = 3;

fn touch(action: u8, x: f32, y: f32) -> InputFastEvent {
    InputFastEvent::touch(0, 0, action, x, y, 1.0, 0)
}

fn key(keycode: i32, action: u8) -> InputFastEvent {
    InputFastEvent::key(0, keycode, action, 0, 0)
}

#[tokio::test]
async fn streamed_gestures_and_typing_go_through_event_by_event() {
    let drag = [
        touch(DOWN, 300.0, 1500.0),
        touch(MOVE, 300.0, 1200.0),
        touch(MOVE, 300.0, 900.0),
        touch(MOVE, 300.0, 900.0),
        touch(MOVE, 300.0, 900.0),
        touch(UP, 300.0, 900.0),
    ];
    let still = [touch(DOWN, 500.0, 900.0), touch(MOVE, 500.0, 900.0), touch(UP, 500.0, 900.0)];
    let double_tap = [
        touch(DOWN, 500.0, 900.0),
        touch(UP, 500.0, 900.0),
        touch(DOWN, 500.0, 900.0),
        touch(UP, 500.0, 900.0),
    ];
    let typing = [
        key(36, DOWN),
        key(36, UP),
        key(33, DOWN),
        key(33, UP),
        key(40, DOWN),
        key(40, UP),
        InputFastEvent::release_all(0, 0),
    ];
    for gesture in [&drag[..], &still[..], &double_tap[..], &typing[..]] {
        let device = device();
        device.stream(gesture).await;
        assert_eq!(device.delivered().len(), gesture.len());
    }
}

#[tokio::test]
async fn releases_are_never_refused() {
    let releases = [
        touch(UP, 540.0, 1000.0),
        touch(CANCEL, 540.0, 1000.0),
        key(66, UP),
        key(66, CANCEL),
        InputFastEvent::release_all(0, 0),
    ];
    for release in releases {
        for obstacle in ["repeat", "payment", "rate_limit", "finance_app", "paused", "estop", "lease"] {
            let device = device();
            let send = async || {
                device
                    .client
                    .send_input_fast(std::slice::from_ref(&release), None, None, None, false)
                    .await
            };
            match obstacle {
                "repeat" => {
                    for _ in 0..4 {
                        send().await.unwrap();
                    }
                }
                "payment" => {
                    device.backend.state.lock().unwrap().custom_ax_xml = Some(
                        r#"<hierarchy><node text="Checkout" class="android.widget.Button" clickable="true" focused="true" package="com.example.notes" bounds="[40,900][1040,1100]"/></hierarchy>"#
                            .to_string(),
                    );
                }
                "rate_limit" => device.stream(&[touch(DOWN, 10.0, 10.0)]).await,
                "finance_app" => {
                    device.backend.state.lock().unwrap().foreground_package =
                        "com.kakaobank.channel".to_string();
                }
                "paused" => device.client.policy().pause(None),
                "estop" => {
                    device.client.estop_trigger(None, "test", None).await.unwrap();
                }
                "lease" => {
                    device
                        .client
                        .control_lock_op("acquire", Some("other-session"), Some("other"), None, None, false)
                        .await
                        .unwrap();
                }
                other => unreachable!("{other}"),
            }
            let before = device.delivered().len();
            let result = send().await;
            assert!(result.is_ok(), "{release:?} / {obstacle}: {result:?}");
            assert_eq!(
                device.delivered()[before..],
                [json!([release.kind, release.action])],
                "{obstacle}"
            );
        }
    }
}

#[tokio::test]
async fn a_refused_batch_still_lifts_the_finger_pressed_before_it() {
    let device = device();
    device.stream(&[touch(DOWN, 500.0, 300.0)]).await;
    device.backend.state.lock().unwrap().custom_ax_xml = Some(
        r#"<hierarchy><node text="Checkout" class="android.widget.Button" clickable="true" package="com.example.notes" bounds="[40,900][1040,1100]"/></hierarchy>"#
            .to_string(),
    );
    tokio::time::sleep(Duration::from_millis(60)).await;
    let batch = [touch(MOVE, 540.0, 1000.0), touch(UP, 540.0, 1000.0)];
    let err = device.client.send_input_fast(&batch, None, None, None, false).await.unwrap_err();
    assert_eq!(err.code(), "APPROVAL_REQUIRED");
    assert_eq!(device.delivered(), [json!([1, DOWN]), json!([1, CANCEL])]);

    // A whole tap that is refused never reaches the device at all.
    tokio::time::sleep(Duration::from_millis(60)).await;
    let tap = [touch(DOWN, 540.0, 1000.0), touch(UP, 540.0, 1000.0)];
    assert!(device.client.send_input_fast(&tap, None, None, None, false).await.is_err());
    assert_eq!(device.delivered().len(), 2);
}

#[tokio::test]
async fn ordinary_first_calls_go_through() {
    let requests = [
        AndroidAction { uri: Some("https://example.com/a".to_string()), ..action("launch_app") },
        AndroidAction {
            component: Some("com.example.notes/.MainActivity".to_string()),
            ..action("launch_app")
        },
        AndroidAction { text: Some(String::new()), clear: true, ..action("type_text") },
        AndroidAction {
            text: Some(String::new()),
            clear: true,
            x: Some(500.0),
            y: Some(900.0),
            ..action("fill")
        },
    ];
    for request in requests {
        let device = device();
        let result = device.act(&request).await;
        assert!(result.is_ok(), "{request:?}: {result:?}");
    }
    let bank = AndroidAction {
        component: Some("com.kakaobank.channel/.MainActivity".to_string()),
        confirm_risky: true,
        ..action("launch_app")
    };
    assert!(device().act(&bank).await.is_err());
}

#[tokio::test]
async fn an_unknown_foreground_app_does_not_stop_the_way_out_or_ordinary_actions() {
    let key = |name: &str| AndroidAction { key: Some(name.to_string()), ..action("press_key") };
    let requests = [
        action("home"),
        action("back"),
        AndroidAction { button: Some("home".to_string()), ..action("press_button") },
        key("HOME"),
        key("BACK"),
        AndroidAction { x: Some(500.0), y: Some(900.0), ..action("tap") },
        AndroidAction { package: Some("com.example.notes".to_string()), ..action("launch_app") },
    ];
    for request in requests {
        let device = device();
        device.backend.state.lock().unwrap().foreground_package = String::new();
        let result = device.act(&request).await;
        assert!(result.is_ok(), "{request:?}: {result:?}");
    }
    // Leaving a screen may take any number of presses.
    let device = device();
    device.backend.state.lock().unwrap().foreground_package = String::new();
    for name in ["home", "back"] {
        for _ in 0..4 {
            device.act(&action(name)).await.unwrap();
        }
    }
    for _ in 0..4 {
        device.act(&key("BACK")).await.unwrap();
    }
}

#[tokio::test]
async fn an_everyday_word_in_an_app_name_does_not_make_it_a_finance_app() {
    let open = |package: &str, confirm_risky: bool| AndroidAction {
        package: Some(package.to_string()),
        confirm_risky,
        ..action("launch_app")
    };
    for strict_block in [true, false] {
        for package in ["com.example.flashcards", "com.passenger.app"] {
            let result = device_with(strict_block).act(&open(package, true)).await;
            assert!(result.is_ok(), "{package}, strict={strict_block}: {result:?}");
        }
    }
    for bank in ["com.kakaobank.channel", "com.example.flashcardpay"] {
        assert!(device_with(true).act(&open(bank, true)).await.is_err(), "{bank}");
    }
}

#[tokio::test]
async fn the_app_that_would_really_start_is_the_one_that_is_judged() {
    let launch = |package: Option<&str>, component: Option<&str>| AndroidAction {
        package: package.map(str::to_string),
        component: component.map(str::to_string),
        confirm_risky: true,
        ..action("launch_app")
    };
    for strict_block in [true, false] {
        for finance in ["com.epost.psf.sdsi", "com.epost.psf.ss", "com.epost.insu", "com.kakaobank.channel"] {
            let main = format!("{finance}/.Main");
            for (package, component) in [
                (Some("com.example.ok"), Some(main.as_str())),
                (Some(finance), Some("com.example.ok/.Main")),
                (Some(finance), Some(main.as_str())),
                (Some(finance), None),
                (None, Some(main.as_str())),
            ] {
                let device = device_with(strict_block);
                let result = device.act(&launch(package, component)).await;
                assert!(result.is_err(), "{package:?} {component:?}: {result:?}");
                assert!(device.backend.state.lock().unwrap().action_log.is_empty());
            }
        }
        for component in ["com.example.other/.Main", "com.example.ok", "com.example.ok/.Main -n com.epost.insu/.Main"] {
            let device = device_with(strict_block);
            let err = device.act(&launch(Some("com.example.ok"), Some(component))).await.unwrap_err();
            assert_eq!(err.code(), "INVALID_PARAMS", "{component}");
            assert!(device.backend.state.lock().unwrap().action_log.is_empty());
        }
        for (package, component) in [
            (Some("com.example.ok"), Some("com.example.ok/com.example.other.Main")),
            (Some("설정"), Some("com.android.settings/.Settings")),
            (None, Some("com.example.ok/.Main")),
        ] {
            device_with(strict_block).act(&launch(package, component)).await.unwrap();
        }
    }
}

fn with_key(name: &str, key: &str) -> AndroidAction {
    AndroidAction { key: Some(key.to_string()), ..action(name) }
}

#[tokio::test]
async fn keys_that_press_nothing_and_scrolls_repeat_freely() {
    let mut requests: Vec<AndroidAction> = ["volume_up", "volume_down", "recents"]
        .map(|button| AndroidAction { button: Some(button.to_string()), ..action("press_button") })
        .into();
    for key in ["TAB", "DEL", "FORWARD_DEL", "0", "w", "DPAD_DOWN", "PAGE_DOWN", "MOVE_END", "ESCAPE", "volume_up"] {
        requests.push(with_key("press_key", key));
    }
    requests.push(with_key("uhid_key", "TAB"));
    for request in requests {
        let device = device();
        for attempt in 0..5 {
            let result = device.act(&request).await;
            assert!(result.is_ok(), "{request:?} #{attempt}: {result:?}");
        }
    }

    let scroll = [
        touch(DOWN, 500.0, 1500.0),
        touch(MOVE, 500.0, 1100.0),
        touch(UP, 500.0, 700.0),
    ];
    let mut streams: Vec<Vec<InputFastEvent>> = vec![scroll.to_vec()];
    for keycode in [4, 3, 61, 67, 7, 51, 24] {
        streams.push(vec![key(keycode, DOWN), key(keycode, UP)]);
    }
    for events in streams {
        let device = device();
        for _ in 0..5 {
            device.stream(&events).await;
        }
        let device = self::device();
        for attempt in 0..5 {
            tokio::time::sleep(Duration::from_millis(60)).await;
            let result = device.client.send_input_fast(&events, None, None, None, false).await;
            assert!(result.is_ok(), "{events:?} #{attempt}: {result:?}");
        }
    }

    let device = device();
    for attempt in 0..5 {
        tokio::time::sleep(Duration::from_millis(60)).await;
        let result = device.client.otg_op("key", Some("TAB"), 0, 0, 0, Some(SERIAL)).await;
        assert!(result.is_ok(), "#{attempt}: {result:?}");
    }
}

/// A 1080x2400 page with `label` on a button centred on (540, 1000), which holds the focus.
fn device_showing(texts: &str, label: &str) -> Device {
    let device = device();
    device.backend.state.lock().unwrap().custom_ax_xml = Some(format!(
        r#"<hierarchy><node class="android.widget.FrameLayout" package="com.example.notes" bounds="[0,0][1080,2400]">
        <node text="{texts}" class="android.widget.TextView" package="com.example.notes" bounds="[40,100][1040,200]"/>
        <node text="{label}" class="android.widget.Button" clickable="true" focused="true" package="com.example.notes" bounds="[40,900][1040,1100]"/>
        </node></hierarchy>"#
    ));
    device
}

/// Approved presses of the button centred on (540, 1000).
const REPEATED_PRESSES: &[&str] = &[
    "tap", "slide", "enter", "digit", "mouse", "fast_tap", "fast_tap_streamed", "fast_drag_on_button",
    "fast_enter", "fast_digit", "otg_tap", "otg_enter",
];

async fn approved_press(device: &Device, how: &str) -> Result<(), CoreError> {
    let at = |name: &str| AndroidAction { x: Some(540.0), y: Some(1000.0), ..action(name) };
    let fast = async |events: &[InputFastEvent]| {
        tokio::time::sleep(Duration::from_millis(60)).await;
        device.client.send_input_fast(events, None, None, None, true).await.map(drop)
    };
    let otg = async |name, text| {
        tokio::time::sleep(Duration::from_millis(60)).await;
        device
            .client
            .otg_op_with_options(name, Some(text), 0, 0, 0, None, None, None, true)
            .await
            .map(drop)
    };
    let (down, up) = (touch(DOWN, 540.0, 1000.0), touch(UP, 540.0, 1000.0));
    let request = match how {
        "tap" => at("tap"),
        "slide" => AndroidAction { x2: Some(900.0), y2: Some(1000.0), ..at("swipe") },
        "enter" => with_key("press_key", "ENTER"),
        "digit" => with_key("press_key", "0"),
        "mouse" => AndroidAction { buttons: Some(1), ..action("uhid_mouse") },
        "fast_tap" => return fast(&[down, up]).await,
        "fast_tap_streamed" => {
            fast(&[down]).await?;
            return fast(&[up]).await;
        }
        "fast_drag_on_button" => return fast(&[down, touch(MOVE, 700.0, 1000.0), touch(UP, 900.0, 1000.0)]).await,
        "fast_enter" => return fast(&[key(66, DOWN), key(66, UP)]).await,
        "fast_digit" => return fast(&[key(7, DOWN), key(7, UP)]).await,
        "otg_tap" => return otg("tap", "16383,13653").await,
        "otg_enter" => return otg("key", "ENTER").await,
        other => unreachable!("{other}"),
    };
    device.act(&AndroidAction { confirm_risky: true, ..request }).await.map(drop)
}

/// Presses the button three times with `between` after each press. The third must stop.
async fn third_press_stops(texts: &str, label: &str, how: &str, between: Option<&str>) {
    let device = device_showing(texts, label);
    for attempt in 0..3 {
        let result = approved_press(&device, how).await;
        let case = format!("{label} / {how} / {between:?} #{attempt}: {result:?}");
        if attempt == 2 {
            assert_eq!(result.expect_err(&case).code(), "ACTION_GUARD_BLOCKED", "{case}");
            return;
        }
        assert!(result.is_ok(), "{case}");
        let result = match between {
            None => continue,
            Some("rotate") => {
                let direction = Some(["portrait", "landscape"][attempt].to_string());
                device.act(&AndroidAction { direction, ..action("rotate") }).await
            }
            Some("fast_tab") => {
                tokio::time::sleep(Duration::from_millis(60)).await;
                device.client.send_input_fast(&[key(61, DOWN)], None, None, None, false).await
            }
            Some(name) => device.act(&with_key("press_key", name)).await,
        };
        assert!(result.is_ok(), "{between:?}: {result:?}");
    }
}

#[tokio::test]
async fn a_third_press_on_a_payment_transfer_or_auth_screen_stops_even_when_approved() {
    let mut cases = tokio::task::JoinSet::new();
    for (texts, label) in [
        ("주문서", "결제하기"),
        ("받는 분 확인", "송금하기"),
        ("인증번호 입력", "확인"),
        ("이체 금액", "다음"),
    ] {
        for how in REPEATED_PRESSES {
            // Things that press nothing do not make the next press a new one.
            for between in [None, Some("rotate"), Some("TAB"), Some("volume_up"), Some("fast_tab")] {
                cases.spawn(third_press_stops(texts, label, how, between));
            }
        }
    }
    while let Some(case) = cases.join_next().await {
        case.unwrap();
    }
}

#[tokio::test]
async fn on_an_ordinary_screen_a_command_in_between_makes_the_next_press_a_new_one() {
    let device = device_showing("메모", "새로고침");
    for attempt in 0..4 {
        approved_press(&device, "tap").await.unwrap_or_else(|err| panic!("#{attempt}: {err}"));
        device.act(&with_key("press_key", "TAB")).await.unwrap();
    }
}

/// A 1080x2400 page that asks for an amount: `texts` on top, a keypad of digits, and the button
/// "다음" below it. Digit `d` is centred on `keypad_at(d)`.
fn device_with_keypad(texts: &str, digit_text: impl Fn(u32) -> String) -> Device {
    let keys: String = (0..10)
        .map(|digit| {
            let (x, y) = keypad_at(digit);
            let (left, top, right, bottom) = (x - 100, y - 60, x + 100, y + 60);
            format!(
                r#"<node {} class="android.widget.Button" clickable="true" package="com.example.notes" bounds="[{left},{top}][{right},{bottom}]"/>"#,
                digit_text(digit)
            )
        })
        .collect();
    let device = device();
    device.backend.state.lock().unwrap().custom_ax_xml = Some(format!(
        r#"<hierarchy><node class="android.widget.FrameLayout" package="com.example.notes" bounds="[0,0][1080,2400]">
        <node text="{texts}" class="android.widget.TextView" package="com.example.notes" bounds="[40,100][1040,200]"/>
        <node text="다음" class="android.widget.Button" clickable="true" package="com.example.notes" bounds="[40,2200][1040,2300]"/>
        {keys}</node></hierarchy>"#
    ));
    device
}

fn keypad_at(digit: u32) -> (i32, i32) {
    (200 + 300 * (digit as i32 % 3), 1000 + 200 * (digit as i32 / 3))
}

const NEXT: (i32, i32) = (540, 2250);

fn tap_step((x, y): (i32, i32), confirm_risky: bool) -> Value {
    json!({ "action": "tap", "x": x, "y": y, "confirm_risky": confirm_risky })
}

/// Runs the steps as one batch, spaced past the minimum interval between actions.
async fn batch(device: &Device, steps: &[Value], stop_on_error: bool) -> Value {
    let spaced: Vec<Value> = steps
        .iter()
        .flat_map(|step| [json!({ "action": "sleep", "duration": 0.06 }), step.clone()])
        .collect();
    let run = device.client.batch(&spaced, None, stop_on_error, false, false, None, None);
    run.await.unwrap()
}

/// What reached the device: keycodes of key presses and points of taps.
fn pressed(device: &Device) -> Vec<Value> {
    let state = device.backend.state.lock().unwrap();
    state
        .action_log
        .iter()
        .map(|entry| match entry.get("keycode") {
            Some(keycode) => keycode.clone(),
            None => json!([entry["x"], entry["y"]]),
        })
        .collect()
}

#[tokio::test]
async fn a_refused_step_ends_the_batch_even_when_errors_are_to_be_skipped() {
    let digit = json!({ "action": "press_key", "key": "8" });
    for stop_on_error in [false, true] {
        let device = device_showing("송금 금액", "송금하기");
        // Not approved.
        let steps = [digit.clone(), tap_step((540, 1000), false), digit.clone()];
        let res = batch(&device, &steps, stop_on_error).await;
        assert_eq!(res["ok"], false, "{res}");
        assert_eq!(res["error"], "APPROVAL_REQUIRED", "{res}");
        assert_eq!(pressed(&device), [json!(8)], "{res}");
        assert_eq!(res["results"].as_array().unwrap().len(), 4, "{res}");

        // Refused for coming too fast: the amount would miss a digit.
        let device = device_with_keypad("송금 금액", |d| format!(r#"text="{d}""#));
        let steps = [digit.clone(), digit.clone(), tap_step(NEXT, false)];
        let run = device.client.batch(&steps, None, stop_on_error, false, false, None, None);
        let res = run.await.unwrap();
        if res["ok"] == false {
            assert_eq!(res["error"], "RATE_LIMITED", "{res}");
            assert!(!pressed(&device).contains(&json!([NEXT.0, NEXT.1])), "{res}");
        }
    }
    // A step that merely fails is still skipped on request.
    let device = device_showing("메모", "새로고침");
    let missing = json!({ "action": "tap", "selector": "text=없는 버튼" });
    let res = batch(&device, &[missing, digit], false).await;
    assert_eq!(res["ok"], true, "{res}");
    assert_eq!(pressed(&device), [json!(8)], "{res}");
}
