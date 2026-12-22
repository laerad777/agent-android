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
        AndroidAction { key: Some("TAB".to_string()), ..action("press_key") },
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
