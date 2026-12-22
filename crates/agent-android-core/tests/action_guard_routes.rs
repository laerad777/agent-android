//! The repeat guard stops a stuck press, text or key. It must not stop
//! different actions, releases, or an ordinary first call.

use std::sync::Arc;
use std::time::Duration;

use agent_android_core::{AndroidAction, AndroidClient, CoreError, MockAndroidBackend};
use agent_android_protocol::{TouchAction, TouchPlan, TouchPlanStep};
use serde_json::Value;
use tempfile::TempDir;

const SERIAL: &str = "SYNTH-GUARD-1";

struct Device {
    client: AndroidClient,
    _runtime: TempDir,
}

fn device() -> Device {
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
        true,
        false,
        None,
        runtime.path().to_path_buf(),
    );
    Device {
        client,
        _runtime: runtime,
    }
}

impl Device {
    /// Runs past the minimum interval between actions.
    async fn act(&self, request: &AndroidAction) -> Result<Value, CoreError> {
        tokio::time::sleep(Duration::from_millis(60)).await;
        self.client.act(request).await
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
