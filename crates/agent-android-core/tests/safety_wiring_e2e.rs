#![forbid(unsafe_code)]

use std::sync::Arc;

use agent_android_core::{AndroidAction, AndroidClient, MockAndroidBackend};
use android_execution_kernel::replay::{ActionEvent, ActionKind, ScreenContext};
use tempfile::TempDir;

#[tokio::test]
async fn denied_actions_never_call_transport_and_devices_fence_independently() {
    let tmp = TempDir::new().unwrap();
    let backend = Arc::new(MockAndroidBackend::new());

    // 1. Read-only client (allow_control = false) never calls backend transport on act()
    let ro_client = AndroidClient::with_backend(
        backend.clone(),
        None,
        false,
        true,
        false,
        None,
        tmp.path().to_path_buf(),
    );
    let err = ro_client
        .act(&AndroidAction {
            action: "tap".to_string(),
            serial: Some("SYNTH-1".to_string()),
            x: Some(100.0),
            y: Some(200.0),
            ..Default::default()
        })
        .await
        .unwrap_err();
    assert_eq!(err.code(), "CONTROL_DISABLED");
    assert_eq!(backend.state.lock().unwrap().action_log.len(), 0);

    // 2. Per-device ActionGuard fencing isolates distinct device serials
    let rw_client = AndroidClient::with_backend(
        backend.clone(),
        None,
        true,
        true,
        false,
        None,
        tmp.path().to_path_buf(),
    );
    let screen = ScreenContext::new("com.example.shop");
    let ev1 = ActionEvent::new(1, 100, ActionKind::Tap { x: 10, y: 20 });
    let ev2 = ActionEvent::new(2, 200, ActionKind::Tap { x: 10, y: 20 });
    let ev3 = ActionEvent::new(3, 300, ActionKind::Tap { x: 10, y: 20 });

    assert!(rw_client.fence_device_action("SYNTH-1", &ev1, &screen, None).is_ok());
    assert!(rw_client.fence_device_action("SYNTH-1", &ev2, &screen, None).is_ok());
    // 3rd identical tap on SYNTH-1 is blocked by loop breaker
    let blocked = rw_client
        .fence_device_action("SYNTH-1", &ev3, &screen, None)
        .unwrap_err();
    assert_eq!(blocked.code(), "ACTION_GUARD_BLOCKED");
    // SYNTH-2 remains unaffected and independent
    assert!(rw_client.fence_device_action("SYNTH-2", &ev1, &screen, None).is_ok());
    assert_eq!(backend.state.lock().unwrap().action_log.len(), 0);
}
