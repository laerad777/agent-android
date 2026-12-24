//! A HID quarantine belongs to a device, however the call names it. Offline: a fake `adb` script
//! and an ADB server port nobody listens on.

#![cfg(unix)]

use std::os::unix::fs::PermissionsExt;
use std::sync::Arc;

use agent_android_core::{AdbBackend, AndroidAction, AndroidClient, HIDInputQuarantine};
use agent_android_protocol::{AdbClient, AdbServerRpc};
use tempfile::TempDir;

const SERIAL: &str = "SYNTH-QUARANTINED-1";

/// A client that was given no serial, of a machine that lists `devices`.
fn client(dir: &TempDir, devices: &str) -> AndroidClient {
    let adb = dir.path().join("adb");
    std::fs::write(
        &adb,
        format!(
            r#"#!/bin/sh
echo "$*" >> "{log}"
case "$*" in
  *devices*) printf 'List of devices attached\n{devices}' ;;
esac
"#,
            log = dir.path().join("adb.log").display()
        ),
    )
    .unwrap();
    std::fs::set_permissions(&adb, std::fs::Permissions::from_mode(0o755)).unwrap();
    let adb = AdbClient::with_rpc(Some(adb), AdbServerRpc::new("127.0.0.1", 1));
    let runtime = dir.path().join("runtime");
    let backend = Arc::new(AdbBackend::new(adb, runtime.clone(), false));
    AndroidClient::with_backend(backend, None, true, false, false, None, runtime)
}

fn quarantine(dir: &TempDir, serial: &str) {
    HIDInputQuarantine::new(dir.path().join("runtime"))
        .trip(serial, "uhid_key", "synthetic", None)
        .unwrap();
}

async fn press(client: &AndroidClient) -> String {
    let tap: AndroidAction =
        serde_json::from_value(serde_json::json!({"action": "back"})).unwrap();
    match client.act(&tap).await {
        Ok(_) => "sent".into(),
        Err(err) => err.code().to_string(),
    }
}

#[tokio::test]
async fn a_quarantine_of_the_device_holds_for_a_call_without_a_serial() {
    let dir = TempDir::new().unwrap();
    let client = client(&dir, &format!("{SERIAL}\\tdevice\\n"));
    quarantine(&dir, SERIAL);
    assert_eq!(press(&client).await, "INPUT_QUARANTINED");
    client.identify_device(None).await;
    assert_eq!(client.quarantine_status(None).unwrap()["quarantined"], true);
}

#[tokio::test]
async fn an_unknown_device_is_not_pressed_while_any_device_is_quarantined() {
    let dir = TempDir::new().unwrap();
    let client = client(&dir, "");
    quarantine(&dir, "SYNTH-OTHER");
    assert_eq!(press(&client).await, "INPUT_QUARANTINED");
}

#[tokio::test]
async fn another_devices_quarantine_does_not_hold_a_known_one() {
    let dir = TempDir::new().unwrap();
    let client = client(&dir, &format!("{SERIAL}\\tdevice\\n"));
    quarantine(&dir, "SYNTH-OTHER");
    assert_ne!(press(&client).await, "INPUT_QUARANTINED");
}
