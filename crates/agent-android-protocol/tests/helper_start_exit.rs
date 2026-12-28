//! A helper that closes its output a moment before it exits has failed to start, not timed out.
//! Offline: a fake `adb` script and an ADB server port nobody listens on.

#![cfg(unix)]
#![forbid(unsafe_code)]

use std::os::unix::fs::PermissionsExt;
use std::time::Duration;

use agent_android_protocol::{AdbClient, AdbServerRpc, HelperDexClient};

#[tokio::test]
async fn a_helper_that_exits_after_closing_its_output_failed_to_start() {
    let tmp = tempfile::tempdir().unwrap();
    let adb = tmp.path().join("adb");
    std::fs::write(
        &adb,
        "#!/bin/sh\ncase \"$*\" in\n  *--socket*) exec 1>&- ; sleep 0.3 ; exit 1 ;;\nesac\n",
    )
    .unwrap();
    std::fs::set_permissions(&adb, std::fs::Permissions::from_mode(0o700)).unwrap();

    let adb = AdbClient::with_rpc(Some(adb), AdbServerRpc::new("127.0.0.1", 1));
    let helper = HelperDexClient::new(adb, "SYNTH-0001", tmp.path().join("rt"));
    let err = helper
        .set_text("synthetic", Duration::from_secs(10))
        .await
        .unwrap_err();
    assert_eq!(err.code(), "HELPER_START_FAILED", "{err}");
}
