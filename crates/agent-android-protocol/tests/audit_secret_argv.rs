//! Audit F1: text handed to the helper must never reach `adb` argv. Offline: a fake `adb`
//! script whose helper socket fails to start, and an ADB server port nobody listens on.

#![cfg(unix)]
#![forbid(unsafe_code)]

use std::os::unix::fs::PermissionsExt;
use std::time::Duration;

use agent_android_protocol::{AdbClient, AdbServerRpc, HelperDexClient};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;

const SECRET: &str = "Zq9-SYNTHETIC-pw!42";

#[tokio::test]
async fn text_commands_never_fall_back_to_argv_when_the_helper_socket_fails() {
    let tmp = tempfile::tempdir().unwrap();
    let log = tmp.path().join("adb.log");
    let adb = tmp.path().join("adb");
    std::fs::write(
        &adb,
        format!(
            "#!/bin/sh\necho \"$*\" >> '{}'\ncase \"$*\" in\n  *--socket*) exit 1 ;;\n  *--once*) echo '{{\"ok\":true,\"applied\":true}}' ;;\nesac\n",
            log.display()
        ),
    )
    .unwrap();
    std::fs::set_permissions(&adb, std::fs::Permissions::from_mode(0o700)).unwrap();

    let adb = AdbClient::with_rpc(Some(adb), AdbServerRpc::new("127.0.0.1", 1));
    let helper = HelperDexClient::new(adb, "SYNTH-0001", tmp.path().join("rt"));
    let wait = Duration::from_secs(5);

    let results = [
        ("set_text", helper.set_text(SECRET, wait).await),
        (
            "set_text_ex",
            helper
                .set_text_ex(SECRET, None, None, false, None, wait)
                .await,
        ),
        (
            "set_text_at",
            helper
                .set_text_at(1, 2, SECRET, None, false, None, wait)
                .await,
        ),
        ("set_clipboard", helper.set_clipboard(SECRET, wait).await),
    ];
    for (cmd, res) in results {
        let err = res.expect_err(cmd);
        assert_eq!(err.code(), "HELPER_START_FAILED", "{cmd}: {err}");
    }
    let argv = std::fs::read_to_string(&log).unwrap();
    assert!(
        argv.contains("--socket"),
        "the socket start was tried: {argv}"
    );
    assert!(!argv.contains("--once"), "text went to argv: {argv}");
    assert!(!argv.contains(&B64.encode(SECRET)), "{argv}");

    // Read-only commands still have the `--once` fallback.
    helper.request("ping", "", wait).await.unwrap();
    assert!(
        std::fs::read_to_string(&log)
            .unwrap()
            .contains("--once ping")
    );
}
