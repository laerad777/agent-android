//! What happens around a helper session that drops: emergency stop, dumps of a
//! secondary display, requests that were waiting for the same session, and
//! presses when no dump is left to look at.
#![cfg(unix)]

use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use agent_android_core::{AdbBackend, AndroidAction, AndroidBackend, AndroidClient};
use agent_android_core::policy::ApprovalPolicyMode;
use agent_android_protocol::{AdbClient, AdbServerRpc, InputFastEvent, ScreenGeometry};
use tempfile::TempDir;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};

const SERIAL: &str = "SYNTH-HELPER-1";

/// What the fake helper does with a command.
enum Reply {
    Json(&'static str),
    /// Close the socket after a pause, leaving time for others to queue up.
    HangUp(Duration),
}

type Script = dyn Fn(usize, &str) -> Reply + Send + Sync;

struct Device {
    backend: Arc<AdbBackend>,
    /// `(session, command)` in arrival order. Sessions count from 1.
    seen: Arc<Mutex<Vec<(usize, String)>>>,
    dir: TempDir,
}

impl Device {
    /// An adb server that only opens helper sockets, and an `adb` binary that starts the
    /// helper, dumps the default display and accepts everything else.
    async fn new(script: impl Fn(usize, &str) -> Reply + Send + Sync + 'static) -> Self {
        let dir = TempDir::new().unwrap();
        let adb = dir.path().join("adb");
        std::fs::write(
            &adb,
            format!(
                r#"#!/bin/sh
case "$*" in
  *--once*) exit 1 ;;
  *screencap*) cat "{dir}/screen.png" ;;
  *--socket*) [ -f "{dir}/dead" ] && exit 1; echo "READY helper"; exec cat >/dev/null ;;
  *"uiautomator dump"*) [ -f "{dir}/blind" ] && exit 1; echo '<hierarchy><node text="DEFAULT_DISPLAY" bounds="[0,0][100,100]"/></hierarchy>' ;;
  *"wm size"*) [ -f "{dir}/primary_missing" ] || echo 'Physical size: 1200x2560' ;;
  *"wm density"*) [ -f "{dir}/primary_missing" ] || echo 'Physical density: 440' ;;
  *"dumpsys display"*)
    if [ -f "{dir}/display" ]; then cat "{dir}/display"
    elif [ ! -f "{dir}/primary_missing" ]; then echo 'mCurrentOrientation=0'; fi ;;
esac
"#,
                dir = dir.path().display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&adb, std::fs::Permissions::from_mode(0o755)).unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let log = Arc::clone(&seen);
        let script: Arc<Script> = Arc::new(script);
        tokio::spawn(async move {
            let sessions = Arc::new(Mutex::new(0));
            while let Ok((socket, _)) = listener.accept().await {
                tokio::spawn(serve(
                    socket,
                    Arc::clone(&sessions),
                    Arc::clone(&script),
                    Arc::clone(&log),
                ));
            }
        });
        let client = AdbClient::with_rpc(Some(PathBuf::from(&adb)), AdbServerRpc::new("127.0.0.1", port));
        let backend = Arc::new(AdbBackend::new(client, dir.path().join("runtime"), true));
        Self { backend, seen, dir }
    }

    fn kill_helper(&self) {
        std::fs::write(self.dir.path().join("dead"), "").unwrap();
    }

    fn blind(&self) {
        std::fs::write(self.dir.path().join("blind"), "").unwrap();
    }

    fn count(&self, command: &str) -> usize {
        self.seen.lock().unwrap().iter().filter(|(_, c)| c == command).count()
    }

    fn sessions(&self) -> usize {
        self.seen.lock().unwrap().iter().map(|(s, _)| *s).max().unwrap_or(0)
    }

    async fn tap(&self) -> bool {
        self.backend.tap(10, 10, Some(SERIAL), false, 0.04, None).await.is_ok()
    }

    fn client(&self) -> AndroidClient {
        AndroidClient::with_backend(
            self.backend.clone(),
            Some(SERIAL.to_string()),
            true,
            true,
            false,
            None,
            self.dir.path().join("runtime"),
        )
    }

    async fn estop(&self) -> serde_json::Value {
        self.client().estop_trigger(None, "test", None).await.unwrap()
    }
}

async fn read_frame(socket: &mut TcpStream) -> Option<String> {
    let mut len = [0u8; 4];
    socket.read_exact(&mut len).await.ok()?;
    let len = usize::from_str_radix(std::str::from_utf8(&len).ok()?, 16).ok()?;
    let mut body = vec![0u8; len];
    socket.read_exact(&mut body).await.ok()?;
    String::from_utf8(body).ok()
}

async fn serve(
    mut socket: TcpStream,
    sessions: Arc<Mutex<usize>>,
    script: Arc<Script>,
    log: Arc<Mutex<Vec<(usize, String)>>>,
) {
    let Some(request) = read_frame(&mut socket).await else {
        return;
    };
    if request.starts_with("host:transport:") {
        let _ = socket.write_all(b"OKAY").await;
        if read_frame(&mut socket).await.is_some_and(|s| s.starts_with("localabstract:")) {
            let _ = socket.write_all(b"OKAY").await;
            let session = {
                let mut sessions = sessions.lock().unwrap();
                *sessions += 1;
                *sessions
            };
            let mut lines = BufReader::new(socket);
            loop {
                let mut line = String::new();
                if lines.read_line(&mut line).await.unwrap_or(0) == 0 {
                    return;
                }
                let command = line.split_whitespace().next().unwrap_or_default().to_string();
                log.lock().unwrap().push((session, command.clone()));
                let reply = if command == "ping" {
                    Reply::Json(r#"{"ok":true}"#)
                } else {
                    script(session, &command)
                };
                match reply {
                    Reply::Json(json) => {
                        let _ = lines.get_mut().write_all(format!("{json}\n").as_bytes()).await;
                    }
                    Reply::HangUp(pause) => {
                        tokio::time::sleep(pause).await;
                        return;
                    }
                }
            }
        }
    }
    let _ = socket.write_all(b"FAIL0006closed").await;
}

const OK: Reply = Reply::Json(r#"{"ok":true}"#);

/// A helper that dies on every tap and dump and answers everything else.
fn drops_taps(_session: usize, command: &str) -> Reply {
    match command {
        "inject_tap" | "dump" => Reply::HangUp(Duration::ZERO),
        _ => OK,
    }
}

#[tokio::test]
async fn emergency_stop_reaches_a_helper_that_keeps_dropping() {
    let device = Device::new(drops_taps).await;
    assert!(!device.tap().await);
    assert!(!device.tap().await);
    let stop = device.estop().await;
    assert_eq!(stop["inputs_released"], true, "{stop}");
    assert_eq!(device.count("release_all"), 1);
}

#[tokio::test]
async fn emergency_stop_reopens_a_session_that_died_unnoticed() {
    let device = Device::new(|session, command| match (session, command) {
        (1, "release_all") => Reply::HangUp(Duration::ZERO),
        _ => OK,
    })
    .await;
    assert!(device.tap().await);
    let stop = device.estop().await;
    assert_eq!(stop["inputs_released"], true, "{stop}");
    assert_eq!(device.count("release_all"), 2);
}

#[tokio::test]
async fn emergency_stop_admits_that_nothing_was_released() {
    // The helper cannot be started any more.
    let device = Device::new(drops_taps).await;
    assert!(!device.tap().await);
    assert!(!device.tap().await);
    device.kill_helper();
    let stop = device.estop().await;
    assert_eq!(stop["inputs_released"], false, "{stop}");
    assert!(stop["release_error"]["error"].is_string(), "{stop}");

    // The helper answers but refuses.
    let device = Device::new(|_, command| match command {
        "release_all" => Reply::Json(r#"{"ok":false,"error":"RELEASE_ALL_FAILED"}"#),
        _ => OK,
    })
    .await;
    let stop = device.estop().await;
    assert_eq!(stop["inputs_released"], false, "{stop}");
    assert!(stop["release_error"]["error"].is_string(), "{stop}");

    // No helper is in use at all.
    let device = Device::new(drops_taps).await;
    let backend = AdbBackend::new(AdbClient::new(None), device.dir.path().join("other"), false);
    let err = backend.release_all_inputs(Some(SERIAL)).await.unwrap_err();
    assert_eq!(err.code(), "HELPER_UNAVAILABLE");
}

#[tokio::test]
async fn emergency_stop_releases_inputs_even_when_its_record_cannot_be_written() {
    let device = Device::new(|_, _| OK).await;
    std::fs::create_dir_all(device.dir.path().join("runtime/estop.json")).unwrap();
    assert!(device.client().estop_trigger(None, "test", None).await.is_err());
    assert_eq!(device.count("release_all"), 1);
}

#[tokio::test]
async fn a_secondary_display_is_never_answered_with_the_default_one() {
    let device = Device::new(drops_taps).await;
    assert!(!device.tap().await);
    assert!(!device.tap().await);
    let dump = async |display| device.backend.dump_ax_tree(Some(SERIAL), false, false, display, None).await;
    let err = dump(Some(2)).await.unwrap_err();
    assert_eq!(err.code(), "HELPER_UNAVAILABLE");
    for default_display in [None, Some(0)] {
        let (ax, _) = dump(default_display).await.unwrap();
        assert_eq!(ax.nodes[0].text, "DEFAULT_DISPLAY");
    }
}

const PRIMARY: &str = r#"Logical Displays: size=1
  Display 0:
    mDisplayId=0
    mBaseDisplayInfo=DisplayInfo{"Synthetic main", displayId 0, displayGroupId 0, real 1200 x 2560, largest app 1200 x 2560, rotation 0, state ON, density 440 (440 x 440) dpi}
    mOverrideDisplayInfo=null
"#;
const SECONDARY: &str = r#"  Display 7:
    mDisplayId=7
    mBaseDisplayInfo=DisplayInfo{"Synthetic external", displayId 7, displayGroupId 0, real 960 x 540, largest app 960 x 540, rotation 0, state ON, density 160 (160 x 160) dpi}
    mOverrideDisplayInfo=DisplayInfo{"Synthetic external", displayId 7, displayGroupId 0, real 540 x 960, largest app 540 x 960, rotation 3, state ON, density 203 (160 x 160) dpi}
"#;
const NO_DISPLAY: Reply = Reply::Json(r#"{"ok":false,"error":"DISPLAY_NOT_FOUND"}"#);
const ZERO_DISPLAY: Reply = Reply::Json(r#"{"ok":true,"display_id":7,"width":0,"height":0,"density_dpi":203,"rotation":3}"#);
const WRONG_DISPLAY: Reply = Reply::Json(r#"{"ok":true,"display_id":0,"width":1200,"height":2560,"density_dpi":440,"rotation":0}"#);
const LIVE_DISPLAY: Reply = Reply::Json(r#"{"ok":true,"display_id":7,"width":540,"height":960,"density_dpi":203,"rotation":3}"#);

#[tokio::test]
async fn adb_geometry_uses_only_the_requested_logical_display() {
    for helper_reply in [NO_DISPLAY, ZERO_DISPLAY, WRONG_DISPLAY] {
        let device = Device::new(move |_, command| match command {
            "display_info" => match &helper_reply {
                Reply::Json(value) => Reply::Json(value),
                Reply::HangUp(_) => unreachable!(),
            },
            _ => OK,
        }).await;
        let geometry = |id| device.backend.get_geometry(Some(SERIAL), id);
        let file = device.dir.path().join("display");
        std::fs::write(&file, PRIMARY).unwrap();
        let error = geometry(Some(7)).await.unwrap_err();
        assert_eq!(error.code(), "GEOMETRY_UNAVAILABLE", "{error}");
        assert!(error.to_string().contains("display 7"), "{error}");
        assert!(device.backend.capture_screen(Some(SERIAL), true, Some(7), None).await.is_err());
        std::fs::write(&file, format!("{}{SECONDARY}", PRIMARY.replace("size=1", "size=2"))).unwrap();
        assert_eq!(geometry(Some(7)).await.unwrap(), ScreenGeometry::new(540, 960, 203, 270));
        for id in [None, Some(0)] {
            assert_eq!(geometry(id).await.unwrap(), ScreenGeometry::new(1200, 2560, 440, 0));
        }
        // A different display's ID inside the target block cannot supply its rotation or size.
        std::fs::write(&file, format!("{PRIMARY}{}", SECONDARY.replace("displayId 7", "displayId 8"))).unwrap();
        assert_eq!(geometry(Some(7)).await.unwrap_err().code(), "GEOMETRY_UNAVAILABLE");
    }
}

#[tokio::test]
async fn secondary_coordinate_action_retries_geometry_on_the_same_display() {
    let calls = std::sync::atomic::AtomicUsize::new(0);
    let device = Device::new(move |_, command| match command {
        "display_info" if calls.fetch_add(1, std::sync::atomic::Ordering::Relaxed) == 0 => NO_DISPLAY,
        "display_info" => LIVE_DISPLAY,
        "dump" => Reply::Json(r#"{"ok":true,"nodes":[{"text":"Gallery","class_name":"android.widget.Button","clickable":true,"visible":true,"bounds":{"x":250,"y":450,"width":50,"height":60}}]}"#),
        _ => OK,
    }).await;
    let request = AndroidAction {
        action: "tap".into(),
        display_id: Some(7),
        coord_space: Some("normalized".into()),
        x: Some(0.5),
        y: Some(0.5),
        ..Default::default()
    };
    let result = device.client().act(&request).await.unwrap();
    assert_eq!(result["x"], 270, "{result}");
    assert_eq!(result["y"], 480, "{result}");
    assert_eq!(device.count("inject_tap"), 1);
}

#[tokio::test]
async fn missing_primary_geometry_is_disclosed_and_never_used_for_coordinate_conversion() {
    let device = Device::new(|_, command| match command {
        "dump" => Reply::Json(r#"{"ok":true,"nodes":[{"text":"Transfer funds","class_name":"android.widget.Button","clickable":true,"visible":true,"bounds":{"x":0,"y":0,"width":100,"height":100}}]}"#),
        _ => OK,
    }).await;
    let client = device.client().with_approval_mode(ApprovalPolicyMode::BrokerRequired);
    let _ = device.backend.get_geometry(Some(SERIAL), Some(0)).await.unwrap();
    std::fs::write(device.dir.path().join("primary_missing"), "").unwrap();
    for id in [None, Some(0)] {
        assert_eq!(device.backend.get_geometry(Some(SERIAL), id).await.unwrap(), ScreenGeometry::new(1080, 2400, 420, 0));
        let request = AndroidAction {
            action: "tap".into(),
            display_id: id,
            selector: Some(serde_json::json!({"text": "Transfer funds"})),
            ..Default::default()
        };
        let error = client.act(&request).await.unwrap_err();
        assert_eq!(error.code(), "APPROVAL_RECEIPT_REQUIRED", "{error}");
        let envelope = error.to_json_envelope();
        let card_id = envelope["details"]["card_id"].as_str().unwrap();
        let card = client.approval_broker().get_card(card_id).unwrap();
        assert!(card.summary.contains("The picture could not be checked."));
        let raw = AndroidAction {
            x: Some(50.0), y: Some(50.0), selector: None, ..request
        };
        let error = client.act(&raw).await.unwrap_err();
        assert_eq!(error.code(), "GEOMETRY_UNAVAILABLE", "{error}");
        assert!(error.to_string().contains("display 0"), "{error}");
    }
    assert_eq!(device.count("inject_tap"), 0);
    let hover = AndroidAction { action: "uhid_mouse".into(), dx: Some(3), ..Default::default() };
    assert!(client.act(&hover).await.is_ok());
}

#[tokio::test]
async fn cleaning_up_after_a_dropped_session_leaves_the_next_one_alone() {
    for dropped in ["inject_tap", "dump"] {
        let device = Device::new(move |session, command| {
            if session == 1 && command == dropped {
                Reply::HangUp(Duration::from_millis(300))
            } else {
                OK
            }
        })
        .await;
        let first = async {
            if dropped == "dump" {
                let _ = device.backend.dump_ax_tree(Some(SERIAL), false, false, None, None).await;
            } else {
                device.tap().await;
            }
        };
        // Queues behind the first request and opens the next session itself.
        let second = async {
            tokio::time::sleep(Duration::from_millis(150)).await;
            device.backend.vdisplay_op("create", None, 100, 100, 160, Some(SERIAL)).await.unwrap();
        };
        tokio::join!(first, second);
        let seen = device.seen.lock().unwrap().clone();
        assert!(seen.contains(&(2, "vdisplay_create".to_string())), "{dropped}: {seen:?}");
        assert!(!seen.contains(&(2, "quit".to_string())), "{dropped}: {seen:?}");
    }
}

#[tokio::test]
async fn two_drops_in_a_row_stop_the_helper_from_being_restarted_for_a_while() {
    let device = Device::new(drops_taps).await;
    assert!(!device.tap().await);
    assert!(!device.tap().await);
    assert_eq!(device.sessions(), 2);
    // The next tap goes through plain `adb shell input` instead.
    assert!(device.tap().await);
    assert_eq!((device.sessions(), device.count("inject_tap")), (2, 2));
}

#[tokio::test]
async fn a_tap_by_ref_stops_when_the_screen_can_no_longer_be_read() {
    let device = Device::new(drops_taps).await;
    device.kill_helper();
    image::DynamicImage::new_rgb8(100, 100)
        .save(device.dir.path().join("screen.png"))
        .unwrap();
    let client = device.client();
    client.observe(&Default::default()).await.unwrap();
    device.blind();
    let tap = AndroidAction {
        action: "tap".to_string(),
        element_ref: Some("@e1".to_string()),
        ..Default::default()
    };
    let err = client.act(&tap).await.unwrap_err();
    assert_eq!(err.code(), "APPROVAL_REQUIRED", "{err}");
    assert!(err.to_string().contains("could not be read"), "{err}");
}

#[tokio::test]
async fn lifting_a_finger_reaches_a_helper_that_keeps_dropping() {
    let touch = |action| InputFastEvent::touch(0, 0, action, 10.0, 10.0, 1.0, 0);
    let (down, moved, up, cancel) = (touch(0), touch(1), touch(2), touch(3));
    let blocked = async || {
        let device = Device::new(drops_taps).await;
        assert!(!device.tap().await);
        assert!(!device.tap().await);
        device
    };
    for release in [up, cancel, InputFastEvent::key(0, 66, 2, 0, 0), InputFastEvent::release_all(0, 0)] {
        let device = blocked().await;
        let result = device.client().send_input_fast(&[release], None, None, None, false).await;
        assert!(result.is_ok(), "{release:?}: {result:?}");
        assert_eq!(device.count("release_all"), 1, "{release:?}");
    }

    // The end of a drag lifts the finger even though the drag itself cannot be sent.
    let device = blocked().await;
    let err = device.client().send_input_fast(&[moved, up], None, None, None, false).await.unwrap_err();
    assert_eq!(err.code(), "HELPER_UNAVAILABLE");
    assert_eq!(device.count("release_all"), 1);

    // Pressing down still waits for the helper to recover.
    let device = blocked().await;
    let err = device.client().send_input_fast(&[down], None, None, None, false).await.unwrap_err();
    assert_eq!(err.code(), "HELPER_UNAVAILABLE");
    assert_eq!((device.count("input_fast_start"), device.count("release_all")), (0, 0));

    // A helper that cannot be started cannot lift anything, and says so.
    let device = blocked().await;
    device.kill_helper();
    assert!(device.client().send_input_fast(&[up], None, None, None, false).await.is_err());
}

#[tokio::test]
async fn a_dump_that_was_cut_short_does_not_clear_a_press() {
    const NODE: &str = r#""nodes":[{"text":"장바구니","class_name":"android.widget.Button","clickable":true,"visible":true,"depth":0,"bounds":{"x":0,"y":0,"width":100,"height":100}}]"#;
    for truncated in [false, true] {
        let body: &'static str =
            Box::leak(format!(r#"{{"ok":true,"truncated":{truncated},{NODE}}}"#).into_boxed_str());
        let device = Device::new(move |_, command| match command {
            "dump" => Reply::Json(body),
            _ => OK,
        })
        .await;
        let tap = |selector: bool| AndroidAction {
            action: "tap".to_string(),
            x: (!selector).then_some(50.0),
            y: (!selector).then_some(50.0),
            selector: selector.then(|| serde_json::json!({ "role": "button" })),
            ..Default::default()
        };
        for selector in [false, true] {
            let result = device.client().act(&tap(selector)).await;
            assert_eq!(result.is_ok(), !truncated, "selector={selector}: {result:?}");
            if let Err(err) = result {
                assert_eq!(err.code(), "APPROVAL_REQUIRED", "{err}");
                assert!(err.to_string().contains("could not be read"), "{err}");
            }
        }
        assert_eq!(device.count("inject_tap"), if truncated { 0 } else { 2 });
    }
}
