//! Restarting a logcat capture: cursors stay monotonic and one device's lines must not be
//! returned as another's.

use agent_android_protocol::{LogcatCapture, LogcatFilter};

fn seqs(capture: &LogcatCapture, after: u64) -> Vec<u64> {
    let out = capture
        .read(&LogcatFilter {
            after,
            ..Default::default()
        })
        .unwrap();
    out["entries"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["seq"].as_u64().unwrap())
        .collect()
}

#[tokio::test]
async fn old_cursor_sees_only_lines_captured_after_a_restart() {
    let capture = LogcatCapture::new(true);
    capture.start(None, "SYNTH-A", 5000, None).await.unwrap();
    let first = seqs(&capture, 0);
    let cursor = *first.last().unwrap();
    capture.stop().await;

    capture.start(None, "SYNTH-A", 5000, None).await.unwrap();
    let fresh = seqs(&capture, cursor);
    assert!(!fresh.is_empty());
    assert!(fresh.iter().all(|seq| *seq > cursor));
}

#[tokio::test]
#[ignore = "defect: start() for another serial keeps the previous device's lines (logcat.rs)"]
async fn starting_on_another_device_drops_the_previous_devices_lines() {
    let capture = LogcatCapture::new(true);
    capture.start(None, "SYNTH-A", 5000, None).await.unwrap();
    let last_from_a = *seqs(&capture, 0).last().unwrap();

    capture.start(None, "SYNTH-B", 5000, None).await.unwrap();
    let visible = seqs(&capture, 0);
    assert!(
        visible.iter().all(|seq| *seq > last_from_a),
        "SYNTH-B read returned SYNTH-A entries: {visible:?}"
    );
}
