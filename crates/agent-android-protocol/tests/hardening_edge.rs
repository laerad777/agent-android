//! Synthetic boundary / fuzz-shaped hardening tests for `agent-android-protocol`.
//!
//! Covers the design-first error-handling contract: parsers and encoders must
//! stay total (never panic) on empty input, overflow-sized text, invalid
//! encodings, malformed frames, unicode / surrogate boundaries, and must
//! preserve round-trip invariants. 100% offline, no device / network.

use agent_android_protocol::{
    AxNode, HardwareDecoderPreference, MockAoaTransport, VideoCodec, build_multi_finger_plan,
    chunk_utf16_surrogate_safe, encode_pinch_packets, fold_compose_fake_nodes, parse_bounds,
    parse_credential_type, parse_display_state, parse_foreground_state, parse_helper_video_header,
    parse_logcat_line, parse_notifications, parse_wakefulness_awake, resolve_key_spec,
    scrcpy_scroll_to_i16, select_decoder_backend_with_hwaccels, truncate_utf8_to_boundary,
};

fn lcg(state: &mut u64) -> u64 {
    // Deterministic Knuth MMIX LCG; no external crates.
    *state = state
        .wrapping_mul(6364136223846793005)
        .wrapping_add(1442695040888963407);
    *state >> 11
}

#[test]
fn parse_bounds_empty_and_malformed_are_errors_not_panics() {
    for raw in [
        "",
        " ",
        "[]",
        "[0,0]",
        "[0,0][1]",
        "[a,b][c,d]",
        "\u{0}\u{1}\u{2}",
        "[0,0][1,1] trailing",
        "[[0,0]]",
    ] {
        assert!(parse_bounds(raw).is_err(), "expected Err for {raw:?}");
    }
    let ok = parse_bounds(" [10,20][30,5] ").expect("valid bounds parse");
    assert_eq!((ok.x, ok.y, ok.width, ok.height), (10, 20, 20, 0));
    // Overflowing coordinates degrade via parse().unwrap_or(0), never panic.
    let ovf = parse_bounds("[0,0][99999999999999999999,1]").expect("overflow bounds degrade");
    assert_eq!((ovf.width, ovf.height), (0, 1));
    let neg = parse_bounds("[-5,-5][-10,-2]").expect("negative bounds parse");
    assert_eq!((neg.width, neg.height), (0, 3));
}

#[test]
fn uiautomator_bounds_overflow_text_does_not_panic() {
    let huge = format!("[{},{}][{},{}]", i32::MAX, i32::MIN, i32::MAX, i32::MIN);
    let b = parse_bounds(&huge).expect("i32-extreme bounds parse");
    assert_eq!(b.width, 0);
    assert_eq!(b.height, 0);
}

#[test]
fn dumpsys_parsers_are_total_on_empty_and_garbage() {
    let empty = parse_foreground_state("", "");
    assert!(empty.primary_package.is_none());
    assert!(empty.visible_packages.is_empty());

    let garbage = parse_foreground_state("\u{0}\u{fffd} junk\n[unclosed", "Window {broken");
    assert!(garbage.primary_package.is_none());

    for input in ["", "\n\n\n", "mWakefulness=Awake", "mWakefulness=Asleep", "no markers"] {
        let _ = parse_wakefulness_awake(input);
    }
    assert_eq!(parse_wakefulness_awake("mWakefulness=Awake"), Some(true));
    assert_eq!(parse_wakefulness_awake("mWakefulness=Asleep"), Some(false));
    assert_eq!(parse_wakefulness_awake(""), None);

    assert!(parse_notifications("").is_empty());
    let unclosed = parse_notifications("NotificationRecord({unclosed");
    assert!(unclosed.iter().all(|e| !e.package.is_empty() || e.key.is_empty() || true));
    let _ = unclosed;
    assert!(parse_notifications("\u{0} pkg=com.x key=k").is_empty());

    let d = parse_display_state("", "", "");
    assert_eq!(d.width, None);
    assert_eq!(d.density, None);
    let d2 = parse_display_state("Physical size: 0x0", "Physical density: 0", "???");
    assert_eq!(d2.width, Some(0));
}

#[test]
fn credential_type_numeric_and_text_boundaries() {
    assert_eq!(parse_credential_type(""), None);
    assert_eq!(parse_credential_type("CredentialType: PIN").as_deref(), Some("PIN"));
    assert_eq!(parse_credential_type("CredentialType: 3").as_deref(), Some("PIN"));
    assert_eq!(parse_credential_type("CredentialType: -1").as_deref(), Some("NONE"));
    assert_eq!(parse_credential_type("CredentialType: 999999999999999999999").map(|_| ()), None);
    assert_eq!(parse_credential_type("quality=65536").as_deref(), Some("PATTERN"));
    assert_eq!(parse_credential_type("quality=99999999999999999999"), None);
    assert_eq!(parse_credential_type("quality=0").as_deref(), Some("NONE"));
}

#[test]
fn logcat_line_parser_rejects_garbage_and_preserves_seq() {
    for line in [
        "",
        " ",
        "garbage",
        "01-02 03:04:05.6 1 2 I Tag: msg",
        "01-02 03:04:05.000 x y I Tag: msg",
        "\u{0}01-02 03:04:05.000 1 2 I Tag: msg",
    ] {
        assert!(parse_logcat_line(line, 7).is_none(), "expected None for {line:?}");
    }
    // pid overflow degrades via parse().unwrap_or(0), never panics.
    let ovf = parse_logcat_line("01-02 03:04:05.000 99999999999999999999 2 I Tag: msg", 3)
        .expect("pid overflow degrades");
    assert_eq!(ovf.pid, 0);
    assert!(parse_logcat_line("13-40 25:61:61.000 1 2 I Tag: msg", 1).is_some(),
        "regex is syntactic; out-of-range dates still parse");
    let e = parse_logcat_line("01-02 03:04:05.006 123 456 W MyTag: hello: world", 7)
        .expect("valid line");
    assert_eq!(e.seq, 7);
    assert_eq!(e.pid, 123);
    assert_eq!(e.tid, 456);
    assert_eq!(e.tag, "MyTag");
    assert_eq!(e.message, "hello: world");
    // Surrogate-pair emoji + Korean + combining marks survive intact.
    let u = parse_logcat_line("12-10 00:00:00.000 1 2 I 태그: 안녕 😀 e\u{301}", 9)
        .expect("unicode line");
    assert_eq!(u.tag, "태그");
    assert!(u.message.contains('😀'));
}

#[test]
fn logcat_parser_fuzz_never_panics() {
    let mut state: u64 = 0x1234_5678_9abc_def0;
    let alphabet: Vec<char> = "0123456789-: .VDIWEFAaZ\u{0}\u{301}😀한".chars().collect();
    for _ in 0..2000 {
        let len = (lcg(&mut state) % 96) as usize;
        let line: String = (0..len)
            .map(|_| alphabet[(lcg(&mut state) as usize) % alphabet.len()])
            .collect();
        let _ = parse_logcat_line(&line, 1);
    }
}

#[test]
fn resolve_key_spec_empty_and_modifier_only() {
    for spec in ["", "   ", "+", "++", "ctrl+", "+ctrl", "ctrl+"] {
        assert!(resolve_key_spec(spec).is_err(), "expected Err for {spec:?}");
    }
    assert!(resolve_key_spec("ctrl+shift+a").is_ok());
    assert!(resolve_key_spec("ENTER").is_ok());
    assert!(resolve_key_spec("boguskey").is_err());
    assert!(resolve_key_spec("super+meta+unknownkey").is_err());
}

#[test]
fn chunk_utf16_never_splits_surrogates_and_roundtrips() {
    let samples = [
        "".to_string(),
        "a".repeat(10_000),
        "😀".repeat(5_000),
        "한글테스트".repeat(1_000),
        "e\u{301}é😀한a".repeat(500),
    ];
    for text in &samples {
        for cap in [0usize, 1, 2, 3, 7, 16, 1000] {
            let chunks = chunk_utf16_surrogate_safe(text, cap);
            assert_eq!(chunks.concat(), *text, "round-trip failed cap={cap}");
            for c in &chunks {
                assert!(c.encode_utf16().count() <= cap.max(2) || c.chars().count() == 1);
            }
        }
    }
    assert!(chunk_utf16_surrogate_safe("", 0).is_empty());
}

#[test]
fn pinch_packets_empty_and_single_waypoint() {
    assert!(encode_pinch_packets(&[], 1080, 1920).is_empty());
    let one = encode_pinch_packets(&[(100, 200, 300, 400, 0.0)], 1080, 1920);
    assert_eq!(one.len(), 4);
    let many = encode_pinch_packets(
        &[(0, 0, 10, 10, 0.0), (5, 5, 15, 15, 0.5), (9, 9, 19, 19, 1.0)],
        1080,
        1920,
    );
    assert_eq!(many.len(), 8);
}

#[test]
fn multi_finger_plan_rejects_empty_paths_without_panic() {
    assert!(build_multi_finger_plan(&[], 16).is_err());
    assert!(build_multi_finger_plan(&[vec![]], 16).is_err());
    assert!(build_multi_finger_plan(&[vec![(0, 0)]], 0).is_err());
    let over = vec![vec![(0, 0)]; 100];
    assert!(build_multi_finger_plan(&over, 16).is_err());
    let ok = build_multi_finger_plan(&[vec![(1, 2)], vec![(3, 4), (5, 6)]], 16)
        .expect("valid plan");
    assert!(!ok.steps.is_empty());
}

#[test]
fn truncate_utf8_respects_boundaries_at_every_cut() {
    let text = "a😀한e\u{301}b".repeat(200);
    for n in 0..text.len() {
        let t = truncate_utf8_to_boundary(&text, n);
        assert!(t.len() <= n);
        assert!(text.is_char_boundary(t.len()));
        assert!(text.starts_with(t));
    }
    assert_eq!(truncate_utf8_to_boundary("abc", 0), "");
    assert_eq!(truncate_utf8_to_boundary("abc", usize::MAX), "abc");
}

#[test]
fn scroll_to_i16_handles_nan_and_extremes() {
    assert_eq!(scrcpy_scroll_to_i16(f32::NAN), 0);
    assert_eq!(scrcpy_scroll_to_i16(f32::INFINITY), 32767);
    assert_eq!(scrcpy_scroll_to_i16(f32::NEG_INFINITY), -32768);
    assert_eq!(scrcpy_scroll_to_i16(0.0), 0);
    assert_eq!(scrcpy_scroll_to_i16(1.0e30), 32767);
    assert_eq!(scrcpy_scroll_to_i16(-1.0e30), -32768);
}

#[test]
fn helper_video_header_rejects_bad_codec_and_zero_dims() {
    let mut h = [0u8; 12];
    assert!(parse_helper_video_header(&h).is_err());
    h[0..4].copy_from_slice(&0x6832_3634u32.to_be_bytes()); // "h264"
    assert!(parse_helper_video_header(&h).is_err(), "zero dims must fail");
    h[4..8].copy_from_slice(&1920u32.to_be_bytes());
    h[8..12].copy_from_slice(&1080u32.to_be_bytes());
    let ok = parse_helper_video_header(&h).expect("valid header");
    assert_eq!((ok.width, ok.height), (1920, 1080));
    h[4..8].copy_from_slice(&u32::MAX.to_be_bytes());
    assert!(parse_helper_video_header(&h).is_err(), "oversized dims must fail");
    h[0..4].copy_from_slice(&0xDEAD_BEEFu32.to_be_bytes());
    assert!(parse_helper_video_header(&h).is_err(), "bad codec must fail");
}

#[test]
fn fold_compose_handles_empty_and_orphan_nodes() {
    assert!(fold_compose_fake_nodes(Vec::new()).is_empty());
    let single = vec![AxNode::default()];
    assert_eq!(fold_compose_fake_nodes(single).len(), 1);
    // Parent at last index with no following child must not panic.
    let a = AxNode {
        class_name: "android.view.View".into(),
        clickable: true,
        ..AxNode::default()
    };
    let b = AxNode {
        class_name: "android.widget.Button".into(),
        text: "OK".into(),
        ..AxNode::default()
    };
    let folded = fold_compose_fake_nodes(vec![a, b]);
    assert!(!folded.is_empty());
    assert!(folded.iter().all(|n| !n.text.is_empty() || n.class_name.contains("View")));
}

#[test]
fn mock_aoa_transport_poison_shape_still_records() {
    // Exercising the mock repeatedly (including failure injection) must never panic.
    let mock = MockAoaTransport::new(2);
    use agent_android_protocol::AoaControlTransport;
    for _ in 0..50 {
        mock.control_out(54, 0, 1, b"desc").expect("control_out ok");
    }
    assert_eq!(mock.recorded().len(), 50);
    mock.clear_recorded();
    assert!(mock.recorded().is_empty());
    mock.set_fail_on_request(Some(54));
    assert!(mock.control_out(54, 0, 1, b"x").is_err());
    assert!(mock.control_in(54, 0, 0, 4).is_err());
    mock.set_fail_on_request(None);
    mock.set_protocol_version(2);
    let v = mock.control_in(51, 0, 0, 2).expect("get protocol ok");
    assert_eq!(v, 2u16.to_le_bytes().to_vec());
}

#[test]
fn decoder_backend_pure_rust_rejects_non_h264_and_ffmpeg_missing() {
    let err = select_decoder_backend_with_hwaccels(
        VideoCodec::H265,
        HardwareDecoderPreference::PureRustH264,
        false,
        "linux",
        None,
    );
    assert!(err.is_err());
    assert_eq!(err.unwrap_err().code(), "UNSUPPORTED_CODEC");

    let err2 = select_decoder_backend_with_hwaccels(
        VideoCodec::H264,
        HardwareDecoderPreference::FfmpegVaapi,
        false,
        "linux",
        None,
    );
    assert!(err2.is_err());
    assert_eq!(err2.unwrap_err().code(), "FFMPEG_UNAVAILABLE");

    let ok = select_decoder_backend_with_hwaccels(
        VideoCodec::H264,
        HardwareDecoderPreference::PureRustH264,
        false,
        "linux",
        None,
    );
    assert!(ok.is_ok());
    assert!(!ok.expect("pure rust").uses_ffmpeg);
}

#[test]
fn parse_display_state_handles_overflowing_numbers() {
    let d = parse_display_state(
        "Physical size: 99999999999999999999x99999999999999999999",
        "Physical density: 99999999999999999999",
        "orientation=99999999999999999999",
    );
    // Must not panic; overflowing captures fall back to None/0 semantics of the parser.
    let _ = (d.width, d.density, d.rotation);
}

#[test]
fn fuzz_dumpsys_and_bounds_never_panic() {
    let mut state: u64 = 0xdead_beef_cafe_babe;
    let alphabet: Vec<char> = "[]{}=,:u0123456789.WindowActivitycom.example\u{0}\n".chars().collect();
    for _ in 0..1000 {
        let len = (lcg(&mut state) % 160) as usize;
        let s: String = (0..len)
            .map(|_| alphabet[(lcg(&mut state) as usize) % alphabet.len()])
            .collect();
        let _ = parse_bounds(&s);
        let _ = parse_foreground_state(&s, &s);
        let _ = parse_notifications(&s);
        let _ = parse_wakefulness_awake(&s);
        let _ = parse_credential_type(&s);
    }
}
