//! Pure-Rust Android protocol layer for `agent-android`.

#![forbid(unsafe_code)]

pub mod adb;
pub mod adb_sync;
pub mod aoa_otg;
pub mod audio;
pub mod ax;
pub mod direct_adb;
pub mod dumpsys;
pub mod error;
pub mod gestures;
pub mod helper_dex;
pub mod helper_video;
pub mod logcat;
pub mod media_codecs;
pub mod mpa_pipe;
pub mod process;
pub mod recording;
pub mod scrcpy;
pub mod scrcpy_cache;
pub mod slider;
pub mod stream;
pub mod types;
pub mod uhid;
pub mod video_decode;

pub use adb::{
    ADB_MAX_FRAME_LEN, ADB_PATH_ENV, ADB_SERVER_HOST_ENV, ADB_SERVER_PORT_ENV, AdbClient,
    AdbServerRpc, MAX_PUSH_BYTES, PushOptions, PushReport, SERIAL_ENV, SHELL_V2_ID_CLOSE_STDIN,
    SHELL_V2_ID_EXIT, SHELL_V2_ID_STDERR, SHELL_V2_ID_STDIN, SHELL_V2_ID_STDOUT, SYNC_S_IFDIR,
    SYNC_S_IFMT, ShellV2Output, adb_pair_succeeded, classify_adb_connect_output,
    classify_adb_error_text, complete_png, decode_raw_screencap_to_png, decode_shell_v2_stream,
    diagnose_no_online_device, encode_shell_v2_packet, find_in_path, join_shell_args,
    parse_adb_devices, parse_mdns_services, parse_ps_pids, rpc_error_allows_cli_fallback,
    shell_quote_arg, sync_mode_is_dir, trim_png_prefix, try_decode_shell_v2_stream,
    validate_remote_pull_path, validate_remote_push_path,
};
pub use adb_sync::{SyncStat, sync_recv, sync_send, sync_stat};
pub use aoa_otg::{
    ACCESSORY_GET_PROTOCOL, ACCESSORY_REGISTER_HID, ACCESSORY_SEND_HID_EVENT,
    ACCESSORY_SEND_STRING, ACCESSORY_SET_HID_REPORT_DESC, ACCESSORY_START,
    ACCESSORY_STRING_DESCRIPTION, ACCESSORY_STRING_MANUFACTURER, ACCESSORY_STRING_MODEL,
    ACCESSORY_STRING_SERIAL, ACCESSORY_STRING_URI, ACCESSORY_STRING_VERSION,
    ACCESSORY_UNREGISTER_HID, AOA_MAX_CONTROL_TRANSFER_BYTES, AOA_MAX_HID_DESC_LEN,
    AOA_MIN_HID_PROTOCOL_VERSION, AOA_POOL_KEYBOARD_HID_ID, AOA_POOL_TOUCH_HID_ID,
    AOA_USB_PRODUCT_IDS, AOA_USB_VENDOR_ID, AoaAccessoryIdentity, AoaControlTransport,
    AoaHidSession, AoaHidSessionPool, AoaPoolStats, ControlDirection, DEFAULT_AOA_CONTROL_TIMEOUT,
    DEFAULT_AOA_POOL_IDLE, HID_ABS_TOUCH_REPORT_DESC, HID_KEYBOARD_REPORT_DESC,
    HID_MOUSE_REPORT_DESC, KNOWN_ANDROID_VENDOR_IDS, MockAoaTransport, NusbAoaTransport,
    RecordedControlTransfer, UsbAoaDeviceInfo, discover_usb_aoa_devices,
    encode_aoa_abs_touch_report, encode_aoa_keyboard_report, encode_aoa_mouse_report,
    is_aoa_usb_device, is_candidate_android_usb_device, probe_raw_protocol_version,
    start_accessory_mode,
};
pub use audio::{
    AUDIO_BYTES_PER_SAMPLE, AUDIO_CHANNELS, AUDIO_CODEC_PCM, AUDIO_CODEC_RAW, AUDIO_DBFS_FLOOR,
    AUDIO_HEADER_LEN, AUDIO_MIN_API_LEVEL, AUDIO_PACKET_HEADER_LEN, AUDIO_PACKET_MAGIC,
    AUDIO_SAMPLE_RATE, AUDIO_SECRET_LEN, AudioDirection, AudioFormat, AudioLevels, AudioPacket,
    AudioPacketCodec, AudioPacketDecoder, AudioPacketRing, AudioPacketizer, AudioRingBuffer,
    AudioStats, DEFAULT_AUDIO_PACKET_MS, DEFAULT_AUDIO_PACKET_RING, DEFAULT_AUDIO_RING_MS,
    DEFAULT_SILENCE_GATE_DB, HelperAudioClient, MAX_AUDIO_CHUNK_BYTES, MicInjectFramer,
    WAV_HEADER_LEN, analyze_pcm16, compute_peak_dbfs, compute_rms_dbfs, convert_pcm16_channels,
    encode_audio_packet, encode_wav_pcm16, ensure_audio_api_supported, parse_secret_hex,
    parse_wav_header, speech_detected,
};
pub use ax::{
    AxParseOptions, KNOWN_IME_PACKAGE_PREFIXES, detect_permission_dialog, enrich_ax_nodes,
    enrich_ax_nodes_with_ime, fold_compose_fake_nodes, is_ime_package, normalize_ax_text,
    parse_bounds, parse_helper_ax_dump, parse_helper_ax_dump_with_options, parse_helper_ax_json,
    parse_uiautomator_dump, parse_uiautomator_dump_with_options, parse_uiautomator_xml,
};
pub use direct_adb::{
    A_AUTH, A_AUTH_RSAPUBLICKEY, A_AUTH_SIGNATURE, A_AUTH_TOKEN, A_CLSE, A_CNXN, A_MAXDATA, A_OKAY,
    A_OPEN, A_STLS, A_STLS_VERSION, A_SYNC, A_VERSION, A_VERSION_MIN, A_WRTE, ADB_PAIR_HKDF_INFO,
    ADB_TLS_EXPORT_LABEL, ADB_USB_CLASS, ADB_USB_PROTOCOL, ADB_USB_SUBCLASS, AdbKeyPair,
    AdbMessage, AdbPacketHeader, BoringSslSpake2, DIRECT_ADB_ENV, DecodedAndroidRsaPublicKey,
    DirectAdbConnection, DirectAdbStream, PAIRING_PACKET_VERSION, PAIRING_TYPE_PEER_INFO,
    PAIRING_TYPE_SPAKE2_MSG, PEER_INFO_SIZE, PEER_INFO_TYPE_ADB_DEVICE_GUID,
    PEER_INFO_TYPE_ADB_RSA_PUB_KEY, PairingCipher, PairingPacketHeader, PairingResult, PeerInfo,
    Spake2Role, UsbAdbDeviceInfo, UsbBulkStream, build_adb_tls_client_config,
    decode_android_rsa_public_key, direct_adb_env_enabled, discover_usb_adb_devices,
    encode_android_rsa_public_key, is_adb_usb_interface, open_usb_adb_transport, pair_direct,
    pair_direct_host_port, payload_checksum,
};
pub use dumpsys::{
    parse_active_uiautomation, parse_auth_state, parse_banner_state, parse_call_state,
    parse_credential_type, parse_display_state, parse_display_state_for, parse_flag_secure,
    parse_foreground_state, parse_ime_shown, parse_notifications, parse_reported_display_geometry,
    parse_surfaceflinger_display_ids,
    parse_wakefulness_awake, resolve_sf_display_id,
};
pub use error::{ProtocolError, ProtocolResult};
pub use gestures::{
    INPUT_TEXT_CHUNK_CHARS, InputAtom, InputAtomOptions, KEYCODE_APP_SWITCH, KEYCODE_ASSIST,
    KEYCODE_BACK, KEYCODE_DEL, KEYCODE_ENTER, KEYCODE_ESCAPE, KEYCODE_HOME, KEYCODE_PASTE,
    KEYCODE_POWER, KEYCODE_SLEEP, KEYCODE_TAB, KEYCODE_VOLUME_DOWN, KEYCODE_VOLUME_MUTE,
    KEYCODE_VOLUME_UP, KEYCODE_WAKEUP, MAX_POINTERS, TouchAction, TouchPlan, TouchPlanStep,
    build_cubic_bezier_drag, build_ease_in_out_drag, build_motionevent_scroll_shell,
    build_multi_finger_pinch, build_multi_finger_plan, chunk_utf16_surrogate_safe,
    directional_swipe_coords, drag_samples, escape_adb_input_text, escape_adb_input_text_segments,
    fold_latin_diacritic, is_adb_unknown_command, pinch_plan, plan_input_atoms,
    resolve_button_keycode, resolve_key_spec, scroll_swipe_coords,
};
pub use helper_dex::{
    EMBEDDED_HELPER_DEX, FLAG_NO_ACK, HELPER_DEX_ENV, HELPER_MAIN_CLASS, HELPER_NICE_NAME,
    HELPER_REMOTE_DEX, HELPER_REMOTE_DEX_ENV, HelperDexClient, HelperStartupTimings,
    INPUT_FAST_ACTION_CANCEL, INPUT_FAST_ACTION_DOWN, INPUT_FAST_ACTION_MOVE, INPUT_FAST_ACTION_UP,
    INPUT_FAST_EVENT_LEN, INPUT_FAST_KIND_KEY, INPUT_FAST_KIND_RELEASE_ALL, INPUT_FAST_KIND_TOUCH,
    InputFastClient, InputFastEvent, apply_helper_ping_timings, build_helper_once_shell_cmd,
    build_helper_socket_shell_cmd, embedded_helper_dex_sha256, materialize_helper_dex,
    parse_helper_ready_line, resolve_remote_helper_dex,
};
pub use helper_video::{
    HELPER_VIDEO_FLAG_CONFIG, HELPER_VIDEO_FLAG_KEYFRAME, HELPER_VIDEO_HEADER_LEN,
    HELPER_VIDEO_SECRET_LEN, HelperVideoClient, HelperVideoHeader, HelperVideoPacketHeader,
    HelperVideoStats, MAX_HELPER_VIDEO_PACKET_BYTES, parse_helper_video_header,
    parse_helper_video_packet_header,
};
pub use logcat::{
    LOGCAT_BUFFERS, LogcatCapture, LogcatEntry, LogcatFilter, LogcatStartOptions,
    build_logcat_args, logcat_dump, parse_logcat_dump, parse_logcat_line, validate_logcat_buffers,
};
pub use media_codecs::{
    CameraFacing, CameraInfo, CameraStreamOptions, CodecFrameInfo, DEFAULT_RTP_MAX_PAYLOAD,
    DEFAULT_WHISPER_SILENCE_GATE_DB, DecoderBackendSelection, HardwareDecoderPreference,
    RTP_HEADER_LEN, RTP_VIDEO_CLOCK_RATE, RtpPacket, RtpPacketizer, VideoCodec, WHISPER_BIN_ENV,
    WHISPER_MODEL_ENV, WhisperConfig, WhisperTranscript, build_scrcpy_camera_args,
    build_scrcpy_cli_camera_args, ffmpeg_rawvideo_output_args, find_whisper_bin, inspect_av1_obu,
    inspect_h265_annexb, parse_camera_list_output, parse_dumpsys_media_camera,
    parse_ffmpeg_hwaccels_output, probe_ffmpeg_hwaccels, rtp_timestamp_90khz,
    select_decoder_backend, select_decoder_backend_with_hwaccels,
    select_decoder_backend_with_preference, transcribe_wav_file,
};
pub use mpa_pipe::{
    DEFAULT_MPA_SUBSCRIBER_DEPTH, EncodedVideoUnit, MIN_MPA_SUBSCRIBER_DEPTH, MPA_CHANNEL_AUDIO,
    MPA_CHANNEL_CAMERA, MPA_CHANNEL_VIDEO, MPA_RATE_WINDOW_MS, MpaChannel, MpaChannelKind,
    MpaCodec, MpaDemandEvent, MpaPipeHub, MpaPipeMetrics, MpaPipeState, MpaPublishOutcome,
    MpaSubscriber, extract_codec_config,
};
pub use recording::{
    SCREENRECORD_MAX_TOTAL_SECONDS, SCREENRECORD_SEGMENT_MAX_SECONDS, ScreenRecordOptions,
    ScreenRecorder, build_ffmpeg_concat_args, build_ffmpeg_concat_list,
    build_screenrecord_shell_cmd, build_screenrecord_stop_args, parse_remote_pid,
    plan_screenrecord_segments, screenrecord_segment_remote_path,
};
pub use scrcpy::{
    ACTION_DOWN, ACTION_MOVE, ACTION_POINTER_DOWN_BASE, ACTION_POINTER_UP_BASE, ACTION_UP,
    DEVICE_MSG_ACK_CLIPBOARD, DEVICE_MSG_CLIPBOARD, DEVICE_MSG_UHID_OUTPUT, PngStreamFramer,
    PointersState, SCRCPY_BASELINE_CODEC_OPTIONS, SCRCPY_CLIPBOARD_TEXT_MAX, SCRCPY_CODEC_ID_AV1,
    SCRCPY_CODEC_ID_DISABLED, SCRCPY_CODEC_ID_ERROR, SCRCPY_CODEC_ID_H264, SCRCPY_CODEC_ID_H265,
    SCRCPY_LOW_LATENCY_CODEC_OPTIONS, SCRCPY_MAX_POINTERS, SCRCPY_NICE_NAME,
    SCRCPY_REMOTE_SERVER_JAR, SCRCPY_SCROLL_FULL_SCALE, SCRCPY_SERVER_ENV, SCRCPY_SERVER_VERSION,
    ScrcpyDeviceMessage, ScrcpyFrame, ScrcpyFrameHeader, ScrcpyHandshakeMeta, ScrcpyStreamClient,
    ScrcpyStreamOptions, ScrcpyStreamStats, TYPE_INJECT_KEYCODE, TYPE_INJECT_SCROLL_EVENT,
    TYPE_INJECT_TEXT, TYPE_INJECT_TOUCH_EVENT, TYPE_RESET_VIDEO, TYPE_RESIZE_DISPLAY,
    TYPE_SET_CLIPBOARD, TYPE_SET_DISPLAY_POWER, build_scrcpy_server_shell_cmd, codec_name_from_id,
    encode_get_clipboard, encode_inject_keycode, encode_inject_scroll, encode_inject_touch,
    encode_pinch_packets, encode_reset_video, encode_resize_display, encode_set_clipboard,
    encode_set_display_power, ffmpeg_low_delay_decode_args, find_ffmpeg_bin,
    find_scrcpy_server_jar, parse_device_message, parse_scrcpy_frame_header,
    parse_scrcpy_handshake_body, parse_scrcpy_handshake_stream, parse_scrcpy_video_handshake,
    read_scrcpy_handshake, sanitize_scrcpy_codec_options, scrcpy_scroll_to_i16,
    scrcpy_socket_service, truncate_utf8_to_boundary, validate_scrcpy_codec_id,
};
pub use scrcpy_cache::{
    SCRCPY_SERVER_SHA256, SCRCPY_SERVER_URL, SCRCPY_SERVER_VERSION as SCRCPY_CACHE_SERVER_VERSION,
    ScrcpyServerCacheStatus, cached_scrcpy_jar_path, resolve_cached_scrcpy_jar_in_dir,
    resolve_or_cache_scrcpy_server_jar, sha256_bytes_hex, verify_scrcpy_jar_sha256,
};
pub use slider::{
    SliderConfig, SliderController, SliderGeometry, SliderOutcome, SliderStep,
    compute_next_drag_target,
};
pub use stream::{AdbStream, BoxedAdbStream};
pub use types::{
    AdbDevice, AppInfo, AuthState, AxBounds, AxDumpResult, AxNode, BannerState, CallState,
    DeviceStatus, DisplayState, FlagSecureState, ForegroundState, HelperAxDump, KeyStroke,
    MdnsService, NotificationEntry, Orientation, PullResult, ScreenCapture, ScreenGeometry,
    SurfaceFlingerDisplay, UiAutomationOwner, classify_transport, normalize_role,
    normalize_role_with_hints, role_from_hint,
};
pub use uhid::{
    HID_MOD_LEFT_ALT, HID_MOD_LEFT_CTRL, HID_MOD_LEFT_GUI, HID_MOD_LEFT_SHIFT, HID_MOD_RIGHT_ALT,
    HID_MOD_RIGHT_CTRL, HID_MOD_RIGHT_GUI, HID_MOD_RIGHT_SHIFT, HID_MOUSE_BTN_BACK,
    HID_MOUSE_BTN_FORWARD, HID_MOUSE_BTN_LEFT, HID_MOUSE_BTN_MIDDLE, HID_MOUSE_BTN_RIGHT,
    HID_USAGE_ERROR_ROLLOVER, KEYBOARD_REPORT_DESCRIPTOR, MOUSE_REPORT_DESCRIPTOR,
    android_key_to_hid_usage, ascii_to_hid_chord, build_keyboard_report, build_mouse_report,
    report_to_hex,
};
pub use video_decode::{
    AnnexBInfo, AnnexBNal, BuiltInVideoDecoder, DecodedVideoFrame, EncodedVideoFrame,
    MAX_RAW_RGB_FRAME_BYTES, NalUnitKind, RawRgbStreamFramer, RawVideoFrame, RgbVideoFrame,
    VIDEO_DECODE_QUEUE_DEPTH, VideoDecodeStats, VideoDecodeWorker, Y4mHeader, Y4mWriter,
    i420_frame_len, inspect_annex_b, parse_y4m_header, rgb24_to_i420, rgb24_to_png,
    split_annex_b_nals, yuv420p_to_png, yuv420p_to_rgb24,
};
