//! Multi-OEM (Samsung One UI 1/6/7/8.5, Pixel Android 14-16, Xiaomi MIUI/HyperOS,
//! OPPO ColorOS, Vivo OriginOS) & Android 9-16 Foldables / VirtualDisplay / scrcpy v5.0.1
//! regression fixture suite for `agent-android-protocol` (100% offline).

use agent_android_protocol::{
    A_CNXN, A_OPEN, A_VERSION, AdbKeyPair, AdbMessage, AdbPacketHeader, AxParseOptions, InputAtom,
    InputAtomOptions, PAIRING_TYPE_PEER_INFO, PairingPacketHeader, PeerInfo, PointersState,
    SCRCPY_CODEC_ID_H264, SCRCPY_SERVER_VERSION, ScrcpyFrameHeader, ScrcpyStreamOptions,
    ScreenGeometry, build_scrcpy_server_shell_cmd, chunk_utf16_surrogate_safe, classify_transport,
    decode_android_rsa_public_key, directional_swipe_coords, encode_android_rsa_public_key,
    encode_inject_touch, encode_pinch_packets, encode_set_display_power, parse_auth_state,
    parse_banner_state, parse_credential_type, parse_display_state, parse_display_state_for,
    parse_flag_secure, parse_foreground_state, parse_helper_ax_dump, parse_ime_shown,
    parse_notifications, parse_scrcpy_frame_header, parse_scrcpy_video_handshake,
    parse_surfaceflinger_display_ids, parse_uiautomator_dump_with_options, parse_wakefulness_awake,
    plan_input_atoms, resolve_key_spec, resolve_sf_display_id,
};

#[test]
fn samsung_one_ui_1_android_9_dumpsys_and_ax() {
    let activities = "\
        Stack #1:\n\
        mResumedActivity: ActivityRecord{7b1c2d u0 com.sec.android.app.launcher/.activities.LauncherActivity t12}\n";
    let windows = "\
        mCurrentFocus=Window{4a91e3 u0 com.sec.android.app.launcher/com.sec.android.app.launcher.activities.LauncherActivity}\n\
        Window #1 Window{4a91e3 u0 com.sec.android.app.launcher/com.sec.android.app.launcher.activities.LauncherActivity}:\n\
          mHasSurface=true isOnScreen=true\n";
    let fg = parse_foreground_state(activities, windows);
    assert_eq!(
        fg.primary_package.as_deref(),
        Some("com.sec.android.app.launcher")
    );
    assert_eq!(fg.source, "activities+windows");

    let display = parse_display_state(
        "Physical size: 1440x2960",
        "Physical density: 560",
        "SurfaceOrientation: 0",
    );
    assert_eq!(display.width, Some(1440));
    assert_eq!(display.height, Some(2960));
    assert_eq!(display.density, Some(560));
    assert_eq!(display.orientation, "portrait");

    let xml = r#"<?xml version='1.0' encoding='UTF-8' standalone='yes' ?>
<hierarchy rotation="0">
  <node index="0" text="Samsung Settings" resource-id="com.android.settings:id/title" class="android.widget.TextView" package="com.android.settings" content-desc="" checkable="false" checked="false" clickable="true" enabled="true" focusable="true" focused="false" scrollable="false" long-clickable="false" password="false" selected="false" bounds="[48,120][1000,240]" />
</hierarchy>"#;
    let dump = parse_uiautomator_dump_with_options(xml, AxParseOptions::new(false, false)).unwrap();
    assert_eq!(dump.nodes.len(), 1);
    assert_eq!(dump.nodes[0].text, "Samsung Settings");
}

#[test]
fn samsung_one_ui_6_7_8_5_keyguard_biometrics_ime_and_foldable() {
    // One UI 8.5 / Android 16 KeyguardServiceDelegate + Honeyboard IME + Samsung Biometrics
    let policy_85 =
        "KeyguardServiceDelegate\n  showing=true\nKeyguardStateMonitor\n  mIsShowing=false\n";
    let auth_locked = parse_auth_state(policy_85, "", "", "", "");
    assert!(auth_locked.locked);
    assert!(auth_locked.auth_required);

    let windows_bio = "\
        mCurrentFocus=Window{9911aa u0 com.samsung.android.biometrics.app.setting/.fingerprint.FingerprintActivity}\n\
        Window #2 Window{9911aa u0 com.samsung.android.biometrics.app.setting/.fingerprint.FingerprintActivity}:\n\
          mHasSurface=true mSecure=true\n";
    let auth_bio = parse_auth_state("", "", windows_bio, "", "");
    assert!(auth_bio.biometric_prompt);
    assert!(auth_bio.auth_required);

    let sec = parse_flag_secure(windows_bio, "");
    assert!(sec.flag_secure);
    assert!(sec.capture_blocked);

    assert!(parse_ime_shown(
        "mCurMethodId=com.samsung.android.honeyboard/.service.HoneyBoardService\nisInputShown=true"
    ));
    assert_eq!(
        parse_credential_type("CredentialType=PIN"),
        Some("PIN".to_string())
    );

    // Galaxy Z Fold6/7 foldable SurfaceFlinger 64-bit physical IDs (cover active vs inner off)
    let sf_out = "\
        Display 4619827259835644672 (HWC display 0): port=0 pnpId=SEC displayName=\"Inner Display\"\n\
        Display 4619827259835644673 (HWC display 1): port=1 pnpId=SEC displayName=\"Cover Display\"\n";
    let cmd_out = "\
        Displays:\n\
        Display id 0: DisplayInfo{\"Inner Screen\", displayId 0, displayGroupId 0, real 1856 x 2160, state OFF, type INTERNAL, uniqueId \"local:4619827259835644672\"}\n\
        Display id 1: DisplayInfo{\"Cover Screen\", displayId 1, displayGroupId 0, real 1080 x 2400, state ON, type INTERNAL, uniqueId \"local:4619827259835644673\"}\n";
    let displays = parse_surfaceflinger_display_ids(sf_out, cmd_out, "");
    assert_eq!(displays.len(), 2);
    assert_eq!(
        resolve_sf_display_id(&displays, None).as_deref(),
        Some("4619827259835644673")
    );
    assert_eq!(
        resolve_sf_display_id(&displays, Some(0)).as_deref(),
        Some("4619827259835644672")
    );
}

#[test]
fn google_pixel_android_14_15_16_virtual_display_and_notifications() {
    let activities = "\
        topResumedActivity=ActivityRecord{abc123 u0 com.google.android.apps.nexuslauncher/.NexusLauncherActivity t4}\n";
    let windows = "\
        mCurrentFocus=Window{def456 u0 com.google.android.apps.nexuslauncher/com.google.android.apps.nexuslauncher.NexusLauncherActivity}\n\
        Window #0 Window{def456 u0 com.google.android.apps.nexuslauncher/com.google.android.apps.nexuslauncher.NexusLauncherActivity}:\n\
          isVisible=true\n";
    let fg = parse_foreground_state(activities, windows);
    assert_eq!(
        fg.primary_package.as_deref(),
        Some("com.google.android.apps.nexuslauncher")
    );

    // VirtualDisplay viewport on Pixel Android 15/16
    let display_out = "\
        DisplayViewport{type=INTERNAL, valid=true, displayId=0, orientation=0, deviceWidth=1080, deviceHeight=2400}\n\
        DisplayViewport{type=VIRTUAL, valid=true, displayId=3, orientation=1, deviceWidth=1280, deviceHeight=720}\n\
        Logical Displays: size=2\n\
        \x20 Display 3:\n\
        \x20   mDisplayId=3\n\
        \x20   mBaseDisplayInfo=DisplayInfo{\"Synthetic\", displayId 3, displayGroupId 0, real 720 x 1280, largest app 720 x 1280, rotation 0, state ON, density 160 (160.0 x 160.0) dpi}\n\
        \x20   mOverrideDisplayInfo=DisplayInfo{\"Synthetic\", displayId 3, displayGroupId 0, real 1280 x 720, largest app 1280 x 720, rotation 1, state ON, density 240 (160.0 x 160.0) dpi}\n";
    let d3 = parse_display_state_for(
        "Physical size: 1080x2400",
        "Physical density: 420",
        display_out,
        Some(3),
    );
    assert_eq!(d3.rotation, 1);
    assert_eq!(d3.rotation_degrees, 90);
    assert_eq!(d3.orientation, "landscape");
    assert_eq!((d3.width, d3.height, d3.density), (Some(1280), Some(720), Some(240)));

    let notif_dump = concat!(
        "NotificationRecord(0x1234: pkg=com.google.android.gm user=UserHandle{0} id=101 key=0|com.google.android.gm|101|null|10055):\n",
        "  extras={\n",
        "    android.title=String (Security Alert)\n",
        "    android.text=String (New sign-in detected)\n",
        "  }\n",
        "  category=email\n",
        "  when=1733660000123\n",
    );
    let entries = parse_notifications(notif_dump);
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].package, "com.google.android.gm");
    assert_eq!(entries[0].title, "Security Alert");
    assert_eq!(entries[0].text, "New sign-in detected");
}

#[test]
fn xiaomi_miui_hyperos_and_oppo_coloros_fixtures() {
    // Xiaomi HyperOS / MIUI
    let miui_act = "\
        mResumedActivity: ActivityRecord{33a1b u0 com.miui.home/.launcher.Launcher t9}\n";
    let miui_win = "\
        mCurrentFocus=Window{77e01 u0 com.miui.securitycenter/com.miui.permcenter.permissions.PermissionsEditorActivity}\n\
        Window #1 Window{77e01 u0 com.miui.securitycenter/com.miui.permcenter.permissions.PermissionsEditorActivity}:\n\
          mHasSurface=true\n";
    let fg = parse_foreground_state(miui_act, miui_win);
    assert!(fg.visible_packages.contains(&"com.miui.home".to_string()));
    assert!(
        fg.visible_packages
            .contains(&"com.miui.securitycenter".to_string())
    );

    let banner = parse_banner_state(
        "mHeadsUpManager:\n  hasPinnedHeadsUp=true\n  HeadsUpEntry: 0|com.tencent.mm|1|null|10123",
        "",
    );
    assert!(banner.has_banner);
    assert!(banner.has_pinned_heads_up);

    // OPPO ColorOS
    let coloros_win = "\
        mCurrentFocus=Window{112233 u0 com.coloros.safecenter/.permission.PermissionAppAllActivity}\n\
        Window #0 Window{112233 u0 com.coloros.safecenter/.permission.PermissionAppAllActivity}:\n\
          mHasSurface=true mSecure=true\n";
    let coloros_fg = parse_foreground_state("", coloros_win);
    assert_eq!(
        coloros_fg.primary_package.as_deref(),
        Some("com.coloros.safecenter")
    );
    assert!(parse_flag_secure(coloros_win, "").flag_secure);
    assert_eq!(parse_wakefulness_awake("mWakefulness=Awake"), Some(true));
}

#[test]
fn vivo_originos_viewport_and_helper_ax_zorder_ime_bounds() {
    // Vivo OriginOS display dump format
    let vivo_display = "\
        DisplayDeviceInfo{\"Built-in Screen\": uniqueId=\"local:0\", 1260 x 2800, rotation=ROTATION_90}\n";
    let disp = parse_display_state_for(
        "Physical size: 1260x2800",
        "Physical density: 480",
        vivo_display,
        None,
    );
    assert_eq!(disp.rotation, 1);
    assert_eq!(disp.width, Some(2800));
    assert_eq!(disp.height, Some(1260));
    assert_eq!(disp.orientation, "landscape");

    // Helper AX dump with IME occlusion + modal dialog
    let helper_json = serde_json::json!({
        "ok": true,
        "ime_bounds": {"x": 0, "y": 1700, "width": 1260, "height": 1100},
        "nodes": [
            {
                "index": 0,
                "depth": 1,
                "child_count": 0,
                "package": "com.vivo.browser",
                "class_name": "android.widget.EditText",
                "text": "Search",
                "content_desc": "",
                "resource_id": "com.vivo.browser:id/search_box",
                "hint": "Search URL",
                "bounds": {"x": 40, "y": 1800, "width": 1180, "height": 120},
                "clickable": true,
                "enabled": true,
                "visible": true,
                "window_layer": 1
            },
            {
                "index": 1,
                "depth": 1,
                "child_count": 0,
                "package": "com.vivo.browser",
                "class_name": "android.widget.Button",
                "text": "Go",
                "content_desc": "",
                "resource_id": "com.vivo.browser:id/go_btn",
                "hint": "",
                "bounds": {"x": 900, "y": 220, "width": 280, "height": 110},
                "clickable": true,
                "enabled": true,
                "visible": true,
                "window_layer": 2
            }
        ]
    });
    let parsed = parse_helper_ax_dump(&helper_json, false, false).unwrap();
    assert_eq!(parsed.nodes.len(), 2);
    assert!(!parsed.nodes[0].tappable); // occluded by IME bounds
    assert!(parsed.nodes[1].tappable);
}

#[test]
fn scrcpy_v5_direct_adb_and_gestures_cross_oem_matrix() {
    // scrcpy v5.0.1 shell cmd & 77B handshake & frame header & multi-touch pinch
    let opts = ScrcpyStreamOptions {
        display_id: Some(2),
        power_on: false,
        ..Default::default()
    };
    let cmd = build_scrcpy_server_shell_cmd(0x1a2b_3c4d, &opts);
    assert!(cmd.contains(&format!(
        "com.genymobile.scrcpy.Server {SCRCPY_SERVER_VERSION}"
    )));
    assert!(cmd.contains("display_id=2"));
    assert!(cmd.contains("power_on=false"));

    let mut hs = [0u8; 77];
    hs[0] = 0;
    hs[1..10].copy_from_slice(b"SM-S928B\0");
    hs[65..69].copy_from_slice(&SCRCPY_CODEC_ID_H264.to_be_bytes());
    hs[69..73].copy_from_slice(&1440u32.to_be_bytes());
    hs[73..77].copy_from_slice(&3120u32.to_be_bytes());
    let meta = parse_scrcpy_video_handshake(&hs).unwrap();
    assert_eq!(meta.device_name, "SM-S928B");
    assert_eq!(meta.width, 1440);
    assert_eq!(meta.height, 3120);

    let mut hdr = [0u8; 12];
    hdr[0..8].copy_from_slice(&((1u64 << 62) | (1u64 << 61) | 999u64).to_be_bytes());
    hdr[8..12].copy_from_slice(&128u32.to_be_bytes());
    assert!(matches!(
        parse_scrcpy_frame_header(&hdr),
        ScrcpyFrameHeader::Media {
            is_config: true,
            is_keyframe: true,
            pts_us: 999,
            size: 128
        }
    ));

    let mut pointers = PointersState::default();
    let action = pointers.pointer_down(1).unwrap();
    let touch = encode_inject_touch(action as u8, 1, 500, 900, 1440, 3120, 1.0, 0, 0);
    assert_eq!(touch.len(), 32);
    let pinch = encode_pinch_packets(
        &[(300, 900, 450, 900, 0.0), (200, 900, 550, 900, 1.0)],
        1440,
        3120,
    );
    assert_eq!(pinch.len(), 6);
    assert_eq!(encode_set_display_power(false), [10, 0]);

    // direct_adb framing + RSA + pairing across transport types
    assert_eq!(classify_transport("192.168.1.50:38491"), "wifi");
    assert_eq!(
        classify_transport("adb-R3CW1234-_adb-tls-connect._tcp"),
        "mdns_wifi"
    );
    assert_eq!(classify_transport("R3CW1234567"), "usb");

    let msg = AdbMessage::new(A_CNXN, A_VERSION, 1024 * 1024, b"host::\0".to_vec());
    let encoded = msg.encode();
    let hdr24: [u8; 24] = encoded[..24].try_into().unwrap();
    assert_eq!(AdbPacketHeader::decode(&hdr24).unwrap().command, A_CNXN);
    let open = AdbMessage::new(A_OPEN, 1, 0, b"shell,v2,raw:id\0".to_vec()).encode();
    let open24: [u8; 24] = open[..24].try_into().unwrap();
    assert_eq!(AdbPacketHeader::decode(&open24).unwrap().command, A_OPEN);

    let kp = AdbKeyPair::generate().unwrap();
    let pub_raw = encode_android_rsa_public_key(kp.public_key()).unwrap();
    assert_eq!(
        decode_android_rsa_public_key(&pub_raw).unwrap().exponent,
        65537
    );
    let peer = PeerInfo::from_adb_key(&kp, "oem@matrix").unwrap();
    let pair_hdr = PairingPacketHeader::new(PAIRING_TYPE_PEER_INFO, peer.encode().len() as u32);
    assert_eq!(
        PairingPacketHeader::decode(&pair_hdr.encode())
            .unwrap()
            .packet_type,
        PAIRING_TYPE_PEER_INFO
    );

    // gestures across foldable/standard aspect ratios + multilingual input planning
    let fold_geom = ScreenGeometry::new(1856, 2160, 420, 0);
    let (x1, y1, x2, y2) = directional_swipe_coords("up", fold_geom).unwrap();
    assert!(y1 > y2 && x1 == x2);
    assert_eq!(resolve_key_spec("ctrl+a").unwrap().canonical, "ctrl+a");
    let chunks = chunk_utf16_surrogate_safe("안녕하세요😀테스트", 4);
    assert!(!chunks.is_empty());
    let atoms = plan_input_atoms("Hi 안녕 café", InputAtomOptions::default());
    assert!(atoms.iter().any(|a| matches!(a, InputAtom::Unicode(_))));
}
