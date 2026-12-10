//! Pure-Rust USB HID descriptors, Android-to-HID key mapping, and report builders for UHID.
//!
//! Targets Linux/Android UHID virtual keyboard (USB HID Usage Page `0x07`, 8-byte boot
//! report) and virtual relative mouse (5-byte report: buttons, dx, dy, vertical wheel,
//! horizontal AC pan).

// Boot-keyboard modifier bitmask constants (byte 0 of the 8-byte keyboard report).
pub const HID_MOD_LEFT_CTRL: u8 = 0x01;
pub const HID_MOD_LEFT_SHIFT: u8 = 0x02;
pub const HID_MOD_LEFT_ALT: u8 = 0x04;
pub const HID_MOD_LEFT_GUI: u8 = 0x08;
pub const HID_MOD_RIGHT_CTRL: u8 = 0x10;
pub const HID_MOD_RIGHT_SHIFT: u8 = 0x20;
pub const HID_MOD_RIGHT_ALT: u8 = 0x40;
pub const HID_MOD_RIGHT_GUI: u8 = 0x80;

// Mouse button bitmask constants (byte 0 of the 5-byte mouse report).
pub const HID_MOUSE_BTN_LEFT: u8 = 0x01;
pub const HID_MOUSE_BTN_RIGHT: u8 = 0x02;
pub const HID_MOUSE_BTN_MIDDLE: u8 = 0x04;
pub const HID_MOUSE_BTN_BACK: u8 = 0x08;
pub const HID_MOUSE_BTN_FORWARD: u8 = 0x10;

/// HID Keyboard ErrorRollOver usage sent across all 6 key slots when >6 keys are pressed.
pub const HID_USAGE_ERROR_ROLLOVER: u8 = 0x01;

/// Standard 8-byte USB Boot HID keyboard report descriptor (47 bytes), aligned with
/// `AgentHelper.HID_KEYBOARD_REPORT_DESC`.
///
/// Input report layout (8 bytes): `[modifiers, reserved, key0, key1, key2, key3, key4, key5]`.
#[rustfmt::skip]
pub const KEYBOARD_REPORT_DESCRIPTOR: &[u8] = &[
    0x05, 0x01,       // Usage Page (Generic Desktop)
    0x09, 0x06,       // Usage (Keyboard)
    0xA1, 0x01,       // Collection (Application)
    // Modifier byte (8 bits: Left Ctrl .. Right GUI)
    0x05, 0x07,       //   Usage Page (Key Codes)
    0x19, 0xE0,       //   Usage Minimum (224)
    0x29, 0xE7,       //   Usage Maximum (231)
    0x15, 0x00,       //   Logical Minimum (0)
    0x25, 0x01,       //   Logical Maximum (1)
    0x75, 0x01,       //   Report Size (1)
    0x95, 0x08,       //   Report Count (8)
    0x81, 0x02,       //   Input (Data, Variable, Absolute) - Modifier byte
    // Reserved OEM byte
    0x95, 0x01,       //   Report Count (1)
    0x75, 0x08,       //   Report Size (8)
    0x81, 0x01,       //   Input (Constant) - Reserved byte
    // 6-key rollover array
    0x95, 0x06,       //   Report Count (6)
    0x75, 0x08,       //   Report Size (8)
    0x15, 0x00,       //   Logical Minimum (0)
    0x26, 0xFF, 0x00, //   Logical Maximum (255)
    0x05, 0x07,       //   Usage Page (Key Codes)
    0x19, 0x00,       //   Usage Minimum (0)
    0x2A, 0xFF, 0x00, //   Usage Maximum (255)
    0x81, 0x00,       //   Input (Data, Array) - 6 keycode bytes
    0xC0,             // End Collection
];

/// Standard 5-byte relative mouse + vertical wheel + horizontal AC pan report descriptor.
///
/// Input report layout (5 bytes): `[buttons, dx, dy, wheel, pan]`.
#[rustfmt::skip]
pub const MOUSE_REPORT_DESCRIPTOR: &[u8] = &[
    0x05, 0x01,       // Usage Page (Generic Desktop Ctrls)
    0x09, 0x02,       // Usage (Mouse)
    0xA1, 0x01,       // Collection (Application)
    0x09, 0x01,       //   Usage (Pointer)
    0xA1, 0x00,       //   Collection (Physical)
    // 5 mouse buttons + 3 constant padding bits = 1 byte
    0x05, 0x09,       //     Usage Page (Button)
    0x19, 0x01,       //     Usage Minimum (Button 1)
    0x29, 0x05,       //     Usage Maximum (Button 5)
    0x15, 0x00,       //     Logical Minimum (0)
    0x25, 0x01,       //     Logical Maximum (1)
    0x95, 0x05,       //     Report Count (5)
    0x75, 0x01,       //     Report Size (1)
    0x81, 0x02,       //     Input (Data,Var,Abs)
    0x95, 0x01,       //     Report Count (1)
    0x75, 0x03,       //     Report Size (3)
    0x81, 0x01,       //     Input (Const,Array,Abs)
    // Relative X, Y, vertical Wheel = 3 signed bytes
    0x05, 0x01,       //     Usage Page (Generic Desktop Ctrls)
    0x09, 0x30,       //     Usage (X)
    0x09, 0x31,       //     Usage (Y)
    0x09, 0x38,       //     Usage (Wheel)
    0x15, 0x81,       //     Logical Minimum (-127)
    0x25, 0x7F,       //     Logical Maximum (127)
    0x75, 0x08,       //     Report Size (8)
    0x95, 0x03,       //     Report Count (3)
    0x81, 0x06,       //     Input (Data,Var,Rel)
    // Horizontal pan (Consumer Page AC Pan 0x0238) = 1 signed byte
    0x05, 0x0C,       //     Usage Page (Consumer)
    0x0A, 0x38, 0x02, //     Usage (AC Pan)
    0x15, 0x81,       //     Logical Minimum (-127)
    0x25, 0x7F,       //     Logical Maximum (127)
    0x75, 0x08,       //     Report Size (8)
    0x95, 0x01,       //     Report Count (1)
    0x81, 0x06,       //     Input (Data,Var,Rel)
    0xC0,             //   End Collection (Physical)
    0xC0,             // End Collection (Application)
];

/// Map an Android `KeyEvent.KEYCODE_*` integer to a USB HID Usage Page `0x07` usage ID.
///
/// Covers A–Z, 0–9, Enter/Return, Escape, Backspace (`KEYCODE_DEL`), Forward Delete
/// (`KEYCODE_FORWARD_DEL`), Tab, Space, US ANSI punctuation, DPAD/arrow keys, F1–F12,
/// Home/End/PageUp/PageDown/Insert, lock keys, modifiers, and numpad digits/Enter.
pub fn android_key_to_hid_usage(keycode: i32) -> Option<u8> {
    match keycode {
        // KEYCODE_0 (7) .. KEYCODE_9 (16)
        7 => Some(0x27),
        8..=16 => Some(0x1E + (keycode - 8) as u8),
        // KEYCODE_DPAD_UP / DOWN / LEFT / RIGHT / CENTER
        19 => Some(0x52), // Up Arrow
        20 => Some(0x51), // Down Arrow
        21 => Some(0x50), // Left Arrow
        22 => Some(0x4F), // Right Arrow
        23 => Some(0x28), // DPAD_CENTER -> Return/Enter
        // KEYCODE_A (29) .. KEYCODE_Z (54)
        29..=54 => Some(0x04 + (keycode - 29) as u8),
        55 => Some(0x36),  // KEYCODE_COMMA
        56 => Some(0x37),  // KEYCODE_PERIOD
        57 => Some(0xE2),  // KEYCODE_ALT_LEFT
        58 => Some(0xE6),  // KEYCODE_ALT_RIGHT
        59 => Some(0xE1),  // KEYCODE_SHIFT_LEFT
        60 => Some(0xE5),  // KEYCODE_SHIFT_RIGHT
        61 => Some(0x2B),  // KEYCODE_TAB
        62 => Some(0x2C),  // KEYCODE_SPACE
        66 => Some(0x28),  // KEYCODE_ENTER
        67 => Some(0x2A),  // KEYCODE_DEL (Backspace)
        68 => Some(0x35),  // KEYCODE_GRAVE
        69 => Some(0x2D),  // KEYCODE_MINUS
        70 => Some(0x2E),  // KEYCODE_EQUALS
        71 => Some(0x2F),  // KEYCODE_LEFT_BRACKET
        72 => Some(0x30),  // KEYCODE_RIGHT_BRACKET
        73 => Some(0x31),  // KEYCODE_BACKSLASH
        74 => Some(0x33),  // KEYCODE_SEMICOLON
        75 => Some(0x34),  // KEYCODE_APOSTROPHE
        76 => Some(0x38),  // KEYCODE_SLASH
        92 => Some(0x4B),  // KEYCODE_PAGE_UP
        93 => Some(0x4E),  // KEYCODE_PAGE_DOWN
        111 => Some(0x29), // KEYCODE_ESCAPE
        112 => Some(0x4C), // KEYCODE_FORWARD_DEL
        113 => Some(0xE0), // KEYCODE_CTRL_LEFT
        114 => Some(0xE4), // KEYCODE_CTRL_RIGHT
        115 => Some(0x39), // KEYCODE_CAPS_LOCK
        116 => Some(0x47), // KEYCODE_SCROLL_LOCK
        117 => Some(0xE3), // KEYCODE_META_LEFT
        118 => Some(0xE7), // KEYCODE_META_RIGHT
        120 => Some(0x46), // KEYCODE_SYSRQ (PrintScreen)
        121 => Some(0x48), // KEYCODE_BREAK (Pause)
        122 => Some(0x4A), // KEYCODE_MOVE_HOME
        123 => Some(0x4D), // KEYCODE_MOVE_END
        124 => Some(0x49), // KEYCODE_INSERT
        // KEYCODE_F1 (131) .. KEYCODE_F12 (142)
        131..=142 => Some(0x3A + (keycode - 131) as u8),
        143 => Some(0x53),                               // KEYCODE_NUM_LOCK
        144 => Some(0x62),                               // KEYCODE_NUMPAD_0
        145..=153 => Some(0x59 + (keycode - 145) as u8), // KEYCODE_NUMPAD_1..9
        160 => Some(0x58),                               // KEYCODE_NUMPAD_ENTER
        _ => None,
    }
}

/// Map an ASCII character on a US QWERTY layout into `(modifier_mask, hid_usage)`.
///
/// Covers all printable ASCII characters (`0x20..=0x7E`, including shifted symbols and
/// uppercase letters) plus `'\n'`, `'\r'`, and `'\t'`.
pub fn ascii_to_hid_chord(ch: char) -> Option<(u8, u8)> {
    let chord = match ch {
        'a'..='z' => (0, 0x04 + (ch as u8 - b'a')),
        'A'..='Z' => (HID_MOD_LEFT_SHIFT, 0x04 + (ch as u8 - b'A')),
        '1'..='9' => (0, 0x1E + (ch as u8 - b'1')),
        '0' => (0, 0x27),
        '!' => (HID_MOD_LEFT_SHIFT, 0x1E),
        '@' => (HID_MOD_LEFT_SHIFT, 0x1F),
        '#' => (HID_MOD_LEFT_SHIFT, 0x20),
        '$' => (HID_MOD_LEFT_SHIFT, 0x21),
        '%' => (HID_MOD_LEFT_SHIFT, 0x22),
        '^' => (HID_MOD_LEFT_SHIFT, 0x23),
        '&' => (HID_MOD_LEFT_SHIFT, 0x24),
        '*' => (HID_MOD_LEFT_SHIFT, 0x25),
        '(' => (HID_MOD_LEFT_SHIFT, 0x26),
        ')' => (HID_MOD_LEFT_SHIFT, 0x27),
        '\n' | '\r' => (0, 0x28),
        '\t' => (0, 0x2B),
        ' ' => (0, 0x2C),
        '-' => (0, 0x2D),
        '_' => (HID_MOD_LEFT_SHIFT, 0x2D),
        '=' => (0, 0x2E),
        '+' => (HID_MOD_LEFT_SHIFT, 0x2E),
        '[' => (0, 0x2F),
        '{' => (HID_MOD_LEFT_SHIFT, 0x2F),
        ']' => (0, 0x30),
        '}' => (HID_MOD_LEFT_SHIFT, 0x30),
        '\\' => (0, 0x31),
        '|' => (HID_MOD_LEFT_SHIFT, 0x31),
        ';' => (0, 0x33),
        ':' => (HID_MOD_LEFT_SHIFT, 0x33),
        '\'' => (0, 0x34),
        '"' => (HID_MOD_LEFT_SHIFT, 0x34),
        '`' => (0, 0x35),
        '~' => (HID_MOD_LEFT_SHIFT, 0x35),
        ',' => (0, 0x36),
        '<' => (HID_MOD_LEFT_SHIFT, 0x36),
        '.' => (0, 0x37),
        '>' => (HID_MOD_LEFT_SHIFT, 0x37),
        '/' => (0, 0x38),
        '?' => (HID_MOD_LEFT_SHIFT, 0x38),
        _ => return None,
    };
    Some(chord)
}

/// Build an 8-byte USB HID Boot Keyboard input report.
///
/// Up to 6 active key usages are placed in bytes `2..8` (zero-padded). When `keys.len() > 6`,
/// all 6 key slots are filled with `0x01` (HID ErrorRollOver).
pub fn build_keyboard_report(modifiers: u8, keys: &[u8]) -> [u8; 8] {
    let mut report = [0u8; 8];
    report[0] = modifiers;
    if keys.len() > 6 {
        report[2..].fill(HID_USAGE_ERROR_ROLLOVER);
    } else {
        report[2..2 + keys.len()].copy_from_slice(keys);
    }
    report
}

/// Build a 5-byte relative mouse input report: `[buttons, dx, dy, wheel, pan]`.
pub fn build_mouse_report(buttons: u8, dx: i8, dy: i8, wheel: i8, pan: i8) -> [u8; 5] {
    [buttons, dx as u8, dy as u8, wheel as u8, pan as u8]
}

/// Format a HID report slice as lowercase hex (for `uhid_input` wire payloads).
pub fn report_to_hex(report: &[u8]) -> String {
    let mut out = String::with_capacity(report.len() * 2);
    for b in report {
        use std::fmt::Write as _;
        let _ = write!(out, "{b:02x}");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Walk a HID report descriptor, verifying item framing, balanced Collections, and
    /// counting total Input report bits.
    fn inspect_hid_descriptor(desc: &[u8]) -> (usize, usize) {
        let mut i = 0usize;
        let mut depth = 0isize;
        let mut report_size = 0usize;
        let mut report_count = 0usize;
        let mut input_bits = 0usize;
        let mut output_bits = 0usize;
        while i < desc.len() {
            let prefix = desc[i];
            i += 1;
            let len_code = prefix & 0x03;
            let data_len = match len_code {
                3 => 4,
                n => usize::from(n),
            };
            assert!(i + data_len <= desc.len(), "truncated HID item at {i}");
            let data = &desc[i..i + data_len];
            i += data_len;
            let val = data
                .iter()
                .enumerate()
                .fold(0usize, |acc, (idx, b)| acc | (usize::from(*b) << (8 * idx)));
            let tag = prefix & 0xFC;
            match tag {
                0xA0 => depth += 1, // Collection
                0xC0 => {
                    depth -= 1; // End Collection
                    assert!(depth >= 0, "unbalanced End Collection");
                }
                0x74 => report_size = val,  // Report Size
                0x94 => report_count = val, // Report Count
                0x80 => input_bits += report_size * report_count, // Input
                0x90 => output_bits += report_size * report_count, // Output
                _ => {}
            }
        }
        assert_eq!(depth, 0, "unclosed HID Collection");
        (input_bits, output_bits)
    }

    #[test]
    fn descriptors_match_report_byte_layouts() {
        assert_eq!(KEYBOARD_REPORT_DESCRIPTOR.len(), 47);
        let (kbd_in, kbd_out) = inspect_hid_descriptor(KEYBOARD_REPORT_DESCRIPTOR);
        assert_eq!(kbd_in, 8 * 8);
        assert_eq!(kbd_out, 0);

        assert_eq!(MOUSE_REPORT_DESCRIPTOR.len(), 67);
        let (mouse_in, mouse_out) = inspect_hid_descriptor(MOUSE_REPORT_DESCRIPTOR);
        assert_eq!(mouse_in, 5 * 8);
        assert_eq!(mouse_out, 0);
    }

    #[test]
    fn android_keys_map_to_expected_hid_usages() {
        // Letters A..Z
        assert_eq!(android_key_to_hid_usage(29), Some(0x04));
        assert_eq!(android_key_to_hid_usage(54), Some(0x1D));
        // Digits 0..9 (Android puts 0 at 7 and 1..9 at 8..16; HID puts 1..9 at 0x1E..0x26 and 0 at 0x27)
        assert_eq!(android_key_to_hid_usage(7), Some(0x27));
        assert_eq!(android_key_to_hid_usage(8), Some(0x1E));
        assert_eq!(android_key_to_hid_usage(16), Some(0x26));
        // Editing / nav / arrows / DPAD
        assert_eq!(android_key_to_hid_usage(66), Some(0x28)); // ENTER
        assert_eq!(android_key_to_hid_usage(111), Some(0x29)); // ESCAPE
        assert_eq!(android_key_to_hid_usage(67), Some(0x2A)); // DEL (Backspace)
        assert_eq!(android_key_to_hid_usage(61), Some(0x2B)); // TAB
        assert_eq!(android_key_to_hid_usage(62), Some(0x2C)); // SPACE
        assert_eq!(android_key_to_hid_usage(112), Some(0x4C)); // FORWARD_DEL
        assert_eq!(android_key_to_hid_usage(19), Some(0x52)); // DPAD_UP
        assert_eq!(android_key_to_hid_usage(20), Some(0x51)); // DPAD_DOWN
        assert_eq!(android_key_to_hid_usage(21), Some(0x50)); // DPAD_LEFT
        assert_eq!(android_key_to_hid_usage(22), Some(0x4F)); // DPAD_RIGHT
        assert_eq!(android_key_to_hid_usage(122), Some(0x4A)); // MOVE_HOME
        assert_eq!(android_key_to_hid_usage(123), Some(0x4D)); // MOVE_END
        assert_eq!(android_key_to_hid_usage(92), Some(0x4B)); // PAGE_UP
        assert_eq!(android_key_to_hid_usage(93), Some(0x4E)); // PAGE_DOWN
        // F1..F12
        assert_eq!(android_key_to_hid_usage(131), Some(0x3A));
        assert_eq!(android_key_to_hid_usage(142), Some(0x45));
        // Punctuation
        assert_eq!(android_key_to_hid_usage(55), Some(0x36)); // ','
        assert_eq!(android_key_to_hid_usage(76), Some(0x38)); // '/'
        // Unknown / Android-only non-HID key
        assert_eq!(android_key_to_hid_usage(0), None);
        assert_eq!(android_key_to_hid_usage(9999), None);
    }

    #[test]
    fn ascii_to_hid_covers_all_printable_us_ascii() {
        for byte in 0x20u8..=0x7E {
            let ch = byte as char;
            assert!(
                ascii_to_hid_chord(ch).is_some(),
                "missing HID chord for ASCII {byte:#04x} ({ch:?})"
            );
        }
        assert_eq!(ascii_to_hid_chord('a'), Some((0, 0x04)));
        assert_eq!(ascii_to_hid_chord('A'), Some((HID_MOD_LEFT_SHIFT, 0x04)));
        assert_eq!(ascii_to_hid_chord('0'), Some((0, 0x27)));
        assert_eq!(ascii_to_hid_chord(')'), Some((HID_MOD_LEFT_SHIFT, 0x27)));
        assert_eq!(ascii_to_hid_chord('!'), Some((HID_MOD_LEFT_SHIFT, 0x1E)));
        assert_eq!(ascii_to_hid_chord('?'), Some((HID_MOD_LEFT_SHIFT, 0x38)));
        assert_eq!(ascii_to_hid_chord('\n'), Some((0, 0x28)));
        assert_eq!(ascii_to_hid_chord('\t'), Some((0, 0x2B)));
        assert_eq!(ascii_to_hid_chord('한'), None);
        assert_eq!(ascii_to_hid_chord('\x00'), None);
    }

    #[test]
    fn keyboard_report_packs_up_to_six_keys_and_signals_rollover() {
        let empty = build_keyboard_report(0, &[]);
        assert_eq!(empty, [0, 0, 0, 0, 0, 0, 0, 0]);

        let chord = build_keyboard_report(HID_MOD_LEFT_CTRL | HID_MOD_LEFT_SHIFT, &[0x04, 0x05]);
        assert_eq!(chord, [0x03, 0, 0x04, 0x05, 0, 0, 0, 0]);

        let six = build_keyboard_report(HID_MOD_LEFT_ALT, &[4, 5, 6, 7, 8, 9]);
        assert_eq!(six, [HID_MOD_LEFT_ALT, 0, 4, 5, 6, 7, 8, 9]);

        let rollover = build_keyboard_report(HID_MOD_LEFT_GUI, &[4, 5, 6, 7, 8, 9, 10]);
        assert_eq!(rollover, [HID_MOD_LEFT_GUI, 0, 1, 1, 1, 1, 1, 1]);
    }

    #[test]
    fn mouse_report_packs_five_bytes_signed() {
        let r = build_mouse_report(HID_MOUSE_BTN_LEFT | HID_MOUSE_BTN_RIGHT, -12, 34, -1, 5);
        assert_eq!(r, [0x03, (-12i8) as u8, 34, (-1i8) as u8, 5]);
        assert_eq!(report_to_hex(&r), "03f422ff05");
    }
}
