//! Privacy-preserving AX wireframe renderer.
//!
//! When a screenshot capture is blocked (`FLAG_SECURE`, sensitive app, ...) the accessibility tree
//! can still be drawn as an outline-only wireframe so a vision model sees the layout. This module
//! contains a tiny pure-Rust 5x7 bitmap font and a rectangle renderer.
//!
//! **Privacy:** elements that look sensitive (see [`is_sensitive_wireframe_element`]) are drawn in a
//! warning colour and their text is replaced by `[PRIVATE]`; their label is never rendered, so the
//! output bytes do not depend on it.

use std::io::Cursor;

use image::{DynamicImage, ImageFormat, Rgb, RgbImage};

use crate::error::{VisionError, VisionResult};
use crate::ocr::UiElement;

/// Banner used when the caller passes an empty banner string.
pub const DEFAULT_WIREFRAME_BANNER: &str = "AX WIREFRAME - CAPTURE BLOCKED";
/// Text drawn instead of the content of sensitive elements.
pub const PRIVATE_PLACEHOLDER: &str = "[PRIVATE]";

/// Glyph cell geometry: 5 columns x 7 rows, 1 column of spacing.
pub const GLYPH_WIDTH: u32 = 5;
pub const GLYPH_HEIGHT: u32 = 7;
const GLYPH_ADVANCE: u32 = GLYPH_WIDTH + 1;

/// Upper bound on canvas pixels (guards against absurd allocations).
const MAX_CANVAS_PIXELS: u64 = 64 * 1024 * 1024;

const BG: Rgb<u8> = Rgb([14, 16, 22]);
const BANNER_BG: Rgb<u8> = Rgb([58, 92, 255]);
const BANNER_FG: Rgb<u8> = Rgb([255, 255, 255]);
const OUTLINE: Rgb<u8> = Rgb([110, 190, 150]);
const TEXT: Rgb<u8> = Rgb([215, 225, 235]);
const WARN_OUTLINE: Rgb<u8> = Rgb([255, 90, 40]);
const WARN_FILL: Rgb<u8> = Rgb([56, 22, 12]);
const WARN_TEXT: Rgb<u8> = Rgb([255, 170, 120]);

/// 5x7 glyph rows (top to bottom), bit 4 = leftmost column.
type Glyph = [u8; 7];

/// Hollow box used for unknown (ASCII control) characters.
pub const UNKNOWN_GLYPH: Glyph = [
    0b11111, 0b10001, 0b10001, 0b10001, 0b10001, 0b10001, 0b11111,
];

/// Look up the 5x7 glyph for `c`.
///
/// Lowercase ASCII maps to uppercase. Printable ASCII always has a glyph; other ASCII (control
/// characters) yields [`UNKNOWN_GLYPH`]; non-ASCII (Hangul, emoji, ...) is rendered as `?`.
pub fn glyph(c: char) -> Glyph {
    if !c.is_ascii() {
        return glyph('?');
    }
    match c.to_ascii_uppercase() {
        ' ' => [0; 7],
        'A' => [
            0b01110, 0b10001, 0b10001, 0b11111, 0b10001, 0b10001, 0b10001,
        ],
        'B' => [
            0b11110, 0b10001, 0b10001, 0b11110, 0b10001, 0b10001, 0b11110,
        ],
        'C' => [
            0b01110, 0b10001, 0b10000, 0b10000, 0b10000, 0b10001, 0b01110,
        ],
        'D' => [
            0b11110, 0b10001, 0b10001, 0b10001, 0b10001, 0b10001, 0b11110,
        ],
        'E' => [
            0b11111, 0b10000, 0b10000, 0b11110, 0b10000, 0b10000, 0b11111,
        ],
        'F' => [
            0b11111, 0b10000, 0b10000, 0b11110, 0b10000, 0b10000, 0b10000,
        ],
        'G' => [
            0b01110, 0b10001, 0b10000, 0b10111, 0b10001, 0b10001, 0b01111,
        ],
        'H' => [
            0b10001, 0b10001, 0b10001, 0b11111, 0b10001, 0b10001, 0b10001,
        ],
        'I' => [
            0b01110, 0b00100, 0b00100, 0b00100, 0b00100, 0b00100, 0b01110,
        ],
        'J' => [
            0b00111, 0b00010, 0b00010, 0b00010, 0b00010, 0b10010, 0b01100,
        ],
        'K' => [
            0b10001, 0b10010, 0b10100, 0b11000, 0b10100, 0b10010, 0b10001,
        ],
        'L' => [
            0b10000, 0b10000, 0b10000, 0b10000, 0b10000, 0b10000, 0b11111,
        ],
        'M' => [
            0b10001, 0b11011, 0b10101, 0b10101, 0b10001, 0b10001, 0b10001,
        ],
        'N' => [
            0b10001, 0b11001, 0b10101, 0b10011, 0b10001, 0b10001, 0b10001,
        ],
        'O' => [
            0b01110, 0b10001, 0b10001, 0b10001, 0b10001, 0b10001, 0b01110,
        ],
        'P' => [
            0b11110, 0b10001, 0b10001, 0b11110, 0b10000, 0b10000, 0b10000,
        ],
        'Q' => [
            0b01110, 0b10001, 0b10001, 0b10001, 0b10101, 0b10010, 0b01101,
        ],
        'R' => [
            0b11110, 0b10001, 0b10001, 0b11110, 0b10100, 0b10010, 0b10001,
        ],
        'S' => [
            0b01111, 0b10000, 0b10000, 0b01110, 0b00001, 0b00001, 0b11110,
        ],
        'T' => [
            0b11111, 0b00100, 0b00100, 0b00100, 0b00100, 0b00100, 0b00100,
        ],
        'U' => [
            0b10001, 0b10001, 0b10001, 0b10001, 0b10001, 0b10001, 0b01110,
        ],
        'V' => [
            0b10001, 0b10001, 0b10001, 0b10001, 0b10001, 0b01010, 0b00100,
        ],
        'W' => [
            0b10001, 0b10001, 0b10001, 0b10101, 0b10101, 0b11011, 0b10001,
        ],
        'X' => [
            0b10001, 0b10001, 0b01010, 0b00100, 0b01010, 0b10001, 0b10001,
        ],
        'Y' => [
            0b10001, 0b10001, 0b01010, 0b00100, 0b00100, 0b00100, 0b00100,
        ],
        'Z' => [
            0b11111, 0b00001, 0b00010, 0b00100, 0b01000, 0b10000, 0b11111,
        ],
        '0' => [
            0b01110, 0b10001, 0b10011, 0b10101, 0b11001, 0b10001, 0b01110,
        ],
        '1' => [
            0b00100, 0b01100, 0b00100, 0b00100, 0b00100, 0b00100, 0b01110,
        ],
        '2' => [
            0b01110, 0b10001, 0b00001, 0b00010, 0b00100, 0b01000, 0b11111,
        ],
        '3' => [
            0b11110, 0b00001, 0b00001, 0b01110, 0b00001, 0b00001, 0b11110,
        ],
        '4' => [
            0b00010, 0b00110, 0b01010, 0b10010, 0b11111, 0b00010, 0b00010,
        ],
        '5' => [
            0b11111, 0b10000, 0b11110, 0b00001, 0b00001, 0b10001, 0b01110,
        ],
        '6' => [
            0b00110, 0b01000, 0b10000, 0b11110, 0b10001, 0b10001, 0b01110,
        ],
        '7' => [
            0b11111, 0b00001, 0b00010, 0b00100, 0b01000, 0b01000, 0b01000,
        ],
        '8' => [
            0b01110, 0b10001, 0b10001, 0b01110, 0b10001, 0b10001, 0b01110,
        ],
        '9' => [
            0b01110, 0b10001, 0b10001, 0b01111, 0b00001, 0b00010, 0b01100,
        ],
        '.' => [
            0b00000, 0b00000, 0b00000, 0b00000, 0b00000, 0b01100, 0b01100,
        ],
        ',' => [
            0b00000, 0b00000, 0b00000, 0b00000, 0b01100, 0b00100, 0b01000,
        ],
        ':' => [
            0b00000, 0b01100, 0b01100, 0b00000, 0b01100, 0b01100, 0b00000,
        ],
        ';' => [
            0b00000, 0b01100, 0b01100, 0b00000, 0b01100, 0b00100, 0b01000,
        ],
        '!' => [
            0b00100, 0b00100, 0b00100, 0b00100, 0b00100, 0b00000, 0b00100,
        ],
        '?' => [
            0b01110, 0b10001, 0b00001, 0b00010, 0b00100, 0b00000, 0b00100,
        ],
        '-' => [
            0b00000, 0b00000, 0b00000, 0b11111, 0b00000, 0b00000, 0b00000,
        ],
        '_' => [
            0b00000, 0b00000, 0b00000, 0b00000, 0b00000, 0b00000, 0b11111,
        ],
        '+' => [
            0b00000, 0b00100, 0b00100, 0b11111, 0b00100, 0b00100, 0b00000,
        ],
        '=' => [
            0b00000, 0b00000, 0b11111, 0b00000, 0b11111, 0b00000, 0b00000,
        ],
        '*' => [
            0b00000, 0b10101, 0b01110, 0b11111, 0b01110, 0b10101, 0b00000,
        ],
        '/' => [
            0b00001, 0b00010, 0b00010, 0b00100, 0b01000, 0b01000, 0b10000,
        ],
        '\\' => [
            0b10000, 0b01000, 0b01000, 0b00100, 0b00010, 0b00010, 0b00001,
        ],
        '|' => [
            0b00100, 0b00100, 0b00100, 0b00100, 0b00100, 0b00100, 0b00100,
        ],
        '(' => [
            0b00010, 0b00100, 0b01000, 0b01000, 0b01000, 0b00100, 0b00010,
        ],
        ')' => [
            0b01000, 0b00100, 0b00010, 0b00010, 0b00010, 0b00100, 0b01000,
        ],
        '[' => [
            0b01110, 0b01000, 0b01000, 0b01000, 0b01000, 0b01000, 0b01110,
        ],
        ']' => [
            0b01110, 0b00010, 0b00010, 0b00010, 0b00010, 0b00010, 0b01110,
        ],
        '{' => [
            0b00110, 0b00100, 0b00100, 0b01000, 0b00100, 0b00100, 0b00110,
        ],
        '}' => [
            0b01100, 0b00100, 0b00100, 0b00010, 0b00100, 0b00100, 0b01100,
        ],
        '<' => [
            0b00010, 0b00100, 0b01000, 0b10000, 0b01000, 0b00100, 0b00010,
        ],
        '>' => [
            0b01000, 0b00100, 0b00010, 0b00001, 0b00010, 0b00100, 0b01000,
        ],
        '@' => [
            0b01110, 0b10001, 0b10111, 0b10101, 0b10110, 0b10000, 0b01110,
        ],
        '#' => [
            0b01010, 0b01010, 0b11111, 0b01010, 0b11111, 0b01010, 0b01010,
        ],
        '%' => [
            0b11001, 0b11010, 0b00010, 0b00100, 0b01000, 0b01011, 0b10011,
        ],
        '&' => [
            0b01100, 0b10010, 0b10100, 0b01000, 0b10101, 0b10010, 0b01101,
        ],
        '$' => [
            0b00100, 0b01111, 0b10100, 0b01110, 0b00101, 0b11110, 0b00100,
        ],
        '\'' => [
            0b00100, 0b00100, 0b01000, 0b00000, 0b00000, 0b00000, 0b00000,
        ],
        '"' => [
            0b01010, 0b01010, 0b01010, 0b00000, 0b00000, 0b00000, 0b00000,
        ],
        '`' => [
            0b01000, 0b00100, 0b00010, 0b00000, 0b00000, 0b00000, 0b00000,
        ],
        '^' => [
            0b00100, 0b01010, 0b10001, 0b00000, 0b00000, 0b00000, 0b00000,
        ],
        '~' => [
            0b00000, 0b00000, 0b01000, 0b10101, 0b00010, 0b00000, 0b00000,
        ],
        _ => UNKNOWN_GLYPH,
    }
}

/// Pixel width of `n_chars` characters at integer `scale`.
fn text_width(n_chars: usize, scale: u32) -> u32 {
    if n_chars == 0 {
        return 0;
    }
    let n = u32::try_from(n_chars).unwrap_or(u32::MAX);
    n.saturating_mul(GLYPH_ADVANCE)
        .saturating_sub(1)
        .saturating_mul(scale)
}

fn put(img: &mut RgbImage, x: i64, y: i64, c: Rgb<u8>) {
    if x >= 0 && y >= 0 && x < i64::from(img.width()) && y < i64::from(img.height()) {
        img.put_pixel(x as u32, y as u32, c);
    }
}

fn fill_rect(img: &mut RgbImage, x: i64, y: i64, w: i64, h: i64, c: Rgb<u8>) {
    for yy in y..y + h {
        for xx in x..x + w {
            put(img, xx, yy, c);
        }
    }
}

fn outline_rect(img: &mut RgbImage, x: i64, y: i64, w: i64, h: i64, thick: i64, c: Rgb<u8>) {
    let t = thick.min(w / 2).min(h / 2).max(1);
    fill_rect(img, x, y, w, t, c);
    fill_rect(img, x, y + h - t, w, t, c);
    fill_rect(img, x, y, t, h, c);
    fill_rect(img, x + w - t, y, t, h, c);
}

fn draw_text(img: &mut RgbImage, x: i64, y: i64, text: &str, scale: u32, c: Rgb<u8>) {
    let s = i64::from(scale);
    let mut cx = x;
    for ch in text.chars() {
        let g = glyph(ch);
        for (row, bits) in g.iter().enumerate() {
            for col in 0..GLYPH_WIDTH {
                if bits & (1 << (GLYPH_WIDTH - 1 - col)) != 0 {
                    fill_rect(img, cx + i64::from(col) * s, y + row as i64 * s, s, s, c);
                }
            }
        }
        cx += i64::from(GLYPH_ADVANCE) * s;
    }
}

/// Collapse whitespace/control characters and cap the length so pathological labels stay cheap.
fn normalize_text(s: &str) -> String {
    let mut out = String::new();
    let mut pending_space = false;
    for ch in s.chars().take(256) {
        if ch.is_whitespace() || ch.is_control() {
            pending_space = !out.is_empty();
        } else {
            if pending_space {
                out.push(' ');
                pending_space = false;
            }
            out.push(ch);
        }
    }
    out
}

/// Split into lowercase alphanumeric words, also breaking camelCase boundaries
/// (`otpField` -> `otp`, `field`).
fn words(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut prev_lower = false;
    for ch in s.chars() {
        if !ch.is_alphanumeric() {
            if !cur.is_empty() {
                out.push(std::mem::take(&mut cur));
            }
            prev_lower = false;
            continue;
        }
        if ch.is_uppercase() && prev_lower && !cur.is_empty() {
            out.push(std::mem::take(&mut cur));
        }
        prev_lower = ch.is_lowercase();
        cur.extend(ch.to_lowercase());
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

fn field_is_sensitive(s: &str) -> bool {
    if s.is_empty() {
        return false;
    }
    let lower = s.to_lowercase();
    const SUBSTRINGS: &[&str] = &[
        "[redacted",
        "[private]",
        "redacted",
        "secure",
        "비밀번호",
        "비번",
        "인증번호",
        "암호",
    ];
    SUBSTRINGS.iter().any(|needle| lower.contains(needle)) || names_credential(s)
}

fn names_credential(s: &str) -> bool {
    let lower = s.to_lowercase();
    ["password", "passwd", "passcode", "pwd"]
        .iter()
        .any(|needle| lower.contains(needle))
        || words(s).iter().any(|w| matches!(w.as_str(), "pin" | "otp"))
}

/// `true` when the element's label, role or resource id suggests credential or otherwise private
/// content (`[REDACTED`, `password`, `pwd`, `passcode`, `pin`/`otp` words, `secure`, ...), or its
/// package names a credential app. Case-insensitive; `pin`/`otp` match only as whole words
/// (camelCase and `_`/`-`/`.`/`/` separated).
///
/// `secure` does not count in a package: a match hides every label of the app, and ordinary apps
/// carry the word too (Signal is `org.thoughtcrime.securesms`).
pub fn is_sensitive_wireframe_element(el: &UiElement) -> bool {
    field_is_sensitive(&el.label)
        || field_is_sensitive(&el.role)
        || el.resource_id.as_deref().is_some_and(field_is_sensitive)
        || el.package.as_deref().is_some_and(names_credential)
}

/// Pick the text and integer scale (3..=1) that fits an `inner_w x inner_h` box.
///
/// Candidates are tried in order; at scale 1 a long first candidate is truncated with `..`.
fn fit_text(candidates: &[String], inner_w: u32, inner_h: u32) -> Option<(String, u32)> {
    for cand in candidates {
        if cand.is_empty() {
            continue;
        }
        for scale in (1..=3u32).rev() {
            if GLYPH_HEIGHT * scale <= inner_h && text_width(cand.chars().count(), scale) <= inner_w
            {
                return Some((cand.clone(), scale));
            }
        }
    }
    if inner_h >= GLYPH_HEIGHT {
        let max_chars = ((inner_w + 1) / GLYPH_ADVANCE) as usize;
        let first = candidates.first()?;
        if max_chars >= 5 && first.chars().count() > max_chars {
            let mut t: String = first.chars().take(max_chars - 2).collect();
            t.push_str("..");
            return Some((t, 1));
        }
    }
    None
}

fn element_ref_text(el: &UiElement) -> Option<String> {
    let r = el.element_ref.trim();
    let valid = r.len() <= 10
        && r.starts_with('@')
        && r.len() > 1
        && r[1..].chars().all(|c| c.is_ascii_alphanumeric());
    valid.then(|| r.to_string())
}

fn encode_png(img: RgbImage) -> VisionResult<Vec<u8>> {
    let mut out = Vec::new();
    DynamicImage::ImageRgb8(img).write_to(&mut Cursor::new(&mut out), ImageFormat::Png)?;
    Ok(out)
}

/// Render the AX tree as an outline-only wireframe PNG of exactly `width x height`.
///
/// * Dark background; a banner bar across the top (drawn last so it is never obscured) showing
///   `banner` (or [`DEFAULT_WIREFRAME_BANNER`] when `banner` is blank).
/// * One outlined rectangle per element (bounds clamped to the canvas; empty/off-screen skipped),
///   larger elements first so small ones stay visible, with `@eN [label]` drawn inside when it
///   fits (text scaled 3x..1x, lowercase rendered as uppercase, non-ASCII as `?`).
/// * Sensitive elements ([`is_sensitive_wireframe_element`]) get a warning colour/fill and the text
///   `@eN [PRIVATE]`; their label is never drawn.
///
/// # Errors
/// [`VisionError::InvalidArgs`] for a zero or absurdly large canvas.
pub fn render_ax_wireframe_png(
    elements: &[UiElement],
    width: u32,
    height: u32,
    banner: &str,
) -> VisionResult<Vec<u8>> {
    if width == 0 || height == 0 {
        return Err(VisionError::InvalidArgs(
            "wireframe canvas must be non-empty".into(),
        ));
    }
    if u64::from(width) * u64::from(height) > MAX_CANVAS_PIXELS {
        return Err(VisionError::InvalidArgs(format!(
            "wireframe canvas {width}x{height} too large"
        )));
    }
    let mut img = RgbImage::from_pixel(width, height, BG);
    let (cw, ch) = (i64::from(width), i64::from(height));

    // Clamp, filter, then sort by area (descending, stable) so nested children draw on top.
    let mut visible: Vec<(&UiElement, i64, i64, i64, i64)> = elements
        .iter()
        .filter_map(|el| {
            let b = el.bounds;
            let x0 = i64::from(b.x).max(0);
            let y0 = i64::from(b.y).max(0);
            let x1 = (i64::from(b.x) + i64::from(b.width)).min(cw);
            let y1 = (i64::from(b.y) + i64::from(b.height)).min(ch);
            (b.width > 0 && b.height > 0 && x1 > x0 && y1 > y0).then_some((
                el,
                x0,
                y0,
                x1 - x0,
                y1 - y0,
            ))
        })
        .collect();
    visible.sort_by_key(|&(_, _, _, w, h)| std::cmp::Reverse(w * h));

    for (el, x, y, w, h) in visible {
        let sensitive = is_sensitive_wireframe_element(el);
        let (outline, text_color) = if sensitive {
            fill_rect(&mut img, x, y, w, h, WARN_FILL);
            (WARN_OUTLINE, WARN_TEXT)
        } else {
            (OUTLINE, TEXT)
        };
        outline_rect(&mut img, x, y, w, h, if sensitive { 2 } else { 1 }, outline);

        let margin = if sensitive { 4 } else { 3 };
        let (iw, ih) = ((w - 2 * margin).max(0), (h - 2 * margin).max(0));
        if iw <= 0 || ih <= 0 {
            continue;
        }
        let ref_text = element_ref_text(el);
        let mut candidates: Vec<String> = Vec::new();
        if sensitive {
            if let Some(r) = &ref_text {
                candidates.push(format!("{r} {PRIVATE_PLACEHOLDER}"));
            }
            candidates.push(PRIVATE_PLACEHOLDER.to_string());
        } else {
            let label = normalize_text(&el.label);
            match (&ref_text, label.is_empty()) {
                (Some(r), false) => {
                    candidates.push(format!("{r} {label}"));
                    candidates.push(r.clone());
                }
                (Some(r), true) => candidates.push(r.clone()),
                (None, false) => candidates.push(label),
                (None, true) => {}
            }
        }
        if let Some((text, scale)) = fit_text(&candidates, iw as u32, ih as u32) {
            draw_text(&mut img, x + margin, y + margin, &text, scale, text_color);
        }
    }

    // Banner bar on top.
    let banner_text = normalize_text(if banner.trim().is_empty() {
        DEFAULT_WIREFRAME_BANNER
    } else {
        banner
    });
    let pad = 4u32;
    let avail = width.saturating_sub(2 * pad);
    let mut scale = 1u32;
    for s in (1..=3u32).rev() {
        if text_width(banner_text.chars().count(), s) <= avail {
            scale = s;
            break;
        }
    }
    let bar_h = (GLYPH_HEIGHT * scale + 2 * pad).min(height);
    fill_rect(&mut img, 0, 0, cw, i64::from(bar_h), BANNER_BG);
    let max_chars = (avail.saturating_add(1) / GLYPH_ADVANCE) as usize;
    let shown: String = banner_text.chars().take(max_chars).collect();
    if bar_h >= GLYPH_HEIGHT * scale {
        draw_text(
            &mut img,
            i64::from(pad),
            i64::from((bar_h - GLYPH_HEIGHT * scale) / 2),
            &shown,
            scale,
            BANNER_FG,
        );
    }

    encode_png(img)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ocr::BBox;

    fn el(r: &str, label: &str, role: &str, b: BBox) -> UiElement {
        UiElement {
            element_ref: r.into(),
            label: label.into(),
            role: role.into(),
            source: "ax".into(),
            bounds: b,
            center: (b.x + b.width / 2, b.y + b.height / 2),
            resource_id: None,
            package: None,
            clickable: true,
            enabled: true,
            confidence: None,
            focused: false,
            selected: false,
            checked: false,
        }
    }

    fn decode(png: &[u8]) -> RgbImage {
        image::load_from_memory(png).unwrap().to_rgb8()
    }

    #[test]
    fn glyph_table_sanity() {
        // Every printable ASCII char has a real (non-box, non-blank except space) glyph.
        for c in '!'..='~' {
            let g = glyph(c);
            assert_ne!(g, UNKNOWN_GLYPH, "{c:?} fell through to the box");
            assert!(g.iter().any(|&r| r != 0), "{c:?} is blank");
            assert!(g.iter().all(|&r| r < 32), "{c:?} exceeds 5 bits");
        }
        assert_eq!(glyph(' '), [0; 7]);
        // Letters are pairwise distinct.
        let letters: Vec<Glyph> = ('A'..='Z').map(glyph).collect();
        for i in 0..letters.len() {
            for j in i + 1..letters.len() {
                assert_ne!(letters[i], letters[j], "{i} == {j}");
            }
        }
        // Digits are pairwise distinct and differ from letters (except O/0-like near misses).
        let digits: Vec<Glyph> = ('0'..='9').map(glyph).collect();
        for i in 0..digits.len() {
            for j in i + 1..digits.len() {
                assert_ne!(digits[i], digits[j]);
            }
        }
    }

    #[test]
    fn lowercase_maps_to_uppercase_and_non_ascii_to_question_mark() {
        for c in 'a'..='z' {
            assert_eq!(glyph(c), glyph(c.to_ascii_uppercase()));
        }
        assert_eq!(glyph('한'), glyph('?'));
        assert_eq!(glyph('é'), glyph('?'));
        assert_eq!(glyph('\u{7}'), UNKNOWN_GLYPH);
    }

    #[test]
    fn output_is_png_with_requested_size() {
        let els = vec![el("@e1", "OK", "button", BBox::new(10, 60, 200, 80))];
        let png = render_ax_wireframe_png(&els, 320, 480, "").unwrap();
        assert_eq!(&png[..8], b"\x89PNG\r\n\x1a\n");
        let img = decode(&png);
        assert_eq!(img.dimensions(), (320, 480));
    }

    #[test]
    fn banner_pixels_present_and_default_used_for_empty() {
        let png = render_ax_wireframe_png(&[], 400, 200, "").unwrap();
        let img = decode(&png);
        assert_eq!(*img.get_pixel(0, 0), BANNER_BG);
        assert!(img.pixels().any(|p| *p == BANNER_FG), "banner text missing");
        assert_eq!(*img.get_pixel(0, 199), BG);
        // Empty and whitespace banners equal the explicit default.
        let explicit = render_ax_wireframe_png(&[], 400, 200, DEFAULT_WIREFRAME_BANNER).unwrap();
        assert_eq!(png, explicit);
        assert_eq!(png, render_ax_wireframe_png(&[], 400, 200, "  ").unwrap());
        // A custom banner changes pixels.
        let custom = render_ax_wireframe_png(&[], 400, 200, "BLOCKED BY POLICY").unwrap();
        assert_ne!(png, custom);
    }

    #[test]
    fn long_banner_and_tiny_canvas_do_not_panic() {
        let long = "X".repeat(500);
        render_ax_wireframe_png(&[], 50, 20, &long).unwrap();
        render_ax_wireframe_png(&[], 1, 1, &long).unwrap();
        render_ax_wireframe_png(&[], 7, 3, "").unwrap();
    }

    #[test]
    fn invalid_canvas_errors() {
        assert!(render_ax_wireframe_png(&[], 0, 100, "").is_err());
        assert!(render_ax_wireframe_png(&[], 100, 0, "").is_err());
        assert!(render_ax_wireframe_png(&[], u32::MAX, u32::MAX, "").is_err());
    }

    #[test]
    fn normal_element_outline_and_text_are_drawn() {
        let els = vec![el("@e1", "Settings", "button", BBox::new(20, 100, 240, 60))];
        let img = decode(&render_ax_wireframe_png(&els, 300, 300, "").unwrap());
        assert_eq!(*img.get_pixel(20, 100), OUTLINE);
        assert_eq!(*img.get_pixel(259, 159), OUTLINE);
        assert_eq!(*img.get_pixel(100, 130), BG);
        assert!(img.pixels().any(|p| *p == TEXT), "label text missing");
    }

    #[test]
    fn bounds_are_clamped_and_empty_or_offscreen_skipped() {
        let els = vec![
            el("@e1", "A", "b", BBox::new(-50, 50, 100, 100)),
            el("@e2", "B", "b", BBox::new(500, 500, 40, 40)),
            el("@e3", "C", "b", BBox::new(10, 10, 0, 40)),
            el("@e4", "D", "b", BBox::new(250, 250, 400, 400)),
        ];
        let img = decode(&render_ax_wireframe_png(&els, 300, 300, "").unwrap());
        assert_eq!(*img.get_pixel(0, 100), OUTLINE);
        assert_eq!(*img.get_pixel(299, 299), OUTLINE);
        assert_eq!(*img.get_pixel(10, 100), BG);
    }

    #[test]
    fn sensitive_detection() {
        let b = BBox::new(0, 0, 10, 10);
        for (label, role, rid) in [
            ("[REDACTED]", "text", None),
            ("Enter Password", "edittext", None),
            ("x", "PasswordField", None),
            ("x", "text", Some("com.a:id/pwd_input")),
            ("x", "text", Some("com.a:id/otpField")),
            ("Enter PIN", "text", None),
            ("Enter your passcode", "text", None),
            ("one-time OTP", "text", None),
            ("Secure keypad", "text", None),
            ("x", "text", Some("com.a:id/secure_pad")),
            ("비밀번호 입력", "text", None),
            ("redacted", "text", None),
        ] {
            let mut e = el("@e1", label, role, b);
            e.resource_id = rid.map(Into::into);
            assert!(is_sensitive_wireframe_element(&e), "{label}/{role}/{rid:?}");
        }
        for (label, role, rid) in [
            ("Settings", "button", None),
            ("Spinner", "view", Some("com.a:id/spinner")),
            ("Shopping", "text", None),
            ("Options", "text", Some("com.a:id/optionsList")),
            ("", "", None),
        ] {
            let mut e = el("@e1", label, role, b);
            e.resource_id = rid.map(Into::into);
            assert!(
                !is_sensitive_wireframe_element(&e),
                "{label}/{role}/{rid:?}"
            );
        }
    }

    #[test]
    fn sensitive_element_uses_warning_color_and_never_leaks_label() {
        let b = BBox::new(10, 60, 260, 70);
        let a = vec![el("@e7", "hunter2 password", "edittext", b)];
        let c = vec![el("@e7", "totally different password", "edittext", b)];
        let pa = render_ax_wireframe_png(&a, 300, 200, "").unwrap();
        let pc = render_ax_wireframe_png(&c, 300, 200, "").unwrap();
        assert_eq!(pa, pc, "label content must not influence pixels");
        let img = decode(&pa);
        assert_eq!(*img.get_pixel(10, 60), WARN_OUTLINE);
        assert_eq!(*img.get_pixel(100, 120), WARN_FILL);
        assert!(img.pixels().any(|p| *p == WARN_TEXT), "[PRIVATE] missing");
        assert!(!img.pixels().any(|p| *p == TEXT));

        // Sensitivity via resource id / role also hides the label.
        let mut r1 = el("@e7", "secret-one", "text", b);
        r1.resource_id = Some("com.a:id/password_field".into());
        let mut r2 = el("@e7", "secret-two", "text", b);
        r2.resource_id = Some("com.a:id/password_field".into());
        assert_eq!(
            render_ax_wireframe_png(&[r1], 300, 200, "").unwrap(),
            render_ax_wireframe_png(&[r2], 300, 200, "").unwrap()
        );
    }

    #[test]
    fn credential_app_package_hides_the_label() {
        let b = BBox::new(10, 60, 260, 70);
        let from = |package: &str, label: &str| {
            let mut e = el("@e1", label, "text", b);
            e.package = Some(package.into());
            e
        };
        let draw = |e: UiElement| render_ax_wireframe_png(&[e], 300, 200, "").unwrap();

        for package in [
            "com.onepassword.android",
            "com.hihonor.remotepassword",
            "com.wooribank.otp.smart",
        ] {
            assert!(
                is_sensitive_wireframe_element(&from(package, "Amazon")),
                "{package}"
            );
            assert_eq!(
                draw(from(package, "Amazon")),
                draw(from(package, PRIVATE_PLACEHOLDER)),
                "{package}"
            );
        }

        // Ordinary apps whose package merely contains `secure`, `pin` or `otp`.
        for package in [
            "org.thoughtcrime.securesms",
            "com.coloros.securepay",
            "com.pinterest",
            "com.android.inputmethod.pinyin",
            "com.agui.screenshotpolicy",
            "com.kbstar.kbbank",
            "com.coupang.mobile",
        ] {
            assert!(
                !is_sensitive_wireframe_element(&from(package, "Amazon")),
                "{package}"
            );
        }
    }

    #[test]
    fn sensitive_text_is_the_private_placeholder() {
        // Rendering the placeholder text by hand must match what the renderer draws.
        let b = BBox::new(0, 40, 200, 40);
        let sens = vec![el("@e1", "anything password", "edittext", b)];
        let img = decode(&render_ax_wireframe_png(&sens, 200, 100, "").unwrap());
        let mut expected = RgbImage::from_pixel(200, 100, BG);
        fill_rect(&mut expected, 0, 40, 200, 40, WARN_FILL);
        outline_rect(&mut expected, 0, 40, 200, 40, 2, WARN_OUTLINE);
        // inner box 192x32: "@e1 [PRIVATE]" (13 chars) fits at scale 2 (154px <= 192px).
        draw_text(&mut expected, 4, 44, "@e1 [PRIVATE]", 2, WARN_TEXT);
        // Compare below the banner only.
        for y in 40..80 {
            for x in 0..200 {
                assert_eq!(img.get_pixel(x, y), expected.get_pixel(x, y), "({x},{y})");
            }
        }
    }

    #[test]
    fn small_boxes_skip_text_but_still_outline() {
        let els = vec![el("@e1", "Hello", "b", BBox::new(30, 60, 8, 8))];
        let img = decode(&render_ax_wireframe_png(&els, 100, 100, "").unwrap());
        assert_eq!(*img.get_pixel(30, 60), OUTLINE);
        assert!(!img.pixels().any(|p| *p == TEXT));
    }

    #[test]
    fn text_is_scaled_down_and_truncated_to_fit() {
        let cands = vec!["@E1 A LONG LABEL HERE".to_string(), "@E1".to_string()];
        // Plenty of room: biggest scale, full text.
        let (t, s) = fit_text(&cands, 1000, 100).unwrap();
        assert_eq!((t.as_str(), s), ("@E1 A LONG LABEL HERE", 3));
        // Too narrow for full text even at scale 1: falls back to the ref.
        let (t, s) = fit_text(&cands, 40, 100).unwrap();
        assert_eq!(t, "@E1");
        assert!(s >= 1);
        // Prefers keeping the full label at scale 2 over dropping to ref at scale 3.
        let (t, s) = fit_text(&cands, 300, 100).unwrap();
        assert_eq!((t.as_str(), s), ("@E1 A LONG LABEL HERE", 2));
        // Nothing fits.
        assert!(fit_text(&cands, 5, 100).is_none());
        assert!(fit_text(&cands, 100, 3).is_none());
        // Only a long label: truncated at scale 1.
        let long = vec!["VERY LONG LABEL WITHOUT REF".to_string()];
        let (t, s) = fit_text(&long, 60, 10).unwrap();
        assert_eq!(s, 1);
        assert!(t.ends_with("..") && text_width(t.chars().count(), 1) <= 60);
    }

    #[test]
    fn non_ascii_labels_render_without_panic() {
        let els = vec![el(
            "@e1",
            "설정 ⚙ Wi-Fi",
            "button",
            BBox::new(5, 40, 250, 50),
        )];
        let png = render_ax_wireframe_png(&els, 300, 120, "한글 배너").unwrap();
        assert_eq!(decode(&png).dimensions(), (300, 120));
    }

    #[test]
    fn pre_redacted_private_label_is_sensitive_and_draws_warning_outline() {
        let b = BBox::new(20, 50, 180, 40);
        let private_el = el("@e1", "[PRIVATE]", "text", b);
        assert!(is_sensitive_wireframe_element(&private_el));
        assert!(is_sensitive_wireframe_element(&el(
            "@e2",
            "Email [private]",
            "text",
            b
        )));
        // Ordinary unbracketed "Private DNS" setting label must NOT falsely trigger warning red.
        assert!(!is_sensitive_wireframe_element(&el(
            "@e3",
            "Private DNS",
            "button",
            b
        )));

        let img = decode(&render_ax_wireframe_png(&[private_el], 240, 120, "").unwrap());
        assert_eq!(*img.get_pixel(20, 50), WARN_OUTLINE);
        assert_eq!(*img.get_pixel(190, 80), WARN_FILL);
    }

    #[test]
    fn wireframe_rejects_absurd_canvas_and_handles_extreme_labels() {
        assert!(render_ax_wireframe_png(&[], 0, 10, "").is_err());
        assert!(render_ax_wireframe_png(&[], 10, 0, "").is_err());
        assert!(render_ax_wireframe_png(&[], u32::MAX, u32::MAX, "").is_err());
        assert!(render_ax_wireframe_png(&[], 100_000, 100_000, "").is_err());
        let tiny = render_ax_wireframe_png(&[], 1, 1, "").unwrap();
        assert!(tiny.starts_with(b"\x89PNG"));
        let long_label = "😀".repeat(500) + "\u{202e}";
        let ext = UiElement {
            element_ref: "@e1".into(),
            label: long_label,
            role: "text".into(),
            source: "ax".into(),
            bounds: BBox::new(i32::MAX, i32::MIN, i32::MAX, 10),
            center: (0, 0),
            clickable: true,
            enabled: true,
            ..UiElement::default()
        };
        let out = render_ax_wireframe_png(&[ext], 64, 64, &"😀".repeat(200)).unwrap();
        assert!(out.starts_with(b"\x89PNG"));
        for c in ['\u{0}', '\u{1f600}', '가', '\u{fffd}'] {
            let _ = glyph(c);
        }
    }
}
