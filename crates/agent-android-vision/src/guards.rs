//! Visual heuristics complementing Android `dumpsys` for banner & call guards.

use image::GenericImageView;

use crate::error::VisionResult;

/// Detect a high-contrast floating banner card near the top notification band (`y in 4%..18%`).
pub fn visual_top_banner_hint(png_bytes: &[u8]) -> VisionResult<bool> {
    let img = image::load_from_memory(png_bytes)?;
    let (w, h) = img.dimensions();
    if w < 100 || h < 200 {
        return Ok(false);
    }
    let rgb = img.to_rgb8();
    // Compare edge contrast across top card border (y ~ 5%..15%) vs body
    let y_band_start = (h as f64 * 0.045) as u32;
    let y_band_end = (h as f64 * 0.16) as u32;
    let x_margin = (w as f64 * 0.08) as u32;
    let mut strong_edges = 0u32;
    let mut samples = 0u32;
    for y in (y_band_start..y_band_end).step_by(4) {
        let p_in = rgb.get_pixel(x_margin, y);
        let p_out = rgb.get_pixel(2, y);
        let d = p_in[0]
            .abs_diff(p_out[0])
            .max(p_in[1].abs_diff(p_out[1]))
            .max(p_in[2].abs_diff(p_out[2]));
        if d > 45 {
            strong_edges += 1;
        }
        samples += 1;
    }
    Ok(samples > 0 && (f64::from(strong_edges) / f64::from(samples)) > 0.72)
}

/// Number of samples per axis in the [`is_blank_screenshot`] grid (`32 x 32 = 1024` samples).
pub const BLANK_GRID: u32 = 32;
/// Luma (`0..=255`) strictly below which a sampled pixel counts as "black".
pub const BLANK_LUMA_THRESHOLD: u32 = 8;
/// Minimum percentage of grid samples that must be black/transparent to call a frame blank.
pub const BLANK_MIN_PERCENT: u32 = 98;

/// Fast blank / black-frame detector for tightly packed RGB24 buffers (zero PNG decode).
///
/// Uses the exact same `32 x 32` grid sampling and Rec.601 luma threshold as
/// [`is_blank_screenshot`]. Returns `false` if dimensions are zero or the buffer is too small.
pub fn is_blank_rgb24(rgb: &[u8], width: u32, height: u32) -> bool {
    if width == 0 || height == 0 {
        return false;
    }
    let Some(expected) = (width as usize)
        .checked_mul(height as usize)
        .and_then(|n| n.checked_mul(3))
    else {
        return false;
    };
    if rgb.len() < expected {
        return false;
    }
    let stride = width as usize * 3;
    let mut blank = 0u32;
    for gy in 0..BLANK_GRID {
        let y = (((u64::from(gy) * 2 + 1) * u64::from(height) / (u64::from(BLANK_GRID) * 2)) as u32)
            .min(height - 1) as usize;
        let row = y * stride;
        for gx in 0..BLANK_GRID {
            let x = (((u64::from(gx) * 2 + 1) * u64::from(width) / (u64::from(BLANK_GRID) * 2))
                as u32)
                .min(width - 1) as usize;
            let idx = row + x * 3;
            let luma = (299 * u32::from(rgb[idx])
                + 587 * u32::from(rgb[idx + 1])
                + 114 * u32::from(rgb[idx + 2]))
                / 1000;
            if luma < BLANK_LUMA_THRESHOLD {
                blank += 1;
            }
        }
    }
    blank * 100 >= BLANK_MIN_PERCENT * BLANK_GRID * BLANK_GRID
}

/// Fast blank / black-frame detector for screenshots (e.g. `FLAG_SECURE` windows, screen-off
/// captures, failed encoder frames).
///
/// Samples a `32 x 32` grid spread over the whole image; a sample is "blank" when its alpha is `0`
/// or its Rec.601 luma is `< 8`. Returns `true` when at least `98%` of the samples are blank.
/// Undecodable / empty input returns `false` (it is not provably a blank frame).
pub fn is_blank_screenshot(png_bytes: &[u8]) -> bool {
    if png_bytes.is_empty() {
        return false;
    }
    let Ok(img) = image::load_from_memory(png_bytes) else {
        return false;
    };
    let rgba = img.to_rgba8();
    let (w, h) = rgba.dimensions();
    if w == 0 || h == 0 {
        return false;
    }
    let mut blank = 0u32;
    for gy in 0..BLANK_GRID {
        let y = ((u64::from(gy) * 2 + 1) * u64::from(h) / (u64::from(BLANK_GRID) * 2)) as u32;
        for gx in 0..BLANK_GRID {
            let x = ((u64::from(gx) * 2 + 1) * u64::from(w) / (u64::from(BLANK_GRID) * 2)) as u32;
            let p = rgba.get_pixel(x.min(w - 1), y.min(h - 1));
            let luma =
                (299 * u32::from(p[0]) + 587 * u32::from(p[1]) + 114 * u32::from(p[2])) / 1000;
            if p[3] == 0 || luma < BLANK_LUMA_THRESHOLD {
                blank += 1;
            }
        }
    }
    blank * 100 >= BLANK_MIN_PERCENT * BLANK_GRID * BLANK_GRID
}

#[cfg(test)]
mod tests {
    use super::*;
    use image::{DynamicImage, ImageFormat, Rgba, RgbaImage};
    use std::io::Cursor;

    fn png(img: RgbaImage) -> Vec<u8> {
        let mut out = Vec::new();
        DynamicImage::ImageRgba8(img)
            .write_to(&mut Cursor::new(&mut out), ImageFormat::Png)
            .unwrap();
        out
    }

    #[test]
    fn detects_black_and_fully_transparent_frames() {
        assert!(is_blank_screenshot(&png(RgbaImage::from_pixel(
            200,
            400,
            Rgba([0, 0, 0, 255])
        ))));
        assert!(is_blank_screenshot(&png(RgbaImage::from_pixel(
            200,
            400,
            Rgba([200, 90, 30, 0])
        ))));
        // Near-black (luma 7) still blank; luma 8 is not.
        assert!(is_blank_screenshot(&png(RgbaImage::from_pixel(
            64,
            64,
            Rgba([7, 7, 7, 255])
        ))));
        assert!(!is_blank_screenshot(&png(RgbaImage::from_pixel(
            64,
            64,
            Rgba([8, 8, 8, 255])
        ))));
    }

    #[test]
    fn rejects_normal_content_and_tiny_sparse_content_threshold() {
        assert!(!is_blank_screenshot(&png(RgbaImage::from_pixel(
            100,
            100,
            Rgba([245, 245, 245, 255])
        ))));
        // A bright block covering ~10% of the area => not blank.
        let mut img = RgbaImage::from_pixel(320, 320, Rgba([0, 0, 0, 255]));
        for y in 0..100 {
            for x in 0..100 {
                img.put_pixel(x, y, Rgba([255, 255, 255, 255]));
            }
        }
        assert!(!is_blank_screenshot(&png(img)));
        // A single bright sample row/col pair survives only if >2% of samples bright: one stripe
        // of width 1/32 of the image hits 32 of 1024 samples (3.1%) => not blank.
        let mut stripe = RgbaImage::from_pixel(320, 320, Rgba([0, 0, 0, 255]));
        for y in 0..320 {
            for x in 150..170 {
                stripe.put_pixel(x, y, Rgba([255, 255, 255, 255]));
            }
        }
        assert!(!is_blank_screenshot(&png(stripe)));
        // A tiny speck (< 2% of samples) is still considered blank.
        let mut speck = RgbaImage::from_pixel(320, 320, Rgba([0, 0, 0, 255]));
        for y in 0..20 {
            for x in 0..20 {
                speck.put_pixel(x, y, Rgba([255, 255, 255, 255]));
            }
        }
        assert!(is_blank_screenshot(&png(speck)));
    }

    #[test]
    fn invalid_or_empty_bytes_are_not_blank() {
        assert!(!is_blank_screenshot(&[]));
        assert!(!is_blank_screenshot(b"not an image"));
    }

    #[test]
    fn is_blank_rgb24_matches_is_blank_screenshot() {
        let black = vec![0u8; 64 * 64 * 3];
        assert!(is_blank_rgb24(&black, 64, 64));

        let dim = vec![7u8; 64 * 64 * 3];
        assert!(is_blank_rgb24(&dim, 64, 64));

        let visible = vec![8u8; 64 * 64 * 3];
        assert!(!is_blank_rgb24(&visible, 64, 64));

        let white = vec![240u8; 64 * 64 * 3];
        assert!(!is_blank_rgb24(&white, 64, 64));

        assert!(!is_blank_rgb24(&[], 0, 0));
        assert!(!is_blank_rgb24(&[0u8; 10], 64, 64));
    }

    #[test]
    fn guards_never_panic_on_extremes() {
        assert!(!is_blank_rgb24(&[], u32::MAX, u32::MAX));
        assert!(!is_blank_rgb24(&[0u8; 3], u32::MAX, 1));
        assert!(!is_blank_rgb24(&vec![255u8; 300], 10, 10));
        assert!(is_blank_rgb24(&vec![0u8; 300], 10, 10));
        assert!(!is_blank_screenshot(&[0x89, b'P', b'N', b'G']));
        assert!(!visual_top_banner_hint(&png(RgbaImage::from_pixel(200, 300, Rgba([0, 0, 0, 255])))).unwrap());
        assert!(visual_top_banner_hint(b"garbage").is_err());
        assert!(visual_top_banner_hint(&[]).is_err());
    }
}
