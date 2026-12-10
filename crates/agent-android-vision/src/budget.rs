//! Image byte-budget enforcement for inline screenshots.
//!
//! Model providers and MCP transports reject oversized inline images. [`enforce_image_budget`]
//! takes a PNG screenshot and returns an image that is **guaranteed** to fit both a raw-byte and a
//! base64-byte budget: the PNG is returned untouched when it already fits, otherwise it is walked
//! down a `(max_dim, jpeg_quality)` ladder and, if the ladder is exhausted, shrunk further
//! (halving the longest edge, lowering JPEG quality to a floor) until it fits.

use std::io::Cursor;

use image::codecs::jpeg::JpegEncoder;
use image::imageops::FilterType;
use image::{DynamicImage, GenericImageView};
use serde::{Deserialize, Serialize};

use crate::error::{VisionError, VisionResult};

/// Smallest budget (raw or base64) we accept; below this not even a 1x1 JPEG is guaranteed to fit.
pub const MIN_IMAGE_BUDGET_BYTES: usize = 1024;

/// JPEG quality used by the first post-ladder step.
const EXTRA_START_QUALITY: u8 = 40;
/// Lowest JPEG quality ever used by the post-ladder shrinking phase.
const EXTRA_QUALITY_FLOOR: u8 = 30;

/// Byte budgets plus the downscale/quality ladder.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImageBudgetConfig {
    /// Maximum size of the encoded image in raw bytes.
    pub max_raw_bytes: usize,
    /// Maximum size of the base64 (`4 * ceil(n / 3)`) encoding of the image.
    pub max_b64_bytes: usize,
    /// Ordered `(max_dim, jpeg_quality)` steps. `max_dim` bounds the longest side in pixels.
    pub ladder: Vec<(u32, u8)>,
}

impl Default for ImageBudgetConfig {
    fn default() -> Self {
        Self {
            max_raw_bytes: 1_400_000,
            max_b64_bytes: 2_000_000,
            ladder: vec![
                (1280, 82),
                (1024, 76),
                (896, 70),
                (768, 64),
                (640, 55),
                (512, 48),
            ],
        }
    }
}

/// Result of [`enforce_image_budget`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct BudgetedImage {
    /// Encoded image bytes (PNG when unchanged, JPEG otherwise).
    #[serde(skip)]
    pub bytes: Vec<u8>,
    /// `"png"` (input returned unchanged) or `"jpeg"` (re-encoded).
    pub format: String,
    /// Width of the returned image in pixels.
    pub width: u32,
    /// Height of the returned image in pixels.
    pub height: u32,
    /// JPEG quality used, or `None` when the original PNG was returned unchanged.
    pub quality: Option<u8>,
    /// `bytes.len()`.
    pub raw_bytes: usize,
    /// Base64 length of `bytes` (`4 * ceil(raw_bytes / 3)`).
    pub b64_bytes: usize,
    /// Number of JPEG encodes attempted (ladder + post-ladder steps). `0` when the PNG already
    /// fit; `1` when the first ladder step fit.
    pub steps_tried: usize,
}

/// Base64 length (with padding) of `n` raw bytes, saturating at `usize::MAX`.
pub fn base64_len(n: usize) -> usize {
    n.div_ceil(3).saturating_mul(4)
}


fn fits(cfg: &ImageBudgetConfig, raw: usize) -> bool {
    raw <= cfg.max_raw_bytes && base64_len(raw) <= cfg.max_b64_bytes
}

fn encode_jpeg(img: &DynamicImage, quality: u8) -> VisionResult<Vec<u8>> {
    let rgb = DynamicImage::ImageRgb8(img.to_rgb8());
    let mut out = Vec::new();
    JpegEncoder::new_with_quality(Cursor::new(&mut out), quality.clamp(1, 100))
        .encode_image(&rgb)?;
    Ok(out)
}

/// Downscale (never upscale) so the longest side is `<= max_dim`.
fn downscale(img: &DynamicImage, max_dim: u32) -> DynamicImage {
    let (w, h) = img.dimensions();
    let longest = w.max(h);
    let limit = max_dim.max(1);
    if longest <= limit {
        return img.clone();
    }
    let scale = f64::from(limit) / f64::from(longest);
    let nw = ((f64::from(w) * scale).round() as u32).max(1);
    let nh = ((f64::from(h) * scale).round() as u32).max(1);
    img.resize_exact(nw, nh, FilterType::Triangle)
}

/// Enforce `cfg` on `png_bytes`.
///
/// 1. If the input already satisfies both budgets it is returned unchanged
///    (`format == "png"`, `quality == None`, `steps_tried == 0`).
/// 2. Otherwise each `(max_dim, quality)` ladder step is tried in order (downscale longest side to
///    `max_dim`, never upscaling, then JPEG-encode); the first result within budget wins.
/// 3. If the ladder is exhausted, shrinking continues from the last ladder dimension (capped at the
///    image size): quality drops to 40 then 30 (floor) while the longest side is halved each step,
///    until the image fits.
///
/// # Errors
/// [`VisionError::InvalidArgs`] when either budget is below [`MIN_IMAGE_BUDGET_BYTES`] (or, as a
/// last resort, nothing down to 1x1 fits); [`VisionError::Image`] when the input is not decodable.
pub fn enforce_image_budget(
    png_bytes: &[u8],
    cfg: &ImageBudgetConfig,
) -> VisionResult<BudgetedImage> {
    if cfg.max_raw_bytes < MIN_IMAGE_BUDGET_BYTES || cfg.max_b64_bytes < MIN_IMAGE_BUDGET_BYTES {
        return Err(VisionError::InvalidArgs(format!(
            "image budget too small (raw {} / b64 {}; minimum {MIN_IMAGE_BUDGET_BYTES} each)",
            cfg.max_raw_bytes, cfg.max_b64_bytes
        )));
    }

    let img = image::load_from_memory(png_bytes)?;
    let (w, h) = img.dimensions();
    if w == 0 || h == 0 {
        return Err(VisionError::InvalidArgs("image has zero size".into()));
    }

    if fits(cfg, png_bytes.len()) {
        return Ok(BudgetedImage {
            bytes: png_bytes.to_vec(),
            format: "png".into(),
            width: w,
            height: h,
            quality: None,
            raw_bytes: png_bytes.len(),
            b64_bytes: base64_len(png_bytes.len()),
            steps_tried: 0,
        });
    }

    let longest = w.max(h);
    let mut steps = 0usize;
    let attempt = |dim: u32, quality: u8, steps: &mut usize| -> VisionResult<Option<_>> {
        *steps += 1;
        let scaled = downscale(&img, dim);
        let (sw, sh) = scaled.dimensions();
        let quality = quality.clamp(1, 100);
        let bytes = encode_jpeg(&scaled, quality)?;
        if fits(cfg, bytes.len()) {
            Ok(Some((bytes, sw, sh, quality)))
        } else {
            Ok(None)
        }
    };

    let finish = |found: (Vec<u8>, u32, u32, u8), steps: usize| BudgetedImage {
        raw_bytes: found.0.len(),
        b64_bytes: base64_len(found.0.len()),
        bytes: found.0,
        format: "jpeg".into(),
        width: found.1,
        height: found.2,
        quality: Some(found.3),
        steps_tried: steps,
    };

    for &(dim, quality) in &cfg.ladder {
        if let Some(found) = attempt(dim, quality, &mut steps)? {
            return Ok(finish(found, steps));
        }
    }

    // Ladder exhausted: keep shrinking, halving the longest side, with a quality floor.
    let mut dim = cfg
        .ladder
        .last()
        .map_or(longest, |&(d, _)| d.max(1))
        .min(longest);
    let mut quality = EXTRA_START_QUALITY;
    loop {
        if let Some(found) = attempt(dim, quality, &mut steps)? {
            return Ok(finish(found, steps));
        }
        if dim <= 1 && quality <= EXTRA_QUALITY_FLOOR {
            break;
        }
        dim = (dim / 2).max(1);
        quality = quality.saturating_sub(5).max(EXTRA_QUALITY_FLOOR);
    }

    Err(VisionError::InvalidArgs(format!(
        "image cannot be shrunk within budget (raw {} / b64 {})",
        cfg.max_raw_bytes, cfg.max_b64_bytes
    )))
}

#[cfg(test)]
mod tests {
    use super::*;
    use image::{ImageFormat, Rgb, RgbImage};

    fn to_png(img: RgbImage) -> Vec<u8> {
        let mut out = Vec::new();
        DynamicImage::ImageRgb8(img)
            .write_to(&mut Cursor::new(&mut out), ImageFormat::Png)
            .unwrap();
        out
    }

    fn noisy(w: u32, h: u32) -> RgbImage {
        let mut state = 0x1234_5678_9abc_def0_u64;
        RgbImage::from_fn(w, h, |_, _| {
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            let v = (state >> 33) as u32;
            Rgb([
                (v & 0xff) as u8,
                ((v >> 8) & 0xff) as u8,
                ((v >> 16) & 0xff) as u8,
            ])
        })
    }

    #[test]
    fn default_config_matches_spec() {
        let cfg = ImageBudgetConfig::default();
        assert_eq!(cfg.max_raw_bytes, 1_400_000);
        assert_eq!(cfg.max_b64_bytes, 2_000_000);
        assert_eq!(
            cfg.ladder,
            vec![
                (1280, 82),
                (1024, 76),
                (896, 70),
                (768, 64),
                (640, 55),
                (512, 48)
            ]
        );
    }

    #[test]
    fn base64_len_matches_encoder() {
        use base64::Engine as _;
        for n in 0..40usize {
            let data = vec![7u8; n];
            let enc = base64::engine::general_purpose::STANDARD.encode(&data);
            assert_eq!(base64_len(n), enc.len(), "n={n}");
        }
    }

    #[test]
    fn base64_len_saturates_at_usize_max() {
        assert_eq!(base64_len(usize::MAX), usize::MAX);
        assert_eq!(base64_len(usize::MAX - 1), usize::MAX);
        assert_eq!(base64_len(0), 0);
        assert_eq!(base64_len(1), 4);
        assert_eq!(base64_len(3), 4);
        assert_eq!(base64_len(4), 8);
    }

    #[test]
    fn enforce_rejects_empty_and_garbage_input() {
        assert!(enforce_image_budget(&[], &ImageBudgetConfig::default()).is_err());
        assert!(enforce_image_budget(b"\xff\xd8garbage", &ImageBudgetConfig::default()).is_err());
        assert!(enforce_image_budget(b"not a png at all", &ImageBudgetConfig::default()).is_err());
    }

    #[test]
    fn enforce_rejects_subminimum_budgets() {
        let png = to_png(RgbImage::from_pixel(8, 8, Rgb([1, 2, 3])));
        for (raw, b64) in [(0usize, usize::MAX), (usize::MAX, 0), (1023, 1024), (1024, 1023)] {
            let cfg = ImageBudgetConfig { max_raw_bytes: raw, max_b64_bytes: b64, ladder: vec![(64, 50)] };
            let err = enforce_image_budget(&png, &cfg).unwrap_err();
            assert!(matches!(err, VisionError::InvalidArgs(_)), "{err:?} raw={raw} b64={b64}");
        }
    }

    #[test]
    fn fuzz_budget_inputs_never_panic() {
        let png = to_png(noisy(32, 32));
        let mut state: u64 = 0x9e37_79b9_7f4a_7c15;
        let mut next = move || { state = state.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407); (state >> 33) as u32 };
        for _ in 0..200 {
            let mut buf = png.clone();
            if !buf.is_empty() {
                for _ in 0..(next() % 8 + 1) {
                    let i = (next() as usize) % buf.len();
                    buf[i] = next() as u8;
                }
            }
            let raw = [1024usize, 2048, 1_000_000, usize::MAX][(next() % 4) as usize];
            let b64 = [1024usize, 2048, 1_000_000, usize::MAX][(next() % 4) as usize];
            let cfg = ImageBudgetConfig { max_raw_bytes: raw, max_b64_bytes: b64, ladder: vec![(64, 50), (16, 30)] };
            let _ = enforce_image_budget(&buf, &cfg);
            let _ = enforce_image_budget(&buf[..buf.len().min(16)], &cfg);
        }
    }

    #[test]
    fn small_png_is_returned_untouched() {
        let png = to_png(RgbImage::from_pixel(64, 48, Rgb([10, 20, 30])));
        let out = enforce_image_budget(&png, &ImageBudgetConfig::default()).unwrap();
        assert_eq!(out.bytes, png);
        assert_eq!(out.format, "png");
        assert_eq!((out.width, out.height), (64, 48));
        assert_eq!(out.quality, None);
        assert_eq!(out.steps_tried, 0);
        assert_eq!(out.raw_bytes, png.len());
        assert_eq!(out.b64_bytes, base64_len(png.len()));
    }

    #[test]
    fn large_noisy_png_lands_within_budget() {
        let png = to_png(noisy(1600, 1600));
        let cfg = ImageBudgetConfig::default();
        assert!(png.len() > cfg.max_raw_bytes);
        let out = enforce_image_budget(&png, &cfg).unwrap();
        assert_eq!(out.format, "jpeg");
        assert!(out.raw_bytes <= cfg.max_raw_bytes);
        assert!(out.b64_bytes <= cfg.max_b64_bytes);
        assert_eq!(out.raw_bytes, out.bytes.len());
        assert!(out.steps_tried >= 1);
        assert!(out.quality.is_some());
        let decoded = image::load_from_memory(&out.bytes).unwrap();
        assert_eq!(decoded.dimensions(), (out.width, out.height));
        assert!(out.width.max(out.height) <= 1280);
    }

    #[test]
    fn first_ladder_step_that_fits_wins() {
        // Flat colour compresses to nothing, but force the JPEG path with a tiny raw budget on PNG.
        let png = to_png(noisy(300, 200));
        let cfg = ImageBudgetConfig {
            max_raw_bytes: png.len() - 1,
            max_b64_bytes: 10_000_000,
            ladder: vec![(256, 80), (128, 60)],
        };
        let out = enforce_image_budget(&png, &cfg).unwrap();
        assert_eq!(out.format, "jpeg");
        assert_eq!(out.steps_tried, 1);
        assert_eq!(out.quality, Some(80));
        assert_eq!(out.width.max(out.height), 256);
        assert!(out.raw_bytes <= cfg.max_raw_bytes);
    }

    #[test]
    fn ladder_is_walked_in_order_and_never_upscales() {
        let png = to_png(noisy(200, 100));
        // Budget so small only deep steps fit; first ladder dims exceed the image size.
        let cfg = ImageBudgetConfig {
            max_raw_bytes: 2_000,
            max_b64_bytes: 10_000_000,
            ladder: vec![(1280, 82), (1024, 76), (64, 40)],
        };
        let out = enforce_image_budget(&png, &cfg).unwrap();
        assert!(out.steps_tried >= 3, "steps={}", out.steps_tried);
        assert!(out.width.max(out.height) <= 200);
        assert!(out.raw_bytes <= cfg.max_raw_bytes);
    }

    #[test]
    fn exhausted_ladder_keeps_shrinking_until_it_fits() {
        let png = to_png(noisy(512, 512));
        let cfg = ImageBudgetConfig {
            max_raw_bytes: 3_000,
            max_b64_bytes: 4_000,
            ladder: ImageBudgetConfig::default().ladder,
        };
        let out = enforce_image_budget(&png, &cfg).unwrap();
        assert!(out.steps_tried > cfg.ladder.len());
        assert!(out.raw_bytes <= 3_000);
        assert!(out.b64_bytes <= 4_000);
        assert!(out.width.max(out.height) < 512);
        assert!(out.quality.unwrap() >= EXTRA_QUALITY_FLOOR);
    }

    #[test]
    fn empty_ladder_still_guarantees_budget() {
        let png = to_png(noisy(256, 256));
        let cfg = ImageBudgetConfig {
            max_raw_bytes: 5_000,
            max_b64_bytes: 10_000,
            ladder: Vec::new(),
        };
        let out = enforce_image_budget(&png, &cfg).unwrap();
        assert!(out.raw_bytes <= 5_000);
        assert_eq!(out.format, "jpeg");
    }

    #[test]
    fn minimum_budget_is_still_satisfiable() {
        let png = to_png(noisy(256, 256));
        let cfg = ImageBudgetConfig {
            max_raw_bytes: MIN_IMAGE_BUDGET_BYTES,
            max_b64_bytes: MIN_IMAGE_BUDGET_BYTES,
            ladder: ImageBudgetConfig::default().ladder,
        };
        let out = enforce_image_budget(&png, &cfg).unwrap();
        assert!(out.raw_bytes <= MIN_IMAGE_BUDGET_BYTES);
        assert!(out.b64_bytes <= MIN_IMAGE_BUDGET_BYTES);
    }

    #[test]
    fn tiny_budget_errors() {
        let png = to_png(noisy(64, 64));
        for (raw, b64) in [(100, 2_000_000), (1_400_000, 100), (0, 0)] {
            let cfg = ImageBudgetConfig {
                max_raw_bytes: raw,
                max_b64_bytes: b64,
                ladder: ImageBudgetConfig::default().ladder,
            };
            assert!(matches!(
                enforce_image_budget(&png, &cfg),
                Err(VisionError::InvalidArgs(_))
            ));
        }
    }

    #[test]
    fn undecodable_input_errors() {
        let err = enforce_image_budget(b"definitely not an image", &ImageBudgetConfig::default());
        assert!(err.is_err());
        assert!(enforce_image_budget(&[], &ImageBudgetConfig::default()).is_err());
    }

    #[test]
    fn b64_budget_alone_can_force_reencode() {
        let png = to_png(noisy(128, 128));
        let cfg = ImageBudgetConfig {
            max_raw_bytes: 10_000_000,
            max_b64_bytes: base64_len(png.len()) - 1,
            ladder: vec![(128, 50)],
        };
        let out = enforce_image_budget(&png, &cfg).unwrap();
        assert_eq!(out.format, "jpeg");
        assert!(out.b64_bytes <= cfg.max_b64_bytes);
    }
}
