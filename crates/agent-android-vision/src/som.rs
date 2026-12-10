//! Pure-Rust `#3A5CFF` Electric Cobalt Set-of-Mark (`0001..00NN`) renderer,
//! translucent pixel coordinate grid overlay, region crop, and MCP inline JPEG/PNG encoder.

use std::io::Cursor;

use ab_glyph::{Font, FontVec, PxScale, ScaleFont};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use image::codecs::jpeg::JpegEncoder;
use image::imageops::FilterType;
use image::{DynamicImage, GenericImageView, ImageFormat, Rgba, RgbaImage};
use serde::{Deserialize, Serialize};

use crate::error::{VisionError, VisionResult};
use crate::ocr::{BBox, UiElement};

/// Editorial Electric Cobalt Set-of-Mark palette (`#3A5CFF`).
pub const SOM_COBALT: Rgba<u8> = Rgba([58, 92, 255, 255]);
pub const SOM_COBALT_LINE: Rgba<u8> = Rgba([58, 92, 255, 238]);
pub const SOM_WHITE: Rgba<u8> = Rgba([255, 255, 255, 255]);

pub const DEFAULT_INLINE_IMAGE_FORMAT: &str = "jpeg";
pub const DEFAULT_INLINE_IMAGE_MAX_DIM: u32 = 1024;
pub const DEFAULT_INLINE_IMAGE_QUALITY: u8 = 82;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegionCrop {
    pub x: u32,
    pub y: u32,
    pub width: u32,
    pub height: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InlineImageBlock {
    #[serde(rename = "type")]
    pub block_type: String,
    pub data: String,
    #[serde(rename = "mimeType")]
    pub mime_type: String,
}

fn alpha_blend(img: &mut RgbaImage, x: i32, y: i32, color: Rgba<u8>) {
    if x < 0 || y < 0 {
        return;
    }
    let (ux, uy) = (x as u32, y as u32);
    if ux >= img.width() || uy >= img.height() {
        return;
    }
    let a = f32::from(color[3]) / 255.0;
    if a <= 0.0 {
        return;
    }
    let dst = img.get_pixel_mut(ux, uy);
    if a >= 0.999 {
        *dst = Rgba([color[0], color[1], color[2], 255]);
        return;
    }
    let inv = 1.0 - a;
    dst[0] = (f32::from(color[0]) * a + f32::from(dst[0]) * inv).round() as u8;
    dst[1] = (f32::from(color[1]) * a + f32::from(dst[1]) * inv).round() as u8;
    dst[2] = (f32::from(color[2]) * a + f32::from(dst[2]) * inv).round() as u8;
    dst[3] = 255;
}

fn fill_rect(img: &mut RgbaImage, x0: i32, y0: i32, x1: i32, y1: i32, color: Rgba<u8>) {
    let min_x = x0.max(0);
    let min_y = y0.max(0);
    let max_x = x1.min(img.width() as i32 - 1);
    let max_y = y1.min(img.height() as i32 - 1);
    for y in min_y..=max_y {
        for x in min_x..=max_x {
            alpha_blend(img, x, y, color);
        }
    }
}

fn stroke_rect(
    img: &mut RgbaImage,
    x0: i32,
    y0: i32,
    x1: i32,
    y1: i32,
    width: i32,
    color: Rgba<u8>,
) {
    let w = width.max(1);
    fill_rect(img, x0, y0, x1, y0 + w - 1, color);
    fill_rect(img, x0, y1 - w + 1, x1, y1, color);
    fill_rect(img, x0, y0, x0 + w - 1, y1, color);
    fill_rect(img, x1 - w + 1, y0, x1, y1, color);
}

fn load_mono_font() -> Option<FontVec> {
    for path in [
        "/usr/share/fonts/TTF/JetBrainsMono-Medium.ttf",
        "/usr/share/fonts/TTF/DejaVuSansMono.ttf",
        "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf",
        "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf",
        "/usr/share/fonts/truetype/liberation/LiberationMono-Regular.ttf",
        "/System/Library/Fonts/SFNSMono.ttf",
        "/System/Library/Fonts/Monaco.ttf",
        "C:/Windows/Fonts/consola.ttf",
    ] {
        if let Ok(bytes) = std::fs::read(path) {
            if let Ok(font) = FontVec::try_from_vec(bytes) {
                return Some(font);
            }
        }
    }
    None
}

fn glyph_5x7(ch: char) -> [u8; 7] {
    match ch.to_ascii_uppercase() {
        '0' => [0x0E, 0x11, 0x13, 0x15, 0x19, 0x11, 0x0E],
        '1' => [0x04, 0x0C, 0x04, 0x04, 0x04, 0x04, 0x0E],
        '2' => [0x0E, 0x11, 0x01, 0x02, 0x04, 0x08, 0x1F],
        '3' => [0x1E, 0x01, 0x01, 0x0E, 0x01, 0x01, 0x1E],
        '4' => [0x02, 0x06, 0x0A, 0x12, 0x1F, 0x02, 0x02],
        '5' => [0x1F, 0x10, 0x1E, 0x01, 0x01, 0x11, 0x0E],
        '6' => [0x06, 0x08, 0x10, 0x1E, 0x11, 0x11, 0x0E],
        '7' => [0x1F, 0x01, 0x02, 0x04, 0x08, 0x08, 0x08],
        '8' => [0x0E, 0x11, 0x11, 0x0E, 0x11, 0x11, 0x0E],
        '9' => [0x0E, 0x11, 0x11, 0x0F, 0x01, 0x02, 0x0C],
        'X' => [0x11, 0x11, 0x0A, 0x04, 0x0A, 0x11, 0x11],
        'Y' => [0x11, 0x11, 0x0A, 0x04, 0x04, 0x04, 0x04],
        '=' => [0x00, 0x00, 0x1F, 0x00, 0x1F, 0x00, 0x00],
        _ => [0x00; 7],
    }
}

fn draw_ascii_text(
    img: &mut RgbaImage,
    font: Option<&FontVec>,
    text: &str,
    x: i32,
    y: i32,
    px: f32,
    color: Rgba<u8>,
) {
    if let Some(f) = font {
        let scale = PxScale::from(px);
        let scaled = f.as_scaled(scale);
        let ascent = scaled.ascent();
        let mut cursor_x = x as f32;
        for ch in text.chars() {
            let gid = f.glyph_id(ch);
            let glyph =
                gid.with_scale_and_position(scale, ab_glyph::point(cursor_x, y as f32 + ascent));
            if let Some(outlined) = f.outline_glyph(glyph) {
                let bb = outlined.px_bounds();
                outlined.draw(|gx, gy, cov| {
                    let alpha = (cov * f32::from(color[3])).round().clamp(0.0, 255.0) as u8;
                    if alpha > 0 {
                        alpha_blend(
                            img,
                            bb.min.x as i32 + gx as i32,
                            bb.min.y as i32 + gy as i32,
                            Rgba([color[0], color[1], color[2], alpha]),
                        );
                    }
                });
            }
            cursor_x += scaled.h_advance(gid);
        }
        return;
    }

    let step = (px / 7.0).round().max(1.0) as i32;
    let mut cx = x;
    for ch in text.chars() {
        let rows = glyph_5x7(ch);
        for (ry, bits) in rows.iter().enumerate() {
            for rx in 0..5 {
                if (bits >> (4 - rx)) & 1 == 1 {
                    fill_rect(
                        img,
                        cx + rx * step,
                        y + ry as i32 * step,
                        cx + (rx + 1) * step - 1,
                        y + (ry as i32 + 1) * step - 1,
                        color,
                    );
                }
            }
        }
        cx += 6 * step;
    }
}

fn rects_overlap(a: (i32, i32, i32, i32), b: (i32, i32, i32, i32)) -> bool {
    a.0 <= b.2 && a.2 >= b.0 && a.1 <= b.3 && a.3 >= b.1
}

/// Paint order for SoM boxes: indices sorted by `bounds.area()` descending (stable for ties) so
/// large containers are drawn first and small controls stay visible on top.
pub fn som_paint_order(boxes: &[BBox]) -> Vec<usize> {
    let mut order: Vec<usize> = (0..boxes.len()).collect();
    order.sort_by_key(|&i| std::cmp::Reverse(boxes[i].area()));
    order
}

/// Badge anchor candidates in preference order: above top-left, inside top-left, inside
/// top-right, inside bottom-left, inside bottom-right.
pub fn badge_candidates(b: &BBox, badge_w: i32, badge_h: i32) -> [(i32, i32); 5] {
    [
        (b.x, (b.y - badge_h).max(0)),
        (b.x, b.y),
        ((b.x2() - badge_w).max(0), b.y),
        (b.x, (b.y2() - badge_h).max(0)),
        ((b.x2() - badge_w).max(0), (b.y2() - badge_h).max(0)),
    ]
}

/// Options for [`draw_som_markup_with_options`].
///
/// * `logical_size` — `(width, height)` of the coordinate space the element bounds are expressed
///   in (e.g. logical/dp-scaled AX bounds). When set, bounds and stroke width are rescaled to the
///   screenshot's physical pixel size. `None` means bounds are already physical pixels.
/// * `base_stroke` — box stroke width in *logical* pixels (default `2`); scaled by the average
///   logical-to-physical factor (never below `1`).
/// * `cull_offscreen` — drop elements whose (scaled) box lies entirely outside the viewport
///   (default `true`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SomOptions {
    pub logical_size: Option<(u32, u32)>,
    pub base_stroke: i32,
    pub cull_offscreen: bool,
}

impl Default for SomOptions {
    fn default() -> Self {
        Self {
            logical_size: None,
            base_stroke: 2,
            cull_offscreen: true,
        }
    }
}

/// Rescale a logical-space bbox to physical pixels with per-axis factors `sx`/`sy`.
///
/// Edges are rounded independently (so adjacent boxes stay adjacent) and the result keeps a
/// minimum extent of `1px` when the source was non-empty.
pub fn scale_bbox(b: BBox, sx: f64, sy: f64) -> BBox {
    fn conv(v: f64) -> i32 {
        if v.is_nan() {
            0
        } else if v <= f64::from(i32::MIN) {
            i32::MIN
        } else if v >= f64::from(i32::MAX) {
            i32::MAX
        } else {
            v.round() as i32
        }
    }
    let x0 = conv(f64::from(b.x) * sx);
    let y0 = conv(f64::from(b.y) * sy);
    let x1 = conv(f64::from(b.x2()) * sx);
    let y1 = conv(f64::from(b.y2()) * sy);
    let mut w = x1.saturating_sub(x0);
    let mut h = y1.saturating_sub(y0);
    if b.width > 0 {
        w = w.max(1);
    }
    if b.height > 0 {
        h = h.max(1);
    }
    BBox::new(x0, y0, w, h)
}

/// `true` when `b` lies entirely outside a `width x height` viewport.
pub fn is_offscreen(b: &BBox, width: u32, height: u32) -> bool {
    let w = i64::from(width.min(i32::MAX as u32));
    let h = i64::from(height.min(i32::MAX as u32));
    i64::from(b.x2()) <= 0
        || i64::from(b.y2()) <= 0
        || i64::from(b.x) >= w
        || i64::from(b.y) >= h
}

/// Overlay `#3A5CFF` Electric Cobalt Set-of-Mark badges (`0001..00NN`) aligned 1:1 with `@e1..@eN`.
///
/// Off-screen boxes are culled (badge numbers are *not* renumbered) and boxes are painted in
/// descending area order so small boxes are never hidden under large containers. See
/// [`draw_som_markup_with_options`] for logical-to-physical rescaling.
pub fn draw_som_markup(png_bytes: &[u8], elements: &[UiElement]) -> VisionResult<Vec<u8>> {
    draw_som_markup_with_options(png_bytes, elements, SomOptions::default())
}

/// Set-of-Mark renderer with viewport culling, logical-to-physical rescaling and
/// descending-area paint order. Badge candidates, in preference order: above top-left, inside
/// top-left, inside top-right, inside bottom-left, inside bottom-right.
pub fn draw_som_markup_with_options(
    png_bytes: &[u8],
    elements: &[UiElement],
    options: SomOptions,
) -> VisionResult<Vec<u8>> {
    let mut img = image::load_from_memory(png_bytes)?.to_rgba8();
    let (iw, ih) = (img.width(), img.height());
    let font = load_mono_font();
    let badge_font_px = ((iw as f32 / 1080.0) * 18.0).clamp(13.0, 24.0);
    let badge_w = (badge_font_px * 3.1).round() as i32;
    let badge_h = (badge_font_px * 1.45).round() as i32;

    let (sx, sy) = match options.logical_size {
        Some((lw, lh)) if lw > 0 && lh > 0 => {
            (f64::from(iw) / f64::from(lw), f64::from(ih) / f64::from(lh))
        }
        _ => (1.0, 1.0),
    };
    let stroke = ((f64::from(options.base_stroke.max(1)) * (sx + sy) / 2.0).round() as i32).max(1);

    // (badge number, physical bounds); culled, then painted largest-first (stable).
    let items: Vec<(usize, BBox)> = elements
        .iter()
        .enumerate()
        .map(|(idx, el)| {
            let num = el
                .element_ref
                .strip_prefix("@e")
                .and_then(|s| s.parse::<usize>().ok())
                .unwrap_or(idx + 1);
            let b = if (sx - 1.0).abs() < f64::EPSILON && (sy - 1.0).abs() < f64::EPSILON {
                el.bounds
            } else {
                scale_bbox(el.bounds, sx, sy)
            };
            (num, b)
        })
        .filter(|(_, b)| !options.cull_offscreen || !is_offscreen(b, iw, ih))
        .collect();
    let order = som_paint_order(&items.iter().map(|(_, b)| *b).collect::<Vec<_>>());
    let items: Vec<(usize, BBox)> = order.into_iter().map(|i| items[i]).collect();

    let mut placed: Vec<(i32, i32, i32, i32)> = Vec::with_capacity(items.len());
    for (num, b) in items {
        let tag = format!("{num:04}");
        stroke_rect(&mut img, b.x, b.y, b.x2(), b.y2(), stroke, SOM_COBALT_LINE);

        let candidates = badge_candidates(&b, badge_w, badge_h);
        let mut rect = clamp_label_rect(candidates[0].0, candidates[0].1, badge_w, badge_h, iw, ih);
        for cand in candidates {
            let cand_rect = clamp_label_rect(cand.0, cand.1, badge_w, badge_h, iw, ih);
            if !placed.iter().any(|p| rects_overlap(*p, cand_rect)) {
                rect = cand_rect;
                break;
            }
        }
        placed.push(rect);
        fill_rect(&mut img, rect.0, rect.1, rect.2, rect.3, SOM_COBALT);
        draw_ascii_text(
            &mut img,
            font.as_ref(),
            &tag,
            rect.0 + 4,
            rect.1 + 2,
            badge_font_px,
            SOM_WHITE,
        );
    }

    let mut out = Vec::new();
    DynamicImage::ImageRgba8(img).write_to(&mut Cursor::new(&mut out), ImageFormat::Png)?;
    Ok(out)
}

/// Clamp a label rectangle of `label_w x label_h` anchored at `(x, y)` fully inside a
/// `width x height` image, returning inclusive `(x0, y0, x1, y1)` pixel corners.
pub fn clamp_label_rect(
    x: i32,
    y: i32,
    label_w: i32,
    label_h: i32,
    width: u32,
    height: u32,
) -> (i32, i32, i32, i32) {
    let x0 = x.clamp(0, (width as i32 - label_w).max(0));
    let y0 = y.clamp(0, (height as i32 - label_h).max(0));
    (x0, y0, x0 + label_w - 1, y0 + label_h - 1)
}

/// Overlay a translucent pixel coordinate grid (`grid_step` px spacing, minimum `40`).
///
/// Major lines are cyan and labeled `x=<px>` / `y=<px>`; labels are clamped to stay inside the
/// image. Thinner, warmer amber accent lines mark the midpoint between adjacent major lines.
pub fn draw_coordinate_grid(png_bytes: &[u8], grid_step: u32) -> VisionResult<Vec<u8>> {
    let step = grid_step.max(40);
    let mut img = image::load_from_memory(png_bytes)?.to_rgba8();
    let font = load_mono_font();
    let line_color = Rgba([0, 212, 255, 110]);
    let accent_color = Rgba([255, 170, 40, 60]);
    let label_bg = Rgba([0, 0, 0, 150]);
    let (w, h) = (img.width(), img.height());
    let font_px = 14.0f32;
    let char_w = 9; // advance + padding per label character (monospace)
    let label_h = 20;

    // Midpoint accent lines first so major lines/labels draw on top. Since `step >= 40`,
    // `half + k * step` never coincides with a major line.
    let half = (step / 2).max(1);
    let mut x = half;
    while x < w {
        fill_rect(&mut img, x as i32, 0, x as i32, h as i32 - 1, accent_color);
        x += step;
    }
    let mut y = half;
    while y < h {
        fill_rect(&mut img, 0, y as i32, w as i32 - 1, y as i32, accent_color);
        y += step;
    }

    let mut x = step;
    while x < w {
        fill_rect(&mut img, x as i32, 0, x as i32, h as i32 - 1, line_color);
        let text = format!("x={x}");
        let label_w = text.len() as i32 * char_w + 6;
        let (x0, y0, x1, y1) = clamp_label_rect(x as i32 + 2, 4, label_w, label_h, w, h);
        fill_rect(&mut img, x0, y0, x1, y1, label_bg);
        draw_ascii_text(
            &mut img,
            font.as_ref(),
            &text,
            x0 + 3,
            y0 + 2,
            font_px,
            SOM_WHITE,
        );
        x += step;
    }
    let mut y = step;
    while y < h {
        fill_rect(&mut img, 0, y as i32, w as i32 - 1, y as i32, line_color);
        let text = format!("y={y}");
        let label_w = text.len() as i32 * char_w + 6;
        let (x0, y0, x1, y1) = clamp_label_rect(4, y as i32 + 2, label_w, label_h, w, h);
        fill_rect(&mut img, x0, y0, x1, y1, label_bg);
        draw_ascii_text(
            &mut img,
            font.as_ref(),
            &text,
            x0 + 3,
            y0 + 2,
            font_px,
            SOM_WHITE,
        );
        y += step;
    }

    let mut out = Vec::new();
    DynamicImage::ImageRgba8(img).write_to(&mut Cursor::new(&mut out), ImageFormat::Png)?;
    Ok(out)
}

/// Crop `region` and optionally scale longest edge to `max_dim`, returning PNG bytes.
pub fn transform_png(
    png_bytes: &[u8],
    region: Option<RegionCrop>,
    max_dim: Option<u32>,
) -> VisionResult<(Vec<u8>, u32, u32)> {
    let mut img = image::load_from_memory(png_bytes)?;
    if let Some(r) = region {
        let (w, h) = img.dimensions();
        if r.x >= w || r.y >= h || r.width == 0 || r.height == 0 {
            return Err(VisionError::InvalidArgs(format!(
                "Crop region {r:?} out of image bounds {w}x{h}."
            )));
        }
        let cw = r.width.min(w - r.x);
        let ch = r.height.min(h - r.y);
        img = img.crop_imm(r.x, r.y, cw, ch);
    }
    if let Some(limit) = max_dim {
        let (w, h) = img.dimensions();
        let longest = w.max(h);
        if limit > 0 && longest > limit {
            let scale = f64::from(limit) / f64::from(longest);
            let nw = (f64::from(w) * scale).round().max(1.0) as u32;
            let nh = (f64::from(h) * scale).round().max(1.0) as u32;
            img = img.resize_exact(nw, nh, FilterType::Triangle);
        }
    }
    let (fw, fh) = img.dimensions();
    let mut out = Vec::new();
    img.write_to(&mut Cursor::new(&mut out), ImageFormat::Png)?;
    Ok((out, fw, fh))
}

/// Encode PNG bytes into a compact MCP inline image block (default JPEG `max_dim=1024, q=82`).
///
/// Thin wrapper over [`encode_inline_image_sized`] that discards the encoded dimensions.
pub fn encode_inline_image(
    png_bytes: &[u8],
    format: Option<&str>,
    max_dim: Option<u32>,
    quality: Option<u8>,
) -> VisionResult<InlineImageBlock> {
    encode_inline_image_sized(png_bytes, format, max_dim, quality).map(|(block, _, _)| block)
}

/// Decode `png_bytes` **once**, downscale so the longest edge is `<= max_dim`, and encode directly
/// to JPEG (or PNG when `format == "png"`) with no intermediate PNG round-trip.
///
/// Returns `(block, width, height)` where `width`/`height` are the dimensions of the encoded image.
pub fn encode_inline_image_sized(
    png_bytes: &[u8],
    format: Option<&str>,
    max_dim: Option<u32>,
    quality: Option<u8>,
) -> VisionResult<(InlineImageBlock, u32, u32)> {
    let img = image::load_from_memory(png_bytes)?;
    encode_dynamic_inline_image(img, format, max_dim, quality)
}

/// Same as [`encode_inline_image_sized`] returning raw encoded bytes + MIME type so callers that
/// also persist the image or report `size_bytes` avoid a wasted Base64 decode round-trip.
pub fn encode_inline_image_bytes(
    png_bytes: &[u8],
    format: Option<&str>,
    max_dim: Option<u32>,
    quality: Option<u8>,
) -> VisionResult<(Vec<u8>, String, u32, u32)> {
    let img = image::load_from_memory(png_bytes)?;
    encode_dynamic_inline_image_bytes(img, format, max_dim, quality)
}

/// Downscale and encode a tightly packed RGB24 buffer directly to JPEG/PNG bytes (zero PNG decode).
pub fn encode_rgb24_inline_image_bytes(
    rgb: &[u8],
    width: u32,
    height: u32,
    format: Option<&str>,
    max_dim: Option<u32>,
    quality: Option<u8>,
) -> VisionResult<(Vec<u8>, String, u32, u32)> {
    let rgb_img = image::RgbImage::from_raw(width, height, rgb.to_vec()).ok_or_else(|| {
        crate::error::VisionError::InvalidArgs(format!(
            "Invalid RGB24 buffer length {} for {width}x{height}",
            rgb.len()
        ))
    })?;
    encode_dynamic_inline_image_bytes(DynamicImage::ImageRgb8(rgb_img), format, max_dim, quality)
}

/// Same as [`encode_dynamic_inline_image`] returning raw encoded bytes + MIME type.
pub fn encode_dynamic_inline_image_bytes(
    mut img: DynamicImage,
    format: Option<&str>,
    max_dim: Option<u32>,
    quality: Option<u8>,
) -> VisionResult<(Vec<u8>, String, u32, u32)> {
    let fmt = format
        .unwrap_or(DEFAULT_INLINE_IMAGE_FORMAT)
        .trim()
        .to_ascii_lowercase();
    let limit = max_dim.unwrap_or(DEFAULT_INLINE_IMAGE_MAX_DIM);
    let q = quality
        .unwrap_or(DEFAULT_INLINE_IMAGE_QUALITY)
        .clamp(10, 100);

    let (w, h) = img.dimensions();
    let longest = w.max(h);
    if limit > 0 && longest > limit {
        let scale = f64::from(limit) / f64::from(longest);
        let nw = (f64::from(w) * scale).round().max(1.0) as u32;
        let nh = (f64::from(h) * scale).round().max(1.0) as u32;
        img = img.resize_exact(nw, nh, FilterType::Triangle);
    }
    let (fw, fh) = img.dimensions();

    if fmt == "png" {
        let mut out = Vec::new();
        img.write_to(&mut Cursor::new(&mut out), ImageFormat::Png)?;
        return Ok((out, "image/png".into(), fw, fh));
    }

    let rgb = DynamicImage::ImageRgb8(img.to_rgb8());
    let mut jpg = Vec::new();
    let mut enc = JpegEncoder::new_with_quality(&mut jpg, q);
    enc.encode_image(&rgb)?;
    Ok((jpg, "image/jpeg".into(), fw, fh))
}

/// Same as [`encode_inline_image_sized`] for an already-decoded image (zero decode cost).
pub fn encode_dynamic_inline_image(
    img: DynamicImage,
    format: Option<&str>,
    max_dim: Option<u32>,
    quality: Option<u8>,
) -> VisionResult<(InlineImageBlock, u32, u32)> {
    let (bytes, mime_type, fw, fh) =
        encode_dynamic_inline_image_bytes(img, format, max_dim, quality)?;
    Ok((
        InlineImageBlock {
            block_type: "image".into(),
            data: B64.encode(&bytes),
            mime_type,
        },
        fw,
        fh,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn draws_som_badges_grid_and_encodes_inline_jpeg() {
        let img = RgbaImage::from_pixel(400, 800, Rgba([245, 245, 245, 255]));
        let mut raw_png = Vec::new();
        DynamicImage::ImageRgba8(img)
            .write_to(&mut Cursor::new(&mut raw_png), ImageFormat::Png)
            .unwrap();

        let elems = vec![UiElement {
            element_ref: "@e1".into(),
            label: "Settings".into(),
            role: "button".into(),
            source: "helper_dex".into(),
            bounds: BBox::new(40, 100, 200, 60),
            center: (140, 130),
            resource_id: None,
            package: None,
            clickable: true,
            enabled: true,
            confidence: None,
            focused: false,
            selected: false,
            checked: false,
        }];
        let som_png = draw_som_markup(&raw_png, &elems).unwrap();
        assert_eq!(&som_png[..8], b"\x89PNG\r\n\x1a\n");
        let grid_png = draw_coordinate_grid(&som_png, 200).unwrap();
        assert_eq!(&grid_png[..8], b"\x89PNG\r\n\x1a\n");

        let block = encode_inline_image(&grid_png, Some("jpeg"), Some(512), Some(80)).unwrap();
        assert_eq!(block.mime_type, "image/jpeg");
        assert!(!block.data.is_empty());
    }

    fn blank_png(w: u32, h: u32) -> Vec<u8> {
        let img = RgbaImage::from_pixel(w, h, Rgba([245, 245, 245, 255]));
        let mut out = Vec::new();
        DynamicImage::ImageRgba8(img)
            .write_to(&mut Cursor::new(&mut out), ImageFormat::Png)
            .unwrap();
        out
    }

    fn elem(n: usize, x: i32, y: i32, w: i32, h: i32) -> UiElement {
        UiElement {
            element_ref: format!("@e{n}"),
            label: format!("e{n}"),
            role: "button".into(),
            source: "ax".into(),
            bounds: BBox::new(x, y, w, h),
            center: (x + w / 2, y + h / 2),
            clickable: true,
            enabled: true,
            ..UiElement::default()
        }
    }

    fn decode(png: &[u8]) -> RgbaImage {
        image::load_from_memory(png).unwrap().to_rgba8()
    }

    #[test]
    fn som_culls_offscreen_boxes_but_keeps_visible_ones() {
        let raw = blank_png(200, 400);
        let baseline = decode(&draw_som_markup(&raw, &[]).unwrap());
        let off = [
            elem(1, 500, 10, 50, 50),
            elem(2, -80, 10, 50, 50),
            elem(3, 10, 900, 50, 50),
            elem(4, 10, -90, 50, 50),
        ];
        let culled = decode(&draw_som_markup(&raw, &off).unwrap());
        assert_eq!(culled, baseline, "off-screen boxes must draw nothing");

        // Same boxes with culling disabled are clipped but may still paint partial edges only
        // when intersecting; fully outside boxes still paint nothing (fill_rect clips).
        let vis = [elem(5, 20, 100, 100, 60)];
        let drawn = decode(&draw_som_markup(&raw, &vis).unwrap());
        assert_ne!(drawn, baseline);
        // Partially visible box is kept.
        let partial = [elem(6, 150, 350, 120, 120)];
        assert_ne!(decode(&draw_som_markup(&raw, &partial).unwrap()), baseline);

        assert!(is_offscreen(&BBox::new(200, 0, 10, 10), 200, 400));
        assert!(is_offscreen(&BBox::new(-10, 0, 10, 10), 200, 400));
        assert!(!is_offscreen(&BBox::new(-9, 0, 10, 10), 200, 400));
        assert!(!is_offscreen(&BBox::new(199, 399, 10, 10), 200, 400));
    }

    #[test]
    fn som_rescales_logical_bounds_and_stroke_to_physical_pixels() {
        let raw = blank_png(200, 400);
        // Logical space is half-size: box (10,50)-(30,90) => physical (20,100)-(60,180), stroke 4.
        let el = [elem(1, 10, 50, 20, 40)];
        let opts = SomOptions {
            logical_size: Some((100, 200)),
            ..SomOptions::default()
        };
        let img = decode(&draw_som_markup_with_options(&raw, &el, opts).unwrap());
        let bg = Rgba([245, 245, 245, 255]);
        // Right edge stroke (4px wide => x 57..=60) at mid height is painted...
        for x in 57..=60 {
            assert_ne!(*img.get_pixel(x, 140), bg, "stroke x={x}");
        }
        // ...but just inside and outside is not.
        assert_eq!(*img.get_pixel(55, 140), bg);
        assert_eq!(*img.get_pixel(63, 140), bg);
        // Without rescaling the box sits at (10..30) and stroke is 2px.
        let unscaled = decode(&draw_som_markup(&raw, &el).unwrap());
        assert_eq!(*unscaled.get_pixel(58, 140), bg);
        assert_ne!(*unscaled.get_pixel(29, 70), bg);

        let b = scale_bbox(BBox::new(10, 50, 20, 40), 2.0, 2.0);
        assert_eq!(b, BBox::new(20, 100, 40, 80));
        // Tiny box keeps >= 1px extent.
        assert_eq!(scale_bbox(BBox::new(3, 3, 1, 1), 0.2, 0.2).width, 1);
    }

    #[test]
    fn som_logical_culling_uses_physical_viewport() {
        let raw = blank_png(200, 400);
        let baseline = decode(&draw_som_markup(&raw, &[]).unwrap());
        let opts = SomOptions {
            logical_size: Some((100, 200)),
            ..SomOptions::default()
        };
        // Logical x=120 => physical 240 > 200 => culled.
        let el = [elem(1, 120, 10, 20, 20)];
        let out = decode(&draw_som_markup_with_options(&raw, &el, opts).unwrap());
        assert_eq!(out, baseline);
    }

    #[test]
    fn som_paint_order_is_descending_area_and_stable() {
        let boxes = [
            BBox::new(0, 0, 10, 10),   // 100
            BBox::new(0, 0, 100, 100), // 10000
            BBox::new(0, 0, 10, 10),   // 100 (tie, later)
            BBox::new(0, 0, 50, 50),   // 2500
        ];
        assert_eq!(som_paint_order(&boxes), vec![1, 3, 0, 2]);
        assert!(som_paint_order(&[]).is_empty());
    }

    #[test]
    fn badge_candidates_include_bottom_right_fifth_slot() {
        let b = BBox::new(100, 200, 300, 120);
        let c = badge_candidates(&b, 50, 30);
        assert_eq!(c.len(), 5);
        assert_eq!(c[0], (100, 170));
        assert_eq!(c[1], (100, 200));
        assert_eq!(c[2], (350, 200));
        assert_eq!(c[3], (100, 290));
        assert_eq!(c[4], (350, 290));
        // Clamped at the origin for boxes near the top-left corner.
        let c0 = badge_candidates(&BBox::new(0, 0, 20, 10), 50, 30);
        assert_eq!(c0[0], (0, 0));
        assert_eq!(c0[4], (0, 0));
    }

    #[test]
    fn grid_label_rect_is_clamped_inside_image() {
        // Near the right edge the label shifts left to stay inside.
        assert_eq!(
            clamp_label_rect(190, 4, 40, 20, 200, 400),
            (160, 4, 199, 23)
        );
        // Near the bottom edge it shifts up.
        assert_eq!(
            clamp_label_rect(4, 395, 40, 20, 200, 400),
            (4, 380, 43, 399)
        );
        // Negative anchors clamp to 0; oversized labels pin to 0.
        assert_eq!(clamp_label_rect(-5, -5, 40, 20, 200, 400), (0, 0, 39, 19));
        assert_eq!(clamp_label_rect(10, 10, 300, 20, 200, 400).0, 0);
    }

    #[test]
    fn grid_draws_major_and_midpoint_accent_lines() {
        let raw = blank_png(300, 300);
        let bg = Rgba([245, 245, 245, 255]);
        let out = decode(&draw_coordinate_grid(&raw, 100).unwrap());
        // Major line at x=100 (cyan-tinted: red channel drops a lot).
        let major = *out.get_pixel(100, 225);
        assert!(major[0] < 200 && major[2] > 200, "major {major:?}");
        // Midpoint accent line at x=50 is warm (red/green high, blue lower than bg) and fainter.
        let accent = *out.get_pixel(50, 225);
        assert_ne!(accent, bg);
        assert!(
            accent[2] < bg[2] && accent[0] >= accent[2],
            "accent {accent:?}"
        );
        assert!(major[0] < accent[0]);
        // Midpoint at x=250 exists too (50 + 200) while x=150 and x=250 are accents not majors.
        assert_ne!(*out.get_pixel(150, 225), bg);
        // Off-line pixel unchanged.
        assert_eq!(*out.get_pixel(75, 225), bg);
        // Labels are clamped: nothing panics on a grid whose labels would overflow the edge.
        let narrow = blank_png(130, 90);
        let g = decode(&draw_coordinate_grid(&narrow, 40).unwrap());
        assert_eq!((g.width(), g.height()), (130, 90));
    }

    #[test]
    fn grid_labels_use_axis_prefixes_in_fallback_glyphs() {
        // The built-in 5x7 fallback font must render `=`, `X` and `Y` (not blank glyphs).
        assert_ne!(glyph_5x7('='), [0u8; 7]);
        assert_ne!(glyph_5x7('x'), [0u8; 7]);
        assert_ne!(glyph_5x7('y'), [0u8; 7]);
    }

    #[test]
    fn inline_image_sized_returns_dimensions_and_encodes_jpeg_directly() {
        let raw = blank_png(400, 800);
        let (block, w, h) = encode_inline_image_sized(&raw, None, Some(200), Some(70)).unwrap();
        assert_eq!((w, h), (100, 200));
        assert_eq!(block.mime_type, "image/jpeg");
        let bytes = B64.decode(&block.data).unwrap();
        assert_eq!(&bytes[..2], &[0xFF, 0xD8]);
        let decoded = image::load_from_memory(&bytes).unwrap();
        assert_eq!(decoded.dimensions(), (100, 200));

        // No downscale when already within the limit; PNG passthrough keeps format + size.
        let (png_block, pw, ph) =
            encode_inline_image_sized(&raw, Some("PNG"), Some(1024), None).unwrap();
        assert_eq!((pw, ph), (400, 800));
        assert_eq!(png_block.mime_type, "image/png");
        let png_bytes = B64.decode(&png_block.data).unwrap();
        assert_eq!(&png_bytes[..8], b"\x89PNG\r\n\x1a\n");

        // Wrapper agrees with the sized helper.
        let wrapped = encode_inline_image(&raw, None, Some(200), Some(70)).unwrap();
        assert_eq!(wrapped, block);
        assert!(encode_inline_image_sized(b"junk", None, None, None).is_err());
    }

    #[test]
    fn dynamic_inline_image_drops_alpha_for_jpeg() {
        let img = DynamicImage::ImageRgba8(RgbaImage::from_pixel(64, 32, Rgba([10, 20, 30, 0])));
        let (block, w, h) =
            encode_dynamic_inline_image(img, Some("jpg"), Some(0), Some(90)).unwrap();
        assert_eq!((w, h), (64, 32));
        assert_eq!(block.mime_type, "image/jpeg");
    }

    #[test]
    fn som_clamps_partially_offscreen_left_top_badges_and_checks_clamped_overlap() {
        // Element extends far past the left/top edges (b.x < -badge_w), yet remains partially on-screen.
        let raw = blank_png(240, 240);
        let e1 = elem(1, -100, -100, 160, 160);
        let out_single = decode(&draw_som_markup(&raw, std::slice::from_ref(&e1)).unwrap());
        // Badge is clamped into (0..badge_w, 0..badge_h): must draw SOM_COBALT background pixels!
        let mut cobalt_top_left = 0usize;
        for y in 0..19u32 {
            for x in 0..40u32 {
                if *out_single.get_pixel(x, y) == SOM_COBALT {
                    cobalt_top_left += 1;
                }
            }
        }
        assert!(
            cobalt_top_left > 100,
            "expected clamped cobalt badge background at top-left, got only {cobalt_top_left} pixels"
        );

        // Second partially off-screen element whose first candidates also clamp to (0, 0) must
        // detect the overlap on clamped coords and pick a non-overlapping candidate (e.g. inside bottom-left/right).
        let e2 = elem(2, -90, -90, 155, 160);
        let out_two = decode(&draw_som_markup(&raw, &[e1, e2]).unwrap());
        let mut cobalt_lower = 0usize;
        for y in 40..80u32 {
            for x in 0..80u32 {
                if *out_two.get_pixel(x, y) == SOM_COBALT {
                    cobalt_lower += 1;
                }
            }
        }
        assert!(
            cobalt_lower > 100,
            "expected second badge at a non-overlapping clamped slot, got {cobalt_lower} cobalt pixels"
        );
    }

    #[test]
    fn encode_rgb24_inline_image_bytes_scales_and_validates() {
        let mut rgb = vec![0u8; 800 * 1600 * 3];
        for px in rgb.as_chunks_mut::<3>().0 {
            px[0] = 40;
            px[1] = 120;
            px[2] = 220;
        }
        let (jpg, mime, fw, fh) =
            encode_rgb24_inline_image_bytes(&rgb, 800, 1600, Some("jpeg"), Some(720), Some(75))
                .unwrap();
        assert_eq!(mime, "image/jpeg");
        assert_eq!((fw, fh), (360, 720));
        assert!(jpg.starts_with(&[0xFF, 0xD8]), "expected JPEG SOI header");

        let (png_bytes, pmime, pw, ph) =
            encode_rgb24_inline_image_bytes(&rgb, 800, 1600, Some("png"), Some(400), None).unwrap();
        assert_eq!(pmime, "image/png");
        assert_eq!((pw, ph), (200, 400));
        assert!(png_bytes.starts_with(&[0x89, b'P', b'N', b'G']));

        assert!(encode_rgb24_inline_image_bytes(&[0u8; 12], 10, 10, None, None, None).is_err());
    }

    #[test]
    fn scale_bbox_sat_and_nonfinite() {
        let nan = scale_bbox(BBox::new(10, 10, 20, 20), f64::NAN, f64::NAN);
        assert_eq!(nan, BBox::new(0, 0, 1, 1));
        let inf = scale_bbox(BBox::new(i32::MAX, 0, 10, 10), f64::INFINITY, 1.0);
        let _ = (inf.x, inf.width);
        let huge = scale_bbox(BBox::new(1_000_000, 1_000_000, 100, 100), 1e30, 1e30);
        assert_eq!((huge.x, huge.y), (i32::MAX, i32::MAX));
        assert!(is_offscreen(&BBox::new(i32::MAX, i32::MAX, i32::MAX, 1), u32::MAX, u32::MAX));
        assert!(!is_offscreen(&BBox::new(0, 0, 10, 10), 100, 100));
        assert!(is_offscreen(&BBox::new(-5, -5, 3, 3), 100, 100));
    }

    #[test]
    fn encoders_reject_garbage_and_zero() {
        assert!(encode_inline_image(&[], None, None, None).is_err());
        assert!(encode_inline_image(b"junk", None, None, None).is_err());
        assert!(encode_rgb24_inline_image_bytes(&[], 0, 0, None, None, None).is_err());
        assert!(encode_rgb24_inline_image_bytes(&[0u8; 3], 1, 1, Some("png"), Some(0), None).is_ok());
        assert!(transform_png(b"junk", None, None).is_err());
        assert!(draw_coordinate_grid(b"junk", 40).is_err());
        assert!(draw_som_markup(&[], &[]).is_err());
        let good = blank_png(32, 32);
        assert!(transform_png(&good, Some(RegionCrop { x: 9999, y: 0, width: 5, height: 5 }), None).is_err());
        assert!(transform_png(&good, Some(RegionCrop { x: 0, y: 0, width: 0, height: 5 }), None).is_err());
        let (out, w, h) = transform_png(&good, Some(RegionCrop { x: 30, y: 30, width: u32::MAX, height: u32::MAX }), None).unwrap();
        assert_eq!((w, h), (2, 2));
        assert!(out.starts_with(b"\x89PNG"));
    }
}
