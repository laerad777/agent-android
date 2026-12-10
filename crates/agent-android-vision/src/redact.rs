//! Coordinated visual screenshot PII masking: paints solid opaque privacy boxes over
//! privacy-flagged bounding regions BEFORE cropping, SoM badge drawing, or inline JPEG encoding.

use std::io::Cursor;

use image::codecs::png::{CompressionType, FilterType as PngFilter, PngEncoder};
use image::{ColorType, ImageEncoder, Rgb};

use crate::error::VisionResult;
use crate::ocr::BBox;

const PRIVACY_FILL: Rgb<u8> = Rgb([20, 24, 34]);
const PRIVACY_BORDER: Rgb<u8> = Rgb([58, 92, 255]);

/// Mask all `regions` on `png_bytes` with solid opaque boxes (plus 4px safety padding).
/// Returns the original bytes untouched when `regions` is empty.
pub fn mask_png_regions(png_bytes: &[u8], regions: &[BBox]) -> VisionResult<Vec<u8>> {
    if regions.is_empty() || png_bytes.is_empty() {
        return Ok(png_bytes.to_vec());
    }
    let mut img = image::load_from_memory(png_bytes)?.to_rgb8();
    let (w, h) = img.dimensions();
    let pad = 4i32;

    for r in regions {
        if r.width <= 0 || r.height <= 0 {
            continue;
        }
        let wi = i64::from(w.min(i32::MAX as u32));
        let hi = i64::from(h.min(i32::MAX as u32));
        let x1 = (i64::from(r.x) - i64::from(pad)).clamp(0, (wi - 1).max(0)) as u32;
        let y1 = (i64::from(r.y) - i64::from(pad)).clamp(0, (hi - 1).max(0)) as u32;
        let x2 = (i64::from(r.x) + i64::from(r.width) + i64::from(pad)).clamp(0, wi) as u32;
        let y2 = (i64::from(r.y) + i64::from(r.height) + i64::from(pad)).clamp(0, hi) as u32;
        if x2 <= x1 || y2 <= y1 {
            continue;
        }
        for y in y1..y2 {
            for x in x1..x2 {
                let is_border = x == x1 || x + 1 == x2 || y == y1 || y + 1 == y2;
                img.put_pixel(
                    x,
                    y,
                    if is_border {
                        PRIVACY_BORDER
                    } else {
                        PRIVACY_FILL
                    },
                );
            }
        }
    }

    let mut out = Vec::with_capacity(png_bytes.len());
    {
        let enc = PngEncoder::new_with_quality(
            Cursor::new(&mut out),
            CompressionType::Fast,
            PngFilter::Adaptive,
        );
        enc.write_image(img.as_raw(), w, h, ColorType::Rgb8.into())?;
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use image::RgbImage;

    #[test]
    fn masks_flagged_pii_bounding_boxes_opaquely() {
        let mut src = RgbImage::from_pixel(100, 100, Rgb([240, 240, 240]));
        src.put_pixel(30, 30, Rgb([255, 0, 0]));
        let mut png = Vec::new();
        {
            let enc = PngEncoder::new(Cursor::new(&mut png));
            enc.write_image(src.as_raw(), 100, 100, ColorType::Rgb8.into())
                .unwrap();
        }
        let masked = mask_png_regions(&png, &[BBox::new(20, 20, 30, 20)]).unwrap();
        let decoded = image::load_from_memory(&masked).unwrap().to_rgb8();
        assert_eq!(*decoded.get_pixel(30, 30), PRIVACY_FILL);
        assert_eq!(*decoded.get_pixel(5, 5), Rgb([240, 240, 240]));
    }

    #[test]
    fn empty_and_garbage_never_panic_and_roundtrip() {
        assert_eq!(mask_png_regions(&[], &[BBox::new(0, 0, 10, 10)]).unwrap(), Vec::<u8>::new());
        let mut src = RgbImage::from_pixel(20, 20, Rgb([200, 200, 200]));
        let mut png = Vec::new();
        { let enc = PngEncoder::new(Cursor::new(&mut png)); enc.write_image(src.as_raw(), 20, 20, ColorType::Rgb8.into()).unwrap(); }
        assert_eq!(mask_png_regions(&png, &[]).unwrap(), png);
        assert!(mask_png_regions(b"garbage", &[BBox::new(0, 0, 5, 5)]).is_err());
        src.put_pixel(10, 10, Rgb([255, 0, 0]));
        let orig = mask_png_regions(&png, &[BBox::new(0, 0, 0, 0)]).unwrap();
        assert_eq!(image::load_from_memory(&orig).unwrap().to_rgb8().get_pixel(10, 10), &Rgb([200, 200, 200]));
    }

    #[test]
    fn extreme_regions_saturate_without_panic() {
        let mut src = RgbImage::from_pixel(50, 50, Rgb([240, 240, 240]));
        src.put_pixel(25, 25, Rgb([255, 0, 0]));
        let mut png = Vec::new();
        { let enc = PngEncoder::new(Cursor::new(&mut png)); enc.write_image(src.as_raw(), 50, 50, ColorType::Rgb8.into()).unwrap(); }
        for r in [BBox::new(i32::MAX, i32::MAX, i32::MAX, i32::MAX), BBox::new(i32::MIN, i32::MIN, 10, 10), BBox::new(-1000, -1000, 2000, 2000), BBox::new(0, 0, i32::MAX, i32::MAX)] {
            let out = mask_png_regions(&png, &[r]).unwrap();
            let decoded = image::load_from_memory(&out).unwrap().to_rgb8();
            assert_eq!(decoded.dimensions(), (50, 50));
        }
        let whole = mask_png_regions(&png, &[BBox::new(-1000, -1000, 2000, 2000)]).unwrap();
        let decoded = image::load_from_memory(&whole).unwrap().to_rgb8();
        assert_eq!(*decoded.get_pixel(25, 25), PRIVACY_FILL);
    }
}
