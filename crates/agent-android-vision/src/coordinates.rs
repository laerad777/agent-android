//! Coordinate space transforms across `pixel`, `point`/`dp`, `normalized` (`0..1`),
//! `vlm1000` (`0..1000`), and `hid` (`0..65535`), plus 4-orientation logical<->physical transforms.

use serde::{Deserialize, Serialize};

use crate::error::{VisionError, VisionResult};

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CoordinateSpace {
    #[default]
    Pixel,
    Point,
    Dp,
    Normalized,
    Vlm1000,
    Hid,
}

impl CoordinateSpace {
    pub fn parse(raw: &str) -> VisionResult<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "pixel" | "px" => Ok(Self::Pixel),
            "point" | "pt" => Ok(Self::Point),
            "dp" | "dip" => Ok(Self::Dp),
            "normalized" | "norm" => Ok(Self::Normalized),
            "vlm1000" | "1000" | "0..1000" | "999" | "0..999" => Ok(Self::Vlm1000),
            "hid" => Ok(Self::Hid),
            other => Err(VisionError::InvalidArgs(format!(
                "Unsupported coord_space '{other}' (expected pixel|point|dp|normalized|vlm1000|hid)"
            ))),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct ScreenDimensions {
    pub width: u32,
    pub height: u32,
    pub density_dpi: u32,
}

impl ScreenDimensions {
    pub fn new(width: u32, height: u32, density_dpi: u32) -> Self {
        Self {
            width: width.max(1),
            height: height.max(1),
            density_dpi: density_dpi.max(1),
        }
    }

    pub fn scale(self) -> f64 {
        f64::from(self.density_dpi) / 160.0
    }

    /// Convert `(x, y)` in `space` into clamped physical display pixels.
    pub fn to_pixel(self, x: f64, y: f64, space: CoordinateSpace) -> VisionResult<(i32, i32)> {
        if !x.is_finite() || !y.is_finite() {
            return Err(VisionError::InvalidArgs(
                "Coordinates must be finite numbers.".into(),
            ));
        }
        let max_x = (self.width - 1) as i32;
        let max_y = (self.height - 1) as i32;
        let (px, py) = match space {
            CoordinateSpace::Pixel => (x.round() as i32, y.round() as i32),
            CoordinateSpace::Point | CoordinateSpace::Dp => {
                let s = self.scale();
                ((x * s).round() as i32, (y * s).round() as i32)
            }
            CoordinateSpace::Normalized => {
                if !(0.0..=1.0).contains(&x) || !(0.0..=1.0).contains(&y) {
                    return Err(VisionError::InvalidArgs(format!(
                        "Normalized coordinates must be within [0.0, 1.0], got ({x}, {y})."
                    )));
                }
                (
                    (x * f64::from(self.width)).round() as i32,
                    (y * f64::from(self.height)).round() as i32,
                )
            }
            CoordinateSpace::Vlm1000 => {
                if !(0.0..=1000.0).contains(&x) || !(0.0..=1000.0).contains(&y) {
                    return Err(VisionError::InvalidArgs(format!(
                        "VLM1000 coordinates must be within [0.0, 1000.0], got ({x}, {y})."
                    )));
                }
                (
                    ((x / 1000.0) * f64::from(self.width)).round() as i32,
                    ((y / 1000.0) * f64::from(self.height)).round() as i32,
                )
            }
            CoordinateSpace::Hid => (
                ((x.clamp(0.0, 65535.0) / 65535.0) * f64::from(self.width)).round() as i32,
                ((y.clamp(0.0, 65535.0) / 65535.0) * f64::from(self.height)).round() as i32,
            ),
        };
        Ok((px.clamp(0, max_x), py.clamp(0, max_y)))
    }
}

/// Transform a logical (rotated AX) point `(lx, ly)` into physical portrait display coordinates
/// given the physical portrait dimensions `(phys_w, phys_h)` and Android surface rotation
/// (`0`, `90`, `180`, `270` degrees — or surface enum `0..=3`).
pub fn logical_to_physical_point(
    lx: i32,
    ly: i32,
    phys_w: u32,
    phys_h: u32,
    rotation_deg: u16,
) -> (i32, i32) {
    let pw = phys_w.max(1) as i32;
    let ph = phys_h.max(1) as i32;
    let rot = match rotation_deg {
        1 | 90 => 90,
        2 | 180 => 180,
        3 | 270 => 270,
        _ => 0,
    };
    let (px, py) = match rot {
        90 => (pw - 1 - ly, lx),
        180 => (pw - 1 - lx, ph - 1 - ly),
        270 => (ly, ph - 1 - lx),
        _ => (lx, ly),
    };
    (px.clamp(0, pw - 1), py.clamp(0, ph - 1))
}

/// Inverse of `logical_to_physical_point`: map physical portrait `(px, py)` into logical rotated coords.
pub fn physical_to_logical_point(
    px: i32,
    py: i32,
    phys_w: u32,
    phys_h: u32,
    rotation_deg: u16,
) -> (i32, i32) {
    let pw = phys_w.max(1) as i32;
    let ph = phys_h.max(1) as i32;
    let rot = match rotation_deg {
        1 | 90 => 90,
        2 | 180 => 180,
        3 | 270 => 270,
        _ => 0,
    };
    match rot {
        90 => (py.clamp(0, ph - 1), (pw - 1 - px).clamp(0, pw - 1)),
        180 => (
            (pw - 1 - px).clamp(0, pw - 1),
            (ph - 1 - py).clamp(0, ph - 1),
        ),
        270 => ((ph - 1 - py).clamp(0, ph - 1), px.clamp(0, pw - 1)),
        _ => (px.clamp(0, pw - 1), py.clamp(0, ph - 1)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn converts_all_coordinate_spaces() {
        let dims = ScreenDimensions::new(1080, 2400, 320); // scale = 2.0
        assert_eq!(
            dims.to_pixel(100.0, 200.0, CoordinateSpace::Pixel).unwrap(),
            (100, 200)
        );
        assert_eq!(
            dims.to_pixel(100.0, 200.0, CoordinateSpace::Dp).unwrap(),
            (200, 400)
        );
        assert_eq!(
            dims.to_pixel(100.0, 200.0, CoordinateSpace::Point).unwrap(),
            (200, 400)
        );
        assert_eq!(
            dims.to_pixel(0.5, 0.5, CoordinateSpace::Normalized)
                .unwrap(),
            (540, 1200)
        );
        assert_eq!(
            dims.to_pixel(500.0, 250.0, CoordinateSpace::Vlm1000)
                .unwrap(),
            (540, 600)
        );
        assert_eq!(
            dims.to_pixel(32768.0, 32768.0, CoordinateSpace::Hid)
                .unwrap(),
            (540, 1200)
        );
    }

    #[test]
    fn roundtrips_four_orientation_logical_physical_transforms() {
        let (pw, ph) = (1080, 2400);
        for rot in [0u16, 90, 180, 270] {
            let (lx, ly) = (320, 480);
            let (px, py) = logical_to_physical_point(lx, ly, pw, ph, rot);
            let (rx, ry) = physical_to_logical_point(px, py, pw, ph, rot);
            assert_eq!((rx, ry), (lx, ly), "failed roundtrip at rotation {rot}");
        }
    }
}
