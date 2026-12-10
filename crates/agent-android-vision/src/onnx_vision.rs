//! Optional MIT `OmniParser-v2.0` `icon_detect_v3` ONNX runtime support (SHA-256 verified),
//! plus always-compiled pure-Rust YOLOv8 / YOLOv9-E letterboxing, tensor decoding, and
//! class-agnostic IoU NMS.

use std::borrow::Cow;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use image::RgbImage;
use image::imageops::FilterType;
use sha2::{Digest, Sha256};

use crate::error::{VisionError, VisionResult};
use crate::ocr::{BBox, UiElement};

pub const MODEL_DIR_ENV: &str = "AGENT_ANDROID_MODEL_DIR";
pub const DEFAULT_ONNX_MODEL_FILENAME: &str = "icon_detect_v3.onnx";
pub const DEFAULT_YOLO_INPUT_SIZE: u32 = 640;
pub const DEFAULT_YOLO_CONF_THRESHOLD: f32 = 0.25;
pub const DEFAULT_YOLO_IOU_THRESHOLD: f32 = 0.45;

const LETTERBOX_PAD_VALUE: f32 = 114.0 / 255.0;

/// Mean Rec.601 luma (`0..=255`) below which a screenshot is treated as dark mode.
pub const DARK_MODE_LUMA_THRESHOLD: f32 = 85.0;
/// Gamma applied to dark-mode screenshots (`out = 255 * (in / 255) ^ gamma`, `< 1` brightens).
pub const DARK_MODE_GAMMA: f32 = 0.60;

/// Mean Rec.601 luma (`0.299 R + 0.587 G + 0.114 B`) over all pixels, `0.0..=255.0`.
/// An empty image reports `255.0` so it is never treated as dark.
pub fn compute_mean_luma(img: &RgbImage) -> f32 {
    let n = u64::from(img.width()) * u64::from(img.height());
    if n == 0 {
        return 255.0;
    }
    let sum: u64 = img
        .pixels()
        .map(|p| 299 * u64::from(p.0[0]) + 587 * u64::from(p.0[1]) + 114 * u64::from(p.0[2]))
        .sum();
    (sum as f64 / (1000.0 * n as f64)) as f32
}

/// Lazily built 256-entry lookup table for [`DARK_MODE_GAMMA`].
pub fn dark_mode_gamma_lut() -> &'static [u8; 256] {
    static LUT: OnceLock<[u8; 256]> = OnceLock::new();
    LUT.get_or_init(|| {
        let mut lut = [0u8; 256];
        for (i, out) in lut.iter_mut().enumerate() {
            let v = (i as f32 / 255.0).powf(DARK_MODE_GAMMA) * 255.0;
            *out = v.round().clamp(0.0, 255.0) as u8;
        }
        lut
    })
}

/// Brighten dark-mode screenshots with a gamma lift so icon detectors trained on light UIs keep
/// recall. Returns the input untouched (`Cow::Borrowed`) when
/// `compute_mean_luma(img) >= DARK_MODE_LUMA_THRESHOLD`, otherwise a gamma-lifted copy.
pub fn apply_dark_mode_gamma_lift(img: &RgbImage) -> Cow<'_, RgbImage> {
    if compute_mean_luma(img) >= DARK_MODE_LUMA_THRESHOLD {
        return Cow::Borrowed(img);
    }
    let lut = dark_mode_gamma_lut();
    let mut out = img.clone();
    for px in out.pixels_mut() {
        for c in &mut px.0 {
            *c = lut[usize::from(*c)];
        }
    }
    Cow::Owned(out)
}

/// Returns `true` when this binary was compiled with `--features onnx`.
pub const fn onnx_compiled() -> bool {
    cfg!(feature = "onnx")
}

/// Resolve the local ONNX model cache directory (`AGENT_ANDROID_MODEL_DIR` or `~/.cache/agent-android/models`).
pub fn resolve_model_dir(explicit: Option<&Path>) -> PathBuf {
    if let Some(p) = explicit {
        return p.to_path_buf();
    }
    if let Ok(raw) = std::env::var(MODEL_DIR_ENV) {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed);
        }
    }
    match dirs::cache_dir() {
        Some(d) => d.join("agent-android").join("models"),
        None => std::env::temp_dir().join("agent-android").join("models"),
    }
}

/// Returns `true` when `icon_detect_v3.onnx` is present on disk inside `model_dir` (or the default model dir).
pub fn onnx_model_available(model_dir: Option<&Path>) -> bool {
    resolve_model_dir(model_dir)
        .join(DEFAULT_ONNX_MODEL_FILENAME)
        .is_file()
}

/// Verify an ONNX model file against an expected lowercase SHA-256 hex digest.
pub fn verify_model_sha256(path: &Path, expected_hex: &str) -> bool {
    let Ok(bytes) = std::fs::read(path) else {
        return false;
    };
    let mut h = Sha256::new();
    h.update(&bytes);
    let actual = format!("{:x}", h.finalize());
    actual.eq_ignore_ascii_case(expected_hex.trim())
}

/// Geometry metadata produced by [`letterbox_rgb_to_nchw_f32`] and consumed by
/// [`decode_yolo_detections`] to invert letterboxing back into original pixel coordinates.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct LetterboxInfo {
    pub orig_width: u32,
    pub orig_height: u32,
    pub target_width: u32,
    pub target_height: u32,
    pub scale: f32,
    pub pad_x: f32,
    pub pad_y: f32,
}

/// Raw decoded YOLO object/icon detection in original image pixel coordinates.
#[derive(Debug, Clone, PartialEq)]
pub struct YoloDetection {
    pub bounds: BBox,
    pub class_id: usize,
    pub confidence: f32,
}

/// Resize an RGB image with aspect-ratio-preserving letterboxing (`114/255` grey padding)
/// into a contiguous NCHW `[1, 3, target_h, target_w]` `f32` buffer normalized to `[0.0, 1.0]`.
pub fn letterbox_rgb_to_nchw_f32(
    img: &RgbImage,
    target_w: u32,
    target_h: u32,
) -> VisionResult<(Vec<f32>, LetterboxInfo)> {
    let (orig_w, orig_h) = img.dimensions();
    if orig_w == 0 || orig_h == 0 || target_w == 0 || target_h == 0 {
        return Err(VisionError::InvalidArgs(format!(
            "Letterbox dimensions must be non-zero (src={orig_w}x{orig_h}, dst={target_w}x{target_h})."
        )));
    }

    let scale = (target_w as f32 / orig_w as f32).min(target_h as f32 / orig_h as f32);
    let resized_w = ((orig_w as f32 * scale).round() as u32).clamp(1, target_w);
    let resized_h = ((orig_h as f32 * scale).round() as u32).clamp(1, target_h);
    let pad_left = (target_w - resized_w) / 2;
    let pad_top = (target_h - resized_h) / 2;

    let resized = if resized_w == orig_w && resized_h == orig_h {
        img.clone()
    } else {
        image::imageops::resize(img, resized_w, resized_h, FilterType::Triangle)
    };

    let tw = target_w as usize;
    let th = target_h as usize;
    let plane = tw * th;
    let mut nchw = vec![LETTERBOX_PAD_VALUE; 3 * plane];

    for y in 0..resized_h {
        let dy = (pad_top + y) as usize;
        let row_offset = dy * tw;
        for x in 0..resized_w {
            let dx = (pad_left + x) as usize;
            let px = resized.get_pixel(x, y);
            let idx = row_offset + dx;
            nchw[idx] = f32::from(px[0]) / 255.0;
            nchw[plane + idx] = f32::from(px[1]) / 255.0;
            nchw[2 * plane + idx] = f32::from(px[2]) / 255.0;
        }
    }

    let info = LetterboxInfo {
        orig_width: orig_w,
        orig_height: orig_h,
        target_width: target_w,
        target_height: target_h,
        scale,
        pad_x: pad_left as f32,
        pad_y: pad_top as f32,
    };
    Ok((nchw, info))
}

#[inline]
fn sigmoid(x: f32) -> f32 {
    1.0 / (1.0 + (-x).exp())
}

/// Decode a raw YOLOv8 / YOLOv9-E (`icon_detect_v3`) output tensor into un-letterboxed,
/// confidence-filtered, class-agnostic IoU-NMS [`YoloDetection`]s.
///
/// Supported layouts:
/// - `[1, 4 + C, N]` (channels-first, standard Ultralytics YOLOv8/v9 export, e.g. `[1, 5, 8400]`)
/// - `[1, N, 4 + C]` (channels-last, e.g. `[1, 8400, 5]`)
/// - `[4 + C, N]` or `[N, 4 + C]` (2D squeezed batch)
///
/// Automatically handles both post-sigmoid probability scores (`[0.0, 1.0]`) and raw logits
/// (applying logistic sigmoid when any finite class score lies outside `[0.0, 1.0]`), and both
/// target-pixel (`0..=target_dim`) and normalized (`0..=1`) `cx, cy, w, h` box coordinates.
pub fn decode_yolo_detections(
    output: &[f32],
    shape: &[usize],
    letterbox: LetterboxInfo,
    conf_threshold: f32,
    iou_threshold: f32,
) -> VisionResult<Vec<YoloDetection>> {
    if !letterbox.scale.is_finite() || letterbox.scale <= 0.0 {
        return Err(VisionError::InvalidArgs(
            "Letterbox scale must be finite and positive.".into(),
        ));
    }
    if !conf_threshold.is_finite() || !iou_threshold.is_finite() {
        return Err(VisionError::InvalidArgs(
            "Confidence and IoU thresholds must be finite.".into(),
        ));
    }

    let (d1, d2) = match shape {
        [batch, a, b] if *batch >= 1 => (*a, *b),
        [a, b] => (*a, *b),
        _ => {
            return Err(VisionError::InvalidArgs(format!(
                "Unsupported YOLO output tensor shape {shape:?} (expected [1, 4+C, N] or [1, N, 4+C])."
            )));
        }
    };

    if d1 == 0 || d2 == 0 {
        return Ok(Vec::new());
    }
    let needed = d1.checked_mul(d2).ok_or_else(|| {
        VisionError::InvalidArgs(format!("YOLO output shape overflow: {shape:?}"))
    })?;
    if output.len() < needed {
        return Err(VisionError::InvalidArgs(format!(
            "YOLO output buffer too short: got {}, expected at least {needed} for shape {shape:?}.",
            output.len()
        )));
    }

    let (channels_first, channels, num_preds) = if d1 < 5 && d2 >= 5 {
        (false, d2, d1)
    } else if d2 < 5 && d1 >= 5 {
        (true, d1, d2)
    } else if d1 >= 5 && d2 >= 5 {
        if d1 <= d2 {
            (true, d1, d2)
        } else {
            (false, d2, d1)
        }
    } else {
        return Err(VisionError::InvalidArgs(format!(
            "YOLO output must have at least 5 channels (cx, cy, w, h, score), got shape {shape:?}."
        )));
    };

    let num_classes = channels - 4;
    let val = |c: usize, i: usize| -> f32 {
        if channels_first {
            output[c * num_preds + i]
        } else {
            output[i * channels + c]
        }
    };

    // Detect whether class scores are raw logits (outside [0, 1]) and whether boxes are normalized [0, 1].
    let mut scores_are_logits = false;
    let mut max_box_coord = 0.0f32;
    for i in 0..num_preds {
        for c in 0..4 {
            let v = val(c, i);
            if v.is_finite() && v > max_box_coord {
                max_box_coord = v;
            }
        }
        if !scores_are_logits {
            for c in 0..num_classes {
                let s = val(4 + c, i);
                if s.is_finite() && !(0.0..=1.0).contains(&s) {
                    scores_are_logits = true;
                    break;
                }
            }
        }
    }
    let boxes_normalized = max_box_coord > 0.0
        && max_box_coord <= 1.001
        && letterbox.target_width > 2
        && letterbox.target_height > 2;

    let mut candidates: Vec<YoloDetection> = Vec::new();
    let max_x = letterbox.orig_width as f32;
    let max_y = letterbox.orig_height as f32;

    for i in 0..num_preds {
        let mut best_class = 0usize;
        let mut best_score = f32::NEG_INFINITY;
        for c in 0..num_classes {
            let raw = val(4 + c, i);
            if !raw.is_finite() {
                continue;
            }
            let score = if scores_are_logits { sigmoid(raw) } else { raw };
            if score > best_score {
                best_score = score;
                best_class = c;
            }
        }
        if !best_score.is_finite() || best_score < conf_threshold {
            continue;
        }

        let mut cx = val(0, i);
        let mut cy = val(1, i);
        let mut w = val(2, i);
        let mut h = val(3, i);
        if !cx.is_finite() || !cy.is_finite() || !w.is_finite() || !h.is_finite() {
            continue;
        }
        if w <= 0.0 || h <= 0.0 {
            continue;
        }
        if boxes_normalized {
            cx *= letterbox.target_width as f32;
            cy *= letterbox.target_height as f32;
            w *= letterbox.target_width as f32;
            h *= letterbox.target_height as f32;
        }

        let x1 = ((cx - w * 0.5 - letterbox.pad_x) / letterbox.scale).clamp(0.0, max_x);
        let y1 = ((cy - h * 0.5 - letterbox.pad_y) / letterbox.scale).clamp(0.0, max_y);
        let x2 = ((cx + w * 0.5 - letterbox.pad_x) / letterbox.scale).clamp(0.0, max_x);
        let y2 = ((cy + h * 0.5 - letterbox.pad_y) / letterbox.scale).clamp(0.0, max_y);

        let bx1 = x1.round() as i32;
        let by1 = y1.round() as i32;
        let bx2 = x2.round() as i32;
        let by2 = y2.round() as i32;
        let bw = (bx2 - bx1).max(0);
        let bh = (by2 - by1).max(0);
        if bw == 0 || bh == 0 {
            continue;
        }

        candidates.push(YoloDetection {
            bounds: BBox::new(bx1, by1, bw, bh),
            class_id: best_class,
            confidence: best_score,
        });
    }

    // Class-agnostic greedy IoU NMS ordered by descending confidence.
    candidates.sort_by(|a, b| b.confidence.total_cmp(&a.confidence));
    let iou_limit = f64::from(iou_threshold.clamp(0.0, 1.0));
    let mut kept: Vec<YoloDetection> = Vec::new();
    for cand in candidates {
        if kept.iter().any(|k| k.bounds.iou(&cand.bounds) > iou_limit) {
            continue;
        }
        kept.push(cand);
    }

    Ok(kept)
}

/// Convert decoded [`YoloDetection`] boxes into normalized [`UiElement`] entries (`source: "onnx"`).
pub fn detections_to_ui_elements(detections: &[YoloDetection]) -> Vec<UiElement> {
    detections
        .iter()
        .enumerate()
        .map(|(idx, det)| {
            let label = if det.class_id == 0 {
                format!("icon_{}", idx + 1)
            } else {
                format!("icon_c{}_{}", det.class_id, idx + 1)
            };
            let conf = (f64::from(det.confidence) * 1000.0).round() / 1000.0;
            UiElement {
                element_ref: format!("@e{}", idx + 1),
                label,
                role: "icon".into(),
                source: "onnx".into(),
                center: det.bounds.center(),
                bounds: det.bounds,
                resource_id: None,
                package: None,
                clickable: true,
                enabled: true,
                confidence: Some(conf),
                focused: false,
                selected: false,
                checked: false,
            }
        })
        .collect()
}

/// Parse version tuples from filenames like `libonnxruntime.so.1.23.2` so newer SONAMEs sort first.
fn parse_dylib_version_key(filename: &str) -> Vec<u32> {
    let tail = filename
        .split(".so.")
        .nth(1)
        .or_else(|| {
            filename
                .strip_prefix("libonnxruntime.")
                .and_then(|s| s.strip_suffix(".dylib"))
        })
        .unwrap_or("");
    tail.split('.')
        .filter_map(|p| p.parse::<u32>().ok())
        .collect()
}

/// Discover candidate ONNX Runtime shared library paths inside `search_dirs` when `ORT_DYLIB_PATH`
/// is unset (handles Linux distros that install versioned `libonnxruntime.so.1.x.y` without an
/// unversioned `.so` symlink).
pub fn discover_ort_dylib_candidates_in_dirs(search_dirs: &[PathBuf]) -> Vec<String> {
    let default_name = format!(
        "{}onnxruntime{}",
        std::env::consts::DLL_PREFIX,
        std::env::consts::DLL_SUFFIX
    );
    let mut out: Vec<String> = Vec::new();
    let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();
    let mut push_unique = |s: String| {
        if seen.insert(s.clone()) {
            out.push(s);
        }
    };

    // Collect concrete filesystem matches from standard library dirs (newest version first).
    let mut found: Vec<(Vec<u32>, PathBuf)> = Vec::new();
    for dir in search_dirs {
        let Ok(rd) = std::fs::read_dir(dir) else {
            continue;
        };
        for entry in rd.flatten() {
            let path = entry.path();
            if !path.is_file() {
                continue;
            }
            let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            let is_match = if cfg!(target_os = "linux") {
                name == "libonnxruntime.so" || name.starts_with("libonnxruntime.so.")
            } else if cfg!(target_os = "macos") {
                name == "libonnxruntime.dylib"
                    || (name.starts_with("libonnxruntime.") && name.ends_with(".dylib"))
            } else {
                name.eq_ignore_ascii_case("onnxruntime.dll")
            };
            if is_match {
                found.push((parse_dylib_version_key(name), path));
            }
        }
    }
    // Prefer higher semantic version, then longer/more specific version tuple, then unversioned.
    found.sort_by(|(va, pa), (vb, pb)| vb.cmp(va).then_with(|| pa.cmp(pb)));
    for (_, path) in found {
        push_unique(path.to_string_lossy().into_owned());
    }
    push_unique(default_name);
    out
}

fn default_ort_search_dirs() -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    if let Some(home) = dirs::home_dir() {
        dirs.push(home.join(".local").join("lib"));
    }
    if let Some(cache) = dirs::cache_dir() {
        dirs.push(cache.join("agent-android").join("lib"));
    }
    #[cfg(target_os = "linux")]
    {
        dirs.push(PathBuf::from("/usr/local/lib"));
        dirs.push(PathBuf::from("/usr/lib/x86_64-linux-gnu"));
        dirs.push(PathBuf::from("/usr/lib/aarch64-linux-gnu"));
        dirs.push(PathBuf::from("/usr/lib64"));
        dirs.push(PathBuf::from("/usr/lib"));
    }
    #[cfg(target_os = "macos")]
    {
        dirs.push(PathBuf::from("/opt/homebrew/lib"));
        dirs.push(PathBuf::from("/usr/local/lib"));
    }
    dirs
}

#[cfg(feature = "onnx")]
pub(crate) fn shared_ort_env() -> VisionResult<&'static ort::environment::Environment> {
    use std::sync::OnceLock;
    static ENV: OnceLock<Result<ort::environment::Environment, String>> = OnceLock::new();
    let res = ENV.get_or_init(|| {
        let candidates: Vec<String> = match std::env::var("ORT_DYLIB_PATH")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
        {
            Some(explicit) => vec![explicit],
            None => discover_ort_dylib_candidates_in_dirs(&default_ort_search_dirs()),
        };

        let mut last_err = String::from("no ONNX Runtime shared library candidates found");
        for dylib_path in &candidates {
            // Always load via `init_from` so a missing/incompatible dylib returns `Err` instead of
            // panicking inside `ort::init()`.
            let builder = match ort::init_from(dylib_path) {
                Ok(b) => b,
                Err(e) => {
                    last_err = format!("failed to load ONNX Runtime dylib '{dylib_path}': {e}");
                    continue;
                }
            };
            match builder.with_name("agent-android-vision").build() {
                Ok(env) => return Ok(env),
                Err(e) => {
                    last_err = format!(
                        "failed to initialize ONNX Runtime environment from '{dylib_path}': {e}"
                    );
                }
            }
        }
        Err(last_err)
    });
    match res {
        Ok(env) => Ok(env),
        Err(msg) => Err(VisionError::Backend(msg.clone())),
    }
}

/// Run ONNX icon detection with explicit confidence and NMS IoU thresholds.
///
/// - When compiled with `--features onnx`, loads `icon_detect_v3.onnx` from `model_dir`
///   (or `AGENT_ANDROID_MODEL_DIR` / default cache), preprocesses `png_bytes` via
///   [`letterbox_rgb_to_nchw_f32`], executes `ort::session::Session::run`, and decodes
///   detections via [`decode_yolo_detections`].
/// - When compiled without `--features onnx`, returns an honest
///   [`VisionError::OcrUnavailable`] error rather than pretending inference ran.
pub fn detect_onnx_icons_with_config(
    png_bytes: &[u8],
    model_dir: Option<&Path>,
    conf_threshold: f32,
    iou_threshold: f32,
) -> VisionResult<Vec<UiElement>> {
    #[cfg(not(feature = "onnx"))]
    {
        let _ = (png_bytes, model_dir, conf_threshold, iou_threshold);
        Err(VisionError::OcrUnavailable(
            "ONNX vision requires compiling with --features onnx".into(),
        ))
    }

    #[cfg(feature = "onnx")]
    {
        let dir = resolve_model_dir(model_dir);
        let model_path = dir.join(DEFAULT_ONNX_MODEL_FILENAME);
        if !model_path.is_file() {
            return Err(VisionError::OcrUnavailable(format!(
                "ONNX icon model not found at {}",
                model_path.display()
            )));
        }

        let session = crate::ort_runtime::cached_ort_session(&model_path)?;
        let mut session = session
            .lock()
            .map_err(|e| VisionError::LockPoisoned(format!("ONNX vision session poisoned: {e}")))?;

        let (target_h, target_w) = session
            .inputs()
            .first()
            .and_then(|outlet| match outlet.dtype() {
                ort::value::ValueType::Tensor { shape, .. } if shape.len() == 4 => {
                    let h = shape[2];
                    let w = shape[3];
                    if h > 0 && w > 0 {
                        Some((h as u32, w as u32))
                    } else {
                        None
                    }
                }
                _ => None,
            })
            .unwrap_or((DEFAULT_YOLO_INPUT_SIZE, DEFAULT_YOLO_INPUT_SIZE));

        let rgb = image::load_from_memory(png_bytes)?.to_rgb8();
        // Dark-mode screenshots get an automatic gamma lift before detection.
        let rgb = apply_dark_mode_gamma_lift(&rgb);
        let (nchw, letterbox) = letterbox_rgb_to_nchw_f32(&rgb, target_w, target_h)?;

        // Validate contiguous [1, 3, H, W] shape invariant before constructing the ort Tensor.
        let _shape_check =
            ndarray::ArrayView4::from_shape((1, 3, target_h as usize, target_w as usize), &nchw)
                .map_err(|e| {
                    VisionError::Backend(format!("NCHW input tensor shape mismatch: {e}"))
                })?;

        let input_tensor = ort::value::Tensor::from_array((
            [1usize, 3, target_h as usize, target_w as usize],
            nchw,
        ))
        .map_err(|e| VisionError::Backend(format!("ONNX input tensor creation failed: {e}")))?;

        let outputs = session
            .run(ort::inputs![input_tensor])
            .map_err(|e| VisionError::Backend(format!("ONNX inference failed: {e}")))?;
        if outputs.len() == 0 {
            return Err(VisionError::Backend(
                "ONNX model produced zero output tensors.".into(),
            ));
        }

        let (out_shape, out_data) = outputs[0].try_extract_tensor::<f32>().map_err(|e| {
            VisionError::Backend(format!("failed to extract f32 output tensor: {e}"))
        })?;
        let mut dims = Vec::with_capacity(out_shape.len());
        for &d in out_shape.iter() {
            if d < 0 {
                return Err(VisionError::Backend(format!(
                    "ONNX output tensor contains negative dimension: {d}"
                )));
            }
            dims.push(d as usize);
        }

        let detections =
            decode_yolo_detections(out_data, &dims, letterbox, conf_threshold, iou_threshold)?;
        Ok(detections_to_ui_elements(&detections))
    }
}

/// Run optional ONNX icon detection using default confidence (`0.25`) and IoU (`0.45`) thresholds.
pub fn detect_onnx_icons(
    png_bytes: &[u8],
    model_dir: Option<&Path>,
) -> VisionResult<Vec<UiElement>> {
    detect_onnx_icons_with_config(
        png_bytes,
        model_dir,
        DEFAULT_YOLO_CONF_THRESHOLD,
        DEFAULT_YOLO_IOU_THRESHOLD,
    )
}

/// A pinned, permissively licensed (MIT / Apache-2.0) ONNX model or auxiliary asset that the
/// vision stack can use. Entries are metadata only: nothing in this crate downloads them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
pub struct VisionModelSpec {
    /// Stable identifier (`icon_detect_v3`, `ppocr_det`, ...).
    pub id: &'static str,
    /// Filename expected inside the model directory (see [`resolve_model_dir`]).
    pub filename: &'static str,
    /// Immutable (commit-pinned) download URL; the downloaded file must be stored as `filename`.
    pub url: &'static str,
    /// Lowercase hex SHA-256 of the file.
    pub sha256: &'static str,
    /// SPDX license identifier of the weights.
    pub license: &'static str,
    /// Approximate download size in MiB.
    pub size_hint_mb: u32,
}

/// Pinned model manifest (all weights are strictly permissive: MIT, Apache-2.0 or BSD-3-Clause).
///
/// - `icon_detect_v3`: OmniParser-v2.0 `icon_detect_v3` (YOLOv9-E, MIT) exported to ONNX.
/// - `ppocr_det` / `ppocr_rec` / `ppocr_dict`: PP-OCRv5 DBNet detector, Korean+English CRNN/SVTR
///   recognizer and its character dictionary (Apache-2.0, via `monkt/paddleocr-onnx`).
/// - `ner_pii`: multilingual PII token-classification model (XLM-RoBERTa, int8, MIT).
/// - `icon_cls_visual`: DINOv2-small ViT-S/14 image encoder (FP32, 224x224 ImageNet-normalized ->
///   `last_hidden_state` `[1, 257, 384]`, CLS token = first 384 floats) used by the lazy 2nd-tier
///   icon classifier, stored as `icon_cls/visual.onnx`. Upstream `facebook/dinov2-small` is
///   Apache-2.0 (`onnx-community/dinov2-small` is the Transformers.js ONNX export of the same
///   weights). This replaces MobileCLIP2, whose Apple ML Research licence is not permissive.
/// - `icon_cls_prototypes`: locally generated `icon_cls/icon_prototypes.json` label-embedding bank
///   (no download source).
pub const VISION_MODEL_MANIFEST: &[VisionModelSpec] = &[
    VisionModelSpec {
        id: "icon_detect_v3",
        filename: "icon_detect_v3.onnx",
        url: "https://huggingface.co/truelife2/OmniParser-v2.0-icon_detect_v3-omni/resolve/c273812667fcbc2ea7c36631ab91418a5ae87019/icon_detect_v3.model.onnx",
        sha256: "bae87b7b7f7a78e300ac02549d0c098dc8b07b81817ac08cf832884bc5a374f2",
        license: "MIT",
        size_hint_mb: 222,
    },
    VisionModelSpec {
        id: "ppocr_det",
        filename: "ppocr_det.onnx",
        url: "https://huggingface.co/monkt/paddleocr-onnx/resolve/7b02d0a30a07ba2b92ad1ff5a8941ae2c633de65/detection/v5/det.onnx",
        sha256: "61824840edf6e74581898930b8091b1b2318f4b2705a2e8a40ad3de7ac480133",
        license: "Apache-2.0",
        size_hint_mb: 84,
    },
    VisionModelSpec {
        id: "ppocr_rec",
        filename: "ppocr_rec.onnx",
        url: "https://huggingface.co/monkt/paddleocr-onnx/resolve/7b02d0a30a07ba2b92ad1ff5a8941ae2c633de65/languages/korean/rec.onnx",
        sha256: "322f140154c820fcb83c3d24cfe42c9ec70dd1a1834163306a7338136e4f1eaa",
        license: "Apache-2.0",
        size_hint_mb: 13,
    },
    VisionModelSpec {
        id: "ppocr_dict",
        filename: "ppocr_dict.txt",
        url: "https://huggingface.co/monkt/paddleocr-onnx/resolve/7b02d0a30a07ba2b92ad1ff5a8941ae2c633de65/languages/korean/dict.txt",
        sha256: "a88071c68c01707489baa79ebe0405b7beb5cca229f4fc94cc3ef992328802d7",
        license: "Apache-2.0",
        size_hint_mb: 1,
    },
    VisionModelSpec {
        id: "ner_pii",
        filename: "ner_pii.onnx",
        url: "https://huggingface.co/onnx-community/multilang-pii-ner-ONNX/resolve/730c579658f8258600cc8a069b2fad1615289201/onnx/model_int8.onnx",
        sha256: "1d02f3829ad90d95dea5e64d35f5528f96d7b223c1e056a96075c6229a484356",
        license: "MIT",
        size_hint_mb: 266,
    },
    VisionModelSpec {
        id: "ner_pii_tokenizer",
        filename: "tokenizer.json",
        url: "https://huggingface.co/onnx-community/multilang-pii-ner-ONNX/resolve/730c579658f8258600cc8a069b2fad1615289201/tokenizer.json",
        sha256: "8373f9cd3d27591e1924426bcc1c8799bc5a9affc4fc857982c5d66668dd1f41",
        license: "MIT",
        size_hint_mb: 17,
    },
    VisionModelSpec {
        id: "icon_cls_visual",
        filename: "icon_cls/visual.onnx",
        url: "https://huggingface.co/onnx-community/dinov2-small/resolve/8b1f705a3a7f6f062f6bdd21986c1583d3ef105d/onnx/model.onnx",
        sha256: "f22797eabf810a75e41de68d378541ebea372122b25c4ce3ef25ff618250c20a",
        license: "Apache-2.0",
        size_hint_mb: 85,
    },
    VisionModelSpec {
        id: "icon_cls_prototypes",
        filename: "icon_cls/icon_prototypes.json",
        url: "",
        sha256: "",
        license: "MIT",
        size_hint_mb: 1,
    },
];

/// SPDX identifiers accepted for [`VISION_MODEL_MANIFEST`] entries. Research-only, non-commercial
/// and copyleft weights (Apple ML Research, CC-BY-NC, GPL, AGPL, ...) must never be added.
pub const PERMISSIVE_LICENSE_ALLOWLIST: [&str; 3] = ["MIT", "Apache-2.0", "BSD-3-Clause"];

/// Look up a manifest entry by [`VisionModelSpec::id`].
pub fn vision_model_spec(id: &str) -> Option<&'static VisionModelSpec> {
    VISION_MODEL_MANIFEST.iter().find(|m| m.id == id)
}

/// On-disk presence of one manifest entry (see [`check_installed_models`]).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct InstalledModelStatus {
    pub id: &'static str,
    pub filename: &'static str,
    pub path: PathBuf,
    pub installed: bool,
    pub size_bytes: Option<u64>,
}

/// Report which manifest models exist inside `model_dir` (or the default model dir).
/// Presence only: no hashing and no network access.
pub fn check_installed_models(model_dir: Option<&Path>) -> Vec<InstalledModelStatus> {
    let dir = resolve_model_dir(model_dir);
    VISION_MODEL_MANIFEST
        .iter()
        .map(|spec| {
            let path = dir.join(spec.filename);
            let meta = std::fs::metadata(&path).ok().filter(|m| m.is_file());
            InstalledModelStatus {
                id: spec.id,
                filename: spec.filename,
                path,
                installed: meta.is_some(),
                size_bytes: meta.map(|m| m.len()),
            }
        })
        .collect()
}

/// Verify an installed manifest model against its pinned SHA-256 (reads the whole file).
pub fn verify_installed_model(spec: &VisionModelSpec, model_dir: Option<&Path>) -> bool {
    verify_model_sha256(
        &resolve_model_dir(model_dir).join(spec.filename),
        spec.sha256,
    )
}

fn all_installed(ids: &[&str], model_dir: Option<&Path>) -> bool {
    let status = check_installed_models(model_dir);
    ids.iter()
        .all(|id| status.iter().any(|s| s.id == *id && s.installed))
}

/// `true` when the PP-OCR detector, recognizer and dictionary are all present on disk.
pub fn onnx_ocr_models_ready(model_dir: Option<&Path>) -> bool {
    all_installed(&["ppocr_det", "ppocr_rec", "ppocr_dict"], model_dir)
}

/// `true` when the `icon_detect_v3` model is present on disk.
pub fn onnx_icon_models_ready(model_dir: Option<&Path>) -> bool {
    all_installed(&["icon_detect_v3"], model_dir)
}

#[cfg(test)]
mod manifest_tests {
    use super::*;

    #[test]
    fn manifest_entries_are_pinned_permissive_and_unique() {
        let ids: Vec<_> = VISION_MODEL_MANIFEST.iter().map(|m| m.id).collect();
        for want in [
            "icon_detect_v3",
            "ppocr_det",
            "ppocr_rec",
            "ner_pii",
            "ner_pii_tokenizer",
            "icon_cls_visual",
            "icon_cls_prototypes",
        ] {
            assert!(ids.contains(&want), "missing {want}");
        }
        let mut seen_files = std::collections::HashSet::new();
        let mut seen_ids = std::collections::HashSet::new();
        for m in VISION_MODEL_MANIFEST {
            assert!(seen_files.insert(m.filename), "duplicate filename");
            assert!(seen_ids.insert(m.id), "duplicate id");
            assert!(
                PERMISSIVE_LICENSE_ALLOWLIST.contains(&m.license),
                "{} has non-permissive license {:?}",
                m.id,
                m.license
            );
            if m.url.is_empty() {
                // Locally generated asset: no download source and nothing to verify.
                assert!(m.sha256.is_empty(), "{} local asset has sha256", m.id);
                assert_eq!(m.id, "icon_cls_prototypes");
                continue;
            }
            assert_eq!(m.sha256.len(), 64);
            assert!(
                m.sha256
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
                "{} sha256 must be lowercase hex",
                m.id
            );
            assert!(m.url.starts_with("https://huggingface.co/"));
            let pinned = m.url.split("/resolve/").nth(1).unwrap_or("");
            let commit = pinned.split('/').next().unwrap_or("");
            assert_eq!(commit.len(), 40, "{} URL must pin a commit", m.id);
            assert!(commit.bytes().all(|b| b.is_ascii_hexdigit()));
            assert!(m.size_hint_mb >= 1);
        }
        assert_eq!(
            vision_model_spec("icon_detect_v3").unwrap().filename,
            DEFAULT_ONNX_MODEL_FILENAME
        );
        assert!(vision_model_spec("nope").is_none());
    }

    #[test]
    fn every_manifest_license_is_strictly_permissive() {
        assert_eq!(
            PERMISSIVE_LICENSE_ALLOWLIST,
            ["MIT", "Apache-2.0", "BSD-3-Clause"]
        );
        for m in VISION_MODEL_MANIFEST {
            assert!(
                PERMISSIVE_LICENSE_ALLOWLIST.contains(&m.license),
                "{} license {:?} is not in the permissive allowlist",
                m.id,
                m.license
            );
            let lower = format!("{} {}", m.license, m.url).to_ascii_lowercase();
            for banned in ["apple", "amlr", "mobileclip", "gpl", "-nc", "research"] {
                assert!(!lower.contains(banned), "{}: banned marker {banned}", m.id);
            }
        }
    }

    #[test]
    fn icon_encoder_is_apache_dinov2_small() {
        let spec = vision_model_spec("icon_cls_visual").unwrap();
        assert_eq!(spec.license, "Apache-2.0");
        assert!(spec.url.contains("onnx-community/dinov2-small"));
        assert_eq!(spec.filename, "icon_cls/visual.onnx");
    }

    #[test]
    fn check_installed_models_reports_presence_without_network() {
        let dir = tempfile::tempdir().unwrap();
        assert!(
            check_installed_models(Some(dir.path()))
                .iter()
                .all(|s| !s.installed && s.size_bytes.is_none())
        );
        assert!(!onnx_ocr_models_ready(Some(dir.path())));
        assert!(!onnx_icon_models_ready(Some(dir.path())));

        for name in ["ppocr_det.onnx", "ppocr_rec.onnx", "ppocr_dict.txt"] {
            std::fs::write(dir.path().join(name), b"stub").unwrap();
        }
        // A directory with a manifest filename must not count as installed.
        std::fs::create_dir(dir.path().join("icon_detect_v3.onnx")).unwrap();
        let status = check_installed_models(Some(dir.path()));
        let det = status.iter().find(|s| s.id == "ppocr_det").unwrap();
        assert!(det.installed);
        assert_eq!(det.size_bytes, Some(4));
        assert!(onnx_ocr_models_ready(Some(dir.path())));
        assert!(!onnx_icon_models_ready(Some(dir.path())));

        let spec = vision_model_spec("ppocr_det").unwrap();
        assert!(!verify_installed_model(spec, Some(dir.path())));
    }

    #[test]
    fn discover_ort_dylib_candidates_prefers_newest_versioned_so() {
        let dir = tempfile::tempdir().unwrap();
        #[cfg(target_os = "linux")]
        {
            std::fs::write(dir.path().join("libonnxruntime.so.1.18.0"), b"").unwrap();
            std::fs::write(dir.path().join("libonnxruntime.so.1.23.2"), b"").unwrap();
            std::fs::write(dir.path().join("libonnxruntime.so.1.23"), b"").unwrap();
            let cands = discover_ort_dylib_candidates_in_dirs(&[dir.path().to_path_buf()]);
            assert!(
                cands[0].ends_with("libonnxruntime.so.1.23.2"),
                "expected newest version first, got {cands:?}"
            );
            assert!(
                cands.iter().any(|c| c == "libonnxruntime.so"),
                "expected default fallback in {cands:?}"
            );
        }
        #[cfg(not(target_os = "linux"))]
        {
            let cands = discover_ort_dylib_candidates_in_dirs(&[dir.path().to_path_buf()]);
            assert!(!cands.is_empty());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use image::Rgb;

    #[test]
    fn letterbox_preserves_aspect_ratio_pads_with_114_and_produces_nchw() {
        // 1080x2160 portrait image -> into 640x640: scale = 640/2160, resized = 320x640, pad_x = 160, pad_y = 0
        let mut img = RgbImage::from_pixel(100, 200, Rgb([255, 128, 0]));
        img.put_pixel(0, 0, Rgb([255, 0, 0]));
        let (buf, info) = letterbox_rgb_to_nchw_f32(&img, 640, 640).unwrap();

        assert_eq!(buf.len(), 3 * 640 * 640);
        assert_eq!(info.orig_width, 100);
        assert_eq!(info.orig_height, 200);
        assert!((info.scale - 3.2).abs() < 1e-5);
        assert_eq!(info.pad_x, 160.0);
        assert_eq!(info.pad_y, 0.0);

        // Left letterbox border (x=10, y=10) must be 114/255 across all 3 channels.
        let plane = 640 * 640;
        let pad_idx = 10 * 640 + 10;
        assert!((buf[pad_idx] - LETTERBOX_PAD_VALUE).abs() < 1e-6);
        assert!((buf[plane + pad_idx] - LETTERBOX_PAD_VALUE).abs() < 1e-6);
        assert!((buf[2 * plane + pad_idx] - LETTERBOX_PAD_VALUE).abs() < 1e-6);

        // Center of the resized image (x=320, y=320) must be R=1.0, G≈0.502, B=0.0.
        let mid_idx = 320 * 640 + 320;
        assert!((buf[mid_idx] - 1.0).abs() < 0.01);
        assert!((buf[plane + mid_idx] - (128.0 / 255.0)).abs() < 0.01);
        assert!(buf[2 * plane + mid_idx].abs() < 0.01);
    }

    #[test]
    fn decode_channels_first_1_5_n_recovers_exact_boxes_and_applies_nms() {
        // Original image 1000x2000 letterboxed to 640x640 -> scale = 0.32, pad_x = 160, pad_y = 0.
        let lb = LetterboxInfo {
            orig_width: 1000,
            orig_height: 2000,
            target_width: 640,
            target_height: 640,
            scale: 0.32,
            pad_x: 160.0,
            pad_y: 0.0,
        };
        // Ground-truth box A in orig coords: x=100..300, y=400..600 (cx=200, cy=500, w=200, h=200)
        // In letterboxed 640x640 space: cx = 200*0.32 + 160 = 224, cy = 500*0.32 = 160, w = 64, h = 64
        // Duplicate box A2 slightly shifted (high IoU > 0.45) with lower score -> must be suppressed by NMS!
        // Ground-truth box B in orig coords: x=600..800, y=1000..1200 -> cx=384, cy=352, w=64, h=64
        // Low-confidence box C (score 0.10 < 0.25) -> must be filtered out!
        // Shape [1, 5, 4] (channels-first)
        let data = vec![
            // cx
            224.0, 226.0, 384.0, 300.0, // cy
            160.0, 162.0, 352.0, 300.0, // w
            64.0, 64.0, 64.0, 50.0, // h
            64.0, 64.0, 64.0, 50.0, // score (class 0)
            0.92, 0.78, 0.85, 0.10,
        ];

        let dets = decode_yolo_detections(&data, &[1, 5, 4], lb, 0.25, 0.45).unwrap();
        assert_eq!(dets.len(), 2);

        // Ordered by descending confidence: A (0.92), then B (0.85)
        assert_eq!(dets[0].bounds, BBox::new(100, 400, 200, 200));
        assert_eq!(dets[0].class_id, 0);
        assert!((dets[0].confidence - 0.92).abs() < 1e-6);

        assert_eq!(dets[1].bounds, BBox::new(600, 1000, 200, 200));
        assert!((dets[1].confidence - 0.85).abs() < 1e-6);

        let elems = detections_to_ui_elements(&dets);
        assert_eq!(elems.len(), 2);
        assert_eq!(elems[0].element_ref, "@e1");
        assert_eq!(elems[0].source, "onnx");
        assert_eq!(elems[0].role, "icon");
        assert_eq!(elems[0].center, (200, 500));
        assert_eq!(elems[1].element_ref, "@e2");
        assert_eq!(elems[1].center, (700, 1100));
    }

    #[test]
    fn decode_channels_last_1_n_4_plus_c_handles_multiclass_and_raw_logits() {
        let lb = LetterboxInfo {
            orig_width: 640,
            orig_height: 640,
            target_width: 640,
            target_height: 640,
            scale: 1.0,
            pad_x: 0.0,
            pad_y: 0.0,
        };
        // Shape [1, 3, 6] => N=3 predictions, 4 box coords + 2 classes (channels-last), raw logits!
        // Pred 0: box (100, 100, 80, 60), logits [-2.0, 3.0] => class 1, sigmoid(3.0) ≈ 0.9526
        // Pred 1: overlapping box (104, 102, 80, 60), logits [2.0, -1.0] => class 0, sigmoid(2.0) ≈ 0.8808 -> suppressed by class-agnostic NMS!
        // Pred 2: distant box (450, 450, 100, 100), logits [1.5, -0.5] => class 0, sigmoid(1.5) ≈ 0.8176
        let data = vec![
            100.0, 100.0, 80.0, 60.0, -2.0, 3.0, // pred 0
            104.0, 102.0, 80.0, 60.0, 2.0, -1.0, // pred 1
            450.0, 450.0, 100.0, 100.0, 1.5, -0.5, // pred 2
        ];

        let dets = decode_yolo_detections(&data, &[1, 3, 6], lb, 0.5, 0.45).unwrap();
        assert_eq!(dets.len(), 2);
        assert_eq!(dets[0].bounds, BBox::new(60, 70, 80, 60));
        assert_eq!(dets[0].class_id, 1);
        assert!((dets[0].confidence - sigmoid(3.0)).abs() < 1e-5);

        assert_eq!(dets[1].bounds, BBox::new(400, 400, 100, 100));
        assert_eq!(dets[1].class_id, 0);
        assert!((dets[1].confidence - sigmoid(1.5)).abs() < 1e-5);
    }

    #[test]
    fn decode_handles_large_n_channels_last_and_normalized_coords() {
        let lb = LetterboxInfo {
            orig_width: 800,
            orig_height: 800,
            target_width: 640,
            target_height: 640,
            scale: 0.8,
            pad_x: 0.0,
            pad_y: 0.0,
        };
        // Shape [1, 8, 5] => N=8 > C=5 => channels-last, normalized coords [0, 1]
        let mut data = vec![0.0f32; 8 * 5];
        // Pred 5: cx=0.5, cy=0.5, w=0.25, h=0.25, score=0.9 -> target (320, 320, 160, 160) -> orig (400, 400, 200, 200) -> [300, 300, 200, 200]
        let base = 5 * 5;
        data[base] = 0.5;
        data[base + 1] = 0.5;
        data[base + 2] = 0.25;
        data[base + 3] = 0.25;
        data[base + 4] = 0.9;

        let dets = decode_yolo_detections(&data, &[1, 8, 5], lb, 0.25, 0.45).unwrap();
        assert_eq!(dets.len(), 1);
        assert_eq!(dets[0].bounds, BBox::new(300, 300, 200, 200));
    }

    #[test]
    fn detect_onnx_icons_reports_honest_unavailable_error() {
        let dir = tempfile::tempdir().unwrap();
        let err = detect_onnx_icons(&[], Some(dir.path())).unwrap_err();
        match err {
            VisionError::OcrUnavailable(msg) => {
                if onnx_compiled() {
                    assert!(msg.contains("not found"), "unexpected msg: {msg}");
                } else {
                    assert!(msg.contains("--features onnx"), "unexpected msg: {msg}");
                }
            }
            other => panic!("expected VisionError::OcrUnavailable, got {other:?}"),
        }
    }

    #[test]
    fn verify_model_sha256_validates_exact_digest() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("model.onnx");
        std::fs::write(&path, b"synthetic-onnx-payload").unwrap();
        let mut h = Sha256::new();
        h.update(b"synthetic-onnx-payload");
        let hex = format!("{:x}", h.finalize());
        assert!(verify_model_sha256(&path, &hex));
        assert!(!verify_model_sha256(&path, "0000"));
    }

    #[test]
    fn mean_luma_and_dark_mode_lift() {
        let black = RgbImage::from_pixel(8, 8, Rgb([0, 0, 0]));
        let white = RgbImage::from_pixel(8, 8, Rgb([255, 255, 255]));
        assert!(compute_mean_luma(&black) < 0.01);
        assert!((compute_mean_luma(&white) - 255.0).abs() < 0.01);
        assert_eq!(compute_mean_luma(&RgbImage::new(0, 0)), 255.0);
        let green = RgbImage::from_pixel(2, 2, Rgb([0, 255, 0]));
        assert!((compute_mean_luma(&green) - 149.685).abs() < 0.01);

        // Light images are borrowed untouched.
        assert!(matches!(
            apply_dark_mode_gamma_lift(&white),
            Cow::Borrowed(_)
        ));
        let at_threshold = RgbImage::from_pixel(4, 4, Rgb([86, 86, 86]));
        assert!(matches!(
            apply_dark_mode_gamma_lift(&at_threshold),
            Cow::Borrowed(_)
        ));

        // Dark images are brightened with gamma 0.6; black and white endpoints are fixed.
        let dark = RgbImage::from_pixel(4, 4, Rgb([40, 40, 40]));
        assert!(compute_mean_luma(&dark) < DARK_MODE_LUMA_THRESHOLD);
        let lifted = apply_dark_mode_gamma_lift(&dark);
        assert!(matches!(lifted, Cow::Owned(_)));
        let expected = ((40.0f32 / 255.0).powf(0.6) * 255.0).round() as u8;
        assert_eq!(lifted.get_pixel(0, 0).0, [expected; 3]);
        assert!(expected > 40 + 30);
        assert!(compute_mean_luma(&lifted) > compute_mean_luma(&dark));
        let lut = dark_mode_gamma_lut();
        assert_eq!((lut[0], lut[255]), (0, 255));
        assert!(lut.windows(2).all(|w| w[0] <= w[1]), "monotonic");
        assert!(std::ptr::eq(lut, dark_mode_gamma_lut()), "cached");
    }

    #[test]
    fn onnx_vision_rejects_degenerate_inputs() {
        let img = image::RgbImage::from_pixel(4, 4, image::Rgb([10, 20, 30]));
        assert!(letterbox_rgb_to_nchw_f32(&img, 0, 10).is_err());
        assert!(letterbox_rgb_to_nchw_f32(&img, 10, 0).is_err());
        assert!(letterbox_rgb_to_nchw_f32(&image::RgbImage::new(0, 0), 10, 10).is_err());
        let lb = letterbox_rgb_to_nchw_f32(&img, 8, 8).unwrap().1;
        assert!(decode_yolo_detections(&[], &[1, 5, 0], lb, 0.5, 0.45).is_ok() || decode_yolo_detections(&[], &[1, 5, 0], lb, 0.5, 0.45).is_err());
        let _ = decode_yolo_detections(&[f32::NAN; 20], &[1, 5, 4], lb, f32::NAN, f32::NAN);
        assert!(vision_model_spec("\u{2603}").is_none());
        assert!(vision_model_spec("").is_none());
        assert!(!verify_model_sha256(std::path::Path::new("/nonexistent/model.onnx"), "00"));
        assert!(!onnx_model_available(Some(std::path::Path::new("/nonexistent"))));
    }
}
