//! OCR extraction (cross-platform Tesseract CLI TSV + per-frame ROI cache + hybrid AX/Vision IoU fusion).

use std::io::Cursor;
use std::path::Path;
use std::process::Command;

use image::{GenericImageView, ImageFormat};
use serde::{Deserialize, Serialize};

use crate::error::{VisionError, VisionResult};
use crate::matcher::FrameOcrCache;

/// Axis-aligned bounding box in pixel coordinates.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BBox {
    pub x: i32,
    pub y: i32,
    pub width: i32,
    pub height: i32,
}

impl BBox {
    pub fn new(x: i32, y: i32, width: i32, height: i32) -> Self {
        Self {
            x,
            y,
            width: width.max(0),
            height: height.max(0),
        }
    }

    pub fn x2(&self) -> i32 {
        self.x.saturating_add(self.width)
    }

    pub fn y2(&self) -> i32 {
        self.y.saturating_add(self.height)
    }

    pub fn center(&self) -> (i32, i32) {
        (
            self.x.saturating_add(self.width / 2),
            self.y.saturating_add(self.height / 2),
        )
    }


    pub fn area(&self) -> i64 {
        i64::from(self.width.max(0)) * i64::from(self.height.max(0))
    }

    pub fn iou(&self, other: &Self) -> f64 {
        let ix1 = self.x.max(other.x);
        let iy1 = self.y.max(other.y);
        let ix2 = self.x2().min(other.x2());
        let iy2 = self.y2().min(other.y2());
        if ix2 <= ix1 || iy2 <= iy1 {
            return 0.0;
        }
        let inter = i64::from(ix2 - ix1) * i64::from(iy2 - iy1);
        let union = self.area() + other.area() - inter;
        if union > 0 {
            inter as f64 / union as f64
        } else {
            0.0
        }
    }
}

/// Unified clickable/readable UI element produced by AX, OCR, or ONNX Vision.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct UiElement {
    #[serde(rename = "ref")]
    pub element_ref: String,
    pub label: String,
    pub role: String,
    pub source: String,
    pub bounds: BBox,
    pub center: (i32, i32),
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resource_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub package: Option<String>,
    pub clickable: bool,
    pub enabled: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub confidence: Option<f64>,
    /// Input/accessibility focus state (part of the canonical diff key).
    #[serde(default)]
    pub focused: bool,
    /// Selection state, e.g. selected tab / list row (part of the canonical diff key).
    #[serde(default)]
    pub selected: bool,
    /// Checked state, e.g. checkbox / switch / radio (part of the canonical diff key).
    #[serde(default)]
    pub checked: bool,
}

/// Pluggable OCR backend trait.
pub trait OcrEngine: Send + Sync {
    fn name(&self) -> &'static str;
    fn extract(&self, png_bytes: &[u8], lang: &str) -> VisionResult<Vec<UiElement>>;
}

/// Find host `tesseract` binary on `PATH`.
pub fn find_tesseract_bin() -> Option<std::path::PathBuf> {
    let bin = if cfg!(windows) {
        "tesseract.exe"
    } else {
        "tesseract"
    };
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        let p = dir.join(bin);
        if p.is_file() {
            return Some(p);
        }
    }
    None
}

/// Normalize a `0.0..=1.0` OCR confidence value strictly into `0.0..=1.0` (rounded to 3 decimals).
pub(crate) fn normalize_ocr_confidence(raw_unit: f64) -> f64 {
    if !raw_unit.is_finite() {
        return 0.0;
    }
    (raw_unit.clamp(0.0, 1.0) * 1000.0).round() / 1000.0
}

/// Filter a unit-scale (`0.0..=1.0`) OCR confidence against a percentage `min_confidence`
/// (`0.0..=100.0`) threshold and return the normalized `0.0..=1.0` value.
pub(crate) fn filter_and_normalize_unit_confidence(
    raw_unit: f64,
    min_confidence: f64,
) -> Option<f64> {
    if !raw_unit.is_finite() {
        return None;
    }
    let norm = normalize_ocr_confidence(raw_unit);
    if norm * 100.0 < min_confidence {
        return None;
    }
    Some(norm)
}

/// Parse `tesseract <img.png> stdout -l <lang> --psm 11 tsv` output, grouping words by line.
pub fn parse_tesseract_tsv(tsv: &str, min_confidence: f64) -> Vec<UiElement> {
    use std::collections::BTreeMap;

    struct LineAcc {
        words: Vec<String>,
        x1: i32,
        y1: i32,
        x2: i32,
        y2: i32,
        conf_sum: f64,
        conf_n: usize,
    }

    let mut groups: BTreeMap<(i32, i32, i32, i32), LineAcc> = BTreeMap::new();
    for (idx, line) in tsv.lines().enumerate() {
        if idx == 0 {
            continue;
        }
        let cols: Vec<&str> = line.split('\t').collect();
        if cols.len() < 12 {
            continue;
        }
        let text = cols[11].trim();
        if text.is_empty() {
            continue;
        }
        let conf: f64 = cols[10].trim().parse().unwrap_or(-1.0);
        if conf < min_confidence {
            continue;
        }
        let page: i32 = cols[1].parse().unwrap_or(0);
        let block: i32 = cols[2].parse().unwrap_or(0);
        let par: i32 = cols[3].parse().unwrap_or(0);
        let line_num: i32 = cols[4].parse().unwrap_or(0);
        let left: i32 = cols[6].parse().unwrap_or(0);
        let top: i32 = cols[7].parse().unwrap_or(0);
        let width: i32 = cols[8].parse().unwrap_or(0);
        let height: i32 = cols[9].parse().unwrap_or(0);
        if width <= 0 || height <= 0 {
            continue;
        }
        let key = (page, block, par, line_num);
        let entry = groups.entry(key).or_insert_with(|| LineAcc {
            words: Vec::new(),
            x1: left,
            y1: top,
            x2: left + width,
            y2: top + height,
            conf_sum: 0.0,
            conf_n: 0,
        });
        entry.words.push(text.to_string());
        entry.x1 = entry.x1.min(left);
        entry.y1 = entry.y1.min(top);
        entry.x2 = entry.x2.max(left + width);
        entry.y2 = entry.y2.max(top + height);
        entry.conf_sum += conf;
        entry.conf_n += 1;
    }

    let mut out = Vec::new();
    for (i, (_, g)) in groups.into_iter().enumerate() {
        let label = g.words.join(" ");
        let bounds = BBox::new(g.x1, g.y1, g.x2 - g.x1, g.y2 - g.y1);
        let avg_conf = if g.conf_n > 0 {
            normalize_ocr_confidence((g.conf_sum / g.conf_n as f64) / 100.0)
        } else {
            0.0
        };
        out.push(UiElement {
            element_ref: format!("@e{}", i + 1),
            label,
            role: "text".into(),
            source: "tesseract".into(),
            center: bounds.center(),
            bounds,
            resource_id: None,
            package: None,
            clickable: false,
            enabled: true,
            confidence: Some(avg_conf),
            focused: false,
            selected: false,
            checked: false,
        });
    }
    out
}

/// Extract OCR elements from an on-disk PNG using host `tesseract` (returns empty if absent).
pub fn extract_tesseract_from_path(
    image_path: &Path,
    lang: &str,
    min_confidence: f64,
) -> Vec<UiElement> {
    let Some(binary) = find_tesseract_bin() else {
        return Vec::new();
    };
    let mut cmd = Command::new(binary);
    cmd.arg(image_path)
        .arg("stdout")
        .arg("-l")
        .arg(lang)
        .arg("--psm")
        .arg("11")
        .arg("tsv")
        .env("OMP_THREAD_LIMIT", "1");
    match cmd.output() {
        Ok(out) if out.status.success() => {
            parse_tesseract_tsv(&String::from_utf8_lossy(&out.stdout), min_confidence)
        }
        _ => Vec::new(),
    }
}

/// Tesseract-backed OCR engine writing to a private temp file and cleaning up automatically.
#[derive(Debug, Default, Clone, Copy)]
pub struct TesseractOcrEngine {
    pub min_confidence: f64,
}

impl OcrEngine for TesseractOcrEngine {
    fn name(&self) -> &'static str {
        "tesseract"
    }

    fn extract(&self, png_bytes: &[u8], lang: &str) -> VisionResult<Vec<UiElement>> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("frame.png");
        std::fs::write(&path, png_bytes)?;
        let min_c = if self.min_confidence <= 0.0 {
            35.0
        } else {
            self.min_confidence
        };
        Ok(extract_tesseract_from_path(&path, lang, min_c))
    }
}

/// Map a Tesseract-style language spec (`eng+kor`, `chi_sim`, ...) to Apple Vision BCP-47
/// recognition languages. Unknown codes are skipped; an empty result lets Vision pick defaults.
pub fn tesseract_lang_to_vision_languages(lang: &str) -> Vec<&'static str> {
    let mut out: Vec<&'static str> = Vec::new();
    for code in lang.split('+') {
        let mapped = match code.trim() {
            "eng" => "en-US",
            "kor" => "ko-KR",
            "jpn" => "ja-JP",
            "chi_sim" => "zh-Hans",
            "chi_tra" => "zh-Hant",
            "fra" => "fr-FR",
            "deu" => "de-DE",
            "spa" => "es-ES",
            "ita" => "it-IT",
            "por" => "pt-BR",
            _ => continue,
        };
        if !out.contains(&mapped) {
            out.push(mapped);
        }
    }
    out
}

/// Convert an Apple Vision normalized bounding box (origin at the **lower-left**, values in
/// `0.0..=1.0`) into a top-left-origin pixel [`BBox`] for an `img_w x img_h` image.
pub fn normalized_bbox_to_pixels(x: f64, y: f64, w: f64, h: f64, img_w: u32, img_h: u32) -> BBox {
    let (fw, fh) = (f64::from(img_w), f64::from(img_h));
    let left = (x * fw + 1e-6).floor().clamp(0.0, fw);
    let right = ((x + w) * fw - 1e-6).ceil().clamp(0.0, fw);
    let top = ((1.0 - (y + h)) * fh + 1e-6).floor().clamp(0.0, fh);
    let bottom = ((1.0 - y) * fh - 1e-6).ceil().clamp(0.0, fh);
    BBox::new(
        left as i32,
        top as i32,
        (right - left) as i32,
        (bottom - top) as i32,
    )
}

/// Apple Vision `VNRecognizeTextRequest` OCR (macOS only), returning one [`UiElement`] per
/// recognized text line with `source: "apple_vision"` and normalized confidence in `0.0..=1.0`
/// (`min_confidence` filters on the `0.0..=100.0` percentage scale).
///
/// The PNG is written to a private (`0600`) temporary file that is removed on return.
#[cfg(target_os = "macos")]
pub fn extract_macos_vision(
    png_bytes: &[u8],
    lang: &str,
    min_confidence: f64,
) -> VisionResult<Vec<UiElement>> {
    use objc2::AnyThread;
    use objc2::rc::Retained;
    use objc2_foundation::{NSArray, NSDictionary, NSString, NSURL};
    use objc2_vision::{
        VNImageRequestHandler, VNRecognizeTextRequest, VNRequest, VNRequestTextRecognitionLevel,
    };

    let (img_w, img_h) = image::load_from_memory(png_bytes)?.dimensions();
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("frame.png");
    std::fs::write(&path, png_bytes)?;
    let path_str = path
        .to_str()
        .ok_or_else(|| VisionError::Backend("non-UTF-8 temporary path for Apple Vision".into()))?;

    let url = NSURL::fileURLWithPath(&NSString::from_str(path_str));
    let options = NSDictionary::new();
    // SAFETY: `url` and `options` are valid retained Foundation objects that outlive the call;
    // `alloc()` yields a fresh uninitialized handler consumed by `initWithURL_options`.
    #[allow(unsafe_code)]
    let handler = unsafe {
        VNImageRequestHandler::initWithURL_options(VNImageRequestHandler::alloc(), &url, &options)
    };
    let request = VNRecognizeTextRequest::new();
    request.setRecognitionLevel(VNRequestTextRecognitionLevel::Accurate);
    request.setUsesLanguageCorrection(true);
    let languages = tesseract_lang_to_vision_languages(lang);
    if !languages.is_empty() {
        let ns: Vec<Retained<NSString>> = languages.iter().map(|l| NSString::from_str(l)).collect();
        request.setRecognitionLanguages(&NSArray::from_retained_slice(&ns));
    }
    let as_request: Retained<VNRequest> =
        Retained::into_super(Retained::into_super(request.clone()));
    let requests = NSArray::from_retained_slice(&[as_request]);
    handler
        .performRequests_error(&requests)
        .map_err(|e| VisionError::Backend(format!("VNRecognizeTextRequest failed: {e}")))?;

    let mut out = Vec::new();
    if let Some(results) = request.results() {
        for obs in results.iter() {
            let candidates = obs.topCandidates(1);
            let Some(top) = candidates.iter().next() else {
                continue;
            };
            let label = top.string().to_string();
            let label = label.trim();
            if label.is_empty() {
                continue;
            }
            let Some(norm_conf) =
                filter_and_normalize_unit_confidence(f64::from(top.confidence()), min_confidence)
            else {
                continue;
            };
            // SAFETY: `obs` is a live `VNRecognizedTextObservation`; `boundingBox` is a plain
            // property getter returning a by-value `CGRect`.
            #[allow(unsafe_code)]
            let bb = unsafe { obs.boundingBox() };
            let bounds = normalized_bbox_to_pixels(
                bb.origin.x,
                bb.origin.y,
                bb.size.width,
                bb.size.height,
                img_w,
                img_h,
            );
            if bounds.width <= 0 || bounds.height <= 0 {
                continue;
            }
            out.push(UiElement {
                element_ref: format!("@e{}", out.len() + 1),
                label: label.to_string(),
                role: "text".into(),
                source: "apple_vision".into(),
                center: bounds.center(),
                bounds,
                resource_id: None,
                package: None,
                clickable: false,
                enabled: true,
                confidence: Some(norm_conf),
                focused: false,
                selected: false,
                checked: false,
            });
        }
    }
    Ok(out)
}

/// Name of the OCR backend [`PlatformOcrEngine`] will try first on this host:
/// `"apple_vision"` (macOS), `"onnx_ppocr"` (compiled with `--features onnx` and models
/// installed), `"tesseract"` (host binary on `PATH`), or `"none"`.
pub fn active_ocr_backend() -> &'static str {
    if cfg!(target_os = "macos") {
        "apple_vision"
    } else if crate::onnx_vision::onnx_compiled() && crate::onnx_vision::onnx_ocr_models_ready(None)
    {
        "onnx_ppocr"
    } else if find_tesseract_bin().is_some() {
        "tesseract"
    } else {
        "none"
    }
}

/// Default cross-platform OCR engine. Backend order: Apple Vision (macOS), pure-Rust PP-OCR
/// ONNX (`--features onnx` + installed models), then the host `tesseract` CLI. A failing
/// backend falls through to the next one.
#[derive(Debug, Default, Clone, Copy)]
pub struct PlatformOcrEngine {
    pub min_confidence: f64,
}

impl OcrEngine for PlatformOcrEngine {
    fn name(&self) -> &'static str {
        match active_ocr_backend() {
            "none" => "tesseract",
            other => other,
        }
    }

    #[cfg_attr(not(target_os = "macos"), allow(unused_variables))]
    fn extract(&self, png_bytes: &[u8], lang: &str) -> VisionResult<Vec<UiElement>> {
        let min_c = if self.min_confidence <= 0.0 {
            35.0
        } else {
            self.min_confidence
        };
        #[cfg(target_os = "macos")]
        if let Ok(elements) = extract_macos_vision(png_bytes, lang, min_c) {
            return Ok(elements);
        }
        if crate::onnx_vision::onnx_compiled() && crate::onnx_vision::onnx_ocr_models_ready(None) {
            let mut engine = crate::onnx_ocr::OnnxOcrEngine::from_model_dir(None);
            engine.options.min_confidence = min_c;
            if let Ok(elements) = engine.extract(png_bytes, lang) {
                return Ok(elements);
            }
        }
        TesseractOcrEngine {
            min_confidence: self.min_confidence,
        }
        .extract(png_bytes, lang)
    }
}

/// Construct the default platform OCR engine (`min_confidence = 35.0`).
pub fn default_ocr_engine() -> PlatformOcrEngine {
    PlatformOcrEngine {
        min_confidence: 35.0,
    }
}

/// Run OCR with a [`FrameOcrCache`] using a caller-supplied [`OcrEngine`].
///
/// - When `(frame_sha256, lang, roi)` is already cached, returns a clone immediately without
///   re-decoding the PNG or invoking `engine`.
/// - When `roi.width > 0 && roi.height > 0` and `roi` is a sub-region of the frame, crops
///   the PNG to `roi`, runs OCR on the cropped PNG, and translates every element's `bounds`
///   and `center` back into full-frame pixel coordinates.
/// - Passing `BBox::new(0, 0, 0, 0)` runs OCR on the full frame without cropping.
pub fn run_ocr_cached_with_engine(
    engine: &dyn OcrEngine,
    cache: &mut FrameOcrCache,
    frame_sha256: &str,
    png_bytes: &[u8],
    roi: BBox,
    lang: &str,
) -> VisionResult<Vec<UiElement>> {
    if let Some(cached) = cache.get(frame_sha256, lang, roi) {
        return Ok(cached.to_vec());
    }

    let mut elements = if roi.width > 0 && roi.height > 0 {
        let img = image::load_from_memory(png_bytes)?;
        let (w, h) = img.dimensions();
        let covers_full = roi.x <= 0 && roi.y <= 0 && roi.x2() >= w as i32 && roi.y2() >= h as i32;
        if covers_full {
            engine.extract(png_bytes, lang)?
        } else {
            let cx1 = roi.x.clamp(0, w as i32) as u32;
            let cy1 = roi.y.clamp(0, h as i32) as u32;
            let cx2 = roi.x2().clamp(0, w as i32) as u32;
            let cy2 = roi.y2().clamp(0, h as i32) as u32;
            if cx2 <= cx1 || cy2 <= cy1 {
                return Err(VisionError::InvalidArgs(format!(
                    "OCR ROI {roi:?} lies outside image bounds {w}x{h}."
                )));
            }
            let cropped = img.crop_imm(cx1, cy1, cx2 - cx1, cy2 - cy1);
            let mut crop_png = Vec::new();
            cropped.write_to(&mut Cursor::new(&mut crop_png), ImageFormat::Png)?;
            let mut elems = engine.extract(&crop_png, lang)?;
            for el in &mut elems {
                el.bounds.x = el.bounds.x.saturating_add(cx1 as i32);
                el.bounds.y = el.bounds.y.saturating_add(cy1 as i32);
                el.center = el.bounds.center();
            }
            elems
        }
    } else {
        engine.extract(png_bytes, lang)?
    };

    for (idx, el) in elements.iter_mut().enumerate() {
        el.element_ref = format!("@e{}", idx + 1);
    }
    cache.insert(frame_sha256, lang, roi, elements.clone());
    Ok(elements)
}

/// Run platform OCR backed by [`FrameOcrCache`] keyed by `(frame_sha256, lang, roi)`.
pub fn run_ocr_cached(
    cache: &mut FrameOcrCache,
    frame_sha256: &str,
    png_bytes: &[u8],
    roi: BBox,
    lang: &str,
) -> VisionResult<Vec<UiElement>> {
    let engine = default_ocr_engine();
    run_ocr_cached_with_engine(&engine, cache, frame_sha256, png_bytes, roi, lang)
}

/// Fuse Accessibility elements with Vision/OCR detections (`IoU >= iou_threshold` deduplicates,
/// preserving AX metadata whenever both overlap) and re-number `@e1..@eN` cleanly.
pub fn fuse_ax_and_vision(
    ax_elements: &[UiElement],
    vision_elements: &[UiElement],
    iou_threshold: f64,
) -> Vec<UiElement> {
    let mut fused: Vec<UiElement> = ax_elements.to_vec();
    for vis in vision_elements {
        let overlaps_ax = ax_elements
            .iter()
            .any(|ax| ax.bounds.iou(&vis.bounds) >= iou_threshold);
        if !overlaps_ax {
            fused.push(vis.clone());
        }
    }
    for (idx, el) in fused.iter_mut().enumerate() {
        el.element_ref = format!("@e{}", idx + 1);
    }
    fused
}

/// Inspect active vision capabilities on the current host (honest, zero unimplemented claims).
///
/// `macos_vision_available` is `true` only on macOS builds (the Apple Vision hook is compiled
/// there). `onnx_ocr_compiled` reflects `--features onnx`; `*_models_ready` reflect files on disk.
pub fn vision_capabilities() -> serde_json::Value {
    let tesseract_available = find_tesseract_bin().is_some();
    serde_json::json!({
        "tesseract_available": tesseract_available,
        "active_ocr_backend": active_ocr_backend(),
        "onnx_feature_enabled": crate::onnx_vision::onnx_compiled(),
        "onnx_ocr_compiled": crate::onnx_vision::onnx_compiled(),
        "onnx_model_available": crate::onnx_vision::onnx_model_available(None),
        "onnx_ocr_models_ready": crate::onnx_vision::onnx_ocr_models_ready(None),
        "onnx_icon_models_ready": crate::onnx_vision::onnx_icon_models_ready(None),
        "ort_runtime_available": crate::ort_runtime::ort_runtime_available(),
        "active_execution_provider": crate::ort_runtime::active_execution_provider(),
        "macos_vision_available": cfg!(target_os = "macos"),
        "pure_rust_template_color_matcher": true,
        "pure_rust_feature_matcher": true,
        "frame_ocr_cache": true,
        "cobalt_som_badges": true,
        "hybrid_ax_vision_fusion": true,
        "iou_threshold": 0.45,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tsv_parser_groups_words_on_same_line_and_filters_low_conf() {
        let tsv = "level\tpage_num\tblock_num\tpar_num\tline_num\tword_num\tleft\ttop\twidth\theight\tconf\ttext\n\
5\t1\t1\t1\t1\t1\t20\t40\t100\t30\t95\tNetwork\n\
5\t1\t1\t1\t1\t2\t130\t40\t90\t30\t90\tSettings\n\
5\t1\t2\t1\t1\t1\t20\t100\t50\t20\t10\tNoise\n";
        let elems = parse_tesseract_tsv(tsv, 35.0);
        assert_eq!(elems.len(), 1);
        assert_eq!(elems[0].label, "Network Settings");
        assert_eq!(elems[0].bounds, BBox::new(20, 40, 200, 30));
    }

    #[test]
    fn hybrid_fusion_prefers_ax_metadata_on_overlap() {
        let ax = vec![UiElement {
            element_ref: "@e1".into(),
            label: "Wi-Fi".into(),
            role: "toggle".into(),
            source: "helper_dex".into(),
            bounds: BBox::new(100, 100, 200, 80),
            center: (200, 140),
            resource_id: Some("com.android.settings:id/wifi".into()),
            package: Some("com.android.settings".into()),
            clickable: true,
            enabled: true,
            confidence: None,
            focused: false,
            selected: false,
            checked: false,
        }];
        let vis = vec![
            UiElement {
                element_ref: "@e1".into(),
                label: "WiFi".into(),
                role: "text".into(),
                source: "tesseract".into(),
                bounds: BBox::new(102, 102, 196, 76),
                center: (200, 140),
                resource_id: None,
                package: None,
                clickable: false,
                enabled: true,
                confidence: Some(0.9),
                focused: false,
                selected: false,
                checked: false,
            },
            UiElement {
                element_ref: "@e2".into(),
                label: "Canvas Icon".into(),
                role: "icon".into(),
                source: "onnx".into(),
                bounds: BBox::new(600, 800, 120, 120),
                center: (660, 860),
                resource_id: None,
                package: None,
                clickable: true,
                enabled: true,
                confidence: Some(0.88),
                focused: false,
                selected: false,
                checked: false,
            },
        ];
        let fused = fuse_ax_and_vision(&ax, &vis, 0.45);
        assert_eq!(fused.len(), 2);
        assert_eq!(fused[0].source, "helper_dex");
        assert_eq!(fused[1].element_ref, "@e2");
        assert_eq!(fused[1].label, "Canvas Icon");
    }

    #[test]
    fn run_ocr_cached_crops_translates_coords_and_reuses_cache() {
        use image::{DynamicImage, Rgb, RgbImage};
        use std::sync::atomic::{AtomicUsize, Ordering};

        struct CountingMockEngine {
            calls: AtomicUsize,
        }

        impl OcrEngine for CountingMockEngine {
            fn name(&self) -> &'static str {
                "mock"
            }

            fn extract(&self, png_bytes: &[u8], lang: &str) -> VisionResult<Vec<UiElement>> {
                self.calls.fetch_add(1, Ordering::SeqCst);
                let img = image::load_from_memory(png_bytes)?;
                let (w, h) = img.dimensions();
                let bounds = BBox::new(5, 6, (w as i32 - 10).max(1), (h as i32 - 12).max(1));
                Ok(vec![UiElement {
                    element_ref: "@e1".into(),
                    label: format!("{lang}:{w}x{h}"),
                    role: "text".into(),
                    source: "mock".into(),
                    center: bounds.center(),
                    bounds,
                    resource_id: None,
                    package: None,
                    clickable: false,
                    enabled: true,
                    confidence: Some(0.99),
                    focused: false,
                    selected: false,
                    checked: false,
                }])
            }
        }

        let img = RgbImage::from_pixel(200, 300, Rgb([240, 240, 240]));
        let mut png = Vec::new();
        DynamicImage::ImageRgb8(img)
            .write_to(&mut Cursor::new(&mut png), ImageFormat::Png)
            .unwrap();

        let engine = CountingMockEngine {
            calls: AtomicUsize::new(0),
        };
        let mut cache = FrameOcrCache::new();
        let roi = BBox::new(40, 60, 100, 80);

        let first =
            run_ocr_cached_with_engine(&engine, &mut cache, "sha_frame_1", &png, roi, "eng")
                .unwrap();
        assert_eq!(engine.calls.load(Ordering::SeqCst), 1);
        assert_eq!(first.len(), 1);
        assert_eq!(first[0].label, "eng:100x80");
        // Local (5, 6, 90, 68) shifted by ROI origin (40, 60) => (45, 66, 90, 68)
        assert_eq!(first[0].bounds, BBox::new(45, 66, 90, 68));
        assert_eq!(first[0].center, (90, 100));

        // Second call with identical key must hit cache without calling engine
        let second =
            run_ocr_cached_with_engine(&engine, &mut cache, "sha_frame_1", &png, roi, "eng")
                .unwrap();
        assert_eq!(engine.calls.load(Ordering::SeqCst), 1);
        assert_eq!(second, first);

        // Full-frame sentinel BBox(0,0,0,0) uses full PNG and misses ROI key
        let full = run_ocr_cached_with_engine(
            &engine,
            &mut cache,
            "sha_frame_1",
            &png,
            BBox::new(0, 0, 0, 0),
            "eng",
        )
        .unwrap();
        assert_eq!(engine.calls.load(Ordering::SeqCst), 2);
        assert_eq!(full[0].label, "eng:200x300");
        assert_eq!(cache.len(), 2);

        // Out-of-bounds ROI returns InvalidArgs
        let oob = run_ocr_cached_with_engine(
            &engine,
            &mut cache,
            "sha_frame_1",
            &png,
            BBox::new(500, 500, 40, 40),
            "eng",
        );
        assert!(matches!(oob, Err(VisionError::InvalidArgs(_))));
    }

    #[test]
    fn vision_capabilities_reports_honest_flags() {
        let caps = vision_capabilities();
        assert_eq!(
            caps["macos_vision_available"],
            serde_json::json!(cfg!(target_os = "macos"))
        );
        assert_eq!(caps["pure_rust_feature_matcher"], serde_json::json!(true));
        assert_eq!(
            caps["onnx_ocr_compiled"],
            serde_json::json!(crate::onnx_vision::onnx_compiled())
        );
        assert!(caps["onnx_ocr_models_ready"].is_boolean());
        assert!(caps["onnx_icon_models_ready"].is_boolean());
        assert!(caps["ort_runtime_available"].is_boolean());
        assert!(caps["active_execution_provider"].is_string());
        assert_eq!(
            caps["onnx_feature_enabled"],
            serde_json::json!(crate::onnx_vision::onnx_compiled())
        );
        assert_eq!(caps["frame_ocr_cache"], serde_json::json!(true));
        assert_eq!(
            caps["pure_rust_template_color_matcher"],
            serde_json::json!(true)
        );
    }

    #[test]
    fn tesseract_languages_map_to_apple_vision_bcp47() {
        assert_eq!(
            tesseract_lang_to_vision_languages("eng+kor"),
            vec!["en-US", "ko-KR"]
        );
        assert_eq!(
            tesseract_lang_to_vision_languages("kor+kor+xyz"),
            vec!["ko-KR"]
        );
        assert!(tesseract_lang_to_vision_languages("xyz").is_empty());
    }

    #[test]
    fn apple_vision_bbox_flips_to_top_left_pixels() {
        // Lower-left origin: y=0.8,h=0.1 is near the TOP of a 1000px-tall image.
        let b = normalized_bbox_to_pixels(0.1, 0.8, 0.5, 0.1, 400, 1000);
        assert_eq!(b, BBox::new(40, 100, 200, 100));
        // Out-of-range values clamp inside the image.
        let c = normalized_bbox_to_pixels(-0.1, -0.1, 1.5, 1.5, 100, 200);
        assert_eq!(c, BBox::new(0, 0, 100, 200));
    }

    #[test]
    fn active_backend_is_a_known_name() {
        assert!(
            ["apple_vision", "onnx_ppocr", "tesseract", "none"].contains(&active_ocr_backend())
        );
        assert!(!default_ocr_engine().name().is_empty());
    }

    #[test]
    fn ocr_confidence_is_strictly_normalized_to_unit_interval() {
        // Shared Apple Vision / ONNX helper filters against 0..=100 min_confidence and emits 0.0..=1.0.
        assert_eq!(filter_and_normalize_unit_confidence(0.35, 35.0), Some(0.35));
        assert_eq!(filter_and_normalize_unit_confidence(0.34, 35.0), None);
        assert_eq!(
            filter_and_normalize_unit_confidence(0.9546, 35.0),
            Some(0.955)
        );
        assert_eq!(filter_and_normalize_unit_confidence(1.25, 35.0), Some(1.0));
        assert_eq!(filter_and_normalize_unit_confidence(-0.5, 0.0), Some(0.0));
        assert_eq!(filter_and_normalize_unit_confidence(f64::NAN, 0.0), None);
        assert_eq!(
            filter_and_normalize_unit_confidence(f64::INFINITY, 0.0),
            None
        );

        // Tesseract TSV parser also clamps out-of-range confidences into 0.0..=1.0.
        let tsv = "\
level\tpage_num\tblock_num\tpar_num\tline_num\tword_num\tleft\ttop\twidth\theight\tconf\ttext
5\t1\t1\t1\t1\t1\t10\t20\t40\t16\t105.0\tBright
5\t1\t1\t1\t2\t1\t10\t50\t40\t16\t35.0\tLow";
        let elems = parse_tesseract_tsv(tsv, 35.0);
        assert_eq!(elems.len(), 2);
        assert_eq!(elems[0].confidence, Some(1.0));
        assert_eq!(elems[1].confidence, Some(0.35));
        for el in &elems {
            let c = el.confidence.unwrap();
            assert!((0.0..=1.0).contains(&c), "out-of-range confidence {c}");
        }
    }

    #[test]
    fn bbox_saturates_and_tsv_handles_garbage() {
        let b = BBox::new(i32::MAX, i32::MAX, i32::MAX, i32::MAX);
        assert_eq!(b.x2(), i32::MAX);
        assert_eq!(b.y2(), i32::MAX);
        assert_eq!(b.center(), (i32::MAX, i32::MAX));
        assert!(b.area() > 0);
        let n = BBox::new(i32::MIN, i32::MIN, 10, 10);
        assert_eq!(n.x2(), i32::MIN + 10);
        assert_eq!(BBox::new(0, 0, 0, 0).iou(&b), 0.0);
        assert_eq!(parse_tesseract_tsv("", 0.0).len(), 0);
        assert_eq!(parse_tesseract_tsv("only header", 0.0).len(), 0);
        assert_eq!(parse_tesseract_tsv("\u{2603}\tgarbage\n5\t1\t1\t1\t1\t1\tx\ty\tz\tw\tNaN\t😀", 0.0).len(), 0);
        let nb = normalized_bbox_to_pixels(f64::NAN, f64::NAN, f64::NAN, f64::NAN, 100, 100);
        let _ = (nb.x, nb.width);
        let inf = normalized_bbox_to_pixels(1e30, -1e30, 1e30, 1e30, u32::MAX, u32::MAX);
        let _ = (inf.x, inf.width);
    }
}
