//! MaaFramework-style declarative multi-engine Vision Recognition DAG.
//!
//! Enables composing multi-step visual recognition pipelines in pure Rust over:
//! - `DirectHit` (anchor / pass-through node)
//! - `TemplateMatch` (NCC RGBA template matching)
//! - `FeatureMatch` (FAST-9 + rotated BRIEF + RANSAC)
//! - `ColorMatch` (8-connected RGB range blobs)
//! - `OcrTextMatch` (substring / exact match over fused OCR/AX [`UiElement`]s)
//! - `IconLabelMatch` (icon role/label match over [`UiElement`]s; taxonomy synonyms such as
//!   `menu` ~ `hamburger?` match via [`crate::icon_cls::icon_labels_equivalent`])
//! - Compositional `And` / `Or` / `Not` combinators
//!
//! Supports `RoiInheritance` (`FullScreen`, `Fixed(RegionCrop)`, `FromPreviousMatch`),
//! `inverse` negation, `next` / `on_error` fallback edges, and a deterministic `max_steps`
//! cycle guard.

use std::collections::{BTreeMap, HashSet};
use std::io::Cursor;

use base64::Engine as _;
use image::{GenericImageView, ImageFormat};
use serde::{Deserialize, Serialize};

use crate::error::{VisionError, VisionResult};
use crate::feature_match::{FeatureMatchOptions, match_feature_png};
use crate::matcher::{
    MatchOrder, TemplateMatchOptions, match_color_region_png,
    match_template_png_with_options_and_roi_space,
};
use crate::ocr::{BBox, UiElement};
use crate::som::RegionCrop;

/// ROI selection policy for a [`VisionNode`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum RoiInheritance {
    /// Scan the entire screen image / element list.
    #[default]
    FullScreen,
    /// Restrict recognition to a fixed pixel crop.
    Fixed(RegionCrop),
    /// Restrict recognition to the bounding box matched by the previous successful node.
    FromPreviousMatch,
}

/// Declarative recognition predicate attached to a [`VisionNode`].
#[derive(Debug, Clone, PartialEq)]
pub enum RecognitionSpec {
    /// Always matches (anchor / unconditional transition node).
    DirectHit,
    /// Pure-Rust zero-mean NCC template match.
    TemplateMatch {
        template_png: Vec<u8>,
        threshold: f64,
        alpha_threshold: u8,
        green_mask: bool,
        scales: Vec<f32>,
        scale_ref_width: Option<u32>,
        order_by: MatchOrder,
        result_index: usize,
    },
    /// Scale/rotation-tolerant FAST-9 + BRIEF + RANSAC feature match.
    FeatureMatch {
        template_png: Vec<u8>,
        min_inliers: usize,
        min_inlier_ratio: f64,
    },
    /// 8-connected RGB range blob match.
    ColorMatch {
        rgb_min: [u8; 3],
        rgb_max: [u8; 3],
        min_pixels: usize,
    },
    /// Text match over OCR / fused [`UiElement`] detections.
    OcrTextMatch {
        text: String,
        exact: bool,
        case_sensitive: bool,
        min_confidence: Option<f64>,
    },
    /// Icon label match over [`UiElement`] detections (`role == "icon"` or icon-labeled node).
    IconLabelMatch {
        label: String,
        exact: bool,
        min_confidence: Option<f64>,
    },
    /// All sub-recognizers must hit within the same ROI.
    And(Vec<RecognitionSpec>),
    /// First matching sub-recognizer wins (single-node multi-engine fallback chain).
    Or(Vec<RecognitionSpec>),
    /// Logical negation of the inner recognizer.
    Not(Box<RecognitionSpec>),
}

#[derive(Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum RecognitionSpecSer<'a> {
    DirectHit,
    TemplateMatch {
        template_png: &'a [u8],
        threshold: f64,
        alpha_threshold: u8,
        green_mask: bool,
        scales: &'a [f32],
        scale_ref_width: Option<u32>,
        order_by: MatchOrder,
        result_index: usize,
    },
    FeatureMatch {
        template_png: &'a [u8],
        min_inliers: usize,
        min_inlier_ratio: f64,
    },
    ColorMatch {
        rgb_min: &'a [u8; 3],
        rgb_max: &'a [u8; 3],
        min_pixels: usize,
    },
    OcrTextMatch {
        text: &'a str,
        exact: bool,
        case_sensitive: bool,
        min_confidence: Option<f64>,
    },
    IconLabelMatch {
        label: &'a str,
        exact: bool,
        min_confidence: Option<f64>,
    },
    And {
        specs: &'a [RecognitionSpec],
    },
    Or {
        specs: &'a [RecognitionSpec],
    },
    Not {
        spec: &'a RecognitionSpec,
    },
}

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum RecognitionSpecDe {
    DirectHit,
    TemplateMatch {
        #[serde(default)]
        template_png: Vec<u8>,
        #[serde(default)]
        template_b64: Option<String>,
        threshold: f64,
        #[serde(default = "default_alpha_threshold")]
        alpha_threshold: u8,
        #[serde(default)]
        green_mask: bool,
        #[serde(default)]
        scales: Vec<f32>,
        #[serde(default)]
        scale_ref_width: Option<u32>,
        #[serde(default)]
        order_by: MatchOrder,
        #[serde(default)]
        result_index: usize,
    },
    FeatureMatch {
        #[serde(default)]
        template_png: Vec<u8>,
        #[serde(default)]
        template_b64: Option<String>,
        #[serde(default = "default_min_inliers")]
        min_inliers: usize,
        #[serde(default = "default_min_inlier_ratio")]
        min_inlier_ratio: f64,
    },
    ColorMatch {
        rgb_min: [u8; 3],
        rgb_max: [u8; 3],
        #[serde(default = "default_min_pixels")]
        min_pixels: usize,
    },
    OcrTextMatch {
        text: String,
        #[serde(default)]
        exact: bool,
        #[serde(default)]
        case_sensitive: bool,
        #[serde(default)]
        min_confidence: Option<f64>,
    },
    IconLabelMatch {
        label: String,
        #[serde(default)]
        exact: bool,
        #[serde(default)]
        min_confidence: Option<f64>,
    },
    And {
        #[serde(alias = "children")]
        specs: Vec<RecognitionSpec>,
    },
    Or {
        #[serde(alias = "children")]
        specs: Vec<RecognitionSpec>,
    },
    Not {
        #[serde(alias = "inner")]
        spec: Box<RecognitionSpec>,
    },
}

impl Serialize for RecognitionSpec {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let repr = match self {
            Self::DirectHit => RecognitionSpecSer::DirectHit,
            Self::TemplateMatch {
                template_png,
                threshold,
                alpha_threshold,
                green_mask,
                scales,
                scale_ref_width,
                order_by,
                result_index,
            } => RecognitionSpecSer::TemplateMatch {
                template_png,
                threshold: *threshold,
                alpha_threshold: *alpha_threshold,
                green_mask: *green_mask,
                scales,
                scale_ref_width: *scale_ref_width,
                order_by: *order_by,
                result_index: *result_index,
            },
            Self::FeatureMatch {
                template_png,
                min_inliers,
                min_inlier_ratio,
            } => RecognitionSpecSer::FeatureMatch {
                template_png,
                min_inliers: *min_inliers,
                min_inlier_ratio: *min_inlier_ratio,
            },
            Self::ColorMatch {
                rgb_min,
                rgb_max,
                min_pixels,
            } => RecognitionSpecSer::ColorMatch {
                rgb_min,
                rgb_max,
                min_pixels: *min_pixels,
            },
            Self::OcrTextMatch {
                text,
                exact,
                case_sensitive,
                min_confidence,
            } => RecognitionSpecSer::OcrTextMatch {
                text,
                exact: *exact,
                case_sensitive: *case_sensitive,
                min_confidence: *min_confidence,
            },
            Self::IconLabelMatch {
                label,
                exact,
                min_confidence,
            } => RecognitionSpecSer::IconLabelMatch {
                label,
                exact: *exact,
                min_confidence: *min_confidence,
            },
            Self::And(specs) => RecognitionSpecSer::And { specs },
            Self::Or(specs) => RecognitionSpecSer::Or { specs },
            Self::Not(spec) => RecognitionSpecSer::Not { spec },
        };
        repr.serialize(serializer)
    }
}

fn resolve_template_bytes<E: serde::de::Error>(
    template_png: Vec<u8>,
    template_b64: Option<String>,
) -> Result<Vec<u8>, E> {
    match template_b64 {
        Some(b64) => {
            if !template_png.is_empty() {
                return Err(E::custom(
                    "specify either template_png or template_b64, not both",
                ));
            }
            base64::engine::general_purpose::STANDARD
                .decode(b64.trim())
                .map_err(|e| E::custom(format!("invalid template_b64: {e}")))
        }
        None => Ok(template_png),
    }
}

impl<'de> Deserialize<'de> for RecognitionSpec {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let repr = RecognitionSpecDe::deserialize(deserializer)?;
        Ok(match repr {
            RecognitionSpecDe::DirectHit => Self::DirectHit,
            RecognitionSpecDe::TemplateMatch {
                template_png,
                template_b64,
                threshold,
                alpha_threshold,
                green_mask,
                scales,
                scale_ref_width,
                order_by,
                result_index,
            } => Self::TemplateMatch {
                template_png: resolve_template_bytes(template_png, template_b64)?,
                threshold,
                alpha_threshold,
                green_mask,
                scales,
                scale_ref_width,
                order_by,
                result_index,
            },
            RecognitionSpecDe::FeatureMatch {
                template_png,
                template_b64,
                min_inliers,
                min_inlier_ratio,
            } => Self::FeatureMatch {
                template_png: resolve_template_bytes(template_png, template_b64)?,
                min_inliers,
                min_inlier_ratio,
            },
            RecognitionSpecDe::ColorMatch {
                rgb_min,
                rgb_max,
                min_pixels,
            } => Self::ColorMatch {
                rgb_min,
                rgb_max,
                min_pixels,
            },
            RecognitionSpecDe::OcrTextMatch {
                text,
                exact,
                case_sensitive,
                min_confidence,
            } => Self::OcrTextMatch {
                text,
                exact,
                case_sensitive,
                min_confidence,
            },
            RecognitionSpecDe::IconLabelMatch {
                label,
                exact,
                min_confidence,
            } => Self::IconLabelMatch {
                label,
                exact,
                min_confidence,
            },
            RecognitionSpecDe::And { specs } => Self::And(specs),
            RecognitionSpecDe::Or { specs } => Self::Or(specs),
            RecognitionSpecDe::Not { spec } => Self::Not(spec),
        })
    }
}

const fn default_alpha_threshold() -> u8 {
    128
}

const fn default_min_inliers() -> usize {
    10
}

const fn default_min_inlier_ratio() -> f64 {
    0.2
}

const fn default_min_pixels() -> usize {
    16
}

/// A single node inside a [`VisionDag`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct VisionNode {
    pub name: String,
    pub recognition: RecognitionSpec,
    #[serde(default)]
    pub roi: RoiInheritance,
    /// When `true`, inverts the recognition hit/miss outcome.
    #[serde(default)]
    pub inverse: bool,
    /// Candidate successor node names tried in order after this node hits.
    #[serde(default)]
    pub next: Vec<String>,
    /// Candidate fallback node names tried in order when this node (or all `next`) misses.
    #[serde(default)]
    pub on_error: Vec<String>,
    /// Action performed by [`execute_vision_dag_loop`] after this node hits (ignored by the
    /// single-frame [`execute_vision_dag`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action: Option<DagAction>,
    /// High-priority handler nodes (popups, permission prompts, ads) checked on every tick while
    /// waiting on this node's `next` candidates. A firing handler runs its own action and the
    /// interrupted wait resumes. Handlers are not nested: a handler's own `interrupt` is ignored.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub interrupt: Vec<String>,
    /// How long (driver clock) the loop waits for this node's `next` candidates before taking
    /// `on_error`. `None` uses [`DagLoopOptions::default_timeout_ms`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_ms: Option<u64>,
    /// Extra attempts after this node's action fails (driver error) before giving up.
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub max_retries: u32,
    /// Pause after this node's action so the UI can settle.
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub post_delay_ms: u64,
    /// Minimum spacing between recognition ticks while waiting on this node's candidates.
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub rate_limit_ms: u64,
}

fn is_zero_u32(v: &u32) -> bool {
    *v == 0
}

fn is_zero_u64(v: &u64) -> bool {
    *v == 0
}

impl VisionNode {
    pub fn new(name: impl Into<String>, recognition: RecognitionSpec) -> Self {
        Self {
            name: name.into(),
            recognition,
            roi: RoiInheritance::FullScreen,
            inverse: false,
            next: Vec::new(),
            on_error: Vec::new(),
            action: None,
            interrupt: Vec::new(),
            timeout_ms: None,
            max_retries: 0,
            post_delay_ms: 0,
            rate_limit_ms: 0,
        }
    }

    pub fn with_action(mut self, action: DagAction) -> Self {
        self.action = Some(action);
        self
    }

    pub fn with_interrupt(mut self, interrupt: Vec<String>) -> Self {
        self.interrupt = interrupt;
        self
    }

    pub fn with_timeout_ms(mut self, timeout_ms: u64) -> Self {
        self.timeout_ms = Some(timeout_ms);
        self
    }

    pub fn with_max_retries(mut self, max_retries: u32) -> Self {
        self.max_retries = max_retries;
        self
    }

    pub fn with_post_delay_ms(mut self, post_delay_ms: u64) -> Self {
        self.post_delay_ms = post_delay_ms;
        self
    }

    pub fn with_rate_limit_ms(mut self, rate_limit_ms: u64) -> Self {
        self.rate_limit_ms = rate_limit_ms;
        self
    }

    pub fn with_roi(mut self, roi: RoiInheritance) -> Self {
        self.roi = roi;
        self
    }

    pub fn with_inverse(mut self, inverse: bool) -> Self {
        self.inverse = inverse;
        self
    }

    pub fn with_next(mut self, next: Vec<String>) -> Self {
        self.next = next;
        self
    }

    pub fn with_on_error(mut self, on_error: Vec<String>) -> Self {
        self.on_error = on_error;
        self
    }
}

/// Declarative MaaFramework-style Vision Recognition DAG.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct VisionDag {
    pub nodes: BTreeMap<String, VisionNode>,
}

impl VisionDag {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(&mut self, node: VisionNode) -> Option<VisionNode> {
        self.nodes.insert(node.name.clone(), node)
    }

    pub fn get(&self, name: &str) -> Option<&VisionNode> {
        self.nodes.get(name)
    }

    /// Validate that every `next` and `on_error` edge targets an existing node.
    pub fn validate(&self) -> VisionResult<()> {
        for (name, node) in &self.nodes {
            if let Some(action) = &node.action {
                action.validate().map_err(|e| {
                    VisionError::InvalidArgs(format!("VisionDag node '{name}' action: {e}"))
                })?;
            }
            if node.post_delay_ms > MAX_DAG_DELAY_MS || node.rate_limit_ms > MAX_DAG_DELAY_MS {
                return Err(VisionError::InvalidArgs(format!(
                    "VisionDag node '{name}' post_delay_ms/rate_limit_ms must be <= {MAX_DAG_DELAY_MS}."
                )));
            }
            for target in node
                .next
                .iter()
                .chain(node.on_error.iter())
                .chain(node.interrupt.iter())
            {
                if !self.nodes.contains_key(target) {
                    return Err(VisionError::InvalidArgs(format!(
                        "VisionDag node '{name}' references unknown target node '{target}'."
                    )));
                }
            }
        }
        Ok(())
    }

    /// Deserialize a [`VisionDag`] from JSON and validate its edge references.
    pub fn from_json_str(json: &str) -> VisionResult<Self> {
        let dag: Self = serde_json::from_str(json)
            .map_err(|e| VisionError::InvalidArgs(format!("invalid VisionDag JSON: {e}")))?;
        dag.validate()?;
        Ok(dag)
    }

    /// Serialize this [`VisionDag`] as pretty-printed JSON.
    pub fn to_json_pretty(&self) -> VisionResult<String> {
        serde_json::to_string_pretty(self)
            .map_err(|e| VisionError::InvalidArgs(format!("failed to serialize VisionDag: {e}")))
    }
}

/// Per-node execution trace recorded during [`execute_vision_dag`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DagTraceEntry {
    pub step: usize,
    pub node: String,
    pub engine: String,
    pub matched: bool,
    pub inverse_applied: bool,
    pub roi: Option<BBox>,
    pub bounds: Option<BBox>,
    pub score: Option<f64>,
    pub detail: String,
}

/// Summary of running [`execute_vision_dag`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DagRunResult {
    pub matched: bool,
    pub entry_node: String,
    pub final_node: Option<String>,
    pub final_bounds: Option<BBox>,
    pub steps_executed: usize,
    pub trace: Vec<DagTraceEntry>,
}

struct EvalHit {
    engine: String,
    bounds: Option<BBox>,
    score: Option<f64>,
    detail: String,
}

fn crop_to_bbox(crop: RegionCrop) -> BBox {
    BBox::new(
        crop.x as i32,
        crop.y as i32,
        crop.width as i32,
        crop.height as i32,
    )
}

fn resolve_roi(
    inheritance: RoiInheritance,
    prev_match: Option<BBox>,
) -> Result<Option<BBox>, String> {
    match inheritance {
        RoiInheritance::FullScreen => Ok(None),
        RoiInheritance::Fixed(crop) => {
            if crop.width == 0 || crop.height == 0 {
                return Err("Fixed ROI crop must have non-zero width and height.".to_string());
            }
            Ok(Some(crop_to_bbox(crop)))
        }
        RoiInheritance::FromPreviousMatch => match prev_match {
            Some(b) if b.width > 0 && b.height > 0 => Ok(Some(b)),
            Some(_) => Err("Previous match bounds have zero area for ROI inheritance.".to_string()),
            None => Err("FromPreviousMatch requested before any prior node matched.".to_string()),
        },
    }
}

fn crop_png_to_roi(screen_png: &[u8], roi: BBox) -> VisionResult<(Vec<u8>, i32, i32)> {
    let img = image::load_from_memory(screen_png)?;
    let (w, h) = img.dimensions();
    let x1 = roi.x.clamp(0, w as i32) as u32;
    let y1 = roi.y.clamp(0, h as i32) as u32;
    let x2 = roi.x2().clamp(0, w as i32) as u32;
    let y2 = roi.y2().clamp(0, h as i32) as u32;
    if x2 <= x1 || y2 <= y1 {
        return Err(VisionError::InvalidArgs(format!(
            "ROI {roi:?} lies outside image dimensions {w}x{h}."
        )));
    }
    let cropped = img.crop_imm(x1, y1, x2 - x1, y2 - y1);
    let mut out = Vec::new();
    cropped.write_to(&mut Cursor::new(&mut out), ImageFormat::Png)?;
    Ok((out, x1 as i32, y1 as i32))
}

fn element_in_roi(el: &UiElement, roi: Option<BBox>) -> bool {
    let Some(r) = roi else {
        return true;
    };
    let (cx, cy) = el.center;
    (cx >= r.x && cx < r.x2() && cy >= r.y && cy < r.y2()) || el.bounds.iou(&r) > 0.0
}

fn text_matches(haystack: &str, needle: &str, exact: bool, case_sensitive: bool) -> bool {
    let h = haystack.trim();
    let n = needle.trim();
    if n.is_empty() {
        return false;
    }
    if case_sensitive {
        if exact { h == n } else { h.contains(n) }
    } else {
        let hl = h.to_ascii_lowercase();
        let nl = n.to_ascii_lowercase();
        if exact { hl == nl } else { hl.contains(&nl) }
    }
}

fn is_roi_fit_error(err: &VisionError) -> bool {
    matches!(
        err,
        VisionError::InvalidArgs(msg)
            if msg.contains("must fit")
                || msg.contains("does not intersect")
                || msg.contains("lies outside image dimensions")
                || msg.contains("out of screen bounds")
    )
}

fn eval_spec(
    spec: &RecognitionSpec,
    screen_png: &[u8],
    elements: &[UiElement],
    roi: Option<BBox>,
    roi_is_screen_space: bool,
) -> VisionResult<Result<EvalHit, String>> {
    match spec {
        RecognitionSpec::DirectHit => Ok(Ok(EvalHit {
            engine: "direct_hit".to_string(),
            bounds: roi,
            score: Some(1.0),
            detail: "direct hit".to_string(),
        })),
        RecognitionSpec::TemplateMatch {
            template_png,
            threshold,
            alpha_threshold,
            green_mask,
            scales,
            scale_ref_width,
            order_by,
            result_index,
        } => {
            let matches = match match_template_png_with_options_and_roi_space(
                screen_png,
                template_png,
                *threshold,
                1,
                TemplateMatchOptions {
                    roi,
                    alpha_threshold: *alpha_threshold,
                    scale_ref_width: *scale_ref_width,
                    scales: scales.clone(),
                    green_mask: *green_mask,
                    order_by: *order_by,
                    result_index: *result_index,
                },
                roi_is_screen_space,
            ) {
                Ok(m) => m,
                Err(e) if is_roi_fit_error(&e) => return Ok(Err(e.to_string())),
                Err(e) => return Err(e),
            };
            if let Some(m) = matches.into_iter().next() {
                Ok(Ok(EvalHit {
                    engine: "template".to_string(),
                    bounds: Some(m.bounds),
                    score: Some(m.score),
                    detail: format!("template matched score={:.3}", m.score),
                }))
            } else {
                Ok(Err(format!("template below threshold {threshold:.3}")))
            }
        }
        RecognitionSpec::FeatureMatch {
            template_png,
            min_inliers,
            min_inlier_ratio,
        } => {
            let opts = FeatureMatchOptions {
                min_inliers: *min_inliers,
                min_inlier_ratio: *min_inlier_ratio,
                ..FeatureMatchOptions::default()
            };
            let (buf, ox, oy) = if let Some(r) = roi {
                let (cropped, x, y) = match crop_png_to_roi(screen_png, r) {
                    Ok(v) => v,
                    Err(e) if is_roi_fit_error(&e) => return Ok(Err(e.to_string())),
                    Err(e) => return Err(e),
                };
                (Some(cropped), x, y)
            } else {
                (None, 0, 0)
            };
            let slice = buf.as_deref().unwrap_or(screen_png);
            let fm_opt = match match_feature_png(slice, template_png, &opts) {
                Ok(v) => v,
                Err(e) if is_roi_fit_error(&e) => return Ok(Err(e.to_string())),
                Err(e) => return Err(e),
            };
            if let Some(mut fm) = fm_opt {
                fm.bounds.x = fm.bounds.x.saturating_add(ox);
                fm.bounds.y = fm.bounds.y.saturating_add(oy);
                Ok(Ok(EvalHit {
                    engine: "feature".to_string(),
                    bounds: Some(fm.bounds),
                    score: Some(fm.score),
                    detail: format!(
                        "feature matched inliers={}/{}",
                        fm.inliers, fm.total_matches
                    ),
                }))
            } else {
                Ok(Err("feature match found no geometric inliers".to_string()))
            }
        }
        RecognitionSpec::ColorMatch {
            rgb_min,
            rgb_max,
            min_pixels,
        } => {
            let (buf, ox, oy) = if let Some(r) = roi {
                let (cropped, x, y) = match crop_png_to_roi(screen_png, r) {
                    Ok(v) => v,
                    Err(e) if is_roi_fit_error(&e) => return Ok(Err(e.to_string())),
                    Err(e) => return Err(e),
                };
                (Some(cropped), x, y)
            } else {
                (None, 0, 0)
            };
            let slice = buf.as_deref().unwrap_or(screen_png);
            if let Some((mut bounds, px)) =
                match_color_region_png(slice, *rgb_min, *rgb_max, *min_pixels)?
            {
                bounds.x = bounds.x.saturating_add(ox);
                bounds.y = bounds.y.saturating_add(oy);
                Ok(Ok(EvalHit {
                    engine: "color".to_string(),
                    bounds: Some(bounds),
                    score: Some(px as f64),
                    detail: format!("color matched {px} pixels"),
                }))
            } else {
                Ok(Err(format!(
                    "color region had fewer than {min_pixels} pixels"
                )))
            }
        }
        RecognitionSpec::OcrTextMatch {
            text,
            exact,
            case_sensitive,
            min_confidence,
        } => {
            let matched = elements.iter().find(|el| {
                element_in_roi(el, roi)
                    && min_confidence.is_none_or(|min_c| el.confidence.unwrap_or(1.0) >= min_c)
                    && text_matches(&el.label, text, *exact, *case_sensitive)
            });
            if let Some(el) = matched {
                Ok(Ok(EvalHit {
                    engine: "ocr".to_string(),
                    bounds: Some(el.bounds),
                    score: el.confidence.or(Some(1.0)),
                    detail: format!("ocr matched {:?}", el.label),
                }))
            } else {
                Ok(Err(format!("ocr text {text:?} not found in ROI")))
            }
        }
        RecognitionSpec::IconLabelMatch {
            label,
            exact,
            min_confidence,
        } => {
            let matched = elements.iter().find(|el| {
                let is_icon = el.role.eq_ignore_ascii_case("icon")
                    || el.source.to_ascii_lowercase().contains("icon")
                    || el.source.to_ascii_lowercase().contains("vision");
                is_icon
                    && element_in_roi(el, roi)
                    && min_confidence.is_none_or(|min_c| el.confidence.unwrap_or(1.0) >= min_c)
                    && (text_matches(&el.label, label, *exact, false)
                        || crate::icon_cls::icon_labels_equivalent(&el.label, label))
            });
            if let Some(el) = matched {
                Ok(Ok(EvalHit {
                    engine: "icon".to_string(),
                    bounds: Some(el.bounds),
                    score: el.confidence.or(Some(1.0)),
                    detail: format!("icon matched {:?}", el.label),
                }))
            } else {
                Ok(Err(format!("icon label {label:?} not found in ROI")))
            }
        }
        RecognitionSpec::And(children) => {
            if children.is_empty() {
                return Ok(Err("empty And combinator".to_string()));
            }
            let mut combined_bounds: Option<BBox> = None;
            let mut min_score: Option<f64> = None;
            let mut engines = Vec::with_capacity(children.len());
            for child in children {
                match eval_spec(child, screen_png, elements, roi, roi_is_screen_space)? {
                    Ok(hit) => {
                        engines.push(hit.engine);
                        if combined_bounds.is_none() {
                            combined_bounds = hit.bounds;
                        }
                        if let Some(s) = hit.score {
                            min_score = Some(min_score.map_or(s, |cur| cur.min(s)));
                        }
                    }
                    Err(reason) => return Ok(Err(format!("and branch missed: {reason}"))),
                }
            }
            Ok(Ok(EvalHit {
                engine: format!("and({})", engines.join("+")),
                bounds: combined_bounds,
                score: min_score,
                detail: "all And branches matched".to_string(),
            }))
        }
        RecognitionSpec::Or(children) => {
            let mut misses = Vec::new();
            for child in children {
                match eval_spec(child, screen_png, elements, roi, roi_is_screen_space)? {
                    Ok(hit) => return Ok(Ok(hit)),
                    Err(reason) => misses.push(reason),
                }
            }
            Ok(Err(format!(
                "all Or branches missed: {}",
                misses.join("; ")
            )))
        }
        RecognitionSpec::Not(inner) => {
            match eval_spec(inner, screen_png, elements, roi, roi_is_screen_space)? {
                Ok(hit) => Ok(Err(format!("not negated hit from {}", hit.engine))),
                Err(reason) => Ok(Ok(EvalHit {
                    engine: "not".to_string(),
                    bounds: roi,
                    score: Some(1.0),
                    detail: format!("not matched ({reason})"),
                })),
            }
        }
    }
}

struct NodeOutcome {
    matched: bool,
    bounds: Option<BBox>,
}

struct NodeEval {
    matched: bool,
    engine: String,
    roi: Option<BBox>,
    bounds: Option<BBox>,
    score: Option<f64>,
    detail: String,
}

/// Evaluate one node against one frame (ROI resolution, recognition, `inverse`). Shared by the
/// single-frame executor and the multi-frame loop.
fn evaluate_node_core(
    node: &VisionNode,
    screen_png: &[u8],
    elements: &[UiElement],
    prev_match: Option<BBox>,
) -> VisionResult<NodeEval> {
    let roi = match resolve_roi(node.roi, prev_match) {
        Ok(r) => r,
        Err(reason) => {
            return Ok(NodeEval {
                matched: node.inverse,
                engine: "roi".to_string(),
                roi: None,
                bounds: None,
                score: None,
                detail: reason,
            });
        }
    };

    let roi_is_screen_space = matches!(node.roi, RoiInheritance::FromPreviousMatch);
    let raw = eval_spec(
        &node.recognition,
        screen_png,
        elements,
        roi,
        roi_is_screen_space,
    )?;
    let (matched, engine, bounds, score, detail) = match raw {
        Ok(hit) => {
            let final_match = !node.inverse;
            (
                final_match,
                hit.engine,
                if final_match { hit.bounds } else { None },
                hit.score,
                if node.inverse {
                    format!("inverted hit ({})", hit.detail)
                } else {
                    hit.detail
                },
            )
        }
        Err(reason) => {
            let final_match = node.inverse;
            (
                final_match,
                "miss".to_string(),
                if final_match { roi } else { None },
                None,
                if node.inverse {
                    format!("inverted miss ({reason})")
                } else {
                    reason
                },
            )
        }
    };
    Ok(NodeEval {
        matched,
        engine,
        roi,
        bounds,
        score,
        detail,
    })
}

fn evaluate_single_node(
    node: &VisionNode,
    screen_png: &[u8],
    elements: &[UiElement],
    prev_match: Option<BBox>,
    steps_executed: &mut usize,
    max_steps: usize,
    trace: &mut Vec<DagTraceEntry>,
) -> VisionResult<NodeOutcome> {
    if *steps_executed >= max_steps {
        return Err(VisionError::Backend(format!(
            "Vision DAG exceeded max_steps ({max_steps}); cycle or runaway graph detected."
        )));
    }
    *steps_executed += 1;
    let step_num = *steps_executed;

    let ev = evaluate_node_core(node, screen_png, elements, prev_match)?;
    trace.push(DagTraceEntry {
        step: step_num,
        node: node.name.clone(),
        engine: ev.engine,
        matched: ev.matched,
        inverse_applied: node.inverse,
        roi: ev.roi,
        bounds: ev.bounds,
        score: ev.score,
        detail: ev.detail,
    });

    Ok(NodeOutcome {
        matched: ev.matched,
        bounds: ev.bounds,
    })
}

/// Execute a declarative [`VisionDag`] starting at `entry_node`.
///
/// Evaluation rules:
/// 1. Validates `max_steps >= 1`, `entry_node` exists, and all `next`/`on_error` edges resolve.
/// 2. Evaluates `entry_node`. On hit, scans `current.next` in priority order and transitions to the
///    first hitting successor (propagating its `bounds` for `FromPreviousMatch`).
/// 3. On miss (or when every `next` candidate misses), scans `current.on_error` in order.
/// 4. Guards against cycles via both `max_steps` step cap and `(node_name, prev_match)` repeat
///    detection across transitions.
pub fn execute_vision_dag(
    dag: &VisionDag,
    entry_node: &str,
    screen_png: &[u8],
    elements: &[UiElement],
    max_steps: usize,
) -> VisionResult<DagRunResult> {
    if max_steps == 0 {
        return Err(VisionError::InvalidArgs(
            "Vision DAG max_steps must be >= 1.".to_string(),
        ));
    }
    dag.validate()?;
    let entry = dag.get(entry_node).ok_or_else(|| {
        VisionError::InvalidArgs(format!(
            "Vision DAG entry_node '{entry_node}' does not exist."
        ))
    })?;

    type VisitedStateKey = (String, Option<(i32, i32, i32, i32)>);

    let mut steps_executed = 0usize;
    let mut trace = Vec::new();
    let mut prev_match: Option<BBox> = None;
    let mut visited_states: HashSet<VisitedStateKey> = HashSet::new();

    let first = evaluate_single_node(
        entry,
        screen_png,
        elements,
        prev_match,
        &mut steps_executed,
        max_steps,
        &mut trace,
    )?;

    let mut current_name: String;
    let mut last_matched: bool = first.matched;
    let mut final_node: Option<String>;
    if first.matched {
        if let Some(b) = first.bounds {
            prev_match = Some(b);
        }
        current_name = entry.name.clone();
        final_node = Some(entry.name.clone());
    } else {
        // Try entry.on_error fallback chain.
        let mut recovered: Option<String> = None;
        for err_target in &entry.on_error {
            let target_node = dag.get(err_target).ok_or_else(|| {
                VisionError::InvalidArgs(format!("Unknown DAG node '{err_target}'"))
            })?;
            let outcome = evaluate_single_node(
                target_node,
                screen_png,
                elements,
                prev_match,
                &mut steps_executed,
                max_steps,
                &mut trace,
            )?;
            if outcome.matched {
                if let Some(b) = outcome.bounds {
                    prev_match = Some(b);
                }
                recovered = Some(target_node.name.clone());
                break;
            }
        }
        let Some(rec_name) = recovered else {
            return Ok(DagRunResult {
                matched: false,
                entry_node: entry_node.to_string(),
                final_node: None,
                final_bounds: None,
                steps_executed,
                trace,
            });
        };
        current_name = rec_name.clone();
        final_node = Some(rec_name);
        last_matched = true;
    }

    loop {
        let state_key = (
            current_name.clone(),
            prev_match.map(|b| (b.x, b.y, b.width, b.height)),
        );
        if !visited_states.insert(state_key) {
            return Err(VisionError::Backend(format!(
                "Vision DAG cycle detected revisiting node '{current_name}' with identical ROI."
            )));
        }

        let cur_node = dag.get(&current_name).ok_or_else(|| {
            VisionError::InvalidArgs(format!("Unknown DAG node '{current_name}'"))
        })?;

        if cur_node.next.is_empty() {
            break;
        }

        let mut next_hit: Option<(String, Option<BBox>)> = None;
        for cand_name in &cur_node.next {
            let cand_node = dag.get(cand_name).ok_or_else(|| {
                VisionError::InvalidArgs(format!("Unknown DAG node '{cand_name}'"))
            })?;
            let outcome = evaluate_single_node(
                cand_node,
                screen_png,
                elements,
                prev_match,
                &mut steps_executed,
                max_steps,
                &mut trace,
            )?;
            if outcome.matched {
                next_hit = Some((cand_node.name.clone(), outcome.bounds));
                break;
            }
        }

        if let Some((next_name, next_bounds)) = next_hit {
            if let Some(b) = next_bounds {
                prev_match = Some(b);
            }
            current_name = next_name.clone();
            final_node = Some(next_name);
            last_matched = true;
            continue;
        }

        // No `next` candidate matched -> try `on_error` recovery edges.
        let mut err_hit: Option<(String, Option<BBox>)> = None;
        for err_name in &cur_node.on_error {
            let err_node = dag.get(err_name).ok_or_else(|| {
                VisionError::InvalidArgs(format!("Unknown DAG node '{err_name}'"))
            })?;
            let outcome = evaluate_single_node(
                err_node,
                screen_png,
                elements,
                prev_match,
                &mut steps_executed,
                max_steps,
                &mut trace,
            )?;
            if outcome.matched {
                err_hit = Some((err_node.name.clone(), outcome.bounds));
                break;
            }
        }

        if let Some((err_name, err_bounds)) = err_hit {
            if let Some(b) = err_bounds {
                prev_match = Some(b);
            }
            current_name = err_name.clone();
            final_node = Some(err_name);
            last_matched = true;
        } else {
            last_matched = false;
            break;
        }
    }

    Ok(DagRunResult {
        matched: last_matched,
        entry_node: entry_node.to_string(),
        final_node,
        final_bounds: if last_matched { prev_match } else { None },
        steps_executed,
        trace,
    })
}

// ---------------------------------------------------------------------------------------------
// Multi-frame reactive execution
// ---------------------------------------------------------------------------------------------

/// Upper bound for any single configured delay / wait (one minute).
pub const MAX_DAG_DELAY_MS: u64 = 60_000;
const MAX_DAG_TYPE_TEXT_CHARS: usize = 1000;

const fn default_swipe_duration_ms() -> u64 {
    300
}

/// Declarative action attached to a [`VisionNode`], executed by [`execute_vision_dag_loop`].
///
/// `Debug` deliberately redacts `TypeText` payloads (typed text must never reach logs/audit).
#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum DagAction {
    /// Tap at `(x, y)`, or at the centre of the node's matched bounds when both are omitted.
    Tap {
        #[serde(default)]
        x: Option<i32>,
        #[serde(default)]
        y: Option<i32>,
    },
    Swipe {
        x1: i32,
        y1: i32,
        x2: i32,
        y2: i32,
        #[serde(default = "default_swipe_duration_ms")]
        duration_ms: u64,
    },
    TypeText {
        text: String,
    },
    PressKey {
        key: String,
    },
    /// Sleep on the driver clock.
    Wait {
        ms: u64,
    },
    /// Finish the run successfully.
    Stop,
}

impl std::fmt::Debug for DagAction {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Tap { x, y } => f.debug_struct("Tap").field("x", x).field("y", y).finish(),
            Self::Swipe {
                x1,
                y1,
                x2,
                y2,
                duration_ms,
            } => f
                .debug_struct("Swipe")
                .field("x1", x1)
                .field("y1", y1)
                .field("x2", x2)
                .field("y2", y2)
                .field("duration_ms", duration_ms)
                .finish(),
            Self::TypeText { text } => f
                .debug_struct("TypeText")
                .field("text_len", &text.chars().count())
                .finish(),
            Self::PressKey { key } => f.debug_struct("PressKey").field("key", key).finish(),
            Self::Wait { ms } => f.debug_struct("Wait").field("ms", ms).finish(),
            Self::Stop => f.write_str("Stop"),
        }
    }
}

impl DagAction {
    /// Static validation (bounds on waits / text, non-empty key, tap coordinates paired).
    pub fn validate(&self) -> Result<(), String> {
        match self {
            Self::Tap { x, y } if x.is_some() != y.is_some() => {
                Err("tap must give both `x` and `y`, or neither".to_string())
            }
            Self::Wait { ms } if *ms > MAX_DAG_DELAY_MS => {
                Err(format!("wait ms must be <= {MAX_DAG_DELAY_MS}"))
            }
            Self::Swipe { duration_ms, .. } if *duration_ms > MAX_DAG_DELAY_MS => {
                Err(format!("swipe duration_ms must be <= {MAX_DAG_DELAY_MS}"))
            }
            Self::TypeText { text }
                if text.is_empty() || text.chars().count() > MAX_DAG_TYPE_TEXT_CHARS =>
            {
                Err(format!(
                    "type_text must be 1..={MAX_DAG_TYPE_TEXT_CHARS} characters"
                ))
            }
            Self::PressKey { key } if key.trim().is_empty() => {
                Err("press_key requires a non-empty key".to_string())
            }
            _ => Ok(()),
        }
    }
}

/// A [`DagAction`] with concrete coordinates, handed to [`DagFrameDriver::perform`].
///
/// The host driver is responsible for every safety gate (read-only mode, blocked apps,
/// `FLAG_SECURE`, control locks); the DAG engine only decides *what* to do.
#[derive(Clone, PartialEq, Eq)]
pub enum DagCommand {
    Tap {
        x: i32,
        y: i32,
    },
    Swipe {
        x1: i32,
        y1: i32,
        x2: i32,
        y2: i32,
        duration_ms: u64,
    },
    TypeText {
        text: String,
    },
    PressKey {
        key: String,
    },
}

impl std::fmt::Debug for DagCommand {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.describe())
    }
}

impl DagCommand {
    /// Log-safe description (typed text is reduced to its length).
    pub fn describe(&self) -> String {
        match self {
            Self::Tap { x, y } => format!("tap({x},{y})"),
            Self::Swipe {
                x1,
                y1,
                x2,
                y2,
                duration_ms,
            } => format!("swipe({x1},{y1}->{x2},{y2},{duration_ms}ms)"),
            Self::TypeText { text } => format!("type_text(len={})", text.chars().count()),
            Self::PressKey { key } => format!("press_key({key})"),
        }
    }
}

/// One captured observation: screenshot plus fused OCR/AX/icon elements.
#[derive(Debug, Clone, Default)]
pub struct DagFrame {
    pub png: Vec<u8>,
    pub elements: Vec<UiElement>,
}

/// Host integration for [`execute_vision_dag_loop`]: capture, act, and time.
///
/// Time goes through the driver so runs are deterministic under a virtual clock in tests.
pub trait DagFrameDriver {
    /// Capture a fresh frame. Errors abort the run.
    fn capture(&mut self) -> VisionResult<DagFrame>;
    /// Perform a concrete command. An `Err` consumes one of the node's `max_retries`.
    fn perform(&mut self, command: &DagCommand) -> VisionResult<()>;
    /// Monotonic milliseconds on the driver clock.
    fn now_ms(&mut self) -> u64;
    /// Sleep `ms` on the driver clock.
    fn sleep_ms(&mut self, ms: u64);
}

/// Budgets and defaults for [`execute_vision_dag_loop`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DagLoopOptions {
    /// Hard cap on executed node hits (including interrupt handlers). Exceeding it ends the run
    /// with [`DagLoopOutcome::BudgetExhausted`].
    pub max_steps: usize,
    /// Hard cap on captured frames (guards idle polling).
    pub max_ticks: usize,
    /// Timeout applied to a candidate set when its owner node has no `timeout_ms`.
    pub default_timeout_ms: u64,
    /// Minimum spacing between ticks (raised per node by `rate_limit_ms`).
    pub tick_interval_ms: u64,
}

impl Default for DagLoopOptions {
    fn default() -> Self {
        Self {
            max_steps: 64,
            max_ticks: 2000,
            default_timeout_ms: 20_000,
            tick_interval_ms: 200,
        }
    }
}

/// Why [`execute_vision_dag_loop`] stopped.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DagLoopOutcome {
    /// Reached a node with no `next` candidates.
    Completed,
    /// A `Stop` action fired.
    Stopped,
    /// Candidates (and any `on_error` recovery) timed out.
    TimedOut,
    /// A node's action kept failing past `max_retries` with no `on_error` recovery.
    ActionFailed,
    /// `max_steps` or `max_ticks` was exhausted.
    BudgetExhausted,
}

impl DagLoopOutcome {
    pub fn is_success(self) -> bool {
        matches!(self, Self::Completed | Self::Stopped)
    }
}

/// Per-evaluation trace entry of [`execute_vision_dag_loop`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DagExecutionStep {
    /// 1-based frame index.
    pub tick: usize,
    /// 1-based executed-hit index; `0` for misses.
    pub step: usize,
    pub node: String,
    pub engine: String,
    pub matched: bool,
    pub score: Option<f64>,
    pub bounds: Option<BBox>,
    /// Log-safe description of the action taken (typed text is length-only).
    pub action: Option<String>,
    pub action_error: Option<String>,
    /// Set (to the handler id) when this step is an interrupt handler firing.
    pub interrupt_fired: Option<String>,
    /// For interrupt steps: the node whose wait was interrupted (and then resumed).
    pub interrupted_node: Option<String>,
    /// Failed action attempts so far for this node.
    pub retry: u32,
    /// Driver-clock milliseconds since the run started.
    pub elapsed_ms: u64,
    pub detail: String,
}

/// Summary of [`execute_vision_dag_loop`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DagLoopResult {
    pub matched: bool,
    pub outcome: DagLoopOutcome,
    pub entry_node: String,
    pub final_node: Option<String>,
    pub final_bounds: Option<BBox>,
    pub steps_executed: usize,
    pub ticks: usize,
    pub interrupts_fired: usize,
    pub elapsed_ms: u64,
    pub trace: Vec<DagExecutionStep>,
}

fn resolve_command(action: &DagAction, bounds: Option<BBox>) -> Result<Option<DagCommand>, String> {
    Ok(match action {
        DagAction::Tap {
            x: Some(x),
            y: Some(y),
        } => Some(DagCommand::Tap { x: *x, y: *y }),
        DagAction::Tap { .. } => {
            let b = bounds
                .filter(|b| b.width > 0 && b.height > 0)
                .ok_or_else(|| "tap without coordinates needs matched bounds".to_string())?;
            let (x, y) = b.center();
            Some(DagCommand::Tap { x, y })
        }
        DagAction::Swipe {
            x1,
            y1,
            x2,
            y2,
            duration_ms,
        } => Some(DagCommand::Swipe {
            x1: *x1,
            y1: *y1,
            x2: *x2,
            y2: *y2,
            duration_ms: *duration_ms,
        }),
        DagAction::TypeText { text } => Some(DagCommand::TypeText { text: text.clone() }),
        DagAction::PressKey { key } => Some(DagCommand::PressKey { key: key.clone() }),
        DagAction::Wait { .. } | DagAction::Stop => None,
    })
}

/// Result of running a node's action.
enum ActionResult {
    Done {
        description: Option<String>,
    },
    Stop {
        description: Option<String>,
    },
    Failed {
        description: Option<String>,
        error: String,
    },
}

fn run_node_action(
    node: &VisionNode,
    bounds: Option<BBox>,
    driver: &mut dyn DagFrameDriver,
) -> ActionResult {
    let Some(action) = &node.action else {
        return ActionResult::Done { description: None };
    };
    match action {
        DagAction::Stop => ActionResult::Stop {
            description: Some("stop".to_string()),
        },
        DagAction::Wait { ms } => {
            driver.sleep_ms((*ms).min(MAX_DAG_DELAY_MS));
            ActionResult::Done {
                description: Some(format!("wait({ms}ms)")),
            }
        }
        other => match resolve_command(other, bounds) {
            Ok(Some(cmd)) => {
                let description = Some(cmd.describe());
                match driver.perform(&cmd) {
                    Ok(()) => ActionResult::Done { description },
                    Err(e) => ActionResult::Failed {
                        description,
                        error: e.to_string(),
                    },
                }
            }
            Ok(None) => ActionResult::Done { description: None },
            Err(error) => ActionResult::Failed {
                description: None,
                error,
            },
        },
    }
}

/// Execute `dag` reactively across multiple frames (MaaFramework pipeline semantics).
///
/// Model: the run keeps a *pending candidate set* (initially `[entry_node]`) owned by a context
/// node. Every tick captures a fresh frame and then:
/// 1. checks the context node's `interrupt` handlers in order; the first hit runs its action and
///    the tick ends — the same candidate set stays pending (the interrupted node resumes) and its
///    timeout restarts;
/// 2. otherwise evaluates the pending candidates in order; the first hit runs its action (with
///    `max_retries` on driver failure), sleeps `post_delay_ms`, and its `next` list becomes the
///    new pending set (no `next` → [`DagLoopOutcome::Completed`]; `Stop` action →
///    [`DagLoopOutcome::Stopped`]);
/// 3. when nothing hits, the set times out after the owner's `timeout_ms` and the owner's
///    `on_error` list becomes pending (once); a timeout during recovery ends the run.
///
/// `rate_limit_ms` / `tick_interval_ms` pace ticks. `max_steps` (executed hits) and `max_ticks`
/// (frames) bound the run. Typed text never appears in the trace. The single-frame
/// [`execute_vision_dag`] is unchanged and ignores actions.
pub fn execute_vision_dag_loop(
    dag: &VisionDag,
    entry_node: &str,
    driver: &mut dyn DagFrameDriver,
    opts: &DagLoopOptions,
) -> VisionResult<DagLoopResult> {
    if opts.max_steps == 0 || opts.max_ticks == 0 {
        return Err(VisionError::InvalidArgs(
            "Vision DAG loop max_steps and max_ticks must be >= 1.".to_string(),
        ));
    }
    dag.validate()?;
    let entry = dag.get(entry_node).ok_or_else(|| {
        VisionError::InvalidArgs(format!(
            "Vision DAG entry_node '{entry_node}' does not exist."
        ))
    })?;

    let start = driver.now_ms();
    let elapsed = |driver: &mut dyn DagFrameDriver| driver.now_ms().saturating_sub(start);

    let mut trace: Vec<DagExecutionStep> = Vec::new();
    let mut steps = 0usize;
    let mut ticks = 0usize;
    let mut interrupts_fired = 0usize;
    let mut prev_match: Option<BBox> = None;
    let mut final_node: Option<String> = None;
    let mut final_bounds: Option<BBox> = None;

    // Pending candidate set + its owner context.
    let mut pending: Vec<String> = vec![entry.name.clone()];
    let mut ctx: String = entry.name.clone();
    let mut in_recovery = false;
    let mut deadline = start.saturating_add(entry.timeout_ms.unwrap_or(opts.default_timeout_ms));
    let mut retries: BTreeMap<String, u32> = BTreeMap::new();
    let mut last_tick_start: Option<u64> = None;

    macro_rules! finish {
        ($outcome:expr) => {{
            let outcome: DagLoopOutcome = $outcome;
            let ok = outcome.is_success();
            return Ok(DagLoopResult {
                matched: ok,
                outcome,
                entry_node: entry_node.to_string(),
                final_node: final_node.clone(),
                final_bounds: if ok { final_bounds } else { None },
                steps_executed: steps,
                ticks,
                interrupts_fired,
                elapsed_ms: elapsed(driver),
                trace,
            });
        }};
    }

    loop {
        if ticks >= opts.max_ticks {
            finish!(DagLoopOutcome::BudgetExhausted);
        }

        // Pacing: honour the strictest rate limit among the pending candidates / context.
        let spacing = pending
            .iter()
            .filter_map(|n| dag.get(n))
            .map(|n| n.rate_limit_ms)
            .chain(dag.get(&ctx).map(|n| n.rate_limit_ms))
            .max()
            .unwrap_or(0)
            .max(opts.tick_interval_ms);
        if let Some(prev) = last_tick_start {
            let now = driver.now_ms();
            let due = prev.saturating_add(spacing);
            if now < due {
                driver.sleep_ms(due - now);
            }
        }
        last_tick_start = Some(driver.now_ms());

        let frame = driver.capture()?;
        ticks += 1;
        let tick = ticks;

        // 1. Interrupt handlers (checked first, in declared order).
        let ctx_node = dag
            .get(&ctx)
            .ok_or_else(|| VisionError::InvalidArgs(format!("Unknown DAG node '{ctx}'")))?;
        let mut interrupt_hit = false;
        for handler_name in &ctx_node.interrupt {
            let handler = dag.get(handler_name).ok_or_else(|| {
                VisionError::InvalidArgs(format!("Unknown DAG node '{handler_name}'"))
            })?;
            let ev = evaluate_node_core(handler, &frame.png, &frame.elements, prev_match)?;
            if !ev.matched {
                trace.push(DagExecutionStep {
                    tick,
                    step: 0,
                    node: handler.name.clone(),
                    engine: ev.engine,
                    matched: false,
                    score: ev.score,
                    bounds: None,
                    action: None,
                    action_error: None,
                    interrupt_fired: None,
                    interrupted_node: Some(ctx.clone()),
                    retry: retries.get(&handler.name).copied().unwrap_or(0),
                    elapsed_ms: elapsed(driver),
                    detail: ev.detail,
                });
                continue;
            }
            if steps >= opts.max_steps {
                finish!(DagLoopOutcome::BudgetExhausted);
            }
            steps += 1;
            interrupts_fired += 1;
            let res = run_node_action(handler, ev.bounds, driver);
            let tries = retries.get(&handler.name).copied().unwrap_or(0);
            let (description, error, stop) = match res {
                ActionResult::Done { description } => (description, None, false),
                ActionResult::Stop { description } => (description, None, true),
                ActionResult::Failed { description, error } => (description, Some(error), false),
            };
            let failed = error.is_some();
            trace.push(DagExecutionStep {
                tick,
                step: steps,
                node: handler.name.clone(),
                engine: ev.engine,
                matched: true,
                score: ev.score,
                bounds: ev.bounds,
                action: description,
                action_error: error,
                interrupt_fired: Some(handler.name.clone()),
                interrupted_node: Some(ctx.clone()),
                retry: tries + u32::from(failed),
                elapsed_ms: elapsed(driver),
                detail: ev.detail,
            });
            if failed {
                if tries < handler.max_retries {
                    retries.insert(handler.name.clone(), tries + 1);
                    interrupt_hit = true;
                    break;
                }
                retries.remove(&handler.name);
                if !in_recovery && !handler.on_error.is_empty() {
                    pending = handler.on_error.clone();
                    ctx = handler.name.clone();
                    in_recovery = true;
                    deadline = driver
                        .now_ms()
                        .saturating_add(handler.timeout_ms.unwrap_or(opts.default_timeout_ms));
                    interrupt_hit = true;
                    break;
                }
                final_node = Some(handler.name.clone());
                finish!(DagLoopOutcome::ActionFailed);
            }
            retries.remove(&handler.name);
            if stop {
                final_node = Some(handler.name.clone());
                final_bounds = ev.bounds;
                finish!(DagLoopOutcome::Stopped);
            }
            if handler.post_delay_ms > 0 {
                driver.sleep_ms(handler.post_delay_ms);
            }
            // The interrupted wait resumes with a fresh timeout window.
            deadline = driver
                .now_ms()
                .saturating_add(ctx_node.timeout_ms.unwrap_or(opts.default_timeout_ms));
            interrupt_hit = true;
            break;
        }
        if interrupt_hit {
            continue;
        }

        // 2. Pending candidates.
        let mut hit: Option<(&VisionNode, NodeEval)> = None;
        for cand_name in &pending {
            let cand = dag.get(cand_name).ok_or_else(|| {
                VisionError::InvalidArgs(format!("Unknown DAG node '{cand_name}'"))
            })?;
            let ev = evaluate_node_core(cand, &frame.png, &frame.elements, prev_match)?;
            if ev.matched {
                hit = Some((cand, ev));
                break;
            }
            trace.push(DagExecutionStep {
                tick,
                step: 0,
                node: cand.name.clone(),
                engine: ev.engine,
                matched: false,
                score: ev.score,
                bounds: None,
                action: None,
                action_error: None,
                interrupt_fired: None,
                interrupted_node: None,
                retry: retries.get(&cand.name).copied().unwrap_or(0),
                elapsed_ms: elapsed(driver),
                detail: ev.detail,
            });
        }

        if let Some((node, ev)) = hit {
            if steps >= opts.max_steps {
                finish!(DagLoopOutcome::BudgetExhausted);
            }
            steps += 1;
            let res = run_node_action(node, ev.bounds, driver);
            let tries = retries.get(&node.name).copied().unwrap_or(0);
            let (description, error, stop) = match res {
                ActionResult::Done { description } => (description, None, false),
                ActionResult::Stop { description } => (description, None, true),
                ActionResult::Failed { description, error } => (description, Some(error), false),
            };
            let failed = error.is_some();
            trace.push(DagExecutionStep {
                tick,
                step: steps,
                node: node.name.clone(),
                engine: ev.engine,
                matched: true,
                score: ev.score,
                bounds: ev.bounds,
                action: description,
                action_error: error,
                interrupt_fired: None,
                interrupted_node: None,
                retry: tries + u32::from(failed),
                elapsed_ms: elapsed(driver),
                detail: ev.detail,
            });

            if failed {
                if tries < node.max_retries {
                    retries.insert(node.name.clone(), tries + 1);
                    continue; // retry on a fresh frame
                }
                retries.remove(&node.name);
                // Out of retries: fall back to this node's own `on_error` chain, once.
                if !in_recovery && !node.on_error.is_empty() {
                    pending = node.on_error.clone();
                    ctx = node.name.clone();
                    in_recovery = true;
                    deadline = driver
                        .now_ms()
                        .saturating_add(node.timeout_ms.unwrap_or(opts.default_timeout_ms));
                    continue;
                }
                final_node = Some(node.name.clone());
                finish!(DagLoopOutcome::ActionFailed);
            }

            retries.remove(&node.name);
            if let Some(b) = ev.bounds {
                prev_match = Some(b);
            }
            final_node = Some(node.name.clone());
            final_bounds = prev_match;
            if stop {
                finish!(DagLoopOutcome::Stopped);
            }
            if node.post_delay_ms > 0 {
                driver.sleep_ms(node.post_delay_ms);
            }
            if node.next.is_empty() {
                finish!(DagLoopOutcome::Completed);
            }
            pending = node.next.clone();
            ctx = node.name.clone();
            in_recovery = false;
            deadline = driver
                .now_ms()
                .saturating_add(node.timeout_ms.unwrap_or(opts.default_timeout_ms));
            continue;
        }

        // 3. Nothing hit: timeout -> on_error recovery -> failure.
        if driver.now_ms() >= deadline {
            let ctx_node = dag
                .get(&ctx)
                .ok_or_else(|| VisionError::InvalidArgs(format!("Unknown DAG node '{ctx}'")))?;
            if !in_recovery && !ctx_node.on_error.is_empty() {
                pending = ctx_node.on_error.clone();
                in_recovery = true;
                deadline = driver
                    .now_ms()
                    .saturating_add(ctx_node.timeout_ms.unwrap_or(opts.default_timeout_ms));
                continue;
            }
            finish!(DagLoopOutcome::TimedOut);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use image::{Rgba, RgbaImage};

    fn encode_rgba_png(img: &RgbaImage) -> Vec<u8> {
        let mut out = Vec::new();
        img.write_to(&mut Cursor::new(&mut out), ImageFormat::Png)
            .unwrap();
        out
    }

    fn make_test_screen_and_template() -> (Vec<u8>, Vec<u8>, Vec<u8>) {
        // 120x80 screen with:
        // - Green panel at (10, 10, 50, 40)
        // - Distinctive textured 16x16 Cobalt badge inside panel at (20, 18)
        // - Red button at (80, 50, 30, 20)
        let mut screen = RgbaImage::from_pixel(120, 80, Rgba([24, 24, 28, 255]));
        for y in 10..50 {
            for x in 10..60 {
                screen.put_pixel(x, y, Rgba([20, 190, 70, 255]));
            }
        }
        let mut badge = RgbaImage::new(16, 16);
        for y in 0..16 {
            for x in 0..16 {
                let px = if (x + y) % 3 == 0 {
                    Rgba([58, 92, 255, 255])
                } else if x < 8 {
                    Rgba([255, 255, 255, 255])
                } else {
                    Rgba([12, 20, 60, 255])
                };
                badge.put_pixel(x, y, px);
                screen.put_pixel(20 + x, 18 + y, px);
            }
        }
        for y in 50..70 {
            for x in 80..110 {
                screen.put_pixel(x, y, Rgba([230, 40, 40, 255]));
            }
        }
        // Unrelated solid cyan square template that is NOT on the screen.
        let missing = RgbaImage::from_pixel(12, 12, Rgba([0, 255, 255, 255]));
        (
            encode_rgba_png(&screen),
            encode_rgba_png(&badge),
            encode_rgba_png(&missing),
        )
    }

    fn el(label: &str, role: &str, x: i32, y: i32, w: i32, h: i32) -> UiElement {
        let bounds = BBox::new(x, y, w, h);
        UiElement {
            element_ref: "@e1".into(),
            label: label.into(),
            role: role.into(),
            source: "ocr".into(),
            bounds,
            center: bounds.center(),
            clickable: true,
            enabled: true,
            confidence: Some(0.95),
            ..UiElement::default()
        }
    }

    #[test]
    fn multi_step_dag_with_roi_inheritance_and_ocr_icon() {
        let (screen_png, badge_png, _) = make_test_screen_and_template();
        let elements = vec![
            // Outside panel: should NOT be picked under FromPreviousMatch ROI
            el("Confirm", "button", 82, 52, 26, 16),
            // Inside green panel (10..60, 10..50): SHOULD be picked!
            el("Confirm", "button", 15, 38, 40, 10),
            el("settings", "icon", 14, 14, 12, 12),
        ];

        let mut dag = VisionDag::new();
        dag.insert(
            VisionNode::new(
                "find_panel",
                RecognitionSpec::ColorMatch {
                    rgb_min: [10, 170, 50],
                    rgb_max: [40, 210, 90],
                    min_pixels: 500,
                },
            )
            .with_next(vec!["find_badge_in_panel".into()]),
        );
        dag.insert(
            VisionNode::new(
                "find_badge_in_panel",
                RecognitionSpec::TemplateMatch {
                    template_png: badge_png,
                    threshold: 0.90,
                    alpha_threshold: 128,
                    green_mask: false,
                    scales: Vec::new(),
                    scale_ref_width: None,
                    order_by: MatchOrder::Score,
                    result_index: 0,
                },
            )
            .with_roi(RoiInheritance::FromPreviousMatch)
            .with_next(vec!["verify_no_banner".into()]),
        );
        dag.insert(
            VisionNode::new(
                "verify_no_banner",
                RecognitionSpec::OcrTextMatch {
                    text: "System Error".into(),
                    exact: false,
                    case_sensitive: false,
                    min_confidence: None,
                },
            )
            .with_inverse(true)
            .with_next(vec!["find_panel_again_for_ocr".into()]),
        );
        dag.insert(
            VisionNode::new(
                "find_panel_again_for_ocr",
                RecognitionSpec::And(vec![
                    RecognitionSpec::OcrTextMatch {
                        text: "Confirm".into(),
                        exact: true,
                        case_sensitive: true,
                        min_confidence: Some(0.8),
                    },
                    RecognitionSpec::IconLabelMatch {
                        label: "settings".into(),
                        exact: true,
                        min_confidence: None,
                    },
                ]),
            )
            .with_roi(RoiInheritance::Fixed(RegionCrop {
                x: 10,
                y: 10,
                width: 50,
                height: 40,
            })),
        );

        let res = execute_vision_dag(&dag, "find_panel", &screen_png, &elements, 10).unwrap();
        assert!(res.matched);
        assert_eq!(res.final_node.as_deref(), Some("find_panel_again_for_ocr"));
        assert_eq!(res.steps_executed, 4);
        assert_eq!(res.final_bounds, Some(BBox::new(15, 38, 40, 10)));
        assert_eq!(res.trace[1].roi, Some(BBox::new(10, 10, 50, 40)));
        assert_eq!(res.trace[1].bounds, Some(BBox::new(20, 18, 16, 16)));
        assert!(res.trace[2].inverse_applied);
        assert!(res.trace[2].matched);
    }

    #[test]
    fn fallback_chain_template_miss_to_color_and_ocr_hit() {
        let (screen_png, _, missing_png) = make_test_screen_and_template();
        let elements = vec![el("Pay Now", "button", 80, 50, 30, 20)];

        let mut dag = VisionDag::new();
        dag.insert(
            VisionNode::new("entry", RecognitionSpec::DirectHit)
                .with_next(vec!["try_template".into(), "try_color_fallback".into()]),
        );
        dag.insert(VisionNode::new(
            "try_template",
            RecognitionSpec::TemplateMatch {
                template_png: missing_png,
                threshold: 0.95,
                alpha_threshold: 128,
                green_mask: false,
                scales: Vec::new(),
                scale_ref_width: None,
                order_by: MatchOrder::Score,
                result_index: 0,
            },
        ));
        dag.insert(
            VisionNode::new(
                "try_color_fallback",
                RecognitionSpec::Or(vec![
                    RecognitionSpec::ColorMatch {
                        rgb_min: [250, 250, 0],
                        rgb_max: [255, 255, 10],
                        min_pixels: 100,
                    },
                    RecognitionSpec::ColorMatch {
                        rgb_min: [210, 20, 20],
                        rgb_max: [250, 60, 60],
                        min_pixels: 200,
                    },
                ]),
            )
            .with_next(vec!["confirm_ocr_inside_color".into()]),
        );
        dag.insert(
            VisionNode::new(
                "confirm_ocr_inside_color",
                RecognitionSpec::OcrTextMatch {
                    text: "pay now".into(),
                    exact: true,
                    case_sensitive: false,
                    min_confidence: None,
                },
            )
            .with_roi(RoiInheritance::FromPreviousMatch),
        );

        let res = execute_vision_dag(&dag, "entry", &screen_png, &elements, 10).unwrap();
        assert!(res.matched);
        assert_eq!(res.final_node.as_deref(), Some("confirm_ocr_inside_color"));
        // Step 1: entry (hit), Step 2: try_template (miss), Step 3: try_color_fallback (hit), Step 4: confirm_ocr (hit)
        assert_eq!(res.steps_executed, 4);
        assert!(!res.trace[1].matched);
        assert!(res.trace[2].matched);
        assert_eq!(res.trace[2].engine, "color");
        assert!(res.trace[3].matched);
    }

    #[test]
    fn on_error_recovery_when_entry_misses() {
        let (screen_png, _, missing_png) = make_test_screen_and_template();
        let elements = vec![el("Retry", "button", 10, 10, 30, 20)];

        let mut dag = VisionDag::new();
        dag.insert(
            VisionNode::new(
                "strict_tpl",
                RecognitionSpec::TemplateMatch {
                    template_png: missing_png,
                    threshold: 0.99,
                    alpha_threshold: 128,
                    green_mask: false,
                    scales: Vec::new(),
                    scale_ref_width: None,
                    order_by: MatchOrder::Score,
                    result_index: 0,
                },
            )
            .with_on_error(vec!["ocr_recover".into()]),
        );
        dag.insert(VisionNode::new(
            "ocr_recover",
            RecognitionSpec::OcrTextMatch {
                text: "Retry".into(),
                exact: true,
                case_sensitive: true,
                min_confidence: None,
            },
        ));

        let res = execute_vision_dag(&dag, "strict_tpl", &screen_png, &elements, 5).unwrap();
        assert!(res.matched);
        assert_eq!(res.final_node.as_deref(), Some("ocr_recover"));
        assert_eq!(res.final_bounds, Some(BBox::new(10, 10, 30, 20)));
    }

    #[test]
    fn cycle_guard_and_max_steps_fail_closed() {
        let (screen_png, _, _) = make_test_screen_and_template();
        let mut dag = VisionDag::new();
        dag.insert(VisionNode::new("a", RecognitionSpec::DirectHit).with_next(vec!["b".into()]));
        dag.insert(VisionNode::new("b", RecognitionSpec::DirectHit).with_next(vec!["a".into()]));

        let err = execute_vision_dag(&dag, "a", &screen_png, &[], 5).unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("cycle") || msg.contains("max_steps"));

        // Zero max_steps rejected
        assert!(execute_vision_dag(&dag, "a", &screen_png, &[], 0).is_err());

        // Unknown node rejected
        let mut bad = VisionDag::new();
        bad.insert(
            VisionNode::new("a", RecognitionSpec::DirectHit).with_next(vec!["missing".into()]),
        );
        assert!(execute_vision_dag(&bad, "a", &screen_png, &[], 5).is_err());
    }

    #[test]
    fn feature_match_and_not_combinator_work() {
        // Textured 80x80 icon pasted into 240x180 screen with deterministic pseudo-random blocks.
        let mut icon = RgbaImage::from_pixel(80, 80, Rgba([40, 40, 45, 255]));
        let mut state: u32 = 0x1357_9BDF;
        for gy in (8..72).step_by(8) {
            for gx in (8..72).step_by(8) {
                state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                let luma = if (state >> 24) > 120 { 235u8 } else { 25u8 };
                for dy in 0..6 {
                    for dx in 0..6 {
                        icon.put_pixel(gx + dx, gy + dy, Rgba([luma, luma, luma, 255]));
                    }
                }
            }
        }
        let mut screen = RgbaImage::from_pixel(240, 180, Rgba([30, 32, 36, 255]));
        for y in 0..80 {
            for x in 0..80 {
                screen.put_pixel(90 + x, 50 + y, *icon.get_pixel(x, y));
            }
        }
        let screen_png = encode_rgba_png(&screen);
        let icon_png = encode_rgba_png(&icon);

        let mut dag = VisionDag::new();
        dag.insert(VisionNode::new(
            "locate_icon",
            RecognitionSpec::And(vec![
                RecognitionSpec::FeatureMatch {
                    template_png: icon_png,
                    min_inliers: 10,
                    min_inlier_ratio: 0.2,
                },
                RecognitionSpec::Not(Box::new(RecognitionSpec::OcrTextMatch {
                    text: "Fatal Error".into(),
                    exact: false,
                    case_sensitive: false,
                    min_confidence: None,
                })),
            ]),
        ));

        let res = execute_vision_dag(&dag, "locate_icon", &screen_png, &[], 4).unwrap();
        assert!(res.matched);
        let bounds = res.final_bounds.expect("feature match bounds");
        assert!(
            (bounds.x - 90).abs() <= 4 && (bounds.y - 50).abs() <= 4,
            "{bounds:?}"
        );
    }

    #[test]
    fn json_round_trip_multi_engine_dag_template_feature_color_ocr_icon() {
        // 260x200 screen containing:
        // - 16x16 Cobalt template badge at (16, 16)
        // - 80x80 textured feature icon at (160, 20)
        // - Green color panel at (20, 110, 100, 70)
        // - OCR "Confirm" element and "settings" icon element inside the green panel
        let mut screen = RgbaImage::from_pixel(260, 200, Rgba([24, 24, 28, 255]));

        let mut badge = RgbaImage::new(16, 16);
        for y in 0..16 {
            for x in 0..16 {
                let px = if (x + y) % 3 == 0 {
                    Rgba([58, 92, 255, 255])
                } else if x < 8 {
                    Rgba([255, 255, 255, 255])
                } else {
                    Rgba([12, 20, 60, 255])
                };
                badge.put_pixel(x, y, px);
                screen.put_pixel(16 + x, 16 + y, px);
            }
        }

        let mut feature_icon = RgbaImage::from_pixel(80, 80, Rgba([40, 40, 45, 255]));
        let mut state: u32 = 0x1357_9BDF;
        for gy in (8..72).step_by(8) {
            for gx in (8..72).step_by(8) {
                state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                let luma = if (state >> 24) > 120 { 235u8 } else { 25u8 };
                for dy in 0..6 {
                    for dx in 0..6 {
                        feature_icon.put_pixel(gx + dx, gy + dy, Rgba([luma, luma, luma, 255]));
                    }
                }
            }
        }
        for y in 0..80 {
            for x in 0..80 {
                screen.put_pixel(160 + x, 20 + y, *feature_icon.get_pixel(x, y));
            }
        }

        for y in 110..180 {
            for x in 20..120 {
                screen.put_pixel(x, y, Rgba([20, 190, 70, 255]));
            }
        }

        let screen_png = encode_rgba_png(&screen);
        let badge_png = encode_rgba_png(&badge);
        let feature_png = encode_rgba_png(&feature_icon);
        let elements = vec![
            el("Confirm", "button", 30, 120, 50, 16),
            el("settings", "icon", 35, 145, 24, 24),
        ];

        let mut dag = VisionDag::new();
        dag.insert(
            VisionNode::new(
                "step_template",
                RecognitionSpec::TemplateMatch {
                    template_png: badge_png,
                    threshold: 0.90,
                    alpha_threshold: 128,
                    green_mask: true,
                    scales: vec![1.0],
                    scale_ref_width: None,
                    order_by: MatchOrder::Horizontal,
                    result_index: 0,
                },
            )
            .with_next(vec!["step_feature".into()]),
        );
        dag.insert(
            VisionNode::new(
                "step_feature",
                RecognitionSpec::FeatureMatch {
                    template_png: feature_png,
                    min_inliers: 10,
                    min_inlier_ratio: 0.2,
                },
            )
            .with_next(vec!["step_color".into()]),
        );
        dag.insert(
            VisionNode::new(
                "step_color",
                RecognitionSpec::ColorMatch {
                    rgb_min: [10, 170, 50],
                    rgb_max: [40, 210, 90],
                    min_pixels: 500,
                },
            )
            .with_next(vec!["step_ocr".into()]),
        );
        dag.insert(
            VisionNode::new(
                "step_ocr",
                RecognitionSpec::OcrTextMatch {
                    text: "Confirm".into(),
                    exact: true,
                    case_sensitive: true,
                    min_confidence: Some(0.8),
                },
            )
            .with_roi(RoiInheritance::FromPreviousMatch)
            .with_next(vec!["step_icon".into()]),
        );
        dag.insert(
            VisionNode::new(
                "step_icon",
                RecognitionSpec::And(vec![
                    RecognitionSpec::IconLabelMatch {
                        label: "settings".into(),
                        exact: true,
                        min_confidence: Some(0.8),
                    },
                    RecognitionSpec::Or(vec![
                        RecognitionSpec::OcrTextMatch {
                            text: "Nonexistent".into(),
                            exact: true,
                            case_sensitive: true,
                            min_confidence: None,
                        },
                        RecognitionSpec::Not(Box::new(RecognitionSpec::OcrTextMatch {
                            text: "Fatal Error".into(),
                            exact: false,
                            case_sensitive: false,
                            min_confidence: None,
                        })),
                    ]),
                ]),
            )
            .with_roi(RoiInheritance::Fixed(RegionCrop {
                x: 20,
                y: 110,
                width: 100,
                height: 70,
            })),
        );

        let json = dag.to_json_pretty().unwrap();
        let via_serde: VisionDag = serde_json::from_str(&json).unwrap();
        let via_helper = VisionDag::from_json_str(&json).unwrap();
        assert_eq!(via_serde, dag);
        assert_eq!(via_helper, dag);

        let res =
            execute_vision_dag(&via_helper, "step_template", &screen_png, &elements, 10).unwrap();
        assert!(res.matched);
        assert_eq!(res.steps_executed, 5);
        assert_eq!(res.final_node.as_deref(), Some("step_icon"));
        assert_eq!(res.final_bounds, Some(BBox::new(35, 145, 24, 24)));
        let engines: Vec<&str> = res.trace.iter().map(|t| t.engine.as_str()).collect();
        assert_eq!(
            engines,
            vec!["template", "feature", "color", "ocr", "and(icon+not)"]
        );

        let res_json = serde_json::to_string(&res).unwrap();
        let res_roundtrip: DagRunResult = serde_json::from_str(&res_json).unwrap();
        assert_eq!(res_roundtrip.matched, res.matched);
        assert_eq!(res_roundtrip.entry_node, res.entry_node);
        assert_eq!(res_roundtrip.final_node, res.final_node);
        assert_eq!(res_roundtrip.final_bounds, res.final_bounds);
        assert_eq!(res_roundtrip.steps_executed, res.steps_executed);
        assert_eq!(res_roundtrip.trace.len(), res.trace.len());
        for (a, b) in res_roundtrip.trace.iter().zip(res.trace.iter()) {
            assert_eq!(a.step, b.step);
            assert_eq!(a.node, b.node);
            assert_eq!(a.engine, b.engine);
            assert_eq!(a.matched, b.matched);
            assert_eq!(a.inverse_applied, b.inverse_applied);
            assert_eq!(a.roi, b.roi);
            assert_eq!(a.bounds, b.bounds);
            assert_eq!(a.detail, b.detail);
            match (a.score, b.score) {
                (Some(sa), Some(sb)) => assert!((sa - sb).abs() < 1e-12, "{sa} != {sb}"),
                (None, None) => {}
                other => panic!("score mismatch: {other:?}"),
            }
        }
    }

    #[test]
    fn template_match_wires_options_and_template_b64() {
        use image::{Rgba, RgbaImage};

        // 120x60 dark screen with two identical 12x12 patterned tiles side-by-side at x=16 and x=72.
        let mut screen = RgbaImage::from_pixel(120, 60, Rgba([20, 20, 25, 255]));
        for &(ox, oy) in &[(16u32, 20u32), (72u32, 20u32)] {
            for dy in 0..12u32 {
                for dx in 0..12u32 {
                    let v = if (dx + dy) % 2 == 0 { 220 } else { 40 };
                    screen.put_pixel(ox + dx, oy + dy, Rgba([v, 80, 140, 255]));
                }
            }
        }
        let mut screen_png = Vec::new();
        screen
            .write_to(&mut Cursor::new(&mut screen_png), ImageFormat::Png)
            .unwrap();

        // Template has pure #00FF00 green mask border around the inner 8x8 pattern, so it only
        // matches when `green_mask: true` is wired into TemplateMatchOptions.
        let mut tpl = RgbaImage::from_pixel(12, 12, Rgba([0, 255, 0, 255]));
        for dy in 2..10u32 {
            for dx in 2..10u32 {
                let v = if (dx + dy) % 2 == 0 { 220 } else { 40 };
                tpl.put_pixel(dx, dy, Rgba([v, 80, 140, 255]));
            }
        }
        let mut tpl_png = Vec::new();
        tpl.write_to(&mut Cursor::new(&mut tpl_png), ImageFormat::Png)
            .unwrap();
        let tpl_b64 = base64::engine::general_purpose::STANDARD.encode(&tpl_png);

        // Deserialize DAG node using `template_b64` + `green_mask` + `order_by` + `result_index`
        // + `scales` + `scale_ref_width`.
        let dag_json = serde_json::json!({
            "nodes": {
                "second_tile": {
                    "name": "second_tile",
                    "recognition": {
                        "kind": "template_match",
                        "template_b64": tpl_b64,
                        "threshold": 0.90,
                        "green_mask": true,
                        "scales": [1.0],
                        "scale_ref_width": 120,
                        "order_by": "horizontal",
                        "result_index": 1
                    }
                }
            }
        })
        .to_string();

        let dag = VisionDag::from_json_str(&dag_json).unwrap();
        let res = execute_vision_dag(&dag, "second_tile", &screen_png, &[], 5).unwrap();
        assert!(res.matched);
        // result_index=1 with horizontal ordering selects the second tile (inner 8x8 at x=72,y=20 -> 12x12 template box at x=70,y=18).
        assert_eq!(res.final_bounds, Some(BBox::new(70, 18, 12, 12)));

        // Without green_mask, the #00FF00 border fails to match the dark screen.
        let no_mask_json = serde_json::json!({
            "nodes": {
                "strict": {
                    "name": "strict",
                    "recognition": {
                        "kind": "template_match",
                        "template_b64": tpl_b64,
                        "threshold": 0.90
                    }
                }
            }
        })
        .to_string();
        let no_mask_dag = VisionDag::from_json_str(&no_mask_json).unwrap();
        let no_mask_res = execute_vision_dag(&no_mask_dag, "strict", &screen_png, &[], 5).unwrap();
        assert!(!no_mask_res.matched);

        // FeatureMatch also accepts `template_b64` and rejects invalid base64 or conflicting fields.
        let feat_json = serde_json::json!({
            "nodes": {
                "feat": {
                    "name": "feat",
                    "recognition": {
                        "kind": "feature_match",
                        "template_b64": tpl_b64
                    }
                }
            }
        })
        .to_string();
        let feat_dag = VisionDag::from_json_str(&feat_json).unwrap();
        match &feat_dag.get("feat").unwrap().recognition {
            RecognitionSpec::FeatureMatch { template_png, .. } => {
                assert_eq!(template_png, &tpl_png);
            }
            other => panic!("expected FeatureMatch, got {other:?}"),
        }

        let bad_b64 = serde_json::json!({
            "nodes": {
                "bad": {
                    "name": "bad",
                    "recognition": { "kind": "template_match", "template_b64": "!!!not-base64!!!", "threshold": 0.8 }
                }
            }
        })
        .to_string();
        assert!(VisionDag::from_json_str(&bad_b64).is_err());

        let both_fields = serde_json::json!({
            "nodes": {
                "both": {
                    "name": "both",
                    "recognition": {
                        "kind": "template_match",
                        "template_png": [1, 2, 3],
                        "template_b64": tpl_b64,
                        "threshold": 0.8
                    }
                }
            }
        })
        .to_string();
        assert!(VisionDag::from_json_str(&both_fields).is_err());
    }

    // ----- Multi-frame reactive loop -------------------------------------------------------

    struct MockDriver {
        now: u64,
        captures: usize,
        page: u32,
        popup: bool,
        popup_at: Option<usize>,
        fail_taps: u32,
        capture_ms: u64,
        log: Vec<String>,
        sleeps: Vec<u64>,
    }

    impl MockDriver {
        fn new() -> Self {
            Self {
                now: 1_000,
                captures: 0,
                page: 0,
                popup: false,
                popup_at: None,
                fail_taps: 0,
                capture_ms: 10,
                log: Vec::new(),
                sleeps: Vec::new(),
            }
        }
    }

    impl DagFrameDriver for MockDriver {
        fn capture(&mut self) -> VisionResult<DagFrame> {
            self.captures += 1;
            self.now += self.capture_ms;
            if self.popup_at == Some(self.captures) {
                self.popup = true;
            }
            let label = ["Home", "Settings", "Done"][(self.page as usize).min(2)];
            let mut elements = vec![el(label, "text", 80, 80, 40, 40)];
            if self.popup {
                elements.push(el("Allow", "button", 480, 480, 40, 40));
            }
            Ok(DagFrame {
                png: Vec::new(),
                elements,
            })
        }

        fn perform(&mut self, command: &DagCommand) -> VisionResult<()> {
            self.log.push(command.describe());
            if self.fail_taps > 0 {
                self.fail_taps -= 1;
                return Err(VisionError::Backend("tap rejected".into()));
            }
            if let DagCommand::Tap { x, y } = command {
                if self.popup && (*x, *y) == (500, 500) {
                    self.popup = false;
                } else if !self.popup && (*x, *y) == (100, 100) {
                    self.page += 1;
                }
            }
            Ok(())
        }

        fn now_ms(&mut self) -> u64 {
            self.now
        }

        fn sleep_ms(&mut self, ms: u64) {
            self.sleeps.push(ms);
            self.now += ms;
        }
    }

    fn ocr(text: &str) -> RecognitionSpec {
        RecognitionSpec::OcrTextMatch {
            text: text.into(),
            exact: true,
            case_sensitive: true,
            min_confidence: None,
        }
    }

    fn tap_center() -> DagAction {
        DagAction::Tap { x: None, y: None }
    }

    fn wizard_dag() -> VisionDag {
        let mut dag = VisionDag::new();
        dag.insert(
            VisionNode::new("home", ocr("Home"))
                .with_action(tap_center())
                .with_next(vec!["settings".into()])
                .with_interrupt(vec!["allow".into()]),
        );
        dag.insert(
            VisionNode::new("settings", ocr("Settings"))
                .with_action(tap_center())
                .with_next(vec!["done".into()])
                .with_interrupt(vec!["allow".into()]),
        );
        dag.insert(VisionNode::new("done", ocr("Done")));
        dag.insert(VisionNode::new("allow", ocr("Allow")).with_action(tap_center()));
        dag
    }

    fn fast_opts() -> DagLoopOptions {
        DagLoopOptions {
            tick_interval_ms: 0,
            ..DagLoopOptions::default()
        }
    }

    #[test]
    fn loop_walks_multiple_frames_to_completion() {
        let mut drv = MockDriver::new();
        let res = execute_vision_dag_loop(&wizard_dag(), "home", &mut drv, &fast_opts()).unwrap();
        assert!(res.matched);
        assert_eq!(res.outcome, DagLoopOutcome::Completed);
        assert_eq!(res.final_node.as_deref(), Some("done"));
        assert_eq!(
            (res.steps_executed, res.ticks, res.interrupts_fired),
            (3, 3, 0)
        );
        assert_eq!(drv.log, vec!["tap(100,100)", "tap(100,100)"]);
        let hits: Vec<_> = res.trace.iter().filter(|t| t.matched).collect();
        assert_eq!(
            hits.iter().map(|t| t.node.as_str()).collect::<Vec<_>>(),
            ["home", "settings", "done"]
        );
        assert_eq!(hits[0].action.as_deref(), Some("tap(100,100)"));
        assert_eq!(hits[0].engine, "ocr");
        assert!(hits[0].score.is_some());
        assert!(hits[2].action.is_none());
        assert!(
            res.trace
                .windows(2)
                .all(|w| w[0].elapsed_ms <= w[1].elapsed_ms)
        );
    }

    #[test]
    fn loop_interrupt_has_priority_then_resumes_interrupted_node() {
        // Popup visible from the very first frame: the handler must fire before `home`.
        let mut drv = MockDriver::new();
        drv.popup_at = Some(1);
        let res = execute_vision_dag_loop(&wizard_dag(), "home", &mut drv, &fast_opts()).unwrap();
        assert_eq!(res.outcome, DagLoopOutcome::Completed);
        assert_eq!(res.interrupts_fired, 1);
        assert_eq!(drv.log[0], "tap(500,500)");
        let fired = res
            .trace
            .iter()
            .find(|t| t.interrupt_fired.is_some())
            .unwrap();
        assert_eq!(fired.node, "allow");
        assert_eq!(fired.interrupt_fired.as_deref(), Some("allow"));
        assert_eq!(fired.interrupted_node.as_deref(), Some("home"));
        assert_eq!(fired.tick, 1);

        // Popup appears mid-flow while waiting on `settings`: it is dismissed and the wait resumes.
        let mut drv = MockDriver::new();
        drv.popup_at = Some(2);
        let res = execute_vision_dag_loop(&wizard_dag(), "home", &mut drv, &fast_opts()).unwrap();
        assert_eq!(res.outcome, DagLoopOutcome::Completed);
        assert_eq!(res.final_node.as_deref(), Some("done"));
        assert_eq!(res.interrupts_fired, 1);
        assert_eq!(
            drv.log,
            vec!["tap(100,100)", "tap(500,500)", "tap(100,100)"]
        );
        let fired = res
            .trace
            .iter()
            .find(|t| t.interrupt_fired.is_some())
            .unwrap();
        assert_eq!(
            fired.interrupted_node.as_deref(),
            Some("home"),
            "context is the owner of the pending set"
        );
        // Interrupt handlers do not count as progress through the graph.
        assert_eq!(res.final_node.as_deref(), Some("done"));
    }

    #[test]
    fn loop_interrupt_can_stop_the_run() {
        let mut dag = wizard_dag();
        dag.insert(VisionNode::new("allow", ocr("Allow")).with_action(DagAction::Stop));
        let mut drv = MockDriver::new();
        drv.popup_at = Some(1);
        let res = execute_vision_dag_loop(&dag, "home", &mut drv, &fast_opts()).unwrap();
        assert_eq!(res.outcome, DagLoopOutcome::Stopped);
        assert!(res.matched);
        assert_eq!(res.final_node.as_deref(), Some("allow"));
        assert!(drv.log.is_empty());
    }

    #[test]
    fn loop_retries_failed_actions_then_succeeds_or_fails() {
        let mut dag = wizard_dag();
        let home = dag.get("home").cloned().unwrap().with_max_retries(2);
        dag.insert(home);
        let mut drv = MockDriver::new();
        drv.fail_taps = 2;
        let res = execute_vision_dag_loop(&dag, "home", &mut drv, &fast_opts()).unwrap();
        assert_eq!(res.outcome, DagLoopOutcome::Completed);
        let errs: Vec<_> = res
            .trace
            .iter()
            .filter(|t| t.action_error.is_some())
            .collect();
        assert_eq!(errs.len(), 2);
        assert_eq!(errs[0].retry, 1);
        assert_eq!(errs[1].retry, 2);
        assert_eq!(
            drv.log.len(),
            4,
            "2 failed + 1 ok home tap + 1 settings tap"
        );

        // Not enough retries -> ActionFailed with the failing node reported.
        let home = dag.get("home").cloned().unwrap().with_max_retries(1);
        dag.insert(home);
        let mut drv = MockDriver::new();
        drv.fail_taps = 2;
        let res = execute_vision_dag_loop(&dag, "home", &mut drv, &fast_opts()).unwrap();
        assert_eq!(res.outcome, DagLoopOutcome::ActionFailed);
        assert!(!res.matched);
        assert_eq!(res.final_node.as_deref(), Some("home"));
        assert!(res.final_bounds.is_none());
    }

    #[test]
    fn loop_action_failure_falls_back_to_on_error_chain() {
        let mut dag = wizard_dag();
        dag.insert(VisionNode::new("recover", ocr("Home")).with_action(DagAction::Stop));
        let home = dag
            .get("home")
            .cloned()
            .unwrap()
            .with_on_error(vec!["recover".into()]);
        dag.insert(home);
        let mut drv = MockDriver::new();
        drv.fail_taps = 1;
        let res = execute_vision_dag_loop(&dag, "home", &mut drv, &fast_opts()).unwrap();
        assert_eq!(res.outcome, DagLoopOutcome::Stopped);
        assert_eq!(res.final_node.as_deref(), Some("recover"));
    }

    #[test]
    fn loop_times_out_then_recovers_via_on_error() {
        let mut dag = VisionDag::new();
        dag.insert(
            VisionNode::new("wait_missing", ocr("Never"))
                .with_timeout_ms(500)
                .with_on_error(vec!["fallback".into()]),
        );
        dag.insert(VisionNode::new("fallback", ocr("Home")).with_action(DagAction::Stop));
        let mut drv = MockDriver::new();
        let opts = DagLoopOptions {
            tick_interval_ms: 100,
            ..DagLoopOptions::default()
        };
        let res = execute_vision_dag_loop(&dag, "wait_missing", &mut drv, &opts).unwrap();
        assert_eq!(res.outcome, DagLoopOutcome::Stopped);
        assert_eq!(res.final_node.as_deref(), Some("fallback"));
        assert!(res.elapsed_ms >= 500, "elapsed {}", res.elapsed_ms);
        let misses = res
            .trace
            .iter()
            .filter(|t| !t.matched && t.node == "wait_missing")
            .count();
        assert!(misses >= 4, "misses {misses}");
        assert!(res.trace.iter().filter(|t| !t.matched).all(|t| t.step == 0));

        // No recovery edge -> TimedOut.
        let mut dag2 = VisionDag::new();
        dag2.insert(VisionNode::new("wait_missing", ocr("Never")).with_timeout_ms(300));
        let mut drv = MockDriver::new();
        let res = execute_vision_dag_loop(&dag2, "wait_missing", &mut drv, &opts).unwrap();
        assert_eq!(res.outcome, DagLoopOutcome::TimedOut);
        assert!(!res.matched);

        // A failing recovery set times out too (recovery happens once, no ping-pong).
        let mut dag3 = VisionDag::new();
        dag3.insert(
            VisionNode::new("a", ocr("Never"))
                .with_timeout_ms(200)
                .with_on_error(vec!["b".into()]),
        );
        dag3.insert(VisionNode::new("b", ocr("AlsoNever")));
        let mut drv = MockDriver::new();
        let res = execute_vision_dag_loop(&dag3, "a", &mut drv, &opts).unwrap();
        assert_eq!(res.outcome, DagLoopOutcome::TimedOut);
    }

    #[test]
    fn loop_budget_guards_cap_steps_and_ticks() {
        // Reactive loops may legitimately revisit a node; max_steps bounds them.
        let mut dag = VisionDag::new();
        dag.insert(
            VisionNode::new("spin", RecognitionSpec::DirectHit).with_next(vec!["spin".into()]),
        );
        let mut drv = MockDriver::new();
        let opts = DagLoopOptions {
            max_steps: 5,
            tick_interval_ms: 0,
            ..DagLoopOptions::default()
        };
        let res = execute_vision_dag_loop(&dag, "spin", &mut drv, &opts).unwrap();
        assert_eq!(res.outcome, DagLoopOutcome::BudgetExhausted);
        assert_eq!(res.steps_executed, 5);
        assert!(!res.matched);

        // Idle polling is bounded by max_ticks.
        let mut dag = VisionDag::new();
        dag.insert(VisionNode::new("idle", ocr("Never")).with_timeout_ms(MAX_DAG_DELAY_MS));
        let mut drv = MockDriver::new();
        let opts = DagLoopOptions {
            max_ticks: 7,
            tick_interval_ms: 0,
            ..DagLoopOptions::default()
        };
        let res = execute_vision_dag_loop(&dag, "idle", &mut drv, &opts).unwrap();
        assert_eq!(res.outcome, DagLoopOutcome::BudgetExhausted);
        assert_eq!(res.ticks, 7);
        assert_eq!(drv.captures, 7);

        // Interrupt firings count against max_steps (a popup that never dismisses can't spin forever).
        let mut dag = wizard_dag();
        dag.insert(VisionNode::new("allow", ocr("Home")).with_action(DagAction::Wait { ms: 1 }));
        let mut drv = MockDriver::new();
        let opts = DagLoopOptions {
            max_steps: 4,
            tick_interval_ms: 0,
            ..DagLoopOptions::default()
        };
        let res = execute_vision_dag_loop(&dag, "home", &mut drv, &opts).unwrap();
        assert_eq!(res.outcome, DagLoopOutcome::BudgetExhausted);
        assert_eq!(res.interrupts_fired, 4);
    }

    #[test]
    fn loop_rate_limit_and_post_delay_pace_the_driver_clock() {
        let mut dag = VisionDag::new();
        dag.insert(
            VisionNode::new("slow", ocr("Never"))
                .with_rate_limit_ms(1000)
                .with_timeout_ms(2500),
        );
        let mut drv = MockDriver::new();
        let res = execute_vision_dag_loop(&dag, "slow", &mut drv, &fast_opts()).unwrap();
        assert_eq!(res.outcome, DagLoopOutcome::TimedOut);
        let times: Vec<u64> = res.trace.iter().map(|t| t.elapsed_ms).collect();
        assert!(times.len() >= 3);
        for w in times.windows(2) {
            assert!(
                w[1] - w[0] >= 1000,
                "ticks closer than rate_limit: {times:?}"
            );
        }

        let mut dag = wizard_dag();
        let home = dag.get("home").cloned().unwrap().with_post_delay_ms(250);
        dag.insert(home);
        let mut drv = MockDriver::new();
        let res = execute_vision_dag_loop(&dag, "home", &mut drv, &fast_opts()).unwrap();
        assert_eq!(res.outcome, DagLoopOutcome::Completed);
        assert!(drv.sleeps.contains(&250));
    }

    #[test]
    fn loop_tap_without_bounds_fails_and_type_text_never_logged() {
        let mut dag = VisionDag::new();
        dag.insert(VisionNode::new("anchor", RecognitionSpec::DirectHit).with_action(tap_center()));
        let mut drv = MockDriver::new();
        let res = execute_vision_dag_loop(&dag, "anchor", &mut drv, &fast_opts()).unwrap();
        assert_eq!(res.outcome, DagLoopOutcome::ActionFailed);
        assert!(
            res.trace[0]
                .action_error
                .as_deref()
                .unwrap()
                .contains("matched bounds")
        );
        assert!(drv.log.is_empty());

        let secret = "hunter2-p@ssw0rd";
        let mut dag = VisionDag::new();
        dag.insert(
            VisionNode::new("type", RecognitionSpec::DirectHit)
                .with_action(DagAction::TypeText {
                    text: secret.into(),
                })
                .with_next(vec!["wait".into()]),
        );
        dag.insert(
            VisionNode::new("wait", RecognitionSpec::DirectHit)
                .with_action(DagAction::Wait { ms: 40 }),
        );
        let mut drv = MockDriver::new();
        let res = execute_vision_dag_loop(&dag, "type", &mut drv, &fast_opts()).unwrap();
        assert_eq!(res.outcome, DagLoopOutcome::Completed);
        let dumped = format!("{:?} {:?}", res, dag);
        let json = serde_json::to_string(&res).unwrap();
        assert!(!dumped.contains(secret) && !json.contains(secret));
        assert_eq!(res.trace[0].action.as_deref(), Some("type_text(len=16)"));
        assert_eq!(drv.log, vec!["type_text(len=16)"]);
        assert_eq!(res.trace[1].action.as_deref(), Some("wait(40ms)"));
        assert!(drv.sleeps.contains(&40));
    }

    #[test]
    fn loop_swipe_and_press_key_reach_driver() {
        let mut dag = VisionDag::new();
        dag.insert(
            VisionNode::new("swipe", RecognitionSpec::DirectHit)
                .with_action(DagAction::Swipe {
                    x1: 1,
                    y1: 2,
                    x2: 3,
                    y2: 4,
                    duration_ms: 120,
                })
                .with_next(vec!["key".into()]),
        );
        dag.insert(
            VisionNode::new("key", RecognitionSpec::DirectHit)
                .with_action(DagAction::PressKey { key: "back".into() }),
        );
        let mut drv = MockDriver::new();
        let res = execute_vision_dag_loop(&dag, "swipe", &mut drv, &fast_opts()).unwrap();
        assert_eq!(res.outcome, DagLoopOutcome::Completed);
        assert_eq!(drv.log, vec!["swipe(1,2->3,4,120ms)", "press_key(back)"]);
    }

    #[test]
    fn loop_validation_and_serde_backwards_compat() {
        let mut drv = MockDriver::new();
        let dag = wizard_dag();
        assert!(execute_vision_dag_loop(&dag, "nope", &mut drv, &fast_opts()).is_err());
        let zero_steps = DagLoopOptions {
            max_steps: 0,
            ..fast_opts()
        };
        assert!(execute_vision_dag_loop(&dag, "home", &mut drv, &zero_steps).is_err());
        let zero_ticks = DagLoopOptions {
            max_ticks: 0,
            ..fast_opts()
        };
        assert!(execute_vision_dag_loop(&dag, "home", &mut drv, &zero_ticks).is_err());
        assert_eq!(
            drv.captures, 0,
            "validation errors must not touch the device"
        );

        let mut bad = wizard_dag();
        let n = bad
            .get("home")
            .cloned()
            .unwrap()
            .with_interrupt(vec!["ghost".into()]);
        bad.insert(n);
        assert!(bad.validate().is_err());
        for action in [
            DagAction::Wait {
                ms: MAX_DAG_DELAY_MS + 1,
            },
            DagAction::TypeText {
                text: String::new(),
            },
            DagAction::PressKey { key: "  ".into() },
            DagAction::Tap {
                x: Some(1),
                y: None,
            },
        ] {
            let mut d = VisionDag::new();
            d.insert(VisionNode::new("n", RecognitionSpec::DirectHit).with_action(action));
            assert!(d.validate().is_err());
        }
        let mut d = VisionDag::new();
        d.insert(
            VisionNode::new("n", RecognitionSpec::DirectHit)
                .with_post_delay_ms(MAX_DAG_DELAY_MS + 1),
        );
        assert!(d.validate().is_err());

        // Legacy JSON (no new fields) still parses; defaults are omitted on re-serialization.
        let legacy = r#"{"nodes":{"a":{"name":"a","recognition":{"kind":"direct_hit"},"next":[],"on_error":[]}}}"#;
        let parsed = VisionDag::from_json_str(legacy).unwrap();
        let a = parsed.get("a").unwrap();
        assert!(a.action.is_none() && a.interrupt.is_empty() && a.timeout_ms.is_none());
        assert_eq!((a.max_retries, a.post_delay_ms, a.rate_limit_ms), (0, 0, 0));
        let out = parsed.to_json_pretty().unwrap();
        assert!(
            !out.contains("interrupt") && !out.contains("timeout_ms") && !out.contains("action")
        );

        let rich = r#"{"nodes":{
            "a":{"name":"a","recognition":{"kind":"direct_hit"},"next":["b"],"interrupt":["p"],
                 "action":{"kind":"tap","x":5,"y":6},"timeout_ms":900,"max_retries":2,"post_delay_ms":10,"rate_limit_ms":50},
            "b":{"name":"b","recognition":{"kind":"direct_hit"},"action":{"kind":"swipe","x1":0,"y1":0,"x2":9,"y2":9}},
            "p":{"name":"p","recognition":{"kind":"direct_hit"},"action":{"kind":"press_key","key":"back"}}}}"#;
        let dag = VisionDag::from_json_str(rich).unwrap();
        let a = dag.get("a").unwrap();
        assert_eq!(
            a.action,
            Some(DagAction::Tap {
                x: Some(5),
                y: Some(6)
            })
        );
        assert_eq!(
            (a.timeout_ms, a.max_retries, a.interrupt.clone()),
            (Some(900), 2, vec!["p".to_string()])
        );
        assert_eq!(
            dag.get("b").unwrap().action,
            Some(DagAction::Swipe {
                x1: 0,
                y1: 0,
                x2: 9,
                y2: 9,
                duration_ms: 300
            })
        );
        let again = VisionDag::from_json_str(&dag.to_json_pretty().unwrap()).unwrap();
        assert_eq!(again, dag);
        assert!(VisionDag::from_json_str(&rich.replace("\"p\"]", "\"zz\"]")).is_err());
    }

    #[test]
    fn single_frame_executor_ignores_loop_fields() {
        let (screen, _, _) = make_test_screen_and_template();
        let mut dag = VisionDag::new();
        dag.insert(
            VisionNode::new("a", RecognitionSpec::DirectHit)
                .with_action(DagAction::Stop)
                .with_interrupt(vec!["a".into()])
                .with_timeout_ms(1),
        );
        let res = execute_vision_dag(&dag, "a", &screen, &[], 4).unwrap();
        assert!(res.matched);
        assert_eq!(res.steps_executed, 1);
    }

    #[test]
    fn from_previous_match_does_not_double_scale_roi_with_scale_ref_width() {
        // Screen is 240x160 (2x wider than scale_ref_width=120).
        // Panel sits at screen coords (80, 40, 80, 80).
        // Inside the panel at screen (100, 60) sits a 20x20 textured badge (2x upscaled from a 10x10 ref template).
        let mut screen = RgbaImage::from_pixel(240, 160, Rgba([20, 20, 24, 255]));
        for y in 40..120 {
            for x in 80..160 {
                screen.put_pixel(x, y, Rgba([20, 190, 70, 255]));
            }
        }
        let mut ref_tmpl = RgbaImage::new(10, 10);
        for y in 0..10 {
            for x in 0..10 {
                let px = if (x + y) % 3 == 0 {
                    Rgba([58, 92, 255, 255])
                } else if x < 5 {
                    Rgba([250, 250, 250, 255])
                } else {
                    Rgba([15, 25, 80, 255])
                };
                ref_tmpl.put_pixel(x, y, px);
                for dy in 0..2 {
                    for dx in 0..2 {
                        screen.put_pixel(100 + x * 2 + dx, 60 + y * 2 + dy, px);
                    }
                }
            }
        }
        let screen_png = encode_rgba_png(&screen);
        let tmpl_png = encode_rgba_png(&ref_tmpl);

        let mut dag = VisionDag::new();
        dag.insert(
            VisionNode::new(
                "panel",
                RecognitionSpec::ColorMatch {
                    rgb_min: [15, 180, 60],
                    rgb_max: [30, 200, 80],
                    min_pixels: 500,
                },
            )
            .with_next(vec!["badge".into()]),
        );
        dag.insert(
            VisionNode::new(
                "badge",
                RecognitionSpec::TemplateMatch {
                    template_png: tmpl_png,
                    threshold: 0.85,
                    alpha_threshold: 128,
                    green_mask: false,
                    scales: Vec::new(),
                    scale_ref_width: Some(120),
                    order_by: MatchOrder::Score,
                    result_index: 0,
                },
            )
            .with_roi(RoiInheritance::FromPreviousMatch),
        );

        let res = execute_vision_dag(&dag, "panel", &screen_png, &[], 5).unwrap();
        assert!(res.matched, "trace: {:?}", res.trace);
        assert_eq!(res.final_node.as_deref(), Some("badge"));
        assert_eq!(res.final_bounds, Some(BBox::new(100, 60, 20, 20)));
    }

    #[test]
    fn roi_fit_errors_are_clean_misses_for_or_and_on_error() {
        let (screen, badge, _) = make_test_screen_and_template(); // 120x80 screen, 16x16 badge
        let elements = vec![el("Fallback", "text", 2, 2, 30, 12)];

        // 1) Inside Or: 16x16 template inside 8x8 Fixed ROI must cleanly miss (not abort) so branch 2 hits.
        let mut dag = VisionDag::new();
        dag.insert(
            VisionNode::new(
                "entry",
                RecognitionSpec::Or(vec![
                    RecognitionSpec::TemplateMatch {
                        template_png: badge.clone(),
                        threshold: 0.8,
                        alpha_threshold: 128,
                        green_mask: false,
                        scales: Vec::new(),
                        scale_ref_width: None,
                        order_by: MatchOrder::Score,
                        result_index: 0,
                    },
                    RecognitionSpec::OcrTextMatch {
                        text: "Fallback".into(),
                        exact: true,
                        case_sensitive: true,
                        min_confidence: None,
                    },
                ]),
            )
            .with_roi(RoiInheritance::Fixed(RegionCrop {
                x: 0,
                y: 0,
                width: 8,
                height: 8,
            })),
        );
        let res = execute_vision_dag(&dag, "entry", &screen, &elements, 5).unwrap();
        assert!(res.matched, "Or should fall through ROI-fit miss: {res:?}");
        assert_eq!(res.trace[0].engine, "ocr");

        // 2) Out-of-bounds Fixed ROI on ColorMatch / FeatureMatch triggers on_error instead of aborting.
        let mut oob_dag = VisionDag::new();
        oob_dag.insert(
            VisionNode::new(
                "oob_color",
                RecognitionSpec::ColorMatch {
                    rgb_min: [0, 0, 0],
                    rgb_max: [255, 255, 255],
                    min_pixels: 1,
                },
            )
            .with_roi(RoiInheritance::Fixed(RegionCrop {
                x: 500,
                y: 500,
                width: 20,
                height: 20,
            }))
            .with_on_error(vec!["recover".into()]),
        );
        oob_dag.insert(VisionNode::new("recover", RecognitionSpec::DirectHit));
        let oob_res = execute_vision_dag(&oob_dag, "oob_color", &screen, &[], 5).unwrap();
        assert!(oob_res.matched);
        assert_eq!(oob_res.final_node.as_deref(), Some("recover"));

        // 3) Genuine invalid config (scale_ref_width = 0) still hard-errors.
        let mut bad_cfg = VisionDag::new();
        bad_cfg.insert(VisionNode::new(
            "bad",
            RecognitionSpec::TemplateMatch {
                template_png: badge,
                threshold: 0.8,
                alpha_threshold: 128,
                green_mask: false,
                scales: Vec::new(),
                scale_ref_width: Some(0),
                order_by: MatchOrder::Score,
                result_index: 0,
            },
        ));
        assert!(matches!(
            execute_vision_dag(&bad_cfg, "bad", &screen, &[], 5),
            Err(VisionError::InvalidArgs(_))
        ));
    }

    #[test]
    fn loop_failing_interrupt_handler_enforces_max_retries_and_recovery() {
        // 1) Failing interrupt handler with max_retries=0 fails cleanly on first attempt (no infinite loop).
        let mut dag = VisionDag::new();
        dag.insert(
            VisionNode::new("home", ocr("Home"))
                .with_action(tap_center())
                .with_interrupt(vec!["allow".into()]),
        );
        dag.insert(VisionNode::new("allow", ocr("Allow")).with_action(tap_center()));

        let mut drv = MockDriver::new();
        drv.popup = true;
        drv.fail_taps = 99;
        let opts = DagLoopOptions {
            max_steps: 20,
            max_ticks: 20,
            tick_interval_ms: 0,
            default_timeout_ms: 5_000,
        };
        let res = execute_vision_dag_loop(&dag, "home", &mut drv, &opts).unwrap();
        assert_eq!(res.outcome, DagLoopOutcome::ActionFailed);
        assert!(!res.matched);
        assert_eq!(res.final_node.as_deref(), Some("allow"));
        assert_eq!(res.steps_executed, 1);
        assert_eq!(res.interrupts_fired, 1);
        assert_eq!(res.trace.len(), 1);
        assert_eq!(res.trace[0].retry, 1);
        assert!(res.trace[0].action_error.is_some());

        // 2) Interrupt handler with max_retries=2 retries twice, succeeds on 3rd attempt, and resumes home.
        let mut retry_dag = VisionDag::new();
        retry_dag.insert(
            VisionNode::new("home", ocr("Home"))
                .with_action(tap_center())
                .with_interrupt(vec!["allow".into()])
                .with_next(vec!["settings".into()]),
        );
        retry_dag.insert(VisionNode::new("settings", ocr("Settings")));
        retry_dag.insert(
            VisionNode::new("allow", ocr("Allow"))
                .with_action(tap_center())
                .with_max_retries(2),
        );
        let mut drv2 = MockDriver::new();
        drv2.popup = true;
        drv2.fail_taps = 2; // Fails 2 times, succeeds on 3rd.
        let res2 = execute_vision_dag_loop(&retry_dag, "home", &mut drv2, &opts).unwrap();
        assert_eq!(res2.outcome, DagLoopOutcome::Completed);
        assert!(res2.matched);
        assert_eq!(res2.interrupts_fired, 3);
        let allow_retries: Vec<u32> = res2
            .trace
            .iter()
            .filter(|t| t.interrupt_fired.as_deref() == Some("allow"))
            .map(|t| t.retry)
            .collect();
        assert_eq!(allow_retries, vec![1, 2, 2]);

        // 3) Failing interrupt handler exhausting max_retries falls back to its on_error chain.
        let mut rec_dag = VisionDag::new();
        rec_dag.insert(
            VisionNode::new("home", ocr("Home"))
                .with_action(tap_center())
                .with_interrupt(vec!["allow".into()]),
        );
        rec_dag.insert(
            VisionNode::new("allow", ocr("Allow"))
                .with_action(tap_center())
                .with_max_retries(1)
                .with_on_error(vec!["recover".into()]),
        );
        rec_dag.insert(VisionNode::new("recover", RecognitionSpec::DirectHit));

        let mut drv3 = MockDriver::new();
        drv3.popup = true;
        drv3.fail_taps = 99;
        let res3 = execute_vision_dag_loop(&rec_dag, "home", &mut drv3, &opts).unwrap();
        assert_eq!(res3.outcome, DagLoopOutcome::Completed);
        assert_eq!(res3.final_node.as_deref(), Some("recover"));
        assert_eq!(res3.interrupts_fired, 2);
    }

    #[test]
    fn dag_json_rejects_garbage_and_extremes() {
        for bad in ["", "not json", "[]", "123", "{\"nodes\":{}}", "{\"edges\":[]}"] {
            let _ = VisionDag::from_json_str(bad);
        }
        assert!(VisionDag::from_json_str("not json").is_err());
        assert!(VisionDag::from_json_str("{}").is_err());
        assert!(VisionDag::from_json_str("{\"nodes\":{}}").is_ok());
        let dag = VisionDag::default();
        let json = dag.to_json_pretty().unwrap();
        let back = VisionDag::from_json_str(&json).unwrap();
        assert_eq!(back.to_json_pretty().unwrap(), json);
        let mut d2 = VisionDag::default();
        d2.insert(crate::dag::VisionNode::new("\u{2603}node", crate::dag::RecognitionSpec::DirectHit));
        let j2 = d2.to_json_pretty().unwrap();
        assert!(VisionDag::from_json_str(&j2).is_ok());
    }
}
