//! Structured errors for the `agent-android-vision` crate.

use thiserror::Error;

pub type VisionResult<T> = Result<T, VisionError>;

#[derive(Debug, Error)]
pub enum VisionError {
    #[error("image decode/encode error: {0}")]
    Image(#[from] image::ImageError),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("invalid coordinate or region: {0}")]
    InvalidArgs(String),

    #[error("OCR / vision backend error: {0}")]
    Backend(String),

    #[error("non-finite numeric value: {0}")]
    NonFinite(String),

    #[error("internal lock poisoned: {0}")]
    LockPoisoned(String),

    #[error("OCR / vision backend unavailable: {0}")]
    OcrUnavailable(String),
}
