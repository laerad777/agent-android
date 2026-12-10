//! Structured error types for the `agent-android-protocol` transport and parser layer.

use thiserror::Error;

pub type ProtocolResult<T> = Result<T, ProtocolError>;

#[derive(Debug, Error)]
pub enum ProtocolError {
    #[error("{message}")]
    Coded {
        code: String,
        message: String,
        hint: Option<String>,
    },

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
}

impl ProtocolError {
    pub fn coded(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self::Coded {
            code: code.into(),
            message: message.into(),
            hint: None,
        }
    }

    pub fn with_hint(
        code: impl Into<String>,
        message: impl Into<String>,
        hint: impl Into<String>,
    ) -> Self {
        Self::Coded {
            code: code.into(),
            message: message.into(),
            hint: Some(hint.into()),
        }
    }

    pub fn code(&self) -> &str {
        match self {
            Self::Coded { code, .. } => code.as_str(),
            Self::Io(_) => "IO_ERROR",
            Self::Json(_) => "JSON_ERROR",
        }
    }

    pub fn hint(&self) -> Option<&str> {
        match self {
            Self::Coded { hint, .. } => hint.as_deref(),
            _ => None,
        }
    }
}
