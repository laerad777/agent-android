//! Scrubbing for unstructured audit correlation text, not RPC payloads.
//!
//! Delegates to the canonical [`android_core_platform::redaction::Redactor`].

use std::borrow::Cow;

/// Mask credentials and personal identifiers without consuming standalone waybills.
/// If nothing matches, return the original slice without allocating.
/// Converges to a strict fixed point so `redact(&redact(x)) == redact(x)` holds universally.
pub fn redact(input: &str) -> Cow<'_, str> {
    android_core_platform::redaction::Redactor::new().redact_cow(input)
}
