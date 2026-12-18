//! Zero-dependency `std`-only deterministic Accessibility screen tree diff,
//! fail-closed sensitive-screen guard, and RRN/card/token masking.
//!
//! - [`ScreenTreeDiff`]: deterministic AX node hashing, path addressing, and delta
//!   extraction that emits only changed nodes (pruning unchanged subtrees) so Vision/LLM
//!   token consumption stays proportional to screen motion.
//! - [`SensitiveScreenGuard`]: detects payment confirmation, PIN/password prompts, SMS or
//!   phone verification, verification-code send actions, CAPTCHA, "I'm not a robot" checks,
//!   and biometric prompts in Korean/English case-insensitively, returning
//!   [`HALT_HUMAN_REQUIRED`] fail-closed.
//! - [`mask_text`]: masks Korean RRNs (all separator variants), card numbers, and secret
//!   tokens while preserving post office `5-4-4` account numbers.

#![forbid(unsafe_code)]

pub mod diff;
pub mod guard;
pub mod masking;
mod normalize;
mod sha256;

pub use diff::{
    diff_screens, diff_trees, hash_tree, AddedNode, AxTreeNode, ChangedNode, FieldChange,
    HashedNode, NodeData, RemovedNode, ScreenDiff, ScreenTree, ScreenTreeDiff,
};
pub use guard::{
    GuardHalt, GuardVerdict, SensitiveCategory, SensitiveMatch, SensitiveScreenGuard,
    GUARD_STATUS_OK, HALT_HUMAN_REQUIRED,
};
pub use masking::{
    detect_mask_spans, korean_rrn_valid, luhn_valid, mask_text, mask_text_detailed, MaskCategory,
    MaskOutcome, MaskSpan, PiiMasker, MASK_CARD, MASK_RRN, MASK_TOKEN,
};
