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
    AddedNode, AxTreeNode, ChangedNode, FieldChange, HashedNode, NodeData, RemovedNode, ScreenDiff,
    ScreenTree, ScreenTreeDiff, diff_screens, diff_trees, hash_tree,
};
pub use guard::{
    GUARD_STATUS_OK, GuardHalt, GuardVerdict, HALT_HUMAN_REQUIRED, SensitiveCategory,
    SensitiveMatch, SensitiveScreenGuard,
};
pub use masking::{
    MASK_CARD, MASK_RRN, MASK_TOKEN, MaskCategory, MaskOutcome, MaskSpan, PiiMasker,
    detect_mask_spans, korean_rrn_valid, luhn_valid, mask_text, mask_text_detailed,
};
