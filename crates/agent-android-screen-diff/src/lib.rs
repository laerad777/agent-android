//! Deterministic Accessibility screen tree diff and fail-closed sensitive-screen guard
//! built on [`android_core_platform`].
//!
//! - [`ScreenTreeDiff`]: deterministic AX node hashing, path addressing, and delta
//!   extraction that emits only changed nodes (pruning unchanged subtrees) so Vision/LLM
//!   token consumption stays proportional to screen motion.
//! - [`SensitiveScreenGuard`]: thin adapter over [`android_core_platform::policy::evaluate_screen_safety`]
//!   that evaluates AX nodes and text signals fail-closed, returning [`HALT_HUMAN_REQUIRED`].

#![forbid(unsafe_code)]

pub mod diff;
pub mod guard;

pub use diff::{
    AddedNode, AxTreeNode, ChangedNode, DEFAULT_MAX_DEPTH, DEFAULT_MAX_NODES, DiffError,
    DiffLimits, FieldChange, HashedNode, NodeData, RemovedNode, ScreenDiff, ScreenTree,
    ScreenTreeDiff, diff_screens, diff_trees, hash_tree, try_diff_trees, try_hash_tree,
};
pub use guard::{
    GUARD_STATUS_OK, GuardHalt, GuardVerdict, HALT_HUMAN_REQUIRED, SensitiveCategory,
    SensitiveMatch, SensitiveScreenGuard,
};
