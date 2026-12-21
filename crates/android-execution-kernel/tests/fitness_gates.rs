const LIB_SRC: &str = include_str!("../src/lib.rs");
const LOOP_SRC: &str = include_str!("../src/loop_breaker.rs");
const PURCHASE_MOD_SRC: &str = include_str!("../src/purchase/mod.rs");
const PURCHASE_AMOUNT_SRC: &str = include_str!("../src/purchase/amount.rs");
const PURCHASE_POLICY_SRC: &str = include_str!("../src/purchase/policy.rs");
const PURCHASE_IDEM_SRC: &str = include_str!("../src/purchase/idempotency.rs");
const PURCHASE_UI_SRC: &str = include_str!("../src/purchase/ui.rs");
const PURCHASE_GUARD_SRC: &str = include_str!("../src/purchase/guard.rs");
const PURCHASE_ATTEST_SRC: &str = include_str!("../src/purchase/attestation.rs");
const REPLAY_MOD_SRC: &str = include_str!("../src/replay/mod.rs");
const REPLAY_ACTION_SRC: &str = include_str!("../src/replay/action.rs");
const REPLAY_SEQUENCE_SRC: &str = include_str!("../src/replay/sequence.rs");
const REPLAY_POLICY_SRC: &str = include_str!("../src/replay/policy.rs");
const REPLAY_AUDIT_SRC: &str = include_str!("../src/replay/audit.rs");
const REPLAY_GUARD_SRC: &str = include_str!("../src/replay/guard.rs");

const ALL_SOURCES: &[&str] = &[
    LIB_SRC,
    LOOP_SRC,
    PURCHASE_MOD_SRC,
    PURCHASE_AMOUNT_SRC,
    PURCHASE_POLICY_SRC,
    PURCHASE_IDEM_SRC,
    PURCHASE_UI_SRC,
    PURCHASE_GUARD_SRC,
    PURCHASE_ATTEST_SRC,
    REPLAY_MOD_SRC,
    REPLAY_ACTION_SRC,
    REPLAY_SEQUENCE_SRC,
    REPLAY_POLICY_SRC,
    REPLAY_AUDIT_SRC,
    REPLAY_GUARD_SRC,
];

const CRATE_TOML: &str = include_str!("../Cargo.toml");
const ROOT_TOML: &str = include_str!("../../../Cargo.toml");
const ADR_002_DOC: &str =
    include_str!("../../../docs/architecture/ADR-002-android-execution-safety-kernel.md");
const ADR_005_DOC: &str =
    include_str!("../../../docs/architecture/ADR-005-pr3-pr9-consolidation.md");

#[test]
fn gate_no_unsafe_attribute_in_lib() {
    assert!(LIB_SRC.contains("#![forbid(unsafe_code)]"));
}

#[test]
fn gate_no_unsafe_code_in_sources() {
    for src in ALL_SOURCES {
        assert!(!src.contains("unsafe {"));
        assert!(!src.contains("unsafe fn"));
        assert!(!src.contains("unsafe impl"));
        assert!(!src.contains("unsafe trait"));
        assert!(!src.contains("extern \"C\""));
    }
}

#[test]
fn gate_no_extern_crate() {
    for src in ALL_SOURCES {
        assert!(!src.contains("extern crate"));
    }
}

#[test]
fn gate_no_external_dependencies_in_use_statements() {
    for src in ALL_SOURCES {
        for line in src.lines() {
            let trimmed = line.trim();
            if let Some(rest) = trimmed.strip_prefix("use ") {
                let root = rest
                    .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
                    .next()
                    .unwrap_or("");
                assert!(
                    matches!(
                        root,
                        "std" | "crate" | "super" | "self" | "android_core_platform"
                    ),
                    "external or unexpected import root {root:?} in {trimmed:?}"
                );
            }
        }
    }
}

#[test]
fn gate_no_fs_net_process_usage() {
    for src in ALL_SOURCES {
        assert!(!src.contains("std::fs"));
        assert!(!src.contains("std::net"));
        assert!(!src.contains("std::process"));
        assert!(!src.contains("std::env"));
        assert!(!src.contains("Command::new"));
    }
}

#[test]
fn gate_no_banned_legacy_markers() {
    let banned = [
        "[MASKED]",
        "[REDACTED_RRN]",
        "[MASKED:RRN]",
        "[MASKED:CARD]",
        "[MASKED:TOKEN]",
    ];
    for src in ALL_SOURCES {
        for marker in banned {
            assert!(
                !src.contains(marker),
                "banned legacy marker {marker:?} found in execution kernel source"
            );
        }
    }
}

#[test]
fn gate_crate_toml_has_no_workspace_or_bin_section() {
    assert!(!CRATE_TOML.contains("[workspace]"));
    assert!(!CRATE_TOML.contains("[workspace."));
    assert!(!CRATE_TOML.contains("[[bin]]"));
}

#[test]
fn gate_crate_toml_depends_only_on_core_platform() {
    let (_, after) = CRATE_TOML
        .split_once("[dependencies]")
        .expect("dependencies section must exist");
    let deps_block = after.split('[').next().unwrap_or(after).trim();
    assert_eq!(deps_block, "android-core-platform.workspace = true");
}

#[test]
fn gate_crate_toml_rust_version_188_and_edition_2024() {
    assert!(CRATE_TOML.contains("rust-version = \"1.88\""));
    assert!(CRATE_TOML.contains("edition = \"2024\""));
    assert!(CRATE_TOML.contains("publish = false"));
}

#[test]
fn gate_root_workspace_still_glob_members() {
    assert!(ROOT_TOML.contains("members = [\"crates/*\"]"));
}

#[test]
fn gate_adr_documents_required_invariants() {
    for token in ["ADR-002", "1원", "A-B-A-B", "forbid(unsafe_code)"] {
        assert!(ADR_002_DOC.contains(token), "ADR-002 missing {token:?}");
    }
    assert!(ADR_005_DOC.contains("android-execution-kernel"));
}
