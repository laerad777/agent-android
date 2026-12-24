//! Symlinks planted inside the runtime directory must not redirect private reads or writes.
#![cfg(unix)]

use std::os::unix::fs::symlink;

use agent_android_core::{read_private_bytes, validate_mcp_output_path, write_private_bytes};

#[test]
fn output_path_cannot_leave_the_runtime_dir_through_a_symlink() {
    let base = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    std::fs::write(outside.path().join("victim.png"), b"keep").unwrap();

    symlink(outside.path(), base.path().join("dirlink")).unwrap();
    symlink(
        outside.path().join("victim.png"),
        base.path().join("leaf.png"),
    )
    .unwrap();
    symlink(
        outside.path().join("absent.png"),
        base.path().join("dangling.png"),
    )
    .unwrap();

    for raw in [
        "dirlink/shot.png",
        "dirlink/not/yet/made/shot.png",
        "leaf.png",
        "dangling.png",
    ] {
        let err = validate_mcp_output_path(raw, base.path(), ".png").unwrap_err();
        assert_eq!(err.code(), "UNSAFE_OUTPUT_PATH", "{raw}");
    }
}

#[test]
fn private_file_helpers_refuse_to_follow_a_symlink() {
    let base = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    let victim = outside.path().join("victim");
    std::fs::write(&victim, b"keep").unwrap();
    let link = base.path().join("state.json");
    symlink(&victim, &link).unwrap();

    assert_eq!(
        write_private_bytes(&link, b"new").unwrap_err().code(),
        "UNSAFE_OUTPUT_PATH"
    );
    assert_eq!(
        read_private_bytes(&link).unwrap_err().code(),
        "UNSAFE_OUTPUT_PATH"
    );
    assert_eq!(std::fs::read(&victim).unwrap(), b"keep");
}
