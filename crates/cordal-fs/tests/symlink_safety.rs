use camino::Utf8PathBuf;
use cordal_fs::scan::{FsEntryKind, ScanError, scan_workspace};
use tempfile::tempdir;

#[cfg(unix)]
#[test]
fn scanner_records_relative_internal_symlink_without_following_target() {
    let temp = tempdir().expect("temp dir");
    let root = Utf8PathBuf::from_path_buf(temp.path().to_path_buf()).expect("utf8 path");
    std::fs::create_dir_all(root.join("src")).unwrap();
    std::fs::write(root.join("src/config.example"), "safe").unwrap();
    std::os::unix::fs::symlink("src/config.example", root.join("config-link")).unwrap();

    let entries = scan_workspace(&root).expect("scans");
    let symlink = entries
        .iter()
        .find(|entry| entry.relative_path == "config-link")
        .expect("symlink entry");

    assert_eq!(symlink.kind, FsEntryKind::Symlink);
    assert_eq!(
        symlink.symlink_target.as_deref(),
        Some("src/config.example")
    );
}

#[cfg(unix)]
#[test]
fn scanner_blocks_symlink_escape() {
    let temp = tempdir().expect("temp dir");
    let root = Utf8PathBuf::from_path_buf(temp.path().join("workspace")).expect("utf8 path");
    let outside = Utf8PathBuf::from_path_buf(temp.path().join("outside.txt")).expect("utf8 path");
    std::fs::create_dir_all(&root).unwrap();
    std::fs::write(&outside, "do not leak").unwrap();
    std::os::unix::fs::symlink("../outside.txt", root.join("escape")).unwrap();

    let error = scan_workspace(&root).expect_err("escape should fail");
    assert!(matches!(error, ScanError::SymlinkEscapesRoot { .. }));
}
