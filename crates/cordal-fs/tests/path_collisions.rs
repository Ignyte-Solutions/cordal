use camino::Utf8PathBuf;
use cordal_fs::scan::{ScanError, detect_case_insensitive_collisions, scan_workspace};
use tempfile::tempdir;

#[test]
fn scanner_detects_case_insensitive_collisions() {
    let paths = vec![
        Utf8PathBuf::from("Readme.md"),
        Utf8PathBuf::from("src/lib.rs"),
        Utf8PathBuf::from("README.md"),
    ];
    let error = detect_case_insensitive_collisions(&paths).expect_err("collision should fail");
    assert!(matches!(error, ScanError::CaseInsensitiveCollision { .. }));
}

#[test]
fn scanner_rejects_cross_platform_long_relative_paths() {
    let temp = tempdir().expect("temp dir");
    let root = Utf8PathBuf::from_path_buf(temp.path().to_path_buf()).expect("utf8 path");
    let segment = "nested".repeat(12);
    let relative_file = Utf8PathBuf::from(&segment)
        .join(&segment)
        .join(&segment)
        .join(&segment)
        .join("config.json");
    assert!(relative_file.as_str().len() > 260);
    let long_file = root.join(&relative_file);
    let long_dir = long_file.parent().expect("file parent");
    std::fs::create_dir_all(long_dir).unwrap();
    std::fs::write(long_file, "{}").unwrap();

    let error = scan_workspace(&root).expect_err("long relative path should fail closed");
    assert!(matches!(error, ScanError::UnsupportedPathName { .. }));
}

#[test]
fn scanner_rejects_windows_reserved_names() {
    let temp = tempdir().expect("temp dir");
    let root = Utf8PathBuf::from_path_buf(temp.path().to_path_buf()).expect("utf8 path");
    std::fs::write(root.join("CON.txt"), "reserved").unwrap();

    let error = scan_workspace(&root).expect_err("reserved name should fail closed");
    assert!(matches!(error, ScanError::UnsupportedPathName { .. }));
}

#[test]
fn scanner_rejects_trailing_space_or_dot_components() {
    let temp = tempdir().expect("temp dir");
    let root = Utf8PathBuf::from_path_buf(temp.path().to_path_buf()).expect("utf8 path");
    std::fs::create_dir_all(root.join("src ")).unwrap();
    std::fs::write(root.join("src ").join("config."), "ambiguous").unwrap();

    let error = scan_workspace(&root).expect_err("ambiguous path should fail closed");
    assert!(matches!(error, ScanError::UnsupportedPathName { .. }));
}
