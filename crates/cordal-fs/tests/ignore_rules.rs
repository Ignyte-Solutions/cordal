use camino::Utf8PathBuf;
use cordal_fs::scan::{FsEntryKind, scan_workspace, scan_workspace_with_ignores};
use tempfile::tempdir;

#[test]
fn scanner_includes_env_and_excludes_git_dependency_and_build_dirs() {
    let temp = tempdir().expect("temp dir");
    let root = Utf8PathBuf::from_path_buf(temp.path().to_path_buf()).expect("utf8 path");
    std::fs::create_dir_all(root.join(".git")).unwrap();
    std::fs::create_dir_all(root.join("node_modules/react")).unwrap();
    std::fs::create_dir_all(root.join(".next/cache")).unwrap();
    std::fs::create_dir_all(root.join("src")).unwrap();
    std::fs::write(root.join(".env"), "DATABASE_URL=postgres://fixture").unwrap();
    std::fs::write(root.join("src/main.rs"), "fn main() {}").unwrap();
    std::fs::write(root.join(".git/config"), "ignored").unwrap();
    std::fs::write(root.join("node_modules/react/index.js"), "ignored").unwrap();
    std::fs::write(root.join(".next/cache/file"), "ignored").unwrap();

    let entries = scan_workspace(&root).expect("scans");
    let paths: Vec<_> = entries
        .iter()
        .map(|entry| entry.relative_path.as_str())
        .collect();

    assert!(paths.contains(&".env"));
    assert!(paths.contains(&"src/main.rs"));
    assert!(!paths.iter().any(|path| path.starts_with(".git")));
    assert!(!paths.iter().any(|path| path.starts_with("node_modules")));
    assert!(!paths.iter().any(|path| path.starts_with(".next")));
    assert!(entries.iter().all(|entry| entry.kind == FsEntryKind::File));
}

#[test]
fn scanner_applies_custom_ignore_patterns_after_global_defaults() {
    let temp = tempdir().expect("temp dir");
    let root = Utf8PathBuf::from_path_buf(temp.path().to_path_buf()).expect("utf8 path");
    std::fs::create_dir_all(root.join("src")).unwrap();
    std::fs::create_dir_all(root.join("local-only")).unwrap();
    std::fs::create_dir_all(root.join("node_modules/pkg")).unwrap();
    std::fs::write(root.join("src/main.rs"), "fn main() {}").unwrap();
    std::fs::write(root.join("src/generated.local"), "ignored").unwrap();
    std::fs::write(root.join("local-only/cache.bin"), "ignored").unwrap();
    std::fs::write(root.join("node_modules/pkg/index.js"), "ignored").unwrap();

    let entries =
        scan_workspace_with_ignores(&root, &["local-only/**".to_owned(), "*.local".to_owned()])
            .expect("scans");
    let paths: Vec<_> = entries
        .iter()
        .map(|entry| entry.relative_path.as_str())
        .collect();

    assert_eq!(paths, vec!["src/main.rs"]);
}
