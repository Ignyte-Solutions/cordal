use camino::Utf8PathBuf;
use cordal_sync::conflict::{
    ConflictKind, ConflictResolution, ConflictSide, ConflictStatus, VersionChange, VersionRecord,
    conflict_file_path, detect_pair_conflict, detect_path_conflicts, resolve_conflict,
};

fn version(
    file_id: &str,
    path: &str,
    content_ref: &str,
    logical_version: u64,
    parent_version: u64,
    writer: &str,
) -> VersionRecord {
    VersionRecord {
        file_id: file_id.to_owned(),
        relative_path: Utf8PathBuf::from(path),
        content_ref: content_ref.to_owned(),
        logical_version,
        parent_version,
        last_writer_device_id: writer.to_owned(),
        change: VersionChange::Present,
    }
}

#[test]
fn detects_same_parent_divergent_edits() {
    let local = version("file_1", "src/app.rs", "obj_local", 2, 1, "dev_local");
    let remote = version("file_1", "src/app.rs", "obj_remote", 3, 1, "dev_remote");

    let conflict = detect_pair_conflict(&local, &remote).expect("conflict");

    assert_eq!(conflict.kind, ConflictKind::SameParentDivergentEdits);
    assert_eq!(conflict.local.content_ref, "obj_local");
    assert_eq!(conflict.remote.content_ref, "obj_remote");
    assert_eq!(conflict.status, ConflictStatus::Unresolved);
}

#[test]
fn detects_edit_delete_conflict() {
    let local = version("file_1", "src/app.rs", "obj_local", 2, 1, "dev_local");
    let mut remote = version("file_1", "src/app.rs", "obj_remote", 3, 1, "dev_remote");
    remote.change = VersionChange::Deleted;

    let conflict = detect_pair_conflict(&local, &remote).expect("conflict");

    assert_eq!(conflict.kind, ConflictKind::EditDelete);
}

#[test]
fn detects_rename_edit_conflict() {
    let mut local = version("file_1", "src/new.rs", "obj_parent", 2, 1, "dev_local");
    local.change = VersionChange::Renamed {
        from: Utf8PathBuf::from("src/app.rs"),
    };
    let remote = version("file_1", "src/app.rs", "obj_remote", 3, 1, "dev_remote");

    let conflict = detect_pair_conflict(&local, &remote).expect("conflict");

    assert_eq!(conflict.kind, ConflictKind::RenameEdit);
}

#[test]
fn detects_path_and_case_insensitive_collisions() {
    let first = version("file_1", "src/app.rs", "obj_a", 1, 0, "dev_a");
    let second = version("file_2", "src/app.rs", "obj_b", 1, 0, "dev_b");
    let third = version("file_3", "README.md", "obj_c", 1, 0, "dev_c");
    let fourth = version("file_4", "readme.md", "obj_d", 1, 0, "dev_d");

    let conflicts = detect_path_conflicts(&[first, second, third, fourth]);

    assert!(
        conflicts
            .iter()
            .any(|conflict| conflict.kind == ConflictKind::PathCollision)
    );
    assert!(
        conflicts
            .iter()
            .any(|conflict| conflict.kind == ConflictKind::CaseInsensitiveCollision)
    );
}

#[test]
fn conflict_file_path_keeps_both_versions_without_overwriting_original() {
    assert_eq!(
        conflict_file_path(
            &Utf8PathBuf::from("src/app.rs"),
            ConflictSide::Remote,
            "dev_remote",
            42
        ),
        Utf8PathBuf::from("src/app.cordal-conflict-remote-dev_remote-v42.rs")
    );
    assert_eq!(
        conflict_file_path(
            &Utf8PathBuf::from(".env"),
            ConflictSide::Local,
            "dev_local",
            7
        ),
        Utf8PathBuf::from(".env.cordal-conflict-local-dev_local-v7")
    );
}

#[test]
fn conflict_resolution_updates_status_and_selected_side() {
    let local = version("file_1", "src/app.rs", "obj_local", 2, 1, "dev_local");
    let remote = version("file_1", "src/app.rs", "obj_remote", 3, 1, "dev_remote");
    let conflict = detect_pair_conflict(&local, &remote).expect("conflict");

    let resolved = resolve_conflict(&conflict, ConflictResolution::KeepRemote);

    assert_eq!(resolved.status, ConflictStatus::Resolved);
    assert_eq!(resolved.resolution, Some(ConflictResolution::KeepRemote));
}
