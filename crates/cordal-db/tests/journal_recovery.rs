use camino::Utf8PathBuf;
use cordal_core::ids::{DeviceId, ObjectId, WorkspaceId};
use cordal_db::journal::{JournalDb, JournalEntryDraft, JournalStatus};
use tempfile::tempdir;

fn db_path() -> Utf8PathBuf {
    let temp = tempdir().expect("temp dir");
    Utf8PathBuf::from_path_buf(temp.keep().join("cordal.sqlite3")).expect("utf8 path")
}

fn draft() -> JournalEntryDraft {
    JournalEntryDraft {
        workspace_id: WorkspaceId::parse("wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N").unwrap(),
        device_id: DeviceId::parse("dev_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N").unwrap(),
        encrypted_path: vec![1, 2, 3, 4],
        change_kind: "upsert".to_owned(),
    }
}

#[test]
fn schema_has_required_tables_and_wal_mode() {
    let path = db_path();
    let db = JournalDb::open(&path).expect("db opens");

    assert_eq!(db.journal_mode().expect("journal mode"), "wal");
    for table in [
        "workspaces",
        "devices",
        "scopes",
        "files",
        "file_versions",
        "journal_entries",
        "pending_uploads",
        "pending_downloads",
        "conflicts",
        "dependency_state",
        "sync_cursors",
        "observed_paths",
        "retry_state",
    ] {
        assert!(db.has_table(table).expect("table check"), "{table} missing");
    }
}

#[test]
fn observed_path_journaling_dedupes_unchanged_files_without_plaintext_paths() {
    let path = db_path();
    let db = JournalDb::open(&path).expect("db opens");
    let path_digest = vec![9; 32];

    let first = db
        .journal_local_change_if_changed(draft(), path_digest.clone(), "fingerprint-a")
        .expect("first observation succeeds");
    let second = db
        .journal_local_change_if_changed(draft(), path_digest.clone(), "fingerprint-a")
        .expect("unchanged observation succeeds");
    let third = db
        .journal_local_change_if_changed(draft(), path_digest, "fingerprint-b")
        .expect("changed observation succeeds");

    assert!(first.is_some());
    assert_eq!(second, None);
    assert!(third.is_some());
    assert_eq!(
        db.pending_journal_entries().expect("pending entries").len(),
        2
    );
    let raw = std::fs::read(&path).expect("sqlite db bytes");
    let raw = String::from_utf8_lossy(&raw);
    assert!(!raw.contains(".env"));
    assert!(!raw.contains("secret-project"));
}

#[test]
fn remote_observed_path_marker_prevents_echo_upload_without_plaintext_paths() {
    let path = db_path();
    let db = JournalDb::open(&path).expect("db opens");
    let draft = draft();
    let path_digest = vec![7; 32];

    let marker_id = db
        .record_remote_observed_path(
            &draft.workspace_id,
            &draft.device_id,
            path_digest.clone(),
            "remote-fingerprint-a",
        )
        .expect("remote marker recorded");
    assert!(marker_id > 0);
    assert!(
        db.pending_journal_entries()
            .expect("pending after marker")
            .is_empty()
    );

    let unchanged = db
        .journal_local_change_if_changed(draft.clone(), path_digest.clone(), "remote-fingerprint-a")
        .expect("unchanged scan succeeds");
    let changed = db
        .journal_local_change_if_changed(draft, path_digest, "local-fingerprint-b")
        .expect("changed scan succeeds");

    assert_eq!(unchanged, None);
    assert!(changed.is_some());
    assert_eq!(db.pending_journal_entries().expect("pending").len(), 1);
    let raw = String::from_utf8_lossy(&std::fs::read(&path).expect("sqlite db bytes")).to_string();
    assert!(!raw.contains(".env"));
    assert!(!raw.contains("src/remote.ts"));
    assert!(!raw.contains("DATABASE_URL"));
}

#[test]
fn observed_path_tracks_remote_apply_provenance_without_plaintext_paths() {
    let path = db_path();
    let db = JournalDb::open(&path).expect("db opens");
    let draft = draft();
    let path_digest = vec![8; 32];

    assert!(
        !db.observed_path_was_remote_apply(&path_digest)
            .expect("missing path source check")
    );
    db.record_remote_observed_path(
        &draft.workspace_id,
        &draft.device_id,
        path_digest.clone(),
        "remote-fingerprint-a",
    )
    .expect("remote marker recorded");
    assert!(
        db.observed_path_was_remote_apply(&path_digest)
            .expect("remote path source check")
    );

    db.journal_local_change_if_changed(draft, path_digest.clone(), "local-fingerprint-b")
        .expect("local change recorded");
    assert!(
        !db.observed_path_was_remote_apply(&path_digest)
            .expect("local path source check")
    );

    let raw = String::from_utf8_lossy(&std::fs::read(&path).expect("sqlite db bytes")).to_string();
    assert!(!raw.contains(".env"));
    assert!(!raw.contains("src/remote.ts"));
    assert!(!raw.contains("DATABASE_URL"));
}

#[test]
fn committed_manifest_can_mark_only_packaged_path_digests_without_plaintext_paths() {
    let temp = tempdir().expect("tempdir");
    let path = Utf8PathBuf::from_path_buf(temp.path().join("journal.sqlite3")).expect("utf8 path");
    let db = JournalDb::open(&path).expect("db opens");
    let workspace_id = WorkspaceId::parse("wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N").unwrap();
    let device_id = DeviceId::parse("dev_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N").unwrap();
    let packaged_digest = vec![1, 2, 3, 4];
    let skipped_digest = vec![5, 6, 7, 8];

    db.journal_local_change(JournalEntryDraft {
        workspace_id: workspace_id.clone(),
        device_id: device_id.clone(),
        encrypted_path: packaged_digest.clone(),
        change_kind: "upsert".to_owned(),
    })
    .expect("packaged change journaled");
    db.journal_local_change(JournalEntryDraft {
        workspace_id: workspace_id.clone(),
        device_id: device_id.clone(),
        encrypted_path: skipped_digest.clone(),
        change_kind: "upsert".to_owned(),
    })
    .expect("skipped change journaled");

    let committed = db
        .mark_pending_manifest_committed_for_path_digests(
            &workspace_id,
            &device_id,
            &[packaged_digest],
        )
        .expect("packaged digest marked committed");

    assert_eq!(committed, 1);
    let pending = db.pending_journal_entries().expect("pending entries");
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].encrypted_path, skipped_digest);

    let raw = String::from_utf8_lossy(&std::fs::read(&path).expect("sqlite db bytes")).to_string();
    assert!(!raw.contains("src/packaged.ts"));
    assert!(!raw.contains("src/skipped.ts"));
}

#[test]
fn restart_after_observed_change_keeps_entry_pending() {
    let path = db_path();
    let entry_id = {
        let db = JournalDb::open(&path).expect("db opens");
        db.journal_local_change(draft()).expect("change journaled")
    };

    let reopened = JournalDb::open(&path).expect("db reopens");
    let pending = reopened.pending_journal_entries().expect("pending entries");

    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].id, entry_id);
    assert_eq!(pending[0].status, JournalStatus::Observed);
    assert_eq!(pending[0].encrypted_path, vec![1, 2, 3, 4]);
}

#[test]
fn restart_after_upload_before_manifest_commit_retries_safely() {
    let path = db_path();
    let entry_id = {
        let db = JournalDb::open(&path).expect("db opens");
        let entry_id = db.journal_local_change(draft()).expect("change journaled");
        db.mark_uploaded(
            entry_id,
            &ObjectId::parse("obj_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N").unwrap(),
        )
        .expect("upload marked");
        entry_id
    };

    let reopened = JournalDb::open(&path).expect("db reopens");
    let pending = reopened.pending_journal_entries().expect("pending entries");

    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].id, entry_id);
    assert_eq!(pending[0].status, JournalStatus::Uploaded);
    assert_eq!(
        pending[0]
            .uploaded_object_id
            .as_ref()
            .map(ToString::to_string),
        Some("obj_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N".to_owned())
    );

    reopened
        .mark_manifest_committed(entry_id)
        .expect("manifest committed");
    assert!(
        reopened
            .pending_journal_entries()
            .expect("pending entries")
            .is_empty()
    );
}

#[test]
fn retry_state_persists_across_restart_without_plaintext_metadata() {
    let path = db_path();
    {
        let db = JournalDb::open(&path).expect("db opens");
        db.record_retry_failure(
            "upload:wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N:obj_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N",
            3,
            12_500,
            "server_error",
        )
        .expect("retry state recorded");
    }

    let reopened = JournalDb::open(&path).expect("db reopens");
    let retry = reopened
        .retry_state("upload:wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N:obj_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N")
        .expect("retry state loaded")
        .expect("retry state exists");
    assert_eq!(retry.attempts, 3);
    assert_eq!(retry.next_attempt_after_ms, 12_500);
    assert_eq!(retry.last_error, "server_error");

    let raw = String::from_utf8_lossy(&std::fs::read(&path).expect("sqlite db bytes")).to_string();
    assert!(!raw.contains(".env"));
    assert!(!raw.contains("DATABASE_URL"));
    assert!(!raw.contains("postgres://fixture"));

    reopened
        .clear_retry_state(&retry.operation_key)
        .expect("retry state cleared");
    assert!(
        reopened
            .retry_state(&retry.operation_key)
            .expect("retry state after clear")
            .is_none()
    );
}

#[test]
fn sync_cursor_persists_across_restart_without_plaintext_metadata() {
    let path = db_path();
    let workspace_id = WorkspaceId::parse("wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N").unwrap();
    {
        let db = JournalDb::open(&path).expect("db opens");
        db.store_sync_cursor(&workspace_id, "cur_00000000000000000000000042")
            .expect("cursor stored");
    }

    let reopened = JournalDb::open(&path).expect("db reopens");
    assert_eq!(
        reopened
            .sync_cursor(&workspace_id)
            .expect("cursor loaded")
            .as_deref(),
        Some("cur_00000000000000000000000042")
    );

    let raw = String::from_utf8_lossy(&std::fs::read(&path).expect("sqlite db bytes")).to_string();
    assert!(!raw.contains(".env"));
    assert!(!raw.contains("DATABASE_URL"));
    assert!(!raw.contains("secret-project"));

    reopened
        .clear_sync_cursor(&workspace_id)
        .expect("cursor cleared");
    assert!(
        reopened
            .sync_cursor(&workspace_id)
            .expect("cursor after clear")
            .is_none()
    );
}
