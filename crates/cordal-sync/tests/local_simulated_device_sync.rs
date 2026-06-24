use camino::Utf8PathBuf;
use cordal_core::ids::{DeviceId, ObjectId, ScopeId, WorkspaceId};
use cordal_crypto::aead::{AeadContext, ObjectType, PlaintextKey};
use cordal_sync::{
    apply::{
        apply_workspace_once, apply_workspace_once_preserving_local,
        apply_workspace_once_preserving_local_with_baseline,
    },
    conflict::{ConflictSide, conflict_file_path},
    local_store::LocalObjectStore,
    object_format::seal_object,
    object_store::ObjectStore,
    pack::{FilePack, FilePackEntry},
    planner::{
        LocalSyncManifest, LocalSyncObject, SimulatedDevice, sync_workspace_once,
        sync_workspace_once_with_generations_and_ignores,
        sync_workspace_once_with_generations_ignores_filter_tombstones_and_report,
    },
};
use std::{cell::Cell, collections::BTreeSet};
use tempfile::tempdir;

#[test]
fn local_simulated_devices_sync_files_only_through_encrypted_store() {
    let temp = tempdir().expect("temp dir");
    let root = Utf8PathBuf::from_path_buf(temp.path().to_path_buf()).expect("utf8 temp path");
    let store = LocalObjectStore::new(root.join("store"));
    let device_a = SimulatedDevice::new(
        DeviceId::parse("dev_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N").unwrap(),
        root.join("device-a/workspace"),
        root.join("device-a/state"),
        root.join("device-a/config"),
    );
    let device_b = SimulatedDevice::new(
        DeviceId::parse("dev_01K8Z7VP8Y8H3Y0DXR4Y7K4F6P").unwrap(),
        root.join("device-b/workspace"),
        root.join("device-b/state"),
        root.join("device-b/config"),
    );

    assert_ne!(device_a.device_id, device_b.device_id);
    assert_ne!(device_a.workspace_root, device_b.workspace_root);
    assert_ne!(device_a.state_dir, device_b.state_dir);
    assert_ne!(device_a.config_dir, device_b.config_dir);
    assert_ne!(device_a.sqlite_path(), device_b.sqlite_path());

    std::fs::create_dir_all(device_a.workspace_root.join("src")).expect("src dir");
    std::fs::create_dir_all(device_a.workspace_root.join("node_modules/react"))
        .expect("ignored dir");
    std::fs::create_dir_all(device_a.workspace_root.join("target/debug")).expect("ignored target");
    std::fs::write(
        device_a.workspace_root.join(".env"),
        "DATABASE_URL=postgres://fixture",
    )
    .unwrap();
    std::fs::write(
        device_a.workspace_root.join("src/private-token.txt"),
        "fixture-private-token-value",
    )
    .unwrap();
    std::fs::write(
        device_a.workspace_root.join("node_modules/react/index.js"),
        "ignored",
    )
    .unwrap();
    std::fs::write(device_a.workspace_root.join("target/debug/app"), "ignored").unwrap();

    let manifest = sync_workspace_once(
        &device_a,
        &store,
        &PlaintextKey::from([4_u8; 32]),
        &WorkspaceId::parse("wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N").unwrap(),
        &ScopeId::parse("scp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N").unwrap(),
        1,
    )
    .expect("syncs into encrypted store");
    assert_eq!(manifest.objects.len(), 1);

    apply_workspace_once(
        &device_b,
        &store,
        &PlaintextKey::from([4_u8; 32]),
        &manifest,
    )
    .expect("applies on second device");

    assert_eq!(
        std::fs::read_to_string(device_b.workspace_root.join(".env")).unwrap(),
        "DATABASE_URL=postgres://fixture"
    );
    assert_eq!(
        std::fs::read_to_string(device_b.workspace_root.join("src/private-token.txt")).unwrap(),
        "fixture-private-token-value"
    );
    assert!(!device_b.workspace_root.join("node_modules").exists());
    assert!(!device_b.workspace_root.join("target").exists());

    for path in store.object_paths().expect("object paths") {
        let text =
            String::from_utf8_lossy(&std::fs::read(&path).expect("object bytes")).to_string();
        for forbidden in [
            ".env",
            "private-token",
            "DATABASE_URL",
            "fixture-private-token-value",
            "node_modules",
            "target/debug",
        ] {
            assert!(
                !text.contains(forbidden),
                "{forbidden} leaked into encrypted store"
            );
        }
    }
}

#[test]
fn multi_file_sync_batches_small_files_into_single_encrypted_pack() {
    let temp = tempdir().expect("temp dir");
    let root = Utf8PathBuf::from_path_buf(temp.path().to_path_buf()).expect("utf8 temp path");
    let store = LocalObjectStore::new(root.join("store"));
    let workspace_id = WorkspaceId::parse("wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N").unwrap();
    let scope_id = ScopeId::parse("scp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N").unwrap();
    let key = PlaintextKey::from([4_u8; 32]);
    let device_a = SimulatedDevice::new(
        DeviceId::parse("dev_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N").unwrap(),
        root.join("device-a/workspace"),
        root.join("device-a/state"),
        root.join("device-a/config"),
    );
    let device_b = SimulatedDevice::new(
        DeviceId::parse("dev_01K8Z7VP8Y8H3Y0DXR4Y7K4F6P").unwrap(),
        root.join("device-b/workspace"),
        root.join("device-b/state"),
        root.join("device-b/config"),
    );

    std::fs::create_dir_all(device_a.workspace_root.join("src")).expect("src dir");
    std::fs::write(
        device_a.workspace_root.join(".env"),
        "DATABASE_URL=postgres://fixture",
    )
    .expect("env");
    std::fs::write(device_a.workspace_root.join("README.md"), "hello\n").expect("readme");
    std::fs::write(
        device_a.workspace_root.join("src/lib.rs"),
        "pub fn ok() {}\n",
    )
    .expect("source");

    let manifest = sync_workspace_once(&device_a, &store, &key, &workspace_id, &scope_id, 1)
        .expect("syncs into encrypted store");

    assert_eq!(
        manifest.objects.len(),
        1,
        "small same-scan file changes should share one encrypted pack object"
    );

    apply_workspace_once(&device_b, &store, &key, &manifest).expect("applies batched pack");

    assert_eq!(
        std::fs::read_to_string(device_b.workspace_root.join(".env")).unwrap(),
        "DATABASE_URL=postgres://fixture"
    );
    assert_eq!(
        std::fs::read_to_string(device_b.workspace_root.join("README.md")).unwrap(),
        "hello\n"
    );
    assert_eq!(
        std::fs::read_to_string(device_b.workspace_root.join("src/lib.rs")).unwrap(),
        "pub fn ok() {}\n"
    );
    assert_eq!(store.object_paths().expect("object paths").len(), 1);
}

#[test]
fn encrypted_tombstone_pack_removes_existing_file_on_apply() {
    let temp = tempdir().expect("temp dir");
    let root = Utf8PathBuf::from_path_buf(temp.path().to_path_buf()).expect("utf8 temp path");
    let store = LocalObjectStore::new(root.join("store"));
    let workspace_id = WorkspaceId::parse("wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N").unwrap();
    let scope_id = ScopeId::parse("scp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N").unwrap();
    let object_id = ObjectId::parse("obj_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N").unwrap();
    let key = PlaintextKey::from([4_u8; 32]);
    let device_b = SimulatedDevice::new(
        DeviceId::parse("dev_01K8Z7VP8Y8H3Y0DXR4Y7K4F6P").unwrap(),
        root.join("device-b/workspace"),
        root.join("device-b/state"),
        root.join("device-b/config"),
    );

    std::fs::create_dir_all(device_b.workspace_root.join("src")).expect("src dir");
    std::fs::write(
        device_b.workspace_root.join("src/obsolete.ts"),
        "stale local copy\n",
    )
    .expect("existing file");
    let tombstone_pack = serde_json::json!({
        "entries": [{
            "relative_path": "src/obsolete.ts",
            "contents": [],
            "deleted": true
        }]
    });
    let context = AeadContext {
        workspace_id: workspace_id.clone(),
        scope_id: scope_id.clone(),
        key_generation: 1,
        object_type: ObjectType::Pack,
        object_id: object_id.clone(),
        manifest_generation: Some(1),
    };
    let encrypted = seal_object(
        &key,
        &context,
        serde_json::to_vec(&tombstone_pack).unwrap().as_slice(),
    )
    .expect("tombstone pack seals");
    store.put(&encrypted).expect("encrypted tombstone stored");
    let manifest = LocalSyncManifest {
        workspace_id,
        scope_id,
        key_generation: 1,
        generation: 1,
        author_device_id: DeviceId::parse("dev_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N").unwrap(),
        objects: vec![LocalSyncObject { object_id }],
    };

    apply_workspace_once(&device_b, &store, &key, &manifest).expect("applies tombstone");

    assert!(!device_b.workspace_root.join("src/obsolete.ts").exists());
}

#[test]
fn encrypted_tombstone_preserves_local_file_as_edit_delete_conflict() {
    let temp = tempdir().expect("temp dir");
    let root = Utf8PathBuf::from_path_buf(temp.path().to_path_buf()).expect("utf8 temp path");
    let store = LocalObjectStore::new(root.join("store"));
    let workspace_id = WorkspaceId::parse("wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N").unwrap();
    let scope_id = ScopeId::parse("scp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N").unwrap();
    let object_id = ObjectId::parse("obj_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N").unwrap();
    let key = PlaintextKey::from([4_u8; 32]);
    let device_b = SimulatedDevice::new(
        DeviceId::parse("dev_01K8Z7VP8Y8H3Y0DXR4Y7K4F6P").unwrap(),
        root.join("device-b/workspace"),
        root.join("device-b/state"),
        root.join("device-b/config"),
    );

    std::fs::create_dir_all(device_b.workspace_root.join("src")).expect("src dir");
    std::fs::write(
        device_b.workspace_root.join("src/obsolete.ts"),
        "local edit\n",
    )
    .expect("existing file");
    let tombstone_pack = serde_json::json!({
        "entries": [{
            "relative_path": "src/obsolete.ts",
            "contents": [],
            "deleted": true
        }]
    });
    let context = AeadContext {
        workspace_id: workspace_id.clone(),
        scope_id: scope_id.clone(),
        key_generation: 1,
        object_type: ObjectType::Pack,
        object_id: object_id.clone(),
        manifest_generation: Some(3),
    };
    let encrypted = seal_object(
        &key,
        &context,
        serde_json::to_vec(&tombstone_pack).unwrap().as_slice(),
    )
    .expect("tombstone pack seals");
    store.put(&encrypted).expect("encrypted tombstone stored");
    let manifest = LocalSyncManifest {
        workspace_id,
        scope_id,
        key_generation: 1,
        generation: 3,
        author_device_id: DeviceId::parse("dev_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N").unwrap(),
        objects: vec![LocalSyncObject { object_id }],
    };

    let report = apply_workspace_once_preserving_local(&device_b, &store, &key, &manifest)
        .expect("applies tombstone without deleting local edit");

    assert_eq!(
        std::fs::read_to_string(device_b.workspace_root.join("src/obsolete.ts")).unwrap(),
        "local edit\n"
    );
    assert!(report.applied_paths.is_empty());
    assert!(report.observed_paths.is_empty());
    assert_eq!(report.conflicts.len(), 1);
    assert_eq!(
        report.conflicts[0].kind,
        cordal_sync::conflict::ConflictKind::EditDelete
    );
}

#[test]
fn planner_skips_file_that_disappears_before_pack_read_without_committing_its_path() {
    let temp = tempdir().expect("temp dir");
    let root = Utf8PathBuf::from_path_buf(temp.path().to_path_buf()).expect("utf8 temp path");
    let store = LocalObjectStore::new(root.join("store"));
    let workspace_id = WorkspaceId::parse("wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N").unwrap();
    let scope_id = ScopeId::parse("scp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N").unwrap();
    let key = PlaintextKey::from([4_u8; 32]);
    let device = SimulatedDevice::new(
        DeviceId::parse("dev_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N").unwrap(),
        root.join("device/workspace"),
        root.join("device/state"),
        root.join("device/config"),
    );
    std::fs::create_dir_all(device.workspace_root.join("src")).expect("src dir");
    std::fs::write(
        device.workspace_root.join("src/stable.ts"),
        "export const stable = true;\n",
    )
    .expect("stable source");
    std::fs::write(
        device.workspace_root.join("src/racy.ts"),
        "export const racy = true;\n",
    )
    .expect("racy source");

    let removed_racy_file = Cell::new(false);
    let plan = sync_workspace_once_with_generations_ignores_filter_tombstones_and_report(
        &device,
        &store,
        &key,
        &workspace_id,
        &scope_id,
        1,
        1,
        &[],
        |relative_path| {
            if relative_path.as_str() == "src/racy.ts" && !removed_racy_file.get() {
                std::fs::remove_file(device.workspace_root.join(relative_path))
                    .expect("racy file disappears after collection");
                removed_racy_file.set(true);
            }
            true
        },
        &[],
    )
    .expect("planner tolerates vanished file");

    assert!(removed_racy_file.get());
    assert_eq!(plan.manifest.objects.len(), 1);
    assert_eq!(
        plan.packaged_paths,
        vec![Utf8PathBuf::from("src/stable.ts")]
    );

    let encrypted = store
        .get(&plan.manifest.objects[0].object_id)
        .expect("stored object");
    let context = AeadContext {
        workspace_id,
        scope_id,
        key_generation: 1,
        object_type: ObjectType::Pack,
        object_id: plan.manifest.objects[0].object_id.clone(),
        manifest_generation: Some(1),
    };
    let plaintext =
        cordal_sync::object_format::open_object(&key, &context, &encrypted).expect("opens pack");
    let pack: FilePack = serde_json::from_slice(&plaintext).expect("pack decodes");
    assert_eq!(
        pack.entries,
        vec![FilePackEntry {
            relative_path: "src/stable.ts".to_owned(),
            contents: b"export const stable = true;\n".to_vec(),
            deleted: false,
        }]
    );
}

#[test]
fn custom_ignore_patterns_are_excluded_from_encrypted_sync_manifest() {
    let temp = tempdir().expect("temp dir");
    let root = Utf8PathBuf::from_path_buf(temp.path().to_path_buf()).expect("utf8 temp path");
    let store = LocalObjectStore::new(root.join("store"));
    let device = SimulatedDevice::new(
        DeviceId::parse("dev_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N").unwrap(),
        root.join("device/workspace"),
        root.join("device/state"),
        root.join("device/config"),
    );

    std::fs::create_dir_all(device.workspace_root.join("src")).unwrap();
    std::fs::create_dir_all(device.workspace_root.join("local-only")).unwrap();
    std::fs::write(device.workspace_root.join("src/main.rs"), "fn main() {}").unwrap();
    std::fs::write(device.workspace_root.join("src/generated.local"), "ignored").unwrap();
    std::fs::write(
        device.workspace_root.join("local-only/cache.bin"),
        "ignored",
    )
    .unwrap();

    let manifest = sync_workspace_once_with_generations_and_ignores(
        &device,
        &store,
        &PlaintextKey::from([4_u8; 32]),
        &WorkspaceId::parse("wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N").unwrap(),
        &ScopeId::parse("scp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N").unwrap(),
        1,
        7,
        &["local-only/**".to_owned(), "*.local".to_owned()],
    )
    .expect("syncs into encrypted store");

    assert_eq!(manifest.key_generation, 1);
    assert_eq!(manifest.generation, 7);
    assert_eq!(manifest.objects.len(), 1);

    for path in store.object_paths().expect("object paths") {
        let text =
            String::from_utf8_lossy(&std::fs::read(&path).expect("object bytes")).to_string();
        assert!(!text.contains("generated.local"));
        assert!(!text.contains("local-only"));
        assert!(!text.contains("cache.bin"));
    }
}

#[test]
fn simulated_devices_generate_distinct_object_ids_for_the_same_file() {
    let temp = tempdir().expect("temp dir");
    let root = Utf8PathBuf::from_path_buf(temp.path().to_path_buf()).expect("utf8 temp path");
    let store = LocalObjectStore::new(root.join("store"));
    let workspace_id = WorkspaceId::parse("wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N").unwrap();
    let scope_id = ScopeId::parse("scp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N").unwrap();
    let key = PlaintextKey::from([4_u8; 32]);
    let device_a = SimulatedDevice::new(
        DeviceId::parse("dev_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N").unwrap(),
        root.join("device-a/workspace"),
        root.join("device-a/state"),
        root.join("device-a/config"),
    );
    let device_b = SimulatedDevice::new(
        DeviceId::parse("dev_01K8Z7VP8Y8H3Y0DXR4Y7K4F6P").unwrap(),
        root.join("device-b/workspace"),
        root.join("device-b/state"),
        root.join("device-b/config"),
    );

    std::fs::create_dir_all(&device_a.workspace_root).expect("device a workspace");
    std::fs::create_dir_all(&device_b.workspace_root).expect("device b workspace");
    std::fs::write(device_a.workspace_root.join("same.txt"), "from macos").unwrap();
    std::fs::write(device_b.workspace_root.join("same.txt"), "from linux").unwrap();

    let manifest_a =
        sync_workspace_once(&device_a, &store, &key, &workspace_id, &scope_id, 1).unwrap();
    let manifest_b =
        sync_workspace_once(&device_b, &store, &key, &workspace_id, &scope_id, 1).unwrap();

    let object_ids = manifest_a
        .objects
        .iter()
        .chain(manifest_b.objects.iter())
        .map(|object| object.object_id.to_string())
        .collect::<BTreeSet<_>>();

    assert_eq!(object_ids.len(), 2);
    assert_ne!(
        manifest_a.objects[0].object_id,
        manifest_b.objects[0].object_id
    );
}

#[test]
fn remote_apply_preserving_local_does_not_report_unchanged_paths_as_applied() {
    let temp = tempdir().expect("temp dir");
    let root = Utf8PathBuf::from_path_buf(temp.path().to_path_buf()).expect("utf8 temp path");
    let store = LocalObjectStore::new(root.join("store"));
    let workspace_id = WorkspaceId::parse("wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N").unwrap();
    let scope_id = ScopeId::parse("scp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N").unwrap();
    let key = PlaintextKey::from([4_u8; 32]);
    let remote = SimulatedDevice::new(
        DeviceId::parse("dev_01K8Z7VP8Y8H3Y0DXR4Y7K4F6P").unwrap(),
        root.join("remote/workspace"),
        root.join("remote/state"),
        root.join("remote/config"),
    );
    let local = SimulatedDevice::new(
        DeviceId::parse("dev_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N").unwrap(),
        root.join("local/workspace"),
        root.join("local/state"),
        root.join("local/config"),
    );

    std::fs::create_dir_all(&remote.workspace_root).expect("remote workspace");
    std::fs::create_dir_all(&local.workspace_root).expect("local workspace");
    let lockfile = "lockfileVersion: '9.0'\n";
    std::fs::write(remote.workspace_root.join("pnpm-lock.yaml"), lockfile).expect("remote file");
    std::fs::write(local.workspace_root.join("pnpm-lock.yaml"), lockfile).expect("local file");

    let manifest = sync_workspace_once(&remote, &store, &key, &workspace_id, &scope_id, 1)
        .expect("remote packs encrypted file");
    let report = apply_workspace_once_preserving_local(&local, &store, &key, &manifest)
        .expect("remote apply handles unchanged file");

    assert!(
        report.applied_paths.is_empty(),
        "unchanged remote manifest echoes must not trigger dependency repair"
    );
    assert_eq!(
        report.observed_paths,
        vec![Utf8PathBuf::from("pnpm-lock.yaml")]
    );
    assert!(report.conflicts.is_empty());
    assert_eq!(
        std::fs::read_to_string(local.workspace_root.join("pnpm-lock.yaml")).expect("lockfile"),
        lockfile
    );
}

#[test]
fn remote_update_overwrites_previous_remote_apply_when_baseline_matches() {
    let temp = tempdir().expect("temp dir");
    let root = Utf8PathBuf::from_path_buf(temp.path().to_path_buf()).expect("utf8 temp path");
    let store = LocalObjectStore::new(root.join("store"));
    let workspace_id = WorkspaceId::parse("wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N").unwrap();
    let scope_id = ScopeId::parse("scp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N").unwrap();
    let key = PlaintextKey::from([4_u8; 32]);
    let remote = SimulatedDevice::new(
        DeviceId::parse("dev_01K8Z7VP8Y8H3Y0DXR4Y7K4F6P").unwrap(),
        root.join("remote/workspace"),
        root.join("remote/state"),
        root.join("remote/config"),
    );
    let local = SimulatedDevice::new(
        DeviceId::parse("dev_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N").unwrap(),
        root.join("local/workspace"),
        root.join("local/state"),
        root.join("local/config"),
    );

    std::fs::create_dir_all(remote.workspace_root.join("src")).expect("remote src");
    std::fs::write(remote.workspace_root.join("src/app.ts"), "remote v1\n").expect("remote v1");
    let first_manifest = sync_workspace_once_with_generations_and_ignores(
        &remote,
        &store,
        &key,
        &workspace_id,
        &scope_id,
        1,
        1,
        &[],
    )
    .expect("remote v1 packs encrypted file");
    let first_report = apply_workspace_once_preserving_local_with_baseline(
        &local,
        &store,
        &key,
        &first_manifest,
        |_| Ok(false),
    )
    .expect("first remote apply writes file");
    assert_eq!(
        std::fs::read_to_string(local.workspace_root.join("src/app.ts")).expect("local v1"),
        "remote v1\n"
    );
    assert_eq!(first_report.conflicts, vec![]);

    std::fs::write(remote.workspace_root.join("src/app.ts"), "remote v2\n").expect("remote v2");
    let second_manifest = sync_workspace_once_with_generations_and_ignores(
        &remote,
        &store,
        &key,
        &workspace_id,
        &scope_id,
        1,
        2,
        &[],
    )
    .expect("remote v2 packs encrypted file");
    let second_report = apply_workspace_once_preserving_local_with_baseline(
        &local,
        &store,
        &key,
        &second_manifest,
        |relative_path| Ok(relative_path == camino::Utf8Path::new("src/app.ts")),
    )
    .expect("second remote apply overwrites unchanged baseline");

    assert_eq!(
        std::fs::read_to_string(local.workspace_root.join("src/app.ts")).expect("local v2"),
        "remote v2\n"
    );
    assert_eq!(
        second_report.applied_paths,
        vec![Utf8PathBuf::from("src/app.ts")]
    );
    assert_eq!(
        second_report.observed_paths,
        vec![Utf8PathBuf::from("src/app.ts")]
    );
    assert!(second_report.conflicts.is_empty());
    assert!(
        !local
            .workspace_root
            .join("src/app.cordal-conflict-remote-dev_01K8Z7VP8Y8H3Y0DXR4Y7K4F6P-v2.ts")
            .exists()
    );
}

#[test]
fn remote_apply_preserves_local_content_and_writes_conflict_copy() {
    let temp = tempdir().expect("temp dir");
    let root = Utf8PathBuf::from_path_buf(temp.path().to_path_buf()).expect("utf8 temp path");
    let store = LocalObjectStore::new(root.join("store"));
    let workspace_id = WorkspaceId::parse("wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N").unwrap();
    let scope_id = ScopeId::parse("scp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N").unwrap();
    let key = PlaintextKey::from([4_u8; 32]);
    let remote = SimulatedDevice::new(
        DeviceId::parse("dev_01K8Z7VP8Y8H3Y0DXR4Y7K4F6P").unwrap(),
        root.join("remote/workspace"),
        root.join("remote/state"),
        root.join("remote/config"),
    );
    let local = SimulatedDevice::new(
        DeviceId::parse("dev_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N").unwrap(),
        root.join("local/workspace"),
        root.join("local/state"),
        root.join("local/config"),
    );

    std::fs::create_dir_all(remote.workspace_root.join("src")).expect("remote src");
    std::fs::create_dir_all(local.workspace_root.join("src")).expect("local src");
    std::fs::write(
        remote.workspace_root.join("src/app.ts"),
        "export const token = 'remote-secret';\n",
    )
    .expect("remote file");
    std::fs::write(
        local.workspace_root.join("src/app.ts"),
        "export const token = 'local-secret';\n",
    )
    .expect("local file");

    let manifest = sync_workspace_once(&remote, &store, &key, &workspace_id, &scope_id, 1)
        .expect("remote packs encrypted file");
    let report = apply_workspace_once_preserving_local(&local, &store, &key, &manifest)
        .expect("remote apply preserves local");

    assert_eq!(
        std::fs::read_to_string(local.workspace_root.join("src/app.ts")).expect("local preserved"),
        "export const token = 'local-secret';\n"
    );
    let conflict_path = conflict_file_path(
        &Utf8PathBuf::from("src/app.ts"),
        ConflictSide::Remote,
        remote.device_id.as_str(),
        1,
    );
    assert_eq!(
        std::fs::read_to_string(local.workspace_root.join(&conflict_path)).expect("conflict copy"),
        "export const token = 'remote-secret';\n"
    );
    assert_eq!(report.applied_paths, vec![conflict_path.clone()]);
    assert_eq!(report.observed_paths, vec![conflict_path]);
    assert_eq!(report.conflicts.len(), 1);
    assert_eq!(
        report.conflicts[0].remote.content_ref,
        manifest.objects[0].object_id.to_string()
    );
    let conflict_json = serde_json::to_string(&report.conflicts).expect("conflict json");
    assert!(!conflict_json.contains("local-secret"));
    assert!(!conflict_json.contains("remote-secret"));
}
