use camino::Utf8PathBuf;
use cordal_core::ids::{ObjectId, ScopeId, WorkspaceId};
use cordal_crypto::aead::{AeadContext, ObjectType, PlaintextKey};
use cordal_sync::{
    local_store::LocalObjectStore,
    object_format::{open_object, seal_object},
    object_store::ObjectStore,
    reencrypt::{ReencryptHistoryError, reencrypt_history},
};
use tempfile::tempdir;

fn context(object_id: ObjectId, key_generation: u64) -> AeadContext {
    AeadContext {
        workspace_id: WorkspaceId::parse("wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N").unwrap(),
        scope_id: ScopeId::parse("scp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N").unwrap(),
        key_generation,
        object_type: ObjectType::Pack,
        object_id,
        manifest_generation: Some(1),
    }
}

#[test]
fn reencrypt_history_rewrites_old_objects_under_latest_generation_without_store_leaks() {
    let temp = tempdir().expect("temp dir");
    let root = Utf8PathBuf::from_path_buf(temp.path().to_path_buf()).expect("utf8 temp path");
    let store = LocalObjectStore::new(root.join("store"));
    let old_key = PlaintextKey::from([1_u8; 32]);
    let latest_key = PlaintextKey::from([2_u8; 32]);
    let old_object_id = ObjectId::parse("obj_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N").unwrap();
    let current_object_id = ObjectId::parse("obj_01K8Z7VP8Y8H3Y0DXR4Y7K4F6P").unwrap();
    let plaintext = b".env\nDATABASE_URL=postgres://fixture-secret";

    let old_object = seal_object(&old_key, &context(old_object_id.clone(), 1), plaintext)
        .expect("old object seals");
    let old_ciphertext = old_object.ciphertext.clone();
    store.put(&old_object).expect("old object stored");
    let current_object = seal_object(
        &latest_key,
        &context(current_object_id.clone(), 2),
        b"already current",
    )
    .expect("current object seals");
    let current_ciphertext = current_object.ciphertext.clone();
    store.put(&current_object).expect("current object stored");

    let stats = reencrypt_history(&store, 2, |request| {
        assert_eq!(
            request.workspace_id.as_str(),
            "wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N"
        );
        assert_eq!(request.scope_id.as_str(), "scp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N");
        match request.generation {
            1 => Some(old_key.clone()),
            2 => Some(latest_key.clone()),
            _ => None,
        }
    })
    .expect("history re-encrypts");

    assert_eq!(stats.encrypted_objects_scanned, 2);
    assert_eq!(stats.objects_rewritten, 1);
    assert_eq!(stats.objects_already_latest, 1);

    let rewritten = store.get(&old_object_id).expect("rewritten object loads");
    assert_eq!(rewritten.header.key_generation, 2);
    assert_ne!(rewritten.ciphertext, old_ciphertext);
    assert!(
        open_object(&old_key, &context(old_object_id.clone(), 1), &rewritten).is_err(),
        "old key generation should not open rewritten object",
    );
    assert_eq!(
        open_object(&latest_key, &context(old_object_id, 2), &rewritten).expect("latest opens"),
        plaintext,
    );

    let current = store.get(&current_object_id).expect("current object loads");
    assert_eq!(current.header.key_generation, 2);
    assert_eq!(current.ciphertext, current_ciphertext);

    for path in store.object_paths().expect("object paths") {
        let stored = std::fs::read_to_string(path).expect("stored object json");
        assert!(!stored.contains(".env"));
        assert!(!stored.contains("DATABASE_URL"));
        assert!(!stored.contains("fixture-secret"));
    }
}

#[test]
fn reencrypt_history_fails_closed_when_an_old_generation_key_is_unavailable() {
    let temp = tempdir().expect("temp dir");
    let root = Utf8PathBuf::from_path_buf(temp.path().to_path_buf()).expect("utf8 temp path");
    let store = LocalObjectStore::new(root.join("store"));
    let old_key = PlaintextKey::from([1_u8; 32]);
    let latest_key = PlaintextKey::from([2_u8; 32]);
    let object_id = ObjectId::parse("obj_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N").unwrap();
    let plaintext = b"old retained bytes";
    store
        .put(&seal_object(&old_key, &context(object_id.clone(), 1), plaintext).unwrap())
        .expect("old object stored");

    let error = reencrypt_history(&store, 2, |request| match request.generation {
        2 => Some(latest_key.clone()),
        _ => None,
    })
    .expect_err("missing old key fails closed");

    assert!(matches!(
        error,
        ReencryptHistoryError::KeyUnavailable { generation: 1 }
    ));
    let unchanged = store.get(&object_id).expect("unchanged object loads");
    assert_eq!(unchanged.header.key_generation, 1);
    assert_eq!(
        open_object(&old_key, &context(object_id, 1), &unchanged).expect("old key still opens"),
        plaintext,
    );
}
