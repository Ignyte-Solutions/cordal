use camino::Utf8PathBuf;
use cordal_core::ids::{ObjectId, ScopeId, WorkspaceId};
use cordal_crypto::aead::{AeadContext, ObjectType, PlaintextKey};
use cordal_sync::{
    local_store::LocalObjectStore,
    object_format::{EncryptedObject, open_object, seal_object},
    object_store::ObjectStore,
};
use tempfile::tempdir;

fn context(object_id: ObjectId) -> AeadContext {
    AeadContext {
        workspace_id: WorkspaceId::parse("wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N").unwrap(),
        scope_id: ScopeId::parse("scp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N").unwrap(),
        key_generation: 1,
        object_type: ObjectType::Pack,
        object_id,
        manifest_generation: Some(1),
    }
}

#[test]
fn local_store_round_trips_encrypted_object_without_plaintext_leaks() {
    let temp = tempdir().expect("temp dir");
    let root = Utf8PathBuf::from_path_buf(temp.path().to_path_buf()).expect("utf8 temp path");
    let store = LocalObjectStore::new(root.clone());
    let key = PlaintextKey::from([3_u8; 32]);
    let object_id = ObjectId::parse("obj_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N").unwrap();
    let ctx = context(object_id.clone());
    let plaintext = b"path=.env\nproject=secret-project\nDATABASE_URL=postgres://fixture";

    let encrypted = seal_object(&key, &ctx, plaintext).expect("object seals");
    assert_eq!(encrypted.header.workspace_id, ctx.workspace_id.as_str());
    assert_eq!(encrypted.header.scope_id, ctx.scope_id.as_str());
    assert_eq!(encrypted.header.key_generation, ctx.key_generation);
    assert_eq!(
        encrypted.header.manifest_generation,
        ctx.manifest_generation
    );
    store.put(&encrypted).expect("object stored");

    let stored_paths = store.object_paths().expect("store paths");
    assert_eq!(stored_paths.len(), 1);
    for path in &stored_paths {
        let path_string = path.as_str();
        assert!(!path_string.contains(".env"));
        assert!(!path_string.contains("secret-project"));
    }

    let stored_bytes = std::fs::read(&stored_paths[0]).expect("stored bytes");
    let stored_text = String::from_utf8_lossy(&stored_bytes);
    for forbidden in [
        ".env",
        "secret-project",
        "DATABASE_URL",
        "postgres://fixture",
    ] {
        assert!(
            !stored_text.contains(forbidden),
            "{forbidden} leaked into encrypted object"
        );
    }

    let loaded: EncryptedObject = store.get(&object_id).expect("object loaded");
    let opened = open_object(&key, &ctx, &loaded).expect("object opens");
    assert_eq!(opened, plaintext);

    let mut tampered_generation = loaded;
    tampered_generation.header.key_generation += 1;
    assert!(open_object(&key, &ctx, &tampered_generation).is_err());
}

#[test]
fn local_store_supports_metadata_delete_prefix_and_multipart_uploads() {
    let temp = tempdir().expect("temp dir");
    let root = Utf8PathBuf::from_path_buf(temp.path().to_path_buf()).expect("utf8 temp path");
    let store = LocalObjectStore::new(root.clone());
    let key = PlaintextKey::from([8_u8; 32]);
    let first_id = ObjectId::parse("obj_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N").unwrap();
    let second_id = ObjectId::parse("obj_01K8Z7VP8Y8H3Y0DXR4Y7K4F6P").unwrap();
    let multipart_id = ObjectId::parse("obj_01K8Z7VP8Y8H3Y0DXR4Y7K4F6Q").unwrap();

    let first = seal_object(&key, &context(first_id.clone()), b"first").expect("first seals");
    let second = seal_object(&key, &context(second_id.clone()), b"second").expect("second seals");
    store.put(&first).expect("first stored");
    store.put(&second).expect("second stored");

    let metadata = store
        .head(&first_id)
        .expect("head succeeds")
        .expect("metadata exists");
    assert_eq!(metadata.object_id, first_id);
    assert_eq!(
        metadata.encrypted_bytes,
        first.to_json_bytes().expect("first bytes").len() as u64
    );
    assert_eq!(
        store
            .list_prefix("obj_01K8Z7VP8Y8H3Y0DXR4Y7K4F6")
            .expect("prefix list"),
        vec![first_id.clone(), second_id.clone()]
    );

    store.delete(&first_id).expect("delete succeeds");
    assert!(store.head(&first_id).expect("head after delete").is_none());

    let aborted = store
        .begin_multipart_upload(&first_id)
        .expect("aborted session");
    store
        .put_multipart_part(&aborted, 1, b"partial")
        .expect("aborted part");
    store
        .abort_multipart_upload(&aborted)
        .expect("abort multipart");
    assert!(
        store.complete_multipart_upload(&aborted).is_err(),
        "aborted multipart uploads must not be completable"
    );

    let multipart = seal_object(
        &key,
        &context(multipart_id.clone()),
        b"path=.env\nDATABASE_URL=postgres://fixture",
    )
    .expect("multipart object seals");
    let multipart_bytes = multipart.to_json_bytes().expect("multipart bytes");
    let split_at = multipart_bytes.len() / 2;
    let session = store
        .begin_multipart_upload(&multipart_id)
        .expect("multipart session");
    assert_eq!(session.object_id, multipart_id);

    store
        .put_multipart_part(&session, 2, &multipart_bytes[split_at..])
        .expect("part 2");
    store
        .put_multipart_part(&session, 1, &multipart_bytes[..split_at])
        .expect("part 1");
    let completed = store
        .complete_multipart_upload(&session)
        .expect("complete multipart");
    assert_eq!(completed.object_id().expect("completed id"), multipart_id);
    assert_eq!(
        open_object(&key, &context(multipart_id.clone()), &completed).expect("opens"),
        b"path=.env\nDATABASE_URL=postgres://fixture"
    );

    let stored_text = store
        .object_paths()
        .expect("object paths")
        .into_iter()
        .map(|path| std::fs::read_to_string(path).expect("object text"))
        .collect::<String>();
    assert!(!stored_text.contains(".env"));
    assert!(!stored_text.contains("DATABASE_URL"));
    assert!(!stored_text.contains("postgres://fixture"));
}
