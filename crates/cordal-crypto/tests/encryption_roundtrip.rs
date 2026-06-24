use cordal_core::ids::{ObjectId, ScopeId, WorkspaceId};
use cordal_crypto::{
    aead::{AeadContext, ObjectType, PlaintextKey, decrypt, encrypt},
    suite::CryptoSuite,
};

fn context(object_id: ObjectId) -> AeadContext {
    AeadContext {
        workspace_id: WorkspaceId::parse("wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N").unwrap(),
        scope_id: ScopeId::parse("scp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N").unwrap(),
        key_generation: 7,
        object_type: ObjectType::Pack,
        object_id,
        manifest_generation: Some(42),
    }
}

#[test]
fn xchacha_round_trips_without_exposing_plaintext() {
    let key = PlaintextKey::from([9_u8; 32]);
    let object_id = ObjectId::parse("obj_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N").unwrap();
    let ctx = context(object_id);
    let plaintext = b"DATABASE_URL=postgres://local-dev-secret";

    let encrypted = encrypt(&key, &ctx, plaintext).expect("encrypts");

    assert_eq!(encrypted.suite, CryptoSuite::XChaCha20Poly1305V1);
    assert_eq!(encrypted.nonce.len(), 24);
    assert!(
        !encrypted
            .ciphertext
            .windows(b"DATABASE_URL".len())
            .any(|w| w == b"DATABASE_URL")
    );

    let decrypted = decrypt(&key, &ctx, &encrypted).expect("decrypts");
    assert_eq!(decrypted, plaintext);
}

#[test]
fn tampering_with_ciphertext_nonce_or_associated_data_fails_closed() {
    let key = PlaintextKey::from([7_u8; 32]);
    let object_id = ObjectId::parse("obj_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N").unwrap();
    let ctx = context(object_id);
    let encrypted = encrypt(&key, &ctx, b"private source").expect("encrypts");

    let mut tampered_ciphertext = encrypted.clone();
    tampered_ciphertext.ciphertext[0] ^= 0x01;
    assert!(decrypt(&key, &ctx, &tampered_ciphertext).is_err());

    let mut tampered_nonce = encrypted.clone();
    tampered_nonce.nonce[0] ^= 0x01;
    assert!(decrypt(&key, &ctx, &tampered_nonce).is_err());

    let wrong_object_ctx = context(ObjectId::parse("obj_01K8Z7VP8Y8H3Y0DXR4Y7K4F6P").unwrap());
    assert!(decrypt(&key, &wrong_object_ctx, &encrypted).is_err());
}
