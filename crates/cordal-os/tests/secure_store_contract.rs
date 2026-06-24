use cordal_os::secure_store::{
    FallbackAccess, FallbackFileStore, FallbackState, FileFallbackKey, SecureStore,
    SecureStoreStatus, SystemSecureStore, platform_default_backend,
};
use tempfile::tempdir;

#[test]
fn platform_default_backend_matches_supported_os_secure_storage() {
    let status = SystemSecureStore::status();

    #[cfg(target_os = "macos")]
    {
        assert_eq!(status.backend, "macos_keychain");
        assert!(status.available_by_default);
    }

    #[cfg(target_os = "windows")]
    {
        assert_eq!(status.backend, "windows_credential_manager");
        assert!(status.available_by_default);
    }

    #[cfg(target_os = "linux")]
    {
        assert_eq!(status.backend, "linux_secret_service");
        assert!(status.available_by_default);
    }

    #[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
    {
        assert_eq!(status.backend, "unsupported");
        assert!(!status.available_by_default);
    }

    assert_eq!(status.fallback_state, FallbackState::Disabled);
    assert_eq!(status.backend, platform_default_backend().as_str());
}

#[test]
fn encrypted_file_fallback_requires_explicit_confirmation() {
    let dir = tempdir().expect("tempdir");
    let path = dir.path().join("fallback.cordal-keys");
    let key = FileFallbackKey::from([7_u8; 32]);

    let error = FallbackFileStore::open(path.clone(), FallbackAccess::NotConfirmed, key.clone())
        .expect_err("fallback without confirmation is rejected");
    assert_eq!(
        error.to_string(),
        "encrypted file fallback requires explicit user confirmation"
    );

    let store = FallbackFileStore::open(path, FallbackAccess::UserConfirmed, key)
        .expect("confirmed fallback opens");
    assert_eq!(
        store.status(),
        SecureStoreStatus {
            backend: "encrypted_file_fallback".to_owned(),
            available_by_default: false,
            fallback_state: FallbackState::EnabledEncryptedFile,
        }
    );
}

#[test]
fn encrypted_file_fallback_round_trips_without_storing_raw_key_bytes() {
    let dir = tempdir().expect("tempdir");
    let path = dir.path().join("fallback.cordal-keys");
    let fallback_key = FileFallbackKey::from([9_u8; 32]);
    let local_secret_bytes = vec![42_u8; 32];

    let store = FallbackFileStore::open(path.clone(), FallbackAccess::UserConfirmed, fallback_key)
        .expect("confirmed fallback opens");
    store
        .put("wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N", &local_secret_bytes)
        .expect("store key");

    let raw_file = std::fs::read(&path).expect("fallback file bytes");
    assert!(
        !raw_file
            .windows(local_secret_bytes.len())
            .any(|window| window == local_secret_bytes),
        "fallback file leaked raw workspace key bytes"
    );

    assert_eq!(
        store
            .get("wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N")
            .expect("load key"),
        local_secret_bytes
    );
}
