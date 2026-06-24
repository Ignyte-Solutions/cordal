use assert_cmd::Command;
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use camino::{Utf8Path, Utf8PathBuf};
use cordal_config::config::ConfigFile;
use cordal_core::ids::{DeviceId, ObjectId, ScopeId, WorkspaceId};
use cordal_crypto::aead::{AeadContext, ObjectType, PlaintextKey};
use cordal_crypto::device_keys::{DeviceKeypair, PublicDevice, wrap_key_for_device};
use cordal_crypto::keyring::WorkspaceKeys;
use cordal_crypto::recovery::{RecoveryEnvelope, RecoveryPhrase};
use cordal_daemon::{file_entry_fingerprint, path_digest_for_relative_path};
use cordal_db::journal::JournalDb;
use cordal_os::secure_store::{FallbackAccess, FallbackFileStore, FileFallbackKey, SecureStore};
use cordal_sync::{
    conflict::{ConflictSide, conflict_file_path},
    local_store::LocalObjectStore,
    object_format::{EncryptedObject, open_object, seal_object},
    object_store::ObjectStore,
    pack::{FilePack, FilePackEntry},
};
use predicates::prelude::*;
use sha1::{Digest as Sha1Digest, Sha1};
#[cfg(target_os = "macos")]
use std::process::Command as StdCommand;
use std::{
    io::{Read, Write},
    net::{TcpListener, TcpStream},
    path::Path,
    process::{Command as ProcessCommand, Stdio},
    sync::{
        Arc, Condvar, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    thread,
    time::{Duration, Instant},
};
use tempfile::tempdir;

const TEST_FALLBACK_KEY_HEX: &str =
    "0909090909090909090909090909090909090909090909090909090909090909";

fn cordal_with_test_key_store(path: &Path) -> Command {
    let mut command = Command::cargo_bin("cordal").expect("cordal binary exists");
    command
        .env("CORDAL_SECURE_STORE_FALLBACK_PATH", path)
        .env(
            "CORDAL_SECURE_STORE_FALLBACK_KEY_HEX",
            TEST_FALLBACK_KEY_HEX,
        )
        .env("CORDAL_SECURE_STORE_FALLBACK_CONFIRM", "1");
    command
}

fn recovery_envelope_response_json(workspace_id: &str, envelope: &RecoveryEnvelope) -> String {
    serde_json::json!({
        "recoveryEnvelope": {
            "workspaceId": workspace_id,
            "recoveryEnvelope": envelope
        }
    })
    .to_string()
}

#[test]
fn dry_run_prints_required_macos_to_linux_cloud_topology() {
    let mut cmd = Command::cargo_bin("cordal").expect("cordal binary exists");

    cmd.args([
        "e2e",
        "cloud-sync",
        "--host-device",
        "macos",
        "--guest-device",
        "linux-container",
        "--cloudflare-account",
        "00000000000000000000000000000000",
        "--dry-run",
    ])
    .assert()
    .success()
    .stdout(predicate::str::contains(
        "macOS host -> Cloudflare staging -> Linux container",
    ))
    .stdout(predicate::str::contains(
        "shared workspace volume: forbidden",
    ));
}

#[test]
fn dry_run_spells_out_separate_device_isolation_requirements() {
    let mut cmd = Command::cargo_bin("cordal").expect("cordal binary exists");

    cmd.args([
        "e2e",
        "cloud-sync",
        "--host-device",
        "macos",
        "--guest-device",
        "linux-container",
        "--cloudflare-account",
        "00000000000000000000000000000000",
        "--dry-run",
    ])
    .assert()
    .success()
    .stdout(predicate::str::contains(
        "transport: Cloudflare Worker/D1/R2/Durable Object only",
    ))
    .stdout(predicate::str::contains(
        "host workspace root: macOS temporary project root",
    ))
    .stdout(predicate::str::contains(
        "guest workspace root: /home/cordal/workspace",
    ))
    .stdout(predicate::str::contains(
        "host state: macOS temporary state directory",
    ))
    .stdout(predicate::str::contains(
        "guest state: /home/cordal/.local/state/cordal",
    ))
    .stdout(predicate::str::contains(
        "device identities: separate macOS and Linux device records",
    ))
    .stdout(predicate::str::contains("workspace volume mount: none"));
}

#[test]
fn linux_vm_dry_run_spells_out_ssh_adapter_without_workspace_mount() {
    let mut cmd = Command::cargo_bin("cordal").expect("cordal binary exists");

    cmd.args([
        "e2e",
        "cloud-sync",
        "--host-device",
        "macos",
        "--guest-device",
        "linux-vm",
        "--linux-vm-ssh",
        "cordal-linux-vm",
        "--cloudflare-account",
        "00000000000000000000000000000000",
        "--dry-run",
    ])
    .assert()
    .success()
    .stdout(predicate::str::contains(
        "macOS host -> Cloudflare staging -> Linux VM",
    ))
    .stdout(predicate::str::contains(
        "linux vm ssh target: cordal-linux-vm",
    ))
    .stdout(predicate::str::contains("workspace volume mount: none"));
}

#[test]
fn linux_vm_execution_requires_configured_ssh_target() {
    let mut cmd = Command::cargo_bin("cordal").expect("cordal binary exists");

    cmd.args([
        "e2e",
        "cloud-sync",
        "--host-device",
        "macos",
        "--guest-device",
        "linux-vm",
        "--cloudflare-account",
        "00000000000000000000000000000000",
    ])
    .assert()
    .failure()
    .stderr(predicate::str::contains("--linux-vm-ssh is required"));
}

#[test]
fn user_facing_cloud_commands_require_explicit_auth_before_network() {
    let mut cmd = Command::cargo_bin("cordal").expect("cordal binary exists");

    cmd.env_remove("CORDAL_AUTH_TOKEN")
        .args([
            "devices",
            "list",
            "wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N",
            "--api-base-url",
            "http://127.0.0.1:9",
        ])
        .assert()
        .failure()
        .stderr(predicate::str::contains(
            "auth token required; pass --auth-token or set CORDAL_AUTH_TOKEN",
        ))
        .stderr(predicate::str::contains("failed to list devices").not());
}

#[test]
fn local_folder_is_not_a_valid_second_device() {
    let mut cmd = Command::cargo_bin("cordal").expect("cordal binary exists");

    cmd.args([
        "e2e",
        "cloud-sync",
        "--host-device",
        "macos",
        "--guest-device",
        "local-folder",
        "--cloudflare-account",
        "00000000000000000000000000000000",
        "--dry-run",
    ])
    .assert()
    .failure()
    .stderr(predicate::str::contains("linux-container").and(predicate::str::contains("linux-vm")));
}

#[test]
fn security_storage_status_reports_backend_without_key_material() {
    let mut cmd = Command::cargo_bin("cordal").expect("cordal binary exists");

    cmd.args(["security", "storage-status"])
        .assert()
        .success()
        .stdout(predicate::str::contains("secure storage backend:"))
        .stdout(predicate::str::contains("fallback: disabled"))
        .stdout(predicate::str::contains("workspace key").not())
        .stdout(predicate::str::contains("recovery phrase").not())
        .stdout(predicate::str::contains("raw key").not());
}

#[test]
fn security_recovery_setup_publishes_encrypted_envelope_and_prints_phrase_once() {
    let temp = tempdir().expect("tempdir");
    let root = Utf8PathBuf::from_path_buf(temp.path().join("workspace")).expect("utf8 path");
    let key_store_path = temp.path().join("cordal-fallback-keys.json");
    std::fs::create_dir_all(&root).expect("workspace dir");

    cordal_with_test_key_store(&key_store_path)
        .args([
            "init",
            root.as_str(),
            "--mode",
            "single-project",
            "--dependency-repair",
            "manual",
        ])
        .assert()
        .success();
    let config = std::fs::read_to_string(root.join(".cordal.toml")).expect("config");
    let workspace_id = ConfigFile::parse(&config)
        .and_then(|file| file.config())
        .expect("config parses")
        .workspace_id
        .expect("workspace id");

    let response = serde_json::json!({
        "recoveryEnvelope": {
            "workspaceId": workspace_id.as_str(),
            "recoveryEnvelope": {
                "version": "recovery_envelope_v1",
                "kdf": "argon2id_v1",
                "salt": vec![1_u8; 32],
                "nonce": vec![2_u8; 24],
                "ciphertext": vec![3_u8; 24]
            }
        }
    })
    .to_string();
    let server = OwnedResponseServer::new(200, response);

    cordal_with_test_key_store(&key_store_path)
        .args([
            "security",
            "recovery-setup",
            root.as_str(),
            "--api-base-url",
            server.url(),
            "--auth-token",
            "mock_user_recovery",
            "--confirm",
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("recovery envelope published"))
        .stdout(predicate::str::contains("recovery phrase: cordal1 "))
        .stdout(predicate::str::contains("DATABASE_URL").not())
        .stdout(predicate::str::contains(".env").not())
        .stdout(predicate::str::contains("raw key").not());

    let request = server.request();
    assert!(request.contains(&format!(
        "PUT /v1/workspaces/{}/recovery-envelope HTTP/1.1",
        workspace_id.as_str()
    )));
    assert!(request.contains("authorization: Bearer mock_user_recovery"));
    assert!(request.contains("\"recoveryEnvelope\""));
    assert!(request.contains("\"version\":\"recovery_envelope_v1\""));
    assert!(!request.contains("cordal1"));
    assert!(!request.contains("recovery phrase"));
    assert!(!request.contains("DATABASE_URL"));
    assert!(!request.contains(".env"));
    assert!(!request.contains("workspacePath"));
}

#[test]
fn security_recovery_publish_uploads_staged_init_envelope_without_reprinting_phrase() {
    let temp = tempdir().expect("tempdir");
    let root = Utf8PathBuf::from_path_buf(temp.path().join("workspace")).expect("utf8 path");
    let key_store_path = temp.path().join("cordal-fallback-keys.json");
    std::fs::create_dir_all(&root).expect("workspace dir");
    std::fs::write(root.join(".env"), "DATABASE_URL=postgres://secret").expect("env fixture");

    cordal_with_test_key_store(&key_store_path)
        .args([
            "init",
            root.as_str(),
            "--mode",
            "single-project",
            "--dependency-repair",
            "manual",
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("recovery phrase: cordal1 "));
    let config = std::fs::read_to_string(root.join(".cordal.toml")).expect("config");
    let workspace_id = ConfigFile::parse(&config)
        .and_then(|file| file.config())
        .expect("config parses")
        .workspace_id
        .expect("workspace id");

    let response = serde_json::json!({
        "recoveryEnvelope": {
            "workspaceId": workspace_id.as_str(),
            "recoveryEnvelope": {
                "version": "recovery_envelope_v1",
                "kdf": "argon2id_v1",
                "salt": vec![1_u8; 32],
                "nonce": vec![2_u8; 24],
                "ciphertext": vec![3_u8; 24]
            }
        }
    })
    .to_string();
    let server = OwnedResponseServer::new(200, response);

    cordal_with_test_key_store(&key_store_path)
        .args([
            "security",
            "recovery-publish",
            root.as_str(),
            "--api-base-url",
            server.url(),
            "--auth-token",
            "mock_user_recovery_publish",
            "--confirm",
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("recovery envelope published"))
        .stdout(predicate::str::contains(
            "source: staged init recovery envelope",
        ))
        .stdout(predicate::str::contains("recovery phrase").not())
        .stdout(predicate::str::contains("DATABASE_URL").not())
        .stdout(predicate::str::contains("postgres://secret").not())
        .stdout(predicate::str::contains("raw key").not());

    let request = server.request();
    assert!(request.contains(&format!(
        "PUT /v1/workspaces/{}/recovery-envelope HTTP/1.1",
        workspace_id.as_str()
    )));
    assert!(request.contains("authorization: Bearer mock_user_recovery_publish"));
    assert!(request.contains("\"recoveryEnvelope\""));
    assert!(request.contains("\"version\":\"recovery_envelope_v1\""));
    assert!(request.contains("\"kdf\":\"argon2id_v1\""));
    assert!(!request.contains("cordal1"));
    assert!(!request.contains("recovery phrase"));
    assert!(!request.contains("DATABASE_URL"));
    assert!(!request.contains("postgres://secret"));
    assert!(!request.contains(".env"));
    assert!(!request.contains(root.as_str()));
    assert!(!request.contains("raw key"));

    let status =
        std::fs::read_to_string(root.join(".cordal/state/recovery-status.json")).expect("status");
    assert!(status.contains("\"status\": \"published\""));
    assert!(status.contains("\"plaintextInspected\": false"));
}

#[test]
fn security_recovery_restore_fetches_envelope_and_stores_generation_one_content_key() {
    let temp = tempdir().expect("tempdir");
    let root = Utf8PathBuf::from_path_buf(temp.path().join("workspace")).expect("utf8 path");
    let state_dir = Utf8PathBuf::from_path_buf(temp.path().join("state")).expect("utf8 state");
    let key_store_path = temp.path().join("cordal-fallback-keys.json");
    std::fs::create_dir_all(&root).expect("workspace dir");
    std::fs::write(
        root.join(".cordal.toml"),
        "workspace_id = \"wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N\"\ndevice_id = \"dev_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N\"\nscope_id = \"scp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N\"\nmode = \"single_project\"\n\n[dependency_repair]\nauto_run = false\napproved = []\n",
    )
    .expect("config written");
    let workspace_id = WorkspaceId::parse("wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N").unwrap();
    let keys = WorkspaceKeys::generate();
    let phrase = RecoveryPhrase::generate();
    let envelope = RecoveryEnvelope::seal(&phrase, &workspace_id, keys.root_key())
        .expect("recovery envelope seals");
    let response = recovery_envelope_response_json(workspace_id.as_str(), &envelope);
    let server = OwnedResponseServer::new(200, response);

    cordal_with_test_key_store(&key_store_path)
        .args([
            "security",
            "recovery-restore",
            root.as_str(),
            "--state-dir",
            state_dir.as_str(),
            "--phrase",
            phrase.as_str(),
            "--api-base-url",
            server.url(),
            "--auth-token",
            "mock_user_recovery",
            "--confirm",
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("workspace key recovered"))
        .stdout(predicate::str::contains(
            "content key restored: generation 1",
        ))
        .stdout(predicate::str::contains("cordal1").not())
        .stdout(predicate::str::contains("DATABASE_URL").not())
        .stdout(predicate::str::contains("raw key").not());

    let request = server.request();
    assert!(
        request.contains(
            "GET /v1/workspaces/wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N/recovery-envelope HTTP/1.1"
        )
    );
    assert!(request.contains("authorization: Bearer mock_user_recovery"));
    assert!(!request.contains("cordal1"));

    let store = FallbackFileStore::open(
        key_store_path,
        FallbackAccess::UserConfirmed,
        FileFallbackKey::from([9_u8; 32]),
    )
    .expect("fallback opens");
    let expected_project_key = keys
        .derive_default_project_key()
        .expect("default project key derives");
    assert_eq!(
        store
            .get("workspace-root-key:wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N")
            .expect("root key stored"),
        keys.root_key().as_bytes_for_secure_storage()
    );
    assert_eq!(
        store
            .get("content-key:wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N:scp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N:generation:1")
            .expect("generation 1 content key stored"),
        expected_project_key.as_bytes_for_secure_storage()
    );
    let generation =
        std::fs::read_to_string(state_dir.join("key-generation.json")).expect("generation state");
    assert!(generation.contains("\"currentGeneration\": 1"));
}

#[test]
fn security_recovery_restore_can_register_fresh_device_without_leaking_phrase_or_private_keys() {
    let temp = tempdir().expect("tempdir");
    let root = Utf8PathBuf::from_path_buf(temp.path().join("workspace")).expect("utf8 path");
    let state_dir = Utf8PathBuf::from_path_buf(temp.path().join("state")).expect("utf8 state");
    let key_store_path = temp.path().join("cordal-fallback-keys.json");
    std::fs::create_dir_all(&root).expect("workspace dir");
    std::fs::write(root.join(".env"), "DATABASE_URL=postgres://secret").expect("env fixture");
    std::fs::write(
        root.join(".cordal.toml"),
        "workspace_id = \"wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N\"\ndevice_id = \"dev_01K8Z7VP8Y8H3Y0DXR4Y7K4F6P\"\nscope_id = \"scp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N\"\nmode = \"single_project\"\n\n[dependency_repair]\nauto_run = false\napproved = []\n",
    )
    .expect("config written");
    let workspace_id = WorkspaceId::parse("wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N").unwrap();
    let keys = WorkspaceKeys::generate();
    let phrase = RecoveryPhrase::generate();
    let envelope = RecoveryEnvelope::seal(&phrase, &workspace_id, keys.root_key())
        .expect("recovery envelope seals");
    let server = RecoveryRestoreRegisterDeviceServer::new(
        workspace_id.as_str(),
        "dev_01K8Z7VP8Y8H3Y0DXR4Y7K4F6P",
        &envelope,
    );

    cordal_with_test_key_store(&key_store_path)
        .args([
            "security",
            "recovery-restore",
            root.as_str(),
            "--state-dir",
            state_dir.as_str(),
            "--phrase",
            phrase.as_str(),
            "--api-base-url",
            server.url(),
            "--auth-token",
            "mock_user_recovery_join",
            "--register-device",
            "--device-type",
            "personal",
            "--confirm",
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("workspace key recovered"))
        .stdout(predicate::str::contains(
            "content key restored: generation 1",
        ))
        .stdout(predicate::str::contains(
            "device registered: dev_01K8Z7VP8Y8H3Y0DXR4Y7K4F6P",
        ))
        .stdout(predicate::str::contains("cordal1").not())
        .stdout(predicate::str::contains("DATABASE_URL").not())
        .stdout(predicate::str::contains("postgres://secret").not())
        .stdout(predicate::str::contains("private").not())
        .stdout(predicate::str::contains("raw key").not());

    let requests = server.requests();
    assert_eq!(requests.len(), 2);
    assert!(
        requests[0].contains(
            "GET /v1/workspaces/wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N/recovery-envelope HTTP/1.1"
        )
    );
    assert!(
        requests[1].contains("POST /v1/workspaces/wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N/devices HTTP/1.1")
    );
    assert!(requests[1].contains("\"deviceId\":\"dev_01K8Z7VP8Y8H3Y0DXR4Y7K4F6P\""));
    assert!(requests[1].contains("\"deviceType\":\"personal\""));
    assert!(requests[1].contains("\"publicSigningKey\""));
    assert!(requests[1].contains("\"publicWrappingKey\""));
    for request in &requests {
        assert!(request.contains("authorization: Bearer mock_user_recovery_join"));
        assert!(!request.contains("cordal1"));
        assert!(!request.contains("recovery phrase"));
        assert!(!request.contains("DATABASE_URL"));
        assert!(!request.contains("postgres://secret"));
        assert!(!request.contains(".env"));
        assert!(!request.contains(root.as_str()));
        assert!(!request.contains("private"));
        assert!(!request.contains("raw key"));
    }

    let store = FallbackFileStore::open(
        key_store_path,
        FallbackAccess::UserConfirmed,
        FileFallbackKey::from([9_u8; 32]),
    )
    .expect("fallback opens");
    assert!(
        store
            .get("device-keypair:dev_01K8Z7VP8Y8H3Y0DXR4Y7K4F6P")
            .expect("fresh device keypair stored")
            .len()
            > 64
    );
}

#[test]
fn security_recovery_restore_with_wrong_phrase_fails_without_leaking_material() {
    let temp = tempdir().expect("tempdir");
    let root = Utf8PathBuf::from_path_buf(temp.path().join("workspace")).expect("utf8 path");
    let state_dir = Utf8PathBuf::from_path_buf(temp.path().join("state")).expect("utf8 state");
    let key_store_path = temp.path().join("cordal-fallback-keys.json");
    std::fs::create_dir_all(&root).expect("workspace dir");
    std::fs::write(
        root.join(".cordal.toml"),
        "workspace_id = \"wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N\"\ndevice_id = \"dev_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N\"\nscope_id = \"scp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N\"\nmode = \"single_project\"\n\n[dependency_repair]\nauto_run = false\napproved = []\n",
    )
    .expect("config written");
    let workspace_id = WorkspaceId::parse("wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N").unwrap();
    let keys = WorkspaceKeys::generate();
    let phrase = RecoveryPhrase::generate();
    let wrong_phrase = RecoveryPhrase::generate();
    let envelope = RecoveryEnvelope::seal(&phrase, &workspace_id, keys.root_key())
        .expect("recovery envelope seals");
    let response = recovery_envelope_response_json(workspace_id.as_str(), &envelope);
    let server = OwnedResponseServer::new(200, response);

    cordal_with_test_key_store(&key_store_path)
        .args([
            "security",
            "recovery-restore",
            root.as_str(),
            "--state-dir",
            state_dir.as_str(),
            "--phrase",
            wrong_phrase.as_str(),
            "--api-base-url",
            server.url(),
            "--auth-token",
            "mock_user_recovery",
            "--confirm",
        ])
        .assert()
        .failure()
        .stderr(predicate::str::contains("failed to recover workspace key"))
        .stderr(predicate::str::contains("cordal1").not())
        .stderr(predicate::str::contains("DATABASE_URL").not())
        .stderr(predicate::str::contains("raw key").not());
}

#[test]
fn security_reencrypt_history_requires_confirmation_and_writes_opaque_plan() {
    let temp = tempdir().expect("temp dir");
    let root = Utf8PathBuf::from_path_buf(temp.path().join("workspace")).expect("utf8 root");
    let state_dir = root.join(".cordal/state");
    let store = LocalObjectStore::new(state_dir.join("object-cache"));
    let workspace_id = WorkspaceId::parse("wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N").unwrap();
    let scope_id = ScopeId::parse("scp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N").unwrap();
    let key = PlaintextKey::from([8_u8; 32]);

    for (object_id, generation) in [
        ("obj_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N", 1_u64),
        ("obj_01K8Z7VP8Y8H3Y0DXR4Y7K4F6P", 3_u64),
    ] {
        let object_id = ObjectId::parse(object_id).unwrap();
        let context = AeadContext {
            workspace_id: workspace_id.clone(),
            scope_id: scope_id.clone(),
            key_generation: generation,
            object_type: ObjectType::Pack,
            object_id,
            manifest_generation: Some(generation),
        };
        let encrypted = seal_object(
            &key,
            &context,
            b".env\nDATABASE_URL=postgres://fixture-secret",
        )
        .expect("object seals");
        store.put(&encrypted).expect("object stored");
    }

    Command::cargo_bin("cordal")
        .expect("cordal binary exists")
        .args([
            "security",
            "reencrypt-history",
            root.as_str(),
            "--state-dir",
            state_dir.as_str(),
            "--latest-generation",
            "3",
        ])
        .assert()
        .failure()
        .stderr(predicate::str::contains("--confirm"))
        .stderr(predicate::str::contains("DATABASE_URL").not());

    Command::cargo_bin("cordal")
        .expect("cordal binary exists")
        .args([
            "security",
            "reencrypt-history",
            root.as_str(),
            "--state-dir",
            state_dir.as_str(),
            "--latest-generation",
            "3",
            "--dry-run",
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains(
            "historical re-encryption: dry-run",
        ))
        .stdout(predicate::str::contains("encrypted objects scanned: 2"))
        .stdout(predicate::str::contains("objects needing rewrite: 1"))
        .stdout(predicate::str::contains("no plaintext paths inspected"))
        .stdout(predicate::str::contains("DATABASE_URL").not());

    Command::cargo_bin("cordal")
        .expect("cordal binary exists")
        .args([
            "security",
            "reencrypt-history",
            root.as_str(),
            "--state-dir",
            state_dir.as_str(),
            "--latest-generation",
            "3",
            "--confirm",
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains(
            "historical re-encryption plan created",
        ))
        .stdout(predicate::str::contains("pending_rewrite"))
        .stdout(predicate::str::contains("DATABASE_URL").not());

    let plan =
        std::fs::read_to_string(state_dir.join("reencrypt-history-plan.json")).expect("plan file");
    assert!(plan.contains("\"latestGeneration\": 3"));
    assert!(plan.contains("\"objectsNeedingRewrite\": 1"));
    assert!(plan.contains("\"status\": \"pending_rewrite\""));
    assert!(!plan.contains(".env"));
    assert!(!plan.contains("DATABASE_URL"));
    assert!(!plan.contains("fixture-secret"));
}

#[test]
fn security_reencrypt_history_execute_uses_real_stored_content_keys() {
    let temp = tempdir().expect("tempdir");
    let root = Utf8PathBuf::from_path_buf(temp.path().join("workspace")).expect("utf8 path");
    let key_store_path = temp.path().join("cordal-fallback-keys.json");
    std::fs::create_dir_all(&root).expect("workspace dir");
    std::fs::write(root.join(".env"), "DATABASE_URL=postgres://secret").expect("env fixture");

    cordal_with_test_key_store(&key_store_path)
        .args([
            "init",
            root.as_str(),
            "--mode",
            "single-project",
            "--dependency-repair",
            "manual",
        ])
        .assert()
        .success();

    let config = std::fs::read_to_string(root.join(".cordal.toml")).expect("config");
    let parsed_config = ConfigFile::parse(&config)
        .and_then(|file| file.config())
        .expect("config parses");
    let workspace_id = parsed_config.workspace_id.expect("workspace id");
    let scope_id = parsed_config.scope_id.expect("scope id");

    cordal_with_test_key_store(&key_store_path)
        .args([
            "security",
            "rotate-content-key",
            root.as_str(),
            "--next-generation",
            "2",
            "--confirm",
        ])
        .assert()
        .success();

    let key_store = FallbackFileStore::open(
        &key_store_path,
        FallbackAccess::UserConfirmed,
        FileFallbackKey::from([9_u8; 32]),
    )
    .expect("fallback key store opens");
    let generation_1_key_id = format!(
        "content-key:{}:{}:generation:1",
        workspace_id.as_str(),
        scope_id.as_str()
    );
    let generation_2_key_id = format!(
        "content-key:{}:{}:generation:2",
        workspace_id.as_str(),
        scope_id.as_str()
    );
    let mut generation_1_key = [0_u8; 32];
    generation_1_key.copy_from_slice(
        &key_store
            .get(&generation_1_key_id)
            .expect("generation 1 key stored"),
    );
    let mut generation_2_key = [0_u8; 32];
    generation_2_key.copy_from_slice(
        &key_store
            .get(&generation_2_key_id)
            .expect("generation 2 key stored"),
    );
    let old_key = PlaintextKey::from(generation_1_key);
    let latest_key = PlaintextKey::from(generation_2_key);

    let state_dir = root.join(".cordal/state");
    let store = LocalObjectStore::new(state_dir.join("object-cache"));
    let object_id = ObjectId::parse("obj_01K8Z7VP8Y8H3Y0DXR4Y7K4F6Q").unwrap();
    let old_context = AeadContext {
        workspace_id: workspace_id.clone(),
        scope_id: scope_id.clone(),
        key_generation: 1,
        object_type: ObjectType::Pack,
        object_id: object_id.clone(),
        manifest_generation: Some(1),
    };
    let latest_context = AeadContext {
        key_generation: 2,
        ..old_context.clone()
    };
    let plaintext = b".env\nDATABASE_URL=postgres://execute-secret";
    let encrypted = seal_object(&old_key, &old_context, plaintext).expect("object seals");
    let original_ciphertext = encrypted.ciphertext.clone();
    store.put(&encrypted).expect("old generation object stored");

    cordal_with_test_key_store(&key_store_path)
        .args([
            "security",
            "reencrypt-history",
            root.as_str(),
            "--state-dir",
            state_dir.as_str(),
            "--latest-generation",
            "2",
            "--confirm",
            "--execute",
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains(
            "historical re-encryption executed",
        ))
        .stdout(predicate::str::contains("objects rewritten: 1"))
        .stdout(predicate::str::contains("status: completed_rewrite"))
        .stdout(predicate::str::contains("DATABASE_URL").not())
        .stdout(predicate::str::contains("execute-secret").not());

    let rewritten = store.get(&object_id).expect("rewritten object loads");
    assert_eq!(rewritten.header.key_generation, 2);
    assert_ne!(rewritten.ciphertext, original_ciphertext);
    assert!(open_object(&old_key, &old_context, &rewritten).is_err());
    assert_eq!(
        open_object(&latest_key, &latest_context, &rewritten).expect("latest key opens"),
        plaintext,
    );

    let plan =
        std::fs::read_to_string(state_dir.join("reencrypt-history-plan.json")).expect("plan file");
    assert!(plan.contains("\"status\": \"completed_rewrite\""));
    assert!(plan.contains("\"objectsRewritten\": 1"));
    assert!(!plan.contains(".env"));
    assert!(!plan.contains("DATABASE_URL"));
    assert!(!plan.contains("execute-secret"));
}

#[test]
fn devices_invite_help_exposes_join_invite_options() {
    Command::cargo_bin("cordal")
        .expect("cordal binary exists")
        .args(["devices", "invite", "--help"])
        .assert()
        .success()
        .stdout(predicate::str::contains("--ttl-seconds"))
        .stdout(predicate::str::contains("--created-by-device"))
        .stdout(predicate::str::contains("--api-base-url"));
}

#[test]
fn devices_invite_posts_to_api_and_prints_token_without_hashes() {
    let server = TestServer::responding_with(
        201,
        r#"{"invite":{"inviteId":"inv_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N","workspaceId":"wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N","createdByDeviceId":"dev_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N","deviceType":"temporary_agent_vm","expiresAt":"2026-06-19T20:10:00.000Z","usedAt":null,"token":"ddj_abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQ"}}"#,
    );

    Command::cargo_bin("cordal")
        .expect("cordal binary exists")
        .args([
            "devices",
            "invite",
            "wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N",
            "--created-by-device",
            "dev_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N",
            "--ttl-seconds",
            "600",
            "--api-base-url",
            server.url(),
            "--auth-token",
            "mock_user_test",
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("invite token: ddj_"))
        .stdout(predicate::str::contains("temporary_agent_vm"))
        .stdout(predicate::str::contains("tokenHash").not())
        .stdout(predicate::str::contains("DATABASE_URL").not());

    let request = server.request();
    assert!(
        request.contains("POST /v1/workspaces/wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N/invites HTTP/1.1")
    );
    assert!(request.contains("authorization: Bearer mock_user_test"));
    assert!(request.contains("\"ttlSeconds\":600"));
}

#[test]
fn devices_list_prints_trust_state_without_key_material() {
    let server = TestServer::responding_with(
        200,
        r#"{"devices":[{"deviceId":"dev_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N","deviceType":"personal","publicSigningKey":"test-signing-key-material-000000000000","publicWrappingKey":"test-wrapping-key-material-000000000000","status":"active","expiresAt":null},{"deviceId":"dev_01K8Z7VP8Y8H3Y0DXR4Y7K4F6P","deviceType":"temporary_agent_vm","publicSigningKey":"join-signing-key-material-000000000000","publicWrappingKey":"join-wrapping-key-material-000000000000","status":"revoked","expiresAt":"2026-06-20T20:00:00.000Z"}]}"#,
    );

    Command::cargo_bin("cordal")
        .expect("cordal binary exists")
        .args([
            "devices",
            "list",
            "wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N",
            "--api-base-url",
            server.url(),
            "--auth-token",
            "mock_user_test",
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains(
            "dev_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N personal active",
        ))
        .stdout(predicate::str::contains(
            "dev_01K8Z7VP8Y8H3Y0DXR4Y7K4F6P temporary_agent_vm revoked",
        ))
        .stdout(predicate::str::contains("test-signing-key-material").not())
        .stdout(predicate::str::contains("join-wrapping-key-material").not());

    let request = server.request();
    assert!(request.contains("GET /v1/workspaces/wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N/devices HTTP/1.1"));
    assert!(request.contains("authorization: Bearer mock_user_test"));
}

#[test]
fn devices_revoke_posts_revoke_and_explains_future_rotation() {
    let server = TestServer::responding_with(
        200,
        r#"{"device":{"deviceId":"dev_01K8Z7VP8Y8H3Y0DXR4Y7K4F6P","deviceType":"temporary_agent_vm","publicSigningKey":"join-signing-key-material-000000000000","publicWrappingKey":"join-wrapping-key-material-000000000000","status":"revoked","expiresAt":"2026-06-20T20:00:00.000Z"}}"#,
    );

    Command::cargo_bin("cordal")
        .expect("cordal binary exists")
        .args([
            "devices",
            "revoke",
            "wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N",
            "dev_01K8Z7VP8Y8H3Y0DXR4Y7K4F6P",
            "--api-base-url",
            server.url(),
            "--auth-token",
            "mock_user_test",
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains(
            "revoked: dev_01K8Z7VP8Y8H3Y0DXR4Y7K4F6P",
        ))
        .stdout(predicate::str::contains("future key rotation required"))
        .stdout(predicate::str::contains("already downloaded plaintext").not());

    let request = server.request();
    assert!(
        request.contains(
            "POST /v1/workspaces/wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N/devices/dev_01K8Z7VP8Y8H3Y0DXR4Y7K4F6P/revoke HTTP/1.1"
        )
    );
    assert!(request.contains("authorization: Bearer mock_user_test"));
}

#[test]
fn devices_revoke_can_rotate_local_key_and_publish_remaining_device_envelopes() {
    let temp = tempdir().expect("tempdir");
    let root = Utf8PathBuf::from_path_buf(temp.path().join("workspace")).expect("utf8 path");
    let state_dir = Utf8PathBuf::from_path_buf(temp.path().join("state")).expect("utf8 state");
    let key_store_path = temp.path().join("cordal-fallback-keys.json");
    std::fs::create_dir_all(&root).expect("workspace dir");
    std::fs::write(root.join(".env"), "DATABASE_URL=postgres://secret").expect("env fixture");
    std::fs::write(
        root.join(".cordal.toml"),
        "workspace_id = \"wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N\"\ndevice_id = \"dev_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N\"\nscope_id = \"scp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N\"\nmode = \"single_project\"\n\n[dependency_repair]\nauto_run = false\napproved = []\n",
    )
    .expect("config written");
    let local_keypair =
        DeviceKeypair::generate(DeviceId::parse("dev_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N").unwrap());
    let remaining_keypair =
        DeviceKeypair::generate(DeviceId::parse("dev_01K8Z7VP8Y8H3Y0DXR4Y7K4F6Q").unwrap());
    let server = RevokeRotateServer::new(local_keypair.clone(), remaining_keypair.clone());

    cordal_with_test_key_store(&key_store_path)
        .args([
            "devices",
            "revoke",
            "wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N",
            "dev_01K8Z7VP8Y8H3Y0DXR4Y7K4F6P",
            "--api-base-url",
            server.url(),
            "--auth-token",
            "mock_user_revoke_rotate",
            "--rotate-local",
            root.as_str(),
            "--state-dir",
            state_dir.as_str(),
            "--confirm-rotation",
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains(
            "revoked: dev_01K8Z7VP8Y8H3Y0DXR4Y7K4F6P",
        ))
        .stdout(predicate::str::contains("content key rotated"))
        .stdout(predicate::str::contains("current key generation: 2"))
        .stdout(predicate::str::contains("key envelopes published: 2"))
        .stdout(predicate::str::contains("DATABASE_URL").not())
        .stdout(predicate::str::contains("postgres://secret").not())
        .stdout(predicate::str::contains(root.as_str()).not())
        .stdout(predicate::str::contains("raw key").not());

    let requests = server.requests();
    assert_eq!(requests.len(), 4);
    assert!(
        requests[0].contains(
            "POST /v1/workspaces/wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N/devices/dev_01K8Z7VP8Y8H3Y0DXR4Y7K4F6P/revoke HTTP/1.1"
        )
    );
    assert!(
        requests[1].contains("GET /v1/workspaces/wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N/devices HTTP/1.1")
    );
    let envelope_requests = &requests[2..];
    assert!(envelope_requests.iter().any(|request| {
        request.contains("\"recipientDeviceId\":\"dev_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N\"")
    }));
    assert!(envelope_requests.iter().any(|request| {
        request.contains("\"recipientDeviceId\":\"dev_01K8Z7VP8Y8H3Y0DXR4Y7K4F6Q\"")
    }));
    assert!(!envelope_requests.iter().any(|request| {
        request.contains("\"recipientDeviceId\":\"dev_01K8Z7VP8Y8H3Y0DXR4Y7K4F6P\"")
    }));
    for request in &requests {
        assert!(request.contains("authorization: Bearer mock_user_revoke_rotate"));
        assert!(!request.contains("DATABASE_URL"));
        assert!(!request.contains("postgres://secret"));
        assert!(!request.contains(".env"));
        assert!(!request.contains(root.as_str()));
        assert!(!request.contains("raw key"));
    }

    let store = FallbackFileStore::open(
        key_store_path,
        FallbackAccess::UserConfirmed,
        FileFallbackKey::from([9_u8; 32]),
    )
    .expect("fallback opens");
    let stored_generation_two = store
        .get(
            "content-key:wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N:scp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N:generation:2",
        )
        .expect("generation 2 content key stored");
    assert_eq!(stored_generation_two.len(), 32);

    let local_envelope = unwrap_posted_key_envelope(&requests[2], &local_keypair)
        .or_else(|_| unwrap_posted_key_envelope(&requests[3], &local_keypair))
        .expect("local device unwraps one posted envelope");
    let remaining_envelope = unwrap_posted_key_envelope(&requests[2], &remaining_keypair)
        .or_else(|_| unwrap_posted_key_envelope(&requests[3], &remaining_keypair))
        .expect("remaining device unwraps one posted envelope");
    assert_eq!(
        local_envelope.expose_for_test(),
        stored_generation_two.as_slice()
    );
    assert_eq!(
        remaining_envelope.expose_for_test(),
        stored_generation_two.as_slice()
    );

    let generation =
        std::fs::read_to_string(state_dir.join("key-generation.json")).expect("generation state");
    assert!(generation.contains("\"currentGeneration\": 2"));
    assert!(generation.contains("\"plaintextInspected\": false"));
}

#[test]
fn service_templates_exist_for_macos_linux_and_windows_without_key_material() {
    let root = Utf8PathBuf::from_path_buf(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../..")
            .canonicalize()
            .expect("workspace root"),
    )
    .expect("utf8 root");
    let macos = std::fs::read_to_string(root.join("install/macos/cordal.plist"))
        .expect("macos launchd plist");
    let linux = std::fs::read_to_string(root.join("install/linux/cordal.service"))
        .expect("linux systemd unit");
    let windows = std::fs::read_to_string(root.join("install/windows/cordal-service.xml"))
        .expect("windows service xml");
    let combined = format!("{macos}\n{linux}\n{windows}");

    assert!(macos.contains("com.cordal.daemon"));
    assert!(macos.contains("RunAtLoad"));
    assert!(macos.contains("__CORDAL_BIN_SHELL__"));
    assert!(macos.contains("__CORDAL_SERVICE_ENV_FILE_SHELL__"));
    assert!(macos.contains(" watch "));
    assert!(linux.contains("[Service]"));
    assert!(linux.contains("ExecStart=__CORDAL_BIN__ watch"));
    assert!(windows.contains("__CORDAL_BIN__"));
    assert!(windows.contains("<arguments>service-run"));
    assert!(windows.contains("--service-name"));
    assert!(windows.contains("--env-file"));
    assert!(
        !windows.contains(r"%ProgramFiles%\Cordal\cordal.exe"),
        "Windows service template must use the actual installed cordal binary"
    );
    assert!(
        !windows.contains("<arguments>watch"),
        "Windows SCM services must enter the native service runner instead of invoking watch directly"
    );
    assert!(combined.contains("--workspace"));
    assert!(combined.contains("--state-dir"));
    assert!(combined.contains("--api-base-url"));
    assert!(combined.contains("CORDAL_WORKSPACE"));
    assert!(combined.contains("CORDAL_STATE_DIR"));
    assert!(combined.contains("CORDAL_API_BASE_URL"));
    assert!(
        !combined.contains("CORDAL_AUTH_TOKEN"),
        "service templates should reference the env file without embedding bearer-token variables"
    );
    assert!(
        !combined.contains("--auth-token"),
        "service templates must not put bearer tokens in process arguments"
    );
    assert!(!linux.contains("ExecStart=/usr/local/bin/cordal-daemon run\n"));
    assert!(!windows.contains("<arguments>run</arguments>"));
    assert!(!combined.contains("mock_user_e2e"));
    assert!(!combined.contains(&format!("workspace_{}", "key")));
    assert!(!combined.contains(&format!("recovery_{}", "phrase")));
    assert!(!combined.contains("R2_SECRET_ACCESS_KEY"));
}

#[test]
fn url_handler_templates_register_cordal_scheme_without_key_material() {
    let root = Utf8PathBuf::from_path_buf(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../..")
            .canonicalize()
            .expect("workspace root"),
    )
    .expect("utf8 root");
    let macos = std::fs::read_to_string(root.join("install/macos/cordal-url-handler.plist"))
        .expect("macos url handler plist");
    let linux = std::fs::read_to_string(root.join("install/linux/cordal-url-handler.desktop"))
        .expect("linux url handler desktop entry");
    let windows = std::fs::read_to_string(root.join("install/windows/cordal-url-handler.reg"))
        .expect("windows url handler registry template");
    let combined = format!("{macos}\n{linux}\n{windows}");

    assert!(macos.contains("CFBundleURLSchemes"));
    assert!(macos.contains("<string>cordal</string>"));
    assert!(linux.contains("MimeType=x-scheme-handler/__CORDAL_SCHEME__;"));
    assert!(linux.contains("Exec=__CORDAL_URL_HANDLER__ %u"));
    assert!(windows.contains("[HKEY_CURRENT_USER\\Software\\Classes\\cordal]"));
    assert!(windows.contains("\"URL Protocol\"=\"\""));
    assert!(windows.contains("__CORDAL_URL_HANDLER__"));
    assert!(combined.contains("cordal-url-handler"));
    assert!(!combined.contains("auth_token"));
    assert!(!combined.contains("auth-token"));
    assert!(!combined.contains("envelopeCiphertext"));
    assert!(!combined.contains("raw key"));
    assert!(!combined.contains("R2_SECRET_ACCESS_KEY"));
}

#[test]
fn service_commands_support_dry_run_without_touching_host_services() {
    Command::cargo_bin("cordal")
        .expect("cordal binary exists")
        .args(["install-service", "--dry-run"])
        .assert()
        .success()
        .stdout(predicate::str::contains("service install: dry-run"))
        .stdout(predicate::str::contains("service runtime: cordal watch"))
        .stdout(predicate::str::contains("raw key").not());

    Command::cargo_bin("cordal")
        .expect("cordal binary exists")
        .args(["service-status", "--dry-run"])
        .assert()
        .success()
        .stdout(predicate::str::contains("service status: dry-run"))
        .stdout(predicate::str::contains("service runtime: cordal watch"))
        .stdout(predicate::str::contains("workspace key").not())
        .stdout(predicate::str::contains("raw key").not());

    Command::cargo_bin("cordal")
        .expect("cordal binary exists")
        .args(["uninstall-service", "--dry-run"])
        .assert()
        .success()
        .stdout(predicate::str::contains("service uninstall: dry-run"));
}

#[test]
fn service_commands_install_status_and_uninstall_with_redirected_service_root() {
    let temp = tempdir().expect("temp dir");
    let service_root = temp.path().join("service-root");
    let workspace = temp.path().join("workspace");
    let state_dir = temp.path().join("state");
    std::fs::create_dir_all(&workspace).expect("workspace dir");
    std::fs::create_dir_all(&state_dir).expect("state dir");

    Command::cargo_bin("cordal")
        .expect("cordal binary exists")
        .env("CORDAL_SERVICE_ROOT", &service_root)
        .env("CORDAL_SERVICE_MANAGER", "skip")
        .args([
            "install-service",
            "--workspace",
            workspace.to_str().expect("utf8 workspace"),
            "--state-dir",
            state_dir.to_str().expect("utf8 state"),
            "--api-base-url",
            "https://api.cordal.test",
            "--auth-token",
            "mock_user_service",
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("service install: installed"))
        .stdout(predicate::str::contains("service manager: skipped"));

    let service_file = expected_platform_service_file(&service_root);
    let rendered = std::fs::read_to_string(&service_file).expect("rendered service file");
    let cordal_exe = assert_cmd::cargo::cargo_bin("cordal");
    assert!(rendered.contains("cordal"));
    assert!(rendered.contains("watch"));
    assert!(!rendered.contains("cordal-daemon run"));
    assert!(rendered.contains(cordal_exe.to_str().expect("utf8 cordal exe")));
    assert!(!rendered.contains("/usr/local/bin/cordal"));
    assert!(!rendered.contains("__CORDAL_BIN__"));
    assert!(
        !rendered.contains("mock_user_service"),
        "rendered service command lines must not contain auth tokens"
    );
    assert!(
        !rendered.contains("--auth-token"),
        "rendered service command lines must not pass auth tokens as arguments"
    );
    assert!(!rendered.contains("__CORDAL_WORKSPACE__"));
    assert!(!rendered.contains("__CORDAL_STATE_DIR__"));
    assert!(!rendered.contains("__CORDAL_API_BASE_URL__"));
    assert!(!rendered.contains("__CORDAL_AUTH_TOKEN__"));
    assert!(!rendered.contains("__CORDAL_SERVICE_ENV_FILE_SYSTEMD__"));

    let env_file = expected_platform_service_env_file(&service_root);
    assert!(
        rendered.contains(&env_file.to_string_lossy().replace(' ', "\\x20"))
            || rendered.contains(&env_file.to_string_lossy().to_string()),
        "rendered service should point at the actual daemon env file"
    );
    let service_env = std::fs::read_to_string(&env_file).expect("service env file");
    assert!(service_env.contains(workspace.to_str().expect("utf8 workspace")));
    assert!(service_env.contains(state_dir.to_str().expect("utf8 state")));
    assert!(service_env.contains("https://api.cordal.test"));
    assert!(service_env.contains("mock_user_service"));

    Command::cargo_bin("cordal")
        .expect("cordal binary exists")
        .env("CORDAL_SERVICE_ROOT", &service_root)
        .env("CORDAL_SERVICE_MANAGER", "skip")
        .args(["service-status"])
        .assert()
        .success()
        .stdout(predicate::str::contains("service status: installed"))
        .stdout(predicate::str::contains("workspace key").not())
        .stdout(predicate::str::contains("raw key").not());

    Command::cargo_bin("cordal")
        .expect("cordal binary exists")
        .env("CORDAL_SERVICE_ROOT", &service_root)
        .env("CORDAL_SERVICE_MANAGER", "skip")
        .args(["uninstall-service"])
        .assert()
        .success()
        .stdout(predicate::str::contains("service uninstall: removed"))
        .stdout(predicate::str::contains("service manager: skipped"));

    assert!(
        !service_file.exists(),
        "uninstall removes rendered service file"
    );
}

#[test]
fn service_commands_persist_confirmed_secure_store_fallback_for_headless_services() {
    let temp = tempdir().expect("temp dir");
    let service_root = temp.path().join("service-root");
    let workspace = temp.path().join("workspace");
    let state_dir = temp.path().join("state");
    let fallback_path = temp.path().join("fallback.cordal-keys");
    std::fs::create_dir_all(&workspace).expect("workspace dir");
    std::fs::create_dir_all(&state_dir).expect("state dir");

    Command::cargo_bin("cordal")
        .expect("cordal binary exists")
        .env("CORDAL_SERVICE_ROOT", &service_root)
        .env("CORDAL_SERVICE_MANAGER", "skip")
        .env("CORDAL_SECURE_STORE_FALLBACK_PATH", &fallback_path)
        .env(
            "CORDAL_SECURE_STORE_FALLBACK_KEY_HEX",
            TEST_FALLBACK_KEY_HEX,
        )
        .env("CORDAL_SECURE_STORE_FALLBACK_CONFIRM", "1")
        .args([
            "install-service",
            "--workspace",
            workspace.to_str().expect("utf8 workspace"),
            "--state-dir",
            state_dir.to_str().expect("utf8 state"),
            "--api-base-url",
            "https://api.cordal.test",
            "--auth-token",
            "mock_user_headless_service",
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains(TEST_FALLBACK_KEY_HEX).not())
        .stdout(predicate::str::contains("service manager: skipped"));

    let rendered = std::fs::read_to_string(expected_platform_service_file(&service_root))
        .expect("rendered service file");
    assert!(!rendered.contains(TEST_FALLBACK_KEY_HEX));
    assert!(!rendered.contains("CORDAL_SECURE_STORE_FALLBACK_KEY_HEX"));

    let service_env = std::fs::read_to_string(expected_platform_service_env_file(&service_root))
        .expect("service env file");
    assert!(service_env.contains("CORDAL_SECURE_STORE_FALLBACK_PATH="));
    assert!(service_env.contains(fallback_path.to_str().expect("utf8 fallback path")));
    assert!(service_env.contains("CORDAL_SECURE_STORE_FALLBACK_KEY_HEX="));
    assert!(service_env.contains(TEST_FALLBACK_KEY_HEX));
    assert!(service_env.contains("CORDAL_SECURE_STORE_FALLBACK_CONFIRM='1'"));
}

#[test]
fn service_commands_reject_partial_secure_store_fallback_for_services() {
    let temp = tempdir().expect("temp dir");
    let service_root = temp.path().join("service-root");
    let workspace = temp.path().join("workspace");
    let state_dir = temp.path().join("state");
    let fallback_path = temp.path().join("fallback.cordal-keys");
    std::fs::create_dir_all(&workspace).expect("workspace dir");
    std::fs::create_dir_all(&state_dir).expect("state dir");

    Command::cargo_bin("cordal")
        .expect("cordal binary exists")
        .env("CORDAL_SERVICE_ROOT", &service_root)
        .env("CORDAL_SERVICE_MANAGER", "skip")
        .env("CORDAL_SECURE_STORE_FALLBACK_PATH", &fallback_path)
        .args([
            "install-service",
            "--workspace",
            workspace.to_str().expect("utf8 workspace"),
            "--state-dir",
            state_dir.to_str().expect("utf8 state"),
            "--auth-token",
            "mock_user_service",
        ])
        .assert()
        .failure()
        .stderr(predicate::str::contains(
            "CORDAL_SECURE_STORE_FALLBACK_KEY_HEX is required",
        ));
}

#[test]
fn service_commands_support_isolated_service_label_for_platform_smokes() {
    let temp = tempdir().expect("temp dir");
    let service_root = temp.path().join("service-root");
    let workspace = temp.path().join("workspace");
    let state_dir = temp.path().join("state");
    let service_label = "com.cordal.daemon.test-smoke";
    std::fs::create_dir_all(&workspace).expect("workspace dir");
    std::fs::create_dir_all(&state_dir).expect("state dir");

    Command::cargo_bin("cordal")
        .expect("cordal binary exists")
        .env("CORDAL_SERVICE_ROOT", &service_root)
        .env("CORDAL_SERVICE_MANAGER", "skip")
        .env("CORDAL_SERVICE_LABEL", service_label)
        .args([
            "install-service",
            "--workspace",
            workspace.to_str().expect("utf8 workspace"),
            "--state-dir",
            state_dir.to_str().expect("utf8 state"),
            "--api-base-url",
            "https://api.cordal.test",
            "--auth-token",
            "mock_user_service",
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains(format!(
            "service id: {service_label}"
        )));

    let service_file = expected_platform_service_file_with_label(&service_root, service_label);
    let rendered = std::fs::read_to_string(&service_file).expect("rendered service file");
    if cfg!(target_os = "macos") {
        assert!(rendered.contains(service_label));
        assert!(!expected_platform_service_file(&service_root).exists());
    } else {
        assert_eq!(service_file, expected_platform_service_file(&service_root));
    }

    Command::cargo_bin("cordal")
        .expect("cordal binary exists")
        .env("CORDAL_SERVICE_ROOT", &service_root)
        .env("CORDAL_SERVICE_MANAGER", "skip")
        .env("CORDAL_SERVICE_LABEL", service_label)
        .args(["service-status"])
        .assert()
        .success()
        .stdout(predicate::str::contains("service status: installed"))
        .stdout(predicate::str::contains(format!(
            "service id: {service_label}"
        )));

    Command::cargo_bin("cordal")
        .expect("cordal binary exists")
        .env("CORDAL_SERVICE_ROOT", &service_root)
        .env("CORDAL_SERVICE_MANAGER", "skip")
        .env("CORDAL_SERVICE_LABEL", service_label)
        .args(["uninstall-service"])
        .assert()
        .success()
        .stdout(predicate::str::contains("service uninstall: removed"))
        .stdout(predicate::str::contains(format!(
            "service id: {service_label}"
        )));

    assert!(!service_file.exists());
}

#[test]
fn service_commands_reject_unsafe_service_label_override() {
    let temp = tempdir().expect("temp dir");
    let service_root = temp.path().join("service-root");
    let workspace = temp.path().join("workspace");
    let state_dir = temp.path().join("state");
    std::fs::create_dir_all(&workspace).expect("workspace dir");
    std::fs::create_dir_all(&state_dir).expect("state dir");

    Command::cargo_bin("cordal")
        .expect("cordal binary exists")
        .env("CORDAL_SERVICE_ROOT", &service_root)
        .env("CORDAL_SERVICE_MANAGER", "skip")
        .env("CORDAL_SERVICE_LABEL", "../com.cordal.bad")
        .args([
            "install-service",
            "--workspace",
            workspace.to_str().expect("utf8 workspace"),
            "--state-dir",
            state_dir.to_str().expect("utf8 state"),
            "--auth-token",
            "mock_user_service",
        ])
        .assert()
        .failure()
        .stderr(predicate::str::contains(
            "CORDAL_SERVICE_LABEL contains unsupported characters",
        ));
}

#[test]
fn service_commands_record_platform_activation_commands_without_running_manager() {
    let temp = tempdir().expect("temp dir");
    let service_root = temp.path().join("service-root");
    let workspace = temp.path().join("workspace");
    let state_dir = temp.path().join("state");
    let command_log = temp.path().join("service-commands.log");
    std::fs::create_dir_all(&workspace).expect("workspace dir");
    std::fs::create_dir_all(&state_dir).expect("state dir");

    Command::cargo_bin("cordal")
        .expect("cordal binary exists")
        .env("CORDAL_SERVICE_ROOT", &service_root)
        .env("CORDAL_SERVICE_MANAGER", "record")
        .env("CORDAL_SERVICE_COMMAND_LOG", &command_log)
        .args([
            "install-service",
            "--workspace",
            workspace.to_str().expect("utf8 workspace"),
            "--state-dir",
            state_dir.to_str().expect("utf8 state"),
            "--api-base-url",
            "https://api.cordal.test",
            "--auth-token",
            "mock_user_record_service",
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("service manager: recorded"))
        .stdout(predicate::str::contains("mock_user_record_service").not());

    Command::cargo_bin("cordal")
        .expect("cordal binary exists")
        .env("CORDAL_SERVICE_ROOT", &service_root)
        .env("CORDAL_SERVICE_MANAGER", "record")
        .env("CORDAL_SERVICE_COMMAND_LOG", &command_log)
        .args(["uninstall-service"])
        .assert()
        .success()
        .stdout(predicate::str::contains("service manager: recorded"))
        .stdout(predicate::str::contains("mock_user_record_service").not());

    let commands = std::fs::read_to_string(&command_log).expect("recorded commands");
    assert!(commands.contains("daemon-reload") || commands.contains("launchctl bootstrap"));
    if cfg!(target_os = "linux") {
        let service_file = expected_platform_service_file(&service_root);
        assert!(
            commands.contains(service_file.to_str().expect("utf8 service file")),
            "Linux systemd activation should enable the rendered service file when a service root is redirected"
        );
    }
    assert!(!commands.contains("mock_user_record_service"));
}

#[cfg(target_os = "macos")]
#[test]
#[ignore = "activates an isolated launchd user agent on the host"]
fn macos_service_manager_activation_smoke_uses_isolated_label() {
    let temp = tempdir().expect("temp dir");
    let service_root = temp.path().join("service-root");
    let workspace = Utf8PathBuf::from_path_buf(temp.path().join("workspace")).expect("utf8 path");
    let state_dir = Utf8PathBuf::from_path_buf(temp.path().join("state")).expect("utf8 state");
    let key_store_path = temp.path().join("cordal-fallback-keys.json");
    let service_label = format!("com.cordal.daemon.test-smoke.{}", std::process::id());
    std::fs::create_dir_all(&workspace).expect("workspace dir");
    std::fs::create_dir_all(&state_dir).expect("state dir");
    std::fs::write(
        workspace.join(".env"),
        "DATABASE_URL=postgres://service-smoke",
    )
    .expect("env fixture");

    cordal_with_test_key_store(&key_store_path)
        .args([
            "init",
            workspace.as_str(),
            "--mode",
            "single-project",
            "--dependency-repair",
            "manual",
        ])
        .assert()
        .success();

    let install = Command::cargo_bin("cordal")
        .expect("cordal binary exists")
        .env("CORDAL_SERVICE_ROOT", &service_root)
        .env("CORDAL_SERVICE_LABEL", &service_label)
        .args([
            "install-service",
            "--workspace",
            workspace.as_str(),
            "--state-dir",
            state_dir.as_str(),
            "--api-base-url",
            "https://api.cordal.dev",
            "--auth-token",
            "mock_user_service_smoke",
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("service manager: activated"))
        .stdout(predicate::str::contains(format!(
            "service id: {service_label}"
        )));

    let uid = String::from_utf8(
        StdCommand::new("id")
            .arg("-u")
            .output()
            .expect("id -u runs")
            .stdout,
    )
    .expect("uid utf8");
    let launch_target = format!("gui/{}/{}", uid.trim(), service_label);
    let launchctl_print = StdCommand::new("launchctl")
        .args(["print", &launch_target])
        .output()
        .expect("launchctl print runs");
    assert!(
        launchctl_print.status.success(),
        "launchctl print failed after install: stdout={} stderr={}",
        String::from_utf8_lossy(&launchctl_print.stdout),
        String::from_utf8_lossy(&launchctl_print.stderr)
    );

    Command::cargo_bin("cordal")
        .expect("cordal binary exists")
        .env("CORDAL_SERVICE_ROOT", &service_root)
        .env("CORDAL_SERVICE_LABEL", &service_label)
        .args(["uninstall-service"])
        .assert()
        .success()
        .stdout(predicate::str::contains("service manager: deactivated"))
        .stdout(predicate::str::contains("service uninstall: removed"));

    assert!(!expected_platform_service_file_with_label(&service_root, &service_label).exists());
    drop(install);
}

fn expected_platform_service_file(root: &std::path::Path) -> std::path::PathBuf {
    expected_platform_service_file_with_label(root, "com.cordal.daemon")
}

fn expected_platform_service_file_with_label(
    root: &std::path::Path,
    service_label: &str,
) -> std::path::PathBuf {
    if cfg!(target_os = "macos") {
        root.join(format!("Library/LaunchAgents/{service_label}.plist"))
    } else if cfg!(target_os = "windows") {
        root.join("Cordal/cordal-service.xml")
    } else {
        root.join(".config/systemd/user/cordal-daemon.service")
    }
}

fn expected_platform_service_env_file(root: &std::path::Path) -> std::path::PathBuf {
    root.join(".config/cordal/daemon.env")
}

#[test]
fn join_posts_invite_token_without_bearer_auth() {
    let server = TestServer::responding_with(
        201,
        r#"{"workspaceId":"wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N","device":{"deviceId":"dev_01K8Z7VP8Y8H3Y0DXR4Y7K4F6P","deviceType":"temporary_agent_vm","publicSigningKey":"join-signing-key-material-000000000000","publicWrappingKey":"join-wrapping-key-material-000000000000","status":"active","expiresAt":"2026-06-20T20:00:00.000Z"}}"#,
    );

    Command::cargo_bin("cordal")
        .expect("cordal binary exists")
        .args([
            "join",
            "--invite-token",
            "ddj_abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQ",
            "--device-id",
            "dev_01K8Z7VP8Y8H3Y0DXR4Y7K4F6P",
            "--public-signing-key",
            "join-signing-key-material-000000000000",
            "--public-wrapping-key",
            "join-wrapping-key-material-000000000000",
            "--api-base-url",
            server.url(),
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains(
            "workspace: wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N",
        ))
        .stdout(predicate::str::contains("device type: temporary_agent_vm"))
        .stdout(predicate::str::contains("verification code: DJFE"))
        .stdout(predicate::str::contains("invite token").not());

    let request = server.request();
    assert!(request.contains("POST /v1/join HTTP/1.1"));
    assert!(!request.contains("authorization: Bearer"));
    assert!(request.contains("\"inviteToken\":\"ddj_"));
}

#[test]
fn join_generates_device_keys_fetches_key_envelope_and_stores_content_key() {
    let temp = tempdir().expect("tempdir");
    let root = Utf8PathBuf::from_path_buf(temp.path().join("workspace")).expect("utf8 path");
    let state_dir = Utf8PathBuf::from_path_buf(temp.path().join("state")).expect("utf8 state");
    let key_store_path = temp.path().join("cordal-fallback-keys.json");
    std::fs::create_dir_all(&root).expect("workspace dir");
    let server = JoinEnvelopeServer::new();

    cordal_with_test_key_store(&key_store_path)
        .args([
            "join",
            "--invite-token",
            "ddj_abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQ",
            "--device-id",
            "dev_01K8Z7VP8Y8H3Y0DXR4Y7K4F6P",
            "--device-type",
            "temporary-agent-vm",
            "--folder",
            root.as_str(),
            "--state-dir",
            state_dir.as_str(),
            "--scope-id",
            "scp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N",
            "--auth-token",
            "mock_user_join_envelope",
            "--api-base-url",
            server.url(),
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains(
            "workspace: wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N",
        ))
        .stdout(predicate::str::contains(
            "content key adopted: generation 2",
        ))
        .stdout(predicate::str::contains("invite token").not())
        .stdout(predicate::str::contains("DATABASE_URL").not())
        .stdout(predicate::str::contains("raw key").not());

    let requests = server.requests();
    assert_eq!(requests.len(), 2);
    assert!(requests[0].contains("POST /v1/join HTTP/1.1"));
    assert!(!requests[0].contains("authorization: Bearer"));
    assert!(requests[0].contains("\"publicSigningKey\""));
    assert!(requests[0].contains("\"publicWrappingKey\""));
    assert!(requests[1].contains(
        "GET /v1/workspaces/wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N/devices/dev_01K8Z7VP8Y8H3Y0DXR4Y7K4F6P/key-envelopes?scopeId=scp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N HTTP/1.1",
    ));
    assert!(requests[1].contains("authorization: Bearer mock_user_join_envelope"));

    let config = std::fs::read_to_string(root.join(".cordal.toml")).expect("join writes config");
    assert!(config.contains("workspace_id = \"wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N\""));
    assert!(config.contains("device_id = \"dev_01K8Z7VP8Y8H3Y0DXR4Y7K4F6P\""));
    assert!(config.contains("scope_id = \"scp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N\""));

    let generation =
        std::fs::read_to_string(state_dir.join("key-generation.json")).expect("generation state");
    assert!(generation.contains("\"currentGeneration\": 2"));
    assert!(!state_dir.join("key-adoption-pending.json").exists());

    let store = FallbackFileStore::open(
        key_store_path,
        FallbackAccess::UserConfirmed,
        FileFallbackKey::from([9_u8; 32]),
    )
    .expect("fallback opens");
    let stored = store
        .get(
            "content-key:wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N:scp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N:generation:2",
        )
        .expect("joined content key stored");
    assert_eq!(stored, vec![42_u8; 32]);
    assert!(
        store
            .get("device-keypair:dev_01K8Z7VP8Y8H3Y0DXR4Y7K4F6P")
            .expect("device keypair stored")
            .len()
            > 32
    );
}

#[test]
fn join_with_no_available_key_envelope_keeps_device_identity_pending_adoption() {
    let temp = tempdir().expect("tempdir");
    let root = Utf8PathBuf::from_path_buf(temp.path().join("workspace")).expect("utf8 path");
    let state_dir = Utf8PathBuf::from_path_buf(temp.path().join("state")).expect("utf8 state");
    let key_store_path = temp.path().join("cordal-fallback-keys.json");
    std::fs::create_dir_all(&root).expect("workspace dir");
    let server = JoinEmptyEnvelopeServer::new();

    cordal_with_test_key_store(&key_store_path)
        .args([
            "join",
            "--invite-token",
            "ddj_abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQ",
            "--device-id",
            "dev_01K8Z7VP8Y8H3Y0DXR4Y7K4F6P",
            "--device-type",
            "temporary-agent-vm",
            "--folder",
            root.as_str(),
            "--state-dir",
            state_dir.as_str(),
            "--scope-id",
            "scp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N",
            "--auth-token",
            "mock_user_join_envelope",
            "--api-base-url",
            server.url(),
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains(
            "content key pending: waiting for trusted device envelope",
        ))
        .stdout(predicate::str::contains("raw key").not());

    assert!(root.join(".cordal.toml").exists());
    let pending_marker =
        std::fs::read_to_string(state_dir.join("key-adoption-pending.json")).expect("marker");
    assert!(pending_marker.contains("\"status\": \"pending\""));
    assert!(pending_marker.contains("\"plaintextInspected\": false"));
    assert!(!pending_marker.contains("DATABASE_URL"));
    assert!(!pending_marker.contains(".env"));
    let store = FallbackFileStore::open(
        key_store_path,
        FallbackAccess::UserConfirmed,
        FileFallbackKey::from([9_u8; 32]),
    )
    .expect("fallback opens");
    assert!(
        store
            .get("device-keypair:dev_01K8Z7VP8Y8H3Y0DXR4Y7K4F6P")
            .is_ok()
    );
    assert!(store
        .get(
            "content-key:wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N:scp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N:generation:2",
        )
        .is_err());
    assert_eq!(server.requests().len(), 2);
}

#[test]
fn security_adopt_key_envelopes_fetches_and_stores_joined_content_key() {
    let temp = tempdir().expect("tempdir");
    let root = Utf8PathBuf::from_path_buf(temp.path().join("workspace")).expect("utf8 path");
    let state_dir = Utf8PathBuf::from_path_buf(temp.path().join("state")).expect("utf8 state");
    let key_store_path = temp.path().join("cordal-fallback-keys.json");
    std::fs::create_dir_all(&root).expect("workspace dir");
    std::fs::write(
        root.join(".cordal.toml"),
        "workspace_id = \"wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N\"\ndevice_id = \"dev_01K8Z7VP8Y8H3Y0DXR4Y7K4F6P\"\nscope_id = \"scp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N\"\nmode = \"single_project\"\n\n[dependency_repair]\nauto_run = false\napproved = []\n",
    )
    .expect("config written");
    let device_id = DeviceId::parse("dev_01K8Z7VP8Y8H3Y0DXR4Y7K4F6P").unwrap();
    let keypair = DeviceKeypair::generate(device_id.clone());
    let store = FallbackFileStore::open(
        &key_store_path,
        FallbackAccess::UserConfirmed,
        FileFallbackKey::from([9_u8; 32]),
    )
    .expect("fallback opens");
    store
        .put(
            "device-keypair:dev_01K8Z7VP8Y8H3Y0DXR4Y7K4F6P",
            device_keypair_payload(&keypair).as_bytes(),
        )
        .expect("device keypair stored");
    let envelope = wrap_key_for_device(
        &WorkspaceId::parse("wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N").unwrap(),
        4,
        &keypair.public_device(),
        &PlaintextKey::from([55_u8; 32]),
    )
    .expect("envelope wraps");
    let response = serde_json::json!({
        "keyEnvelopes": [{
            "workspaceId": "wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N",
            "recipientDeviceId": device_id.as_str(),
            "scopeId": "scp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N",
            "keyGeneration": 4,
            "envelopeCiphertext": URL_SAFE_NO_PAD.encode(serde_json::to_vec(&envelope).expect("envelope serializes"))
        }]
    })
    .to_string();
    let server = OwnedResponseServer::new(200, response);

    cordal_with_test_key_store(&key_store_path)
        .args([
            "security",
            "adopt-key-envelopes",
            root.as_str(),
            "--state-dir",
            state_dir.as_str(),
            "--auth-token",
            "mock_user_join_envelope",
            "--api-base-url",
            server.url(),
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains(
            "content key adopted: generation 4",
        ))
        .stdout(predicate::str::contains("DATABASE_URL").not())
        .stdout(predicate::str::contains("raw key").not());

    let request = server.request();
    assert!(request.contains(
        "GET /v1/workspaces/wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N/devices/dev_01K8Z7VP8Y8H3Y0DXR4Y7K4F6P/key-envelopes?scopeId=scp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N HTTP/1.1",
    ));
    assert!(request.contains("authorization: Bearer mock_user_join_envelope"));
    let stored = store
        .get(
            "content-key:wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N:scp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N:generation:4",
        )
        .expect("adopted content key stored");
    assert_eq!(stored, vec![55_u8; 32]);
}

#[test]
fn security_publish_key_envelope_wraps_local_content_key_for_recipient_device() {
    let temp = tempdir().expect("tempdir");
    let root = Utf8PathBuf::from_path_buf(temp.path().join("workspace")).expect("utf8 path");
    let key_store_path = temp.path().join("cordal-fallback-keys.json");
    std::fs::create_dir_all(&root).expect("workspace dir");
    std::fs::write(
        root.join(".cordal.toml"),
        "workspace_id = \"wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N\"\ndevice_id = \"dev_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N\"\nscope_id = \"scp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N\"\nmode = \"single_project\"\n\n[dependency_repair]\nauto_run = false\napproved = []\n",
    )
    .expect("config written");
    let recipient_keypair =
        DeviceKeypair::generate(DeviceId::parse("dev_01K8Z7VP8Y8H3Y0DXR4Y7K4F6P").unwrap());
    let store = FallbackFileStore::open(
        &key_store_path,
        FallbackAccess::UserConfirmed,
        FileFallbackKey::from([9_u8; 32]),
    )
    .expect("fallback opens");
    store
        .put(
            "content-key:wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N:scp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N:generation:6",
            &[77_u8; 32],
        )
        .expect("content key stored");
    let server = PublishEnvelopeServer::new(recipient_keypair.clone(), [77_u8; 32]);

    cordal_with_test_key_store(&key_store_path)
        .args([
            "security",
            "publish-key-envelope",
            root.as_str(),
            "--recipient-device-id",
            "dev_01K8Z7VP8Y8H3Y0DXR4Y7K4F6P",
            "--key-generation",
            "6",
            "--auth-token",
            "mock_user_publish_envelope",
            "--api-base-url",
            server.url(),
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains(
            "key envelope published: dev_01K8Z7VP8Y8H3Y0DXR4Y7K4F6P generation 6",
        ))
        .stdout(predicate::str::contains("DATABASE_URL").not())
        .stdout(predicate::str::contains("raw key").not());

    let requests = server.requests();
    assert_eq!(requests.len(), 2);
    assert!(
        requests[0].contains("GET /v1/workspaces/wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N/devices HTTP/1.1")
    );
    assert!(
        requests[1]
            .contains("POST /v1/workspaces/wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N/key-envelopes HTTP/1.1")
    );
    assert!(requests[1].contains("\"authorDeviceId\":\"dev_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N\""));
    assert!(requests[1].contains("\"recipientDeviceId\":\"dev_01K8Z7VP8Y8H3Y0DXR4Y7K4F6P\""));
    assert!(requests[1].contains("\"scopeId\":\"scp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N\""));
    assert!(requests[1].contains("\"envelopeCiphertext\""));
    assert!(!requests.join("\n").contains("DATABASE_URL"));
    assert!(!requests.join("\n").contains("raw key"));
}

#[test]
fn security_approve_join_link_parses_dashboard_handoff_and_publishes_locally() {
    let temp = tempdir().expect("tempdir");
    let root = Utf8PathBuf::from_path_buf(temp.path().join("workspace")).expect("utf8 path");
    let key_store_path = temp.path().join("cordal-fallback-keys.json");
    std::fs::create_dir_all(&root).expect("workspace dir");
    std::fs::write(
        root.join(".cordal.toml"),
        "workspace_id = \"wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N\"\ndevice_id = \"dev_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N\"\nscope_id = \"scp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N\"\nmode = \"single_project\"\n\n[dependency_repair]\nauto_run = false\napproved = []\n",
    )
    .expect("config written");
    let recipient_keypair =
        DeviceKeypair::generate(DeviceId::parse("dev_01K8Z7VP8Y8H3Y0DXR4Y7K4F6P").unwrap());
    let store = FallbackFileStore::open(
        &key_store_path,
        FallbackAccess::UserConfirmed,
        FileFallbackKey::from([9_u8; 32]),
    )
    .expect("fallback opens");
    store
        .put(
            "content-key:wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N:scp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N:generation:6",
            &[77_u8; 32],
        )
        .expect("content key stored");
    let server = PublishEnvelopeServer::new(recipient_keypair.clone(), [77_u8; 32]);
    let link = format!(
        "cordalsmoke://approve-join?workspace={}&recipient_device_id=dev_01K8Z7VP8Y8H3Y0DXR4Y7K4F6P&key_generation=6&api_base_url={}&workspace_id=wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N&scope_id=scp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N&verification_code=Q7K2",
        percent_encode(root.as_str()),
        percent_encode(server.url())
    );

    cordal_with_test_key_store(&key_store_path)
        .args([
            "security",
            "approve-join-link",
            &link,
            "--auth-token",
            "mock_user_publish_envelope",
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("approval handoff verified: Q7K2"))
        .stdout(predicate::str::contains(
            "key envelope published: dev_01K8Z7VP8Y8H3Y0DXR4Y7K4F6P generation 6",
        ))
        .stdout(predicate::str::contains("DATABASE_URL").not())
        .stdout(predicate::str::contains("raw key").not())
        .stdout(predicate::str::contains("envelopeCiphertext").not());

    let requests = server.requests();
    assert_eq!(requests.len(), 2);
    assert!(
        requests[0].contains("GET /v1/workspaces/wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N/devices HTTP/1.1")
    );
    assert!(
        requests[1]
            .contains("POST /v1/workspaces/wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N/key-envelopes HTTP/1.1")
    );
    assert!(requests[1].contains("authorization: Bearer mock_user_publish_envelope"));
    assert!(!requests.join("\n").contains("Q7K2"));
    assert!(!requests.join("\n").contains("raw key"));
}

#[test]
fn security_approve_join_link_rejects_secrets_and_workspace_mismatch_before_network() {
    let temp = tempdir().expect("tempdir");
    let root = Utf8PathBuf::from_path_buf(temp.path().join("workspace")).expect("utf8 path");
    std::fs::create_dir_all(&root).expect("workspace dir");
    std::fs::write(
        root.join(".cordal.toml"),
        "workspace_id = \"wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N\"\ndevice_id = \"dev_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N\"\nscope_id = \"scp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N\"\nmode = \"single_project\"\n\n[dependency_repair]\nauto_run = false\napproved = []\n",
    )
    .expect("config written");

    let leaked_token_link = format!(
        "cordal://approve-join?workspace={}&recipient_device_id=dev_01K8Z7VP8Y8H3Y0DXR4Y7K4F6P&key_generation=1&auth_token=do-not-allow",
        percent_encode(root.as_str())
    );
    Command::cargo_bin("cordal")
        .expect("cordal binary exists")
        .args(["security", "approve-join-link", &leaked_token_link])
        .assert()
        .failure()
        .stderr(predicate::str::contains(
            "must not contain auth tokens or key material",
        ));

    let mismatched_workspace_link = format!(
        "cordal://approve-join?workspace={}&recipient_device_id=dev_01K8Z7VP8Y8H3Y0DXR4Y7K4F6P&key_generation=1&workspace_id=wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6P",
        percent_encode(root.as_str())
    );
    Command::cargo_bin("cordal")
        .expect("cordal binary exists")
        .args(["security", "approve-join-link", &mismatched_workspace_link])
        .assert()
        .failure()
        .stderr(predicate::str::contains(
            "approval link workspace id does not match local workspace",
        ))
        .stderr(predicate::str::contains("envelopeCiphertext").not());
}

#[test]
fn watch_once_auto_adopts_pending_key_envelope_before_scanning() {
    let temp = tempdir().expect("tempdir");
    let root = Utf8PathBuf::from_path_buf(temp.path().join("workspace")).expect("utf8 path");
    let state_dir = Utf8PathBuf::from_path_buf(temp.path().join("state")).expect("utf8 state");
    let key_store_path = temp.path().join("cordal-fallback-keys.json");
    std::fs::create_dir_all(&root).expect("workspace dir");
    std::fs::create_dir_all(&state_dir).expect("state dir");
    std::fs::write(
        root.join(".cordal.toml"),
        "workspace_id = \"wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N\"\ndevice_id = \"dev_01K8Z7VP8Y8H3Y0DXR4Y7K4F6P\"\nscope_id = \"scp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N\"\nmode = \"single_project\"\n\n[dependency_repair]\nauto_run = false\napproved = []\n",
    )
    .expect("config written");
    std::fs::write(
        state_dir.join("key-adoption-pending.json"),
        "{\"status\":\"pending\",\"plaintextInspected\":false}\n",
    )
    .expect("pending marker");
    std::fs::write(root.join(".env"), "DATABASE_URL=postgres://secret").expect("env");

    let device_id = DeviceId::parse("dev_01K8Z7VP8Y8H3Y0DXR4Y7K4F6P").unwrap();
    let keypair = DeviceKeypair::generate(device_id.clone());
    let store = FallbackFileStore::open(
        &key_store_path,
        FallbackAccess::UserConfirmed,
        FileFallbackKey::from([9_u8; 32]),
    )
    .expect("fallback opens");
    store
        .put(
            "device-keypair:dev_01K8Z7VP8Y8H3Y0DXR4Y7K4F6P",
            device_keypair_payload(&keypair).as_bytes(),
        )
        .expect("device keypair stored");
    let envelope = wrap_key_for_device(
        &WorkspaceId::parse("wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N").unwrap(),
        5,
        &keypair.public_device(),
        &PlaintextKey::from([88_u8; 32]),
    )
    .expect("envelope wraps");
    let response = serde_json::json!({
        "keyEnvelopes": [{
            "workspaceId": "wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N",
            "recipientDeviceId": device_id.as_str(),
            "scopeId": "scp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N",
            "keyGeneration": 5,
            "envelopeCiphertext": URL_SAFE_NO_PAD.encode(serde_json::to_vec(&envelope).expect("envelope serializes"))
        }]
    })
    .to_string();
    let server = OwnedResponseServer::new(200, response);

    cordal_with_test_key_store(&key_store_path)
        .args([
            "watch",
            root.as_str(),
            "--state-dir",
            state_dir.as_str(),
            "--once",
            "--no-cloud-sync",
            "--auth-token",
            "mock_user_watch_adopt",
            "--api-base-url",
            server.url(),
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains(
            "key envelope adoption: adopted generation 5",
        ))
        .stdout(predicate::str::contains("watch: once"))
        .stdout(predicate::str::contains("DATABASE_URL").not())
        .stdout(predicate::str::contains("postgres://secret").not())
        .stdout(predicate::str::contains("raw key").not());

    let request = server.request();
    assert!(request.contains(
        "GET /v1/workspaces/wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N/devices/dev_01K8Z7VP8Y8H3Y0DXR4Y7K4F6P/key-envelopes?scopeId=scp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N HTTP/1.1",
    ));
    assert!(request.contains("authorization: Bearer mock_user_watch_adopt"));
    let stored = store
        .get(
            "content-key:wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N:scp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N:generation:5",
        )
        .expect("adopted content key stored");
    assert_eq!(stored, vec![88_u8; 32]);
    assert!(!state_dir.join("key-adoption-pending.json").exists());
    let generation_state =
        std::fs::read_to_string(state_dir.join("key-generation.json")).expect("generation state");
    assert!(generation_state.contains("\"currentGeneration\": 5"));
}

#[test]
fn init_writes_config_and_status_reports_redacted_workspace_state() {
    let temp = tempdir().expect("tempdir");
    let root = Utf8PathBuf::from_path_buf(temp.path().join("workspace")).expect("utf8 path");
    let key_store_path = temp.path().join("cordal-fallback-keys.json");
    std::fs::create_dir_all(&root).expect("workspace dir");
    std::fs::write(root.join(".env"), "DATABASE_URL=postgres://secret").expect("env fixture");

    cordal_with_test_key_store(&key_store_path)
        .args([
            "init",
            root.as_str(),
            "--mode",
            "single-project",
            "--dependency-repair",
            "manual",
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("initialized:"));

    let config = std::fs::read_to_string(root.join(".cordal.toml")).expect("config");
    assert!(config.contains("workspace_id = \"wsp_"));
    assert!(config.contains("device_id = \"dev_"));
    assert!(config.contains("scope_id = \"scp_"));
    assert!(config.contains("mode = \"single_project\""));
    assert!(config.contains("auto_run = false"));
    assert!(!config.contains("content-key:"));

    let parsed_config = ConfigFile::parse(&config)
        .and_then(|file| file.config())
        .expect("config parses");
    let workspace_id = parsed_config.workspace_id.expect("workspace id");
    let scope_id = parsed_config.scope_id.expect("scope id");
    let key_store = FallbackFileStore::open(
        &key_store_path,
        FallbackAccess::UserConfirmed,
        FileFallbackKey::from([9_u8; 32]),
    )
    .expect("fallback key store opens");
    let key_id = format!(
        "content-key:{}:{}:generation:1",
        workspace_id.as_str(),
        scope_id.as_str()
    );
    assert_eq!(
        key_store.get(&key_id).expect("initial key stored").len(),
        32
    );
    let raw_key_store = std::fs::read_to_string(&key_store_path).expect("key store body");
    assert!(!raw_key_store.contains(".env"));
    assert!(!raw_key_store.contains("DATABASE_URL"));
    assert!(!raw_key_store.contains("postgres://secret"));

    Command::cargo_bin("cordal")
        .expect("cordal binary exists")
        .args(["status", root.as_str()])
        .assert()
        .success()
        .stdout(predicate::str::contains("workspace mode: single_project"))
        .stdout(predicate::str::contains("dependency repair: manual"))
        .stdout(predicate::str::contains("unresolved conflicts: 0"))
        .stdout(predicate::str::contains("quota: unknown"))
        .stdout(predicate::str::contains(
            "event transport: live websocket preferred",
        ))
        .stdout(predicate::str::contains("polling fallback: enabled"))
        .stdout(predicate::str::contains("secure storage backend:"))
        .stdout(predicate::str::contains("current key generation: 1"))
        .stdout(predicate::str::contains("DATABASE_URL").not())
        .stdout(predicate::str::contains("postgres://secret").not())
        .stdout(predicate::str::contains("recovery phrase").not())
        .stdout(predicate::str::contains("raw key").not());
}

#[test]
fn init_generates_mandatory_recovery_phrase_and_local_envelope_without_plaintext_leaks() {
    let temp = tempdir().expect("tempdir");
    let root = Utf8PathBuf::from_path_buf(temp.path().join("workspace")).expect("utf8 path");
    let key_store_path = temp.path().join("cordal-fallback-keys.json");
    std::fs::create_dir_all(&root).expect("workspace dir");
    std::fs::write(root.join(".env"), "DATABASE_URL=postgres://secret").expect("env fixture");

    cordal_with_test_key_store(&key_store_path)
        .args([
            "init",
            root.as_str(),
            "--mode",
            "single-project",
            "--dependency-repair",
            "manual",
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("initialized:"))
        .stdout(predicate::str::contains("recovery envelope staged locally"))
        .stdout(predicate::str::contains("recovery phrase: cordal1 "))
        .stdout(predicate::str::contains(
            "store this phrase offline; Cordal cannot recover it",
        ))
        .stdout(predicate::str::contains("DATABASE_URL").not())
        .stdout(predicate::str::contains("postgres://secret").not())
        .stdout(predicate::str::contains("raw key").not());

    let state_dir = root.join(".cordal/state");
    let bootstrap =
        std::fs::read_to_string(state_dir.join("recovery-bootstrap.json")).expect("bootstrap");
    assert!(bootstrap.contains("\"recoveryEnvelope\""));
    assert!(bootstrap.contains("\"recovery_envelope_v1\""));
    assert!(bootstrap.contains("\"argon2id_v1\""));
    assert!(!bootstrap.contains("cordal1"));
    assert!(!bootstrap.contains("recovery phrase"));
    assert!(!bootstrap.contains("DATABASE_URL"));
    assert!(!bootstrap.contains("postgres://secret"));
    assert!(!bootstrap.contains(".env"));
    assert!(!bootstrap.contains(root.as_str()));
    assert!(!bootstrap.contains("raw key"));

    let status = std::fs::read_to_string(state_dir.join("recovery-status.json")).expect("status");
    assert!(status.contains("\"status\": \"staged\""));
    assert!(status.contains("\"plaintextInspected\": false"));
    assert!(!status.contains("cordal1"));
    assert!(!status.contains("DATABASE_URL"));
    assert!(!status.contains(root.as_str()));

    Command::cargo_bin("cordal")
        .expect("cordal binary exists")
        .args(["status", root.as_str()])
        .assert()
        .success()
        .stdout(predicate::str::contains("recovery phrase").not())
        .stdout(predicate::str::contains("DATABASE_URL").not())
        .stdout(predicate::str::contains("postgres://secret").not())
        .stdout(predicate::str::contains("raw key").not());
}

#[test]
fn init_with_auth_publishes_initial_recovery_envelope_without_plaintext_leaks() {
    let temp = tempdir().expect("tempdir");
    let root = Utf8PathBuf::from_path_buf(temp.path().join("workspace")).expect("utf8 path");
    let key_store_path = temp.path().join("cordal-fallback-keys.json");
    std::fs::create_dir_all(&root).expect("workspace dir");
    std::fs::write(root.join(".env"), "DATABASE_URL=postgres://secret").expect("env fixture");

    let response = serde_json::json!({
        "recoveryEnvelope": {
            "workspaceId": "wsp_response",
            "recoveryEnvelope": {
                "version": "recovery_envelope_v1",
                "kdf": "argon2id_v1",
                "salt": vec![1_u8; 32],
                "nonce": vec![2_u8; 24],
                "ciphertext": vec![3_u8; 24]
            }
        }
    })
    .to_string();
    let server = OwnedResponseServer::new(200, response);

    cordal_with_test_key_store(&key_store_path)
        .args([
            "init",
            root.as_str(),
            "--mode",
            "single-project",
            "--dependency-repair",
            "manual",
            "--api-base-url",
            server.url(),
            "--auth-token",
            "mock_user_init_recovery",
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("initialized:"))
        .stdout(predicate::str::contains("recovery envelope staged locally"))
        .stdout(predicate::str::contains("recovery envelope published"))
        .stdout(predicate::str::contains("recovery phrase: cordal1 "))
        .stdout(predicate::str::contains("DATABASE_URL").not())
        .stdout(predicate::str::contains("postgres://secret").not())
        .stdout(predicate::str::contains("raw key").not());

    let config = std::fs::read_to_string(root.join(".cordal.toml")).expect("config");
    let workspace_id = ConfigFile::parse(&config)
        .and_then(|file| file.config())
        .expect("config parses")
        .workspace_id
        .expect("workspace id");
    let request = server.request();
    assert!(request.contains(&format!(
        "PUT /v1/workspaces/{}/recovery-envelope HTTP/1.1",
        workspace_id.as_str()
    )));
    assert!(request.contains("authorization: Bearer mock_user_init_recovery"));
    assert!(request.contains("\"recoveryEnvelope\""));
    assert!(request.contains("\"version\":\"recovery_envelope_v1\""));
    assert!(request.contains("\"kdf\":\"argon2id_v1\""));
    assert!(!request.contains("cordal1"));
    assert!(!request.contains("recovery phrase"));
    assert!(!request.contains("DATABASE_URL"));
    assert!(!request.contains("postgres://secret"));
    assert!(!request.contains(".env"));
    assert!(!request.contains(root.as_str()));
    assert!(!request.contains("raw key"));

    let status =
        std::fs::read_to_string(root.join(".cordal/state/recovery-status.json")).expect("status");
    assert!(status.contains("\"status\": \"published\""));
    assert!(status.contains("\"plaintextInspected\": false"));
}

#[test]
fn init_does_not_publish_recovery_from_ambient_auth_env_without_explicit_auth_token() {
    let temp = tempdir().expect("tempdir");
    let root = Utf8PathBuf::from_path_buf(temp.path().join("workspace")).expect("utf8 path");
    let key_store_path = temp.path().join("cordal-fallback-keys.json");
    std::fs::create_dir_all(&root).expect("workspace dir");

    cordal_with_test_key_store(&key_store_path)
        .env("CORDAL_AUTH_TOKEN", "ambient_user_token")
        .args([
            "init",
            root.as_str(),
            "--mode",
            "single-project",
            "--dependency-repair",
            "manual",
            "--api-base-url",
            "http://127.0.0.1:9",
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("recovery envelope staged locally"))
        .stdout(predicate::str::contains("recovery envelope published").not())
        .stderr(predicate::str::contains("failed to publish initial recovery envelope").not());

    let status =
        std::fs::read_to_string(root.join(".cordal/state/recovery-status.json")).expect("status");
    assert!(status.contains("\"status\": \"staged\""));
    assert!(status.contains("\"plaintextInspected\": false"));
}

#[test]
fn security_rotate_content_key_stores_next_generation_and_updates_status() {
    let temp = tempdir().expect("tempdir");
    let root = Utf8PathBuf::from_path_buf(temp.path().join("workspace")).expect("utf8 path");
    let key_store_path = temp.path().join("cordal-fallback-keys.json");
    std::fs::create_dir_all(&root).expect("workspace dir");
    std::fs::write(root.join(".env"), "DATABASE_URL=postgres://secret").expect("env fixture");

    cordal_with_test_key_store(&key_store_path)
        .args([
            "init",
            root.as_str(),
            "--mode",
            "single-project",
            "--dependency-repair",
            "manual",
        ])
        .assert()
        .success();

    let config = std::fs::read_to_string(root.join(".cordal.toml")).expect("config");
    let parsed_config = ConfigFile::parse(&config)
        .and_then(|file| file.config())
        .expect("config parses");
    let workspace_id = parsed_config.workspace_id.expect("workspace id");
    let scope_id = parsed_config.scope_id.expect("scope id");

    cordal_with_test_key_store(&key_store_path)
        .args([
            "security",
            "rotate-content-key",
            root.as_str(),
            "--next-generation",
            "2",
            "--confirm",
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("content key rotated"))
        .stdout(predicate::str::contains("current key generation: 2"))
        .stdout(predicate::str::contains("DATABASE_URL").not())
        .stdout(predicate::str::contains("postgres://secret").not())
        .stdout(predicate::str::contains("raw key").not());

    let key_store = FallbackFileStore::open(
        &key_store_path,
        FallbackAccess::UserConfirmed,
        FileFallbackKey::from([9_u8; 32]),
    )
    .expect("fallback key store opens");
    for generation in [1_u64, 2_u64] {
        let key_id = format!(
            "content-key:{}:{}:generation:{generation}",
            workspace_id.as_str(),
            scope_id.as_str()
        );
        assert_eq!(
            key_store.get(&key_id).expect("content key stored").len(),
            32
        );
    }

    let generation_state = std::fs::read_to_string(root.join(".cordal/state/key-generation.json"))
        .expect("generation state");
    assert!(generation_state.contains("\"currentGeneration\": 2"));
    assert!(!generation_state.contains(".env"));
    assert!(!generation_state.contains("DATABASE_URL"));

    Command::cargo_bin("cordal")
        .expect("cordal binary exists")
        .args(["status", root.as_str()])
        .assert()
        .success()
        .stdout(predicate::str::contains("current key generation: 2"))
        .stdout(predicate::str::contains("DATABASE_URL").not());
}

#[test]
fn status_can_report_polling_only_event_transport_without_plaintext_leaks() {
    let temp = tempdir().expect("tempdir");
    let root = Utf8PathBuf::from_path_buf(temp.path().join("workspace")).expect("utf8 path");
    std::fs::create_dir_all(&root).expect("workspace dir");
    std::fs::write(
        root.join(".cordal.toml"),
        r#"workspace_id = "wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N"
device_id = "dev_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N"
scope_id = "scp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N"
mode = "single_project"
"#,
    )
    .expect("config");
    std::fs::write(root.join(".env"), "DATABASE_URL=postgres://secret").expect("env fixture");

    Command::cargo_bin("cordal")
        .expect("cordal binary exists")
        .args(["status", root.as_str(), "--disable-websocket"])
        .assert()
        .success()
        .stdout(predicate::str::contains(
            "event transport: polling fallback",
        ))
        .stdout(predicate::str::contains("polling fallback: active"))
        .stdout(predicate::str::contains("DATABASE_URL").not())
        .stdout(predicate::str::contains("postgres://secret").not())
        .stdout(predicate::str::contains(".env").not());
}

#[test]
fn watch_once_uploads_encrypted_objects_and_commits_manifest_without_plaintext() {
    let temp = tempdir().expect("tempdir");
    let root = Utf8PathBuf::from_path_buf(temp.path().join("secret-project")).expect("utf8 path");
    let state_dir = Utf8PathBuf::from_path_buf(temp.path().join("state")).expect("utf8 state");
    let key_store_path = temp.path().join("cordal-fallback-keys.json");
    std::fs::create_dir_all(root.join("src")).expect("src dir");
    std::fs::create_dir_all(root.join("node_modules/package")).expect("ignored dir");
    std::fs::write(
        root.join(".cordal.toml"),
        r#"workspace_id = "wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N"
device_id = "dev_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N"
scope_id = "scp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N"
mode = "single_project"

[ignore]
patterns = ["local-only/**", "*.local"]
"#,
    )
    .expect("config");
    std::fs::create_dir_all(root.join("local-only")).expect("custom ignored dir");
    std::fs::write(root.join(".env"), "DATABASE_URL=postgres://secret").expect("env");
    std::fs::write(root.join("src/app.ts"), "export const ok = true;\n").expect("source");
    std::fs::write(root.join("src/generated.local"), "ignored").expect("custom ignored file");
    std::fs::write(root.join("local-only/cache.bin"), "ignored").expect("custom ignored dir file");
    std::fs::write(
        root.join("node_modules/package/secret.js"),
        "module.exports = 'do-not-sync';",
    )
    .expect("ignored");

    let key_store = FallbackFileStore::open(
        &key_store_path,
        FallbackAccess::UserConfirmed,
        FileFallbackKey::from([9_u8; 32]),
    )
    .expect("fallback key store opens");
    key_store
        .put(
            "content-key:wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N:scp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N:generation:1",
            &[42_u8; 32],
        )
        .expect("content key stored");
    let server = WatchCloudSyncServer::new();

    cordal_with_test_key_store(&key_store_path)
        .args([
            "watch",
            root.as_str(),
            "--state-dir",
            state_dir.as_str(),
            "--once",
            "--auth-token",
            "mock_user_watch_cloud",
            "--api-base-url",
            server.url(),
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("watch: once"))
        .stdout(predicate::str::contains(
            "cloud upload: encrypted objects uploaded (1)",
        ))
        .stdout(predicate::str::contains("manifest commit: generation 1"))
        .stdout(predicate::str::contains("pending entries: 0"))
        .stdout(predicate::str::contains("DATABASE_URL").not())
        .stdout(predicate::str::contains("postgres://secret").not())
        .stdout(predicate::str::contains("secret-project").not())
        .stdout(predicate::str::contains(".env").not())
        .stdout(predicate::str::contains("src/app.ts").not())
        .stdout(predicate::str::contains("generated.local").not())
        .stdout(predicate::str::contains("local-only").not())
        .stdout(predicate::str::contains("node_modules").not());

    let requests = server.requests();
    assert_eq!(requests.len(), 4);
    assert!(requests[0].contains("POST /v1/grants/upload HTTP/1.1"));
    assert!(requests[0].contains("authorization: Bearer mock_user_watch_cloud"));
    assert!(requests[0].contains("\"workspaceId\":\"wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N\""));
    assert!(requests[0].contains("\"deviceId\":\"dev_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N\""));
    assert!(requests[1].contains("PUT /r2/obj_"));
    assert!(
        requests[2].contains(
            "POST /v1/workspaces/wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N/manifests/commit HTTP/1.1"
        )
    );
    assert!(requests[2].contains("\"parentGeneration\":0"));
    assert!(requests[2].contains("\"nextGeneration\":1"));
    assert!(requests[2].contains("\"referencedObjectIds\":[\"obj_"));
    assert!(requests[3].contains(
        "GET /v1/workspaces/wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N/events?deviceId=dev_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N HTTP/1.1"
    ));
    assert!(!requests.join("\n").contains("DATABASE_URL"));
    assert!(!requests.join("\n").contains("postgres://secret"));
    assert!(!requests.join("\n").contains(".env"));
    assert!(!requests.join("\n").contains("src/app.ts"));
    assert!(!requests.join("\n").contains("node_modules"));
    let uploaded_entries = decrypt_uploaded_pack_entries(&requests[1], 1);
    let uploaded_paths = uploaded_entries
        .iter()
        .map(|entry| entry.relative_path.as_str())
        .collect::<Vec<_>>();
    assert_eq!(uploaded_paths, vec![".env", "src/app.ts"]);
    assert!(
        uploaded_entries.iter().all(|entry| !entry.deleted),
        "initial upload should contain file upserts only"
    );

    let db = JournalDb::open(&state_dir.join("cordal.sqlite3")).expect("db opens");
    assert!(db.pending_journal_entries().expect("pending").is_empty());
}

#[test]
fn watch_once_uploads_only_pending_changes_without_unchanged_workspace_bulk() {
    let temp = tempdir().expect("tempdir");
    let root = Utf8PathBuf::from_path_buf(temp.path().join("secret-project")).expect("utf8 path");
    let state_dir = Utf8PathBuf::from_path_buf(temp.path().join("state")).expect("utf8 state");
    let key_store_path = temp.path().join("cordal-fallback-keys.json");
    let workspace_id = WorkspaceId::parse("wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N").unwrap();
    let device_id = DeviceId::parse("dev_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N").unwrap();

    std::fs::create_dir_all(root.join("src")).expect("src dir");
    std::fs::create_dir_all(root.join("docs")).expect("docs dir");
    std::fs::write(
        root.join(".cordal.toml"),
        r#"workspace_id = "wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N"
device_id = "dev_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N"
scope_id = "scp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N"
mode = "single_project"
"#,
    )
    .expect("config");
    std::fs::write(root.join(".env"), "DATABASE_URL=postgres://old\n").expect("env");
    std::fs::write(root.join("src/app.ts"), "export const ok = false;\n").expect("source");
    std::fs::write(
        root.join("docs/unchanged-large.txt"),
        vec![b'x'; 256 * 1024],
    )
    .expect("large unchanged file");

    Command::cargo_bin("cordal")
        .expect("cordal binary exists")
        .args([
            "watch",
            root.as_str(),
            "--state-dir",
            state_dir.as_str(),
            "--once",
            "--no-cloud-sync",
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("journaled entries: 3"));

    let db = JournalDb::open(&state_dir.join("cordal.sqlite3")).expect("db opens");
    db.mark_all_pending_manifest_committed(&workspace_id, &device_id)
        .expect("baseline marked committed");
    assert!(db.pending_journal_entries().expect("pending").is_empty());

    std::fs::write(root.join("src/app.ts"), "export const ok = true;\n").expect("source changed");

    let key_store = FallbackFileStore::open(
        &key_store_path,
        FallbackAccess::UserConfirmed,
        FileFallbackKey::from([9_u8; 32]),
    )
    .expect("fallback key store opens");
    key_store
        .put(
            "content-key:wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N:scp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N:generation:1",
            &[42_u8; 32],
        )
        .expect("content key stored");
    let server = WatchCloudSyncServer::new();

    cordal_with_test_key_store(&key_store_path)
        .args([
            "watch",
            root.as_str(),
            "--state-dir",
            state_dir.as_str(),
            "--once",
            "--auth-token",
            "mock_user_watch_cloud",
            "--api-base-url",
            server.url(),
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("journaled entries: 1"))
        .stdout(predicate::str::contains(
            "cloud upload: encrypted objects uploaded (1)",
        ))
        .stdout(predicate::str::contains("pending entries: 0"))
        .stdout(predicate::str::contains("unchanged-large").not())
        .stdout(predicate::str::contains("postgres://old").not());

    let requests = server.requests();
    assert_eq!(requests.len(), 4);
    let r2_put_content_length = header_value(&requests[1], "content-length")
        .and_then(|value| value.parse::<usize>().ok())
        .expect("R2 PUT content length");
    assert!(
        r2_put_content_length < 50 * 1024,
        "single-file edit uploaded too much encrypted data: {r2_put_content_length} bytes"
    );
    assert!(!requests.join("\n").contains("unchanged-large"));
    assert!(!requests.join("\n").contains("postgres://old"));
}

#[test]
fn watch_once_uploads_local_delete_as_encrypted_tombstone_without_plaintext() {
    let temp = tempdir().expect("tempdir");
    let root = Utf8PathBuf::from_path_buf(temp.path().join("secret-project")).expect("utf8 path");
    let state_dir = Utf8PathBuf::from_path_buf(temp.path().join("state")).expect("utf8 state");
    let key_store_path = temp.path().join("cordal-fallback-keys.json");
    std::fs::create_dir_all(root.join("src")).expect("src dir");
    std::fs::write(
        root.join(".cordal.toml"),
        r#"workspace_id = "wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N"
device_id = "dev_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N"
scope_id = "scp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N"
mode = "single_project"
"#,
    )
    .expect("config");
    std::fs::write(root.join("src/remove-me.ts"), "delete me over sync\n").expect("source");

    let key_store = FallbackFileStore::open(
        &key_store_path,
        FallbackAccess::UserConfirmed,
        FileFallbackKey::from([9_u8; 32]),
    )
    .expect("fallback key store opens");
    key_store
        .put(
            "content-key:wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N:scp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N:generation:1",
            &[42_u8; 32],
        )
        .expect("content key stored");

    let baseline_server = WatchCloudSyncServer::new();
    cordal_with_test_key_store(&key_store_path)
        .args([
            "watch",
            root.as_str(),
            "--state-dir",
            state_dir.as_str(),
            "--once",
            "--auth-token",
            "mock_user_watch_cloud",
            "--api-base-url",
            baseline_server.url(),
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("manifest commit: generation 1"))
        .stdout(predicate::str::contains("pending entries: 0"));
    let baseline_requests = baseline_server.requests();
    assert_eq!(baseline_requests.len(), 4);

    std::fs::remove_file(root.join("src/remove-me.ts")).expect("remove source");

    let delete_server =
        WatchCloudSyncServer::new_for_generation(1, 2, Some("cur_00000000000000000000000001"));
    cordal_with_test_key_store(&key_store_path)
        .args([
            "watch",
            root.as_str(),
            "--state-dir",
            state_dir.as_str(),
            "--once",
            "--auth-token",
            "mock_user_watch_cloud",
            "--api-base-url",
            delete_server.url(),
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("journaled entries: 0"))
        .stdout(predicate::str::contains(
            "cloud upload: encrypted objects uploaded (1)",
        ))
        .stdout(predicate::str::contains("manifest commit: generation 2"))
        .stdout(predicate::str::contains("pending entries: 0"))
        .stdout(predicate::str::contains("remove-me.ts").not())
        .stdout(predicate::str::contains("delete me over sync").not());

    let delete_requests = delete_server.requests();
    assert_eq!(delete_requests.len(), 4);
    assert!(delete_requests[2].contains("\"parentGeneration\":1"));
    assert!(delete_requests[2].contains("\"nextGeneration\":2"));
    let tombstone_entries = decrypt_uploaded_pack_entries(&delete_requests[1], 2);
    assert_eq!(
        tombstone_entries,
        vec![FilePackEntry {
            relative_path: "src/remove-me.ts".to_owned(),
            contents: Vec::new(),
            deleted: true,
        }]
    );
    assert!(!delete_requests.join("\n").contains("remove-me.ts"));
    assert!(!delete_requests.join("\n").contains("delete me over sync"));
}

#[test]
fn watch_once_scans_and_journals_without_leaking_plaintext() {
    let temp = tempdir().expect("tempdir");
    let root = Utf8PathBuf::from_path_buf(temp.path().join("secret-project")).expect("utf8 path");
    let state_dir = Utf8PathBuf::from_path_buf(temp.path().join("state")).expect("utf8 state");
    std::fs::create_dir_all(root.join("src")).expect("src dir");
    std::fs::create_dir_all(root.join("node_modules/package")).expect("ignored dir");
    std::fs::write(
        root.join(".cordal.toml"),
        r#"workspace_id = "wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N"
device_id = "dev_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N"
scope_id = "scp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N"
mode = "single_project"
"#,
    )
    .expect("config");
    std::fs::write(root.join(".env"), "DATABASE_URL=postgres://secret").expect("env");
    std::fs::write(root.join("src/app.ts"), "export const ok = true;\n").expect("source");
    std::fs::write(
        root.join("node_modules/package/secret.js"),
        "module.exports = 'do-not-sync';",
    )
    .expect("ignored");

    Command::cargo_bin("cordal")
        .expect("cordal binary exists")
        .args([
            "watch",
            root.as_str(),
            "--state-dir",
            state_dir.as_str(),
            "--once",
            "--no-cloud-sync",
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("watch: once"))
        .stdout(predicate::str::contains(
            "event transport: live websocket preferred",
        ))
        .stdout(predicate::str::contains("polling fallback: enabled"))
        .stdout(predicate::str::contains("syncable entries: 2"))
        .stdout(predicate::str::contains("journaled entries: 2"))
        .stdout(predicate::str::contains("pending entries: 2"))
        .stdout(predicate::str::contains("DATABASE_URL").not())
        .stdout(predicate::str::contains("postgres://secret").not())
        .stdout(predicate::str::contains("secret-project").not())
        .stdout(predicate::str::contains(".env").not())
        .stdout(predicate::str::contains("src/app.ts").not())
        .stdout(predicate::str::contains("node_modules").not());

    let db = JournalDb::open(&state_dir.join("cordal.sqlite3")).expect("db opens");
    assert_eq!(db.pending_journal_entries().expect("pending").len(), 2);
}

#[test]
fn watch_once_warns_about_large_excluded_dependency_trees_without_paths() {
    let temp = tempdir().expect("tempdir");
    let root = Utf8PathBuf::from_path_buf(temp.path().join("secret-project")).expect("utf8 path");
    let state_dir = Utf8PathBuf::from_path_buf(temp.path().join("state")).expect("utf8 state");
    std::fs::create_dir_all(root.join("src")).expect("src dir");
    std::fs::create_dir_all(root.join("node_modules/package")).expect("ignored dir");
    std::fs::write(
        root.join(".cordal.toml"),
        r#"workspace_id = "wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N"
device_id = "dev_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N"
scope_id = "scp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N"
mode = "single_project"
"#,
    )
    .expect("config");
    std::fs::write(root.join(".env"), "DATABASE_URL=postgres://secret").expect("env");
    std::fs::write(root.join("src/app.ts"), "export const ok = true;\n").expect("source");
    for index in 0..51 {
        std::fs::write(
            root.join(format!("node_modules/package/chunk-{index}.js")),
            "ignored dependency content",
        )
        .expect("ignored dependency file");
    }

    Command::cargo_bin("cordal")
        .expect("cordal binary exists")
        .args([
            "watch",
            root.as_str(),
            "--state-dir",
            state_dir.as_str(),
            "--once",
            "--no-cloud-sync",
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains(
            "cost warning: protected dependency/build/cache trees excluded",
        ))
        .stdout(predicate::str::contains("ignored candidate directories: 1"))
        .stdout(predicate::str::contains("ignored candidate files: 51"))
        .stdout(predicate::str::contains("DATABASE_URL").not())
        .stdout(predicate::str::contains("postgres://secret").not())
        .stdout(predicate::str::contains("secret-project").not())
        .stdout(predicate::str::contains(".env").not())
        .stdout(predicate::str::contains("node_modules").not())
        .stdout(predicate::str::contains("chunk-50.js").not());
}

#[test]
fn watch_foreground_uploads_encrypted_objects_and_commits_manifest_without_plaintext() {
    let temp = tempdir().expect("tempdir");
    let root = Utf8PathBuf::from_path_buf(temp.path().join("secret-project")).expect("utf8 path");
    let state_dir = Utf8PathBuf::from_path_buf(temp.path().join("state")).expect("utf8 state");
    let key_store_path = temp.path().join("cordal-fallback-keys.json");
    std::fs::create_dir_all(root.join("src")).expect("src dir");
    std::fs::write(
        root.join(".cordal.toml"),
        r#"workspace_id = "wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N"
device_id = "dev_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N"
scope_id = "scp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N"
mode = "single_project"
"#,
    )
    .expect("config");
    std::fs::write(root.join(".env"), "DATABASE_URL=postgres://secret").expect("env");
    std::fs::write(root.join("src/app.ts"), "export const ok = true;\n").expect("source");
    let key_store = FallbackFileStore::open(
        &key_store_path,
        FallbackAccess::UserConfirmed,
        FileFallbackKey::from([9_u8; 32]),
    )
    .expect("fallback key store opens");
    key_store
        .put(
            "content-key:wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N:scp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N:generation:1",
            &[42_u8; 32],
        )
        .expect("content key stored");
    let server = WatchCloudSyncServer::new();

    cordal_with_test_key_store(&key_store_path)
        .args([
            "watch",
            root.as_str(),
            "--state-dir",
            state_dir.as_str(),
            "--poll-interval-ms",
            "1",
            "--max-iterations",
            "1",
            "--auth-token",
            "mock_user_watch_cloud",
            "--api-base-url",
            server.url(),
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("watch: foreground"))
        .stdout(predicate::str::contains(
            "cloud upload: encrypted objects uploaded (1)",
        ))
        .stdout(predicate::str::contains("manifest commit: generation 1"))
        .stdout(predicate::str::contains("pending entries: 0"))
        .stdout(predicate::str::contains("DATABASE_URL").not())
        .stdout(predicate::str::contains("postgres://secret").not())
        .stdout(predicate::str::contains("secret-project").not())
        .stdout(predicate::str::contains(".env").not())
        .stdout(predicate::str::contains("src/app.ts").not());

    let requests = server.requests();
    assert_eq!(requests.len(), 4);
    assert!(requests[0].contains("POST /v1/grants/upload HTTP/1.1"));
    assert!(requests[1].contains("PUT /r2/obj_"));
    assert!(
        requests[2].contains(
            "POST /v1/workspaces/wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N/manifests/commit HTTP/1.1"
        )
    );
    assert!(requests[3].contains(
        "GET /v1/workspaces/wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N/events?deviceId=dev_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N HTTP/1.1"
    ));
    assert!(!requests.join("\n").contains("DATABASE_URL"));
    assert!(!requests.join("\n").contains("postgres://secret"));
    assert!(!requests.join("\n").contains(".env"));
    assert!(!requests.join("\n").contains("src/app.ts"));
}

#[test]
fn watch_once_polls_downloads_and_applies_remote_manifest_without_plaintext() {
    let temp = tempdir().expect("tempdir");
    let root = Utf8PathBuf::from_path_buf(temp.path().join("second-device")).expect("utf8 path");
    let state_dir = Utf8PathBuf::from_path_buf(temp.path().join("state")).expect("utf8 state");
    let key_store_path = temp.path().join("cordal-fallback-keys.json");
    std::fs::create_dir_all(&root).expect("workspace dir");
    std::fs::write(
        root.join(".cordal.toml"),
        r#"workspace_id = "wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N"
device_id = "dev_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N"
scope_id = "scp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N"
mode = "single_project"
"#,
    )
    .expect("config");

    let workspace_id = WorkspaceId::parse("wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N").unwrap();
    let encrypted_bytes = seal_remote_file_pack(
        "src/remote.ts".to_owned(),
        b"export const remoteSecret = 'postgres://remote-secret';\n".to_vec(),
    );

    let key_store = FallbackFileStore::open(
        &key_store_path,
        FallbackAccess::UserConfirmed,
        FileFallbackKey::from([9_u8; 32]),
    )
    .expect("fallback key store opens");
    key_store
        .put(
            "content-key:wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N:scp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N:generation:1",
            &[42_u8; 32],
        )
        .expect("content key stored");
    let db = JournalDb::open(&state_dir.join("cordal.sqlite3")).expect("db opens");
    db.store_sync_cursor(&workspace_id, "cur_00000000000000000000000000")
        .expect("cursor stored");

    let server = WatchRemoteApplyServer::new(encrypted_bytes);

    cordal_with_test_key_store(&key_store_path)
        .args([
            "watch",
            root.as_str(),
            "--state-dir",
            state_dir.as_str(),
            "--once",
            "--auth-token",
            "mock_user_watch_remote",
            "--api-base-url",
            server.url(),
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("watch: once"))
        .stdout(predicate::str::contains("remote objects downloaded: 1"))
        .stdout(predicate::str::contains(
            "remote manifest: applied generation 1",
        ))
        .stdout(predicate::str::contains("cloud upload: encrypted objects uploaded").not())
        .stdout(predicate::str::contains("pending entries: 0"))
        .stdout(predicate::str::contains("postgres://remote-secret").not())
        .stdout(predicate::str::contains("remoteSecret").not())
        .stdout(predicate::str::contains("second-device").not())
        .stdout(predicate::str::contains("src/remote.ts").not());

    let applied = std::fs::read_to_string(root.join("src/remote.ts")).expect("remote file applied");
    assert_eq!(
        applied,
        "export const remoteSecret = 'postgres://remote-secret';\n"
    );
    let cursor = db
        .sync_cursor(&workspace_id)
        .expect("cursor read")
        .expect("cursor persisted");
    assert_eq!(cursor, "cur_00000000000000000000000001");

    let requests = server.requests();
    assert_eq!(requests.len(), 4);
    assert!(
        requests[0].contains(
            "GET /v1/workspaces/wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N/events?deviceId=dev_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N&cursor=cur_00000000000000000000000000 HTTP/1.1"
        )
    );
    assert!(
        requests[1].contains(
            "GET /v1/workspaces/wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N/manifests/man_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N HTTP/1.1"
        )
    );
    assert!(requests[2].contains("POST /v1/grants/download HTTP/1.1"));
    assert!(requests[2].contains("\"objectIds\":[\"obj_01K8Z7VP8Y8H3Y0DXR4Y7K4F6P\"]"));
    assert!(requests[3].contains("GET /r2/obj_01K8Z7VP8Y8H3Y0DXR4Y7K4F6P HTTP/1.1"));
    assert!(!requests.join("\n").contains("postgres://remote-secret"));
    assert!(!requests.join("\n").contains("remoteSecret"));
    assert!(!requests.join("\n").contains("src/remote.ts"));

    let no_event_server = WatchNoEventServer::new(
        "cur_00000000000000000000000001",
        "cur_00000000000000000000000001",
    );
    cordal_with_test_key_store(&key_store_path)
        .args([
            "watch",
            root.as_str(),
            "--state-dir",
            state_dir.as_str(),
            "--once",
            "--auth-token",
            "mock_user_watch_remote",
            "--api-base-url",
            no_event_server.url(),
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("watch: once"))
        .stdout(predicate::str::contains("journaled entries: 0"))
        .stdout(predicate::str::contains("cloud upload: encrypted objects uploaded").not())
        .stdout(predicate::str::contains("pending entries: 0"))
        .stdout(predicate::str::contains("postgres://remote-secret").not())
        .stdout(predicate::str::contains("src/remote.ts").not());
    let no_event_requests = no_event_server.requests();
    assert_eq!(no_event_requests.len(), 1);
    assert!(
        no_event_requests[0].contains(
            "GET /v1/workspaces/wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N/events?deviceId=dev_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N&cursor=cur_00000000000000000000000001 HTTP/1.1"
        ),
        "remote hydration must not echo the applied file back as an upload"
    );
}

#[test]
fn watch_once_downloads_and_applies_remote_tombstone_without_plaintext() {
    let temp = tempdir().expect("tempdir");
    let root = Utf8PathBuf::from_path_buf(temp.path().join("second-device")).expect("utf8 path");
    let state_dir = Utf8PathBuf::from_path_buf(temp.path().join("state")).expect("utf8 state");
    let key_store_path = temp.path().join("cordal-fallback-keys.json");
    std::fs::create_dir_all(root.join("src")).expect("src dir");
    std::fs::write(
        root.join(".cordal.toml"),
        r#"workspace_id = "wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N"
device_id = "dev_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N"
scope_id = "scp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N"
mode = "single_project"
"#,
    )
    .expect("config");
    std::fs::write(root.join("src/remove-me.ts"), "local stale copy\n").expect("local file");

    let workspace_id = WorkspaceId::parse("wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N").unwrap();
    let device_id = DeviceId::parse("dev_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N").unwrap();
    let db = JournalDb::open(&state_dir.join("cordal.sqlite3")).expect("db opens");
    let remove_me_path = Utf8Path::new("src/remove-me.ts");
    db.record_remote_observed_path(
        &workspace_id,
        &device_id,
        path_digest_for_relative_path(workspace_id.as_str(), device_id.as_str(), remove_me_path),
        &file_entry_fingerprint(&root, remove_me_path).expect("baseline fingerprint"),
    )
    .expect("remote baseline marked observed");
    assert!(db.pending_journal_entries().expect("pending").is_empty());

    let encrypted_bytes = seal_remote_tombstone_pack("src/remove-me.ts".to_owned());

    let key_store = FallbackFileStore::open(
        &key_store_path,
        FallbackAccess::UserConfirmed,
        FileFallbackKey::from([9_u8; 32]),
    )
    .expect("fallback key store opens");
    key_store
        .put(
            "content-key:wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N:scp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N:generation:1",
            &[42_u8; 32],
        )
        .expect("content key stored");
    db.store_sync_cursor(&workspace_id, "cur_00000000000000000000000000")
        .expect("cursor stored");

    let server = WatchRemoteApplyServer::new(encrypted_bytes);

    cordal_with_test_key_store(&key_store_path)
        .args([
            "watch",
            root.as_str(),
            "--state-dir",
            state_dir.as_str(),
            "--once",
            "--auth-token",
            "mock_user_watch_remote",
            "--api-base-url",
            server.url(),
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("watch: once"))
        .stdout(predicate::str::contains("remote objects downloaded: 1"))
        .stdout(predicate::str::contains(
            "remote manifest: applied generation 1",
        ))
        .stdout(predicate::str::contains("pending entries: 0"))
        .stdout(predicate::str::contains("remove-me.ts").not())
        .stdout(predicate::str::contains("local stale copy").not());

    assert!(!root.join("src/remove-me.ts").exists());
    let requests = server.requests();
    assert_eq!(requests.len(), 4);
    assert!(!requests.join("\n").contains("remove-me.ts"));
    assert!(!requests.join("\n").contains("local stale copy"));
}

#[cfg(unix)]
#[test]
fn watch_once_runs_approved_dependency_repair_after_remote_lockfile_apply() {
    let temp = tempdir().expect("tempdir");
    let root = Utf8PathBuf::from_path_buf(temp.path().join("second-device")).expect("utf8 path");
    let state_dir = Utf8PathBuf::from_path_buf(temp.path().join("state")).expect("utf8 state");
    let key_store_path = temp.path().join("cordal-fallback-keys.json");
    let bin_dir = temp.path().join("bin");
    let repair_marker = temp.path().join("pnpm-ran.txt");
    std::fs::create_dir_all(&root).expect("workspace dir");
    std::fs::create_dir_all(&bin_dir).expect("bin dir");
    std::fs::write(
        bin_dir.join("pnpm"),
        format!(
            "#!/bin/sh\necho \"pnpm install ran\" > '{}'\nmkdir -p node_modules/generated-by-fake-pnpm\n",
            repair_marker.display()
        ),
    )
    .expect("fake pnpm");
    let mut permissions = std::fs::metadata(bin_dir.join("pnpm"))
        .expect("fake pnpm metadata")
        .permissions();
    std::os::unix::fs::PermissionsExt::set_mode(&mut permissions, 0o755);
    std::fs::set_permissions(bin_dir.join("pnpm"), permissions).expect("fake pnpm executable");
    std::fs::write(
        root.join(".cordal.toml"),
        r#"workspace_id = "wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N"
device_id = "dev_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N"
scope_id = "scp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N"
mode = "single_project"

[dependency_repair]
auto_run = true

[[dependency_repair.approved]]
command = "pnpm install"
lockfile_pattern = "pnpm-lock.yaml"
approved_at = "2026-06-22T19:15:00Z"
"#,
    )
    .expect("config");

    let workspace_id = WorkspaceId::parse("wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N").unwrap();
    let encrypted_bytes = seal_remote_file_pack(
        "pnpm-lock.yaml".to_owned(),
        b"lockfileVersion: '9.0'\n".to_vec(),
    );
    let key_store = FallbackFileStore::open(
        &key_store_path,
        FallbackAccess::UserConfirmed,
        FileFallbackKey::from([9_u8; 32]),
    )
    .expect("fallback key store opens");
    key_store
        .put(
            "content-key:wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N:scp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N:generation:1",
            &[42_u8; 32],
        )
        .expect("content key stored");
    let db = JournalDb::open(&state_dir.join("cordal.sqlite3")).expect("db opens");
    db.store_sync_cursor(&workspace_id, "cur_00000000000000000000000000")
        .expect("cursor stored");

    let server = WatchRemoteApplyServer::new(encrypted_bytes);
    let path = format!(
        "{}:{}",
        bin_dir.display(),
        std::env::var("PATH").unwrap_or_default()
    );
    cordal_with_test_key_store(&key_store_path)
        .env("PATH", path)
        .args([
            "watch",
            root.as_str(),
            "--state-dir",
            state_dir.as_str(),
            "--once",
            "--auth-token",
            "mock_user_watch_remote",
            "--api-base-url",
            server.url(),
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("remote objects downloaded: 1"))
        .stdout(predicate::str::contains(
            "dependency repair: ran 1 approved command(s)",
        ))
        .stdout(predicate::str::contains("pnpm-lock.yaml").not())
        .stdout(predicate::str::contains("pnpm install ran").not());

    assert_eq!(
        std::fs::read_to_string(root.join("pnpm-lock.yaml")).expect("lockfile applied"),
        "lockfileVersion: '9.0'\n"
    );
    assert_eq!(
        std::fs::read_to_string(&repair_marker).expect("repair marker"),
        "pnpm install ran\n"
    );
    assert!(root.join("node_modules/generated-by-fake-pnpm").exists());
    let requests = server.requests();
    assert_eq!(requests.len(), 4);
    assert!(!requests.join("\n").contains("pnpm-lock.yaml"));
    assert!(!requests.join("\n").contains("pnpm install ran"));
}

#[test]
fn watch_once_preserves_local_file_when_remote_manifest_conflicts_without_plaintext_leaks() {
    let temp = tempdir().expect("tempdir");
    let root = Utf8PathBuf::from_path_buf(temp.path().join("conflict-device")).expect("utf8 path");
    let state_dir = Utf8PathBuf::from_path_buf(temp.path().join("state")).expect("utf8 state");
    let key_store_path = temp.path().join("cordal-fallback-keys.json");
    std::fs::create_dir_all(root.join("src")).expect("src dir");
    std::fs::write(
        root.join(".cordal.toml"),
        r#"workspace_id = "wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N"
device_id = "dev_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N"
scope_id = "scp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N"
mode = "single_project"
"#,
    )
    .expect("config");
    std::fs::write(
        root.join("src/remote.ts"),
        "export const localSecret = 'postgres://local-secret';\n",
    )
    .expect("local file");

    let workspace_id = WorkspaceId::parse("wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N").unwrap();
    let db = JournalDb::open(&state_dir.join("cordal.sqlite3")).expect("db opens");
    db.store_sync_cursor(&workspace_id, "cur_00000000000000000000000000")
        .expect("cursor stored");

    let key_store = FallbackFileStore::open(
        &key_store_path,
        FallbackAccess::UserConfirmed,
        FileFallbackKey::from([9_u8; 32]),
    )
    .expect("fallback key store opens");
    key_store
        .put(
            "content-key:wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N:scp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N:generation:1",
            &[42_u8; 32],
        )
        .expect("content key stored");

    let server = WatchUploadThenRemoteApplyServer::new(seal_remote_file_pack(
        "src/remote.ts".to_owned(),
        b"export const remoteSecret = 'postgres://remote-secret';\n".to_vec(),
    ));

    cordal_with_test_key_store(&key_store_path)
        .args([
            "watch",
            root.as_str(),
            "--state-dir",
            state_dir.as_str(),
            "--once",
            "--auth-token",
            "mock_user_watch_conflict",
            "--api-base-url",
            server.url(),
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("watch: once"))
        .stdout(predicate::str::contains(
            "cloud upload: encrypted objects uploaded",
        ))
        .stdout(predicate::str::contains("remote objects downloaded: 1"))
        .stdout(predicate::str::contains(
            "remote manifest: applied generation 1",
        ))
        .stdout(predicate::str::contains("pending entries: 0"))
        .stdout(predicate::str::contains("postgres://local-secret").not())
        .stdout(predicate::str::contains("postgres://remote-secret").not())
        .stdout(predicate::str::contains("src/remote.ts").not())
        .stdout(predicate::str::contains("conflict-device").not());

    assert_eq!(
        std::fs::read_to_string(root.join("src/remote.ts")).expect("local preserved"),
        "export const localSecret = 'postgres://local-secret';\n"
    );
    let conflict_path = conflict_file_path(
        &Utf8PathBuf::from("src/remote.ts"),
        ConflictSide::Remote,
        "dev_01K8Z7VP8Y8H3Y0DXR4Y7K4F6P",
        1,
    );
    assert_eq!(
        std::fs::read_to_string(root.join(&conflict_path)).expect("remote conflict copy"),
        "export const remoteSecret = 'postgres://remote-secret';\n"
    );
    let conflicts =
        std::fs::read_to_string(root.join(".cordal/conflicts.json")).expect("conflicts written");
    assert!(conflicts.contains("same_parent_divergent_edits"));
    assert!(conflicts.contains("obj_01K8Z7VP8Y8H3Y0DXR4Y7K4F6P"));
    assert!(!conflicts.contains("postgres://local-secret"));
    assert!(!conflicts.contains("postgres://remote-secret"));

    let requests = server.requests();
    assert!(
        requests
            .iter()
            .any(|request| request.contains("POST /v1/grants/upload HTTP/1.1"))
    );
    assert!(
        requests
            .iter()
            .any(|request| request.contains("POST /v1/grants/download HTTP/1.1"))
    );
    assert!(!requests.join("\n").contains("postgres://local-secret"));
    assert!(!requests.join("\n").contains("postgres://remote-secret"));
    assert!(!requests.join("\n").contains("src/remote.ts"));
}

#[test]
fn watch_foreground_loop_can_be_bounded_for_smoke_tests() {
    let temp = tempdir().expect("tempdir");
    let root = Utf8PathBuf::from_path_buf(temp.path().join("secret-project")).expect("utf8 path");
    let state_dir = Utf8PathBuf::from_path_buf(temp.path().join("state")).expect("utf8 state");
    std::fs::create_dir_all(&root).expect("workspace dir");
    std::fs::write(
        root.join(".cordal.toml"),
        r#"workspace_id = "wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N"
device_id = "dev_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N"
scope_id = "scp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N"
mode = "single_project"
"#,
    )
    .expect("config");
    std::fs::write(root.join(".env"), "DATABASE_URL=postgres://secret").expect("env");

    Command::cargo_bin("cordal")
        .expect("cordal binary exists")
        .args([
            "watch",
            root.as_str(),
            "--state-dir",
            state_dir.as_str(),
            "--poll-interval-ms",
            "1",
            "--max-iterations",
            "2",
            "--disable-websocket",
            "--no-cloud-sync",
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("watch: foreground"))
        .stdout(predicate::str::contains(
            "event transport: polling fallback",
        ))
        .stdout(predicate::str::contains("polling fallback: active"))
        .stdout(predicate::str::contains("filesystem watcher: active"))
        .stdout(predicate::str::contains("scan iterations: 2"))
        .stdout(predicate::str::contains("journaled entries: 1"))
        .stdout(predicate::str::contains("pending entries: 1"))
        .stdout(predicate::str::contains("DATABASE_URL").not())
        .stdout(predicate::str::contains("postgres://secret").not())
        .stdout(predicate::str::contains("secret-project").not())
        .stdout(predicate::str::contains(".env").not());
}

#[test]
fn watch_foreground_live_websocket_wakes_remote_apply_before_poll_interval() {
    let temp = tempdir().expect("tempdir");
    let root =
        Utf8PathBuf::from_path_buf(temp.path().join("live-wakeup-device")).expect("utf8 path");
    let state_dir = Utf8PathBuf::from_path_buf(temp.path().join("state")).expect("utf8 state");
    let key_store_path = temp.path().join("cordal-fallback-keys.json");
    std::fs::create_dir_all(&root).expect("workspace dir");
    std::fs::write(
        root.join(".cordal.toml"),
        r#"workspace_id = "wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N"
device_id = "dev_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N"
scope_id = "scp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N"
mode = "single_project"
"#,
    )
    .expect("config");

    let workspace_id = WorkspaceId::parse("wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N").unwrap();
    let db = JournalDb::open(&state_dir.join("cordal.sqlite3")).expect("db opens");
    db.store_sync_cursor(&workspace_id, "cur_00000000000000000000000000")
        .expect("cursor stored");

    let key_store = FallbackFileStore::open(
        &key_store_path,
        FallbackAccess::UserConfirmed,
        FileFallbackKey::from([9_u8; 32]),
    )
    .expect("fallback key store opens");
    key_store
        .put(
            "content-key:wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N:scp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N:generation:1",
            &[42_u8; 32],
        )
        .expect("content key stored");

    let server = WatchLiveWakeupServer::new(seal_remote_file_pack(
        "src/live.ts".to_owned(),
        b"export const liveSecret = 'postgres://live-secret';\n".to_vec(),
    ));
    let mut child = ProcessCommand::new(assert_cmd::cargo::cargo_bin("cordal"))
        .args([
            "watch",
            root.as_str(),
            "--state-dir",
            state_dir.as_str(),
            "--poll-interval-ms",
            "60000",
            "--max-iterations",
            "2",
            "--auth-token",
            "mock_user_watch_live",
            "--api-base-url",
            server.url(),
        ])
        .env("CORDAL_SECURE_STORE_FALLBACK_PATH", &key_store_path)
        .env(
            "CORDAL_SECURE_STORE_FALLBACK_KEY_HEX",
            TEST_FALLBACK_KEY_HEX,
        )
        .env("CORDAL_SECURE_STORE_FALLBACK_CONFIRM", "1")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("cordal watch starts");

    let applied_path = root.join("src/live.ts");
    let started = Instant::now();
    while !applied_path.exists() && started.elapsed() < Duration::from_secs(5) {
        if let Some(status) = child.try_wait().expect("child status") {
            let output = child.wait_with_output().expect("child output");
            panic!(
                "cordal watch exited before live remote apply with {status}\nstdout:\n{}\nstderr:\n{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
        }
        thread::sleep(Duration::from_millis(100));
    }
    if !applied_path.exists() {
        let _ = child.kill();
        let output = child.wait_with_output().expect("child output");
        panic!(
            "live WebSocket event did not wake remote apply before poll interval\nstdout:\n{}\nstderr:\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    }

    let mut exited = false;
    let exit_started = Instant::now();
    while exit_started.elapsed() < Duration::from_secs(5) {
        if child.try_wait().expect("child status").is_some() {
            exited = true;
            break;
        }
        thread::sleep(Duration::from_millis(100));
    }
    if !exited {
        let _ = child.kill();
    }
    let output = child.wait_with_output().expect("child output");
    assert!(
        output.status.success(),
        "cordal watch failed\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("watch: foreground"));
    assert!(stdout.contains("remote objects downloaded: 1"));
    assert!(stdout.contains("remote manifest: applied generation 1"));
    assert!(!stdout.contains("postgres://live-secret"));
    assert!(!stdout.contains("src/live.ts"));

    let applied = std::fs::read_to_string(&applied_path).expect("remote file applied");
    assert_eq!(
        applied,
        "export const liveSecret = 'postgres://live-secret';\n"
    );
    let requests = server.requests();
    assert!(
        requests.iter().any(|request| request.contains(
            "GET /v1/workspaces/wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N/events/live?deviceId=dev_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N HTTP/1.1"
        )),
        "live WebSocket request was not observed: {requests:?}"
    );
    assert!(
        requests.iter().any(|request| request.contains(
            "GET /v1/workspaces/wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N/events?deviceId=dev_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N&cursor=cur_00000000000000000000000000 HTTP/1.1"
        )),
        "polling apply request was not observed: {requests:?}"
    );
    assert!(!requests.join("\n").contains("postgres://live-secret"));
    assert!(!requests.join("\n").contains("src/live.ts"));
}

#[test]
fn watch_foreground_live_reconnect_wakes_poll_for_gap_event() {
    let temp = tempdir().expect("tempdir");
    let root =
        Utf8PathBuf::from_path_buf(temp.path().join("live-reconnect-device")).expect("utf8 path");
    let state_dir = Utf8PathBuf::from_path_buf(temp.path().join("state")).expect("utf8 state");
    let key_store_path = temp.path().join("cordal-fallback-keys.json");
    std::fs::create_dir_all(&root).expect("workspace dir");
    std::fs::write(
        root.join(".cordal.toml"),
        r#"workspace_id = "wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N"
device_id = "dev_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N"
scope_id = "scp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N"
mode = "single_project"
"#,
    )
    .expect("config");

    let workspace_id = WorkspaceId::parse("wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N").unwrap();
    let db = JournalDb::open(&state_dir.join("cordal.sqlite3")).expect("db opens");
    db.store_sync_cursor(&workspace_id, "cur_00000000000000000000000000")
        .expect("cursor stored");

    let key_store = FallbackFileStore::open(
        &key_store_path,
        FallbackAccess::UserConfirmed,
        FileFallbackKey::from([9_u8; 32]),
    )
    .expect("fallback key store opens");
    key_store
        .put(
            "content-key:wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N:scp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N:generation:1",
            &[42_u8; 32],
        )
        .expect("content key stored");

    let server = WatchLiveReconnectGapServer::new(seal_remote_file_pack(
        "src/reconnect.ts".to_owned(),
        b"export const reconnectSecret = 'redis://gap-secret';\n".to_vec(),
    ));
    let mut child = ProcessCommand::new(assert_cmd::cargo::cargo_bin("cordal"))
        .args([
            "watch",
            root.as_str(),
            "--state-dir",
            state_dir.as_str(),
            "--poll-interval-ms",
            "60000",
            "--max-iterations",
            "4",
            "--auth-token",
            "mock_user_watch_live_reconnect",
            "--api-base-url",
            server.url(),
        ])
        .env("CORDAL_SECURE_STORE_FALLBACK_PATH", &key_store_path)
        .env(
            "CORDAL_SECURE_STORE_FALLBACK_KEY_HEX",
            TEST_FALLBACK_KEY_HEX,
        )
        .env("CORDAL_SECURE_STORE_FALLBACK_CONFIRM", "1")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("cordal watch starts");

    let applied_path = root.join("src/reconnect.ts");
    let started = Instant::now();
    while !applied_path.exists() && started.elapsed() < Duration::from_secs(5) {
        if let Some(status) = child.try_wait().expect("child status") {
            let output = child.wait_with_output().expect("child output");
            panic!(
                "cordal watch exited before reconnect-gap remote apply with {status}\nstdout:\n{}\nstderr:\n{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
        }
        thread::sleep(Duration::from_millis(100));
    }
    if !applied_path.exists() {
        let _ = child.kill();
        let output = child.wait_with_output().expect("child output");
        panic!(
            "live WebSocket reconnect did not wake missed-event poll before poll interval\nstdout:\n{}\nstderr:\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    }

    let _ = child.kill();
    let output = child.wait_with_output().expect("child output");
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(!stdout.contains("redis://gap-secret"));
    assert!(!stdout.contains("src/reconnect.ts"));

    let applied = std::fs::read_to_string(&applied_path).expect("remote file applied");
    assert_eq!(
        applied,
        "export const reconnectSecret = 'redis://gap-secret';\n"
    );
    let requests = server.requests();
    assert!(
        requests
            .iter()
            .filter(|request| request.contains("/events/live?"))
            .count()
            >= 2,
        "expected reconnecting live WebSocket requests: {requests:?}"
    );
    assert!(
        requests
            .iter()
            .filter(|request| request.contains("/events?"))
            .count()
            >= 2,
        "expected initial and reconnect-woken event polls: {requests:?}"
    );
    assert!(!requests.join("\n").contains("redis://gap-secret"));
    assert!(!requests.join("\n").contains("src/reconnect.ts"));
}

#[test]
fn doctor_redacted_excludes_paths_env_tokens_and_key_material() {
    let temp = tempdir().expect("tempdir");
    let root = Utf8PathBuf::from_path_buf(temp.path().join("secret-project")).expect("utf8 path");
    std::fs::create_dir_all(root.join(".cordal")).expect("state dir");
    std::fs::write(
        root.join(".cordal.toml"),
        "mode = \"single_project\"\n\n[dependency_repair]\nauto_run = false\napproved = []\n",
    )
    .expect("config");
    std::fs::write(
        root.join(".env"),
        "DATABASE_URL=postgres://secret\nOPENAI_API_KEY=sk-proj-secret\n",
    )
    .expect("env");
    std::fs::write(
        root.join(".cordal/conflicts.json"),
        r#"[
  {
    "id": "cfl_00000000000000000000000003",
    "kind": "same_parent_divergent_edits",
    "status": "unresolved",
    "relativePath": ".env",
    "local": {
      "fileId": "env_1",
      "relativePath": ".env",
      "contentRef": "obj_local_env",
      "logicalVersion": 2,
      "parentVersion": 1,
      "lastWriterDeviceId": "dev_local",
      "change": "present"
    },
    "remote": {
      "fileId": "env_1",
      "relativePath": ".env",
      "contentRef": "obj_remote_env",
      "logicalVersion": 3,
      "parentVersion": 1,
      "lastWriterDeviceId": "dev_remote",
      "change": "present"
    },
    "resolution": null
  }
]"#,
    )
    .expect("conflict fixture");

    Command::cargo_bin("cordal")
        .expect("cordal binary exists")
        .args(["doctor", root.as_str(), "--redacted"])
        .assert()
        .success()
        .stdout(predicate::str::contains("doctor: ok"))
        .stdout(predicate::str::contains("redaction: enabled"))
        .stdout(predicate::str::contains("watched root: [redacted]"))
        .stdout(predicate::str::contains("unresolved conflicts: 1"))
        .stdout(predicate::str::contains(root.as_str()).not())
        .stdout(predicate::str::contains("secret-project").not())
        .stdout(predicate::str::contains(".env").not())
        .stdout(predicate::str::contains("DATABASE_URL").not())
        .stdout(predicate::str::contains("OPENAI_API_KEY").not())
        .stdout(predicate::str::contains("sk-proj-secret").not())
        .stdout(predicate::str::contains("obj_local_env").not())
        .stdout(predicate::str::contains("recovery phrase").not())
        .stdout(predicate::str::contains("raw key").not());
}

#[test]
fn init_prompts_for_workspace_mode_and_dependency_repair_when_flags_are_omitted() {
    let temp = tempdir().expect("tempdir");
    let root = Utf8PathBuf::from_path_buf(temp.path().join("projects")).expect("utf8 path");
    let key_store_path = temp.path().join("cordal-fallback-keys.json");
    std::fs::create_dir_all(&root).expect("workspace dir");

    cordal_with_test_key_store(&key_store_path)
        .args(["init", root.as_str()])
        .write_stdin("2\ny\n")
        .assert()
        .success()
        .stdout(predicate::str::contains("workspace mode"))
        .stdout(predicate::str::contains("dependency repair"))
        .stdout(predicate::str::contains("initialized:"));

    let config = std::fs::read_to_string(root.join(".cordal.toml")).expect("config");
    assert!(config.contains("mode = \"projects_folder\""));
    assert!(config.contains("auto_run = true"));
    assert!(!config.contains("content-key:"));
}

#[test]
fn init_refuses_to_overwrite_existing_config_without_force() {
    let temp = tempdir().expect("tempdir");
    let root = Utf8PathBuf::from_path_buf(temp.path().join("workspace")).expect("utf8 path");
    std::fs::create_dir_all(&root).expect("workspace dir");
    std::fs::write(root.join(".cordal.toml"), "mode = \"projects_folder\"\n")
        .expect("existing config");

    Command::cargo_bin("cordal")
        .expect("cordal binary exists")
        .args([
            "init",
            root.as_str(),
            "--mode",
            "single-project",
            "--dependency-repair",
            "manual",
        ])
        .assert()
        .failure()
        .stderr(predicate::str::contains(".cordal.toml already exists"));

    assert_eq!(
        std::fs::read_to_string(root.join(".cordal.toml")).expect("existing config"),
        "mode = \"projects_folder\"\n"
    );
}

#[test]
fn conflicts_cli_lists_shows_and_marks_resolution_without_leaking_file_contents() {
    let temp = tempdir().expect("tempdir");
    let root = Utf8PathBuf::from_path_buf(temp.path().join("workspace")).expect("utf8 path");
    std::fs::create_dir_all(root.join(".cordal")).expect("state dir");
    std::fs::write(
        root.join(".cordal/conflicts.json"),
        r#"[
  {
    "id": "cfl_00000000000000000000000001",
    "kind": "same_parent_divergent_edits",
    "status": "unresolved",
    "relativePath": "src/app.rs",
    "local": {
      "fileId": "file_1",
      "relativePath": "src/app.rs",
      "contentRef": "obj_local",
      "logicalVersion": 2,
      "parentVersion": 1,
      "lastWriterDeviceId": "dev_local",
      "change": "present"
    },
    "remote": {
      "fileId": "file_1",
      "relativePath": "src/app.rs",
      "contentRef": "obj_remote",
      "logicalVersion": 3,
      "parentVersion": 1,
      "lastWriterDeviceId": "dev_remote",
      "change": "present"
    },
    "resolution": null
  }
]"#,
    )
    .expect("conflict fixture");

    Command::cargo_bin("cordal")
        .expect("cordal binary exists")
        .args(["conflicts", "list", root.as_str()])
        .assert()
        .success()
        .stdout(predicate::str::contains("cfl_00000000000000000000000001"))
        .stdout(predicate::str::contains("same_parent_divergent_edits"))
        .stdout(predicate::str::contains("DATABASE_URL").not());

    Command::cargo_bin("cordal")
        .expect("cordal binary exists")
        .args([
            "conflicts",
            "show",
            root.as_str(),
            "cfl_00000000000000000000000001",
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("path: src/app.rs"))
        .stdout(predicate::str::contains("local object: obj_local"))
        .stdout(predicate::str::contains("remote object: obj_remote"));

    Command::cargo_bin("cordal")
        .expect("cordal binary exists")
        .args([
            "conflicts",
            "keep-remote",
            root.as_str(),
            "cfl_00000000000000000000000001",
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains(
            "resolved: cfl_00000000000000000000000001",
        ));

    let updated = std::fs::read_to_string(root.join(".cordal/conflicts.json")).expect("updated");
    assert!(updated.contains("\"status\": \"resolved\""));
    assert!(updated.contains("\"resolution\": \"keep_remote\""));
}

#[test]
fn deps_status_blocks_approved_repair_when_lockfile_is_conflicted() {
    let temp = tempdir().expect("tempdir");
    let root = Utf8PathBuf::from_path_buf(temp.path().join("workspace")).expect("utf8 path");
    std::fs::create_dir_all(root.join(".cordal")).expect("state dir");
    std::fs::write(root.join("pnpm-lock.yaml"), "lockfileVersion: 9\n").expect("lockfile");
    std::fs::write(
        root.join(".cordal.toml"),
        r#"mode = "single_project"

[dependency_repair]
auto_run = true

[[dependency_repair.approved]]
command = "pnpm install"
lockfile_pattern = "pnpm-lock.yaml"
approved_at = "2026-06-19T20:00:00Z"
"#,
    )
    .expect("config");
    std::fs::write(
        root.join(".cordal/conflicts.json"),
        r#"[
  {
    "id": "cfl_00000000000000000000000002",
    "kind": "same_parent_divergent_edits",
    "status": "unresolved",
    "relativePath": "pnpm-lock.yaml",
    "local": {
      "fileId": "lock_1",
      "relativePath": "pnpm-lock.yaml",
      "contentRef": "obj_local_lock",
      "logicalVersion": 2,
      "parentVersion": 1,
      "lastWriterDeviceId": "dev_local",
      "change": "present"
    },
    "remote": {
      "fileId": "lock_1",
      "relativePath": "pnpm-lock.yaml",
      "contentRef": "obj_remote_lock",
      "logicalVersion": 3,
      "parentVersion": 1,
      "lastWriterDeviceId": "dev_remote",
      "change": "present"
    },
    "resolution": null
  }
]"#,
    )
    .expect("conflict fixture");

    Command::cargo_bin("cordal")
        .expect("cordal binary exists")
        .args(["deps", "status", root.as_str()])
        .assert()
        .success()
        .stdout(predicate::str::contains(
            "blocked: pnpm-lock.yaml has unresolved conflict; repair skipped",
        ))
        .stdout(predicate::str::contains("ready: pnpm-lock.yaml").not())
        .stdout(predicate::str::contains("obj_local_lock").not())
        .stdout(predicate::str::contains("obj_remote_lock").not());
}

#[test]
fn deps_run_dry_run_reports_approved_repair_without_running_install() {
    let temp = tempdir().expect("tempdir");
    let root = Utf8PathBuf::from_path_buf(temp.path().join("workspace")).expect("utf8 path");
    std::fs::create_dir_all(root.join(".cordal")).expect("state dir");
    std::fs::write(root.join("pnpm-lock.yaml"), "lockfileVersion: 9\n").expect("lockfile");
    std::fs::write(
        root.join(".cordal.toml"),
        r#"mode = "single_project"

[dependency_repair]
auto_run = true

[[dependency_repair.approved]]
command = "pnpm install"
lockfile_pattern = "pnpm-lock.yaml"
approved_at = "2026-06-19T20:00:00Z"
"#,
    )
    .expect("config");

    Command::cargo_bin("cordal")
        .expect("cordal binary exists")
        .args(["deps", "run", root.as_str(), "--dry-run"])
        .assert()
        .success()
        .stdout(predicate::str::contains("would run: pnpm install"))
        .stdout(predicate::str::contains("DATABASE_URL").not());

    assert!(
        !root.join("node_modules").exists(),
        "dry-run must not execute pnpm install"
    );
}

#[test]
fn deps_status_reports_changed_dependency_approval_without_leaking_old_command() {
    let temp = tempdir().expect("tempdir");
    let root = Utf8PathBuf::from_path_buf(temp.path().join("workspace")).expect("utf8 path");
    std::fs::create_dir_all(root.join(".cordal")).expect("state dir");
    std::fs::write(root.join("pnpm-lock.yaml"), "lockfileVersion: 9\n").expect("lockfile");
    std::fs::write(
        root.join(".cordal.toml"),
        r#"mode = "single_project"

[dependency_repair]
auto_run = true

[[dependency_repair.approved]]
command = "echo DATABASE_URL"
lockfile_pattern = "pnpm-lock.yaml"
approved_at = "2026-06-19T20:00:00Z"
"#,
    )
    .expect("config");

    Command::cargo_bin("cordal")
        .expect("cordal binary exists")
        .args(["deps", "status", root.as_str()])
        .assert()
        .success()
        .stdout(predicate::str::contains(
            "stale: pnpm-lock.yaml -> pnpm install; approved command changed; reapproval required",
        ))
        .stdout(predicate::str::contains("ready: pnpm-lock.yaml").not())
        .stdout(predicate::str::contains("DATABASE_URL").not());
}

#[test]
fn deps_run_dry_run_requires_reapproval_when_dependency_command_changed() {
    let temp = tempdir().expect("tempdir");
    let root = Utf8PathBuf::from_path_buf(temp.path().join("workspace")).expect("utf8 path");
    std::fs::create_dir_all(root.join(".cordal")).expect("state dir");
    std::fs::write(root.join("pnpm-lock.yaml"), "lockfileVersion: 9\n").expect("lockfile");
    std::fs::write(
        root.join(".cordal.toml"),
        r#"mode = "single_project"

[dependency_repair]
auto_run = true

[[dependency_repair.approved]]
command = "echo DATABASE_URL"
lockfile_pattern = "pnpm-lock.yaml"
approved_at = "2026-06-19T20:00:00Z"
"#,
    )
    .expect("config");

    Command::cargo_bin("cordal")
        .expect("cordal binary exists")
        .args(["deps", "run", root.as_str(), "--dry-run"])
        .assert()
        .success()
        .stdout(predicate::str::contains(
            "stale: pnpm-lock.yaml -> pnpm install; approved command changed; reapproval required",
        ))
        .stdout(predicate::str::contains("would run: pnpm install").not())
        .stdout(predicate::str::contains("DATABASE_URL").not());
}

#[test]
fn deps_approve_refreshes_changed_dependency_command_without_leaking_old_command() {
    let temp = tempdir().expect("tempdir");
    let root = Utf8PathBuf::from_path_buf(temp.path().join("workspace")).expect("utf8 path");
    std::fs::create_dir_all(root.join(".cordal")).expect("state dir");
    std::fs::write(root.join("pnpm-lock.yaml"), "lockfileVersion: 9\n").expect("lockfile");
    std::fs::write(
        root.join(".cordal.toml"),
        r#"mode = "single_project"

[dependency_repair]
auto_run = true

[[dependency_repair.approved]]
command = "echo DATABASE_URL"
lockfile_pattern = "pnpm-lock.yaml"
approved_at = "2026-06-19T20:00:00Z"

[future]
unknown = "kept"
"#,
    )
    .expect("config");

    Command::cargo_bin("cordal")
        .expect("cordal binary exists")
        .args([
            "deps",
            "approve",
            root.as_str(),
            "--lockfile",
            "pnpm-lock.yaml",
            "--command",
            "pnpm install",
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains(
            "approved dependency repair: pnpm-lock.yaml -> pnpm install",
        ))
        .stdout(predicate::str::contains("DATABASE_URL").not());

    let config = std::fs::read_to_string(root.join(".cordal.toml")).expect("config");
    assert!(config.contains("command = \"pnpm install\""));
    assert!(config.contains("lockfile_pattern = \"pnpm-lock.yaml\""));
    assert!(config.contains("[future]"));
    assert!(config.contains("unknown = \"kept\""));
    assert!(!config.contains("echo DATABASE_URL"));

    Command::cargo_bin("cordal")
        .expect("cordal binary exists")
        .args(["deps", "run", root.as_str(), "--dry-run"])
        .assert()
        .success()
        .stdout(predicate::str::contains("would run: pnpm install"))
        .stdout(predicate::str::contains("reapproval required").not())
        .stdout(predicate::str::contains("DATABASE_URL").not());
}

#[test]
fn deps_approve_enables_automatic_repair_from_manual_mode() {
    let temp = tempdir().expect("tempdir");
    let root = Utf8PathBuf::from_path_buf(temp.path().join("workspace")).expect("utf8 path");
    std::fs::create_dir_all(root.join(".cordal")).expect("state dir");
    std::fs::write(root.join("pnpm-lock.yaml"), "lockfileVersion: 9\n").expect("lockfile");
    std::fs::write(
        root.join(".cordal.toml"),
        r#"mode = "single_project"

[dependency_repair]
auto_run = false
approved = []
"#,
    )
    .expect("config");

    Command::cargo_bin("cordal")
        .expect("cordal binary exists")
        .args([
            "deps",
            "approve",
            root.as_str(),
            "--lockfile",
            "pnpm-lock.yaml",
            "--command",
            "pnpm install",
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains(
            "approved dependency repair: pnpm-lock.yaml -> pnpm install",
        ));

    let config = std::fs::read_to_string(root.join(".cordal.toml")).expect("config");
    assert!(config.contains("auto_run = true"));

    Command::cargo_bin("cordal")
        .expect("cordal binary exists")
        .args(["deps", "run", root.as_str(), "--dry-run"])
        .assert()
        .success()
        .stdout(predicate::str::contains("would run: pnpm install"))
        .stdout(predicate::str::contains("stale: pnpm-lock.yaml").not());
}

#[test]
fn deps_approve_rejects_commands_that_do_not_match_detected_lockfile() {
    let temp = tempdir().expect("tempdir");
    let root = Utf8PathBuf::from_path_buf(temp.path().join("workspace")).expect("utf8 path");
    std::fs::create_dir_all(root.join(".cordal")).expect("state dir");
    std::fs::write(root.join("pnpm-lock.yaml"), "lockfileVersion: 9\n").expect("lockfile");
    std::fs::write(
        root.join(".cordal.toml"),
        r#"mode = "single_project"

[dependency_repair]
auto_run = true
approved = []
"#,
    )
    .expect("config");

    Command::cargo_bin("cordal")
        .expect("cordal binary exists")
        .args([
            "deps",
            "approve",
            root.as_str(),
            "--lockfile",
            "pnpm-lock.yaml",
            "--command",
            "npm install",
        ])
        .assert()
        .failure()
        .stderr(predicate::str::contains(
            "approval must match detected command for pnpm-lock.yaml",
        ));

    let config = std::fs::read_to_string(root.join(".cordal.toml")).expect("config");
    assert!(!config.contains("npm install"));
}

struct TestServer {
    url: String,
    join: thread::JoinHandle<String>,
}

struct JoinEnvelopeServer {
    url: String,
    join: thread::JoinHandle<Vec<String>>,
}

struct JoinEmptyEnvelopeServer {
    url: String,
    join: thread::JoinHandle<Vec<String>>,
}

struct PublishEnvelopeServer {
    url: String,
    join: thread::JoinHandle<Vec<String>>,
}

struct OwnedResponseServer {
    url: String,
    join: thread::JoinHandle<String>,
}

struct RecoveryRestoreRegisterDeviceServer {
    url: String,
    join: thread::JoinHandle<Vec<String>>,
}

struct RevokeRotateServer {
    url: String,
    join: thread::JoinHandle<Vec<String>>,
}

struct WatchCloudSyncServer {
    url: String,
    join: thread::JoinHandle<Vec<String>>,
}

struct WatchRemoteApplyServer {
    url: String,
    join: thread::JoinHandle<Vec<String>>,
}

struct WatchNoEventServer {
    url: String,
    join: thread::JoinHandle<Vec<String>>,
}

struct WatchUploadThenRemoteApplyServer {
    url: String,
    join: thread::JoinHandle<Vec<String>>,
}

struct WatchLiveWakeupServer {
    url: String,
    join: thread::JoinHandle<Vec<String>>,
}

struct WatchLiveReconnectGapServer {
    url: String,
    join: thread::JoinHandle<Vec<String>>,
}

impl WatchCloudSyncServer {
    fn new() -> Self {
        Self::new_for_generation(0, 1, None)
    }

    fn new_for_generation(
        parent_generation: u64,
        next_generation: u64,
        expected_cursor: Option<&'static str>,
    ) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind watch sync server");
        let url = format!("http://{}", listener.local_addr().expect("local addr"));
        let server_url = url.clone();
        let join = thread::spawn(move || {
            let mut requests = Vec::new();

            let (mut upload_stream, _) = listener.accept().expect("accept upload grant");
            let upload_request = read_http_request(&mut upload_stream);
            let upload_json: serde_json::Value =
                serde_json::from_str(http_request_body(&upload_request))
                    .expect("upload request body parses");
            let object_ids = upload_json
                .get("objects")
                .and_then(serde_json::Value::as_array)
                .expect("upload objects")
                .iter()
                .map(|object| {
                    object
                        .get("objectId")
                        .and_then(serde_json::Value::as_str)
                        .expect("object id")
                        .to_owned()
                })
                .collect::<Vec<_>>();
            let grant_objects = object_ids
                .iter()
                .map(|object_id| {
                    serde_json::json!({
                        "objectId": object_id,
                        "putUrl": format!("{server_url}/r2/{object_id}"),
                        "requiredHeaders": { "content-type": "application/octet-stream" }
                    })
                })
                .collect::<Vec<_>>();
            let upload_response = serde_json::json!({
                "uploadBatchId": "upl_watch_once",
                "expiresAt": "2026-06-20T12:00:00Z",
                "objects": grant_objects
            })
            .to_string();
            write_json_response(&mut upload_stream, 200, &upload_response);
            requests.push(upload_request);

            for expected_object_id in &object_ids {
                let (mut put_stream, _) = listener.accept().expect("accept r2 put");
                let put_request = read_http_request(&mut put_stream);
                assert!(
                    put_request.contains(&format!("PUT /r2/{expected_object_id} HTTP/1.1")),
                    "unexpected R2 PUT request: {put_request}"
                );
                write_json_response(&mut put_stream, 200, "{}");
                requests.push(put_request);
            }

            let (mut commit_stream, _) = listener.accept().expect("accept manifest commit");
            let commit_request = read_http_request(&mut commit_stream);
            assert!(
                commit_request.contains(&format!("\"parentGeneration\":{parent_generation}")),
                "unexpected manifest parent generation: {commit_request}"
            );
            assert!(
                commit_request.contains(&format!("\"nextGeneration\":{next_generation}")),
                "unexpected manifest next generation: {commit_request}"
            );
            let commit_response = serde_json::json!({
                "ok": true,
                "generation": next_generation
            })
            .to_string();
            write_json_response(&mut commit_stream, 200, &commit_response);
            requests.push(commit_request);

            let (mut events_stream, _) = listener.accept().expect("accept event poll");
            let events_request = read_http_request(&mut events_stream);
            let expected_events_path = match expected_cursor {
                Some(cursor) => format!(
                    "GET /v1/workspaces/wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N/events?deviceId=dev_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N&cursor={cursor} HTTP/1.1"
                ),
                None => "GET /v1/workspaces/wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N/events?deviceId=dev_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N HTTP/1.1".to_owned(),
            };
            assert!(
                events_request.contains(&expected_events_path),
                "unexpected event poll request: {events_request}"
            );
            let next_cursor = format!("cur_{next_generation:026}");
            let events_response = serde_json::json!({
                "cursor": next_cursor,
                "events": []
            })
            .to_string();
            write_json_response(&mut events_stream, 200, &events_response);
            requests.push(events_request);

            requests
        });
        Self { url, join }
    }

    fn url(&self) -> &str {
        &self.url
    }

    fn requests(self) -> Vec<String> {
        self.join.join().expect("watch sync server joined")
    }
}

impl WatchNoEventServer {
    fn new(expected_cursor: &'static str, response_cursor: &'static str) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind no-event server");
        let url = format!("http://{}", listener.local_addr().expect("local addr"));
        let join = thread::spawn(move || {
            let mut requests = Vec::new();
            let (mut events_stream, _) = listener.accept().expect("accept event poll");
            let events_request = read_http_request(&mut events_stream);
            assert!(
                events_request.contains(&format!(
                    "GET /v1/workspaces/wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N/events?deviceId=dev_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N&cursor={expected_cursor} HTTP/1.1"
                )),
                "unexpected event poll request: {events_request}"
            );
            let body = serde_json::json!({
                "cursor": response_cursor,
                "events": []
            })
            .to_string();
            write_json_response(&mut events_stream, 200, &body);
            requests.push(events_request);
            requests
        });
        Self { url, join }
    }

    fn url(&self) -> &str {
        &self.url
    }

    fn requests(self) -> Vec<String> {
        self.join.join().expect("no-event server joined")
    }
}

impl WatchRemoteApplyServer {
    fn new(encrypted_bytes: Vec<u8>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind remote apply server");
        let url = format!("http://{}", listener.local_addr().expect("local addr"));
        let server_url = url.clone();
        let join = thread::spawn(move || {
            let mut requests = Vec::new();

            let (mut events_stream, _) = listener.accept().expect("accept event poll");
            let events_request = read_http_request(&mut events_stream);
            assert!(
                events_request.contains(
                    "GET /v1/workspaces/wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N/events?deviceId=dev_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N&cursor=cur_00000000000000000000000000 HTTP/1.1"
                ),
                "unexpected event poll request: {events_request}"
            );
            write_json_response(
                &mut events_stream,
                200,
                r#"{"cursor":"cur_00000000000000000000000001","events":[{"type":"manifest_available","workspaceId":"wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N","manifestId":"man_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N","generation":1,"authorDeviceId":"dev_01K8Z7VP8Y8H3Y0DXR4Y7K4F6P"}]}"#,
            );
            requests.push(events_request);

            let (mut manifest_stream, _) = listener.accept().expect("accept manifest lookup");
            let manifest_request = read_http_request(&mut manifest_stream);
            assert!(
                manifest_request.contains(
                    "GET /v1/workspaces/wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N/manifests/man_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N HTTP/1.1"
                ),
                "unexpected manifest lookup request: {manifest_request}"
            );
            write_json_response(
                &mut manifest_stream,
                200,
                r#"{"manifestId":"man_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N","generation":1,"referencedObjectIds":["obj_01K8Z7VP8Y8H3Y0DXR4Y7K4F6P"]}"#,
            );
            requests.push(manifest_request);

            let (mut grant_stream, _) = listener.accept().expect("accept download grant");
            let grant_request = read_http_request(&mut grant_stream);
            assert!(
                grant_request.contains("POST /v1/grants/download HTTP/1.1"),
                "unexpected download grant request: {grant_request}"
            );
            let grant_body = serde_json::json!({
                "downloadBatchId": "dwl_watch_remote",
                "expiresAt": "2026-06-20T12:00:00Z",
                "objects": [{
                    "objectId": "obj_01K8Z7VP8Y8H3Y0DXR4Y7K4F6P",
                    "getUrl": format!("{server_url}/r2/obj_01K8Z7VP8Y8H3Y0DXR4Y7K4F6P")
                }]
            })
            .to_string();
            write_json_response(&mut grant_stream, 200, &grant_body);
            requests.push(grant_request);

            let (mut get_stream, _) = listener.accept().expect("accept r2 get");
            let get_request = read_http_request(&mut get_stream);
            assert!(
                get_request.contains("GET /r2/obj_01K8Z7VP8Y8H3Y0DXR4Y7K4F6P HTTP/1.1"),
                "unexpected R2 GET request: {get_request}"
            );
            write_json_response(
                &mut get_stream,
                200,
                std::str::from_utf8(&encrypted_bytes).expect("encrypted JSON utf8"),
            );
            requests.push(get_request);

            requests
        });

        Self { url, join }
    }

    fn url(&self) -> &str {
        &self.url
    }

    fn requests(self) -> Vec<String> {
        self.join.join().expect("remote apply server joined")
    }
}

impl WatchUploadThenRemoteApplyServer {
    fn new(encrypted_bytes: Vec<u8>) -> Self {
        let listener =
            TcpListener::bind("127.0.0.1:0").expect("bind upload then remote apply server");
        let url = format!("http://{}", listener.local_addr().expect("local addr"));
        let server_url = url.clone();
        let join = thread::spawn(move || {
            let mut requests = Vec::new();

            let (mut upload_stream, _) = listener.accept().expect("accept upload grant");
            let upload_request = read_http_request(&mut upload_stream);
            let upload_json: serde_json::Value =
                serde_json::from_str(http_request_body(&upload_request))
                    .expect("upload request body parses");
            let object_ids = upload_json
                .get("objects")
                .and_then(serde_json::Value::as_array)
                .expect("upload objects")
                .iter()
                .map(|object| {
                    object
                        .get("objectId")
                        .and_then(serde_json::Value::as_str)
                        .expect("object id")
                        .to_owned()
                })
                .collect::<Vec<_>>();
            let grant_objects = object_ids
                .iter()
                .map(|object_id| {
                    serde_json::json!({
                        "objectId": object_id,
                        "putUrl": format!("{server_url}/r2/{object_id}"),
                        "requiredHeaders": { "content-type": "application/octet-stream" }
                    })
                })
                .collect::<Vec<_>>();
            let upload_body = serde_json::json!({
                "uploadBatchId": "upl_watch_conflict",
                "expiresAt": "2026-06-20T12:00:00Z",
                "objects": grant_objects
            })
            .to_string();
            write_json_response(&mut upload_stream, 200, &upload_body);
            requests.push(upload_request);

            for expected_object_id in &object_ids {
                let (mut put_stream, _) = listener.accept().expect("accept r2 put");
                let put_request = read_http_request(&mut put_stream);
                assert!(
                    put_request.contains(&format!("PUT /r2/{expected_object_id} HTTP/1.1")),
                    "unexpected R2 PUT request: {put_request}"
                );
                write_json_response(&mut put_stream, 200, "{}");
                requests.push(put_request);
            }

            let (mut commit_stream, _) = listener.accept().expect("accept manifest commit");
            let commit_request = read_http_request(&mut commit_stream);
            write_json_response(&mut commit_stream, 200, r#"{"ok":true,"generation":1}"#);
            requests.push(commit_request);

            let (mut events_stream, _) = listener.accept().expect("accept event poll");
            let events_request = read_http_request(&mut events_stream);
            assert!(
                events_request.contains(
                    "GET /v1/workspaces/wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N/events?deviceId=dev_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N&cursor=cur_00000000000000000000000000 HTTP/1.1"
                ),
                "unexpected event poll request: {events_request}"
            );
            write_json_response(
                &mut events_stream,
                200,
                r#"{"cursor":"cur_00000000000000000000000001","events":[{"type":"manifest_available","workspaceId":"wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N","manifestId":"man_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N","generation":1,"authorDeviceId":"dev_01K8Z7VP8Y8H3Y0DXR4Y7K4F6P"}]}"#,
            );
            requests.push(events_request);

            let (mut manifest_stream, _) = listener.accept().expect("accept manifest lookup");
            let manifest_request = read_http_request(&mut manifest_stream);
            assert!(
                manifest_request.contains(
                    "GET /v1/workspaces/wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N/manifests/man_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N HTTP/1.1"
                ),
                "unexpected manifest lookup request: {manifest_request}"
            );
            write_json_response(
                &mut manifest_stream,
                200,
                r#"{"manifestId":"man_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N","generation":1,"referencedObjectIds":["obj_01K8Z7VP8Y8H3Y0DXR4Y7K4F6P"]}"#,
            );
            requests.push(manifest_request);

            let (mut grant_stream, _) = listener.accept().expect("accept download grant");
            let grant_request = read_http_request(&mut grant_stream);
            assert!(
                grant_request.contains("POST /v1/grants/download HTTP/1.1"),
                "unexpected download grant request: {grant_request}"
            );
            let grant_body = serde_json::json!({
                "downloadBatchId": "dwl_watch_conflict",
                "expiresAt": "2026-06-20T12:00:00Z",
                "objects": [{
                    "objectId": "obj_01K8Z7VP8Y8H3Y0DXR4Y7K4F6P",
                    "getUrl": format!("{server_url}/r2/obj_01K8Z7VP8Y8H3Y0DXR4Y7K4F6P")
                }]
            })
            .to_string();
            write_json_response(&mut grant_stream, 200, &grant_body);
            requests.push(grant_request);

            let (mut get_stream, _) = listener.accept().expect("accept r2 get");
            let get_request = read_http_request(&mut get_stream);
            assert!(
                get_request.contains("GET /r2/obj_01K8Z7VP8Y8H3Y0DXR4Y7K4F6P HTTP/1.1"),
                "unexpected R2 GET request: {get_request}"
            );
            write_json_response(
                &mut get_stream,
                200,
                std::str::from_utf8(&encrypted_bytes).expect("encrypted JSON utf8"),
            );
            requests.push(get_request);

            requests
        });

        Self { url, join }
    }

    fn url(&self) -> &str {
        &self.url
    }

    fn requests(self) -> Vec<String> {
        self.join
            .join()
            .expect("upload then remote apply server joined")
    }
}

impl WatchLiveWakeupServer {
    fn new(encrypted_bytes: Vec<u8>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind live wakeup server");
        let url = format!("http://{}", listener.local_addr().expect("local addr"));
        let server_url = url.clone();
        let initial_poll_done = Arc::new((Mutex::new(false), Condvar::new()));
        let poll_count = Arc::new(AtomicUsize::new(0));
        let requests = Arc::new(Mutex::new(Vec::new()));
        let join = {
            let initial_poll_done = Arc::clone(&initial_poll_done);
            let poll_count = Arc::clone(&poll_count);
            let requests = Arc::clone(&requests);
            thread::spawn(move || {
                let mut websocket_threads = Vec::new();
                loop {
                    let (mut stream, _) = listener.accept().expect("accept live wakeup request");
                    let request = read_http_request(&mut stream);
                    if request.contains("/events/live?") {
                        let requests = Arc::clone(&requests);
                        let initial_poll_done = Arc::clone(&initial_poll_done);
                        websocket_threads.push(thread::spawn(move || {
                            handle_live_wakeup_websocket(
                                stream,
                                request,
                                requests,
                                initial_poll_done,
                            );
                        }));
                        continue;
                    }

                    requests
                        .lock()
                        .expect("requests lock")
                        .push(request.clone());
                    if request.contains("/events?") {
                        let poll_index = poll_count.fetch_add(1, Ordering::SeqCst);
                        if poll_index == 0 {
                            assert!(
                                request.contains(
                                    "GET /v1/workspaces/wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N/events?deviceId=dev_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N&cursor=cur_00000000000000000000000000 HTTP/1.1"
                                ),
                                "unexpected initial poll request: {request}"
                            );
                            write_json_response(
                                &mut stream,
                                200,
                                r#"{"cursor":"cur_00000000000000000000000000","events":[]}"#,
                            );
                            let (lock, condvar) = &*initial_poll_done;
                            let mut done = lock.lock().expect("initial poll lock");
                            *done = true;
                            condvar.notify_all();
                            continue;
                        }

                        assert!(
                            request.contains(
                                "GET /v1/workspaces/wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N/events?deviceId=dev_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N&cursor=cur_00000000000000000000000000 HTTP/1.1"
                            ),
                            "unexpected live-woken poll request: {request}"
                        );
                        write_json_response(
                            &mut stream,
                            200,
                            r#"{"cursor":"cur_00000000000000000000000001","events":[{"type":"manifest_available","workspaceId":"wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N","manifestId":"man_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N","generation":1,"authorDeviceId":"dev_01K8Z7VP8Y8H3Y0DXR4Y7K4F6P"}]}"#,
                        );
                        continue;
                    }

                    if request.contains("/manifests/man_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N") {
                        write_json_response(
                            &mut stream,
                            200,
                            r#"{"manifestId":"man_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N","generation":1,"referencedObjectIds":["obj_01K8Z7VP8Y8H3Y0DXR4Y7K4F6P"]}"#,
                        );
                        continue;
                    }

                    if request.contains("POST /v1/grants/download HTTP/1.1") {
                        let grant_body = serde_json::json!({
                            "downloadBatchId": "dwl_watch_live",
                            "expiresAt": "2026-06-20T12:00:00Z",
                            "objects": [{
                                "objectId": "obj_01K8Z7VP8Y8H3Y0DXR4Y7K4F6P",
                                "getUrl": format!("{server_url}/r2/obj_01K8Z7VP8Y8H3Y0DXR4Y7K4F6P")
                            }]
                        })
                        .to_string();
                        write_json_response(&mut stream, 200, &grant_body);
                        continue;
                    }

                    if request.contains("GET /r2/obj_01K8Z7VP8Y8H3Y0DXR4Y7K4F6P HTTP/1.1") {
                        write_json_response(
                            &mut stream,
                            200,
                            std::str::from_utf8(&encrypted_bytes).expect("encrypted JSON utf8"),
                        );
                        break;
                    }

                    panic!("unexpected live wakeup request: {request}");
                }

                for handle in websocket_threads {
                    handle.join().expect("websocket handler joined");
                }

                Arc::try_unwrap(requests)
                    .expect("requests only owned by server")
                    .into_inner()
                    .expect("requests lock")
            })
        };

        Self { url, join }
    }

    fn url(&self) -> &str {
        &self.url
    }

    fn requests(self) -> Vec<String> {
        self.join.join().expect("live wakeup server joined")
    }
}

impl WatchLiveReconnectGapServer {
    fn new(encrypted_bytes: Vec<u8>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind live reconnect server");
        let url = format!("http://{}", listener.local_addr().expect("local addr"));
        let server_url = url.clone();
        let poll_count = Arc::new(AtomicUsize::new(0));
        let live_count = Arc::new(AtomicUsize::new(0));
        let requests = Arc::new(Mutex::new(Vec::new()));
        let join = {
            let poll_count = Arc::clone(&poll_count);
            let live_count = Arc::clone(&live_count);
            let requests = Arc::clone(&requests);
            thread::spawn(move || {
                let mut websocket_threads = Vec::new();
                loop {
                    let (mut stream, _) = listener.accept().expect("accept reconnect request");
                    let request = read_http_request(&mut stream);
                    if request.contains("/events/live?") {
                        let requests = Arc::clone(&requests);
                        let live_index = live_count.fetch_add(1, Ordering::SeqCst);
                        websocket_threads.push(thread::spawn(move || {
                            handle_live_reconnect_gap_websocket(
                                stream, request, requests, live_index,
                            );
                        }));
                        continue;
                    }

                    requests
                        .lock()
                        .expect("requests lock")
                        .push(request.clone());
                    if request.contains("/events?") {
                        let _poll_index = poll_count.fetch_add(1, Ordering::SeqCst);
                        assert!(
                            request.contains(
                                "GET /v1/workspaces/wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N/events?deviceId=dev_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N&cursor=cur_00000000000000000000000000 HTTP/1.1"
                            ),
                            "unexpected reconnect poll request: {request}"
                        );
                        if live_count.load(Ordering::SeqCst) < 2 {
                            write_json_response(
                                &mut stream,
                                200,
                                r#"{"cursor":"cur_00000000000000000000000000","events":[]}"#,
                            );
                        } else {
                            write_json_response(
                                &mut stream,
                                200,
                                r#"{"cursor":"cur_00000000000000000000000001","events":[{"type":"manifest_available","workspaceId":"wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N","manifestId":"man_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N","generation":1,"authorDeviceId":"dev_01K8Z7VP8Y8H3Y0DXR4Y7K4F6P"}]}"#,
                            );
                        }
                        continue;
                    }

                    if request.contains("/manifests/man_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N") {
                        write_json_response(
                            &mut stream,
                            200,
                            r#"{"manifestId":"man_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N","generation":1,"referencedObjectIds":["obj_01K8Z7VP8Y8H3Y0DXR4Y7K4F6P"]}"#,
                        );
                        continue;
                    }

                    if request.contains("POST /v1/grants/download HTTP/1.1") {
                        let grant_body = serde_json::json!({
                            "downloadBatchId": "dwl_watch_live_reconnect",
                            "expiresAt": "2026-06-20T12:00:00Z",
                            "objects": [{
                                "objectId": "obj_01K8Z7VP8Y8H3Y0DXR4Y7K4F6P",
                                "getUrl": format!("{server_url}/r2/obj_01K8Z7VP8Y8H3Y0DXR4Y7K4F6P")
                            }]
                        })
                        .to_string();
                        write_json_response(&mut stream, 200, &grant_body);
                        continue;
                    }

                    if request.contains("GET /r2/obj_01K8Z7VP8Y8H3Y0DXR4Y7K4F6P HTTP/1.1") {
                        write_json_response(
                            &mut stream,
                            200,
                            std::str::from_utf8(&encrypted_bytes).expect("encrypted JSON utf8"),
                        );
                        break;
                    }

                    panic!("unexpected live reconnect request: {request}");
                }

                for handle in websocket_threads {
                    handle.join().expect("websocket handler joined");
                }

                Arc::try_unwrap(requests)
                    .expect("requests only owned by server")
                    .into_inner()
                    .expect("requests lock")
            })
        };

        Self { url, join }
    }

    fn url(&self) -> &str {
        &self.url
    }

    fn requests(self) -> Vec<String> {
        self.join.join().expect("live reconnect server joined")
    }
}

impl OwnedResponseServer {
    fn new(status: u16, body: String) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind owned response server");
        let url = format!("http://{}", listener.local_addr().expect("local addr"));
        let join = thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accept request");
            let request = read_http_request(&mut stream);
            write_json_response(&mut stream, status, &body);
            request
        });
        Self { url, join }
    }

    fn url(&self) -> &str {
        &self.url
    }

    fn request(self) -> String {
        self.join.join().expect("owned response server joined")
    }
}

impl RecoveryRestoreRegisterDeviceServer {
    fn new(workspace_id: &str, device_id: &str, envelope: &RecoveryEnvelope) -> Self {
        let listener =
            TcpListener::bind("127.0.0.1:0").expect("bind recovery restore register server");
        let url = format!("http://{}", listener.local_addr().expect("local addr"));
        let recovery_body = recovery_envelope_response_json(workspace_id, envelope);
        let workspace_id = workspace_id.to_owned();
        let device_id = device_id.to_owned();
        let join = thread::spawn(move || {
            let mut requests = Vec::new();

            let (mut recovery_stream, _) = listener.accept().expect("accept recovery request");
            let recovery_request = read_http_request(&mut recovery_stream);
            write_json_response(&mut recovery_stream, 200, &recovery_body);
            requests.push(recovery_request);

            let (mut device_stream, _) = listener.accept().expect("accept device create request");
            let device_request = read_http_request(&mut device_stream);
            let device_body = serde_json::json!({
                "device": {
                    "deviceId": device_id,
                    "deviceType": "personal",
                    "publicSigningKey": "server-public-signing-key",
                    "publicWrappingKey": "server-public-wrapping-key",
                    "status": "active",
                    "expiresAt": null
                }
            })
            .to_string();
            assert!(
                device_request.contains(&format!(
                    "POST /v1/workspaces/{workspace_id}/devices HTTP/1.1"
                )),
                "unexpected device create request: {device_request}"
            );
            write_json_response(&mut device_stream, 201, &device_body);
            requests.push(device_request);

            requests
        });

        Self { url, join }
    }

    fn url(&self) -> &str {
        &self.url
    }

    fn requests(self) -> Vec<String> {
        self.join
            .join()
            .expect("recovery restore register server joined")
    }
}

impl RevokeRotateServer {
    fn new(local_keypair: DeviceKeypair, remaining_keypair: DeviceKeypair) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind revoke rotate server");
        let url = format!("http://{}", listener.local_addr().expect("local addr"));
        let join = thread::spawn(move || {
            let mut requests = Vec::new();
            let local_public = local_keypair.public_device();
            let remaining_public = remaining_keypair.public_device();

            let (mut revoke_stream, _) = listener.accept().expect("accept revoke request");
            let revoke_request = read_http_request(&mut revoke_stream);
            let revoke_body = serde_json::json!({
                "device": {
                    "deviceId": "dev_01K8Z7VP8Y8H3Y0DXR4Y7K4F6P",
                    "deviceType": "temporary_agent_vm",
                    "publicSigningKey": hex_encode(&[3_u8; 32]),
                    "publicWrappingKey": hex_encode(&[4_u8; 32]),
                    "status": "revoked",
                    "expiresAt": "2026-06-20T20:00:00.000Z"
                }
            })
            .to_string();
            write_json_response(&mut revoke_stream, 200, &revoke_body);
            requests.push(revoke_request);

            let devices_body = serde_json::json!({
                "devices": [
                    {
                        "deviceId": local_public.device_id.as_str(),
                        "deviceType": "personal",
                        "publicSigningKey": hex_encode(&local_public.verifying_key),
                        "publicWrappingKey": hex_encode(&local_public.wrapping_public_key),
                        "status": "active",
                        "expiresAt": null
                    },
                    {
                        "deviceId": "dev_01K8Z7VP8Y8H3Y0DXR4Y7K4F6P",
                        "deviceType": "temporary_agent_vm",
                        "publicSigningKey": hex_encode(&[3_u8; 32]),
                        "publicWrappingKey": hex_encode(&[4_u8; 32]),
                        "status": "revoked",
                        "expiresAt": "2026-06-20T20:00:00.000Z"
                    },
                    {
                        "deviceId": remaining_public.device_id.as_str(),
                        "deviceType": "personal",
                        "publicSigningKey": hex_encode(&remaining_public.verifying_key),
                        "publicWrappingKey": hex_encode(&remaining_public.wrapping_public_key),
                        "status": "active",
                        "expiresAt": null
                    }
                ]
            })
            .to_string();
            let (mut list_stream, _) = listener.accept().expect("accept device list request");
            let list_request = read_http_request(&mut list_stream);
            write_json_response(&mut list_stream, 200, &devices_body);
            requests.push(list_request);

            for _ in 0..2 {
                let (mut envelope_stream, _) =
                    listener.accept().expect("accept rotation envelope request");
                let envelope_request = read_http_request(&mut envelope_stream);
                let envelope_json: serde_json::Value =
                    serde_json::from_str(http_request_body(&envelope_request))
                        .expect("envelope request parses");
                assert_eq!(envelope_json["keyGeneration"], 2);
                assert_ne!(
                    envelope_json["recipientDeviceId"],
                    "dev_01K8Z7VP8Y8H3Y0DXR4Y7K4F6P"
                );
                let encoded = envelope_json
                    .get("envelopeCiphertext")
                    .and_then(serde_json::Value::as_str)
                    .expect("envelope ciphertext");
                let response = serde_json::json!({
                    "keyEnvelope": {
                        "workspaceId": "wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N",
                        "recipientDeviceId": envelope_json["recipientDeviceId"],
                        "scopeId": "scp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N",
                        "keyGeneration": 2,
                        "envelopeCiphertext": encoded
                    }
                })
                .to_string();
                write_json_response(&mut envelope_stream, 201, &response);
                requests.push(envelope_request);
            }

            requests
        });

        Self { url, join }
    }

    fn url(&self) -> &str {
        &self.url
    }

    fn requests(self) -> Vec<String> {
        self.join.join().expect("revoke rotate server joined")
    }
}

impl JoinEmptyEnvelopeServer {
    fn new() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind join empty envelope server");
        let url = format!("http://{}", listener.local_addr().expect("local addr"));
        let join = thread::spawn(move || {
            let (mut join_stream, _) = listener.accept().expect("accept join request");
            let join_request = read_http_request(&mut join_stream);
            let join_body = http_request_body(&join_request);
            let join_json: serde_json::Value =
                serde_json::from_str(join_body).expect("join request body parses");
            let device_id = join_json
                .get("deviceId")
                .and_then(serde_json::Value::as_str)
                .expect("device id")
                .to_owned();
            let public_signing_key = join_json
                .get("publicSigningKey")
                .and_then(serde_json::Value::as_str)
                .expect("public signing key")
                .to_owned();
            let public_wrapping_key = join_json
                .get("publicWrappingKey")
                .and_then(serde_json::Value::as_str)
                .expect("public wrapping key")
                .to_owned();
            let join_body = serde_json::json!({
                "workspaceId": "wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N",
                "device": {
                    "deviceId": device_id,
                    "deviceType": "temporary_agent_vm",
                    "publicSigningKey": public_signing_key,
                    "publicWrappingKey": public_wrapping_key,
                    "status": "active",
                    "expiresAt": "2026-06-20T20:00:00.000Z"
                }
            })
            .to_string();
            write_json_response(&mut join_stream, 201, &join_body);

            let (mut envelopes_stream, _) = listener.accept().expect("accept envelope request");
            let envelopes_request = read_http_request(&mut envelopes_stream);
            write_json_response(&mut envelopes_stream, 200, r#"{"keyEnvelopes":[]}"#);

            vec![join_request, envelopes_request]
        });

        Self { url, join }
    }

    fn url(&self) -> &str {
        &self.url
    }

    fn requests(self) -> Vec<String> {
        self.join.join().expect("join empty envelope server joined")
    }
}

impl PublishEnvelopeServer {
    fn new(recipient_keypair: DeviceKeypair, expected_content_key: [u8; 32]) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind publish envelope server");
        let url = format!("http://{}", listener.local_addr().expect("local addr"));
        let join = thread::spawn(move || {
            let recipient_public = recipient_keypair.public_device();
            let devices_body = serde_json::json!({
                "devices": [
                    {
                        "deviceId": "dev_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N",
                        "deviceType": "personal",
                        "publicSigningKey": hex_encode(&[1_u8; 32]),
                        "publicWrappingKey": hex_encode(&[2_u8; 32]),
                        "status": "active",
                        "expiresAt": null
                    },
                    {
                        "deviceId": recipient_public.device_id.as_str(),
                        "deviceType": "temporary_agent_vm",
                        "publicSigningKey": hex_encode(&recipient_public.verifying_key),
                        "publicWrappingKey": hex_encode(&recipient_public.wrapping_public_key),
                        "status": "active",
                        "expiresAt": "2026-06-20T20:00:00.000Z"
                    }
                ]
            })
            .to_string();

            let (mut list_stream, _) = listener.accept().expect("accept device list request");
            let list_request = read_http_request(&mut list_stream);
            write_json_response(&mut list_stream, 200, &devices_body);

            let (mut store_stream, _) = listener.accept().expect("accept key envelope request");
            let store_request = read_http_request(&mut store_stream);
            let store_body = http_request_body(&store_request);
            let store_json: serde_json::Value =
                serde_json::from_str(store_body).expect("store envelope request parses");
            let encoded = store_json
                .get("envelopeCiphertext")
                .and_then(serde_json::Value::as_str)
                .expect("envelope ciphertext");
            let envelope_bytes = URL_SAFE_NO_PAD
                .decode(encoded.as_bytes())
                .expect("envelope base64 decodes");
            let envelope: cordal_crypto::device_keys::DeviceKeyEnvelope =
                serde_json::from_slice(&envelope_bytes).expect("envelope parses");
            let unwrapped = recipient_keypair
                .unwrap_workspace_key(
                    &WorkspaceId::parse("wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N").unwrap(),
                    &envelope,
                )
                .expect("recipient unwraps envelope");
            assert_eq!(unwrapped.expose_for_test(), &expected_content_key);
            assert_eq!(store_json["keyGeneration"], 6);
            assert_eq!(
                store_json["recipientDeviceId"],
                "dev_01K8Z7VP8Y8H3Y0DXR4Y7K4F6P"
            );
            let response = serde_json::json!({
                "keyEnvelope": {
                    "workspaceId": "wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N",
                    "recipientDeviceId": "dev_01K8Z7VP8Y8H3Y0DXR4Y7K4F6P",
                    "scopeId": "scp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N",
                    "keyGeneration": 6,
                    "envelopeCiphertext": encoded
                }
            })
            .to_string();
            write_json_response(&mut store_stream, 201, &response);

            vec![list_request, store_request]
        });

        Self { url, join }
    }

    fn url(&self) -> &str {
        &self.url
    }

    fn requests(self) -> Vec<String> {
        self.join.join().expect("publish envelope server joined")
    }
}

impl JoinEnvelopeServer {
    fn new() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind join envelope server");
        let url = format!("http://{}", listener.local_addr().expect("local addr"));
        let join = thread::spawn(move || {
            let (mut join_stream, _) = listener.accept().expect("accept join request");
            let join_request = read_http_request(&mut join_stream);
            let join_body = http_request_body(&join_request);
            let join_json: serde_json::Value =
                serde_json::from_str(join_body).expect("join request body parses");
            let device_id = join_json
                .get("deviceId")
                .and_then(serde_json::Value::as_str)
                .expect("device id")
                .to_owned();
            let public_signing_key = join_json
                .get("publicSigningKey")
                .and_then(serde_json::Value::as_str)
                .expect("public signing key")
                .to_owned();
            let public_wrapping_key = join_json
                .get("publicWrappingKey")
                .and_then(serde_json::Value::as_str)
                .expect("public wrapping key")
                .to_owned();
            let wrapping_public_key = decode_hex_32(&public_wrapping_key);
            let workspace_id =
                WorkspaceId::parse("wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N").expect("workspace id");
            let recipient_device_id = DeviceId::parse(device_id.clone()).expect("device id");
            let envelope = wrap_key_for_device(
                &workspace_id,
                2,
                &PublicDevice {
                    device_id: recipient_device_id,
                    verifying_key: [7_u8; 32],
                    wrapping_public_key,
                },
                &PlaintextKey::from([42_u8; 32]),
            )
            .expect("envelope wraps to generated public key");
            let encoded_envelope =
                URL_SAFE_NO_PAD.encode(serde_json::to_vec(&envelope).expect("envelope serializes"));

            let join_body = serde_json::json!({
                "workspaceId": workspace_id.as_str(),
                "device": {
                    "deviceId": device_id,
                    "deviceType": "temporary_agent_vm",
                    "publicSigningKey": public_signing_key,
                    "publicWrappingKey": public_wrapping_key,
                    "status": "active",
                    "expiresAt": "2026-06-20T20:00:00.000Z"
                }
            })
            .to_string();
            write_json_response(&mut join_stream, 201, &join_body);

            let (mut envelopes_stream, _) = listener.accept().expect("accept envelope request");
            let envelopes_request = read_http_request(&mut envelopes_stream);
            let envelopes_body = serde_json::json!({
                "keyEnvelopes": [{
                    "workspaceId": workspace_id.as_str(),
                    "recipientDeviceId": device_id,
                    "scopeId": "scp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N",
                    "keyGeneration": 2,
                    "envelopeCiphertext": encoded_envelope
                }]
            })
            .to_string();
            write_json_response(&mut envelopes_stream, 200, &envelopes_body);

            vec![join_request, envelopes_request]
        });

        Self { url, join }
    }

    fn url(&self) -> &str {
        &self.url
    }

    fn requests(self) -> Vec<String> {
        self.join.join().expect("join envelope server joined")
    }
}

fn read_http_request(stream: &mut std::net::TcpStream) -> String {
    let mut request = Vec::new();
    let mut buffer = [0_u8; 1024];
    loop {
        let read = stream.read(&mut buffer).expect("read");
        if read == 0 {
            break;
        }
        request.extend_from_slice(&buffer[..read]);
        if request.windows(4).any(|window| window == b"\r\n\r\n") {
            let headers = String::from_utf8_lossy(&request);
            let content_length = headers
                .lines()
                .find_map(|line| line.strip_prefix("content-length: "))
                .and_then(|value| value.parse::<usize>().ok())
                .unwrap_or(0);
            let header_end = request
                .windows(4)
                .position(|window| window == b"\r\n\r\n")
                .expect("header end")
                + 4;
            while request.len() < header_end + content_length {
                let read = stream.read(&mut buffer).expect("read body");
                if read == 0 {
                    break;
                }
                request.extend_from_slice(&buffer[..read]);
            }
            break;
        }
    }
    String::from_utf8_lossy(&request).to_string()
}

fn handle_live_wakeup_websocket(
    mut stream: TcpStream,
    request: String,
    requests: Arc<Mutex<Vec<String>>>,
    initial_poll_done: Arc<(Mutex<bool>, Condvar)>,
) {
    assert!(
        request.contains(
            "GET /v1/workspaces/wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N/events/live?deviceId=dev_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N HTTP/1.1"
        ),
        "unexpected live WebSocket request: {request}"
    );
    assert!(request.contains("authorization: Bearer mock_user_watch_live"));
    assert!(!request.contains("postgres://live-secret"));
    assert!(!request.contains("src/live.ts"));
    let websocket_key = header_value(&request, "sec-websocket-key").expect("websocket key");
    let accept_key = websocket_accept_key(websocket_key);
    requests.lock().expect("requests lock").push(request);
    let response = format!(
        "HTTP/1.1 101 Switching Protocols\r\nupgrade: websocket\r\nconnection: Upgrade\r\nsec-websocket-accept: {accept_key}\r\n\r\n"
    );
    stream
        .write_all(response.as_bytes())
        .expect("write websocket response");

    let (lock, condvar) = &*initial_poll_done;
    let mut done = lock.lock().expect("initial poll lock");
    while !*done {
        done = condvar.wait(done).expect("initial poll wait");
    }
    drop(done);

    write_websocket_text_frame(
        &mut stream,
        r#"{"type":"manifest_available","workspaceId":"wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N","manifestId":"man_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N","generation":1,"authorDeviceId":"dev_01K8Z7VP8Y8H3Y0DXR4Y7K4F6P"}"#,
    );
}

fn handle_live_reconnect_gap_websocket(
    mut stream: TcpStream,
    request: String,
    requests: Arc<Mutex<Vec<String>>>,
    live_index: usize,
) {
    assert!(
        request.contains(
            "GET /v1/workspaces/wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N/events/live?deviceId=dev_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N HTTP/1.1"
        ),
        "unexpected live WebSocket request: {request}"
    );
    assert!(request.contains("authorization: Bearer mock_user_watch_live_reconnect"));
    assert!(!request.contains("redis://gap-secret"));
    assert!(!request.contains("src/reconnect.ts"));
    let websocket_key = header_value(&request, "sec-websocket-key").expect("websocket key");
    let accept_key = websocket_accept_key(websocket_key);
    requests.lock().expect("requests lock").push(request);
    let response = format!(
        "HTTP/1.1 101 Switching Protocols\r\nupgrade: websocket\r\nconnection: Upgrade\r\nsec-websocket-accept: {accept_key}\r\n\r\n"
    );
    stream
        .write_all(response.as_bytes())
        .expect("write websocket response");

    if live_index > 0 {
        thread::sleep(Duration::from_secs(7));
    }
}

fn header_value<'a>(request: &'a str, name: &str) -> Option<&'a str> {
    request.lines().find_map(|line| {
        let (header_name, value) = line.split_once(':')?;
        header_name
            .eq_ignore_ascii_case(name)
            .then_some(value.trim())
    })
}

fn websocket_accept_key(key: &str) -> String {
    let mut hasher = Sha1::new();
    hasher.update(key.as_bytes());
    hasher.update(b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11");
    base64::engine::general_purpose::STANDARD.encode(hasher.finalize())
}

fn write_websocket_text_frame(stream: &mut TcpStream, text: &str) {
    let bytes = text.as_bytes();
    stream.write_all(&[0x81]).expect("write frame opcode");
    if bytes.len() < 126 {
        stream
            .write_all(&[bytes.len() as u8])
            .expect("write short frame length");
    } else {
        stream
            .write_all(&[126, (bytes.len() >> 8) as u8, bytes.len() as u8])
            .expect("write extended frame length");
    }
    stream.write_all(bytes).expect("write frame payload");
}

fn http_request_body(request: &str) -> &str {
    request.split("\r\n\r\n").nth(1).unwrap_or_default()
}

fn decrypt_uploaded_pack_entries(
    put_request: &str,
    manifest_generation: u64,
) -> Vec<FilePackEntry> {
    let object_id = put_request
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|path| path.strip_prefix("/r2/"))
        .map(str::to_owned)
        .expect("R2 PUT object id");
    let encrypted = EncryptedObject::from_json_bytes(http_request_body(put_request).as_bytes())
        .expect("uploaded encrypted object parses");
    let context = AeadContext {
        workspace_id: WorkspaceId::parse("wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N").unwrap(),
        scope_id: ScopeId::parse("scp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N").unwrap(),
        key_generation: 1,
        object_type: ObjectType::Pack,
        object_id: ObjectId::parse(object_id).unwrap(),
        manifest_generation: Some(manifest_generation),
    };
    let plaintext = open_object(&PlaintextKey::from([42_u8; 32]), &context, &encrypted)
        .expect("uploaded pack decrypts");
    let pack: FilePack = serde_json::from_slice(&plaintext).expect("uploaded pack decodes");
    pack.entries
}

fn unwrap_posted_key_envelope(
    request: &str,
    keypair: &DeviceKeypair,
) -> Result<PlaintextKey, Box<dyn std::error::Error>> {
    let body: serde_json::Value = serde_json::from_str(http_request_body(request))?;
    let encoded = body
        .get("envelopeCiphertext")
        .and_then(serde_json::Value::as_str)
        .ok_or("missing envelope ciphertext")?;
    let envelope_bytes = URL_SAFE_NO_PAD.decode(encoded.as_bytes())?;
    let envelope: cordal_crypto::device_keys::DeviceKeyEnvelope =
        serde_json::from_slice(&envelope_bytes)?;
    let key = keypair.unwrap_workspace_key(
        &WorkspaceId::parse("wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N")?,
        &envelope,
    )?;
    Ok(key)
}

fn write_json_response(stream: &mut std::net::TcpStream, status: u16, body: &str) {
    let reason = match status {
        200 => "OK",
        201 => "Created",
        _ => "Error",
    };
    let response = format!(
        "HTTP/1.1 {status} {reason}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
        body.len()
    );
    stream
        .write_all(response.as_bytes())
        .expect("write response");
}

fn seal_remote_file_pack(relative_path: String, contents: Vec<u8>) -> Vec<u8> {
    let workspace_id = WorkspaceId::parse("wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N").unwrap();
    let scope_id = ScopeId::parse("scp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N").unwrap();
    let object_id = ObjectId::parse("obj_01K8Z7VP8Y8H3Y0DXR4Y7K4F6P").unwrap();
    let pack = FilePack::single_file(relative_path, contents);
    let plaintext = serde_json::to_vec(&pack).expect("pack serializes");
    let context = AeadContext {
        workspace_id,
        scope_id,
        key_generation: 1,
        object_type: ObjectType::Pack,
        object_id,
        manifest_generation: Some(1),
    };
    seal_object(&PlaintextKey::from([42_u8; 32]), &context, &plaintext)
        .expect("remote object seals")
        .to_json_bytes()
        .expect("remote object serializes")
}

fn seal_remote_tombstone_pack(relative_path: String) -> Vec<u8> {
    let workspace_id = WorkspaceId::parse("wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N").unwrap();
    let scope_id = ScopeId::parse("scp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N").unwrap();
    let object_id = ObjectId::parse("obj_01K8Z7VP8Y8H3Y0DXR4Y7K4F6P").unwrap();
    let pack = FilePack::from_entries(vec![FilePackEntry {
        relative_path,
        contents: Vec::new(),
        deleted: true,
    }]);
    let plaintext = serde_json::to_vec(&pack).expect("pack serializes");
    let context = AeadContext {
        workspace_id,
        scope_id,
        key_generation: 1,
        object_type: ObjectType::Pack,
        object_id,
        manifest_generation: Some(1),
    };
    seal_object(&PlaintextKey::from([42_u8; 32]), &context, &plaintext)
        .expect("remote tombstone object seals")
        .to_json_bytes()
        .expect("remote tombstone object serializes")
}

fn decode_hex_32(value: &str) -> [u8; 32] {
    assert_eq!(value.len(), 64, "hex key length");
    let mut bytes = [0_u8; 32];
    for (index, chunk) in value.as_bytes().chunks_exact(2).enumerate() {
        let hex = std::str::from_utf8(chunk).expect("hex utf8");
        bytes[index] = u8::from_str_radix(hex, 16).expect("hex byte");
    }
    bytes
}

fn device_keypair_payload(keypair: &DeviceKeypair) -> String {
    let public = keypair.public_device();
    serde_json::json!({
        "formatVersion": 1,
        "deviceId": keypair.device_id().as_str(),
        "publicSigningKey": hex_encode(&public.verifying_key),
        "publicWrappingKey": hex_encode(&public.wrapping_public_key),
        "signingKey": hex_encode(&keypair.signing_key_bytes_for_secure_storage()),
        "wrappingSecret": hex_encode(&keypair.wrapping_secret_bytes_for_secure_storage()),
    })
    .to_string()
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut encoded = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        use std::fmt::Write as _;
        write!(&mut encoded, "{byte:02x}").expect("hex write cannot fail");
    }
    encoded
}

fn percent_encode(value: &str) -> String {
    let mut encoded = String::new();
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            encoded.push(byte as char);
        } else {
            use std::fmt::Write as _;
            write!(&mut encoded, "%{byte:02X}").expect("percent write cannot fail");
        }
    }
    encoded
}

impl TestServer {
    fn responding_with(status: u16, body: &'static str) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind test server");
        let url = format!("http://{}", listener.local_addr().expect("local addr"));
        let join = thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accept");
            let mut request = Vec::new();
            let mut buffer = [0_u8; 1024];
            loop {
                let read = stream.read(&mut buffer).expect("read");
                if read == 0 {
                    break;
                }
                request.extend_from_slice(&buffer[..read]);
                if request.windows(4).any(|window| window == b"\r\n\r\n") {
                    let headers = String::from_utf8_lossy(&request);
                    let content_length = headers
                        .lines()
                        .find_map(|line| line.strip_prefix("content-length: "))
                        .and_then(|value| value.parse::<usize>().ok())
                        .unwrap_or(0);
                    let header_end = request
                        .windows(4)
                        .position(|window| window == b"\r\n\r\n")
                        .expect("header end")
                        + 4;
                    while request.len() < header_end + content_length {
                        let read = stream.read(&mut buffer).expect("read body");
                        if read == 0 {
                            break;
                        }
                        request.extend_from_slice(&buffer[..read]);
                    }
                    break;
                }
            }
            let reason = if status == 201 { "Created" } else { "Error" };
            let response = format!(
                "HTTP/1.1 {status} {reason}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                body.len()
            );
            stream
                .write_all(response.as_bytes())
                .expect("write response");
            String::from_utf8_lossy(&request).to_string()
        });
        Self { url, join }
    }

    fn url(&self) -> &str {
        &self.url
    }

    fn request(self) -> String {
        self.join.join().expect("server joined")
    }
}
