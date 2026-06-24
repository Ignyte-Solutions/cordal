use base64::{Engine, engine::general_purpose::STANDARD_NO_PAD};
use chacha20poly1305::{
    XChaCha20Poly1305, XNonce,
    aead::{Aead, AeadCore, KeyInit, OsRng, Payload},
};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    fs, io,
    path::{Path, PathBuf},
};

const PRODUCT: &str = "cordal";
const FALLBACK_FORMAT_VERSION: u16 = 1;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SecureStoreStatus {
    pub backend: String,
    pub available_by_default: bool,
    pub fallback_state: FallbackState,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum FallbackState {
    Disabled,
    EnabledEncryptedFile,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum FallbackAccess {
    NotConfirmed,
    UserConfirmed,
}

#[derive(Clone)]
pub struct FileFallbackKey([u8; 32]);

impl std::fmt::Debug for FileFallbackKey {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("FileFallbackKey([redacted])")
    }
}

impl From<[u8; 32]> for FileFallbackKey {
    fn from(value: [u8; 32]) -> Self {
        Self(value)
    }
}

impl FileFallbackKey {
    fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

#[derive(Debug, thiserror::Error)]
pub enum SecureStoreError {
    #[error("native secure store error: {0}")]
    Native(String),
    #[error("encrypted file fallback requires explicit user confirmation")]
    FallbackConfirmationRequired,
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
    #[error("failed to serialize encrypted fallback store: {0}")]
    Json(#[from] serde_json::Error),
    #[error("failed to decrypt encrypted fallback store")]
    Decrypt,
    #[error("failed to encrypt encrypted fallback store")]
    Encrypt,
    #[error("fallback store header is unsupported")]
    UnsupportedFallbackHeader,
}

pub trait SecureStore {
    fn status(&self) -> SecureStoreStatus;
    fn put(&self, key_id: &str, raw_key: &[u8]) -> Result<(), SecureStoreError>;
    fn get(&self, key_id: &str) -> Result<Vec<u8>, SecureStoreError>;
    fn delete(&self, key_id: &str) -> Result<(), SecureStoreError>;
}

#[derive(Clone, Debug)]
pub struct SystemSecureStore;

impl SystemSecureStore {
    pub fn status() -> SecureStoreStatus {
        SecureStoreStatus {
            backend: platform_default_backend().as_str().to_owned(),
            available_by_default: platform_default_backend().is_available_by_default(),
            fallback_state: FallbackState::Disabled,
        }
    }

    fn entry(key_id: &str) -> Result<keyring::Entry, SecureStoreError> {
        keyring::Entry::new(PRODUCT, key_id)
            .map_err(|error| SecureStoreError::Native(error.to_string()))
    }
}

impl SecureStore for SystemSecureStore {
    fn status(&self) -> SecureStoreStatus {
        Self::status()
    }

    fn put(&self, key_id: &str, raw_key: &[u8]) -> Result<(), SecureStoreError> {
        Self::entry(key_id)?
            .set_secret(raw_key)
            .map_err(|error| SecureStoreError::Native(error.to_string()))
    }

    fn get(&self, key_id: &str) -> Result<Vec<u8>, SecureStoreError> {
        Self::entry(key_id)?
            .get_secret()
            .map_err(|error| SecureStoreError::Native(error.to_string()))
    }

    fn delete(&self, key_id: &str) -> Result<(), SecureStoreError> {
        Self::entry(key_id)?
            .delete_credential()
            .map_err(|error| SecureStoreError::Native(error.to_string()))
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PlatformSecureBackend {
    MacosKeychain,
    WindowsCredentialManager,
    LinuxSecretService,
    Unsupported,
}

impl PlatformSecureBackend {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::MacosKeychain => "macos_keychain",
            Self::WindowsCredentialManager => "windows_credential_manager",
            Self::LinuxSecretService => "linux_secret_service",
            Self::Unsupported => "unsupported",
        }
    }

    pub fn is_available_by_default(self) -> bool {
        !matches!(self, Self::Unsupported)
    }
}

pub fn platform_default_backend() -> PlatformSecureBackend {
    if cfg!(target_os = "macos") {
        PlatformSecureBackend::MacosKeychain
    } else if cfg!(target_os = "windows") {
        PlatformSecureBackend::WindowsCredentialManager
    } else if cfg!(target_os = "linux") {
        PlatformSecureBackend::LinuxSecretService
    } else {
        PlatformSecureBackend::Unsupported
    }
}

#[derive(Clone, Debug)]
pub struct FallbackFileStore {
    path: PathBuf,
    key: FileFallbackKey,
}

impl FallbackFileStore {
    pub fn open(
        path: impl Into<PathBuf>,
        access: FallbackAccess,
        key: FileFallbackKey,
    ) -> Result<Self, SecureStoreError> {
        if access != FallbackAccess::UserConfirmed {
            return Err(SecureStoreError::FallbackConfirmationRequired);
        }

        Ok(Self {
            path: path.into(),
            key,
        })
    }

    pub fn status(&self) -> SecureStoreStatus {
        SecureStoreStatus {
            backend: "encrypted_file_fallback".to_owned(),
            available_by_default: false,
            fallback_state: FallbackState::EnabledEncryptedFile,
        }
    }

    fn load_all(&self) -> Result<BTreeMap<String, Vec<u8>>, SecureStoreError> {
        if !self.path.exists() {
            return Ok(BTreeMap::new());
        }

        let bytes = fs::read(&self.path)?;
        let file = EncryptedFallbackFile::from_json_bytes(&bytes)?;
        file.open(&self.key)
    }

    fn save_all(&self, keys: &BTreeMap<String, Vec<u8>>) -> Result<(), SecureStoreError> {
        if let Some(parent) = self.path.parent() {
            fs::create_dir_all(parent)?;
        }
        let file = EncryptedFallbackFile::seal(keys, &self.key)?;
        write_private_file(&self.path, &file.to_json_bytes()?).map_err(Into::into)
    }
}

impl SecureStore for FallbackFileStore {
    fn status(&self) -> SecureStoreStatus {
        self.status()
    }

    fn put(&self, key_id: &str, raw_key: &[u8]) -> Result<(), SecureStoreError> {
        let mut keys = self.load_all()?;
        keys.insert(key_id.to_owned(), raw_key.to_vec());
        self.save_all(&keys)
    }

    fn get(&self, key_id: &str) -> Result<Vec<u8>, SecureStoreError> {
        self.load_all()?
            .get(key_id)
            .cloned()
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "key not found").into())
    }

    fn delete(&self, key_id: &str) -> Result<(), SecureStoreError> {
        let mut keys = self.load_all()?;
        keys.remove(key_id);
        self.save_all(&keys)
    }
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
struct EncryptedFallbackFile {
    product: String,
    format_version: u16,
    suite: String,
    nonce: String,
    ciphertext: String,
}

impl EncryptedFallbackFile {
    fn seal(
        keys: &BTreeMap<String, Vec<u8>>,
        fallback_key: &FileFallbackKey,
    ) -> Result<Self, SecureStoreError> {
        let plaintext = serde_json::to_vec(keys)?;
        let cipher = XChaCha20Poly1305::new(fallback_key.as_bytes().into());
        let nonce = XChaCha20Poly1305::generate_nonce(&mut OsRng);
        let ciphertext = cipher
            .encrypt(
                &nonce,
                Payload {
                    msg: &plaintext,
                    aad: fallback_aad(),
                },
            )
            .map_err(|_| SecureStoreError::Encrypt)?;

        Ok(Self {
            product: PRODUCT.to_owned(),
            format_version: FALLBACK_FORMAT_VERSION,
            suite: "xchacha20poly1305_v1".to_owned(),
            nonce: STANDARD_NO_PAD.encode(nonce),
            ciphertext: STANDARD_NO_PAD.encode(ciphertext),
        })
    }

    fn open(
        &self,
        fallback_key: &FileFallbackKey,
    ) -> Result<BTreeMap<String, Vec<u8>>, SecureStoreError> {
        if self.product != PRODUCT
            || self.format_version != FALLBACK_FORMAT_VERSION
            || self.suite != "xchacha20poly1305_v1"
        {
            return Err(SecureStoreError::UnsupportedFallbackHeader);
        }

        let nonce = STANDARD_NO_PAD
            .decode(&self.nonce)
            .map_err(|_| SecureStoreError::Decrypt)?;
        if nonce.len() != 24 {
            return Err(SecureStoreError::Decrypt);
        }
        let ciphertext = STANDARD_NO_PAD
            .decode(&self.ciphertext)
            .map_err(|_| SecureStoreError::Decrypt)?;
        let cipher = XChaCha20Poly1305::new(fallback_key.as_bytes().into());
        let plaintext = cipher
            .decrypt(
                XNonce::from_slice(&nonce),
                Payload {
                    msg: &ciphertext,
                    aad: fallback_aad(),
                },
            )
            .map_err(|_| SecureStoreError::Decrypt)?;
        serde_json::from_slice(&plaintext).map_err(Into::into)
    }

    fn from_json_bytes(bytes: &[u8]) -> Result<Self, SecureStoreError> {
        serde_json::from_slice(bytes).map_err(Into::into)
    }

    fn to_json_bytes(&self) -> Result<Vec<u8>, SecureStoreError> {
        serde_json::to_vec_pretty(self).map_err(Into::into)
    }
}

fn fallback_aad() -> &'static [u8] {
    b"cordal encrypted file fallback v1"
}

#[cfg(unix)]
fn write_private_file(path: &Path, bytes: &[u8]) -> Result<(), io::Error> {
    use std::{fs::OpenOptions, os::unix::fs::OpenOptionsExt};

    let mut options = OpenOptions::new();
    options.create(true).truncate(true).write(true).mode(0o600);
    std::io::Write::write_all(&mut options.open(path)?, bytes)
}

#[cfg(not(unix))]
fn write_private_file(path: &Path, bytes: &[u8]) -> Result<(), io::Error> {
    fs::write(path, bytes)
}
