use crate::suite::CryptoSuite;
use chacha20poly1305::{
    XChaCha20Poly1305, XNonce,
    aead::{Aead, AeadCore, KeyInit, OsRng, Payload},
};
use cordal_core::ids::{ObjectId, ScopeId, WorkspaceId};
use serde::Serialize;

#[derive(Clone)]
pub struct PlaintextKey([u8; 32]);

impl From<[u8; 32]> for PlaintextKey {
    fn from(value: [u8; 32]) -> Self {
        Self(value)
    }
}

impl PlaintextKey {
    pub fn random() -> Self {
        let mut bytes = [0_u8; 32];
        rand_core::RngCore::fill_bytes(&mut OsRng, &mut bytes);
        Self(bytes)
    }

    pub fn expose_for_test(&self) -> &[u8; 32] {
        &self.0
    }

    pub fn as_bytes_for_secure_storage(&self) -> &[u8; 32] {
        &self.0
    }

    pub(crate) fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ObjectType {
    Pack,
    Manifest,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AeadContext {
    pub workspace_id: WorkspaceId,
    pub scope_id: ScopeId,
    pub key_generation: u64,
    pub object_type: ObjectType,
    pub object_id: ObjectId,
    pub manifest_generation: Option<u64>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EncryptedBlob {
    pub suite: CryptoSuite,
    pub nonce: Vec<u8>,
    pub ciphertext: Vec<u8>,
}

#[derive(Debug, thiserror::Error)]
pub enum AeadError {
    #[error("unsupported crypto suite for AEAD operation: {0}")]
    UnsupportedSuite(CryptoSuite),
    #[error("invalid nonce length")]
    InvalidNonce,
    #[error("failed to serialize associated data")]
    AssociatedData,
    #[error("encryption failed")]
    Encrypt,
    #[error("decryption failed")]
    Decrypt,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct AssociatedData<'a> {
    product: &'static str,
    format_version: u16,
    suite: CryptoSuite,
    workspace_id: &'a str,
    scope_id: &'a str,
    key_generation: u64,
    object_type: ObjectType,
    object_id: &'a str,
    manifest_generation: Option<u64>,
}

pub fn encrypt(
    key: &PlaintextKey,
    context: &AeadContext,
    plaintext: &[u8],
) -> Result<EncryptedBlob, AeadError> {
    let suite = CryptoSuite::XChaCha20Poly1305V1;
    let aad = associated_data(suite, context)?;
    let cipher = XChaCha20Poly1305::new(key.as_bytes().into());
    let nonce = XChaCha20Poly1305::generate_nonce(&mut OsRng);
    let ciphertext = cipher
        .encrypt(
            &nonce,
            Payload {
                msg: plaintext,
                aad: &aad,
            },
        )
        .map_err(|_| AeadError::Encrypt)?;

    Ok(EncryptedBlob {
        suite,
        nonce: nonce.to_vec(),
        ciphertext,
    })
}

pub fn decrypt(
    key: &PlaintextKey,
    context: &AeadContext,
    encrypted: &EncryptedBlob,
) -> Result<Vec<u8>, AeadError> {
    if encrypted.suite != CryptoSuite::XChaCha20Poly1305V1 {
        return Err(AeadError::UnsupportedSuite(encrypted.suite));
    }

    if encrypted.nonce.len() != 24 {
        return Err(AeadError::InvalidNonce);
    }

    let aad = associated_data(encrypted.suite, context)?;
    let cipher = XChaCha20Poly1305::new(key.as_bytes().into());
    let nonce = XNonce::from_slice(&encrypted.nonce);
    cipher
        .decrypt(
            nonce,
            Payload {
                msg: &encrypted.ciphertext,
                aad: &aad,
            },
        )
        .map_err(|_| AeadError::Decrypt)
}

fn associated_data(suite: CryptoSuite, context: &AeadContext) -> Result<Vec<u8>, AeadError> {
    let associated_data = AssociatedData {
        product: "cordal",
        format_version: 1,
        suite,
        workspace_id: context.workspace_id.as_str(),
        scope_id: context.scope_id.as_str(),
        key_generation: context.key_generation,
        object_type: context.object_type,
        object_id: context.object_id.as_str(),
        manifest_generation: context.manifest_generation,
    };

    serde_json::to_vec(&associated_data).map_err(|_| AeadError::AssociatedData)
}
