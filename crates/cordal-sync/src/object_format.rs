use base64::{Engine, engine::general_purpose::STANDARD_NO_PAD};
use cordal_core::ids::ObjectId;
use cordal_crypto::{
    aead::{AeadContext, EncryptedBlob, ObjectType, PlaintextKey, decrypt, encrypt},
    suite::CryptoSuite,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct EncryptedObject {
    pub header: ObjectHeader,
    pub ciphertext: String,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ObjectHeader {
    pub product: String,
    pub format_version: u16,
    pub suite: CryptoSuite,
    pub object_type: String,
    pub workspace_id: String,
    pub scope_id: String,
    pub key_generation: u64,
    pub manifest_generation: Option<u64>,
    pub object_id: String,
    pub nonce: String,
    pub ciphertext_sha256: String,
}

#[derive(Debug, thiserror::Error)]
pub enum ObjectFormatError {
    #[error("AEAD error: {0}")]
    Aead(#[from] cordal_crypto::aead::AeadError),
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("base64 decode error: {0}")]
    Base64(#[from] base64::DecodeError),
    #[error("object id mismatch")]
    ObjectIdMismatch,
    #[error("object checksum mismatch")]
    ChecksumMismatch,
    #[error("unsupported object header")]
    UnsupportedHeader,
    #[error("object header context mismatch")]
    ContextMismatch,
    #[error("invalid object id: {0}")]
    InvalidObjectId(#[from] cordal_core::ids::OpaqueIdError),
}

pub fn seal_object(
    key: &PlaintextKey,
    context: &AeadContext,
    plaintext: &[u8],
) -> Result<EncryptedObject, ObjectFormatError> {
    let encrypted = encrypt(key, context, plaintext)?;
    let ciphertext_sha256 = sha256_hex(&encrypted.ciphertext);

    Ok(EncryptedObject {
        header: ObjectHeader {
            product: "cordal".to_owned(),
            format_version: 1,
            suite: encrypted.suite,
            object_type: object_type_label(context.object_type).to_owned(),
            workspace_id: context.workspace_id.as_str().to_owned(),
            scope_id: context.scope_id.as_str().to_owned(),
            key_generation: context.key_generation,
            manifest_generation: context.manifest_generation,
            object_id: context.object_id.as_str().to_owned(),
            nonce: STANDARD_NO_PAD.encode(&encrypted.nonce),
            ciphertext_sha256,
        },
        ciphertext: STANDARD_NO_PAD.encode(&encrypted.ciphertext),
    })
}

pub fn open_object(
    key: &PlaintextKey,
    context: &AeadContext,
    object: &EncryptedObject,
) -> Result<Vec<u8>, ObjectFormatError> {
    if object.header.product != "cordal"
        || object.header.format_version != 1
        || object.header.suite != CryptoSuite::XChaCha20Poly1305V1
    {
        return Err(ObjectFormatError::UnsupportedHeader);
    }

    if object.header.object_type != object_type_label(context.object_type)
        || object.header.workspace_id != context.workspace_id.as_str()
        || object.header.scope_id != context.scope_id.as_str()
        || object.header.key_generation != context.key_generation
        || object.header.manifest_generation != context.manifest_generation
    {
        return Err(ObjectFormatError::ContextMismatch);
    }

    if object.header.object_id != context.object_id.as_str() {
        return Err(ObjectFormatError::ObjectIdMismatch);
    }

    let ciphertext = STANDARD_NO_PAD.decode(&object.ciphertext)?;
    if object.header.ciphertext_sha256 != sha256_hex(&ciphertext) {
        return Err(ObjectFormatError::ChecksumMismatch);
    }

    let encrypted = EncryptedBlob {
        suite: object.header.suite,
        nonce: STANDARD_NO_PAD.decode(&object.header.nonce)?,
        ciphertext,
    };

    decrypt(key, context, &encrypted).map_err(Into::into)
}

impl EncryptedObject {
    pub fn object_id(&self) -> Result<ObjectId, ObjectFormatError> {
        ObjectId::parse(self.header.object_id.clone()).map_err(Into::into)
    }

    pub fn to_json_bytes(&self) -> Result<Vec<u8>, ObjectFormatError> {
        serde_json::to_vec(self).map_err(Into::into)
    }

    pub fn from_json_bytes(bytes: &[u8]) -> Result<Self, ObjectFormatError> {
        serde_json::from_slice(bytes).map_err(Into::into)
    }
}

fn object_type_label(object_type: ObjectType) -> &'static str {
    match object_type {
        ObjectType::Pack => "pack",
        ObjectType::Manifest => "manifest",
    }
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut encoded = String::with_capacity(digest.len() * 2);
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut encoded, "{byte:02x}");
    }
    encoded
}
