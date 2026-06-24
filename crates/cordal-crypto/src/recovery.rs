use crate::aead::PlaintextKey;
use argon2::Argon2;
use chacha20poly1305::{
    XChaCha20Poly1305, XNonce,
    aead::{Aead, AeadCore, KeyInit, OsRng, Payload},
};
use cordal_core::ids::WorkspaceId;
use rand_core::RngCore;
use serde::{Deserialize, Serialize};

const WORDS: [&str; 16] = [
    "atlas", "brisk", "cinder", "drift", "ember", "fable", "glint", "harbor", "ion", "juniper",
    "kindle", "lumen", "meadow", "north", "orbit", "prism",
];

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RecoveryPhrase(String);

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RecoveryEnvelope {
    pub version: String,
    pub kdf: String,
    pub salt: Vec<u8>,
    pub nonce: Vec<u8>,
    pub ciphertext: Vec<u8>,
}

#[derive(Debug, thiserror::Error)]
pub enum RecoveryError {
    #[error("invalid recovery phrase")]
    InvalidPhrase,
    #[error("failed to derive recovery key")]
    Kdf,
    #[error("failed to serialize recovery associated data")]
    AssociatedData,
    #[error("failed to encrypt recovery envelope")]
    Encrypt,
    #[error("failed to decrypt recovery envelope")]
    Decrypt,
}

impl RecoveryPhrase {
    pub fn generate() -> Self {
        let mut entropy = [0_u8; 16];
        OsRng.fill_bytes(&mut entropy);
        let mut words = Vec::with_capacity(34);
        words.push("cordal1".to_owned());
        let mut checksum = 0_u8;
        for byte in entropy {
            let high = byte >> 4;
            let low = byte & 0x0f;
            checksum ^= byte;
            words.push(WORDS[high as usize].to_owned());
            words.push(WORDS[low as usize].to_owned());
        }
        words.push(WORDS[((checksum >> 4) ^ (checksum & 0x0f)) as usize].to_owned());
        Self(words.join(" "))
    }

    pub fn parse(value: impl Into<String>) -> Result<Self, RecoveryError> {
        let phrase = Self(value.into());
        phrase.validate()?;
        Ok(phrase)
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    fn validate(&self) -> Result<(), RecoveryError> {
        let parts: Vec<&str> = self.0.split_whitespace().collect();
        if parts.len() != 34 || parts.first() != Some(&"cordal1") {
            return Err(RecoveryError::InvalidPhrase);
        }
        if !parts[1..].iter().all(|part| WORDS.contains(part)) {
            return Err(RecoveryError::InvalidPhrase);
        }
        let mut checksum = 0_u8;
        for chunk in parts[1..33].chunks_exact(2) {
            let high = word_index(chunk[0])?;
            let low = word_index(chunk[1])?;
            checksum ^= (high << 4) | low;
        }
        let expected = WORDS[((checksum >> 4) ^ (checksum & 0x0f)) as usize];
        if parts[33] != expected {
            return Err(RecoveryError::InvalidPhrase);
        }
        Ok(())
    }
}

impl RecoveryEnvelope {
    pub fn seal(
        phrase: &RecoveryPhrase,
        workspace_id: &WorkspaceId,
        root_key: &PlaintextKey,
    ) -> Result<Self, RecoveryError> {
        phrase.validate()?;
        let mut salt = vec![0_u8; 32];
        OsRng.fill_bytes(&mut salt);
        let wrapping_key = derive_recovery_key(phrase, &salt)?;
        let cipher = XChaCha20Poly1305::new((&wrapping_key).into());
        let nonce = XChaCha20Poly1305::generate_nonce(&mut OsRng);
        let aad = recovery_aad(workspace_id)?;
        let ciphertext = cipher
            .encrypt(
                &nonce,
                Payload {
                    msg: root_key.as_bytes(),
                    aad: &aad,
                },
            )
            .map_err(|_| RecoveryError::Encrypt)?;

        Ok(Self {
            version: "recovery_envelope_v1".to_owned(),
            kdf: "argon2id_v1".to_owned(),
            salt,
            nonce: nonce.to_vec(),
            ciphertext,
        })
    }

    pub fn open(
        &self,
        phrase: &RecoveryPhrase,
        workspace_id: &WorkspaceId,
    ) -> Result<PlaintextKey, RecoveryError> {
        phrase.validate()?;
        if self.version != "recovery_envelope_v1" || self.kdf != "argon2id_v1" {
            return Err(RecoveryError::Decrypt);
        }
        let wrapping_key = derive_recovery_key(phrase, &self.salt)?;
        let cipher = XChaCha20Poly1305::new((&wrapping_key).into());
        let aad = recovery_aad(workspace_id)?;
        let plaintext = cipher
            .decrypt(
                XNonce::from_slice(&self.nonce),
                Payload {
                    msg: &self.ciphertext,
                    aad: &aad,
                },
            )
            .map_err(|_| RecoveryError::Decrypt)?;
        let key_bytes: [u8; 32] = plaintext.try_into().map_err(|_| RecoveryError::Decrypt)?;
        Ok(PlaintextKey::from(key_bytes))
    }
}

fn derive_recovery_key(phrase: &RecoveryPhrase, salt: &[u8]) -> Result<[u8; 32], RecoveryError> {
    let mut output = [0_u8; 32];
    Argon2::default()
        .hash_password_into(phrase.as_str().as_bytes(), salt, &mut output)
        .map_err(|_| RecoveryError::Kdf)?;
    Ok(output)
}

fn recovery_aad(workspace_id: &WorkspaceId) -> Result<Vec<u8>, RecoveryError> {
    serde_json::to_vec(&serde_json::json!({
        "product": "cordal",
        "version": "recovery_envelope_v1",
        "workspaceId": workspace_id.as_str(),
    }))
    .map_err(|_| RecoveryError::AssociatedData)
}

fn word_index(word: &str) -> Result<u8, RecoveryError> {
    WORDS
        .iter()
        .position(|candidate| *candidate == word)
        .map(|index| index as u8)
        .ok_or(RecoveryError::InvalidPhrase)
}
