use crate::aead::PlaintextKey;
use chacha20poly1305::{
    XChaCha20Poly1305, XNonce,
    aead::{Aead, AeadCore, KeyInit, OsRng, Payload},
};
use cordal_core::ids::{DeviceId, WorkspaceId};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use hkdf::Hkdf;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use x25519_dalek::{EphemeralSecret, PublicKey, StaticSecret};

#[derive(Clone)]
pub struct DeviceKeypair {
    device_id: DeviceId,
    signing_key: SigningKey,
    wrapping_secret: StaticSecret,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PublicDevice {
    pub device_id: DeviceId,
    pub verifying_key: [u8; 32],
    pub wrapping_public_key: [u8; 32],
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DeviceKeyEnvelope {
    pub recipient_device_id: DeviceId,
    pub workspace_id: WorkspaceId,
    pub key_generation: u64,
    pub ephemeral_public_key: [u8; 32],
    pub nonce: Vec<u8>,
    pub ciphertext: Vec<u8>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct KeyRotationManifest {
    pub workspace_id: WorkspaceId,
    pub key_generation: u64,
    pub author_device_id: DeviceId,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RotationSignature(Vec<u8>);

#[derive(Debug, thiserror::Error)]
pub enum DeviceKeyError {
    #[error("envelope is for a different device")]
    WrongRecipient,
    #[error("envelope is for a different workspace")]
    WrongWorkspace,
    #[error("failed to derive wrapping key")]
    Kdf,
    #[error("failed to serialize associated data")]
    AssociatedData,
    #[error("failed to encrypt key envelope")]
    Encrypt,
    #[error("failed to decrypt key envelope")]
    Decrypt,
    #[error("failed to serialize rotation manifest")]
    ManifestSerialization,
    #[error("invalid signature")]
    InvalidSignature,
}

impl DeviceKeypair {
    pub fn generate(device_id: DeviceId) -> Self {
        Self {
            device_id,
            signing_key: SigningKey::generate(&mut OsRng),
            wrapping_secret: StaticSecret::random_from_rng(OsRng),
        }
    }

    pub fn from_secret_bytes(
        device_id: DeviceId,
        signing_key: [u8; 32],
        wrapping_secret: [u8; 32],
    ) -> Self {
        Self {
            device_id,
            signing_key: SigningKey::from_bytes(&signing_key),
            wrapping_secret: StaticSecret::from(wrapping_secret),
        }
    }

    pub fn device_id(&self) -> &DeviceId {
        &self.device_id
    }

    pub fn signing_key_bytes_for_secure_storage(&self) -> [u8; 32] {
        self.signing_key.to_bytes()
    }

    pub fn wrapping_secret_bytes_for_secure_storage(&self) -> [u8; 32] {
        self.wrapping_secret.to_bytes()
    }

    pub fn public_device(&self) -> PublicDevice {
        PublicDevice {
            device_id: self.device_id.clone(),
            verifying_key: self.signing_key.verifying_key().to_bytes(),
            wrapping_public_key: PublicKey::from(&self.wrapping_secret).to_bytes(),
        }
    }

    pub fn unwrap_workspace_key(
        &self,
        workspace_id: &WorkspaceId,
        envelope: &DeviceKeyEnvelope,
    ) -> Result<PlaintextKey, DeviceKeyError> {
        if envelope.recipient_device_id != self.device_id {
            return Err(DeviceKeyError::WrongRecipient);
        }
        if &envelope.workspace_id != workspace_id {
            return Err(DeviceKeyError::WrongWorkspace);
        }

        let ephemeral_public = PublicKey::from(envelope.ephemeral_public_key);
        let shared_secret = self.wrapping_secret.diffie_hellman(&ephemeral_public);
        let wrapping_key = derive_wrapping_key(shared_secret.as_bytes(), envelope)?;
        let cipher = XChaCha20Poly1305::new((&wrapping_key).into());
        let aad = envelope_aad(envelope)?;
        let plaintext = cipher
            .decrypt(
                XNonce::from_slice(&envelope.nonce),
                Payload {
                    msg: &envelope.ciphertext,
                    aad: &aad,
                },
            )
            .map_err(|_| DeviceKeyError::Decrypt)?;
        let key_bytes: [u8; 32] = plaintext.try_into().map_err(|_| DeviceKeyError::Decrypt)?;
        Ok(PlaintextKey::from(key_bytes))
    }

    pub fn sign_rotation_manifest(
        &self,
        manifest: &KeyRotationManifest,
    ) -> Result<RotationSignature, DeviceKeyError> {
        let bytes = manifest_bytes(manifest)?;
        Ok(RotationSignature(self.signing_key.sign(&bytes).to_vec()))
    }
}

impl PublicDevice {
    pub fn verify_rotation_manifest(
        &self,
        manifest: &KeyRotationManifest,
        signature: &RotationSignature,
    ) -> Result<(), DeviceKeyError> {
        if self.device_id != manifest.author_device_id {
            return Err(DeviceKeyError::InvalidSignature);
        }
        let verifying_key = VerifyingKey::from_bytes(&self.verifying_key)
            .map_err(|_| DeviceKeyError::InvalidSignature)?;
        let signature_bytes: [u8; 64] = signature
            .0
            .as_slice()
            .try_into()
            .map_err(|_| DeviceKeyError::InvalidSignature)?;
        let signature = Signature::from_bytes(&signature_bytes);
        verifying_key
            .verify(&manifest_bytes(manifest)?, &signature)
            .map_err(|_| DeviceKeyError::InvalidSignature)
    }
}

impl KeyRotationManifest {
    pub fn new(
        workspace_id: &WorkspaceId,
        key_generation: u64,
        author_device_id: DeviceId,
    ) -> Self {
        Self {
            workspace_id: workspace_id.clone(),
            key_generation,
            author_device_id,
        }
    }
}

pub fn wrap_key_for_device(
    workspace_id: &WorkspaceId,
    key_generation: u64,
    device: &PublicDevice,
    key: &PlaintextKey,
) -> Result<DeviceKeyEnvelope, DeviceKeyError> {
    let recipient_public = PublicKey::from(device.wrapping_public_key);
    let ephemeral_secret = EphemeralSecret::random_from_rng(OsRng);
    let ephemeral_public = PublicKey::from(&ephemeral_secret);
    let envelope_stub = DeviceKeyEnvelope {
        recipient_device_id: device.device_id.clone(),
        workspace_id: workspace_id.clone(),
        key_generation,
        ephemeral_public_key: ephemeral_public.to_bytes(),
        nonce: Vec::new(),
        ciphertext: Vec::new(),
    };
    let shared_secret = ephemeral_secret.diffie_hellman(&recipient_public);
    let wrapping_key = derive_wrapping_key(shared_secret.as_bytes(), &envelope_stub)?;
    let cipher = XChaCha20Poly1305::new((&wrapping_key).into());
    let nonce = XChaCha20Poly1305::generate_nonce(&mut OsRng);
    let aad = envelope_aad(&envelope_stub)?;
    let ciphertext = cipher
        .encrypt(
            &nonce,
            Payload {
                msg: key.as_bytes(),
                aad: &aad,
            },
        )
        .map_err(|_| DeviceKeyError::Encrypt)?;

    Ok(DeviceKeyEnvelope {
        nonce: nonce.to_vec(),
        ciphertext,
        ..envelope_stub
    })
}

pub fn device_envelopes_for_rotation(
    workspace_id: &WorkspaceId,
    key_generation: u64,
    devices: &[PublicDevice],
    revoked_devices: &[DeviceId],
    key: &PlaintextKey,
) -> Result<Vec<DeviceKeyEnvelope>, DeviceKeyError> {
    devices
        .iter()
        .filter(|device| !revoked_devices.contains(&device.device_id))
        .map(|device| wrap_key_for_device(workspace_id, key_generation, device, key))
        .collect()
}

fn derive_wrapping_key(
    shared_secret: &[u8],
    envelope: &DeviceKeyEnvelope,
) -> Result<[u8; 32], DeviceKeyError> {
    let hkdf = Hkdf::<Sha256>::new(Some(b"cordal device envelope hkdf v1"), shared_secret);
    let mut key = [0_u8; 32];
    let info = envelope_aad(envelope)?;
    hkdf.expand(&info, &mut key)
        .map_err(|_| DeviceKeyError::Kdf)?;
    Ok(key)
}

fn envelope_aad(envelope: &DeviceKeyEnvelope) -> Result<Vec<u8>, DeviceKeyError> {
    serde_json::to_vec(&serde_json::json!({
        "product": "cordal",
        "version": "device_key_envelope_v1",
        "recipientDeviceId": envelope.recipient_device_id.as_str(),
        "workspaceId": envelope.workspace_id.as_str(),
        "keyGeneration": envelope.key_generation,
        "ephemeralPublicKey": envelope.ephemeral_public_key,
    }))
    .map_err(|_| DeviceKeyError::AssociatedData)
}

fn manifest_bytes(manifest: &KeyRotationManifest) -> Result<Vec<u8>, DeviceKeyError> {
    serde_json::to_vec(manifest).map_err(|_| DeviceKeyError::ManifestSerialization)
}
