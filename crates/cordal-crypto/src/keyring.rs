use crate::aead::PlaintextKey;
use hkdf::Hkdf;
use sha2::Sha256;

#[derive(Clone)]
pub struct WorkspaceKeys {
    root_key: PlaintextKey,
}

#[derive(Debug, thiserror::Error)]
pub enum KeyringError {
    #[error("HKDF output length is invalid")]
    InvalidLength,
}

impl WorkspaceKeys {
    pub fn generate() -> Self {
        Self {
            root_key: PlaintextKey::random(),
        }
    }

    pub fn from_root_key(root_key: PlaintextKey) -> Self {
        Self { root_key }
    }

    pub fn root_key(&self) -> &PlaintextKey {
        &self.root_key
    }

    pub fn derive_default_project_key(&self) -> Result<PlaintextKey, KeyringError> {
        derive_key(self.root_key.as_bytes(), b"cordal default project key v1")
    }

    pub fn derive_scoped_key(&self, scope_label: &[u8]) -> Result<PlaintextKey, KeyringError> {
        let mut info = b"cordal scoped project key v1:".to_vec();
        info.extend_from_slice(scope_label);
        derive_key(self.root_key.as_bytes(), &info)
    }
}

fn derive_key(input_key_material: &[u8], info: &[u8]) -> Result<PlaintextKey, KeyringError> {
    let hkdf = Hkdf::<Sha256>::new(Some(b"cordal keyring hkdf salt v1"), input_key_material);
    let mut output = [0_u8; 32];
    hkdf.expand(info, &mut output)
        .map_err(|_| KeyringError::InvalidLength)?;
    Ok(PlaintextKey::from(output))
}
