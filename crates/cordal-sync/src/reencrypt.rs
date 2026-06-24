use crate::{
    local_store::{LocalObjectStore, LocalStoreError},
    object_format::{EncryptedObject, ObjectFormatError, ObjectHeader, open_object, seal_object},
    object_store::ObjectStore,
};
use cordal_core::ids::{ObjectId, OpaqueIdError, ScopeId, WorkspaceId};
use cordal_crypto::aead::{AeadContext, ObjectType, PlaintextKey};
use std::fs;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReencryptHistoryStats {
    pub encrypted_objects_scanned: usize,
    pub objects_rewritten: usize,
    pub objects_already_latest: usize,
}

#[derive(Debug)]
pub struct ReencryptKeyRequest<'a> {
    pub workspace_id: &'a WorkspaceId,
    pub scope_id: &'a ScopeId,
    pub generation: u64,
}

#[derive(Debug, thiserror::Error)]
pub enum ReencryptHistoryError {
    #[error("--latest-generation must be greater than 0")]
    InvalidLatestGeneration,
    #[error(
        "object was encrypted by future generation {object_generation}, latest local generation is {latest_generation}"
    )]
    FutureGeneration {
        object_generation: u64,
        latest_generation: u64,
    },
    #[error("key unavailable for generation {generation}")]
    KeyUnavailable { generation: u64 },
    #[error("unsupported object type in encrypted object header: {object_type}")]
    UnsupportedObjectType { object_type: String },
    #[error("invalid opaque id in encrypted object header: {0}")]
    InvalidHeaderId(#[from] OpaqueIdError),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("local store error: {0}")]
    LocalStore(#[from] LocalStoreError),
    #[error("object format error: {0}")]
    ObjectFormat(#[from] ObjectFormatError),
}

pub fn reencrypt_history<F>(
    store: &LocalObjectStore,
    latest_generation: u64,
    mut key_for_generation: F,
) -> Result<ReencryptHistoryStats, ReencryptHistoryError>
where
    F: FnMut(ReencryptKeyRequest<'_>) -> Option<PlaintextKey>,
{
    if latest_generation == 0 {
        return Err(ReencryptHistoryError::InvalidLatestGeneration);
    }

    let mut stats = ReencryptHistoryStats {
        encrypted_objects_scanned: 0,
        objects_rewritten: 0,
        objects_already_latest: 0,
    };

    for path in store.object_paths()? {
        if path.extension() != Some("json") {
            continue;
        }
        let object = EncryptedObject::from_json_bytes(&fs::read(path)?)?;
        stats.encrypted_objects_scanned += 1;

        let object_generation = object.header.key_generation;
        if object_generation > latest_generation {
            return Err(ReencryptHistoryError::FutureGeneration {
                object_generation,
                latest_generation,
            });
        }
        if object_generation == latest_generation {
            stats.objects_already_latest += 1;
            continue;
        }

        let old_context = context_from_header(&object.header)?;
        let old_key = key_for_generation(ReencryptKeyRequest {
            workspace_id: &old_context.workspace_id,
            scope_id: &old_context.scope_id,
            generation: object_generation,
        })
        .ok_or(ReencryptHistoryError::KeyUnavailable {
            generation: object_generation,
        })?;
        let latest_key = key_for_generation(ReencryptKeyRequest {
            workspace_id: &old_context.workspace_id,
            scope_id: &old_context.scope_id,
            generation: latest_generation,
        })
        .ok_or(ReencryptHistoryError::KeyUnavailable {
            generation: latest_generation,
        })?;
        let plaintext = open_object(&old_key, &old_context, &object)?;
        let latest_context = AeadContext {
            key_generation: latest_generation,
            ..old_context
        };
        let rewritten = seal_object(&latest_key, &latest_context, &plaintext)?;
        store.put(&rewritten)?;
        stats.objects_rewritten += 1;
    }

    Ok(stats)
}

fn context_from_header(header: &ObjectHeader) -> Result<AeadContext, ReencryptHistoryError> {
    Ok(AeadContext {
        workspace_id: WorkspaceId::parse(header.workspace_id.clone())?,
        scope_id: ScopeId::parse(header.scope_id.clone())?,
        key_generation: header.key_generation,
        object_type: object_type_from_header(&header.object_type)?,
        object_id: ObjectId::parse(header.object_id.clone())?,
        manifest_generation: header.manifest_generation,
    })
}

fn object_type_from_header(value: &str) -> Result<ObjectType, ReencryptHistoryError> {
    match value {
        "pack" => Ok(ObjectType::Pack),
        "manifest" => Ok(ObjectType::Manifest),
        _ => Err(ReencryptHistoryError::UnsupportedObjectType {
            object_type: value.to_owned(),
        }),
    }
}
