use crate::{
    local_store::{LocalObjectStore, LocalStoreError},
    object_format::{ObjectFormatError, seal_object},
    object_store::ObjectStore,
    pack::{FilePack, FilePackEntry},
};
use camino::{Utf8Path, Utf8PathBuf};
use cordal_config::ignore_defaults::{
    default_ignore_rules, should_sync_relative_path_with_patterns,
};
use cordal_core::ids::{DeviceId, ObjectId, ScopeId, WorkspaceId};
use cordal_crypto::aead::{AeadContext, ObjectType, PlaintextKey};
use sha2::{Digest, Sha256};
use std::{fs, io};

const CROCKFORD_ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
const MAX_PACK_PLAINTEXT_BYTES: usize = 8 * 1024 * 1024;
const MAX_PACK_ENTRIES: usize = 512;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SimulatedDevice {
    pub device_id: DeviceId,
    pub workspace_root: Utf8PathBuf,
    pub state_dir: Utf8PathBuf,
    pub config_dir: Utf8PathBuf,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LocalSyncManifest {
    pub workspace_id: WorkspaceId,
    pub scope_id: ScopeId,
    pub key_generation: u64,
    pub generation: u64,
    pub author_device_id: DeviceId,
    pub objects: Vec<LocalSyncObject>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LocalSyncPlan {
    pub manifest: LocalSyncManifest,
    pub packaged_paths: Vec<Utf8PathBuf>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LocalSyncObject {
    pub object_id: ObjectId,
}

#[derive(Debug, thiserror::Error)]
pub enum PlannerError {
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
    #[error("local store error: {0}")]
    Store(#[from] LocalStoreError),
    #[error("object format error: {0}")]
    ObjectFormat(#[from] ObjectFormatError),
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("workspace path is not valid UTF-8")]
    NonUtf8Path,
    #[error("invalid relative path")]
    InvalidRelativePath,
    #[error("invalid generated object id: {0}")]
    InvalidObjectId(#[from] cordal_core::ids::OpaqueIdError),
}

impl SimulatedDevice {
    pub fn new(
        device_id: DeviceId,
        workspace_root: Utf8PathBuf,
        state_dir: Utf8PathBuf,
        config_dir: Utf8PathBuf,
    ) -> Self {
        Self {
            device_id,
            workspace_root,
            state_dir,
            config_dir,
        }
    }

    pub fn sqlite_path(&self) -> Utf8PathBuf {
        self.state_dir.join("cordal.sqlite3")
    }
}

pub fn sync_workspace_once(
    device: &SimulatedDevice,
    store: &LocalObjectStore,
    key: &PlaintextKey,
    workspace_id: &WorkspaceId,
    scope_id: &ScopeId,
    generation: u64,
) -> Result<LocalSyncManifest, PlannerError> {
    sync_workspace_once_with_generations(
        device,
        store,
        key,
        workspace_id,
        scope_id,
        generation,
        generation,
    )
}

pub fn sync_workspace_once_with_generations(
    device: &SimulatedDevice,
    store: &LocalObjectStore,
    key: &PlaintextKey,
    workspace_id: &WorkspaceId,
    scope_id: &ScopeId,
    key_generation: u64,
    manifest_generation: u64,
) -> Result<LocalSyncManifest, PlannerError> {
    sync_workspace_once_with_generations_and_ignores(
        device,
        store,
        key,
        workspace_id,
        scope_id,
        key_generation,
        manifest_generation,
        &[],
    )
}

#[allow(clippy::too_many_arguments)]
pub fn sync_workspace_once_with_generations_and_ignores(
    device: &SimulatedDevice,
    store: &LocalObjectStore,
    key: &PlaintextKey,
    workspace_id: &WorkspaceId,
    scope_id: &ScopeId,
    key_generation: u64,
    manifest_generation: u64,
    custom_ignore_patterns: &[String],
) -> Result<LocalSyncManifest, PlannerError> {
    sync_workspace_once_with_generations_ignores_and_filter(
        device,
        store,
        key,
        workspace_id,
        scope_id,
        key_generation,
        manifest_generation,
        custom_ignore_patterns,
        |_| true,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn sync_workspace_once_with_generations_ignores_and_filter<F>(
    device: &SimulatedDevice,
    store: &LocalObjectStore,
    key: &PlaintextKey,
    workspace_id: &WorkspaceId,
    scope_id: &ScopeId,
    key_generation: u64,
    manifest_generation: u64,
    custom_ignore_patterns: &[String],
    should_include_file: F,
) -> Result<LocalSyncManifest, PlannerError>
where
    F: Fn(&Utf8Path) -> bool,
{
    sync_workspace_once_with_generations_ignores_filter_and_tombstones(
        device,
        store,
        key,
        workspace_id,
        scope_id,
        key_generation,
        manifest_generation,
        custom_ignore_patterns,
        should_include_file,
        &[],
    )
}

#[allow(clippy::too_many_arguments)]
pub fn sync_workspace_once_with_generations_ignores_filter_and_tombstones<F>(
    device: &SimulatedDevice,
    store: &LocalObjectStore,
    key: &PlaintextKey,
    workspace_id: &WorkspaceId,
    scope_id: &ScopeId,
    key_generation: u64,
    manifest_generation: u64,
    custom_ignore_patterns: &[String],
    should_include_file: F,
    tombstone_paths: &[Utf8PathBuf],
) -> Result<LocalSyncManifest, PlannerError>
where
    F: Fn(&Utf8Path) -> bool,
{
    sync_workspace_once_with_generations_ignores_filter_tombstones_and_report(
        device,
        store,
        key,
        workspace_id,
        scope_id,
        key_generation,
        manifest_generation,
        custom_ignore_patterns,
        should_include_file,
        tombstone_paths,
    )
    .map(|plan| plan.manifest)
}

#[allow(clippy::too_many_arguments)]
pub fn sync_workspace_once_with_generations_ignores_filter_tombstones_and_report<F>(
    device: &SimulatedDevice,
    store: &LocalObjectStore,
    key: &PlaintextKey,
    workspace_id: &WorkspaceId,
    scope_id: &ScopeId,
    key_generation: u64,
    manifest_generation: u64,
    custom_ignore_patterns: &[String],
    should_include_file: F,
    tombstone_paths: &[Utf8PathBuf],
) -> Result<LocalSyncPlan, PlannerError>
where
    F: Fn(&Utf8Path) -> bool,
{
    let mut files = Vec::new();
    collect_syncable_files(
        &device.workspace_root,
        &device.workspace_root,
        custom_ignore_patterns,
        &should_include_file,
        &mut files,
    )?;
    files.sort();

    let mut objects = Vec::new();
    let mut entries = Vec::new();
    let mut pack_estimated_bytes = 0_usize;
    let mut pack_sequence = 1_u64;
    let mut packaged_paths = Vec::new();

    for relative_path in files {
        let absolute_path = device.workspace_root.join(&relative_path);
        let contents = match fs::read(absolute_path) {
            Ok(contents) => contents,
            Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
            Err(error) => return Err(error.into()),
        };
        let entry_estimated_bytes = relative_path.as_str().len() + contents.len();

        if !entries.is_empty()
            && (entries.len() >= MAX_PACK_ENTRIES
                || pack_estimated_bytes + entry_estimated_bytes > MAX_PACK_PLAINTEXT_BYTES)
        {
            objects.push(seal_pack(
                device,
                store,
                key,
                workspace_id,
                scope_id,
                key_generation,
                manifest_generation,
                pack_sequence,
                std::mem::take(&mut entries),
            )?);
            pack_sequence += 1;
            pack_estimated_bytes = 0;
        }

        pack_estimated_bytes += entry_estimated_bytes;
        entries.push(FilePackEntry {
            relative_path: relative_path.to_string(),
            contents,
            deleted: false,
        });
        packaged_paths.push(relative_path);
    }

    let mut tombstones = tombstone_paths.to_vec();
    tombstones.sort();
    tombstones.dedup();
    for relative_path in tombstones {
        reject_unsafe_relative_path(&relative_path)?;
        let entry_estimated_bytes = relative_path.as_str().len() + 1;

        if !entries.is_empty()
            && (entries.len() >= MAX_PACK_ENTRIES
                || pack_estimated_bytes + entry_estimated_bytes > MAX_PACK_PLAINTEXT_BYTES)
        {
            objects.push(seal_pack(
                device,
                store,
                key,
                workspace_id,
                scope_id,
                key_generation,
                manifest_generation,
                pack_sequence,
                std::mem::take(&mut entries),
            )?);
            pack_sequence += 1;
            pack_estimated_bytes = 0;
        }

        pack_estimated_bytes += entry_estimated_bytes;
        entries.push(FilePackEntry {
            relative_path: relative_path.to_string(),
            contents: Vec::new(),
            deleted: true,
        });
        packaged_paths.push(relative_path);
    }

    if !entries.is_empty() {
        objects.push(seal_pack(
            device,
            store,
            key,
            workspace_id,
            scope_id,
            key_generation,
            manifest_generation,
            pack_sequence,
            entries,
        )?);
    }

    Ok(LocalSyncPlan {
        manifest: LocalSyncManifest {
            workspace_id: workspace_id.clone(),
            scope_id: scope_id.clone(),
            key_generation,
            generation: manifest_generation,
            author_device_id: device.device_id.clone(),
            objects,
        },
        packaged_paths,
    })
}

fn reject_unsafe_relative_path(relative_path: &Utf8Path) -> Result<(), PlannerError> {
    if relative_path.is_absolute() {
        return Err(PlannerError::InvalidRelativePath);
    }
    let components = relative_path
        .as_str()
        .split('/')
        .filter(|component| !component.is_empty())
        .collect::<Vec<_>>();
    if components.is_empty()
        || components
            .iter()
            .any(|component| *component == "." || *component == ".." || component.contains('\0'))
    {
        return Err(PlannerError::InvalidRelativePath);
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn seal_pack(
    device: &SimulatedDevice,
    store: &LocalObjectStore,
    key: &PlaintextKey,
    workspace_id: &WorkspaceId,
    scope_id: &ScopeId,
    key_generation: u64,
    manifest_generation: u64,
    pack_sequence: u64,
    entries: Vec<FilePackEntry>,
) -> Result<LocalSyncObject, PlannerError> {
    let object_id = generated_object_id(&device.device_id, manifest_generation, pack_sequence)?;
    let pack = FilePack::from_entries(entries);
    let plaintext = serde_json::to_vec(&pack)?;
    let context = AeadContext {
        workspace_id: workspace_id.clone(),
        scope_id: scope_id.clone(),
        key_generation,
        object_type: ObjectType::Pack,
        object_id: object_id.clone(),
        manifest_generation: Some(manifest_generation),
    };
    let encrypted = seal_object(key, &context, &plaintext)?;
    store.put(&encrypted)?;
    Ok(LocalSyncObject { object_id })
}

fn collect_syncable_files(
    root: &Utf8Path,
    current: &Utf8Path,
    custom_ignore_patterns: &[String],
    should_include_file: &impl Fn(&Utf8Path) -> bool,
    out: &mut Vec<Utf8PathBuf>,
) -> Result<(), PlannerError> {
    if !current.exists() {
        return Ok(());
    }

    for entry in fs::read_dir(current)? {
        let path =
            Utf8PathBuf::from_path_buf(entry?.path()).map_err(|_| PlannerError::NonUtf8Path)?;
        let relative = path
            .strip_prefix(root)
            .map_err(|_| PlannerError::InvalidRelativePath)?
            .to_path_buf();

        if !should_sync_relative_path_with_patterns(
            &relative,
            &default_ignore_rules(),
            custom_ignore_patterns,
        ) {
            continue;
        }

        if path.is_dir() {
            collect_syncable_files(
                root,
                &path,
                custom_ignore_patterns,
                should_include_file,
                out,
            )?;
        } else if path.is_file() && should_include_file(&relative) {
            out.push(relative);
        }
    }

    Ok(())
}

fn generated_object_id(
    device_id: &DeviceId,
    generation: u64,
    sequence: u64,
) -> Result<ObjectId, PlannerError> {
    let digest = Sha256::digest(format!("{device_id}:{generation}:{sequence}").as_bytes());
    let mut bytes = [0_u8; 16];
    bytes.copy_from_slice(&digest[..16]);
    let mut value = u128::from_be_bytes(bytes);
    let mut encoded = [b'0'; 26];
    for index in (0..encoded.len()).rev() {
        encoded[index] = CROCKFORD_ALPHABET[(value & 31) as usize];
        value >>= 5;
    }

    ObjectId::parse(format!("obj_{}", String::from_utf8_lossy(&encoded))).map_err(Into::into)
}
