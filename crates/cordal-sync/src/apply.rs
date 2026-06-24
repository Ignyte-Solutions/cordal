use crate::{
    conflict::{
        ConflictKind, ConflictRecord, ConflictSide, ConflictStatus, VersionChange, VersionRecord,
        conflict_file_path,
    },
    local_store::{LocalObjectStore, LocalStoreError},
    object_format::{ObjectFormatError, open_object},
    object_store::ObjectStore,
    pack::FilePack,
    planner::{LocalSyncManifest, SimulatedDevice},
};
use camino::{Utf8Path, Utf8PathBuf};
use cordal_crypto::aead::{AeadContext, ObjectType, PlaintextKey};
use std::{fs, io};

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ApplyWorkspaceReport {
    pub applied_paths: Vec<Utf8PathBuf>,
    pub observed_paths: Vec<Utf8PathBuf>,
    pub conflicts: Vec<ConflictRecord>,
}

#[derive(Debug, thiserror::Error)]
pub enum ApplyError {
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
    #[error("local store error: {0}")]
    Store(#[from] LocalStoreError),
    #[error("object format error: {0}")]
    ObjectFormat(#[from] ObjectFormatError),
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("unsafe relative path in decrypted pack")]
    UnsafePath,
}

pub fn apply_workspace_once(
    device: &SimulatedDevice,
    store: &LocalObjectStore,
    key: &PlaintextKey,
    manifest: &LocalSyncManifest,
) -> Result<(), ApplyError> {
    apply_workspace_once_inner(
        device,
        store,
        key,
        manifest,
        ApplyCollisionPolicy::Overwrite,
        &|_| Ok(false),
    )?;
    Ok(())
}

pub fn apply_workspace_once_preserving_local(
    device: &SimulatedDevice,
    store: &LocalObjectStore,
    key: &PlaintextKey,
    manifest: &LocalSyncManifest,
) -> Result<ApplyWorkspaceReport, ApplyError> {
    apply_workspace_once_preserving_local_with_baseline(device, store, key, manifest, |_| Ok(false))
}

pub fn apply_workspace_once_preserving_local_with_baseline<F>(
    device: &SimulatedDevice,
    store: &LocalObjectStore,
    key: &PlaintextKey,
    manifest: &LocalSyncManifest,
    baseline_matches: F,
) -> Result<ApplyWorkspaceReport, ApplyError>
where
    F: Fn(&Utf8Path) -> Result<bool, ApplyError>,
{
    apply_workspace_once_inner(
        device,
        store,
        key,
        manifest,
        ApplyCollisionPolicy::PreserveLocal,
        &baseline_matches,
    )
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ApplyCollisionPolicy {
    Overwrite,
    PreserveLocal,
}

fn apply_workspace_once_inner(
    device: &SimulatedDevice,
    store: &LocalObjectStore,
    key: &PlaintextKey,
    manifest: &LocalSyncManifest,
    policy: ApplyCollisionPolicy,
    baseline_matches: &impl Fn(&Utf8Path) -> Result<bool, ApplyError>,
) -> Result<ApplyWorkspaceReport, ApplyError> {
    let mut report = ApplyWorkspaceReport::default();
    for object in &manifest.objects {
        let encrypted = store.get(&object.object_id)?;
        let context = AeadContext {
            workspace_id: manifest.workspace_id.clone(),
            scope_id: manifest.scope_id.clone(),
            key_generation: manifest.key_generation,
            object_type: ObjectType::Pack,
            object_id: object.object_id.clone(),
            manifest_generation: Some(manifest.generation),
        };
        let plaintext = open_object(key, &context, &encrypted)?;
        let pack: FilePack = serde_json::from_slice(&plaintext)?;
        for entry in pack.entries {
            let relative = safe_relative_path(&entry.relative_path)?;
            match policy {
                ApplyCollisionPolicy::Overwrite => {
                    if entry.deleted {
                        delete_path(&device.workspace_root, &relative)?;
                    } else {
                        write_file(&device.workspace_root, &relative, &entry.contents)?;
                    }
                    report.applied_paths.push(relative.clone());
                    report.observed_paths.push(relative);
                }
                ApplyCollisionPolicy::PreserveLocal => {
                    if entry.deleted {
                        apply_delete_preserving_local(
                            device,
                            manifest,
                            &object.object_id.to_string(),
                            &relative,
                            baseline_matches,
                            &mut report,
                        )?;
                    } else {
                        apply_entry_preserving_local(
                            device,
                            manifest,
                            &object.object_id.to_string(),
                            &relative,
                            &entry.contents,
                            baseline_matches,
                            &mut report,
                        )?;
                    }
                }
            }
        }
    }

    Ok(report)
}

fn apply_entry_preserving_local(
    device: &SimulatedDevice,
    manifest: &LocalSyncManifest,
    remote_object_id: &str,
    relative: &Utf8Path,
    contents: &[u8],
    baseline_matches: &impl Fn(&Utf8Path) -> Result<bool, ApplyError>,
    report: &mut ApplyWorkspaceReport,
) -> Result<(), ApplyError> {
    let destination = device.workspace_root.join(relative);
    match fs::symlink_metadata(&destination) {
        Ok(metadata) if metadata.is_file() && !metadata.file_type().is_symlink() => {
            if fs::read(&destination)? == contents {
                report.observed_paths.push(relative.to_path_buf());
                return Ok(());
            }
            if baseline_matches(relative)? {
                write_file(&device.workspace_root, relative, contents)?;
                report.applied_paths.push(relative.to_path_buf());
                report.observed_paths.push(relative.to_path_buf());
                return Ok(());
            }
            let conflict_relative =
                write_remote_conflict_copy(device, manifest, relative, contents)?;
            report.conflicts.push(remote_apply_conflict_record(
                device,
                manifest,
                remote_object_id,
                relative,
                &conflict_relative,
            ));
            report.applied_paths.push(conflict_relative.clone());
            report.observed_paths.push(conflict_relative);
        }
        Ok(_) => {
            let conflict_relative =
                write_remote_conflict_copy(device, manifest, relative, contents)?;
            report.conflicts.push(remote_apply_conflict_record(
                device,
                manifest,
                remote_object_id,
                relative,
                &conflict_relative,
            ));
            report.applied_paths.push(conflict_relative.clone());
            report.observed_paths.push(conflict_relative);
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            write_file(&device.workspace_root, relative, contents)?;
            report.applied_paths.push(relative.to_path_buf());
            report.observed_paths.push(relative.to_path_buf());
        }
        Err(error) => return Err(error.into()),
    }
    Ok(())
}

fn apply_delete_preserving_local(
    device: &SimulatedDevice,
    manifest: &LocalSyncManifest,
    remote_object_id: &str,
    relative: &Utf8Path,
    baseline_matches: &impl Fn(&Utf8Path) -> Result<bool, ApplyError>,
    report: &mut ApplyWorkspaceReport,
) -> Result<(), ApplyError> {
    let destination = device.workspace_root.join(relative);
    match fs::symlink_metadata(&destination) {
        Ok(_) => {
            if baseline_matches(relative)? {
                delete_path(&device.workspace_root, relative)?;
                report.applied_paths.push(relative.to_path_buf());
                report.observed_paths.push(relative.to_path_buf());
            } else {
                report.conflicts.push(remote_apply_delete_conflict_record(
                    device,
                    manifest,
                    remote_object_id,
                    relative,
                ));
            }
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            report.observed_paths.push(relative.to_path_buf());
        }
        Err(error) => return Err(error.into()),
    }
    Ok(())
}

fn safe_relative_path(relative_path: &str) -> Result<Utf8PathBuf, ApplyError> {
    let relative = Utf8Path::new(relative_path);
    if relative.is_absolute()
        || relative_path
            .split('/')
            .any(|part| part == ".." || part == ".")
    {
        return Err(ApplyError::UnsafePath);
    }
    Ok(relative.to_path_buf())
}

fn delete_path(root: &Utf8Path, relative: &Utf8Path) -> Result<(), ApplyError> {
    let destination = root.join(relative);
    match fs::symlink_metadata(&destination) {
        Ok(metadata) if metadata.is_dir() && !metadata.file_type().is_symlink() => {
            fs::remove_dir_all(destination)?;
        }
        Ok(_) => {
            fs::remove_file(destination)?;
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }
    Ok(())
}

fn write_file(root: &Utf8Path, relative: &Utf8Path, contents: &[u8]) -> Result<(), ApplyError> {
    let destination = root.join(relative);
    if let Some(parent) = destination.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(destination, contents)?;
    Ok(())
}

fn write_remote_conflict_copy(
    device: &SimulatedDevice,
    manifest: &LocalSyncManifest,
    relative: &Utf8Path,
    contents: &[u8],
) -> Result<Utf8PathBuf, ApplyError> {
    let conflict_relative = conflict_file_path(
        relative,
        ConflictSide::Remote,
        manifest.author_device_id.as_str(),
        manifest.generation,
    );
    write_file(&device.workspace_root, &conflict_relative, contents)?;
    Ok(conflict_relative)
}

fn remote_apply_conflict_record(
    device: &SimulatedDevice,
    manifest: &LocalSyncManifest,
    remote_object_id: &str,
    original_relative: &Utf8Path,
    conflict_relative: &Utf8Path,
) -> ConflictRecord {
    let file_id = conflict_file_id(&manifest.workspace_id.to_string(), original_relative);
    let parent_version = manifest.generation.saturating_sub(1);
    ConflictRecord {
        id: remote_apply_conflict_id(
            &file_id,
            &device.device_id.to_string(),
            &manifest.author_device_id.to_string(),
            original_relative,
            manifest.generation,
        ),
        kind: ConflictKind::SameParentDivergentEdits,
        status: ConflictStatus::Unresolved,
        relative_path: original_relative.to_path_buf(),
        local: VersionRecord {
            file_id: file_id.clone(),
            relative_path: original_relative.to_path_buf(),
            content_ref: "local_uncommitted".to_owned(),
            logical_version: parent_version,
            parent_version,
            last_writer_device_id: device.device_id.to_string(),
            change: VersionChange::Present,
        },
        remote: VersionRecord {
            file_id,
            relative_path: conflict_relative.to_path_buf(),
            content_ref: remote_object_id.to_owned(),
            logical_version: manifest.generation,
            parent_version,
            last_writer_device_id: manifest.author_device_id.to_string(),
            change: VersionChange::Present,
        },
        resolution: None,
    }
}

fn remote_apply_delete_conflict_record(
    device: &SimulatedDevice,
    manifest: &LocalSyncManifest,
    remote_object_id: &str,
    original_relative: &Utf8Path,
) -> ConflictRecord {
    let file_id = conflict_file_id(&manifest.workspace_id.to_string(), original_relative);
    let parent_version = manifest.generation.saturating_sub(1);
    ConflictRecord {
        id: remote_apply_conflict_id(
            &file_id,
            &device.device_id.to_string(),
            &manifest.author_device_id.to_string(),
            original_relative,
            manifest.generation,
        ),
        kind: ConflictKind::EditDelete,
        status: ConflictStatus::Unresolved,
        relative_path: original_relative.to_path_buf(),
        local: VersionRecord {
            file_id: file_id.clone(),
            relative_path: original_relative.to_path_buf(),
            content_ref: "local_uncommitted".to_owned(),
            logical_version: parent_version,
            parent_version,
            last_writer_device_id: device.device_id.to_string(),
            change: VersionChange::Present,
        },
        remote: VersionRecord {
            file_id,
            relative_path: original_relative.to_path_buf(),
            content_ref: remote_object_id.to_owned(),
            logical_version: manifest.generation,
            parent_version,
            last_writer_device_id: manifest.author_device_id.to_string(),
            change: VersionChange::Deleted,
        },
        resolution: None,
    }
}

fn conflict_file_id(workspace_id: &str, relative: &Utf8Path) -> String {
    format!(
        "file_{:016X}",
        stable_hash(&format!("{workspace_id}:{relative}"))
    )
}

fn remote_apply_conflict_id(
    file_id: &str,
    local_device_id: &str,
    remote_device_id: &str,
    relative: &Utf8Path,
    generation: u64,
) -> String {
    format!(
        "cfl_{:026X}",
        stable_hash(&format!(
            "remote_apply:{file_id}:{local_device_id}:{remote_device_id}:{relative}:{generation}"
        ))
    )
}

fn stable_hash(value: &str) -> u64 {
    let mut hash = 0xcbf29ce484222325_u64;
    for byte in value.as_bytes() {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x100000001b3);
    }
    hash
}
