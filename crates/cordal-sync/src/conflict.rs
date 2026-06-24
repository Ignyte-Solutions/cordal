use camino::{Utf8Path, Utf8PathBuf};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct VersionRecord {
    pub file_id: String,
    pub relative_path: Utf8PathBuf,
    pub content_ref: String,
    pub logical_version: u64,
    pub parent_version: u64,
    pub last_writer_device_id: String,
    pub change: VersionChange,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum VersionChange {
    Present,
    Deleted,
    Renamed { from: Utf8PathBuf },
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ConflictRecord {
    pub id: String,
    pub kind: ConflictKind,
    pub status: ConflictStatus,
    pub relative_path: Utf8PathBuf,
    pub local: VersionRecord,
    pub remote: VersionRecord,
    pub resolution: Option<ConflictResolution>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ConflictKind {
    SameParentDivergentEdits,
    EditDelete,
    RenameEdit,
    PathCollision,
    CaseInsensitiveCollision,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ConflictStatus {
    Unresolved,
    Resolved,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ConflictResolution {
    KeepLocal,
    KeepRemote,
    KeepBoth,
    Resolved,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ConflictSide {
    Local,
    Remote,
}

pub fn detect_pair_conflict(
    local: &VersionRecord,
    remote: &VersionRecord,
) -> Option<ConflictRecord> {
    if local.file_id != remote.file_id || local.parent_version != remote.parent_version {
        return None;
    }

    let kind = if one_deleted(local, remote) {
        ConflictKind::EditDelete
    } else if one_renamed_and_other_edited(local, remote) {
        ConflictKind::RenameEdit
    } else if local.content_ref != remote.content_ref
        || local.logical_version != remote.logical_version
    {
        ConflictKind::SameParentDivergentEdits
    } else {
        return None;
    };

    Some(conflict_record(kind, local.clone(), remote.clone()))
}

pub fn detect_path_conflicts(records: &[VersionRecord]) -> Vec<ConflictRecord> {
    let mut conflicts = Vec::new();
    let mut exact_paths: BTreeMap<Utf8PathBuf, &VersionRecord> = BTreeMap::new();
    let mut case_paths: BTreeMap<String, &VersionRecord> = BTreeMap::new();
    let mut seen = HashSet::new();

    for record in records {
        if matches!(record.change, VersionChange::Deleted) {
            continue;
        }

        if let Some(first) = exact_paths.get(&record.relative_path) {
            if first.file_id != record.file_id {
                push_once(
                    &mut conflicts,
                    &mut seen,
                    ConflictKind::PathCollision,
                    (*first).clone(),
                    record.clone(),
                );
            }
        } else {
            exact_paths.insert(record.relative_path.clone(), record);
        }

        let case_key = record.relative_path.as_str().to_lowercase();
        if let Some(first) = case_paths.get(&case_key) {
            if first.file_id != record.file_id && first.relative_path != record.relative_path {
                push_once(
                    &mut conflicts,
                    &mut seen,
                    ConflictKind::CaseInsensitiveCollision,
                    (*first).clone(),
                    record.clone(),
                );
            }
        } else {
            case_paths.insert(case_key, record);
        }
    }

    conflicts
}

pub fn resolve_conflict(
    conflict: &ConflictRecord,
    resolution: ConflictResolution,
) -> ConflictRecord {
    let mut resolved = conflict.clone();
    resolved.status = ConflictStatus::Resolved;
    resolved.resolution = Some(resolution);
    resolved
}

pub fn conflict_file_path(
    original_path: &Utf8Path,
    side: ConflictSide,
    device_id: &str,
    logical_version: u64,
) -> Utf8PathBuf {
    let side = match side {
        ConflictSide::Local => "local",
        ConflictSide::Remote => "remote",
    };
    let parent = original_path.parent().unwrap_or_else(|| Utf8Path::new(""));
    let stem = original_path.file_stem().unwrap_or(original_path.as_str());
    let extension = original_path.extension();
    let name = match extension {
        Some(extension) => {
            format!("{stem}.cordal-conflict-{side}-{device_id}-v{logical_version}.{extension}")
        }
        None => format!(
            "{}.cordal-conflict-{side}-{device_id}-v{logical_version}",
            original_path.file_name().unwrap_or(stem)
        ),
    };

    if parent.as_str().is_empty() {
        Utf8PathBuf::from(name)
    } else {
        parent.join(name)
    }
}

fn conflict_record(
    kind: ConflictKind,
    local: VersionRecord,
    remote: VersionRecord,
) -> ConflictRecord {
    ConflictRecord {
        id: conflict_id(&kind, &local, &remote),
        kind,
        status: ConflictStatus::Unresolved,
        relative_path: local.relative_path.clone(),
        local,
        remote,
        resolution: None,
    }
}

fn conflict_id(kind: &ConflictKind, local: &VersionRecord, remote: &VersionRecord) -> String {
    let kind = format!("{kind:?}").to_ascii_lowercase();
    let mut hash = 0xcbf29ce484222325_u64;
    for byte in format!(
        "{kind}:{}:{}:{}:{}:{}:{}",
        local.file_id,
        local.relative_path,
        local.logical_version,
        remote.file_id,
        remote.relative_path,
        remote.logical_version
    )
    .as_bytes()
    {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x100000001b3);
    }
    format!("cfl_{hash:026X}")
}

fn one_deleted(local: &VersionRecord, remote: &VersionRecord) -> bool {
    matches!(local.change, VersionChange::Deleted)
        != matches!(remote.change, VersionChange::Deleted)
}

fn one_renamed_and_other_edited(local: &VersionRecord, remote: &VersionRecord) -> bool {
    let local_renamed = matches!(local.change, VersionChange::Renamed { .. });
    let remote_renamed = matches!(remote.change, VersionChange::Renamed { .. });
    let content_changed = local.content_ref != remote.content_ref;
    local_renamed != remote_renamed && content_changed
}

fn push_once(
    conflicts: &mut Vec<ConflictRecord>,
    seen: &mut HashSet<String>,
    kind: ConflictKind,
    local: VersionRecord,
    remote: VersionRecord,
) {
    let conflict = conflict_record(kind, local, remote);
    if seen.insert(conflict.id.clone()) {
        conflicts.push(conflict);
    }
}
