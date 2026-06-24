use crate::{
    device::DeviceType,
    ids::{DeviceId, InviteId, ManifestId, WorkspaceId},
};
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum WorkspaceEvent {
    #[serde(rename_all = "camelCase")]
    ManifestAvailable {
        workspace_id: WorkspaceId,
        manifest_id: ManifestId,
        generation: u64,
        author_device_id: DeviceId,
    },
    #[serde(rename_all = "camelCase")]
    DeviceRevoked {
        workspace_id: WorkspaceId,
        device_id: DeviceId,
        key_generation: u64,
        revoked_at: String,
    },
    #[serde(rename_all = "camelCase")]
    KeyRotationAvailable {
        workspace_id: WorkspaceId,
        key_generation: u64,
        rotation_manifest_id: ManifestId,
    },
    #[serde(rename_all = "camelCase")]
    JoinRequested {
        workspace_id: WorkspaceId,
        invite_id: InviteId,
        device_id: DeviceId,
        device_type: DeviceType,
        fingerprint: String,
        requested_at: String,
    },
    #[serde(rename_all = "camelCase")]
    JoinApproved {
        workspace_id: WorkspaceId,
        device_id: DeviceId,
        approved_at: String,
    },
    #[serde(rename_all = "camelCase")]
    QuotaChanged {
        workspace_id: WorkspaceId,
        plan: WorkspacePlan,
        storage_bytes_used: u64,
        storage_bytes_limit: u64,
        personal_devices_limit: u32,
        temporary_agent_vm_devices_limit: u32,
    },
    #[serde(rename_all = "camelCase")]
    ConflictCountChanged {
        workspace_id: WorkspaceId,
        unresolved_conflict_count: u64,
    },
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum WorkspacePlan {
    Free,
    Pro,
    Power,
    Enterprise,
}
