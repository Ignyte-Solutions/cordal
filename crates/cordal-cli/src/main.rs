use anyhow::{Context, Result, bail, ensure};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use camino::{Utf8Path, Utf8PathBuf};
use clap::{Parser, Subcommand, ValueEnum};
use cordal_cloud::{
    api_client::{
        ApiClient, CreateDeviceRequest, CreateInviteRequest, CreateWorkspaceRequest,
        DeviceResponse, DownloadGrantRequest, JoinWorkspaceRequest, ManifestCommitRequest,
        RecoveryEnvelopePayload, StoreKeyEnvelopeRequest, StoreRecoveryEnvelopeRequest,
        UploadGrantObject, UploadGrantRequest, WorkspaceEventsMode, WorkspaceEventsPlan,
    },
    cloud_object_sync::CloudObjectSync,
    r2_store::R2ObjectStore,
    retry::RetryPolicy,
};
use cordal_config::config::{ConfigFile, WorkspaceConfig, WorkspaceMode};
use cordal_core::{
    events::WorkspaceEvent,
    ids::{DeviceId, ObjectId, ScopeId, WorkspaceId},
};
use cordal_crypto::{
    aead::PlaintextKey,
    device_keys::{DeviceKeyEnvelope, DeviceKeypair, PublicDevice, wrap_key_for_device},
    keyring::WorkspaceKeys,
    recovery::{RecoveryEnvelope, RecoveryPhrase},
};
use cordal_daemon::{
    DaemonRunOptions, ProtectedIgnoredCandidatesReport, WorkspaceEventWaiter,
    deleted_entry_fingerprint, file_entry_fingerprint, path_digest_for_relative_path,
    print_protected_ignored_candidate_warning, run_once, syncable_relative_paths,
};
use cordal_db::journal::JournalDb;
use cordal_deps::{
    detect::detect_dependency_commands,
    repair::{
        ApprovedDependencyCommand, DetectedDependencyCommand, RepairDecision, RepairPolicy,
        decide_repair, repair_command_spec,
    },
};
use cordal_os::secure_store::{
    FallbackAccess, FallbackFileStore, FallbackState, FileFallbackKey, SecureStore,
    SecureStoreError, SystemSecureStore,
};
use cordal_sync::{
    apply::{
        ApplyError, apply_workspace_once, apply_workspace_once_preserving_local_with_baseline,
    },
    conflict::{ConflictRecord, ConflictResolution, ConflictStatus, resolve_conflict},
    local_store::LocalObjectStore,
    object_format::EncryptedObject,
    object_store::ObjectStore,
    planner::{
        LocalSyncManifest, LocalSyncObject, SimulatedDevice, sync_workspace_once,
        sync_workspace_once_with_generations_ignores_filter_tombstones_and_report,
    },
    reencrypt::{ReencryptHistoryStats, reencrypt_history},
};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    env, fs,
    io::{self, Write},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    thread,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tempfile::tempdir;
use time::{OffsetDateTime, format_description::well_known::Rfc3339};

const DEFAULT_API_BASE_URL: &str = "https://api.cordal.dev";
const DEFAULT_AUTH_TOKEN: &str = "mock_user_e2e";
const DEFAULT_LINUX_RUNNER_IMAGE: &str = "ghcr.io/cordal/e2e-linux:latest";
const DEFAULT_LINUX_SOURCE_BUILD_IMAGE: &str = "rust:1.94-bookworm";
const E2E_KEY_BYTES: [u8; 32] = [4_u8; 32];
const E2E_CLOUD_RETRY_ATTEMPTS: u32 = 3;
const LIVE_EVENT_SAFETY_POLL_INTERVAL: Duration = Duration::from_secs(5);
const EXPECTED_ENV_FILE: &str = "DATABASE_URL=postgres://fixture";
const EXPECTED_SECRET_FILE: &str = "fixture-private-token-value";
const EXPECTED_LINUX_FILE: &str = "src/linux-generated.txt";
const EXPECTED_LINUX_FILE_CONTENT: &str = "linux-generated-private-token-value";
const GUEST_MANIFEST_PREFIX: &str = "CORDAL_E2E_GUEST_MANIFEST ";

fn auth_token_from_arg_or_env(arg: Option<&str>) -> Option<String> {
    arg.map(str::to_owned)
        .or_else(|| env::var("CORDAL_AUTH_TOKEN").ok())
        .filter(|token| !token.trim().is_empty())
}

fn required_auth_token_from_arg_or_env(arg: Option<&str>) -> Result<String> {
    auth_token_from_arg_or_env(arg).ok_or_else(|| {
        anyhow::anyhow!("auth token required; pass --auth-token or set CORDAL_AUTH_TOKEN")
    })
}
const CROCKFORD_ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

type EncryptedPayloads = BTreeMap<String, Vec<u8>>;
type PreparedUploadBatch = (Vec<UploadGrantObject>, EncryptedPayloads);

#[derive(Debug, Parser)]
#[command(name = "cordal")]
#[command(about = "Zero-knowledge developer workspace sync")]
struct Cli {
    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(Debug, Subcommand)]
enum Commands {
    Conflicts(ConflictsCommand),
    Deps(DepsCommand),
    Devices(DevicesCommand),
    Doctor(DoctorArgs),
    E2e(E2eCommand),
    Init(InitArgs),
    InstallService(ServiceArgs),
    Join(JoinArgs),
    Security(SecurityCommand),
    #[command(hide = true)]
    ServiceRun(ServiceRunArgs),
    ServiceStatus(ServiceArgs),
    Status(StatusArgs),
    UninstallService(ServiceArgs),
    Watch(WatchArgs),
}

#[derive(Debug, Parser)]
struct ConflictsCommand {
    #[command(subcommand)]
    command: ConflictsSubcommand,
}

#[derive(Debug, Subcommand)]
enum ConflictsSubcommand {
    List(ConflictFolderArgs),
    Show(ConflictIdArgs),
    KeepLocal(ConflictIdArgs),
    KeepRemote(ConflictIdArgs),
    KeepBoth(ConflictIdArgs),
    Resolved(ConflictIdArgs),
}

#[derive(Debug, Parser)]
struct DepsCommand {
    #[command(subcommand)]
    command: DepsSubcommand,
}

#[derive(Debug, Subcommand)]
enum DepsSubcommand {
    Approve(DepsApproveArgs),
    Status(ConflictFolderArgs),
    Run(DepsRunArgs),
}

#[derive(Debug, Parser)]
struct DevicesCommand {
    #[command(subcommand)]
    command: DevicesSubcommand,
}

#[derive(Debug, Subcommand)]
enum DevicesSubcommand {
    Invite(DeviceInviteArgs),
    List(DeviceListArgs),
    Revoke(DeviceRevokeArgs),
}

#[derive(Debug, Parser)]
struct ConflictFolderArgs {
    #[arg(default_value = ".")]
    folder: String,
}

#[derive(Debug, Parser)]
struct ConflictIdArgs {
    folder: String,
    conflict_id: String,
}

#[derive(Debug, Parser)]
struct DepsRunArgs {
    #[arg(default_value = ".")]
    folder: String,
    #[arg(long)]
    dry_run: bool,
}

#[derive(Debug, Parser)]
struct DepsApproveArgs {
    #[arg(default_value = ".")]
    folder: String,
    #[arg(long)]
    lockfile: String,
    #[arg(long)]
    command: String,
}

#[derive(Debug, Parser)]
struct DoctorArgs {
    #[arg(default_value = ".")]
    folder: String,
    #[arg(long)]
    redacted: bool,
}

#[derive(Debug, Parser)]
struct DeviceInviteArgs {
    workspace_id: String,
    #[arg(long)]
    created_by_device: Option<String>,
    #[arg(long, value_enum)]
    device_type: Option<CliDeviceType>,
    #[arg(long, default_value_t = 900)]
    ttl_seconds: u64,
    #[arg(long, default_value = DEFAULT_API_BASE_URL)]
    api_base_url: String,
    #[arg(long)]
    auth_token: Option<String>,
}

#[derive(Debug, Parser)]
struct DeviceListArgs {
    workspace_id: String,
    #[arg(long, default_value = DEFAULT_API_BASE_URL)]
    api_base_url: String,
    #[arg(long)]
    auth_token: Option<String>,
}

#[derive(Debug, Parser)]
struct DeviceRevokeArgs {
    workspace_id: String,
    device_id: String,
    #[arg(long, default_value = DEFAULT_API_BASE_URL)]
    api_base_url: String,
    #[arg(long)]
    auth_token: Option<String>,
    #[arg(long)]
    rotate_local: Option<String>,
    #[arg(long)]
    state_dir: Option<String>,
    #[arg(long)]
    confirm_rotation: bool,
}

#[derive(Debug, Parser)]
struct JoinArgs {
    #[arg(long)]
    invite_token: String,
    #[arg(long)]
    device_id: String,
    #[arg(long, value_enum)]
    device_type: Option<CliDeviceType>,
    #[arg(long)]
    public_signing_key: Option<String>,
    #[arg(long)]
    public_wrapping_key: Option<String>,
    #[arg(long)]
    folder: Option<String>,
    #[arg(long)]
    state_dir: Option<String>,
    #[arg(long)]
    scope_id: Option<String>,
    #[arg(long, default_value = "single-project", value_enum)]
    mode: InitWorkspaceMode,
    #[arg(long, default_value = "manual", value_enum)]
    dependency_repair: InitDependencyRepair,
    #[arg(long)]
    auth_token: Option<String>,
    #[arg(long, default_value = DEFAULT_API_BASE_URL)]
    api_base_url: String,
}

#[derive(Debug, Parser)]
struct ServiceArgs {
    #[arg(long)]
    dry_run: bool,
    #[arg(long)]
    workspace: Option<String>,
    #[arg(long)]
    state_dir: Option<String>,
    #[arg(long, default_value = DEFAULT_API_BASE_URL)]
    api_base_url: String,
    #[arg(long)]
    auth_token: Option<String>,
    #[arg(long, hide = true)]
    service_no_cloud_sync: bool,
}

#[derive(Clone, Debug, Parser)]
struct ServiceRunArgs {
    #[arg(long)]
    service_name: Option<String>,
    #[arg(long)]
    env_file: PathBuf,
    #[arg(long)]
    once: bool,
    #[arg(long, default_value_t = 2_000)]
    poll_interval_ms: u64,
    #[arg(long)]
    max_iterations: Option<usize>,
    #[arg(long, hide = true)]
    no_cloud_sync: bool,
    #[arg(long, hide = true)]
    foreground: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, ValueEnum)]
enum CliDeviceType {
    Personal,
    TemporaryAgentVm,
    ServerRemoteDevBox,
}

#[derive(Debug, Parser)]
struct InitArgs {
    folder: String,
    #[arg(long, value_enum)]
    mode: Option<InitWorkspaceMode>,
    #[arg(long, value_enum)]
    dependency_repair: Option<InitDependencyRepair>,
    #[arg(long)]
    state_dir: Option<String>,
    #[arg(long, default_value = DEFAULT_API_BASE_URL)]
    api_base_url: String,
    #[arg(long)]
    auth_token: Option<String>,
    #[arg(long)]
    force: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, ValueEnum)]
enum InitWorkspaceMode {
    SingleProject,
    ProjectsFolder,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, ValueEnum)]
enum InitDependencyRepair {
    Manual,
    Auto,
}

#[derive(Debug, Parser)]
struct StatusArgs {
    #[arg(default_value = ".")]
    folder: String,
    #[arg(long, default_value = DEFAULT_API_BASE_URL)]
    api_base_url: String,
    #[arg(long)]
    disable_websocket: bool,
}

#[derive(Debug, Parser)]
struct WatchArgs {
    folder: Option<String>,
    #[arg(long)]
    workspace: Option<String>,
    #[arg(long)]
    state_dir: Option<String>,
    #[arg(long, default_value = DEFAULT_API_BASE_URL)]
    api_base_url: String,
    #[arg(long)]
    auth_token: Option<String>,
    #[arg(long)]
    disable_websocket: bool,
    #[arg(long)]
    no_cloud_sync: bool,
    #[arg(long)]
    once: bool,
    #[arg(long, default_value_t = 2_000)]
    poll_interval_ms: u64,
    #[arg(long)]
    max_iterations: Option<usize>,
}

#[derive(Debug, Parser)]
struct SecurityCommand {
    #[command(subcommand)]
    command: SecuritySubcommand,
}

#[derive(Debug, Subcommand)]
enum SecuritySubcommand {
    StorageStatus,
    AdoptKeyEnvelopes(AdoptKeyEnvelopesArgs),
    ApproveJoinLink(ApproveJoinLinkArgs),
    PublishKeyEnvelope(PublishKeyEnvelopeArgs),
    RecoveryPublish(RecoveryPublishArgs),
    RecoverySetup(RecoverySetupArgs),
    RecoveryRestore(RecoveryRestoreArgs),
    ReencryptHistory(ReencryptHistoryArgs),
    RotateContentKey(RotateContentKeyArgs),
}

#[derive(Debug, Parser)]
struct AdoptKeyEnvelopesArgs {
    #[arg(default_value = ".")]
    folder: String,
    #[arg(long)]
    state_dir: Option<String>,
    #[arg(long, default_value = DEFAULT_API_BASE_URL)]
    api_base_url: String,
    #[arg(long)]
    auth_token: Option<String>,
}

#[derive(Debug, Parser)]
struct ApproveJoinLinkArgs {
    approval_url: String,
    #[arg(long)]
    auth_token: Option<String>,
}

#[derive(Debug, Parser)]
struct PublishKeyEnvelopeArgs {
    #[arg(default_value = ".")]
    folder: String,
    #[arg(long)]
    recipient_device_id: String,
    #[arg(long)]
    key_generation: u64,
    #[arg(long, default_value = DEFAULT_API_BASE_URL)]
    api_base_url: String,
    #[arg(long)]
    auth_token: Option<String>,
}

#[derive(Debug, Parser)]
struct RecoverySetupArgs {
    #[arg(default_value = ".")]
    folder: String,
    #[arg(long)]
    state_dir: Option<String>,
    #[arg(long, default_value = DEFAULT_API_BASE_URL)]
    api_base_url: String,
    #[arg(long)]
    auth_token: Option<String>,
    #[arg(long)]
    confirm: bool,
}

#[derive(Debug, Parser)]
struct RecoveryPublishArgs {
    #[arg(default_value = ".")]
    folder: String,
    #[arg(long)]
    state_dir: Option<String>,
    #[arg(long, default_value = DEFAULT_API_BASE_URL)]
    api_base_url: String,
    #[arg(long)]
    auth_token: Option<String>,
    #[arg(long)]
    confirm: bool,
}

#[derive(Debug, Parser)]
struct RecoveryRestoreArgs {
    #[arg(default_value = ".")]
    folder: String,
    #[arg(long)]
    state_dir: Option<String>,
    #[arg(long)]
    phrase: String,
    #[arg(long, default_value = DEFAULT_API_BASE_URL)]
    api_base_url: String,
    #[arg(long)]
    auth_token: Option<String>,
    #[arg(long)]
    register_device: bool,
    #[arg(long, value_enum)]
    device_type: Option<CliDeviceType>,
    #[arg(long)]
    confirm: bool,
}

#[derive(Debug, Parser)]
struct ReencryptHistoryArgs {
    #[arg(default_value = ".")]
    folder: String,
    #[arg(long)]
    state_dir: Option<String>,
    #[arg(long)]
    latest_generation: u64,
    #[arg(long)]
    dry_run: bool,
    #[arg(long)]
    confirm: bool,
    #[arg(long)]
    execute: bool,
}

#[derive(Debug, Parser)]
struct RotateContentKeyArgs {
    #[arg(default_value = ".")]
    folder: String,
    #[arg(long)]
    state_dir: Option<String>,
    #[arg(long)]
    next_generation: u64,
    #[arg(long)]
    dry_run: bool,
    #[arg(long)]
    confirm: bool,
}

#[derive(Debug, Parser)]
struct E2eCommand {
    #[command(subcommand)]
    command: E2eSubcommand,
}

#[derive(Debug, Subcommand)]
enum E2eSubcommand {
    CloudSync(Box<CloudSyncArgs>),
    #[command(hide = true)]
    LinuxGuestApply,
}

#[derive(Debug, Parser)]
struct CloudSyncArgs {
    #[arg(long, value_enum)]
    host_device: HostDevice,
    #[arg(long, value_enum)]
    guest_device: GuestDevice,
    #[arg(long)]
    cloudflare_account: String,
    #[arg(long, default_value = DEFAULT_API_BASE_URL)]
    api_base_url: String,
    #[arg(long, default_value = DEFAULT_AUTH_TOKEN)]
    auth_token: String,
    #[arg(long, value_enum, default_value = "prebuilt")]
    linux_runner_mode: LinuxRunnerMode,
    #[arg(long, default_value = DEFAULT_LINUX_RUNNER_IMAGE)]
    linux_runner_image: String,
    #[arg(long, default_value = DEFAULT_LINUX_SOURCE_BUILD_IMAGE)]
    linux_source_build_image: String,
    #[arg(long)]
    linux_vm_ssh: Option<String>,
    #[arg(long)]
    linux_vm_ssh_config: Option<String>,
    #[arg(long, default_value = "/usr/local/bin/cordal")]
    linux_vm_cordal: String,
    #[arg(long, default_value = "/home/cordal/workspace")]
    linux_vm_workspace_dir: String,
    #[arg(long, default_value = "/home/cordal/.local/state/cordal")]
    linux_vm_state_dir: String,
    #[arg(long, default_value = "/home/cordal/.config/cordal")]
    linux_vm_config_dir: String,
    #[arg(long)]
    dry_run: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, ValueEnum)]
enum HostDevice {
    Macos,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, ValueEnum)]
enum GuestDevice {
    LinuxContainer,
    LinuxVm,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, ValueEnum)]
enum LinuxRunnerMode {
    Prebuilt,
    SourceBuild,
}

#[derive(Debug, Clone, Eq, PartialEq)]
struct LinuxRunnerConfig {
    mode: LinuxRunnerMode,
    runner_image: String,
    source_build_image: String,
}

#[derive(Debug, Clone, Eq, PartialEq)]
struct LinuxVmConfig {
    ssh_target: Option<String>,
    ssh_config: Option<String>,
    cordal_path: String,
    workspace_dir: String,
    state_dir: String,
    config_dir: String,
}

impl LinuxRunnerConfig {
    fn selected_image(&self) -> &str {
        match self.mode {
            LinuxRunnerMode::Prebuilt => &self.runner_image,
            LinuxRunnerMode::SourceBuild => &self.source_build_image,
        }
    }
}

impl CloudSyncArgs {
    fn linux_runner_config(&self) -> LinuxRunnerConfig {
        LinuxRunnerConfig {
            mode: self.linux_runner_mode,
            runner_image: self.linux_runner_image.clone(),
            source_build_image: self.linux_source_build_image.clone(),
        }
    }

    fn linux_vm_config(&self) -> LinuxVmConfig {
        LinuxVmConfig {
            ssh_target: self.linux_vm_ssh.clone(),
            ssh_config: self.linux_vm_ssh_config.clone(),
            cordal_path: self.linux_vm_cordal.clone(),
            workspace_dir: self.linux_vm_workspace_dir.clone(),
            state_dir: self.linux_vm_state_dir.clone(),
            config_dir: self.linux_vm_config_dir.clone(),
        }
    }
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    match cli.command {
        Some(Commands::Conflicts(command)) => run_conflicts(command),
        Some(Commands::Deps(command)) => run_deps(command),
        Some(Commands::Devices(command)) => run_devices(command),
        Some(Commands::Doctor(args)) => run_doctor(args),
        Some(Commands::E2e(command)) => run_e2e(command),
        Some(Commands::Init(args)) => run_init(args),
        Some(Commands::InstallService(args)) => run_install_service(args),
        Some(Commands::Join(args)) => run_join(args),
        Some(Commands::Security(command)) => run_security(command),
        Some(Commands::ServiceRun(args)) => run_service_run(args),
        Some(Commands::ServiceStatus(args)) => run_service_status(args),
        Some(Commands::Status(args)) => run_status(args),
        Some(Commands::UninstallService(args)) => run_uninstall_service(args),
        Some(Commands::Watch(args)) => run_watch(args),
        None => {
            println!("cordal");
            Ok(())
        }
    }
}

fn run_deps(command: DepsCommand) -> Result<()> {
    match command.command {
        DepsSubcommand::Approve(args) => run_deps_approve(args),
        DepsSubcommand::Status(args) => run_deps_status(Utf8PathBuf::from(args.folder)),
        DepsSubcommand::Run(args) => run_deps_run(args),
    }
}

fn run_deps_approve(args: DepsApproveArgs) -> Result<()> {
    ensure!(
        repair_command_spec(&args.command).is_some(),
        "unsupported dependency command for approval"
    );
    let root = Utf8PathBuf::from(args.folder);
    let detected = detect_dependency_commands(&root)
        .with_context(|| format!("failed to detect dependency commands in {root}"))?;
    let detected_command = detected
        .iter()
        .find(|dependency| dependency.lockfile_pattern == args.lockfile)
        .ok_or_else(|| anyhow::anyhow!("no detected dependency command for {}", args.lockfile))?;
    ensure!(
        detected_command.command == args.command,
        "approval must match detected command for {}",
        args.lockfile
    );

    let config_path = root.join(".cordal.toml");
    let config_text = fs::read_to_string(&config_path)
        .with_context(|| format!("failed to read {config_path}"))?;
    let mut config_file =
        ConfigFile::parse(&config_text).map_err(|error| anyhow::anyhow!(error))?;
    config_file
        .config()
        .map_err(|error| anyhow::anyhow!(error))?;
    let approved_at = OffsetDateTime::now_utc()
        .format(&Rfc3339)
        .context("failed to format dependency approval timestamp")?;
    config_file.approve_dependency_command(&args.lockfile, &args.command, &approved_at);
    fs::write(&config_path, config_file.to_toml_string())
        .with_context(|| format!("failed to write {config_path}"))?;
    println!(
        "approved dependency repair: {} -> {}",
        args.lockfile, args.command
    );
    Ok(())
}

fn run_devices(command: DevicesCommand) -> Result<()> {
    match command.command {
        DevicesSubcommand::Invite(args) => run_devices_invite(args),
        DevicesSubcommand::List(args) => run_devices_list(args),
        DevicesSubcommand::Revoke(args) => run_devices_revoke(args),
    }
}

fn run_devices_invite(args: DeviceInviteArgs) -> Result<()> {
    let auth_token = required_auth_token_from_arg_or_env(args.auth_token.as_deref())?;
    let client =
        ApiClient::new(&args.api_base_url, auth_token).context("failed to create API client")?;
    let invite_id = new_opaque_id("inv")?;
    let invite = client
        .create_invite(
            &args.workspace_id,
            &CreateInviteRequest {
                invite_id,
                created_by_device_id: args.created_by_device,
                device_type: args
                    .device_type
                    .map(|device_type| device_type.as_api_value().to_owned()),
                ttl_seconds: args.ttl_seconds,
            },
        )
        .context("failed to create device invite")?
        .invite;

    let token = invite
        .token
        .ok_or_else(|| anyhow::anyhow!("API did not return a one-time invite token"))?;
    println!("invite id: {}", invite.invite_id);
    println!("device type: {}", invite.device_type);
    println!("expires at: {}", invite.expires_at);
    println!("invite token: {token}");
    Ok(())
}

fn run_devices_list(args: DeviceListArgs) -> Result<()> {
    let auth_token = required_auth_token_from_arg_or_env(args.auth_token.as_deref())?;
    let client =
        ApiClient::new(&args.api_base_url, auth_token).context("failed to create API client")?;
    let devices = client
        .list_devices(&args.workspace_id)
        .context("failed to list devices")?;
    for device in devices.devices {
        println!(
            "{} {} {} {}",
            device.device_id,
            device.device_type,
            device.status,
            device.expires_at.unwrap_or_else(|| "no_expiry".to_owned())
        );
    }
    Ok(())
}

fn run_devices_revoke(args: DeviceRevokeArgs) -> Result<()> {
    if args.rotate_local.is_some() && !args.confirm_rotation {
        bail!("local key rotation after revoke writes a new generation; pass --confirm-rotation");
    }
    let rotation_plan = match args.rotate_local.as_deref() {
        Some(folder) => Some(prepare_revoke_rotation_plan(
            folder,
            args.state_dir.as_deref(),
            &args.workspace_id,
            &args.device_id,
        )?),
        None => None,
    };
    let auth_token = required_auth_token_from_arg_or_env(args.auth_token.as_deref())?;
    let client =
        ApiClient::new(&args.api_base_url, auth_token).context("failed to create API client")?;
    let revoked = client
        .revoke_device(&args.workspace_id, &args.device_id)
        .context("failed to revoke device")?
        .device;
    println!("revoked: {}", revoked.device_id);
    println!("status: {}", revoked.status);
    if let Some(plan) = rotation_plan {
        let published = rotate_local_key_after_revoke(&client, &plan, &args.device_id)
            .context("failed to rotate local key after revoke")?;
        println!("content key rotated");
        println!("previous key generation: {}", plan.current_generation);
        println!("current key generation: {}", plan.next_generation);
        println!("key envelopes published: {published}");
        println!("no plaintext paths inspected");
    } else {
        println!("future key rotation required");
    }
    Ok(())
}

#[derive(Clone, Debug)]
struct RevokeRotationPlan {
    workspace_id: WorkspaceId,
    author_device_id: DeviceId,
    scope_id: ScopeId,
    state_dir: Utf8PathBuf,
    current_generation: u64,
    next_generation: u64,
}

fn prepare_revoke_rotation_plan(
    folder: &str,
    state_dir_arg: Option<&str>,
    expected_workspace_id: &str,
    revoked_device_id: &str,
) -> Result<RevokeRotationPlan> {
    let root = Utf8PathBuf::from(folder);
    let config = load_workspace_config(&root)?;
    let workspace_id = config
        .workspace_id
        .as_ref()
        .ok_or_else(|| anyhow::anyhow!("workspace identity is missing from .cordal.toml"))?;
    ensure!(
        workspace_id.as_str() == expected_workspace_id,
        "local workspace does not match revoked workspace"
    );
    let author_device_id = config
        .device_id
        .as_ref()
        .ok_or_else(|| anyhow::anyhow!("device identity is missing from .cordal.toml"))?;
    ensure!(
        author_device_id.as_str() != revoked_device_id,
        "refusing to rotate from the device being revoked"
    );
    let scope_id = config
        .scope_id
        .as_ref()
        .ok_or_else(|| anyhow::anyhow!("scope identity is missing from .cordal.toml"))?;
    let state_dir = state_dir_arg
        .map(Utf8PathBuf::from)
        .unwrap_or_else(|| root.join(".cordal/state"));
    let current_generation = load_current_key_generation(&state_dir)?;
    Ok(RevokeRotationPlan {
        workspace_id: workspace_id.clone(),
        author_device_id: author_device_id.clone(),
        scope_id: scope_id.clone(),
        state_dir,
        current_generation,
        next_generation: current_generation + 1,
    })
}

fn rotate_local_key_after_revoke(
    client: &ApiClient,
    plan: &RevokeRotationPlan,
    revoked_device_id: &str,
) -> Result<usize> {
    let devices = client
        .list_devices(plan.workspace_id.as_str())
        .context("failed to list workspace devices for rotation")?;
    let recipients = devices
        .devices
        .into_iter()
        .filter(|device| device.status == "active" && device.device_id != revoked_device_id)
        .collect::<Vec<_>>();
    ensure!(
        recipients
            .iter()
            .any(|device| device.device_id == plan.author_device_id.as_str()),
        "local rotating device is not active in the workspace"
    );
    ensure!(
        !recipients.is_empty(),
        "no active remaining devices can receive rotated key generation"
    );

    let key = PlaintextKey::random();
    with_cli_secure_store(|store| {
        store_content_key_to_secure_store(
            store,
            &plan.workspace_id,
            &plan.scope_id,
            plan.next_generation,
            &key,
        )
    })?;
    save_current_key_generation(&plan.state_dir, plan.next_generation)?;

    let mut published = 0_usize;
    for recipient in recipients {
        publish_content_key_to_device(
            client,
            &plan.workspace_id,
            &plan.author_device_id,
            &plan.scope_id,
            plan.next_generation,
            &key,
            recipient,
        )?;
        published += 1;
    }
    Ok(published)
}

fn run_join(args: JoinArgs) -> Result<()> {
    let device_id = DeviceId::parse(args.device_id.clone()).context("invalid device id")?;
    let generated_keypair = match (&args.public_signing_key, &args.public_wrapping_key) {
        (Some(_), Some(_)) => None,
        (None, None) => Some(DeviceKeypair::generate(device_id.clone())),
        _ => bail!("--public-signing-key and --public-wrapping-key must be provided together"),
    };
    let (public_signing_key, public_wrapping_key) = if let Some(keypair) = &generated_keypair {
        let public = keypair.public_device();
        (
            hex_encode_32(&public.verifying_key),
            hex_encode_32(&public.wrapping_public_key),
        )
    } else {
        (
            args.public_signing_key
                .clone()
                .expect("checked both public keys"),
            args.public_wrapping_key
                .clone()
                .expect("checked both public keys"),
        )
    };
    let verification_code =
        pending_join_verification_code(&args.device_id, &public_signing_key, &public_wrapping_key);

    let client = ApiClient::new(&args.api_base_url, "").context("failed to create API client")?;
    let joined = client
        .join_workspace(&JoinWorkspaceRequest {
            invite_token: args.invite_token,
            device_id: args.device_id.clone(),
            device_type: args
                .device_type
                .map(|device_type| device_type.as_api_value().to_owned()),
            public_signing_key,
            public_wrapping_key,
        })
        .context("failed to join workspace")?;

    println!("workspace: {}", joined.workspace_id);
    println!("device: {}", joined.device.device_id);
    println!("device type: {}", joined.device.device_type);
    println!("verification code: {verification_code}");
    if let Some(expires_at) = &joined.device.expires_at {
        println!("expires at: {expires_at}");
    }

    if let Some(folder) = args.folder {
        let scope_id = args
            .scope_id
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("--scope-id is required when --folder is provided"))?;
        let root = Utf8PathBuf::from(folder);
        fs::create_dir_all(&root)
            .with_context(|| format!("failed to create workspace folder {root}"))?;
        let config_path = root.join(".cordal.toml");
        ensure!(
            !config_path.exists(),
            "{config_path} already exists; refusing to overwrite joined workspace config"
        );
        let identity = GeneratedWorkspaceIdentity {
            workspace_id: joined.workspace_id.clone(),
            device_id: joined.device.device_id.clone(),
            scope_id: scope_id.clone(),
        };
        fs::write(
            &config_path,
            initial_config_toml(args.mode, args.dependency_repair, &identity),
        )
        .with_context(|| format!("failed to write {config_path}"))?;
        println!("workspace config created: {config_path}");

        if let Some(keypair) = &generated_keypair {
            with_cli_secure_store(|store| store_device_keypair_to_secure_store(store, keypair))?;
            let auth_token = required_auth_token_from_arg_or_env(args.auth_token.as_deref())?;
            let state_dir = args
                .state_dir
                .map(Utf8PathBuf::from)
                .unwrap_or_else(|| root.join(".cordal/state"));
            let adoption = adopt_joined_key_envelopes(KeyEnvelopeAdoptionRequest {
                api_base_url: &args.api_base_url,
                auth_token: &auth_token,
                workspace_id: &joined.workspace_id,
                device_id: &joined.device.device_id,
                scope_id,
                state_dir: &state_dir,
                keypair,
                allow_pending: true,
            })?;
            if matches!(&adoption, KeyEnvelopeAdoption::Pending) {
                save_key_adoption_pending(
                    &state_dir,
                    &joined.workspace_id,
                    &joined.device.device_id,
                    scope_id,
                )?;
            }
            adoption.print_join_status();
        } else if args.scope_id.is_some() {
            bail!("generated device keys are required to adopt key envelopes during join");
        }
    } else if args.scope_id.is_some() || args.state_dir.is_some() {
        bail!("--folder is required when --scope-id or --state-dir is provided");
    }
    Ok(())
}

fn run_install_service(args: ServiceArgs) -> Result<()> {
    if args.dry_run {
        println!("service install: dry-run");
        println!("service runtime: cordal watch");
        println!("template: {}", platform_service_template());
        return Ok(());
    }

    let workspace = required_service_path(args.workspace.as_deref(), "--workspace")?;
    let state_dir = required_service_path(args.state_dir.as_deref(), "--state-dir")?;
    let service_file = platform_service_file()?;
    let auth_token = required_auth_token_from_arg_or_env(args.auth_token.as_deref())?;
    let service_env_file =
        write_service_env_file(&workspace, &state_dir, &args.api_base_url, &auth_token)?;
    let rendered = render_platform_service(
        &workspace,
        &state_dir,
        &args.api_base_url,
        &auth_token,
        &service_env_file,
    )?;
    if let Some(parent) = service_file.parent() {
        fs::create_dir_all(parent)
            .with_context(|| format!("failed to create service directory {}", parent.display()))?;
    }
    fs::write(&service_file, rendered)
        .with_context(|| format!("failed to write service file {}", service_file.display()))?;
    activate_platform_service(
        &service_file,
        ServiceActivationOptions {
            no_cloud_sync: args.service_no_cloud_sync,
        },
    )?;

    println!("service install: installed");
    println!("service id: {}", platform_service_id()?);
    println!("service file: {}", service_file.display());
    Ok(())
}

fn run_uninstall_service(args: ServiceArgs) -> Result<()> {
    if args.dry_run {
        println!("service uninstall: dry-run");
        println!("service id: {}", platform_service_id()?);
        return Ok(());
    }

    let service_file = platform_service_file()?;
    deactivate_platform_service(&service_file)?;
    let existed = service_file.exists();
    if existed {
        fs::remove_file(&service_file)
            .with_context(|| format!("failed to remove service file {}", service_file.display()))?;
    }
    println!(
        "service uninstall: {}",
        if existed { "removed" } else { "not installed" }
    );
    println!("service id: {}", platform_service_id()?);
    Ok(())
}

fn run_service_status(args: ServiceArgs) -> Result<()> {
    if args.dry_run {
        println!("service status: dry-run");
        println!("service id: {}", platform_service_id()?);
        println!("service runtime: cordal watch");
        println!("state: not inspected");
        return Ok(());
    }

    let service_file = platform_service_file()?;
    println!(
        "service status: {}",
        if service_file.exists() {
            "installed"
        } else {
            "not installed"
        }
    );
    println!("service id: {}", platform_service_id()?);
    println!("service runtime: cordal watch");
    println!("service file: {}", service_file.display());
    Ok(())
}

fn run_service_run(args: ServiceRunArgs) -> Result<()> {
    if let Some(service_name) = &args.service_name {
        ensure!(
            is_valid_service_label(service_name),
            "--service-name contains unsupported characters"
        );
    }
    #[cfg(windows)]
    let foreground = args.foreground;
    #[cfg(not(windows))]
    let _foreground = args.foreground;
    #[cfg(windows)]
    {
        if !foreground {
            return windows_service_runtime::run(args);
        }
    }

    run_service_run_foreground(args, &WatchStopSignal::never())
}

fn run_service_run_foreground(args: ServiceRunArgs, stop_signal: &WatchStopSignal) -> Result<()> {
    let watch_args = service_watch_args(args)?;
    run_watch_with_stop(watch_args, stop_signal)
}

fn service_watch_args(args: ServiceRunArgs) -> Result<WatchArgs> {
    let service_env = read_service_env_file(&args.env_file)?;
    apply_service_process_env(&service_env);
    Ok(WatchArgs {
        folder: None,
        workspace: Some(service_env.workspace.to_string_lossy().into_owned()),
        state_dir: Some(service_env.state_dir.to_string_lossy().into_owned()),
        api_base_url: service_env.api_base_url,
        auth_token: Some(service_env.auth_token),
        disable_websocket: false,
        no_cloud_sync: args.no_cloud_sync,
        once: args.once,
        poll_interval_ms: args.poll_interval_ms,
        max_iterations: args.max_iterations,
    })
}

fn platform_service_template() -> &'static str {
    if cfg!(target_os = "macos") {
        "install/macos/cordal.plist"
    } else if cfg!(target_os = "windows") {
        "install/windows/cordal-service.xml"
    } else {
        "install/linux/cordal.service"
    }
}

fn platform_service_id() -> Result<String> {
    if let Some(label) = env::var_os("CORDAL_SERVICE_LABEL") {
        let label = label
            .into_string()
            .map_err(|_| anyhow::anyhow!("CORDAL_SERVICE_LABEL must be valid UTF-8"))?;
        ensure!(
            is_valid_service_label(&label),
            "CORDAL_SERVICE_LABEL contains unsupported characters"
        );
        return Ok(label);
    }

    Ok(if cfg!(target_os = "macos") {
        "com.cordal.daemon".to_owned()
    } else {
        "cordal-daemon".to_owned()
    })
}

fn required_service_path(value: Option<&str>, flag: &str) -> Result<PathBuf> {
    let raw =
        value.ok_or_else(|| anyhow::anyhow!("{flag} is required unless --dry-run is used"))?;
    let path = PathBuf::from(raw);
    ensure!(path.is_absolute(), "{flag} must be an absolute path");
    Ok(path)
}

fn platform_service_file() -> Result<PathBuf> {
    if let Some(root) = env::var_os("CORDAL_SERVICE_ROOT") {
        return platform_service_file_under(PathBuf::from(root));
    }

    if cfg!(target_os = "macos") {
        let home = home_dir()?;
        Ok(home.join(format!(
            "Library/LaunchAgents/{}.plist",
            platform_service_id()?
        )))
    } else if cfg!(target_os = "windows") {
        let root = env::var_os("ProgramData")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"));
        Ok(root.join("Cordal/cordal-service.xml"))
    } else {
        let home = home_dir()?;
        Ok(home.join(".config/systemd/user/cordal-daemon.service"))
    }
}

fn platform_service_file_under(root: PathBuf) -> Result<PathBuf> {
    if cfg!(target_os = "macos") {
        Ok(root.join(format!(
            "Library/LaunchAgents/{}.plist",
            platform_service_id()?
        )))
    } else if cfg!(target_os = "windows") {
        Ok(root.join("Cordal/cordal-service.xml"))
    } else {
        Ok(root.join(".config/systemd/user/cordal-daemon.service"))
    }
}

fn platform_service_env_file() -> Result<PathBuf> {
    if let Some(root) = env::var_os("CORDAL_SERVICE_ROOT") {
        return Ok(PathBuf::from(root).join(".config/cordal/daemon.env"));
    }
    Ok(home_dir()?.join(".config/cordal/daemon.env"))
}

fn home_dir() -> Result<PathBuf> {
    env::var_os("HOME")
        .or_else(|| env::var_os("USERPROFILE"))
        .map(PathBuf::from)
        .ok_or_else(|| anyhow::anyhow!("HOME or USERPROFILE is required"))
}

fn is_valid_service_label(label: &str) -> bool {
    !label.is_empty()
        && label.len() <= 128
        && label
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_'))
        && !label.contains("..")
        && !label.starts_with('.')
        && !label.ends_with('.')
}

fn render_platform_service(
    workspace: &Path,
    state_dir: &Path,
    api_base_url: &str,
    auth_token: &str,
    service_env_file: &Path,
) -> Result<String> {
    let workspace = workspace.to_string_lossy();
    let state_dir = state_dir.to_string_lossy();
    let service_binary = env::current_exe().context("failed to resolve current cordal binary")?;
    let service_binary = service_binary.to_string_lossy();
    let service_env_file = service_env_file.to_string_lossy();
    let service_id = escape_xml(&platform_service_id()?);
    Ok(platform_service_template_body()
        .replace("com.cordal.daemon", &service_id)
        .replace("__CORDAL_SERVICE_ID__", &service_id)
        .replace("__CORDAL_BIN__", &escape_xml(&service_binary))
        .replace(
            "__CORDAL_BIN_SHELL__",
            &escape_xml(&shell_escape_env_value(&service_binary)),
        )
        .replace(
            "__CORDAL_SERVICE_ENV_FILE__",
            &escape_xml(&service_env_file),
        )
        .replace(
            "__CORDAL_SERVICE_ENV_FILE_SHELL__",
            &escape_xml(&shell_escape_env_value(&service_env_file)),
        )
        .replace(
            "__CORDAL_SERVICE_ENV_FILE_SYSTEMD__",
            &systemd_escape_arg(&service_env_file),
        )
        .replace("__CORDAL_WORKSPACE__", &escape_xml(&workspace))
        .replace("__CORDAL_STATE_DIR__", &escape_xml(&state_dir))
        .replace("__CORDAL_API_BASE_URL__", &escape_xml(api_base_url))
        .replace("${CORDAL_WORKSPACE}", &systemd_escape_arg(&workspace))
        .replace("${CORDAL_STATE_DIR}", &systemd_escape_arg(&state_dir))
        .replace("${CORDAL_API_BASE_URL}", &systemd_escape_arg(api_base_url))
        .replace("%CORDAL_WORKSPACE%", &escape_xml(&workspace))
        .replace("%CORDAL_STATE_DIR%", &escape_xml(&state_dir))
        .replace("%CORDAL_API_BASE_URL%", &escape_xml(api_base_url))
        .replace("%CORDAL_AUTH_TOKEN%", &escape_xml(auth_token)))
}

fn platform_service_template_body() -> &'static str {
    if cfg!(target_os = "macos") {
        include_str!("../../../install/macos/cordal.plist")
    } else if cfg!(target_os = "windows") {
        include_str!("../../../install/windows/cordal-service.xml")
    } else {
        include_str!("../../../install/linux/cordal.service")
    }
}

fn write_service_env_file(
    workspace: &Path,
    state_dir: &Path,
    api_base_url: &str,
    auth_token: &str,
) -> Result<PathBuf> {
    let env_file = platform_service_env_file()?;
    if let Some(env_dir) = env_file.parent() {
        fs::create_dir_all(env_dir)
            .with_context(|| format!("failed to create service env dir {}", env_dir.display()))?;
    }
    let mut body = format!(
        "CORDAL_WORKSPACE={}\nCORDAL_STATE_DIR={}\nCORDAL_API_BASE_URL={}\nCORDAL_AUTH_TOKEN={}\n",
        shell_escape_env_value(&workspace.to_string_lossy()),
        shell_escape_env_value(&state_dir.to_string_lossy()),
        shell_escape_env_value(api_base_url),
        shell_escape_env_value(auth_token)
    );
    append_confirmed_secure_store_fallback_env(&mut body)?;
    fs::write(&env_file, body).context("failed to write service env file")?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&env_file, fs::Permissions::from_mode(0o600))
            .context("failed to restrict service env file permissions")?;
    }
    Ok(env_file)
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct ServiceEnv {
    workspace: PathBuf,
    state_dir: PathBuf,
    api_base_url: String,
    auth_token: String,
    process_env: BTreeMap<String, String>,
}

fn read_service_env_file(path: &Path) -> Result<ServiceEnv> {
    let body = fs::read_to_string(path)
        .with_context(|| format!("failed to read service env file {}", path.display()))?;
    parse_service_env_body(&body)
}

fn parse_service_env_body(body: &str) -> Result<ServiceEnv> {
    let mut values = BTreeMap::new();
    for (line_index, raw_line) in body.lines().enumerate() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let line = line.strip_prefix("export ").unwrap_or(line);
        let (name, value) = line
            .split_once('=')
            .ok_or_else(|| anyhow::anyhow!("invalid service env line {}", line_index + 1))?;
        values.insert(name.to_owned(), parse_shell_env_value(value)?);
    }

    let required = |name: &str| -> Result<String> {
        values
            .get(name)
            .cloned()
            .ok_or_else(|| anyhow::anyhow!("{name} is missing from service env file"))
    };
    Ok(ServiceEnv {
        workspace: PathBuf::from(required("CORDAL_WORKSPACE")?),
        state_dir: PathBuf::from(required("CORDAL_STATE_DIR")?),
        api_base_url: required("CORDAL_API_BASE_URL")?,
        auth_token: required("CORDAL_AUTH_TOKEN")?,
        process_env: allowed_service_process_env_vars(&values),
    })
}

fn service_process_env_vars(service_env: &ServiceEnv) -> BTreeMap<String, String> {
    service_env.process_env.clone()
}

fn allowed_service_process_env_vars(values: &BTreeMap<String, String>) -> BTreeMap<String, String> {
    [
        "CORDAL_SECURE_STORE_FALLBACK_PATH",
        "CORDAL_SECURE_STORE_FALLBACK_KEY_HEX",
        "CORDAL_SECURE_STORE_FALLBACK_CONFIRM",
    ]
    .into_iter()
    .filter_map(|name| {
        values
            .get(name)
            .map(|value| (name.to_owned(), value.clone()))
    })
    .collect()
}

fn apply_service_process_env(service_env: &ServiceEnv) {
    for (name, value) in service_process_env_vars(service_env) {
        // SAFETY: service-run applies its private daemon env before the watch runtime starts any
        // worker threads. Only a narrow allow-list is propagated.
        unsafe { env::set_var(name, value) };
    }
}

fn parse_shell_env_value(value: &str) -> Result<String> {
    let mut parsed = String::new();
    let mut in_single_quotes = false;
    let mut chars = value.trim().chars().peekable();
    while let Some(ch) = chars.next() {
        match ch {
            '\'' => in_single_quotes = !in_single_quotes,
            '\\' if !in_single_quotes && matches!(chars.peek(), Some('\'')) => {
                chars.next();
                parsed.push('\'');
            }
            _ => parsed.push(ch),
        }
    }
    ensure!(
        !in_single_quotes,
        "service env value has unterminated single quote"
    );
    Ok(parsed)
}

fn append_confirmed_secure_store_fallback_env(body: &mut String) -> Result<()> {
    let path = env::var_os("CORDAL_SECURE_STORE_FALLBACK_PATH");
    let key_hex = env::var_os("CORDAL_SECURE_STORE_FALLBACK_KEY_HEX");
    let confirm = env::var_os("CORDAL_SECURE_STORE_FALLBACK_CONFIRM");
    if path.is_none() && key_hex.is_none() && confirm.is_none() {
        return Ok(());
    }

    let path = path
        .ok_or_else(|| anyhow::anyhow!("CORDAL_SECURE_STORE_FALLBACK_PATH is required"))?
        .into_string()
        .map_err(|_| anyhow::anyhow!("CORDAL_SECURE_STORE_FALLBACK_PATH must be valid UTF-8"))?;
    let key_hex = key_hex
        .ok_or_else(|| anyhow::anyhow!("CORDAL_SECURE_STORE_FALLBACK_KEY_HEX is required"))?
        .into_string()
        .map_err(|_| {
            anyhow::anyhow!("CORDAL_SECURE_STORE_FALLBACK_KEY_HEX must be valid UTF-8")
        })?;
    let confirm = confirm
        .ok_or_else(|| anyhow::anyhow!("CORDAL_SECURE_STORE_FALLBACK_CONFIRM=1 is required"))?
        .into_string()
        .map_err(|_| {
            anyhow::anyhow!("CORDAL_SECURE_STORE_FALLBACK_CONFIRM must be valid UTF-8")
        })?;
    ensure!(
        confirm == "1",
        "CORDAL_SECURE_STORE_FALLBACK_CONFIRM=1 is required"
    );
    parse_32_byte_hex(&key_hex).context("CORDAL_SECURE_STORE_FALLBACK_KEY_HEX is invalid")?;

    body.push_str(&format!(
        "CORDAL_SECURE_STORE_FALLBACK_PATH={}\nCORDAL_SECURE_STORE_FALLBACK_KEY_HEX={}\nCORDAL_SECURE_STORE_FALLBACK_CONFIRM={}\n",
        shell_escape_env_value(&path),
        shell_escape_env_value(&key_hex),
        shell_escape_env_value(&confirm),
    ));
    Ok(())
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
struct ServiceActivationOptions {
    no_cloud_sync: bool,
}

fn activate_platform_service(service_file: &Path, options: ServiceActivationOptions) -> Result<()> {
    if service_manager_skipped() {
        println!("service manager: skipped");
        return Ok(());
    }

    if cfg!(target_os = "macos") {
        let gui_target = launchctl_gui_target()?;
        let service_id = platform_service_id()?;
        let _ = Command::new("launchctl")
            .args(["bootout", &gui_target, &service_file.to_string_lossy()])
            .status();
        run_service_command(
            Command::new("launchctl")
                .arg("bootstrap")
                .arg(&gui_target)
                .arg(service_file),
            "launchctl bootstrap",
        )?;
        run_service_command(
            Command::new("launchctl")
                .arg("enable")
                .arg(format!("{gui_target}/{service_id}")),
            "launchctl enable",
        )?;
    } else if cfg!(target_os = "windows") {
        let service_id = platform_service_id()?;
        let service_binary =
            env::current_exe().context("failed to resolve current cordal binary")?;
        let service_env_file = platform_service_env_file()?;
        let bin_path = windows_service_bin_path(
            &service_binary,
            &service_id,
            &service_env_file,
            options.no_cloud_sync,
        );
        run_service_command(
            Command::new("sc.exe").args(["stop", service_id.as_str()]),
            "sc stop",
        )
        .ok();
        run_service_command(
            Command::new("sc.exe").args(["delete", service_id.as_str()]),
            "sc delete",
        )
        .ok();
        run_service_command(
            Command::new("sc.exe").args([
                "create",
                service_id.as_str(),
                "start=",
                "auto",
                "binPath=",
                &bin_path,
            ]),
            "sc create",
        )?;
        run_service_command(
            Command::new("sc.exe").args(["start", service_id.as_str()]),
            "sc start",
        )?;
    } else {
        run_service_command(
            Command::new("systemctl").args(["--user", "daemon-reload"]),
            "systemctl daemon-reload",
        )?;
        let unit_ref = if env::var_os("CORDAL_SERVICE_ROOT").is_some() {
            service_file.to_string_lossy().into_owned()
        } else {
            "cordal-daemon.service".to_owned()
        };
        run_service_command(
            Command::new("systemctl").args(["--user", "enable", "--now", &unit_ref]),
            "systemctl enable",
        )?;
    }
    if service_manager_recording() {
        println!("service manager: recorded");
    } else {
        println!("service manager: activated");
    }
    Ok(())
}

fn windows_service_bin_path(
    service_binary: &Path,
    service_name: &str,
    env_file: &Path,
    no_cloud_sync: bool,
) -> String {
    let mut command = format!(
        "{} service-run --service-name {} --env-file {}",
        windows_command_quote(&service_binary.to_string_lossy()),
        windows_command_quote(service_name),
        windows_command_quote(&env_file.to_string_lossy())
    );
    if no_cloud_sync {
        command.push_str(" --no-cloud-sync");
    }
    command
}

fn windows_command_quote(value: &str) -> String {
    format!("\"{}\"", value.replace('"', "\\\""))
}

fn deactivate_platform_service(service_file: &Path) -> Result<()> {
    if service_manager_skipped() {
        println!("service manager: skipped");
        return Ok(());
    }

    if cfg!(target_os = "macos") {
        let gui_target = launchctl_gui_target()?;
        run_service_command(
            Command::new("launchctl")
                .arg("bootout")
                .arg(&gui_target)
                .arg(service_file),
            "launchctl bootout",
        )
        .ok();
    } else if cfg!(target_os = "windows") {
        let service_id = platform_service_id()?;
        run_service_command(
            Command::new("sc.exe").args(["stop", service_id.as_str()]),
            "sc stop",
        )
        .ok();
        run_service_command(
            Command::new("sc.exe").args(["delete", service_id.as_str()]),
            "sc delete",
        )
        .ok();
    } else {
        run_service_command(
            Command::new("systemctl").args([
                "--user",
                "disable",
                "--now",
                "cordal-daemon.service",
            ]),
            "systemctl disable",
        )
        .ok();
        run_service_command(
            Command::new("systemctl").args(["--user", "daemon-reload"]),
            "systemctl daemon-reload",
        )
        .ok();
    }
    if service_manager_recording() {
        println!("service manager: recorded");
    } else {
        println!("service manager: deactivated");
    }
    Ok(())
}

fn service_manager_skipped() -> bool {
    matches!(
        env::var("CORDAL_SERVICE_MANAGER").ok().as_deref(),
        Some("skip")
    )
}

fn service_manager_recording() -> bool {
    matches!(
        env::var("CORDAL_SERVICE_MANAGER").ok().as_deref(),
        Some("record")
    )
}

fn service_manager_record_log() -> Result<PathBuf> {
    env::var_os("CORDAL_SERVICE_COMMAND_LOG")
        .map(PathBuf::from)
        .ok_or_else(|| anyhow::anyhow!("CORDAL_SERVICE_COMMAND_LOG is required in record mode"))
}

fn run_service_command(command: &mut Command, label: &str) -> Result<()> {
    if service_manager_recording() {
        record_service_command(command, label)?;
        return Ok(());
    }

    let status = command
        .status()
        .with_context(|| format!("failed to execute {label}"))?;
    ensure!(status.success(), "{label} failed with status {status}");
    Ok(())
}

fn record_service_command(command: &Command, label: &str) -> Result<()> {
    let log_path = service_manager_record_log()?;
    if let Some(parent) = log_path.parent() {
        fs::create_dir_all(parent)
            .with_context(|| format!("failed to create {}", parent.display()))?;
    }
    let rendered = std::iter::once(command.get_program())
        .chain(command.get_args())
        .map(|arg| shell_display_token(&arg.to_string_lossy()))
        .collect::<Vec<_>>()
        .join(" ");
    let mut file = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&log_path)
        .with_context(|| format!("failed to open service command log {}", log_path.display()))?;
    writeln!(file, "{label}: {rendered}").context("failed to write service command log")?;
    Ok(())
}

fn shell_display_token(value: &str) -> String {
    if value
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'/'))
    {
        value.to_string()
    } else {
        shell_escape_env_value(value)
    }
}

fn launchctl_gui_target() -> Result<String> {
    let uid = Command::new("id")
        .arg("-u")
        .output()
        .context("failed to resolve current uid")?;
    ensure!(uid.status.success(), "id -u failed");
    Ok(format!(
        "gui/{}",
        String::from_utf8_lossy(&uid.stdout).trim()
    ))
}

fn escape_xml(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

fn systemd_escape_arg(value: &str) -> String {
    value
        .replace('\\', "\\\\")
        .replace(' ', "\\x20")
        .replace('\t', "\\x09")
}

fn shell_escape_env_value(value: &str) -> String {
    format!("'{}'", value.replace('\'', "'\\''"))
}

#[cfg(windows)]
mod windows_service_runtime {
    use super::{
        ServiceRunArgs, WatchStopSignal, platform_service_id, run_watch_with_stop,
        service_watch_args,
    };
    use anyhow::{Context, Result};
    use std::{
        ffi::OsString,
        sync::{OnceLock, mpsc},
        time::Duration,
    };
    use windows_service::{
        define_windows_service,
        service::{
            ServiceControl, ServiceControlAccept, ServiceExitCode, ServiceState, ServiceStatus,
            ServiceType,
        },
        service_control_handler::{self, ServiceControlHandlerResult},
        service_dispatcher,
    };

    static SERVICE_ARGS: OnceLock<ServiceRunArgs> = OnceLock::new();
    const SERVICE_TYPE: ServiceType = ServiceType::OWN_PROCESS;

    pub fn run(args: ServiceRunArgs) -> Result<()> {
        let service_name = args
            .service_name
            .clone()
            .map(Ok)
            .unwrap_or_else(platform_service_id)?;
        SERVICE_ARGS
            .set(args)
            .map_err(|_| anyhow::anyhow!("service-run args were already initialized"))?;
        service_dispatcher::start(&service_name, ffi_service_main)
            .context("failed to start Windows service dispatcher")
    }

    define_windows_service!(ffi_service_main, service_main);

    fn service_main(_arguments: Vec<OsString>) {
        if let Err(error) = run_registered_service() {
            eprintln!("cordal service error: {error:#}");
        }
    }

    fn run_registered_service() -> Result<()> {
        let args = SERVICE_ARGS
            .get()
            .cloned()
            .ok_or_else(|| anyhow::anyhow!("service-run args were not initialized"))?;
        let service_name = args
            .service_name
            .clone()
            .map(Ok)
            .unwrap_or_else(platform_service_id)?;
        let watch_args = service_watch_args(args)?;
        let stop_signal = WatchStopSignal::shared();
        let handler_stop_signal = stop_signal.clone();

        let event_handler = move |control_event| -> ServiceControlHandlerResult {
            match control_event {
                ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
                ServiceControl::Stop | ServiceControl::Shutdown => {
                    handler_stop_signal.request_stop();
                    ServiceControlHandlerResult::NoError
                }
                _ => ServiceControlHandlerResult::NotImplemented,
            }
        };

        let status_handle = service_control_handler::register(&service_name, event_handler)
            .context("failed to register Windows service control handler")?;
        set_service_status(
            &status_handle,
            ServiceState::Running,
            ServiceControlAccept::STOP,
        )?;

        let (result_tx, result_rx) = mpsc::channel();
        std::thread::spawn(move || {
            let _ = result_tx.send(run_watch_with_stop(watch_args, &stop_signal));
        });

        let run_result = loop {
            match result_rx.recv_timeout(Duration::from_millis(250)) {
                Ok(result) => break result,
                Err(mpsc::RecvTimeoutError::Timeout) => {}
                Err(mpsc::RecvTimeoutError::Disconnected) => {
                    break Err(anyhow::anyhow!("Windows service worker disconnected"));
                }
            }
        };

        set_service_status(
            &status_handle,
            ServiceState::Stopped,
            ServiceControlAccept::empty(),
        )?;
        run_result
    }

    fn set_service_status(
        status_handle: &service_control_handler::ServiceStatusHandle,
        current_state: ServiceState,
        controls_accepted: ServiceControlAccept,
    ) -> Result<()> {
        status_handle
            .set_service_status(ServiceStatus {
                service_type: SERVICE_TYPE,
                current_state,
                controls_accepted,
                exit_code: ServiceExitCode::Win32(0),
                checkpoint: 0,
                wait_hint: Duration::default(),
                process_id: None,
            })
            .context("failed to set Windows service status")
    }
}

impl CliDeviceType {
    fn as_api_value(self) -> &'static str {
        match self {
            Self::Personal => "personal",
            Self::TemporaryAgentVm => "temporary_agent_vm",
            Self::ServerRemoteDevBox => "server_remote_dev_box",
        }
    }
}

fn run_doctor(args: DoctorArgs) -> Result<()> {
    let root = Utf8PathBuf::from(args.folder);
    let config = load_workspace_config(&root)?;
    let conflicts = load_conflicts(&root)?;
    let dependency_decisions = dependency_decisions(&root)?;
    let secure_status = SystemSecureStore::status();
    let unresolved_conflicts = unresolved_conflict_count(&conflicts);
    let blocked_dependency_repairs = dependency_decisions
        .iter()
        .filter(|(_, decision)| matches!(decision, RepairDecision::BlockedByConflict { .. }))
        .count();
    let redaction_label = if args.redacted {
        "enabled"
    } else {
        "enabled by default"
    };

    println!("doctor: ok");
    println!("redaction: {redaction_label}");
    println!("watched root: [redacted]");
    println!("workspace mode: {}", workspace_mode_label(&config.mode));
    println!("sync state: idle");
    println!("unresolved conflicts: {unresolved_conflicts}");
    println!("dependency commands: {}", dependency_decisions.len());
    println!("dependency blocked: {blocked_dependency_repairs}");
    println!("secure storage backend: {}", secure_status.backend);
    println!(
        "secure storage fallback: {}",
        fallback_label(&secure_status.fallback_state)
    );
    println!("quota: unknown");
    println!("sensitive diagnostics: redacted");
    Ok(())
}

fn run_deps_status(root: Utf8PathBuf) -> Result<()> {
    let decisions = dependency_decisions(&root)?;
    if decisions.is_empty() {
        println!("dependency state: clean");
        return Ok(());
    }

    for (dependency, decision) in decisions {
        print_dependency_decision(&dependency, decision, "skipped");
    }

    Ok(())
}

fn run_deps_run(args: DepsRunArgs) -> Result<()> {
    let root = Utf8PathBuf::from(args.folder);
    let decisions = dependency_decisions(&root)?;
    if decisions.is_empty() {
        println!("dependency state: clean");
        return Ok(());
    }

    for (dependency, decision) in decisions {
        match decision {
            RepairDecision::Run { command } => {
                let spec = repair_command_spec(&command)
                    .ok_or_else(|| anyhow::anyhow!("unsupported dependency command: {command}"))?;
                if args.dry_run {
                    println!("would run: {}", command);
                } else {
                    println!("running: {}", command);
                    let status = Command::new(&spec.program)
                        .args(&spec.args)
                        .current_dir(&root)
                        .status()
                        .with_context(|| format!("failed to execute {}", command))?;
                    ensure!(status.success(), "dependency command failed: {}", command);
                }
            }
            decision => print_dependency_decision(&dependency, decision, "skipped"),
        }
    }

    Ok(())
}

fn run_dependency_repairs_for_touched_paths(
    root: &Utf8PathBuf,
    touched_paths: &[Utf8PathBuf],
) -> Result<usize> {
    let mut repairs = 0;
    for (dependency, decision) in dependency_decisions(root)? {
        if !dependency_lockfile_was_touched(&dependency.lockfile_pattern, touched_paths) {
            continue;
        }
        match decision {
            RepairDecision::Run { command } => {
                let spec = repair_command_spec(&command)
                    .ok_or_else(|| anyhow::anyhow!("unsupported dependency command: {command}"))?;
                let status = Command::new(&spec.program)
                    .args(&spec.args)
                    .current_dir(root)
                    .status()
                    .with_context(|| format!("failed to execute {}", command))?;
                ensure!(status.success(), "dependency command failed: {}", command);
                repairs += 1;
            }
            RepairDecision::Stale { suggested_command } => {
                println!(
                    "dependency repair: skipped {}; approval required",
                    suggested_command
                );
            }
            RepairDecision::ApprovalChanged { suggested_command } => {
                println!(
                    "dependency repair: skipped {}; approved command changed; reapproval required",
                    suggested_command
                );
            }
            RepairDecision::BlockedByConflict { lockfile_pattern } => {
                println!(
                    "dependency repair: skipped {}; unresolved conflict",
                    lockfile_pattern
                );
            }
        }
    }
    Ok(repairs)
}

fn dependency_lockfile_was_touched(lockfile_pattern: &str, touched_paths: &[Utf8PathBuf]) -> bool {
    touched_paths.iter().any(|path| {
        path.as_str() == lockfile_pattern
            || path
                .as_str()
                .strip_suffix(lockfile_pattern)
                .is_some_and(|prefix| prefix.ends_with('/'))
    })
}

fn dependency_decisions(
    root: &Utf8PathBuf,
) -> Result<Vec<(DetectedDependencyCommand, RepairDecision)>> {
    let config = load_workspace_config(root)?;
    let detected = detect_dependency_commands(root)
        .with_context(|| format!("failed to detect dependency commands in {root}"))?;
    let conflicts = load_conflicts(root)?;
    let conflicted_lockfiles = conflicted_lockfiles_for(&detected, &conflicts);
    let policy = RepairPolicy {
        auto_run: config.dependency_repair.auto_run,
        approved: config
            .dependency_repair
            .approved
            .iter()
            .map(|approval| ApprovedDependencyCommand {
                lockfile_pattern: approval.lockfile_pattern.clone(),
                command: approval.command.clone(),
            })
            .collect(),
        conflicted_lockfiles,
    };

    Ok(detected
        .into_iter()
        .map(|dependency| {
            let decision = decide_repair(&policy, &dependency);
            (dependency, decision)
        })
        .collect())
}

fn print_dependency_decision(
    dependency: &DetectedDependencyCommand,
    decision: RepairDecision,
    stale_suffix: &str,
) {
    match decision {
        RepairDecision::Run { command } => {
            println!("ready: {} -> {}", dependency.lockfile_pattern, command);
        }
        RepairDecision::Stale { suggested_command } => {
            println!(
                "stale: {} -> {}; {}",
                dependency.lockfile_pattern, suggested_command, stale_suffix
            );
        }
        RepairDecision::ApprovalChanged { suggested_command } => {
            println!(
                "stale: {} -> {}; approved command changed; reapproval required",
                dependency.lockfile_pattern, suggested_command
            );
        }
        RepairDecision::BlockedByConflict { lockfile_pattern } => {
            println!("blocked: {lockfile_pattern} has unresolved conflict; repair skipped");
        }
    }
}

fn conflicted_lockfiles_for(
    detected: &[DetectedDependencyCommand],
    conflicts: &[ConflictRecord],
) -> Vec<String> {
    let mut lockfiles = BTreeSet::new();
    for conflict in conflicts
        .iter()
        .filter(|conflict| conflict.status == ConflictStatus::Unresolved)
    {
        for dependency in detected {
            if conflict_touches_lockfile(conflict, &dependency.lockfile_pattern) {
                lockfiles.insert(dependency.lockfile_pattern.clone());
            }
        }
    }
    lockfiles.into_iter().collect()
}

fn unresolved_conflict_count(conflicts: &[ConflictRecord]) -> usize {
    conflicts
        .iter()
        .filter(|conflict| conflict.status == ConflictStatus::Unresolved)
        .count()
}

fn conflict_touches_lockfile(conflict: &ConflictRecord, lockfile_pattern: &str) -> bool {
    [
        &conflict.relative_path,
        &conflict.local.relative_path,
        &conflict.remote.relative_path,
    ]
    .into_iter()
    .any(|path| {
        path.as_str() == lockfile_pattern
            || path
                .file_name()
                .is_some_and(|name| name == lockfile_pattern)
    })
}

fn run_conflicts(command: ConflictsCommand) -> Result<()> {
    match command.command {
        ConflictsSubcommand::List(args) => {
            for conflict in load_conflicts(&Utf8PathBuf::from(args.folder))?
                .into_iter()
                .filter(|conflict| conflict.status == ConflictStatus::Unresolved)
            {
                println!(
                    "{} {} {}",
                    conflict.id,
                    serde_json::to_string(&conflict.kind)?.trim_matches('"'),
                    conflict.relative_path
                );
            }
            Ok(())
        }
        ConflictsSubcommand::Show(args) => {
            let conflict = find_conflict(&Utf8PathBuf::from(args.folder), &args.conflict_id)?;
            print_conflict(&conflict);
            Ok(())
        }
        ConflictsSubcommand::KeepLocal(args) => {
            resolve_conflict_in_store(args, ConflictResolution::KeepLocal)
        }
        ConflictsSubcommand::KeepRemote(args) => {
            resolve_conflict_in_store(args, ConflictResolution::KeepRemote)
        }
        ConflictsSubcommand::KeepBoth(args) => {
            resolve_conflict_in_store(args, ConflictResolution::KeepBoth)
        }
        ConflictsSubcommand::Resolved(args) => {
            resolve_conflict_in_store(args, ConflictResolution::Resolved)
        }
    }
}

fn print_conflict(conflict: &ConflictRecord) {
    println!("id: {}", conflict.id);
    println!(
        "kind: {}",
        serde_json::to_string(&conflict.kind)
            .unwrap_or_default()
            .trim_matches('"')
    );
    println!(
        "status: {}",
        serde_json::to_string(&conflict.status)
            .unwrap_or_default()
            .trim_matches('"')
    );
    println!("path: {}", conflict.relative_path);
    println!("local object: {}", conflict.local.content_ref);
    println!("local writer: {}", conflict.local.last_writer_device_id);
    println!("remote object: {}", conflict.remote.content_ref);
    println!("remote writer: {}", conflict.remote.last_writer_device_id);
}

fn resolve_conflict_in_store(args: ConflictIdArgs, resolution: ConflictResolution) -> Result<()> {
    let root = Utf8PathBuf::from(args.folder);
    let mut conflicts = load_conflicts(&root)?;
    let mut found = false;
    for conflict in &mut conflicts {
        if conflict.id == args.conflict_id {
            *conflict = resolve_conflict(conflict, resolution);
            found = true;
            break;
        }
    }
    if !found {
        bail!("conflict not found: {}", args.conflict_id);
    }
    save_conflicts(&root, &conflicts)?;
    println!("resolved: {}", args.conflict_id);
    Ok(())
}

fn find_conflict(root: &Utf8PathBuf, conflict_id: &str) -> Result<ConflictRecord> {
    load_conflicts(root)?
        .into_iter()
        .find(|conflict| conflict.id == conflict_id)
        .ok_or_else(|| anyhow::anyhow!("conflict not found: {conflict_id}"))
}

fn load_conflicts(root: &Utf8PathBuf) -> Result<Vec<ConflictRecord>> {
    let path = conflicts_path(root);
    if !path.exists() {
        return Ok(Vec::new());
    }
    let body = fs::read_to_string(&path).with_context(|| format!("failed to read {path}"))?;
    serde_json::from_str(&body).with_context(|| format!("failed to parse {path}"))
}

fn save_conflicts(root: &Utf8PathBuf, conflicts: &[ConflictRecord]) -> Result<()> {
    let path = conflicts_path(root);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(&path, serde_json::to_string_pretty(conflicts)?)
        .with_context(|| format!("failed to write {path}"))
}

fn append_conflicts(root: &Utf8PathBuf, new_conflicts: Vec<ConflictRecord>) -> Result<()> {
    if new_conflicts.is_empty() {
        return Ok(());
    }
    let mut conflicts = load_conflicts(root)?;
    let mut existing_ids = conflicts
        .iter()
        .map(|conflict| conflict.id.clone())
        .collect::<BTreeSet<_>>();
    for conflict in new_conflicts {
        if existing_ids.insert(conflict.id.clone()) {
            conflicts.push(conflict);
        }
    }
    save_conflicts(root, &conflicts)
}

fn conflicts_path(root: &Utf8PathBuf) -> Utf8PathBuf {
    root.join(".cordal/conflicts.json")
}

fn run_init(args: InitArgs) -> Result<()> {
    let root = Utf8PathBuf::from(args.folder);
    fs::create_dir_all(&root).with_context(|| format!("failed to create {}", root))?;
    let config_path = root.join(".cordal.toml");
    if config_path.exists() && !args.force {
        bail!(".cordal.toml already exists at {}", config_path);
    }

    let mode = resolve_init_workspace_mode(args.mode)?;
    let dependency_repair = resolve_init_dependency_repair(args.dependency_repair)?;
    let identity = GeneratedWorkspaceIdentity::new()?;
    let config = initial_config_toml(mode, dependency_repair, &identity);
    fs::write(&config_path, config).with_context(|| format!("failed to write {config_path}"))?;
    let keys =
        store_initial_content_key(&identity).context("failed to store initial content key")?;
    let state_dir = args
        .state_dir
        .map(Utf8PathBuf::from)
        .unwrap_or_else(|| root.join(".cordal/state"));
    let workspace_id = WorkspaceId::parse(identity.workspace_id.clone())?;
    let (phrase, recovery_envelope) =
        stage_initial_recovery_envelope(&state_dir, &workspace_id, keys.root_key())
            .context("failed to stage initial recovery envelope")?;
    let recovery_published = if let Some(auth_token) = args
        .auth_token
        .as_deref()
        .filter(|token| !token.trim().is_empty())
    {
        publish_recovery_envelope(
            &args.api_base_url,
            auth_token,
            &workspace_id,
            &recovery_envelope,
        )
        .context("failed to publish initial recovery envelope")?;
        save_recovery_status(&state_dir, workspace_id.as_str(), "published")?;
        true
    } else {
        false
    };
    println!("initialized: {}", root);
    println!("recovery envelope staged locally");
    if recovery_published {
        println!("recovery envelope published");
    }
    println!("recovery phrase: {}", phrase.as_str());
    println!("store this phrase offline; Cordal cannot recover it");
    if !recovery_published {
        println!("publish recovery before relying on account recovery for a new device");
    }
    Ok(())
}

fn resolve_init_workspace_mode(mode: Option<InitWorkspaceMode>) -> Result<InitWorkspaceMode> {
    if let Some(mode) = mode {
        return Ok(mode);
    }
    loop {
        let answer = read_setup_answer("workspace mode [1 single-project, 2 projects-folder]: ")?;
        match answer.as_str() {
            "" | "1" | "single-project" | "single_project" => {
                return Ok(InitWorkspaceMode::SingleProject);
            }
            "2" | "projects-folder" | "projects_folder" => {
                return Ok(InitWorkspaceMode::ProjectsFolder);
            }
            _ => {
                println!("enter 1 for single-project or 2 for projects-folder");
            }
        }
    }
}

fn resolve_init_dependency_repair(
    dependency_repair: Option<InitDependencyRepair>,
) -> Result<InitDependencyRepair> {
    if let Some(dependency_repair) = dependency_repair {
        return Ok(dependency_repair);
    }
    loop {
        let answer = read_setup_answer(
            "dependency repair may run approved install commands automatically? [y/N]: ",
        )?;
        match answer.as_str() {
            "" | "n" | "no" | "manual" => return Ok(InitDependencyRepair::Manual),
            "y" | "yes" | "auto" | "automatic" => return Ok(InitDependencyRepair::Auto),
            _ => {
                println!("enter y for automatic approved repairs or n for manual");
            }
        }
    }
}

fn read_setup_answer(prompt: &str) -> Result<String> {
    print!("{prompt}");
    io::stdout()
        .flush()
        .context("failed to flush setup prompt")?;
    let mut line = String::new();
    let bytes = io::stdin()
        .read_line(&mut line)
        .context("failed to read setup answer")?;
    ensure!(
        bytes != 0,
        "setup answer required; rerun with explicit flags for non-interactive use"
    );
    Ok(line.trim().to_ascii_lowercase())
}

fn run_status(args: StatusArgs) -> Result<()> {
    let root = Utf8PathBuf::from(args.folder);
    let config = load_workspace_config(&root)?;
    let conflicts = load_conflicts(&root)?;
    let dependency_decisions = dependency_decisions(&root)?;
    let secure_status = SystemSecureStore::status();
    let current_generation = load_current_key_generation(&root.join(".cordal/state"))?;
    let event_transport =
        event_transport_report(&config, &args.api_base_url, args.disable_websocket)?;
    let blocked_dependency_repairs = dependency_decisions
        .iter()
        .filter(|(_, decision)| matches!(decision, RepairDecision::BlockedByConflict { .. }))
        .count();

    println!("watched root: {}", root);
    println!("workspace mode: {}", workspace_mode_label(&config.mode));
    println!("dependency repair: {}", dependency_repair_label(&config));
    println!("dependency commands: {}", dependency_decisions.len());
    println!("dependency blocked: {blocked_dependency_repairs}");
    println!(
        "unresolved conflicts: {}",
        unresolved_conflict_count(&conflicts)
    );
    println!("sync state: idle");
    println!("event transport: {}", event_transport.transport);
    println!("polling fallback: {}", event_transport.polling_fallback);
    println!("secure storage backend: {}", secure_status.backend);
    println!(
        "secure storage fallback: {}",
        fallback_label(&secure_status.fallback_state)
    );
    println!("quota: unknown");
    println!("current key generation: {current_generation}");
    Ok(())
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct EventTransportReport {
    transport: &'static str,
    polling_fallback: &'static str,
}

fn event_transport_report(
    config: &WorkspaceConfig,
    api_base_url: &str,
    disable_websocket: bool,
) -> Result<EventTransportReport> {
    let workspace_id = config
        .workspace_id
        .as_ref()
        .ok_or_else(|| anyhow::anyhow!("workspace identity is missing from .cordal.toml"))?;
    let device_id = config
        .device_id
        .as_ref()
        .ok_or_else(|| anyhow::anyhow!("device identity is missing from .cordal.toml"))?;
    let mode = if disable_websocket {
        WorkspaceEventsMode::PollingOnly
    } else {
        WorkspaceEventsMode::PreferLive
    };
    let plan = ApiClient::new(api_base_url, "redacted-status-token")
        .context("failed to build event transport planner")?
        .workspace_events_plan(
            &workspace_id.to_string(),
            &device_id.to_string(),
            None,
            mode,
        )
        .context("failed to plan event transport")?;

    Ok(match plan {
        WorkspaceEventsPlan::LiveWebSocket { .. } => EventTransportReport {
            transport: "live websocket preferred",
            polling_fallback: "enabled",
        },
        WorkspaceEventsPlan::Polling { .. } => EventTransportReport {
            transport: "polling fallback",
            polling_fallback: "active",
        },
    })
}

#[derive(Clone, Default)]
struct WatchStopSignal {
    requested: Option<Arc<AtomicBool>>,
}

impl WatchStopSignal {
    fn never() -> Self {
        Self { requested: None }
    }

    #[cfg(windows)]
    fn shared() -> Self {
        Self {
            requested: Some(Arc::new(AtomicBool::new(false))),
        }
    }

    #[cfg(windows)]
    fn request_stop(&self) {
        if let Some(requested) = &self.requested {
            requested.store(true, Ordering::SeqCst);
        }
    }

    fn is_requested(&self) -> bool {
        self.requested
            .as_ref()
            .is_some_and(|requested| requested.load(Ordering::SeqCst))
    }
}

fn run_watch(args: WatchArgs) -> Result<()> {
    run_watch_with_stop(args, &WatchStopSignal::never())
}

fn run_watch_with_stop(args: WatchArgs, stop_signal: &WatchStopSignal) -> Result<()> {
    let root = Utf8PathBuf::from(resolve_watch_workspace(args.folder, args.workspace)?);
    let config = load_workspace_config(&root)?;
    let event_transport =
        event_transport_report(&config, &args.api_base_url, args.disable_websocket)?;
    let auth_token = if args.no_cloud_sync {
        auth_token_from_arg_or_env(args.auth_token.as_deref())
    } else {
        Some(required_auth_token_from_arg_or_env(
            args.auth_token.as_deref(),
        )?)
    };
    let state_dir = args
        .state_dir
        .map(Utf8PathBuf::from)
        .unwrap_or_else(|| root.join(".cordal/state"));
    let key_adoption = if let Some(auth_token) = auth_token.as_deref() {
        maybe_auto_adopt_pending_key_envelopes(&config, &state_dir, &args.api_base_url, auth_token)?
    } else {
        None
    };
    let run = DaemonRunOptions {
        workspace_root: root,
        state_dir,
    };

    if args.once {
        let report = run_once(&run)?;
        let mut pending_entries = report.pending_entries;
        let mut cloud_report = None;
        let mut remote_report = WatchRemoteApplyReport::default();
        if !args.no_cloud_sync {
            let auth_token = auth_token
                .as_deref()
                .expect("auth token is required when cloud sync is enabled");
            let upload_report = run_watch_cloud_sync(
                &config,
                &run.workspace_root,
                &run.state_dir,
                &args.api_base_url,
                auth_token,
            )?;
            if upload_report.uploaded_objects > 0 {
                cloud_report = Some(upload_report);
            }
            remote_report = run_watch_remote_apply(
                &config,
                &run.workspace_root,
                &run.state_dir,
                &args.api_base_url,
                auth_token,
            )?;
            pending_entries = remote_report.pending_entries;
        }
        println!("watch: once");
        println!("mode: foreground runtime");
        println!("event transport: {}", event_transport.transport);
        println!("polling fallback: {}", event_transport.polling_fallback);
        print_watch_key_adoption_status(&key_adoption);
        println!("syncable entries: {}", report.syncable_entries);
        println!("journaled entries: {}", report.journaled_entries);
        print_protected_ignored_candidate_warning(&report.protected_ignored_candidates);
        if let Some(cloud_report) = &cloud_report {
            println!(
                "cloud upload: encrypted objects uploaded ({})",
                cloud_report.uploaded_objects
            );
            println!("manifest commit: generation {}", cloud_report.generation);
        }
        if remote_report.downloaded_objects > 0 {
            println!(
                "remote objects downloaded: {}",
                remote_report.downloaded_objects
            );
        }
        if let Some(generation) = remote_report.last_applied_generation {
            println!("remote manifest: applied generation {generation}");
        }
        if remote_report.dependency_repairs > 0 {
            println!(
                "dependency repair: ran {} approved command(s)",
                remote_report.dependency_repairs
            );
        }
        println!("pending entries: {pending_entries}");
        println!("journal flush: verified on shutdown path");
    } else {
        let poll_interval = Duration::from_millis(args.poll_interval_ms);
        let local_only_report = args
            .no_cloud_sync
            .then(|| run_local_watch_loop(&run, poll_interval, args.max_iterations, stop_signal));
        let cloud_report = if let Some(report) = local_only_report {
            WatchLoopCloudReport::from_local(report?)
        } else {
            let auth_token = auth_token
                .as_deref()
                .expect("auth token is required when cloud sync is enabled");
            run_watch_loop_with_cloud_sync(WatchCloudLoopOptions {
                config: &config,
                run: &run,
                api_base_url: &args.api_base_url,
                auth_token,
                poll_interval,
                max_iterations: args.max_iterations,
                stop_signal,
                disable_websocket: args.disable_websocket,
            })?
        };
        println!("watch: foreground");
        println!("mode: foreground runtime");
        println!("event transport: {}", event_transport.transport);
        println!("polling fallback: {}", event_transport.polling_fallback);
        print_watch_key_adoption_status(&key_adoption);
        println!(
            "filesystem watcher: {}",
            if cloud_report.filesystem_watcher_active {
                "active"
            } else {
                "polling fallback"
            }
        );
        println!("scan iterations: {}", cloud_report.scan_iterations);
        println!("syncable entries: {}", cloud_report.syncable_entries);
        println!("journaled entries: {}", cloud_report.journaled_entries);
        print_protected_ignored_candidate_warning(&cloud_report.protected_ignored_candidates);
        if cloud_report.uploaded_objects > 0 {
            println!(
                "cloud upload: encrypted objects uploaded ({})",
                cloud_report.uploaded_objects
            );
        }
        if let Some(generation) = cloud_report.manifest_generation {
            println!("manifest commit: generation {generation}");
        }
        if cloud_report.downloaded_objects > 0 {
            println!(
                "remote objects downloaded: {}",
                cloud_report.downloaded_objects
            );
        }
        if let Some(generation) = cloud_report.remote_manifest_generation {
            println!("remote manifest: applied generation {generation}");
        }
        if cloud_report.dependency_repairs > 0 {
            println!(
                "dependency repair: ran {} approved command(s)",
                cloud_report.dependency_repairs
            );
        }
        println!("pending entries: {}", cloud_report.pending_entries);
        println!("journal flush: verified on shutdown path");
    }
    Ok(())
}

fn run_local_watch_loop(
    run: &DaemonRunOptions,
    poll_interval: Duration,
    max_iterations: Option<usize>,
    stop_signal: &WatchStopSignal,
) -> Result<cordal_daemon::DaemonLoopReport> {
    let mut scan_iterations = 0;
    let mut journaled_entries = 0;
    let event_waiter = WorkspaceEventWaiter::new(&run.workspace_root).ok();

    loop {
        let report = run_once(run)?;
        scan_iterations += 1;
        journaled_entries += report.journaled_entries;

        if max_iterations.is_some_and(|max_iterations| scan_iterations >= max_iterations)
            || stop_signal.is_requested()
        {
            return Ok(cordal_daemon::DaemonLoopReport {
                scan_iterations,
                filesystem_watcher_active: event_waiter.is_some(),
                syncable_entries: report.syncable_entries,
                journaled_entries,
                pending_entries: report.pending_entries,
                protected_ignored_candidates: report.protected_ignored_candidates,
            });
        }

        wait_for_next_watch_iteration(event_waiter.as_ref(), None, poll_interval, stop_signal);
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct WatchCloudSyncReport {
    uploaded_objects: usize,
    generation: u64,
    pending_entries: usize,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
struct WatchRemoteApplyReport {
    downloaded_objects: usize,
    applied_manifests: usize,
    last_applied_generation: Option<u64>,
    dependency_repairs: usize,
    pending_entries: usize,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct WatchLoopCloudReport {
    scan_iterations: usize,
    filesystem_watcher_active: bool,
    syncable_entries: usize,
    journaled_entries: usize,
    pending_entries: usize,
    uploaded_objects: usize,
    manifest_generation: Option<u64>,
    downloaded_objects: usize,
    remote_manifest_generation: Option<u64>,
    dependency_repairs: usize,
    protected_ignored_candidates: ProtectedIgnoredCandidatesReport,
}

impl WatchLoopCloudReport {
    fn from_local(report: cordal_daemon::DaemonLoopReport) -> Self {
        Self {
            scan_iterations: report.scan_iterations,
            filesystem_watcher_active: report.filesystem_watcher_active,
            syncable_entries: report.syncable_entries,
            journaled_entries: report.journaled_entries,
            pending_entries: report.pending_entries,
            uploaded_objects: 0,
            manifest_generation: None,
            downloaded_objects: 0,
            remote_manifest_generation: None,
            dependency_repairs: 0,
            protected_ignored_candidates: report.protected_ignored_candidates,
        }
    }
}

struct WatchCloudLoopOptions<'a> {
    config: &'a WorkspaceConfig,
    run: &'a DaemonRunOptions,
    api_base_url: &'a str,
    auth_token: &'a str,
    poll_interval: Duration,
    max_iterations: Option<usize>,
    stop_signal: &'a WatchStopSignal,
    disable_websocket: bool,
}

fn run_watch_loop_with_cloud_sync(
    options: WatchCloudLoopOptions<'_>,
) -> Result<WatchLoopCloudReport> {
    let config = options.config;
    let run = options.run;
    let api_base_url = options.api_base_url;
    let auth_token = options.auth_token;
    let mut scan_iterations = 0;
    let mut journaled_entries = 0;
    let mut syncable_entries;
    let mut pending_entries;
    let mut uploaded_objects = 0;
    let mut manifest_generation = None;
    let mut downloaded_objects = 0;
    let mut remote_manifest_generation = None;
    let mut dependency_repairs = 0;
    let mut protected_ignored_candidates;
    let event_waiter = WorkspaceEventWaiter::new(&run.workspace_root).ok();
    let mut cloud_event_waiter = None;

    loop {
        let report = run_once(run)?;
        scan_iterations += 1;
        journaled_entries += report.journaled_entries;
        syncable_entries = report.syncable_entries;
        protected_ignored_candidates = report.protected_ignored_candidates;

        let cloud = run_watch_cloud_sync(
            config,
            &run.workspace_root,
            &run.state_dir,
            api_base_url,
            auth_token,
        )?;
        if cloud.uploaded_objects > 0 {
            uploaded_objects += cloud.uploaded_objects;
            manifest_generation = Some(cloud.generation);
        }
        let remote = run_watch_remote_apply(
            config,
            &run.workspace_root,
            &run.state_dir,
            api_base_url,
            auth_token,
        )?;
        downloaded_objects += remote.downloaded_objects;
        if let Some(generation) = remote.last_applied_generation {
            remote_manifest_generation = Some(generation);
        }
        dependency_repairs += remote.dependency_repairs;
        pending_entries = remote.pending_entries;

        if options
            .max_iterations
            .is_some_and(|max_iterations| scan_iterations >= max_iterations)
            || options.stop_signal.is_requested()
        {
            return Ok(WatchLoopCloudReport {
                scan_iterations,
                filesystem_watcher_active: event_waiter.is_some(),
                syncable_entries,
                journaled_entries,
                pending_entries,
                uploaded_objects,
                manifest_generation,
                downloaded_objects,
                remote_manifest_generation,
                dependency_repairs,
                protected_ignored_candidates,
            });
        }

        if cloud_event_waiter.is_none() && !options.disable_websocket {
            cloud_event_waiter = CloudEventWaiter::start(config, api_base_url, auth_token).ok();
        }
        wait_for_next_watch_iteration(
            event_waiter.as_ref(),
            cloud_event_waiter.as_ref(),
            options.poll_interval,
            options.stop_signal,
        );
    }
}

#[derive(Debug)]
enum CloudEventSignal {
    Connected,
    Event,
    Disconnected,
}

struct CloudEventWaiter {
    rx: mpsc::Receiver<CloudEventSignal>,
}

impl CloudEventWaiter {
    fn start(config: &WorkspaceConfig, api_base_url: &str, auth_token: &str) -> Result<Self> {
        let workspace_id = config
            .workspace_id
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("workspace identity is missing from .cordal.toml"))?
            .to_string();
        let device_id = config
            .device_id
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("device identity is missing from .cordal.toml"))?
            .to_string();
        let api_base_url = api_base_url.to_owned();
        let auth_token = auth_token.to_owned();
        let (tx, rx) = mpsc::channel();

        thread::spawn(move || {
            while let Ok(api) = ApiClient::new(&api_base_url, auth_token.clone()) {
                match api.connect_live_events(&workspace_id, &device_id) {
                    Ok(mut stream) => {
                        if tx.send(CloudEventSignal::Connected).is_err() {
                            return;
                        }
                        loop {
                            match stream.next_event() {
                                Ok(_) => {
                                    if tx.send(CloudEventSignal::Event).is_err() {
                                        return;
                                    }
                                }
                                Err(_) => {
                                    if tx.send(CloudEventSignal::Disconnected).is_err() {
                                        return;
                                    }
                                    break;
                                }
                            }
                        }
                        thread::sleep(Duration::from_millis(250));
                    }
                    Err(_) => {
                        if tx.send(CloudEventSignal::Disconnected).is_err() {
                            return;
                        }
                        thread::sleep(Duration::from_secs(5));
                    }
                }
            }
        });

        Ok(Self { rx })
    }

    fn has_pending_wakeup(&self) -> bool {
        match self.rx.try_recv() {
            Ok(
                CloudEventSignal::Connected
                | CloudEventSignal::Event
                | CloudEventSignal::Disconnected,
            ) => true,
            Err(mpsc::TryRecvError::Empty | mpsc::TryRecvError::Disconnected) => false,
        }
    }
}

fn wait_for_next_watch_iteration(
    event_waiter: Option<&WorkspaceEventWaiter>,
    cloud_event_waiter: Option<&CloudEventWaiter>,
    poll_interval: Duration,
    stop_signal: &WatchStopSignal,
) {
    let effective_interval = if cloud_event_waiter.is_some() {
        poll_interval.min(LIVE_EVENT_SAFETY_POLL_INTERVAL)
    } else {
        poll_interval
    };
    let mut remaining = effective_interval;
    while !remaining.is_zero() && !stop_signal.is_requested() {
        if cloud_event_waiter.is_some_and(CloudEventWaiter::has_pending_wakeup) {
            return;
        }

        let chunk = remaining.min(Duration::from_millis(250));
        if let Some(event_waiter) = event_waiter {
            match event_waiter.wait_for_event_or_timeout(chunk, || stop_signal.is_requested()) {
                cordal_daemon::WatchWaitOutcome::Event
                | cordal_daemon::WatchWaitOutcome::Stopped
                | cordal_daemon::WatchWaitOutcome::Disconnected => return,
                cordal_daemon::WatchWaitOutcome::Timeout => {}
            }
        } else {
            sleep_watch_interval(chunk, stop_signal);
        }
        remaining = remaining.saturating_sub(chunk);
    }
}

fn sleep_watch_interval(poll_interval: Duration, stop_signal: &WatchStopSignal) {
    let mut remaining = poll_interval;
    while !remaining.is_zero() && !stop_signal.is_requested() {
        let chunk = remaining.min(Duration::from_millis(250));
        thread::sleep(chunk);
        remaining = remaining.saturating_sub(chunk);
    }
}

fn run_watch_cloud_sync(
    config: &WorkspaceConfig,
    workspace_root: &Utf8PathBuf,
    state_dir: &Utf8PathBuf,
    api_base_url: &str,
    auth_token: &str,
) -> Result<WatchCloudSyncReport> {
    let workspace_id = config
        .workspace_id
        .as_ref()
        .ok_or_else(|| anyhow::anyhow!("workspace identity is missing from .cordal.toml"))?;
    let device_id = config
        .device_id
        .as_ref()
        .ok_or_else(|| anyhow::anyhow!("device identity is missing from .cordal.toml"))?;
    let scope_id = config
        .scope_id
        .as_ref()
        .ok_or_else(|| anyhow::anyhow!("scope identity is missing from .cordal.toml"))?;
    let key_generation = load_current_key_generation(state_dir)?;
    let parent_generation = load_current_manifest_generation(state_dir, workspace_id)?;
    let manifest_generation = parent_generation + 1;
    let (key, tracked_paths) = with_cli_secure_store(|store| {
        Ok((
            load_content_key_from_secure_store(store, workspace_id, scope_id, key_generation)?,
            load_tracked_sync_paths_from_secure_store(store, workspace_id, device_id)?,
        ))
    })?;
    let current_paths = syncable_relative_paths(workspace_root, &config.ignore.patterns)
        .context("failed to scan current syncable paths for cloud sync")?
        .into_iter()
        .collect::<BTreeSet<_>>();
    let deleted_paths = tracked_paths
        .iter()
        .filter(|relative_path| !workspace_root.join(relative_path).exists())
        .cloned()
        .collect::<Vec<_>>();
    let device = SimulatedDevice::new(
        device_id.clone(),
        workspace_root.clone(),
        state_dir.clone(),
        workspace_root.join(".cordal/config"),
    );
    let store = LocalObjectStore::new(state_dir.join("object-cache"));
    let retry_db = JournalDb::open(&device.sqlite_path())
        .context("failed to open cloud retry-state database")?;
    let pending_path_digests = retry_db
        .pending_journal_entries()
        .context("failed to read pending journal entries for cloud sync")?
        .into_iter()
        .map(|entry| entry.encrypted_path)
        .collect::<BTreeSet<_>>();
    let plan = sync_workspace_once_with_generations_ignores_filter_tombstones_and_report(
        &device,
        &store,
        &key,
        workspace_id,
        scope_id,
        key_generation,
        manifest_generation,
        &config.ignore.patterns,
        |relative_path| {
            pending_path_digests.contains(&path_digest_for_relative_path(
                workspace_id.as_str(),
                device_id.as_str(),
                relative_path,
            ))
        },
        &deleted_paths,
    )
    .context("failed to package encrypted workspace for cloud sync")?;
    let manifest = plan.manifest;
    if manifest.objects.is_empty() {
        return Ok(WatchCloudSyncReport {
            uploaded_objects: 0,
            generation: parent_generation,
            pending_entries: pending_path_digests.len(),
        });
    }
    let (upload_objects, payloads) =
        encrypted_payloads(&store, &manifest).context("failed to read watch encrypted payloads")?;
    let referenced_object_ids = manifest
        .objects
        .iter()
        .map(|object| object.object_id.to_string())
        .collect::<Vec<_>>();
    let api = ApiClient::new(api_base_url, auth_token.to_owned())
        .context("failed to create cloud sync API client")?;
    let cloud = CloudObjectSync::new(api.clone(), R2ObjectStore::new());
    let retry_policy = RetryPolicy::production_default();

    cloud
        .upload_batch_with_retry_state(
            &UploadGrantRequest {
                workspace_id: workspace_id.to_string(),
                device_id: device_id.to_string(),
                objects: upload_objects,
            },
            &payloads,
            &retry_db,
            &retry_policy,
            E2E_CLOUD_RETRY_ATTEMPTS,
        )
        .context("failed to upload encrypted objects through cloud sync")?;

    api.commit_manifest(
        workspace_id.as_str(),
        &ManifestCommitRequest {
            manifest_id: new_opaque_id("man")?,
            parent_generation,
            next_generation: manifest.generation,
            author_device_id: device_id.to_string(),
            referenced_object_ids,
        },
    )
    .context("failed to commit watch manifest generation")?;
    save_current_manifest_generation(state_dir, workspace_id, manifest.generation)?;

    let committed_path_digests = plan
        .packaged_paths
        .iter()
        .map(|relative_path| {
            path_digest_for_relative_path(workspace_id.as_str(), device_id.as_str(), relative_path)
        })
        .collect::<Vec<_>>();
    retry_db
        .mark_pending_manifest_committed_for_path_digests(
            workspace_id,
            device_id,
            &committed_path_digests,
        )
        .context("failed to mark packaged local journal entries committed")?;
    with_cli_secure_store(|store| {
        store_tracked_sync_paths_to_secure_store(store, workspace_id, device_id, &current_paths)
    })?;
    let pending_entries = retry_db
        .pending_journal_entries()
        .context("failed to read pending journal entries after cloud sync")?
        .len();

    Ok(WatchCloudSyncReport {
        uploaded_objects: manifest.objects.len(),
        generation: manifest.generation,
        pending_entries,
    })
}

fn run_watch_remote_apply(
    config: &WorkspaceConfig,
    workspace_root: &Utf8PathBuf,
    state_dir: &Utf8PathBuf,
    api_base_url: &str,
    auth_token: &str,
) -> Result<WatchRemoteApplyReport> {
    let workspace_id = config
        .workspace_id
        .as_ref()
        .ok_or_else(|| anyhow::anyhow!("workspace identity is missing from .cordal.toml"))?;
    let device_id = config
        .device_id
        .as_ref()
        .ok_or_else(|| anyhow::anyhow!("device identity is missing from .cordal.toml"))?;
    let scope_id = config
        .scope_id
        .as_ref()
        .ok_or_else(|| anyhow::anyhow!("scope identity is missing from .cordal.toml"))?;
    let device = SimulatedDevice::new(
        device_id.clone(),
        workspace_root.clone(),
        state_dir.clone(),
        workspace_root.join(".cordal/config"),
    );
    let db = JournalDb::open(&device.sqlite_path())
        .context("failed to open remote apply sync-state database")?;
    let cursor = db
        .sync_cursor(workspace_id)
        .context("failed to read workspace event cursor")?;
    let event_api = ApiClient::new(api_base_url, auth_token.to_owned())
        .context("failed to create workspace event API client")?
        .with_transient_retries(RetryPolicy::production_default(), E2E_CLOUD_RETRY_ATTEMPTS);
    let response = event_api
        .poll_events(workspace_id.as_str(), device_id.as_str(), cursor.as_deref())
        .context("failed to poll workspace events")?;

    let cloud_api = ApiClient::new(api_base_url, auth_token.to_owned())
        .context("failed to create cloud download API client")?;
    let cloud = CloudObjectSync::new(cloud_api, R2ObjectStore::new());
    let retry_policy = RetryPolicy::production_default();
    let store = LocalObjectStore::new(state_dir.join("object-cache"));
    let mut report = WatchRemoteApplyReport::default();

    for event in response.events {
        let event: WorkspaceEvent =
            serde_json::from_value(event).context("failed to decode workspace event")?;
        let WorkspaceEvent::ManifestAvailable {
            workspace_id: event_workspace_id,
            manifest_id,
            generation,
            author_device_id,
        } = event
        else {
            continue;
        };
        if &event_workspace_id != workspace_id || &author_device_id == device_id {
            continue;
        }

        let manifest = event_api
            .get_manifest(workspace_id.as_str(), manifest_id.as_str())
            .context("failed to fetch remote manifest object references")?;
        ensure!(
            manifest.manifest_id == manifest_id.as_str(),
            "remote manifest lookup returned a mismatched manifest id"
        );
        ensure!(
            manifest.generation == generation,
            "remote manifest lookup returned a mismatched generation"
        );

        let mut object_ids = Vec::new();
        for object_id in &manifest.referenced_object_ids {
            object_ids
                .push(ObjectId::parse(object_id.clone()).context("invalid remote object id")?);
        }

        if !object_ids.is_empty() {
            let payloads = cloud
                .download_batch_with_retry_state(
                    &DownloadGrantRequest {
                        workspace_id: workspace_id.to_string(),
                        device_id: device_id.to_string(),
                        object_ids: manifest.referenced_object_ids.clone(),
                    },
                    &db,
                    &retry_policy,
                    E2E_CLOUD_RETRY_ATTEMPTS,
                )
                .context("failed to download encrypted remote objects")?;

            let mut key_generation = None;
            for object_id in &object_ids {
                let payload = payloads
                    .get(object_id.as_str())
                    .ok_or_else(|| anyhow::anyhow!("download grant omitted requested object"))?;
                let encrypted = EncryptedObject::from_json_bytes(payload)
                    .context("invalid encrypted object")?;
                ensure!(
                    encrypted.object_id()? == *object_id,
                    "downloaded encrypted object id did not match request"
                );
                match key_generation {
                    Some(existing) => ensure!(
                        existing == encrypted.header.key_generation,
                        "remote manifest referenced objects with mixed key generations"
                    ),
                    None => key_generation = Some(encrypted.header.key_generation),
                }
                store
                    .put(&encrypted)
                    .context("failed to store downloaded encrypted object")?;
            }
            let key_generation = key_generation.unwrap_or(generation);

            let key = with_cli_secure_store(|store| {
                load_content_key_from_secure_store(store, workspace_id, scope_id, key_generation)
            })?;
            let local_manifest = LocalSyncManifest {
                workspace_id: workspace_id.clone(),
                scope_id: scope_id.clone(),
                key_generation,
                generation,
                author_device_id,
                objects: object_ids
                    .into_iter()
                    .map(|object_id| LocalSyncObject { object_id })
                    .collect(),
            };
            let apply_report = apply_workspace_once_preserving_local_with_baseline(
                &device,
                &store,
                &key,
                &local_manifest,
                |relative_path| {
                    let path_digest = path_digest_for_relative_path(
                        workspace_id.as_str(),
                        device_id.as_str(),
                        relative_path,
                    );
                    let Some(observed_fingerprint) = db
                        .observed_content_fingerprint(&path_digest)
                        .map_err(|error| {
                            ApplyError::Io(io::Error::other(format!(
                                "failed to read local observed fingerprint: {error}"
                            )))
                        })?
                    else {
                        return Ok(false);
                    };
                    let current_fingerprint =
                        file_entry_fingerprint(&device.workspace_root, relative_path)
                            .map_err(|error| ApplyError::Io(io::Error::other(error)))?;
                    let last_observed_was_remote_apply = db
                        .observed_path_was_remote_apply(&path_digest)
                        .map_err(|error| {
                            ApplyError::Io(io::Error::other(format!(
                                "failed to read local observed provenance: {error}"
                            )))
                        })?;
                    Ok(last_observed_was_remote_apply
                        && current_fingerprint == observed_fingerprint)
                },
            )
            .context("failed to apply remote manifest")?;
            let dependency_repairs = run_dependency_repairs_for_touched_paths(
                workspace_root,
                &apply_report.applied_paths,
            )?;
            append_conflicts(workspace_root, apply_report.conflicts)?;
            for relative_path in apply_report.observed_paths {
                let path_digest = path_digest_for_relative_path(
                    workspace_id.as_str(),
                    device_id.as_str(),
                    &relative_path,
                );
                let fingerprint = if device.workspace_root.join(&relative_path).exists() {
                    file_entry_fingerprint(&device.workspace_root, &relative_path)
                        .context("failed to fingerprint remotely applied file")?
                } else {
                    deleted_entry_fingerprint(&relative_path)
                };
                db.record_remote_observed_path(workspace_id, device_id, path_digest, &fingerprint)
                    .context("failed to mark remotely applied file observed")?;
            }
            report.downloaded_objects += local_manifest.objects.len();
            report.dependency_repairs += dependency_repairs;
        }

        report.applied_manifests += 1;
        report.last_applied_generation = Some(generation);
        save_current_manifest_generation(state_dir, workspace_id, generation)?;
    }

    db.store_sync_cursor(workspace_id, &response.cursor)
        .context("failed to store workspace event cursor")?;
    if report.applied_manifests > 0 {
        let current_paths = syncable_relative_paths(workspace_root, &config.ignore.patterns)
            .context("failed to scan current syncable paths after remote apply")?
            .into_iter()
            .collect::<BTreeSet<_>>();
        with_cli_secure_store(|store| {
            store_tracked_sync_paths_to_secure_store(store, workspace_id, device_id, &current_paths)
        })?;
    }
    report.pending_entries = db
        .pending_journal_entries()
        .context("failed to read pending journal entries after remote apply")?
        .len();
    Ok(report)
}

fn resolve_watch_workspace(folder: Option<String>, workspace: Option<String>) -> Result<String> {
    match (folder, workspace) {
        (Some(_), Some(_)) => bail!("pass either positional folder or --workspace, not both"),
        (Some(folder), None) => Ok(folder),
        (None, Some(workspace)) => Ok(workspace),
        (None, None) => Ok(".".to_owned()),
    }
}

fn load_workspace_config(root: &Utf8PathBuf) -> Result<WorkspaceConfig> {
    let config_path = root.join(".cordal.toml");
    let config_text = fs::read_to_string(&config_path)
        .with_context(|| format!("failed to read {config_path}"))?;
    ConfigFile::parse(&config_text)
        .and_then(|file| file.config())
        .map_err(|error| anyhow::anyhow!(error))
}

fn initial_config_toml(
    mode: InitWorkspaceMode,
    dependency_repair: InitDependencyRepair,
    identity: &GeneratedWorkspaceIdentity,
) -> String {
    let mode = match mode {
        InitWorkspaceMode::SingleProject => "single_project",
        InitWorkspaceMode::ProjectsFolder => "projects_folder",
    };
    let auto_run = matches!(dependency_repair, InitDependencyRepair::Auto);

    format!(
        "workspace_id = \"{}\"\ndevice_id = \"{}\"\nscope_id = \"{}\"\nmode = \"{mode}\"\n\n[ignore]\npatterns = []\n\n[dependency_repair]\nauto_run = {auto_run}\napproved = []\n",
        identity.workspace_id, identity.device_id, identity.scope_id
    )
}

fn workspace_mode_label(mode: &WorkspaceMode) -> &'static str {
    match mode {
        WorkspaceMode::SingleProject => "single_project",
        WorkspaceMode::ProjectsFolder => "projects_folder",
    }
}

fn dependency_repair_label(config: &WorkspaceConfig) -> &'static str {
    if config.dependency_repair.auto_run {
        "auto"
    } else {
        "manual"
    }
}

fn run_security(command: SecurityCommand) -> Result<()> {
    match command.command {
        SecuritySubcommand::StorageStatus => {
            let status = SystemSecureStore::status();
            println!("secure storage backend: {}", status.backend);
            println!("available by default: {}", status.available_by_default);
            println!("fallback: {}", fallback_label(&status.fallback_state));
            Ok(())
        }
        SecuritySubcommand::AdoptKeyEnvelopes(args) => run_adopt_key_envelopes(args),
        SecuritySubcommand::ApproveJoinLink(args) => run_approve_join_link(args),
        SecuritySubcommand::PublishKeyEnvelope(args) => run_publish_key_envelope(args),
        SecuritySubcommand::RecoveryPublish(args) => run_recovery_publish(args),
        SecuritySubcommand::RecoverySetup(args) => run_recovery_setup(args),
        SecuritySubcommand::RecoveryRestore(args) => run_recovery_restore(args),
        SecuritySubcommand::ReencryptHistory(args) => run_reencrypt_history(args),
        SecuritySubcommand::RotateContentKey(args) => run_rotate_content_key(args),
    }
}

fn run_adopt_key_envelopes(args: AdoptKeyEnvelopesArgs) -> Result<()> {
    let root = Utf8PathBuf::from(args.folder);
    let config = load_workspace_config(&root)?;
    let workspace_id = config
        .workspace_id
        .as_ref()
        .ok_or_else(|| anyhow::anyhow!("workspace identity is missing from .cordal.toml"))?;
    let device_id = config
        .device_id
        .as_ref()
        .ok_or_else(|| anyhow::anyhow!("device identity is missing from .cordal.toml"))?;
    let scope_id = config
        .scope_id
        .as_ref()
        .ok_or_else(|| anyhow::anyhow!("scope identity is missing from .cordal.toml"))?;
    let keypair =
        with_cli_secure_store(|store| load_device_keypair_from_secure_store(store, device_id))?;
    let auth_token = required_auth_token_from_arg_or_env(args.auth_token.as_deref())?;
    let state_dir = args
        .state_dir
        .map(Utf8PathBuf::from)
        .unwrap_or_else(|| root.join(".cordal/state"));
    adopt_joined_key_envelopes(KeyEnvelopeAdoptionRequest {
        api_base_url: &args.api_base_url,
        auth_token: &auth_token,
        workspace_id: workspace_id.as_str(),
        device_id: device_id.as_str(),
        scope_id: scope_id.as_str(),
        state_dir: &state_dir,
        keypair: &keypair,
        allow_pending: false,
    })?
    .print_required_status()
}

fn run_approve_join_link(args: ApproveJoinLinkArgs) -> Result<()> {
    let handoff = ApprovalHandoff::parse(&args.approval_url)?;
    let root = Utf8PathBuf::from(handoff.workspace.clone());
    validate_approval_handoff_against_config(&root, &handoff)?;
    let auth_token = required_auth_token_from_arg_or_env(args.auth_token.as_deref())?;

    if let Some(code) = &handoff.verification_code {
        println!("approval handoff verified: {code}");
    } else {
        println!("approval handoff verified");
    }

    run_publish_key_envelope(PublishKeyEnvelopeArgs {
        folder: handoff.workspace,
        recipient_device_id: handoff.recipient_device_id,
        key_generation: handoff.key_generation,
        api_base_url: handoff.api_base_url,
        auth_token: Some(auth_token),
    })
}

#[derive(Debug)]
struct ApprovalHandoff {
    workspace: String,
    recipient_device_id: String,
    key_generation: u64,
    api_base_url: String,
    workspace_id: Option<String>,
    scope_id: Option<String>,
    verification_code: Option<String>,
}

impl ApprovalHandoff {
    fn parse(url: &str) -> Result<Self> {
        let query = approval_query_from_url(url)?;
        let params = parse_approval_query(query)?;
        for forbidden in [
            "auth_token",
            "authToken",
            "token",
            "key_material",
            "raw_key",
            "envelopeCiphertext",
        ] {
            ensure!(
                !params.contains_key(forbidden),
                "approval link must not contain auth tokens or key material"
            );
        }

        let workspace = required_approval_param(&params, "workspace")?;
        let recipient_device_id = required_approval_param(&params, "recipient_device_id")?;
        DeviceId::parse(recipient_device_id.clone())
            .context("approval link has invalid recipient device id")?;
        let key_generation = required_approval_param(&params, "key_generation")?
            .parse::<u64>()
            .context("approval link key_generation must be a positive integer")?;
        ensure!(
            key_generation > 0,
            "approval link key_generation must be greater than 0"
        );
        let api_base_url = params
            .get("api_base_url")
            .cloned()
            .unwrap_or_else(|| DEFAULT_API_BASE_URL.to_owned());

        Ok(Self {
            workspace,
            recipient_device_id,
            key_generation,
            api_base_url,
            workspace_id: params.get("workspace_id").cloned(),
            scope_id: params.get("scope_id").cloned(),
            verification_code: params.get("verification_code").cloned(),
        })
    }
}

fn approval_query_from_url(url: &str) -> Result<&str> {
    let (scheme, rest) = url
        .split_once("://")
        .ok_or_else(|| anyhow::anyhow!("approval link must be a cordal:// approve-join URL"))?;
    ensure!(
        is_valid_approval_scheme(scheme),
        "approval link scheme must start with cordal"
    );
    rest.strip_prefix("approve-join?")
        .or_else(|| rest.strip_prefix("approve-join/?"))
        .ok_or_else(|| anyhow::anyhow!("approval link must target approve-join"))
}

fn is_valid_approval_scheme(scheme: &str) -> bool {
    let mut chars = scheme.chars();
    matches!(chars.next(), Some(first) if first.is_ascii_alphabetic())
        && scheme.to_ascii_lowercase().starts_with("cordal")
        && chars.all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '+' | '-' | '.'))
}

fn parse_approval_query(query: &str) -> Result<BTreeMap<String, String>> {
    let mut params = BTreeMap::new();
    for pair in query.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (raw_key, raw_value) = pair.split_once('=').unwrap_or((pair, ""));
        let key = percent_decode(raw_key).context("approval link has invalid query key")?;
        let value = percent_decode(raw_value).context("approval link has invalid query value")?;
        ensure!(!key.is_empty(), "approval link query key cannot be empty");
        ensure!(
            params.insert(key.clone(), value).is_none(),
            "approval link contains duplicate query parameter {key}"
        );
    }
    Ok(params)
}

fn required_approval_param(params: &BTreeMap<String, String>, key: &str) -> Result<String> {
    params
        .get(key)
        .filter(|value| !value.is_empty())
        .cloned()
        .ok_or_else(|| anyhow::anyhow!("approval link is missing required parameter {key}"))
}

fn percent_decode(value: &str) -> Result<String> {
    let bytes = value.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        match bytes[index] {
            b'%' => {
                ensure!(
                    index + 2 < bytes.len(),
                    "percent escape is missing two hex digits"
                );
                let high = hex_value(bytes[index + 1])?;
                let low = hex_value(bytes[index + 2])?;
                decoded.push((high << 4) | low);
                index += 3;
            }
            b'+' => {
                decoded.push(b' ');
                index += 1;
            }
            byte => {
                decoded.push(byte);
                index += 1;
            }
        }
    }
    String::from_utf8(decoded).context("percent-decoded value is not valid UTF-8")
}

fn hex_value(byte: u8) -> Result<u8> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        b'A'..=b'F' => Ok(byte - b'A' + 10),
        _ => bail!("percent escape contains a non-hex digit"),
    }
}

fn validate_approval_handoff_against_config(
    root: &Utf8PathBuf,
    handoff: &ApprovalHandoff,
) -> Result<()> {
    let config = load_workspace_config(root)?;
    if let Some(expected_workspace_id) = &handoff.workspace_id {
        let local_workspace_id = config
            .workspace_id
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("workspace identity is missing from .cordal.toml"))?;
        ensure!(
            local_workspace_id.as_str() == expected_workspace_id,
            "approval link workspace id does not match local workspace"
        );
    }
    if let Some(expected_scope_id) = &handoff.scope_id {
        let local_scope_id = config
            .scope_id
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("scope identity is missing from .cordal.toml"))?;
        ensure!(
            local_scope_id.as_str() == expected_scope_id,
            "approval link scope id does not match local workspace"
        );
    }
    Ok(())
}

fn run_publish_key_envelope(args: PublishKeyEnvelopeArgs) -> Result<()> {
    ensure!(
        args.key_generation > 0,
        "--key-generation must be greater than 0"
    );
    let root = Utf8PathBuf::from(args.folder);
    let config = load_workspace_config(&root)?;
    let workspace_id = config
        .workspace_id
        .as_ref()
        .ok_or_else(|| anyhow::anyhow!("workspace identity is missing from .cordal.toml"))?;
    let author_device_id = config
        .device_id
        .as_ref()
        .ok_or_else(|| anyhow::anyhow!("device identity is missing from .cordal.toml"))?;
    let scope_id = config
        .scope_id
        .as_ref()
        .ok_or_else(|| anyhow::anyhow!("scope identity is missing from .cordal.toml"))?;
    let recipient_device_id =
        DeviceId::parse(args.recipient_device_id).context("invalid recipient device id")?;
    let auth_token = required_auth_token_from_arg_or_env(args.auth_token.as_deref())?;
    let content_key = with_cli_secure_store(|store| {
        load_content_key_from_secure_store(store, workspace_id, scope_id, args.key_generation)
    })?;
    let client =
        ApiClient::new(&args.api_base_url, auth_token).context("failed to create API client")?;
    let devices = client
        .list_devices(workspace_id.as_str())
        .context("failed to list workspace devices")?;
    let recipient = devices
        .devices
        .into_iter()
        .find(|device| device.device_id == recipient_device_id.as_str())
        .ok_or_else(|| anyhow::anyhow!("recipient device not found"))?;
    ensure!(
        recipient.status == "active",
        "recipient device must be active before publishing a key envelope"
    );
    let public_device = PublicDevice {
        device_id: recipient_device_id.clone(),
        verifying_key: hex_decode_32(&recipient.public_signing_key)
            .context("recipient public signing key must be 32-byte hex")?,
        wrapping_public_key: hex_decode_32(&recipient.public_wrapping_key)
            .context("recipient public wrapping key must be 32-byte hex")?,
    };
    let envelope = wrap_key_for_device(
        workspace_id,
        args.key_generation,
        &public_device,
        &content_key,
    )
    .context("failed to wrap content key for recipient device")?;
    let envelope_ciphertext = URL_SAFE_NO_PAD
        .encode(serde_json::to_vec(&envelope).context("failed to serialize key envelope")?);
    client
        .store_key_envelope(
            workspace_id.as_str(),
            &StoreKeyEnvelopeRequest {
                author_device_id: author_device_id.to_string(),
                recipient_device_id: recipient_device_id.to_string(),
                scope_id: scope_id.to_string(),
                key_generation: args.key_generation,
                envelope_ciphertext,
            },
        )
        .context("failed to publish key envelope")?;

    println!(
        "key envelope published: {} generation {}",
        recipient_device_id, args.key_generation
    );
    Ok(())
}

fn publish_content_key_to_device(
    client: &ApiClient,
    workspace_id: &WorkspaceId,
    author_device_id: &DeviceId,
    scope_id: &ScopeId,
    key_generation: u64,
    content_key: &PlaintextKey,
    recipient: DeviceResponse,
) -> Result<()> {
    ensure!(
        recipient.status == "active",
        "recipient device must be active before publishing a key envelope"
    );
    let recipient_device_id =
        DeviceId::parse(recipient.device_id.clone()).context("invalid recipient device id")?;
    let public_device = PublicDevice {
        device_id: recipient_device_id.clone(),
        verifying_key: hex_decode_32(&recipient.public_signing_key)
            .context("recipient public signing key must be 32-byte hex")?,
        wrapping_public_key: hex_decode_32(&recipient.public_wrapping_key)
            .context("recipient public wrapping key must be 32-byte hex")?,
    };
    let envelope = wrap_key_for_device(workspace_id, key_generation, &public_device, content_key)
        .context("failed to wrap content key for recipient device")?;
    let envelope_ciphertext = URL_SAFE_NO_PAD
        .encode(serde_json::to_vec(&envelope).context("failed to serialize key envelope")?);
    client
        .store_key_envelope(
            workspace_id.as_str(),
            &StoreKeyEnvelopeRequest {
                author_device_id: author_device_id.to_string(),
                recipient_device_id: recipient_device_id.to_string(),
                scope_id: scope_id.to_string(),
                key_generation,
                envelope_ciphertext,
            },
        )
        .context("failed to publish key envelope")?;
    Ok(())
}

fn run_recovery_publish(args: RecoveryPublishArgs) -> Result<()> {
    ensure!(
        args.confirm,
        "recovery publish uploads the staged encrypted recovery envelope; pass --confirm after verifying this workspace"
    );
    let root = Utf8PathBuf::from(args.folder);
    let state_dir = args
        .state_dir
        .map(Utf8PathBuf::from)
        .unwrap_or_else(|| root.join(".cordal/state"));
    let config = load_workspace_config(&root)?;
    let workspace_id = config
        .workspace_id
        .as_ref()
        .ok_or_else(|| anyhow::anyhow!("workspace identity is missing from .cordal.toml"))?;
    let payload = load_recovery_bootstrap(&state_dir, workspace_id)?;
    let auth_token = required_auth_token_from_arg_or_env(args.auth_token.as_deref())?;
    publish_recovery_payload(&args.api_base_url, &auth_token, workspace_id, payload)
        .context("failed to publish staged recovery envelope")?;
    save_recovery_status(&state_dir, workspace_id.as_str(), "published")?;

    println!("recovery envelope published");
    println!("workspace: {}", workspace_id.as_str());
    println!("source: staged init recovery envelope");
    println!("no plaintext paths inspected");
    Ok(())
}

fn run_recovery_setup(args: RecoverySetupArgs) -> Result<()> {
    ensure!(
        args.confirm,
        "recovery setup prints a one-time phrase; pass --confirm after you are ready to store it offline"
    );
    let root = Utf8PathBuf::from(args.folder);
    let state_dir = args
        .state_dir
        .map(Utf8PathBuf::from)
        .unwrap_or_else(|| root.join(".cordal/state"));
    let config = load_workspace_config(&root)?;
    let workspace_id = config
        .workspace_id
        .as_ref()
        .ok_or_else(|| anyhow::anyhow!("workspace identity is missing from .cordal.toml"))?;
    let root_key = with_cli_secure_store(|store| {
        load_workspace_root_key_from_secure_store(store, workspace_id)
    })
    .context("failed to load workspace root key for recovery setup")?;
    let phrase = RecoveryPhrase::generate();
    let envelope = RecoveryEnvelope::seal(&phrase, workspace_id, &root_key)
        .context("failed to seal recovery envelope")?;
    let auth_token = required_auth_token_from_arg_or_env(args.auth_token.as_deref())?;
    let client =
        ApiClient::new(&args.api_base_url, auth_token).context("failed to create API client")?;
    client
        .store_recovery_envelope(
            workspace_id.as_str(),
            &StoreRecoveryEnvelopeRequest {
                recovery_envelope: recovery_payload_from_envelope(&envelope),
            },
        )
        .context("failed to publish recovery envelope")?;
    save_recovery_status(&state_dir, workspace_id.as_str(), "published")?;

    println!("recovery envelope published");
    println!("workspace: {}", workspace_id.as_str());
    println!("recovery phrase: {}", phrase.as_str());
    println!("store this phrase offline; Cordal cannot recover it");
    println!("no plaintext paths inspected");
    Ok(())
}

fn run_recovery_restore(args: RecoveryRestoreArgs) -> Result<()> {
    ensure!(
        args.confirm,
        "recovery restore writes local workspace keys; pass --confirm after verifying the workspace"
    );
    let root = Utf8PathBuf::from(args.folder);
    let state_dir = args
        .state_dir
        .map(Utf8PathBuf::from)
        .unwrap_or_else(|| root.join(".cordal/state"));
    let config = load_workspace_config(&root)?;
    let workspace_id = config
        .workspace_id
        .as_ref()
        .ok_or_else(|| anyhow::anyhow!("workspace identity is missing from .cordal.toml"))?;
    let device_id = config
        .device_id
        .as_ref()
        .ok_or_else(|| anyhow::anyhow!("device identity is missing from .cordal.toml"))?;
    let scope_id = config
        .scope_id
        .as_ref()
        .ok_or_else(|| anyhow::anyhow!("scope identity is missing from .cordal.toml"))?;
    let phrase = RecoveryPhrase::parse(args.phrase).context("invalid recovery phrase")?;
    let auth_token = required_auth_token_from_arg_or_env(args.auth_token.as_deref())?;
    let client =
        ApiClient::new(&args.api_base_url, auth_token).context("failed to create API client")?;
    let response = client
        .get_recovery_envelope(workspace_id.as_str())
        .context("failed to fetch recovery envelope")?;
    ensure!(
        response.recovery_envelope.workspace_id == workspace_id.as_str(),
        "recovery envelope workspace mismatch"
    );
    let envelope = recovery_envelope_from_payload(response.recovery_envelope.recovery_envelope);
    let root_key = envelope
        .open(&phrase, workspace_id)
        .map_err(|_| anyhow::anyhow!("failed to recover workspace key"))?;
    let keys = WorkspaceKeys::from_root_key(root_key.clone());
    let content_key = keys
        .derive_default_project_key()
        .context("failed to derive default project key")?;

    with_cli_secure_store(|store| {
        store_workspace_root_key_to_secure_store(store, workspace_id, &root_key)?;
        store_content_key_to_secure_store(store, workspace_id, scope_id, 1, &content_key)
    })?;
    save_current_key_generation(&state_dir, 1)?;
    save_recovery_status(&state_dir, workspace_id.as_str(), "restored")?;

    println!("workspace key recovered");
    println!("workspace: {}", workspace_id.as_str());
    println!("content key restored: generation 1");

    if args.register_device {
        let device_type = args.device_type.unwrap_or(CliDeviceType::Personal);
        let registered = register_recovered_device(&client, workspace_id, device_id, device_type)
            .context("failed to register recovered device")?;
        println!("device registered: {}", registered.device_id);
        println!("device type: {}", registered.device_type);
    }
    println!("no plaintext paths inspected");
    Ok(())
}

fn register_recovered_device(
    client: &ApiClient,
    workspace_id: &WorkspaceId,
    device_id: &DeviceId,
    device_type: CliDeviceType,
) -> Result<DeviceResponse> {
    let keypair = DeviceKeypair::generate(device_id.clone());
    let public = keypair.public_device();
    let device = client
        .create_device(
            workspace_id.as_str(),
            &CreateDeviceRequest {
                device_id: device_id.as_str().to_owned(),
                device_type: device_type.as_api_value().to_owned(),
                public_signing_key: hex_encode_32(&public.verifying_key),
                public_wrapping_key: hex_encode_32(&public.wrapping_public_key),
                expires_at: None,
            },
        )
        .context("failed to create recovered device")?
        .device;
    ensure!(
        device.device_id == device_id.as_str(),
        "recovered device response did not match local device identity"
    );
    ensure!(
        device.status == "active",
        "recovered device was not activated by the server"
    );
    with_cli_secure_store(|store| store_device_keypair_to_secure_store(store, &keypair))?;
    Ok(device)
}

fn run_reencrypt_history(args: ReencryptHistoryArgs) -> Result<()> {
    ensure!(
        args.latest_generation > 0,
        "--latest-generation must be greater than 0"
    );
    ensure!(
        !(args.dry_run && args.execute),
        "--dry-run cannot be combined with --execute"
    );
    if !args.dry_run && !args.confirm {
        bail!(
            "historical re-encryption writes a local plan and can be expensive; pass --confirm or use --dry-run"
        );
    }

    let root = Utf8PathBuf::from(args.folder);
    let state_dir = args
        .state_dir
        .map(Utf8PathBuf::from)
        .unwrap_or_else(|| root.join(".cordal/state"));
    let (scanned, needing_rewrite) =
        count_reencrypt_candidates(&state_dir, args.latest_generation)?;

    if args.dry_run {
        println!("historical re-encryption: dry-run");
    } else if args.execute {
        println!("historical re-encryption: executing");
    } else {
        println!("historical re-encryption: planning");
    }
    println!("latest generation: {}", args.latest_generation);
    println!("encrypted objects scanned: {scanned}");
    println!("objects needing rewrite: {needing_rewrite}");
    println!("no plaintext paths inspected");

    if args.dry_run {
        return Ok(());
    }

    fs::create_dir_all(&state_dir)
        .with_context(|| format!("failed to create state directory {}", state_dir))?;
    let plan_path = state_dir.join("reencrypt-history-plan.json");
    let mut plan = serde_json::json!({
        "status": "pending_rewrite",
        "latestGeneration": args.latest_generation,
        "encryptedObjectsScanned": scanned,
        "objectsNeedingRewrite": needing_rewrite,
        "plaintextInspected": false,
        "objectStore": "object-cache",
        "nextStep": "trusted daemon rewrites older encrypted objects with the latest local key generation"
    });
    fs::write(&plan_path, serde_json::to_string_pretty(&plan)?).with_context(|| {
        format!(
            "failed to write historical re-encryption plan {}",
            plan_path
        )
    })?;
    println!("historical re-encryption plan created: {plan_path}");
    if !args.execute {
        println!("status: pending_rewrite");
        return Ok(());
    }

    let stats = execute_reencrypt_history(&state_dir, args.latest_generation)?;
    plan["status"] = serde_json::json!("completed_rewrite");
    plan["objectsRewritten"] = serde_json::json!(stats.objects_rewritten);
    plan["objectsAlreadyLatest"] = serde_json::json!(stats.objects_already_latest);
    plan["nextStep"] =
        serde_json::json!("sync rewritten encrypted objects from this trusted device");
    fs::write(&plan_path, serde_json::to_string_pretty(&plan)?).with_context(|| {
        format!(
            "failed to update historical re-encryption plan {}",
            plan_path
        )
    })?;
    println!("historical re-encryption executed");
    println!("objects rewritten: {}", stats.objects_rewritten);
    println!("status: completed_rewrite");
    Ok(())
}

fn run_rotate_content_key(args: RotateContentKeyArgs) -> Result<()> {
    ensure!(
        args.next_generation > 0,
        "--next-generation must be greater than 0"
    );
    if !args.dry_run && !args.confirm {
        bail!(
            "content key rotation writes a new local key generation; pass --confirm or use --dry-run"
        );
    }

    let root = Utf8PathBuf::from(args.folder);
    let config = load_workspace_config(&root)?;
    let workspace_id = config
        .workspace_id
        .as_ref()
        .ok_or_else(|| anyhow::anyhow!("workspace identity is missing from .cordal.toml"))?;
    let scope_id = config
        .scope_id
        .as_ref()
        .ok_or_else(|| anyhow::anyhow!("scope identity is missing from .cordal.toml"))?;
    let state_dir = args
        .state_dir
        .map(Utf8PathBuf::from)
        .unwrap_or_else(|| root.join(".cordal/state"));
    let current_generation = load_current_key_generation(&state_dir)?;
    ensure!(
        args.next_generation > current_generation,
        "--next-generation must be greater than current key generation"
    );

    if args.dry_run {
        println!("content key rotation: dry-run");
        println!("current key generation: {current_generation}");
        println!("next key generation: {}", args.next_generation);
        println!("no plaintext paths inspected");
        return Ok(());
    }

    let key = PlaintextKey::random();
    with_cli_secure_store(|store| {
        store_content_key_to_secure_store(store, workspace_id, scope_id, args.next_generation, &key)
    })?;
    save_current_key_generation(&state_dir, args.next_generation)?;

    println!("content key rotated");
    println!("previous key generation: {current_generation}");
    println!("current key generation: {}", args.next_generation);
    println!("no plaintext paths inspected");
    Ok(())
}

fn count_reencrypt_candidates(
    state_dir: &Utf8PathBuf,
    latest_generation: u64,
) -> Result<(usize, usize)> {
    let objects_dir = state_dir.join("object-cache/objects");
    if !objects_dir.exists() {
        return Ok((0, 0));
    }

    let mut object_paths = Vec::new();
    for entry in fs::read_dir(&objects_dir)
        .with_context(|| format!("failed to read object cache {}", objects_dir))?
    {
        let path = Utf8PathBuf::from_path_buf(entry?.path())
            .map_err(|_| anyhow::anyhow!("object cache path is not valid UTF-8"))?;
        if path.extension() == Some("json") {
            object_paths.push(path);
        }
    }
    object_paths.sort();

    let mut scanned = 0_usize;
    let mut needing_rewrite = 0_usize;
    for path in object_paths {
        let bytes = fs::read(&path).with_context(|| format!("failed to read object {}", path))?;
        let object = EncryptedObject::from_json_bytes(&bytes)
            .with_context(|| format!("failed to parse encrypted object header {}", path))?;
        scanned += 1;
        if object.header.key_generation < latest_generation {
            needing_rewrite += 1;
        }
    }

    Ok((scanned, needing_rewrite))
}

fn execute_reencrypt_history(
    state_dir: &Utf8PathBuf,
    latest_generation: u64,
) -> Result<ReencryptHistoryStats> {
    let store = LocalObjectStore::new(state_dir.join("object-cache"));
    with_cli_secure_store(|secure_store| {
        reencrypt_history(&store, latest_generation, |request| {
            load_content_key_from_secure_store(
                secure_store,
                request.workspace_id,
                request.scope_id,
                request.generation,
            )
            .ok()
        })
        .context("failed to execute historical re-encryption")
    })
}

fn workspace_root_key_id(workspace_id: &WorkspaceId) -> String {
    format!("workspace-root-key:{}", workspace_id.as_str())
}

fn load_workspace_root_key_from_secure_store<S: SecureStore + ?Sized>(
    store: &S,
    workspace_id: &WorkspaceId,
) -> Result<PlaintextKey> {
    let key_id = workspace_root_key_id(workspace_id);
    let raw_key = store
        .get(&key_id)
        .with_context(|| format!("failed to load workspace root key {key_id}"))?;
    ensure!(
        raw_key.len() == 32,
        "workspace root key {key_id} expected 32 bytes, got {}",
        raw_key.len()
    );

    let mut bytes = [0_u8; 32];
    bytes.copy_from_slice(&raw_key);
    Ok(PlaintextKey::from(bytes))
}

fn store_workspace_root_key_to_secure_store<S: SecureStore + ?Sized>(
    store: &S,
    workspace_id: &WorkspaceId,
    key: &PlaintextKey,
) -> Result<()> {
    let key_id = workspace_root_key_id(workspace_id);
    store
        .put(&key_id, key.as_bytes_for_secure_storage())
        .with_context(|| format!("failed to store workspace root key {key_id}"))
}

fn content_key_id(workspace_id: &WorkspaceId, scope_id: &ScopeId, generation: u64) -> String {
    format!(
        "content-key:{}:{}:generation:{}",
        workspace_id.as_str(),
        scope_id.as_str(),
        generation
    )
}

fn load_content_key_from_secure_store<S: SecureStore + ?Sized>(
    store: &S,
    workspace_id: &WorkspaceId,
    scope_id: &ScopeId,
    generation: u64,
) -> Result<PlaintextKey> {
    let key_id = content_key_id(workspace_id, scope_id, generation);
    let raw_key = store
        .get(&key_id)
        .with_context(|| format!("failed to load content key {key_id}"))?;
    ensure!(
        raw_key.len() == 32,
        "content key {key_id} expected 32 bytes, got {}",
        raw_key.len()
    );

    let mut bytes = [0_u8; 32];
    bytes.copy_from_slice(&raw_key);
    Ok(PlaintextKey::from(bytes))
}

fn store_content_key_to_secure_store<S: SecureStore + ?Sized>(
    store: &S,
    workspace_id: &WorkspaceId,
    scope_id: &ScopeId,
    generation: u64,
    key: &PlaintextKey,
) -> Result<()> {
    let key_id = content_key_id(workspace_id, scope_id, generation);
    store
        .put(&key_id, key.as_bytes_for_secure_storage())
        .with_context(|| format!("failed to store content key {key_id}"))
}

fn tracked_sync_paths_key_id(workspace_id: &WorkspaceId, device_id: &DeviceId) -> String {
    format!(
        "tracked-sync-paths:{}:{}",
        workspace_id.as_str(),
        device_id.as_str()
    )
}

fn load_tracked_sync_paths_from_secure_store<S: SecureStore + ?Sized>(
    store: &S,
    workspace_id: &WorkspaceId,
    device_id: &DeviceId,
) -> Result<BTreeSet<Utf8PathBuf>> {
    let key_id = tracked_sync_paths_key_id(workspace_id, device_id);
    let raw = match store.get(&key_id) {
        Ok(raw) => raw,
        Err(error) if secure_store_key_missing(&error) => return Ok(BTreeSet::new()),
        Err(error) => return Err(error).with_context(|| format!("failed to load {key_id}")),
    };
    let value: serde_json::Value =
        serde_json::from_slice(&raw).with_context(|| format!("failed to parse {key_id}"))?;
    ensure!(
        value
            .get("formatVersion")
            .and_then(serde_json::Value::as_u64)
            == Some(1),
        "{key_id} has unsupported format version"
    );
    let paths = value
        .get("paths")
        .and_then(serde_json::Value::as_array)
        .ok_or_else(|| anyhow::anyhow!("{key_id} is missing paths"))?;

    let mut tracked = BTreeSet::new();
    for path in paths {
        let path = path
            .as_str()
            .ok_or_else(|| anyhow::anyhow!("{key_id} contains a non-string path"))?;
        let relative_path = Utf8PathBuf::from(path.to_owned());
        validate_tracked_sync_path(&relative_path)?;
        tracked.insert(relative_path);
    }
    Ok(tracked)
}

fn store_tracked_sync_paths_to_secure_store<S: SecureStore + ?Sized>(
    store: &S,
    workspace_id: &WorkspaceId,
    device_id: &DeviceId,
    paths: &BTreeSet<Utf8PathBuf>,
) -> Result<()> {
    for path in paths {
        validate_tracked_sync_path(path)?;
    }
    let payload = serde_json::json!({
        "formatVersion": 1,
        "paths": paths.iter().map(|path| path.as_str()).collect::<Vec<_>>(),
    });
    let key_id = tracked_sync_paths_key_id(workspace_id, device_id);
    store
        .put(&key_id, &serde_json::to_vec(&payload)?)
        .with_context(|| format!("failed to store {key_id}"))
}

fn validate_tracked_sync_path(path: &Utf8Path) -> Result<()> {
    ensure!(!path.is_absolute(), "tracked sync path must be relative");
    let components = path
        .as_str()
        .split('/')
        .filter(|component| !component.is_empty())
        .collect::<Vec<_>>();
    ensure!(!components.is_empty(), "tracked sync path cannot be empty");
    ensure!(
        components
            .iter()
            .all(|component| *component != "." && *component != ".." && !component.contains('\0')),
        "tracked sync path is unsafe"
    );
    Ok(())
}

fn secure_store_key_missing(error: &SecureStoreError) -> bool {
    match error {
        SecureStoreError::Io(error) if error.kind() == io::ErrorKind::NotFound => true,
        SecureStoreError::Native(message) => {
            let message = message.to_ascii_lowercase();
            message.contains("not found")
                || message.contains("no entry")
                || message.contains("no matching")
                || message.contains("not exist")
        }
        _ => false,
    }
}

fn device_keypair_id(device_id: &DeviceId) -> String {
    format!("device-keypair:{}", device_id.as_str())
}

fn store_device_keypair_to_secure_store<S: SecureStore + ?Sized>(
    store: &S,
    keypair: &DeviceKeypair,
) -> Result<()> {
    let public = keypair.public_device();
    let payload = serde_json::json!({
        "formatVersion": 1,
        "deviceId": keypair.device_id().as_str(),
        "publicSigningKey": hex_encode_32(&public.verifying_key),
        "publicWrappingKey": hex_encode_32(&public.wrapping_public_key),
        "signingKey": hex_encode_32(&keypair.signing_key_bytes_for_secure_storage()),
        "wrappingSecret": hex_encode_32(&keypair.wrapping_secret_bytes_for_secure_storage()),
    });
    let key_id = device_keypair_id(keypair.device_id());
    store
        .put(&key_id, serde_json::to_string(&payload)?.as_bytes())
        .with_context(|| format!("failed to store device keypair {key_id}"))
}

fn load_device_keypair_from_secure_store<S: SecureStore + ?Sized>(
    store: &S,
    device_id: &DeviceId,
) -> Result<DeviceKeypair> {
    let key_id = device_keypair_id(device_id);
    let raw = store
        .get(&key_id)
        .with_context(|| format!("failed to load device keypair {key_id}"))?;
    let value: serde_json::Value =
        serde_json::from_slice(&raw).with_context(|| format!("failed to parse {key_id}"))?;
    let stored_device_id = value
        .get("deviceId")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| anyhow::anyhow!("device keypair {key_id} is missing deviceId"))?;
    ensure!(
        stored_device_id == device_id.as_str(),
        "device keypair id mismatch"
    );
    let signing_key = hex_decode_32(
        value
            .get("signingKey")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| anyhow::anyhow!("device keypair {key_id} is missing signingKey"))?,
    )?;
    let wrapping_secret = hex_decode_32(
        value
            .get("wrappingSecret")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| anyhow::anyhow!("device keypair {key_id} is missing wrappingSecret"))?,
    )?;
    Ok(DeviceKeypair::from_secret_bytes(
        device_id.clone(),
        signing_key,
        wrapping_secret,
    ))
}

struct KeyEnvelopeAdoptionRequest<'a> {
    api_base_url: &'a str,
    auth_token: &'a str,
    workspace_id: &'a str,
    device_id: &'a str,
    scope_id: &'a str,
    state_dir: &'a Utf8PathBuf,
    keypair: &'a DeviceKeypair,
    allow_pending: bool,
}

fn adopt_joined_key_envelopes(
    request: KeyEnvelopeAdoptionRequest<'_>,
) -> Result<KeyEnvelopeAdoption> {
    let workspace_id =
        WorkspaceId::parse(request.workspace_id.to_owned()).context("invalid workspace id")?;
    let device_id =
        DeviceId::parse(request.device_id.to_owned()).context("invalid joined device id")?;
    let scope_id = ScopeId::parse(request.scope_id.to_owned()).context("invalid scope id")?;
    ensure!(
        request.keypair.device_id() == &device_id,
        "local device keypair does not match joined device id"
    );

    let client = ApiClient::new(request.api_base_url, request.auth_token)
        .context("failed to create API client")?;
    let envelopes = client
        .list_key_envelopes(workspace_id.as_str(), device_id.as_str(), scope_id.as_str())
        .context("failed to fetch joined device key envelopes")?;

    let mut adopted: Option<(u64, PlaintextKey)> = None;
    for envelope_record in envelopes.key_envelopes {
        ensure!(
            envelope_record.workspace_id == workspace_id.as_str(),
            "key envelope workspace mismatch"
        );
        ensure!(
            envelope_record.recipient_device_id == device_id.as_str(),
            "key envelope recipient mismatch"
        );
        ensure!(
            envelope_record.scope_id == scope_id.as_str(),
            "key envelope scope mismatch"
        );
        let encoded = URL_SAFE_NO_PAD
            .decode(envelope_record.envelope_ciphertext.as_bytes())
            .context("failed to decode key envelope ciphertext")?;
        let envelope: DeviceKeyEnvelope =
            serde_json::from_slice(&encoded).context("failed to parse key envelope ciphertext")?;
        ensure!(
            envelope.key_generation == envelope_record.key_generation,
            "key envelope generation mismatch"
        );
        let content_key = request
            .keypair
            .unwrap_workspace_key(&workspace_id, &envelope)
            .context("failed to unwrap joined device content key")?;
        if adopted
            .as_ref()
            .map(|(generation, _)| envelope_record.key_generation > *generation)
            .unwrap_or(true)
        {
            adopted = Some((envelope_record.key_generation, content_key));
        }
    }

    let Some((generation, content_key)) = adopted else {
        if request.allow_pending {
            return Ok(KeyEnvelopeAdoption::Pending);
        }
        bail!("no key envelopes are available for joined device and scope");
    };
    with_cli_secure_store(|store| {
        store_content_key_to_secure_store(store, &workspace_id, &scope_id, generation, &content_key)
    })?;
    save_current_key_generation(request.state_dir, generation)?;
    clear_key_adoption_pending(request.state_dir)?;
    Ok(KeyEnvelopeAdoption::Adopted { generation })
}

enum KeyEnvelopeAdoption {
    Adopted { generation: u64 },
    Pending,
}

fn print_watch_key_adoption_status(adoption: &Option<KeyEnvelopeAdoption>) {
    match adoption {
        Some(KeyEnvelopeAdoption::Adopted { generation }) => {
            println!("key envelope adoption: adopted generation {generation}");
        }
        Some(KeyEnvelopeAdoption::Pending) => {
            println!("key envelope adoption: pending");
        }
        None => {}
    }
}

impl KeyEnvelopeAdoption {
    fn print_join_status(self) {
        match self {
            Self::Adopted { generation } => {
                println!("content key adopted: generation {generation}")
            }
            Self::Pending => {
                println!("content key pending: waiting for trusted device envelope");
                println!("run: cordal security adopt-key-envelopes");
            }
        }
    }

    fn print_required_status(self) -> Result<()> {
        match self {
            Self::Adopted { generation } => {
                println!("content key adopted: generation {generation}");
                Ok(())
            }
            Self::Pending => bail!("no key envelopes are available for joined device and scope"),
        }
    }
}

fn maybe_auto_adopt_pending_key_envelopes(
    config: &WorkspaceConfig,
    state_dir: &Utf8PathBuf,
    api_base_url: &str,
    auth_token: &str,
) -> Result<Option<KeyEnvelopeAdoption>> {
    if !key_adoption_pending_path(state_dir).exists() {
        return Ok(None);
    }

    let workspace_id = config
        .workspace_id
        .as_ref()
        .ok_or_else(|| anyhow::anyhow!("workspace identity is missing from .cordal.toml"))?;
    let device_id = config
        .device_id
        .as_ref()
        .ok_or_else(|| anyhow::anyhow!("device identity is missing from .cordal.toml"))?;
    let scope_id = config
        .scope_id
        .as_ref()
        .ok_or_else(|| anyhow::anyhow!("scope identity is missing from .cordal.toml"))?;
    let current_generation = load_current_key_generation(state_dir)?;
    let current_key_exists = with_cli_secure_store(|store| {
        Ok(
            load_content_key_from_secure_store(store, workspace_id, scope_id, current_generation)
                .is_ok(),
        )
    })?;
    if current_key_exists {
        clear_key_adoption_pending(state_dir)?;
        return Ok(None);
    }

    let keypair =
        with_cli_secure_store(|store| load_device_keypair_from_secure_store(store, device_id))?;
    let adoption = adopt_joined_key_envelopes(KeyEnvelopeAdoptionRequest {
        api_base_url,
        auth_token,
        workspace_id: workspace_id.as_str(),
        device_id: device_id.as_str(),
        scope_id: scope_id.as_str(),
        state_dir,
        keypair: &keypair,
        allow_pending: true,
    })?;
    Ok(Some(adoption))
}

fn key_adoption_pending_path(state_dir: &Utf8PathBuf) -> Utf8PathBuf {
    state_dir.join("key-adoption-pending.json")
}

fn save_key_adoption_pending(
    state_dir: &Utf8PathBuf,
    workspace_id: &str,
    device_id: &str,
    scope_id: &str,
) -> Result<()> {
    fs::create_dir_all(state_dir)
        .with_context(|| format!("failed to create state directory {state_dir}"))?;
    let path = key_adoption_pending_path(state_dir);
    let state = serde_json::json!({
        "status": "pending",
        "workspaceId": workspace_id,
        "deviceId": device_id,
        "scopeId": scope_id,
        "plaintextInspected": false,
    });
    fs::write(&path, serde_json::to_string_pretty(&state)?)
        .with_context(|| format!("failed to write {path}"))
}

fn clear_key_adoption_pending(state_dir: &Utf8PathBuf) -> Result<()> {
    let path = key_adoption_pending_path(state_dir);
    match fs::remove_file(&path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error).with_context(|| format!("failed to remove {path}")),
    }
}

fn store_initial_content_key(identity: &GeneratedWorkspaceIdentity) -> Result<WorkspaceKeys> {
    let workspace_id = WorkspaceId::parse(identity.workspace_id.clone())?;
    let scope_id = ScopeId::parse(identity.scope_id.clone())?;
    let keys = WorkspaceKeys::generate();
    let key = keys
        .derive_default_project_key()
        .context("failed to derive initial content key")?;
    with_cli_secure_store(|store| {
        store_workspace_root_key_to_secure_store(store, &workspace_id, keys.root_key())?;
        store_content_key_to_secure_store(store, &workspace_id, &scope_id, 1, &key)
    })?;
    Ok(keys)
}

fn stage_initial_recovery_envelope(
    state_dir: &Utf8PathBuf,
    workspace_id: &WorkspaceId,
    root_key: &PlaintextKey,
) -> Result<(RecoveryPhrase, RecoveryEnvelope)> {
    let phrase = RecoveryPhrase::generate();
    let envelope = RecoveryEnvelope::seal(&phrase, workspace_id, root_key)
        .context("failed to seal recovery envelope")?;
    save_recovery_bootstrap(state_dir, workspace_id.as_str(), &envelope)?;
    save_recovery_status(state_dir, workspace_id.as_str(), "staged")?;
    Ok((phrase, envelope))
}

fn save_recovery_bootstrap(
    state_dir: &Utf8PathBuf,
    workspace_id: &str,
    envelope: &RecoveryEnvelope,
) -> Result<()> {
    fs::create_dir_all(state_dir)
        .with_context(|| format!("failed to create state directory {state_dir}"))?;
    let path = state_dir.join("recovery-bootstrap.json");
    let state = serde_json::json!({
        "workspaceId": workspace_id,
        "status": "staged",
        "recoveryEnvelope": recovery_payload_from_envelope(envelope),
        "plaintextInspected": false,
    });
    fs::write(&path, serde_json::to_string_pretty(&state)?)
        .with_context(|| format!("failed to write {path}"))
}

fn recovery_payload_from_envelope(envelope: &RecoveryEnvelope) -> RecoveryEnvelopePayload {
    RecoveryEnvelopePayload {
        version: envelope.version.clone(),
        kdf: envelope.kdf.clone(),
        salt: envelope.salt.clone(),
        nonce: envelope.nonce.clone(),
        ciphertext: envelope.ciphertext.clone(),
    }
}

fn recovery_envelope_from_payload(payload: RecoveryEnvelopePayload) -> RecoveryEnvelope {
    RecoveryEnvelope {
        version: payload.version,
        kdf: payload.kdf,
        salt: payload.salt,
        nonce: payload.nonce,
        ciphertext: payload.ciphertext,
    }
}

fn publish_recovery_envelope(
    api_base_url: &str,
    auth_token: &str,
    workspace_id: &WorkspaceId,
    envelope: &RecoveryEnvelope,
) -> Result<()> {
    publish_recovery_payload(
        api_base_url,
        auth_token,
        workspace_id,
        recovery_payload_from_envelope(envelope),
    )
}

fn publish_recovery_payload(
    api_base_url: &str,
    auth_token: &str,
    workspace_id: &WorkspaceId,
    recovery_envelope: RecoveryEnvelopePayload,
) -> Result<()> {
    let client = ApiClient::new(api_base_url, auth_token.to_owned())
        .context("failed to create API client")?;
    client
        .store_recovery_envelope(
            workspace_id.as_str(),
            &StoreRecoveryEnvelopeRequest { recovery_envelope },
        )
        .context("failed to publish recovery envelope")?;
    Ok(())
}

fn load_recovery_bootstrap(
    state_dir: &Utf8PathBuf,
    expected_workspace_id: &WorkspaceId,
) -> Result<RecoveryEnvelopePayload> {
    let path = state_dir.join("recovery-bootstrap.json");
    let body = fs::read_to_string(&path)
        .with_context(|| format!("failed to read staged recovery envelope at {path}"))?;
    let bootstrap: serde_json::Value =
        serde_json::from_str(&body).context("failed to parse staged recovery envelope")?;
    let workspace_id = bootstrap
        .get("workspaceId")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| anyhow::anyhow!("staged recovery envelope workspace is missing"))?;
    ensure!(
        workspace_id == expected_workspace_id.as_str(),
        "staged recovery envelope workspace mismatch"
    );
    let status = bootstrap
        .get("status")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| anyhow::anyhow!("staged recovery envelope status is missing"))?;
    ensure!(
        status == "staged" || status == "published",
        "staged recovery envelope status is invalid"
    );
    let plaintext_inspected = bootstrap
        .get("plaintextInspected")
        .and_then(serde_json::Value::as_bool)
        .ok_or_else(|| anyhow::anyhow!("staged recovery envelope plaintext marker is missing"))?;
    ensure!(
        !plaintext_inspected,
        "staged recovery envelope status is invalid"
    );
    let envelope_value = bootstrap
        .get("recoveryEnvelope")
        .cloned()
        .ok_or_else(|| anyhow::anyhow!("staged recovery envelope payload is missing"))?;
    serde_json::from_value(envelope_value).context("failed to parse staged recovery envelope")
}

fn save_recovery_status(state_dir: &Utf8PathBuf, workspace_id: &str, status: &str) -> Result<()> {
    fs::create_dir_all(state_dir)
        .with_context(|| format!("failed to create state directory {state_dir}"))?;
    let path = state_dir.join("recovery-status.json");
    let state = serde_json::json!({
        "workspaceId": workspace_id,
        "status": status,
        "plaintextInspected": false,
    });
    fs::write(&path, serde_json::to_string_pretty(&state)?)
        .with_context(|| format!("failed to write {path}"))
}

fn with_cli_secure_store<T>(f: impl FnOnce(&dyn SecureStore) -> Result<T>) -> Result<T> {
    if let Some(path) = env::var_os("CORDAL_SECURE_STORE_FALLBACK_PATH") {
        let key_hex = env::var("CORDAL_SECURE_STORE_FALLBACK_KEY_HEX")
            .context("CORDAL_SECURE_STORE_FALLBACK_KEY_HEX is required with fallback store")?;
        ensure!(
            env::var("CORDAL_SECURE_STORE_FALLBACK_CONFIRM").as_deref() == Ok("1"),
            "CORDAL_SECURE_STORE_FALLBACK_CONFIRM=1 is required to use encrypted file fallback"
        );
        let fallback = FallbackFileStore::open(
            PathBuf::from(path),
            FallbackAccess::UserConfirmed,
            FileFallbackKey::from(parse_32_byte_hex(&key_hex)?),
        )?;
        return f(&fallback);
    }

    let system = SystemSecureStore;
    f(&system)
}

fn parse_32_byte_hex(value: &str) -> Result<[u8; 32]> {
    ensure!(value.len() == 64, "hex key must encode exactly 32 bytes");
    let mut bytes = [0_u8; 32];
    for (index, chunk) in value.as_bytes().chunks_exact(2).enumerate() {
        let hex = std::str::from_utf8(chunk).context("hex key must be valid UTF-8")?;
        bytes[index] = u8::from_str_radix(hex, 16).context("hex key contains invalid digits")?;
    }
    Ok(bytes)
}

fn hex_encode_32(bytes: &[u8; 32]) -> String {
    hex_encode(bytes)
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut encoded = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        use std::fmt::Write as _;
        write!(&mut encoded, "{byte:02x}").expect("hex write cannot fail");
    }
    encoded
}

fn pending_join_verification_code(
    device_id: &str,
    public_signing_key: &str,
    public_wrapping_key: &str,
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"cordal pending join v1");
    hasher.update([0]);
    hasher.update(device_id.as_bytes());
    hasher.update([0]);
    hasher.update(public_signing_key.as_bytes());
    hasher.update([0]);
    hasher.update(public_wrapping_key.as_bytes());
    let digest = hasher.finalize();
    crockford_digest_prefix(&digest, 4)
}

fn crockford_digest_prefix(digest: &[u8], length: usize) -> String {
    let mut bits = 0_u32;
    let mut value = 0_u32;
    let mut output = String::with_capacity(length);

    for byte in digest {
        value = (value << 8) | u32::from(*byte);
        bits += 8;
        while bits >= 5 && output.len() < length {
            bits -= 5;
            let index = ((value >> bits) & 31) as usize;
            output.push(CROCKFORD_ALPHABET[index] as char);
        }
        if output.len() >= length {
            break;
        }
    }

    output
}

fn hex_decode_32(value: &str) -> Result<[u8; 32]> {
    ensure!(value.len() == 64, "hex key must encode exactly 32 bytes");
    let mut bytes = [0_u8; 32];
    for (index, chunk) in value.as_bytes().chunks_exact(2).enumerate() {
        let hex = std::str::from_utf8(chunk).context("hex key must be valid UTF-8")?;
        bytes[index] = u8::from_str_radix(hex, 16).context("hex key contains invalid digits")?;
    }
    Ok(bytes)
}

fn load_current_key_generation(state_dir: &Utf8PathBuf) -> Result<u64> {
    let path = state_dir.join("key-generation.json");
    if !path.exists() {
        return Ok(1);
    }
    let body = fs::read_to_string(&path).with_context(|| format!("failed to read {path}"))?;
    let value: serde_json::Value =
        serde_json::from_str(&body).with_context(|| format!("failed to parse {path}"))?;
    value
        .get("currentGeneration")
        .and_then(serde_json::Value::as_u64)
        .filter(|generation| *generation > 0)
        .ok_or_else(|| anyhow::anyhow!("invalid key generation state in {path}"))
}

fn save_current_key_generation(state_dir: &Utf8PathBuf, generation: u64) -> Result<()> {
    fs::create_dir_all(state_dir)
        .with_context(|| format!("failed to create state directory {state_dir}"))?;
    let path = state_dir.join("key-generation.json");
    let state = serde_json::json!({
        "currentGeneration": generation,
        "plaintextInspected": false,
    });
    fs::write(&path, serde_json::to_string_pretty(&state)?)
        .with_context(|| format!("failed to write {path}"))
}

fn load_current_manifest_generation(
    state_dir: &Utf8PathBuf,
    workspace_id: &WorkspaceId,
) -> Result<u64> {
    let path = manifest_generation_path(state_dir, workspace_id);
    if !path.exists() {
        return Ok(0);
    }
    let body = fs::read_to_string(&path).with_context(|| format!("failed to read {path}"))?;
    let value: serde_json::Value =
        serde_json::from_str(&body).with_context(|| format!("failed to parse {path}"))?;
    value
        .get("currentGeneration")
        .and_then(serde_json::Value::as_u64)
        .ok_or_else(|| anyhow::anyhow!("invalid manifest generation state in {path}"))
}

fn save_current_manifest_generation(
    state_dir: &Utf8PathBuf,
    workspace_id: &WorkspaceId,
    generation: u64,
) -> Result<()> {
    fs::create_dir_all(state_dir)
        .with_context(|| format!("failed to create state directory {state_dir}"))?;
    let path = manifest_generation_path(state_dir, workspace_id);
    let state = serde_json::json!({
        "workspaceId": workspace_id.as_str(),
        "currentGeneration": generation,
        "plaintextInspected": false,
    });
    fs::write(&path, serde_json::to_string_pretty(&state)?)
        .with_context(|| format!("failed to write {path}"))
}

fn manifest_generation_path(state_dir: &Utf8PathBuf, workspace_id: &WorkspaceId) -> Utf8PathBuf {
    state_dir.join(format!(
        "manifest-generation-{}.json",
        workspace_id.as_str()
    ))
}

fn fallback_label(state: &FallbackState) -> &'static str {
    match state {
        FallbackState::Disabled => "disabled",
        FallbackState::EnabledEncryptedFile => "encrypted-file",
    }
}

fn run_e2e(command: E2eCommand) -> Result<()> {
    match command.command {
        E2eSubcommand::CloudSync(args) => run_cloud_sync(*args),
        E2eSubcommand::LinuxGuestApply => run_linux_guest_apply(),
    }
}

fn run_cloud_sync(args: CloudSyncArgs) -> Result<()> {
    if args.cloudflare_account.trim().is_empty() {
        bail!("--cloudflare-account is required");
    }
    let linux_runner = args.linux_runner_config();
    let linux_vm = args.linux_vm_config();

    println!("{}", topology_summary(args.guest_device));
    println!("host device: macOS");
    println!("guest device: {}", args.guest_device.label());
    println!("cloudflare account: {}", args.cloudflare_account);
    match args.guest_device {
        GuestDevice::LinuxContainer => {
            println!("linux runner mode: {}", linux_runner.mode.label());
            println!("linux runner image: {}", linux_runner.selected_image());
        }
        GuestDevice::LinuxVm => {
            println!("linux runner mode: vm-ssh");
            println!(
                "linux vm ssh target: {}",
                linux_vm.ssh_target.as_deref().unwrap_or("<required>")
            );
            if let Some(ssh_config) = linux_vm.ssh_config.as_deref() {
                println!("linux vm ssh config: {ssh_config}");
            }
            println!("linux vm cordal: {}", linux_vm.cordal_path);
        }
    }
    println!("shared workspace volume: forbidden");
    println!("transport: Cloudflare Worker/D1/R2/Durable Object only");
    println!("host workspace root: macOS temporary project root");
    println!(
        "guest workspace root: {}",
        guest_workspace_root(&args, &linux_vm)
    );
    println!("host state: macOS temporary state directory");
    println!("guest state: {}", guest_state_root(&args, &linux_vm));
    println!("device identities: separate macOS and Linux device records");
    println!("workspace volume mount: none");

    if args.dry_run {
        println!("dry run: topology validated; sync flow not executed");
        return Ok(());
    }

    ensure_linux_runtime_available(&args)
        .context("Linux VM/container runtime is required for cloud sync acceptance")?;

    execute_cloud_sync_acceptance(&args, &linux_runner, &linux_vm)
}

fn topology_summary(guest_device: GuestDevice) -> String {
    match guest_device {
        GuestDevice::LinuxContainer => "macOS host -> Cloudflare staging -> Linux container".into(),
        GuestDevice::LinuxVm => "macOS host -> Cloudflare staging -> Linux VM".into(),
    }
}

fn guest_workspace_root<'a>(args: &'a CloudSyncArgs, linux_vm: &'a LinuxVmConfig) -> &'a str {
    match args.guest_device {
        GuestDevice::LinuxContainer => args.guest_device.workspace_root(),
        GuestDevice::LinuxVm => &linux_vm.workspace_dir,
    }
}

fn guest_state_root<'a>(args: &'a CloudSyncArgs, linux_vm: &'a LinuxVmConfig) -> &'a str {
    match args.guest_device {
        GuestDevice::LinuxContainer => args.guest_device.state_root(),
        GuestDevice::LinuxVm => &linux_vm.state_dir,
    }
}

fn ensure_linux_runtime_available(args: &CloudSyncArgs) -> Result<()> {
    match args.guest_device {
        GuestDevice::LinuxContainer => {
            let _plan = linux_container_runtime_plan("/unused-host-workspace");
            let output = Command::new("docker")
                .args(["version", "--format", "{{.Server.Version}}"])
                .output()
                .context("failed to execute docker")?;
            if !output.status.success() {
                bail!("Docker daemon is unavailable");
            }
            Ok(())
        }
        GuestDevice::LinuxVm => {
            let config = args.linux_vm_config();
            let target = config
                .ssh_target
                .as_deref()
                .filter(|target| !target.trim().is_empty())
                .ok_or_else(|| anyhow::anyhow!("--linux-vm-ssh is required for linux-vm"))?;
            ensure_safe_ssh_target(target)?;
            if let Some(ssh_config) = config.ssh_config.as_deref() {
                ensure_safe_remote_path(ssh_config, "--linux-vm-ssh-config")?;
            }
            let mut args = linux_vm_ssh_base_args(&config)?;
            args.push(format!("test -x {}", sh_single_quote(&config.cordal_path)));
            let output = Command::new("ssh")
                .args(&args)
                .output()
                .context("failed to execute ssh for Linux VM")?;
            if !output.status.success() {
                bail!(
                    "Linux VM cordal binary is not executable at {} on {}",
                    config.cordal_path,
                    target
                );
            }
            Ok(())
        }
    }
}

fn execute_cloud_sync_acceptance(
    args: &CloudSyncArgs,
    linux_runner: &LinuxRunnerConfig,
    linux_vm: &LinuxVmConfig,
) -> Result<()> {
    let temp = tempdir().context("failed to create e2e temp dir")?;
    let root = Utf8PathBuf::from_path_buf(temp.path().to_path_buf())
        .map_err(|_| anyhow::anyhow!("e2e temp dir is not valid UTF-8"))?;
    let ids = GeneratedE2eIds::new()?;
    let auth_token = e2e_auth_token(&args.auth_token, &ids);
    let workspace_id = WorkspaceId::parse(&ids.workspace_id).context("invalid e2e workspace id")?;
    let scope_id = ScopeId::parse(&ids.scope_id).context("invalid e2e scope id")?;
    let host_device_id =
        DeviceId::parse(&ids.host_device_id).context("invalid e2e host device id")?;
    let guest_device_id =
        DeviceId::parse(&ids.guest_device_id).context("invalid e2e guest device id")?;
    let key = PlaintextKey::from(E2E_KEY_BYTES);

    let host = SimulatedDevice::new(
        host_device_id.clone(),
        root.join("host/workspace"),
        root.join("host/state"),
        root.join("host/config"),
    );
    prepare_host_fixture(&host.workspace_root).context("failed to prepare host fixture")?;

    let store = LocalObjectStore::new(root.join("host-object-cache"));
    let manifest = sync_workspace_once(&host, &store, &key, &workspace_id, &scope_id, 1)
        .context("failed to package encrypted host workspace")?;
    ensure!(
        !manifest.objects.is_empty(),
        "host fixture produced no encrypted objects"
    );

    let api = ApiClient::new(&args.api_base_url, auth_token.clone())
        .context("failed to create API client")?;
    let retry_policy = RetryPolicy::production_default();
    let setup_api = api
        .clone()
        .with_transient_retries(retry_policy, E2E_CLOUD_RETRY_ATTEMPTS);
    setup_api
        .create_workspace(&CreateWorkspaceRequest {
            workspace_id: ids.workspace_id.clone(),
            current_generation: 0,
        })
        .context("failed to create e2e workspace in Cloudflare API")?;
    setup_api
        .create_device(
            &ids.workspace_id,
            &CreateDeviceRequest {
                device_id: ids.host_device_id.clone(),
                device_type: "personal".to_owned(),
                public_signing_key: fixture_key_material("host-signing"),
                public_wrapping_key: fixture_key_material("host-wrapping"),
                expires_at: None,
            },
        )
        .context("failed to register macOS host device")?;
    setup_api
        .create_device(
            &ids.workspace_id,
            &CreateDeviceRequest {
                device_id: ids.guest_device_id.clone(),
                device_type: "temporary_agent_vm".to_owned(),
                public_signing_key: fixture_key_material("guest-signing"),
                public_wrapping_key: fixture_key_material("guest-wrapping"),
                expires_at: None,
            },
        )
        .context("failed to register Linux guest device")?;

    let (upload_objects, payloads) =
        encrypted_payloads(&store, &manifest).context("failed to read encrypted payloads")?;
    let referenced_object_ids = manifest
        .objects
        .iter()
        .map(|object| object.object_id.to_string())
        .collect::<Vec<_>>();
    let cloud = CloudObjectSync::new(api.clone(), R2ObjectStore::new());
    let host_retry_db =
        JournalDb::open(&host.sqlite_path()).context("failed to open host retry-state database")?;
    cloud
        .upload_batch_with_retry_state(
            &UploadGrantRequest {
                workspace_id: ids.workspace_id.clone(),
                device_id: ids.host_device_id.clone(),
                objects: upload_objects,
            },
            &payloads,
            &host_retry_db,
            &retry_policy,
            E2E_CLOUD_RETRY_ATTEMPTS,
        )
        .context("failed to upload encrypted objects through Cloudflare R2")?;

    api.commit_manifest(
        &ids.workspace_id,
        &ManifestCommitRequest {
            manifest_id: ids.manifest_id.clone(),
            parent_generation: 0,
            next_generation: 1,
            author_device_id: host_device_id.to_string(),
            referenced_object_ids,
        },
    )
    .context("failed to commit e2e manifest generation")?;

    let source_root = resolve_e2e_source_root()
        .context("failed to resolve source root for Linux guest")?
        .to_string();
    let guest = LinuxGuestEnvironment {
        api_base_url: args.api_base_url.clone(),
        auth_token,
        workspace_id: workspace_id.to_string(),
        scope_id: scope_id.to_string(),
        generation: manifest.generation,
        host_device_id: host_device_id.to_string(),
        guest_device_id: guest_device_id.to_string(),
        object_ids: manifest
            .objects
            .iter()
            .map(|object| object.object_id.to_string())
            .collect(),
        source_root,
    };

    let acceptance_result = (|| -> Result<()> {
        let guest_result = match args.guest_device {
            GuestDevice::LinuxContainer => {
                run_linux_container_guest(&host.workspace_root, &guest, linux_runner)
                    .context("Linux guest did not apply the Cloudflare-synced workspace")?
            }
            GuestDevice::LinuxVm => run_linux_vm_guest(&guest, linux_vm)
                .context("Linux VM did not apply the Cloudflare-synced workspace")?,
        };
        apply_linux_guest_manifest_on_host(
            &host,
            &store,
            &cloud,
            &ids,
            &workspace_id,
            &scope_id,
            &guest_device_id,
            &key,
            guest_result,
        )
        .context("macOS host did not apply the Linux guest Cloudflare-synced workspace")?;
        Ok(())
    })();

    match setup_api.delete_workspace(&ids.workspace_id) {
        Ok(cleanup) => {
            println!(
                "staging cleanup: deleted workspace {} encrypted objects {}",
                cleanup.workspace_id, cleanup.encrypted_objects_deleted
            );
        }
        Err(cleanup_error) => {
            if acceptance_result.is_ok() {
                return Err(cleanup_error)
                    .context("failed to delete e2e workspace from Cloudflare staging");
            }
            eprintln!("staging cleanup after failed acceptance also failed: {cleanup_error:?}");
        }
    }

    acceptance_result?;
    println!("cloud sync acceptance: passed");
    println!("macOS -> Cloudflare -> Linux");
    println!("Linux -> Cloudflare -> macOS");
    Ok(())
}

fn e2e_auth_token(configured_token: &str, ids: &GeneratedE2eIds) -> String {
    if configured_token == DEFAULT_AUTH_TOKEN {
        let suffix = ids
            .workspace_id
            .strip_prefix("wsp_")
            .unwrap_or(ids.workspace_id.as_str());
        format!("mock_user_e2e_{suffix}")
    } else {
        configured_token.to_owned()
    }
}

fn new_opaque_id(prefix: &str) -> Result<String> {
    let seed = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .context("system clock is before UNIX epoch")?
        .as_nanos();
    Ok(opaque_id(prefix, seed))
}

fn prepare_host_fixture(workspace_root: &Utf8PathBuf) -> Result<()> {
    fs::create_dir_all(workspace_root.join("src"))?;
    fs::create_dir_all(workspace_root.join("node_modules/react"))?;
    fs::create_dir_all(workspace_root.join("target/debug"))?;
    fs::write(workspace_root.join(".env"), EXPECTED_ENV_FILE)?;
    fs::write(
        workspace_root.join("src/private-token.txt"),
        EXPECTED_SECRET_FILE,
    )?;
    fs::write(
        workspace_root.join("node_modules/react/index.js"),
        "ignored",
    )?;
    fs::write(workspace_root.join("target/debug/app"), "ignored")?;
    Ok(())
}

fn encrypted_payloads(
    store: &LocalObjectStore,
    manifest: &LocalSyncManifest,
) -> Result<PreparedUploadBatch> {
    let mut objects = Vec::new();
    let mut payloads = BTreeMap::new();
    for object in &manifest.objects {
        let encrypted = store.get(&object.object_id)?;
        let bytes = encrypted.to_json_bytes()?;
        objects.push(UploadGrantObject {
            object_id: object.object_id.to_string(),
            object_type: encrypted.header.object_type,
            encrypted_bytes: bytes.len() as u64,
            ciphertext_sha256: encrypted.header.ciphertext_sha256,
            encrypted_object_sha256: hex_encode(&Sha256::digest(&bytes)),
        });
        payloads.insert(object.object_id.to_string(), bytes);
    }

    Ok((objects, payloads))
}

#[allow(clippy::too_many_arguments)]
fn apply_linux_guest_manifest_on_host(
    host: &SimulatedDevice,
    store: &LocalObjectStore,
    cloud: &CloudObjectSync,
    ids: &GeneratedE2eIds,
    workspace_id: &WorkspaceId,
    scope_id: &ScopeId,
    guest_device_id: &DeviceId,
    key: &PlaintextKey,
    guest_result: LinuxGuestSyncResult,
) -> Result<()> {
    let host_retry_db =
        JournalDb::open(&host.sqlite_path()).context("failed to open host retry-state database")?;
    let retry_policy = RetryPolicy::production_default();
    let payloads = cloud
        .download_batch_with_retry_state(
            &DownloadGrantRequest {
                workspace_id: ids.workspace_id.clone(),
                device_id: ids.host_device_id.clone(),
                object_ids: guest_result.object_ids.clone(),
            },
            &host_retry_db,
            &retry_policy,
            E2E_CLOUD_RETRY_ATTEMPTS,
        )
        .context("failed to download Linux guest encrypted objects through Cloudflare R2")?;

    for payload in payloads.values() {
        let encrypted = EncryptedObject::from_json_bytes(payload)?;
        store.put(&encrypted)?;
    }

    let object_ids = guest_result
        .object_ids
        .iter()
        .map(ObjectId::parse)
        .collect::<std::result::Result<Vec<_>, _>>()
        .context("invalid Linux guest object id")?;
    let manifest = LocalSyncManifest {
        workspace_id: workspace_id.clone(),
        scope_id: scope_id.clone(),
        key_generation: guest_result.generation,
        generation: guest_result.generation,
        author_device_id: guest_device_id.clone(),
        objects: object_ids
            .into_iter()
            .map(|object_id| LocalSyncObject { object_id })
            .collect(),
    };

    apply_workspace_once(host, store, key, &manifest)
        .context("failed to apply Linux guest manifest on macOS host")?;
    assert_host_received_linux_workspace(&host.workspace_root)
}

fn run_linux_guest_apply() -> Result<()> {
    let guest = LinuxGuestEnvironment::from_process_env()?;
    let workspace_root =
        env::var("CORDAL_WORKSPACE_DIR").unwrap_or_else(|_| "/home/cordal/workspace".to_owned());
    let state_root = env::var("CORDAL_STATE_DIR")
        .unwrap_or_else(|_| "/home/cordal/.local/state/cordal".to_owned());
    let config_root = env::var("CORDAL_CONFIG_DIR")
        .unwrap_or_else(|_| "/home/cordal/.config/cordal".to_owned());

    let workspace_id =
        WorkspaceId::parse(&guest.workspace_id).context("invalid guest workspace id")?;
    let scope_id = ScopeId::parse(&guest.scope_id).context("invalid guest scope id")?;
    let guest_device_id =
        DeviceId::parse(&guest.guest_device_id).context("invalid guest device id")?;
    let object_ids = guest
        .object_ids
        .iter()
        .map(ObjectId::parse)
        .collect::<std::result::Result<Vec<_>, _>>()
        .context("invalid guest object id")?;

    let api = ApiClient::new(&guest.api_base_url, guest.auth_token)
        .context("failed to create guest API client")?;
    let cloud = CloudObjectSync::new(api.clone(), R2ObjectStore::new());
    let guest_device = SimulatedDevice::new(
        guest_device_id,
        Utf8PathBuf::from(workspace_root),
        Utf8PathBuf::from(state_root),
        Utf8PathBuf::from(config_root),
    );
    let guest_retry_db = JournalDb::open(&guest_device.sqlite_path())
        .context("failed to open guest retry-state database")?;
    let retry_policy = RetryPolicy::production_default();
    let payloads = cloud
        .download_batch_with_retry_state(
            &DownloadGrantRequest {
                workspace_id: guest.workspace_id.clone(),
                device_id: guest.guest_device_id.clone(),
                object_ids: guest.object_ids.clone(),
            },
            &guest_retry_db,
            &retry_policy,
            E2E_CLOUD_RETRY_ATTEMPTS,
        )
        .context("failed to download encrypted objects through Cloudflare R2")?;

    let store = LocalObjectStore::new(guest_device.state_dir.join("object-cache"));
    for payload in payloads.values() {
        let encrypted = EncryptedObject::from_json_bytes(payload)?;
        store.put(&encrypted)?;
    }

    let manifest = LocalSyncManifest {
        workspace_id: workspace_id.clone(),
        scope_id: scope_id.clone(),
        key_generation: guest.generation,
        generation: guest.generation,
        author_device_id: DeviceId::parse(&guest.host_device_id)
            .context("invalid host device id")?,
        objects: object_ids
            .into_iter()
            .map(|object_id| LocalSyncObject { object_id })
            .collect(),
    };

    apply_workspace_once(
        &guest_device,
        &store,
        &PlaintextKey::from(E2E_KEY_BYTES),
        &manifest,
    )
    .context("failed to apply encrypted workspace on Linux guest")?;
    assert_linux_guest_workspace(&guest_device.workspace_root)?;
    println!("linux guest apply: passed");

    write_linux_guest_change(&guest_device.workspace_root)?;
    let guest_manifest = sync_workspace_once(
        &guest_device,
        &store,
        &PlaintextKey::from(E2E_KEY_BYTES),
        &workspace_id,
        &scope_id,
        guest.generation + 1,
    )
    .context("failed to package Linux guest workspace")?;
    let (upload_objects, payloads) =
        encrypted_payloads(&store, &guest_manifest).context("failed to read Linux payloads")?;
    let referenced_object_ids = guest_manifest
        .objects
        .iter()
        .map(|object| object.object_id.to_string())
        .collect::<Vec<_>>();
    cloud
        .upload_batch_with_retry_state(
            &UploadGrantRequest {
                workspace_id: guest.workspace_id.clone(),
                device_id: guest.guest_device_id.clone(),
                objects: upload_objects,
            },
            &payloads,
            &guest_retry_db,
            &retry_policy,
            E2E_CLOUD_RETRY_ATTEMPTS,
        )
        .context("failed to upload Linux guest encrypted objects through Cloudflare R2")?;
    api.commit_manifest(
        &guest.workspace_id,
        &ManifestCommitRequest {
            manifest_id: opaque_id(
                "man",
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .context("system clock is before UNIX epoch")?
                    .as_nanos()
                    ^ 0x60,
            ),
            parent_generation: guest.generation,
            next_generation: guest_manifest.generation,
            author_device_id: guest_device.device_id.to_string(),
            referenced_object_ids,
        },
    )
    .context("failed to commit Linux guest manifest generation")?;
    println!("linux guest upload: passed");
    println!(
        "{GUEST_MANIFEST_PREFIX}generation={} object_ids={}",
        guest_manifest.generation,
        guest_manifest
            .objects
            .iter()
            .map(|object| object.object_id.to_string())
            .collect::<Vec<_>>()
            .join(",")
    );
    Ok(())
}

fn write_linux_guest_change(workspace_root: &Utf8PathBuf) -> Result<()> {
    let path = workspace_root.join(EXPECTED_LINUX_FILE);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(path, EXPECTED_LINUX_FILE_CONTENT)?;
    Ok(())
}

fn assert_linux_guest_workspace(workspace_root: &Utf8PathBuf) -> Result<()> {
    ensure!(
        fs::read_to_string(workspace_root.join(".env"))? == EXPECTED_ENV_FILE,
        "Linux guest .env contents did not match host save"
    );
    ensure!(
        fs::read_to_string(workspace_root.join("src/private-token.txt"))? == EXPECTED_SECRET_FILE,
        "Linux guest source file contents did not match host save"
    );
    ensure!(
        !workspace_root.join("node_modules").exists(),
        "Linux guest hydrated ignored node_modules directory"
    );
    ensure!(
        !workspace_root.join("target").exists(),
        "Linux guest hydrated ignored target directory"
    );
    Ok(())
}

fn assert_host_received_linux_workspace(workspace_root: &Utf8PathBuf) -> Result<()> {
    ensure!(
        fs::read_to_string(workspace_root.join(EXPECTED_LINUX_FILE))?
            == EXPECTED_LINUX_FILE_CONTENT,
        "macOS host did not receive Linux guest source file contents"
    );
    Ok(())
}

fn run_linux_container_guest(
    host_workspace: &Utf8PathBuf,
    guest: &LinuxGuestEnvironment,
    linux_runner: &LinuxRunnerConfig,
) -> Result<LinuxGuestSyncResult> {
    let env_dir = tempdir().context("failed to create Linux guest env-file directory")?;
    let env_file_path = Utf8PathBuf::from_path_buf(env_dir.path().join("linux-guest.env"))
        .map_err(|_| anyhow::anyhow!("Linux guest env-file path is not valid UTF-8"))?;
    let plan = linux_container_runtime_plan_for_guest(
        host_workspace.as_str(),
        guest,
        linux_runner,
        &env_file_path,
    )?;
    if let Some(contents) = &plan.env_file_contents {
        fs::write(env_file_path.as_std_path(), contents)
            .with_context(|| format!("failed to write Linux guest env file {env_file_path}"))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(
                env_file_path.as_std_path(),
                fs::Permissions::from_mode(0o600),
            )
            .with_context(|| format!("failed to restrict Linux guest env file {env_file_path}"))?;
        }
    }
    let output = Command::new("docker")
        .args(&plan.docker_args)
        .output()
        .context("failed to execute docker run for Linux guest")?;

    if !output.status.success() {
        bail!(
            "Linux guest container failed\nstdout:\n{}\nstderr:\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    }

    let stdout = String::from_utf8_lossy(&output.stdout).to_string();
    print!("{stdout}");
    parse_linux_guest_result(&stdout)
}

fn run_linux_vm_guest(
    guest: &LinuxGuestEnvironment,
    config: &LinuxVmConfig,
) -> Result<LinuxGuestSyncResult> {
    let plan = linux_vm_runtime_plan_for_guest(guest, config)?;

    let setup_output = execute_ssh_command(&plan.setup_ssh_args, Some(&plan.env_file_contents))
        .context("failed to write Linux VM e2e environment")?;
    if !setup_output.status.success() {
        bail!(
            "Linux VM environment setup failed\nstdout:\n{}\nstderr:\n{}",
            String::from_utf8_lossy(&setup_output.stdout),
            String::from_utf8_lossy(&setup_output.stderr)
        );
    }

    let output = execute_ssh_command(&plan.run_ssh_args, None)
        .context("failed to execute Linux VM guest apply")?;
    if !output.status.success() {
        bail!(
            "Linux VM guest failed\nstdout:\n{}\nstderr:\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    }

    let stdout = String::from_utf8_lossy(&output.stdout).to_string();
    print!("{stdout}");
    parse_linux_guest_result(&stdout)
}

fn execute_ssh_command(args: &[String], stdin: Option<&str>) -> Result<std::process::Output> {
    let mut command = Command::new("ssh");
    command.args(args);
    command.stdout(Stdio::piped()).stderr(Stdio::piped());
    if stdin.is_some() {
        command.stdin(Stdio::piped());
    }
    let mut child = command.spawn().context("failed to spawn ssh")?;
    if let Some(contents) = stdin {
        let child_stdin = child
            .stdin
            .as_mut()
            .ok_or_else(|| anyhow::anyhow!("failed to open ssh stdin"))?;
        child_stdin
            .write_all(contents.as_bytes())
            .context("failed to write ssh stdin")?;
    }
    child.wait_with_output().context("failed to wait for ssh")
}

#[derive(Debug, Clone, Eq, PartialEq)]
struct LinuxGuestSyncResult {
    generation: u64,
    object_ids: Vec<String>,
}

fn parse_linux_guest_result(stdout: &str) -> Result<LinuxGuestSyncResult> {
    let line = stdout
        .lines()
        .find(|line| line.contains("generation=") && line.contains("object_ids="))
        .ok_or_else(|| anyhow::anyhow!("Linux guest did not report uploaded manifest"))?;
    let mut generation = None;
    let mut object_ids = None;
    for part in line.split_whitespace() {
        if let Some(value) = part.strip_prefix("generation=") {
            generation = Some(
                value
                    .parse::<u64>()
                    .context("Linux guest generation must be an integer")?,
            );
        } else if let Some(value) = part.strip_prefix("object_ids=") {
            object_ids = Some(
                value
                    .split(',')
                    .filter(|object_id| !object_id.trim().is_empty())
                    .map(ToOwned::to_owned)
                    .collect::<Vec<_>>(),
            );
        }
    }

    let generation =
        generation.ok_or_else(|| anyhow::anyhow!("Linux guest result missing generation"))?;
    let object_ids =
        object_ids.ok_or_else(|| anyhow::anyhow!("Linux guest result missing object ids"))?;
    ensure!(
        !object_ids.is_empty(),
        "Linux guest result must contain at least one object id"
    );

    Ok(LinuxGuestSyncResult {
        generation,
        object_ids,
    })
}

fn fixture_key_material(label: &str) -> String {
    format!("{label}-00000000000000000000000000000000")
}

#[derive(Debug, Clone, Eq, PartialEq)]
struct LinuxContainerRuntimePlan {
    docker_args: Vec<String>,
    env_file_contents: Option<String>,
}

#[derive(Debug, Clone, Eq, PartialEq)]
struct LinuxVmRuntimePlan {
    setup_ssh_args: Vec<String>,
    run_ssh_args: Vec<String>,
    env_file_contents: String,
}

fn linux_container_runtime_plan(_host_workspace: &str) -> LinuxContainerRuntimePlan {
    LinuxContainerRuntimePlan {
        docker_args: vec![
            "run".to_owned(),
            "--rm".to_owned(),
            "--network".to_owned(),
            "bridge".to_owned(),
            "-e".to_owned(),
            "CORDAL_DEVICE_TYPE=temporary_agent_vm".to_owned(),
            "-e".to_owned(),
            "CORDAL_WORKSPACE_DIR=/home/cordal/workspace".to_owned(),
            "--tmpfs".to_owned(),
            "/home/cordal/workspace".to_owned(),
            "--tmpfs".to_owned(),
            "/home/cordal/.local/state/cordal".to_owned(),
            DEFAULT_LINUX_RUNNER_IMAGE.to_owned(),
            "/usr/local/bin/linux-device-entrypoint".to_owned(),
        ],
        env_file_contents: None,
    }
}

fn linux_vm_runtime_plan_for_guest(
    guest: &LinuxGuestEnvironment,
    config: &LinuxVmConfig,
) -> Result<LinuxVmRuntimePlan> {
    let ssh_target = config
        .ssh_target
        .as_deref()
        .filter(|target| !target.trim().is_empty())
        .ok_or_else(|| anyhow::anyhow!("--linux-vm-ssh is required for linux-vm"))?;
    ensure_safe_ssh_target(ssh_target)?;
    if let Some(ssh_config) = config.ssh_config.as_deref() {
        ensure_safe_remote_path(ssh_config, "--linux-vm-ssh-config")?;
    }
    ensure_safe_remote_path(&config.cordal_path, "--linux-vm-cordal")?;
    ensure_safe_remote_path(&config.workspace_dir, "--linux-vm-workspace-dir")?;
    ensure_safe_remote_path(&config.state_dir, "--linux-vm-state-dir")?;
    ensure_safe_remote_path(&config.config_dir, "--linux-vm-config-dir")?;

    let remote_env_path = format!(
        "/tmp/cordal-e2e-{}-{}.env",
        std::process::id(),
        guest.workspace_id
    );
    let setup_script = format!(
        "set -eu; umask 077; mkdir -p {} {} {}; cat > {}",
        sh_single_quote(&config.workspace_dir),
        sh_single_quote(&config.state_dir),
        sh_single_quote(&config.config_dir),
        sh_single_quote(&remote_env_path),
    );
    let cleanup_script = format!("rm -f {}", sh_single_quote(&remote_env_path));
    let run_script = format!(
        "set -eu; trap {} EXIT; set -a; . {}; set +a; {} e2e linux-guest-apply",
        sh_single_quote(&cleanup_script),
        sh_single_quote(&remote_env_path),
        sh_single_quote(&config.cordal_path),
    );
    let mut setup_ssh_args = linux_vm_ssh_base_args(config)?;
    setup_ssh_args.push(setup_script);
    let mut run_ssh_args = linux_vm_ssh_base_args(config)?;
    run_ssh_args.push(run_script);
    Ok(LinuxVmRuntimePlan {
        setup_ssh_args,
        run_ssh_args,
        env_file_contents: linux_guest_shell_env_file_contents(
            guest,
            &config.workspace_dir,
            &config.state_dir,
            &config.config_dir,
        )?,
    })
}

fn linux_vm_ssh_base_args(config: &LinuxVmConfig) -> Result<Vec<String>> {
    let target = config
        .ssh_target
        .as_deref()
        .filter(|target| !target.trim().is_empty())
        .ok_or_else(|| anyhow::anyhow!("--linux-vm-ssh is required for linux-vm"))?;
    ensure_safe_ssh_target(target)?;
    let mut args = Vec::new();
    if let Some(ssh_config) = config.ssh_config.as_deref() {
        ensure_safe_remote_path(ssh_config, "--linux-vm-ssh-config")?;
        args.push("-F".to_owned());
        args.push(ssh_config.to_owned());
    }
    args.push(target.to_owned());
    Ok(args)
}

#[derive(Debug, Clone, Eq, PartialEq)]
struct LinuxGuestEnvironment {
    api_base_url: String,
    auth_token: String,
    workspace_id: String,
    scope_id: String,
    generation: u64,
    host_device_id: String,
    guest_device_id: String,
    object_ids: Vec<String>,
    source_root: String,
}

impl LinuxGuestEnvironment {
    fn from_process_env() -> Result<Self> {
        let object_ids = required_env("CORDAL_E2E_OBJECT_IDS")?
            .split(',')
            .filter(|value| !value.trim().is_empty())
            .map(ToOwned::to_owned)
            .collect::<Vec<_>>();
        ensure!(
            !object_ids.is_empty(),
            "CORDAL_E2E_OBJECT_IDS must contain at least one object id"
        );

        Ok(Self {
            api_base_url: required_env("CORDAL_E2E_API_BASE_URL")?,
            auth_token: required_env("CORDAL_E2E_AUTH_TOKEN")?,
            workspace_id: required_env("CORDAL_E2E_WORKSPACE_ID")?,
            scope_id: required_env("CORDAL_E2E_SCOPE_ID")?,
            generation: required_env("CORDAL_E2E_GENERATION")?
                .parse()
                .context("CORDAL_E2E_GENERATION must be an integer")?,
            host_device_id: required_env("CORDAL_E2E_HOST_DEVICE_ID")?,
            guest_device_id: required_env("CORDAL_E2E_GUEST_DEVICE_ID")?,
            object_ids,
            source_root: String::new(),
        })
    }

    fn object_ids_csv(&self) -> String {
        self.object_ids.join(",")
    }
}

fn required_env(name: &str) -> Result<String> {
    env::var(name).with_context(|| format!("{name} is required"))
}

fn resolve_e2e_source_root() -> Result<Utf8PathBuf> {
    let mut candidates = Vec::new();
    if let Ok(configured) = env::var("CORDAL_E2E_SOURCE_ROOT") {
        candidates.push(Utf8PathBuf::from(configured));
    }
    if let Ok(current_dir) = env::current_dir() {
        candidates.push(
            Utf8PathBuf::from_path_buf(current_dir)
                .map_err(|_| anyhow::anyhow!("current directory is not valid UTF-8"))?,
        );
    }
    candidates.push(Utf8PathBuf::from(env!("CARGO_MANIFEST_DIR")));

    for candidate in candidates {
        if let Some(root) = find_cargo_workspace_root(&candidate)? {
            return Ok(root);
        }
    }

    bail!("could not find Cargo workspace root for Linux guest source mount")
}

fn find_cargo_workspace_root(start: &Utf8PathBuf) -> Result<Option<Utf8PathBuf>> {
    let mut cursor = Some(start.clone());
    while let Some(dir) = cursor {
        let manifest = dir.join("Cargo.toml");
        if manifest.exists() {
            let contents = fs::read_to_string(&manifest)
                .with_context(|| format!("failed to read {manifest}"))?;
            if contents.lines().any(|line| line.trim() == "[workspace]") {
                return Ok(Some(dir));
            }
        }
        cursor = dir.parent().map(|parent| parent.to_path_buf());
    }

    Ok(None)
}

fn linux_container_runtime_plan_for_guest(
    _host_workspace: &str,
    guest: &LinuxGuestEnvironment,
    runner: &LinuxRunnerConfig,
    env_file_path: &Utf8PathBuf,
) -> Result<LinuxContainerRuntimePlan> {
    let include_cargo_target = runner.mode == LinuxRunnerMode::SourceBuild;
    let mut docker_args = vec![
        "run".to_owned(),
        "--rm".to_owned(),
        "--network".to_owned(),
        "bridge".to_owned(),
        "--env-file".to_owned(),
        env_file_path.to_string(),
        "--tmpfs".to_owned(),
        "/home/cordal/workspace".to_owned(),
        "--tmpfs".to_owned(),
        "/home/cordal/.local/state/cordal".to_owned(),
        "--tmpfs".to_owned(),
        "/home/cordal/.config/cordal".to_owned(),
    ];

    match runner.mode {
        LinuxRunnerMode::Prebuilt => {
            docker_args.extend([
                runner.runner_image.clone(),
                "/usr/local/bin/cordal".to_owned(),
                "e2e".to_owned(),
                "linux-guest-apply".to_owned(),
            ]);
        }
        LinuxRunnerMode::SourceBuild => {
            ensure!(
                !guest.source_root.trim().is_empty(),
                "source-build Linux runner mode requires a source root"
            );
            docker_args.extend([
                "-v".to_owned(),
                format!("{}:/workspace/cordal-src:ro", guest.source_root),
                "-w".to_owned(),
                "/workspace/cordal-src".to_owned(),
                runner.source_build_image.clone(),
                "cargo".to_owned(),
                "run".to_owned(),
                "-p".to_owned(),
                "cordal-cli".to_owned(),
                "--".to_owned(),
                "e2e".to_owned(),
                "linux-guest-apply".to_owned(),
            ]);
        }
    }

    Ok(LinuxContainerRuntimePlan {
        docker_args,
        env_file_contents: Some(linux_guest_env_file_contents(guest, include_cargo_target)?),
    })
}

fn linux_guest_env_file_contents(
    guest: &LinuxGuestEnvironment,
    include_cargo_target: bool,
) -> Result<String> {
    let mut contents = String::new();
    for (name, value) in linux_guest_env_vars(
        guest,
        include_cargo_target,
        "/home/cordal/workspace",
        "/home/cordal/.local/state/cordal",
        "/home/cordal/.config/cordal",
    )? {
        push_docker_env_line(&mut contents, name, &value)?;
    }
    Ok(contents)
}

fn linux_guest_shell_env_file_contents(
    guest: &LinuxGuestEnvironment,
    workspace_dir: &str,
    state_dir: &str,
    config_dir: &str,
) -> Result<String> {
    let mut contents = String::new();
    for (name, value) in linux_guest_env_vars(guest, false, workspace_dir, state_dir, config_dir)? {
        push_shell_env_line(&mut contents, name, &value)?;
    }
    Ok(contents)
}

fn linux_guest_env_vars(
    guest: &LinuxGuestEnvironment,
    include_cargo_target: bool,
    workspace_dir: &str,
    state_dir: &str,
    config_dir: &str,
) -> Result<Vec<(&'static str, String)>> {
    let mut vars = vec![
        ("CORDAL_DEVICE_TYPE", "temporary_agent_vm".to_owned()),
        ("CORDAL_WORKSPACE_DIR", workspace_dir.to_owned()),
        ("CORDAL_STATE_DIR", state_dir.to_owned()),
        ("CORDAL_CONFIG_DIR", config_dir.to_owned()),
        ("CORDAL_E2E_API_BASE_URL", guest.api_base_url.clone()),
        ("CORDAL_E2E_AUTH_TOKEN", guest.auth_token.clone()),
        ("CORDAL_E2E_WORKSPACE_ID", guest.workspace_id.clone()),
        ("CORDAL_E2E_SCOPE_ID", guest.scope_id.clone()),
        ("CORDAL_E2E_GENERATION", guest.generation.to_string()),
        ("CORDAL_E2E_HOST_DEVICE_ID", guest.host_device_id.clone()),
        ("CORDAL_E2E_GUEST_DEVICE_ID", guest.guest_device_id.clone()),
        ("CORDAL_E2E_OBJECT_IDS", guest.object_ids_csv()),
    ];
    if include_cargo_target {
        vars.push(("CARGO_TARGET_DIR", "/tmp/cordal-target".to_owned()));
    }
    Ok(vars)
}

fn push_docker_env_line(contents: &mut String, name: &str, value: &str) -> Result<()> {
    ensure!(
        !value.chars().any(|ch| matches!(ch, '\n' | '\r' | '\0')),
        "{name} contains a character that cannot be written safely to a Docker env file"
    );
    contents.push_str(name);
    contents.push('=');
    contents.push_str(value);
    contents.push('\n');
    Ok(())
}

fn push_shell_env_line(contents: &mut String, name: &str, value: &str) -> Result<()> {
    ensure!(
        !value.chars().any(|ch| matches!(ch, '\n' | '\r' | '\0')),
        "{name} contains a character that cannot be written safely to a shell env file"
    );
    contents.push_str("export ");
    contents.push_str(name);
    contents.push('=');
    contents.push_str(&sh_single_quote(value));
    contents.push('\n');
    Ok(())
}

fn ensure_safe_ssh_target(target: &str) -> Result<()> {
    ensure!(!target.trim().is_empty(), "--linux-vm-ssh cannot be empty");
    ensure!(
        !target.starts_with('-'),
        "--linux-vm-ssh must be an SSH host or config alias, not an ssh option"
    );
    ensure!(
        !target.chars().any(|ch| matches!(ch, '\n' | '\r' | '\0')),
        "--linux-vm-ssh contains unsupported characters"
    );
    Ok(())
}

fn ensure_safe_remote_path(path: &str, name: &str) -> Result<()> {
    ensure!(!path.trim().is_empty(), "{name} cannot be empty");
    ensure!(
        !path.chars().any(|ch| matches!(ch, '\n' | '\r' | '\0')),
        "{name} contains unsupported characters"
    );
    Ok(())
}

fn sh_single_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "'\\''"))
}

#[derive(Debug, Clone, Eq, PartialEq)]
struct GeneratedWorkspaceIdentity {
    workspace_id: String,
    device_id: String,
    scope_id: String,
}

impl GeneratedWorkspaceIdentity {
    fn new() -> Result<Self> {
        let seed = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .context("system clock is before UNIX epoch")?
            .as_nanos();
        Ok(Self {
            workspace_id: opaque_id("wsp", seed ^ 0x1110),
            device_id: opaque_id("dev", seed ^ 0x2220),
            scope_id: opaque_id("scp", seed ^ 0x3330),
        })
    }
}

#[derive(Debug, Clone, Eq, PartialEq)]
struct GeneratedE2eIds {
    workspace_id: String,
    host_device_id: String,
    guest_device_id: String,
    scope_id: String,
    manifest_id: String,
}

impl GeneratedE2eIds {
    fn new() -> Result<Self> {
        let seed = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .context("system clock is before UNIX epoch")?
            .as_nanos();
        Ok(Self {
            workspace_id: opaque_id("wsp", seed ^ 0x10),
            host_device_id: opaque_id("dev", seed ^ 0x20),
            guest_device_id: opaque_id("dev", seed ^ 0x30),
            scope_id: opaque_id("scp", seed ^ 0x40),
            manifest_id: opaque_id("man", seed ^ 0x50),
        })
    }
}

fn opaque_id(prefix: &str, mut value: u128) -> String {
    let mut encoded = [b'0'; 26];
    for index in (0..encoded.len()).rev() {
        encoded[index] = CROCKFORD_ALPHABET[(value & 31) as usize];
        value >>= 5;
    }

    format!("{prefix}_{}", String::from_utf8_lossy(&encoded))
}

impl GuestDevice {
    fn label(self) -> &'static str {
        match self {
            Self::LinuxContainer => "linux-container",
            Self::LinuxVm => "linux-vm",
        }
    }

    fn workspace_root(self) -> &'static str {
        match self {
            Self::LinuxContainer | Self::LinuxVm => "/home/cordal/workspace",
        }
    }

    fn state_root(self) -> &'static str {
        match self {
            Self::LinuxContainer | Self::LinuxVm => "/home/cordal/.local/state/cordal",
        }
    }
}

impl LinuxRunnerMode {
    fn label(self) -> &'static str {
        match self {
            Self::Prebuilt => "prebuilt",
            Self::SourceBuild => "source-build",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn approval_handoff_accepts_windows_canonical_approve_join_path() {
        let query = approval_query_from_url(
            "cordalsmoke://approve-join/?workspace=C%3A%5CUsers%5CDev%5CProject&recipient_device_id=dev_01K8Z7VP8Y8H3Y0DXR4Y7K4F6P&key_generation=1",
        )
        .expect("windows canonical approve-join URL parses");

        assert!(query.starts_with("workspace="));
        assert!(query.contains("recipient_device_id=dev_01K8Z7VP8Y8H3Y0DXR4Y7K4F6P"));
    }

    #[test]
    fn linux_container_runtime_plan_never_mounts_host_workspace() {
        let host_workspace = "/var/folders/cordal/host-secret-project";
        let plan = linux_container_runtime_plan(host_workspace);
        let docker_args = plan.docker_args.join(" ");

        assert!(!docker_args.contains(host_workspace));
        assert!(docker_args.contains("CORDAL_DEVICE_TYPE=temporary_agent_vm"));
        assert!(docker_args.contains("CORDAL_WORKSPACE_DIR=/home/cordal/workspace"));
        assert!(docker_args.contains("--tmpfs /home/cordal/workspace"));
        assert!(docker_args.contains("--tmpfs /home/cordal/.local/state/cordal"));
    }

    #[test]
    fn linux_container_runtime_plan_injects_cloud_inputs_without_workspace_mount() {
        let guest = LinuxGuestEnvironment {
            api_base_url: "https://cordal-api-staging.example.test".to_owned(),
            auth_token: "mock_user_e2e".to_owned(),
            workspace_id: "wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N".to_owned(),
            scope_id: "scp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N".to_owned(),
            generation: 1,
            host_device_id: "dev_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N".to_owned(),
            guest_device_id: "dev_01K8Z7VP8Y8H3Y0DXR4Y7K4F6P".to_owned(),
            object_ids: vec![
                "obj_00000000000000000000000001".to_owned(),
                "obj_00000000000000000000000002".to_owned(),
            ],
            source_root: "/Users/example/project".to_owned(),
        };
        let runner = LinuxRunnerConfig {
            mode: LinuxRunnerMode::SourceBuild,
            runner_image: DEFAULT_LINUX_RUNNER_IMAGE.to_owned(),
            source_build_image: DEFAULT_LINUX_SOURCE_BUILD_IMAGE.to_owned(),
        };

        let plan = linux_container_runtime_plan_for_guest(
            "/var/folders/cordal/host-secret-project",
            &guest,
            &runner,
            &Utf8PathBuf::from("/tmp/cordal-linux-guest.env"),
        )
        .expect("source-build runtime plan");
        let docker_args = plan.docker_args.join(" ");
        let env_file = plan.env_file_contents.expect("env file contents");

        assert!(!docker_args.contains("/var/folders/cordal/host-secret-project"));
        assert!(!docker_args.contains("mock_user_e2e"));
        assert!(docker_args.contains("--env-file /tmp/cordal-linux-guest.env"));
        assert!(
            env_file.contains("CORDAL_E2E_API_BASE_URL=https://cordal-api-staging.example.test")
        );
        assert!(env_file.contains("CORDAL_E2E_AUTH_TOKEN=mock_user_e2e"));
        assert!(env_file.contains("CORDAL_E2E_WORKSPACE_ID=wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N"));
        assert!(env_file.contains("CORDAL_E2E_HOST_DEVICE_ID=dev_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N"));
        assert!(env_file.contains(
            "CORDAL_E2E_OBJECT_IDS=obj_00000000000000000000000001,obj_00000000000000000000000002"
        ));
        assert!(docker_args.contains("-v /Users/example/project:/workspace/cordal-src:ro"));
        assert!(docker_args.contains("--tmpfs /home/cordal/workspace"));
        assert!(docker_args.contains("--tmpfs /home/cordal/.local/state/cordal"));
        assert!(env_file.contains("CARGO_TARGET_DIR=/tmp/cordal-target"));
        assert!(docker_args.contains("cargo run -p cordal-cli -- e2e linux-guest-apply"));
        assert!(!docker_args.contains("bash -c"));
        assert!(!docker_args.contains("bash -lc"));
    }

    #[test]
    fn linux_container_default_guest_runner_uses_prebuilt_image_without_auth_argv_or_source_mount()
    {
        let guest = LinuxGuestEnvironment {
            api_base_url: "https://cordal-api-staging.example.test".to_owned(),
            auth_token: "mock_user_e2e_secret".to_owned(),
            workspace_id: "wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N".to_owned(),
            scope_id: "scp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N".to_owned(),
            generation: 1,
            host_device_id: "dev_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N".to_owned(),
            guest_device_id: "dev_01K8Z7VP8Y8H3Y0DXR4Y7K4F6P".to_owned(),
            object_ids: vec!["obj_00000000000000000000000001".to_owned()],
            source_root: "/Users/example/project".to_owned(),
        };
        let runner = LinuxRunnerConfig {
            mode: LinuxRunnerMode::Prebuilt,
            runner_image: DEFAULT_LINUX_RUNNER_IMAGE.to_owned(),
            source_build_image: DEFAULT_LINUX_SOURCE_BUILD_IMAGE.to_owned(),
        };

        let plan = linux_container_runtime_plan_for_guest(
            "/var/folders/cordal/host-secret-project",
            &guest,
            &runner,
            &Utf8PathBuf::from("/tmp/cordal-linux-guest.env"),
        )
        .expect("prebuilt runtime plan");
        let docker_args = plan.docker_args.join(" ");
        let env_file = plan.env_file_contents.expect("env file contents");

        assert!(!docker_args.contains("/var/folders/cordal/host-secret-project"));
        assert!(!docker_args.contains("mock_user_e2e_secret"));
        assert!(docker_args.contains("--env-file"));
        assert!(docker_args.contains("/tmp/cordal-linux-guest.env"));
        assert!(env_file.contains("CORDAL_E2E_AUTH_TOKEN=mock_user_e2e_secret"));
        assert!(env_file.contains("CORDAL_E2E_WORKSPACE_ID=wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N"));
        assert!(docker_args.contains("ghcr.io/cordal/e2e-linux:latest"));
        assert!(docker_args.contains("/usr/local/bin/cordal e2e linux-guest-apply"));
        assert!(!docker_args.contains(":/workspace/cordal-src:ro"));
        assert!(!docker_args.contains("cargo run"));
        assert!(!docker_args.contains("CARGO_TARGET_DIR"));
        assert!(docker_args.contains("--tmpfs /home/cordal/workspace"));
        assert!(docker_args.contains("--tmpfs /home/cordal/.local/state/cordal"));
        assert!(docker_args.contains("--tmpfs /home/cordal/.config/cordal"));
    }

    #[test]
    fn linux_vm_runtime_plan_uses_ssh_without_auth_argv_or_host_mount() {
        let guest = LinuxGuestEnvironment {
            api_base_url: "https://cordal-api-staging.example.test".to_owned(),
            auth_token: "mock_user_e2e_secret".to_owned(),
            workspace_id: "wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N".to_owned(),
            scope_id: "scp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N".to_owned(),
            generation: 1,
            host_device_id: "dev_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N".to_owned(),
            guest_device_id: "dev_01K8Z7VP8Y8H3Y0DXR4Y7K4F6P".to_owned(),
            object_ids: vec!["obj_00000000000000000000000001".to_owned()],
            source_root: "/Users/example/project".to_owned(),
        };
        let config = LinuxVmConfig {
            ssh_target: Some("cordal-linux-vm".to_owned()),
            ssh_config: Some("/tmp/cordal-lima-ssh.config".to_owned()),
            cordal_path: "/usr/local/bin/cordal".to_owned(),
            workspace_dir: "/home/cordal/workspace".to_owned(),
            state_dir: "/home/cordal/.local/state/cordal".to_owned(),
            config_dir: "/home/cordal/.config/cordal".to_owned(),
        };

        let plan = linux_vm_runtime_plan_for_guest(&guest, &config).expect("vm runtime plan");
        let setup_args = plan.setup_ssh_args.join(" ");
        let run_args = plan.run_ssh_args.join(" ");

        assert!(setup_args.contains("-F /tmp/cordal-lima-ssh.config cordal-linux-vm"));
        assert!(run_args.contains("-F /tmp/cordal-lima-ssh.config cordal-linux-vm"));
        assert!(run_args.contains("/usr/local/bin/cordal"));
        assert!(run_args.contains("trap "));
        assert!(run_args.contains("rm -f"));
        assert!(!run_args.contains("trap 'rm -f '/tmp"));
        assert!(!setup_args.contains("mock_user_e2e_secret"));
        assert!(!run_args.contains("mock_user_e2e_secret"));
        assert!(!setup_args.contains("/Users/example/project"));
        assert!(!run_args.contains("/Users/example/project"));
        assert!(
            plan.env_file_contents
                .contains("export CORDAL_E2E_AUTH_TOKEN='mock_user_e2e_secret'")
        );
        assert!(
            plan.env_file_contents
                .contains("export CORDAL_WORKSPACE_DIR='/home/cordal/workspace'")
        );
        assert!(!plan.env_file_contents.contains("CARGO_TARGET_DIR"));
    }

    #[test]
    fn linux_vm_runtime_plan_requires_explicit_ssh_target() {
        let guest = LinuxGuestEnvironment {
            api_base_url: "https://cordal-api-staging.example.test".to_owned(),
            auth_token: "mock_user_e2e_secret".to_owned(),
            workspace_id: "wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N".to_owned(),
            scope_id: "scp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N".to_owned(),
            generation: 1,
            host_device_id: "dev_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N".to_owned(),
            guest_device_id: "dev_01K8Z7VP8Y8H3Y0DXR4Y7K4F6P".to_owned(),
            object_ids: vec!["obj_00000000000000000000000001".to_owned()],
            source_root: "/Users/example/project".to_owned(),
        };
        let config = LinuxVmConfig {
            ssh_target: None,
            ssh_config: None,
            cordal_path: "/usr/local/bin/cordal".to_owned(),
            workspace_dir: "/home/cordal/workspace".to_owned(),
            state_dir: "/home/cordal/.local/state/cordal".to_owned(),
            config_dir: "/home/cordal/.config/cordal".to_owned(),
        };

        let error = linux_vm_runtime_plan_for_guest(&guest, &config)
            .expect_err("missing ssh target should fail");
        assert!(error.to_string().contains("--linux-vm-ssh is required"));
    }

    #[test]
    fn e2e_source_root_resolves_from_package_directory_to_workspace_root() {
        let package_dir = Utf8PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let workspace_root = find_cargo_workspace_root(&package_dir)
            .expect("workspace root lookup succeeds")
            .expect("workspace root exists");

        assert!(workspace_root.join("Cargo.toml").exists());
        assert!(
            workspace_root
                .join("crates/cordal-cli/Cargo.toml")
                .exists()
        );
        assert_ne!(workspace_root, package_dir);
    }

    #[test]
    fn parses_linux_guest_manifest_result_from_stdout() {
        let result = parse_linux_guest_result(
            "linux guest apply: passed\nCORDAL_E2E_GUEST_MANIFEST generation=2 object_ids=obj_00000000000000000000000001,obj_00000000000000000000000002\n",
        )
        .expect("guest result");

        assert_eq!(
            result,
            LinuxGuestSyncResult {
                generation: 2,
                object_ids: vec![
                    "obj_00000000000000000000000001".to_owned(),
                    "obj_00000000000000000000000002".to_owned(),
                ],
            }
        );
    }

    #[test]
    fn parses_linux_guest_manifest_result_with_leading_padding() {
        let result = parse_linux_guest_result(
            "linux guest upload: passed\n\u{1b}[0m  CORDAL_E2E_GUEST_MANIFEST generation=2 object_ids=obj_00000000000000000000000001\n",
        )
        .expect("guest result");

        assert_eq!(
            result,
            LinuxGuestSyncResult {
                generation: 2,
                object_ids: vec!["obj_00000000000000000000000001".to_owned()],
            }
        );
    }

    #[test]
    fn generated_e2e_ids_are_unique_and_parse_as_opaque_ids() {
        let first = GeneratedE2eIds::new().expect("first id set");
        let second = GeneratedE2eIds::new().expect("second id set");

        assert_ne!(first.workspace_id, second.workspace_id);
        WorkspaceId::parse(&first.workspace_id).expect("workspace id");
        DeviceId::parse(&first.host_device_id).expect("host device id");
        DeviceId::parse(&first.guest_device_id).expect("guest device id");
        ScopeId::parse(&first.scope_id).expect("scope id");
        cordal_core::ids::ManifestId::parse(&first.manifest_id).expect("manifest id");
    }

    #[test]
    fn default_e2e_auth_token_is_unique_per_generated_workspace() {
        let ids = GeneratedE2eIds {
            workspace_id: "wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N".to_owned(),
            host_device_id: "dev_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N".to_owned(),
            guest_device_id: "dev_01K8Z7VP8Y8H3Y0DXR4Y7K4F6P".to_owned(),
            scope_id: "scp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N".to_owned(),
            manifest_id: "man_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N".to_owned(),
        };

        assert_eq!(
            e2e_auth_token(DEFAULT_AUTH_TOKEN, &ids),
            "mock_user_e2e_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N"
        );
        assert_eq!(e2e_auth_token("mock_user_custom", &ids), "mock_user_custom");
    }

    #[test]
    fn content_key_ids_use_only_opaque_workspace_scope_and_generation() {
        let workspace_id = WorkspaceId::parse("wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N").unwrap();
        let scope_id = ScopeId::parse("scp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N").unwrap();

        let key_id = content_key_id(&workspace_id, &scope_id, 7);

        assert_eq!(
            key_id,
            "content-key:wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N:scp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N:generation:7"
        );
        assert!(!key_id.contains(".env"));
        assert!(!key_id.contains("DATABASE_URL"));
        assert!(!key_id.contains("secret-project"));
    }

    #[test]
    fn load_content_key_from_secure_store_requires_exactly_32_bytes() {
        use cordal_os::secure_store::{
            FallbackAccess, FallbackFileStore, FileFallbackKey, SecureStore,
        };

        let dir = tempdir().expect("temp dir");
        let store = FallbackFileStore::open(
            dir.path().join("fallback.cordal-keys"),
            FallbackAccess::UserConfirmed,
            FileFallbackKey::from([9_u8; 32]),
        )
        .expect("fallback opens");
        let workspace_id = WorkspaceId::parse("wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N").unwrap();
        let scope_id = ScopeId::parse("scp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N").unwrap();
        let key_id = content_key_id(&workspace_id, &scope_id, 2);
        store.put(&key_id, &[3_u8; 32]).expect("content key stored");

        let loaded =
            load_content_key_from_secure_store(&store, &workspace_id, &scope_id, 2).unwrap();

        assert_eq!(loaded.expose_for_test(), &[3_u8; 32]);

        store
            .put(&key_id, &[4_u8; 31])
            .expect("invalid key bytes stored");
        let error = match load_content_key_from_secure_store(&store, &workspace_id, &scope_id, 2) {
            Ok(_) => panic!("invalid key length should fail"),
            Err(error) => error,
        };
        assert!(error.to_string().contains("expected 32 bytes"));
    }

    #[test]
    fn fallback_secure_store_key_hex_requires_exactly_32_bytes() {
        let parsed =
            parse_32_byte_hex("0909090909090909090909090909090909090909090909090909090909090909")
                .expect("hex key parses");

        assert_eq!(parsed, [9_u8; 32]);
        assert!(parse_32_byte_hex("09").is_err());
        assert!(parse_32_byte_hex("not-hex").is_err());
    }

    #[test]
    fn windows_service_bin_path_uses_service_runner_and_env_file_without_auth_argv() {
        let bin_path = windows_service_bin_path(
            Path::new(r"C:\Program Files\Cordal\bin\cordal.exe"),
            "cordal-daemon-smoke",
            Path::new(r"C:\ProgramData\Cordal\daemon.env"),
            true,
        );

        assert!(bin_path.contains(r#""C:\Program Files\Cordal\bin\cordal.exe" service-run"#));
        assert!(bin_path.contains(r#"--service-name "cordal-daemon-smoke""#));
        assert!(bin_path.contains(r#"--env-file "C:\ProgramData\Cordal\daemon.env""#));
        assert!(bin_path.contains("--no-cloud-sync"));
        assert!(!bin_path.contains(" watch"));
        assert!(!bin_path.contains("--auth-token"));
        assert!(!bin_path.contains("mock_user"));
    }

    #[test]
    fn service_env_body_parses_shell_quoted_values_for_service_runner() {
        let parsed = parse_service_env_body(
            "CORDAL_WORKSPACE='/Users/example/Cordal Workspace'\n\
             CORDAL_STATE_DIR='/Users/example/Library/Application Support/Cordal State'\n\
             CORDAL_API_BASE_URL='https://api.cordal.test'\n\
             CORDAL_AUTH_TOKEN='mock_user_service'\n\
             CORDAL_SECURE_STORE_FALLBACK_PATH='/Users/example/.cordal/fallback.keys'\n\
             CORDAL_SECURE_STORE_FALLBACK_KEY_HEX='0909090909090909090909090909090909090909090909090909090909090909'\n\
             CORDAL_SECURE_STORE_FALLBACK_CONFIRM='1'\n\
             PATH='/tmp/should-not-be-propagated'\n",
        )
        .expect("service env parses");

        assert_eq!(
            parsed.workspace,
            PathBuf::from("/Users/example/Cordal Workspace")
        );
        assert_eq!(
            parsed.state_dir,
            PathBuf::from("/Users/example/Library/Application Support/Cordal State")
        );
        assert_eq!(parsed.api_base_url, "https://api.cordal.test");
        assert_eq!(parsed.auth_token, "mock_user_service");
        let process_env = service_process_env_vars(&parsed);
        assert_eq!(
            process_env
                .get("CORDAL_SECURE_STORE_FALLBACK_PATH")
                .map(String::as_str),
            Some("/Users/example/.cordal/fallback.keys")
        );
        assert_eq!(
            process_env
                .get("CORDAL_SECURE_STORE_FALLBACK_KEY_HEX")
                .map(String::as_str),
            Some("0909090909090909090909090909090909090909090909090909090909090909")
        );
        assert_eq!(
            process_env
                .get("CORDAL_SECURE_STORE_FALLBACK_CONFIRM")
                .map(String::as_str),
            Some("1")
        );
        assert!(
            !process_env.contains_key("PATH"),
            "service-run must not propagate arbitrary env-file variables into the process"
        );
    }

    #[test]
    fn shell_quoted_env_values_preserve_embedded_single_quotes() {
        assert_eq!(
            parse_shell_env_value("'owner'\\''s workspace'").expect("quoted value parses"),
            "owner's workspace"
        );
    }
}
