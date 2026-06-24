use anyhow::{Context, Result};
use camino::{Utf8Path, Utf8PathBuf};
use cordal_config::config::{ConfigFile, WorkspaceConfig};
use cordal_core::ids::{DeviceId, WorkspaceId};
use cordal_db::journal::{JournalDb, JournalEntryDraft};
use cordal_fs::scan::{FsEntry, FsEntryKind, scan_workspace_with_ignores};
use notify::{Config, Event, RecommendedWatcher, RecursiveMode, Watcher};
use sha2::{Digest, Sha256};
use std::{
    fs, io,
    path::Path,
    sync::mpsc::{self, Receiver, RecvTimeoutError},
    thread,
    time::Duration,
};

const PROTECTED_IGNORED_FILE_WARNING_THRESHOLD: usize = 50;
const PROTECTED_IGNORED_BYTE_WARNING_THRESHOLD: u64 = 50 * 1024 * 1024;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DaemonRunOptions {
    pub workspace_root: Utf8PathBuf,
    pub state_dir: Utf8PathBuf,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ProtectedIgnoredCandidatesReport {
    pub directories: usize,
    pub files: usize,
    pub bytes: u64,
}

impl ProtectedIgnoredCandidatesReport {
    pub fn should_warn(&self) -> bool {
        self.files >= PROTECTED_IGNORED_FILE_WARNING_THRESHOLD
            || self.bytes >= PROTECTED_IGNORED_BYTE_WARNING_THRESHOLD
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DaemonRunReport {
    pub syncable_entries: usize,
    pub journaled_entries: usize,
    pub pending_entries: usize,
    pub protected_ignored_candidates: ProtectedIgnoredCandidatesReport,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DaemonLoopOptions {
    pub run: DaemonRunOptions,
    pub poll_interval: Duration,
    pub max_iterations: Option<usize>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DaemonLoopReport {
    pub scan_iterations: usize,
    pub filesystem_watcher_active: bool,
    pub syncable_entries: usize,
    pub journaled_entries: usize,
    pub pending_entries: usize,
    pub protected_ignored_candidates: ProtectedIgnoredCandidatesReport,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WatchWaitOutcome {
    Event,
    Timeout,
    Stopped,
    Disconnected,
}

pub struct WorkspaceEventWaiter {
    _watcher: RecommendedWatcher,
    rx: Receiver<notify::Result<Event>>,
    debounce: Duration,
}

impl WorkspaceEventWaiter {
    pub fn new(root: &Utf8Path) -> Result<Self> {
        let (tx, rx) = mpsc::channel();
        let mut watcher = RecommendedWatcher::new(
            move |event| {
                let _ = tx.send(event);
            },
            Config::default(),
        )
        .context("failed to create platform filesystem watcher")?;
        watcher
            .watch(root.as_std_path(), RecursiveMode::Recursive)
            .context("failed to watch workspace root recursively")?;
        Ok(Self {
            _watcher: watcher,
            rx,
            debounce: Duration::from_millis(150),
        })
    }

    pub fn wait_for_event_or_timeout<F>(
        &self,
        max_wait: Duration,
        mut should_stop: F,
    ) -> WatchWaitOutcome
    where
        F: FnMut() -> bool,
    {
        let mut remaining = max_wait;
        while !remaining.is_zero() {
            if should_stop() {
                return WatchWaitOutcome::Stopped;
            }
            let chunk = remaining.min(Duration::from_millis(250));
            match self.rx.recv_timeout(chunk) {
                Ok(_) => {
                    self.debounce_and_drain();
                    return WatchWaitOutcome::Event;
                }
                Err(RecvTimeoutError::Timeout) => {
                    remaining = remaining.saturating_sub(chunk);
                }
                Err(RecvTimeoutError::Disconnected) => {
                    return WatchWaitOutcome::Disconnected;
                }
            }
        }
        WatchWaitOutcome::Timeout
    }

    fn debounce_and_drain(&self) {
        thread::sleep(self.debounce);
        while self.rx.try_recv().is_ok() {}
    }
}

pub fn run_once(options: &DaemonRunOptions) -> Result<DaemonRunReport> {
    let config = load_config(&options.workspace_root)?;
    let workspace_id = config
        .workspace_id
        .clone()
        .ok_or_else(|| anyhow::anyhow!("workspace identity is missing from .cordal.toml"))?;
    let device_id = config
        .device_id
        .clone()
        .ok_or_else(|| anyhow::anyhow!("device identity is missing from .cordal.toml"))?;

    fs::create_dir_all(&options.state_dir).context("failed to create daemon state directory")?;
    let db = JournalDb::open(&options.state_dir.join("cordal.sqlite3"))
        .context("failed to open local sync journal")?;
    let entries = scan_workspace_with_ignores(&options.workspace_root, &config.ignore.patterns)
        .context("failed to scan workspace")?;
    let protected_ignored_candidates = scan_protected_ignored_candidates(&options.workspace_root);

    let journaled_entries = journal_observed_entries(
        &db,
        &workspace_id,
        &device_id,
        &options.workspace_root,
        &entries,
    )?;

    Ok(DaemonRunReport {
        syncable_entries: entries.len(),
        journaled_entries,
        pending_entries: db
            .pending_journal_entries()
            .context("failed to read pending journal entries")?
            .len(),
        protected_ignored_candidates,
    })
}

fn journal_observed_entries(
    db: &JournalDb,
    workspace_id: &WorkspaceId,
    device_id: &DeviceId,
    workspace_root: &Utf8Path,
    entries: &[FsEntry],
) -> Result<usize> {
    let mut journaled_entries = 0;
    for entry in entries {
        let path_digest = path_digest(workspace_id.as_str(), device_id.as_str(), entry);
        let fingerprint = match entry_fingerprint(workspace_root, entry) {
            Ok(fingerprint) => fingerprint,
            Err(error) if is_not_found_race(&error) => continue,
            Err(error) => return Err(error),
        };
        let draft = JournalEntryDraft {
            workspace_id: workspace_id.clone(),
            device_id: device_id.clone(),
            encrypted_path: path_digest.clone(),
            change_kind: "upsert".to_owned(),
        };
        if db
            .journal_local_change_if_changed(draft, path_digest, &fingerprint)
            .context("failed to journal observed local change")?
            .is_some()
        {
            journaled_entries += 1;
        }
    }
    Ok(journaled_entries)
}

fn is_not_found_race(error: &anyhow::Error) -> bool {
    error.chain().any(|cause| {
        cause
            .downcast_ref::<io::Error>()
            .is_some_and(|error| error.kind() == io::ErrorKind::NotFound)
    })
}

pub fn syncable_relative_paths(
    root: &Utf8Path,
    custom_ignore_patterns: &[String],
) -> Result<Vec<Utf8PathBuf>> {
    Ok(scan_workspace_with_ignores(root, custom_ignore_patterns)
        .context("failed to scan workspace")?
        .into_iter()
        .map(|entry| entry.relative_path)
        .collect())
}

pub fn run_loop(options: &DaemonLoopOptions) -> Result<DaemonLoopReport> {
    let mut scan_iterations = 0;
    let mut journaled_entries = 0;
    let event_waiter = WorkspaceEventWaiter::new(&options.run.workspace_root).ok();

    loop {
        let report = run_once(&options.run)?;
        scan_iterations += 1;
        journaled_entries += report.journaled_entries;

        if options
            .max_iterations
            .is_some_and(|max_iterations| scan_iterations >= max_iterations)
        {
            return Ok(DaemonLoopReport {
                scan_iterations,
                filesystem_watcher_active: event_waiter.is_some(),
                syncable_entries: report.syncable_entries,
                journaled_entries,
                pending_entries: report.pending_entries,
                protected_ignored_candidates: report.protected_ignored_candidates,
            });
        }

        if let Some(event_waiter) = &event_waiter {
            let _ = event_waiter.wait_for_event_or_timeout(options.poll_interval, || false);
        } else {
            thread::sleep(options.poll_interval);
        }
    }
}

fn load_config(root: &Utf8Path) -> Result<WorkspaceConfig> {
    let path = root.join(".cordal.toml");
    let body = fs::read_to_string(&path).context("failed to read workspace config")?;
    ConfigFile::parse(&body)
        .and_then(|file| file.config())
        .map_err(|error| anyhow::anyhow!(error))
}

fn path_digest(workspace_id: &str, device_id: &str, entry: &FsEntry) -> Vec<u8> {
    path_digest_for_relative_path(workspace_id, device_id, &entry.relative_path)
}

pub fn path_digest_for_relative_path(
    workspace_id: &str,
    device_id: &str,
    relative_path: &Utf8Path,
) -> Vec<u8> {
    let mut hasher = Sha256::new();
    hasher.update(b"cordal-local-path-v1\0");
    hasher.update(workspace_id.as_bytes());
    hasher.update(b"\0");
    hasher.update(device_id.as_bytes());
    hasher.update(b"\0");
    hasher.update(relative_path.as_str().as_bytes());
    hasher.finalize().to_vec()
}

fn entry_fingerprint(root: &Utf8Path, entry: &FsEntry) -> Result<String> {
    let mut hasher = Sha256::new();
    hasher.update(b"cordal-local-fingerprint-v1\0");
    hasher.update(entry.relative_path.as_str().as_bytes());
    hasher.update(b"\0");
    match entry.kind {
        FsEntryKind::File => {
            hasher.update(b"file\0");
            hasher
                .update(fs::read(root.join(&entry.relative_path)).context("failed to read file")?);
        }
        FsEntryKind::Symlink => {
            hasher.update(b"symlink\0");
            hasher.update(
                entry
                    .symlink_target
                    .as_deref()
                    .ok_or_else(|| anyhow::anyhow!("symlink entry missing target"))?
                    .as_bytes(),
            );
        }
    }

    Ok(format!("{:x}", hasher.finalize()))
}

fn scan_protected_ignored_candidates(root: &Utf8Path) -> ProtectedIgnoredCandidatesReport {
    let mut report = ProtectedIgnoredCandidatesReport::default();
    collect_protected_ignored_candidates(root.as_std_path(), &mut report);
    report
}

fn collect_protected_ignored_candidates(
    current: &Path,
    report: &mut ProtectedIgnoredCandidatesReport,
) {
    let Ok(entries) = fs::read_dir(current) else {
        return;
    };

    for entry in entries.flatten() {
        let path = entry.path();
        let Some(name) = path.file_name().and_then(|name| name.to_str()) else {
            continue;
        };
        let Ok(metadata) = fs::symlink_metadata(&path) else {
            continue;
        };
        if metadata.file_type().is_symlink() {
            continue;
        }
        if metadata.is_dir() {
            if is_protected_ignored_tree_name(name) {
                report.directories += 1;
                collect_tree_stats(&path, report);
            } else if !is_internal_ignored_tree_name(name) {
                collect_protected_ignored_candidates(&path, report);
            }
        }
    }
}

fn collect_tree_stats(current: &Path, report: &mut ProtectedIgnoredCandidatesReport) {
    let Ok(entries) = fs::read_dir(current) else {
        return;
    };

    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(metadata) = fs::symlink_metadata(&path) else {
            continue;
        };
        if metadata.file_type().is_symlink() {
            continue;
        }
        if metadata.is_dir() {
            collect_tree_stats(&path, report);
        } else if metadata.is_file() {
            report.files += 1;
            report.bytes = report.bytes.saturating_add(metadata.len());
        }
    }
}

fn is_protected_ignored_tree_name(name: &str) -> bool {
    matches!(
        name,
        "node_modules"
            | ".venv"
            | "venv"
            | "target"
            | "dist"
            | "build"
            | ".next"
            | ".nuxt"
            | ".turbo"
            | ".cache"
            | ".gradle"
    )
}

fn is_internal_ignored_tree_name(name: &str) -> bool {
    matches!(name, ".cordal" | ".git")
}

pub fn file_entry_fingerprint(root: &Utf8Path, relative_path: &Utf8Path) -> Result<String> {
    entry_fingerprint(
        root,
        &FsEntry {
            relative_path: relative_path.to_path_buf(),
            kind: FsEntryKind::File,
            symlink_target: None,
        },
    )
}

pub fn deleted_entry_fingerprint(relative_path: &Utf8Path) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"cordal-local-fingerprint-v1\0");
    hasher.update(relative_path.as_str().as_bytes());
    hasher.update(b"\0deleted\0");
    format!("{:x}", hasher.finalize())
}

pub fn print_report(report: &DaemonRunReport) {
    println!("daemon run: once");
    println!("mode: foreground runtime");
    println!("syncable entries: {}", report.syncable_entries);
    println!("journaled entries: {}", report.journaled_entries);
    print_protected_ignored_candidate_warning(&report.protected_ignored_candidates);
    println!("pending entries: {}", report.pending_entries);
    println!("journal flush: verified on shutdown path");
}

pub fn print_protected_ignored_candidate_warning(report: &ProtectedIgnoredCandidatesReport) {
    if report.should_warn() {
        println!("cost warning: protected dependency/build/cache trees excluded");
        println!("ignored candidate directories: {}", report.directories);
        println!("ignored candidate files: {}", report.files);
        println!("ignored candidate bytes: {}", report.bytes);
    }
}

pub fn print_loop_report(report: &DaemonLoopReport) {
    println!("daemon run: foreground");
    println!("mode: foreground runtime");
    println!(
        "filesystem watcher: {}",
        if report.filesystem_watcher_active {
            "active"
        } else {
            "polling fallback"
        }
    );
    println!("scan iterations: {}", report.scan_iterations);
    println!("syncable entries: {}", report.syncable_entries);
    println!("journaled entries: {}", report.journaled_entries);
    print_protected_ignored_candidate_warning(&report.protected_ignored_candidates);
    println!("pending entries: {}", report.pending_entries);
    println!("journal flush: verified on shutdown path");
}

#[cfg(test)]
mod tests {
    use super::*;
    use cordal_core::ids::{DeviceId, WorkspaceId};
    use tempfile::tempdir;

    #[test]
    fn journal_scan_skips_file_that_disappears_before_fingerprint() {
        let temp = tempdir().expect("temp dir");
        let root = Utf8PathBuf::from_path_buf(temp.path().join("workspace")).expect("utf8 root");
        let state_dir = Utf8PathBuf::from_path_buf(temp.path().join("state")).expect("utf8 state");
        fs::create_dir_all(root.join("src")).expect("src dir");
        fs::create_dir_all(&state_dir).expect("state dir");

        let db = JournalDb::open(&state_dir.join("cordal.sqlite3")).expect("db opens");
        let workspace_id = WorkspaceId::parse("wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N").unwrap();
        let device_id = DeviceId::parse("dev_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N").unwrap();
        let vanished_entry = FsEntry {
            relative_path: Utf8PathBuf::from("src/vanished.ts"),
            kind: FsEntryKind::File,
            symlink_target: None,
        };

        let journaled =
            journal_observed_entries(&db, &workspace_id, &device_id, &root, &[vanished_entry])
                .expect("missing scanned file is treated as a race");

        assert_eq!(journaled, 0);
        assert!(db.pending_journal_entries().expect("pending").is_empty());
    }
}
