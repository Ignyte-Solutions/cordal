use assert_cmd::Command;
use camino::Utf8PathBuf;
use cordal_daemon::{WatchWaitOutcome, WorkspaceEventWaiter};
use cordal_db::journal::JournalDb;
use predicates::prelude::*;
use std::time::Duration;
use tempfile::tempdir;

#[test]
fn daemon_run_dry_run_reports_foreground_runtime_without_key_material() {
    Command::cargo_bin("cordal-daemon")
        .expect("cordal-daemon binary exists")
        .args(["run", "--dry-run"])
        .assert()
        .success()
        .stdout(predicate::str::contains("daemon run: dry-run"))
        .stdout(predicate::str::contains("foreground runtime"))
        .stdout(predicate::str::contains("workspace key").not())
        .stdout(predicate::str::contains("raw key").not());
}

#[test]
fn daemon_run_once_scans_and_journals_workspace_without_plaintext_leaks() {
    let temp = tempdir().expect("tempdir");
    let root = Utf8PathBuf::from_path_buf(temp.path().join("secret-project")).expect("utf8 root");
    let state_dir = Utf8PathBuf::from_path_buf(temp.path().join("state")).expect("utf8 state");
    std::fs::create_dir_all(root.join("src")).expect("src dir");
    std::fs::create_dir_all(root.join("node_modules/package")).expect("ignored dir");
    std::fs::write(
        root.join(".cordal.toml"),
        r#"workspace_id = "wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N"
device_id = "dev_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N"
scope_id = "scp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N"
mode = "single_project"

[ignore]
patterns = ["local-only/**", "*.local"]
"#,
    )
    .expect("config");
    std::fs::create_dir_all(root.join("local-only")).expect("custom ignored dir");
    std::fs::write(root.join(".env"), "DATABASE_URL=postgres://secret").expect("env");
    std::fs::write(root.join("src/main.rs"), "fn main() {}\n").expect("source");
    std::fs::write(root.join("src/generated.local"), "ignored").expect("custom ignored suffix");
    std::fs::write(root.join("local-only/cache.bin"), "ignored").expect("custom ignored dir file");
    std::fs::write(
        root.join("node_modules/package/secret.js"),
        "module.exports = 'do-not-sync';",
    )
    .expect("ignored");

    Command::cargo_bin("cordal-daemon")
        .expect("cordal-daemon binary exists")
        .args([
            "run",
            "--workspace",
            root.as_str(),
            "--state-dir",
            state_dir.as_str(),
            "--once",
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("daemon run: once"))
        .stdout(predicate::str::contains("syncable entries: 2"))
        .stdout(predicate::str::contains("journaled entries: 2"))
        .stdout(predicate::str::contains("pending entries: 2"))
        .stdout(predicate::str::contains("DATABASE_URL").not())
        .stdout(predicate::str::contains("postgres://secret").not())
        .stdout(predicate::str::contains("secret-project").not())
        .stdout(predicate::str::contains(".env").not())
        .stdout(predicate::str::contains("node_modules").not())
        .stdout(predicate::str::contains("raw key").not());

    Command::cargo_bin("cordal-daemon")
        .expect("cordal-daemon binary exists")
        .args([
            "run",
            "--workspace",
            root.as_str(),
            "--state-dir",
            state_dir.as_str(),
            "--once",
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("journaled entries: 0"))
        .stdout(predicate::str::contains("pending entries: 2"));

    let db = JournalDb::open(&state_dir.join("cordal.sqlite3")).expect("db opens");
    assert_eq!(db.pending_journal_entries().expect("pending").len(), 2);
    let raw_db = std::fs::read(state_dir.join("cordal.sqlite3")).expect("db bytes");
    let raw_db = String::from_utf8_lossy(&raw_db);
    assert!(!raw_db.contains("DATABASE_URL"));
    assert!(!raw_db.contains("postgres://secret"));
    assert!(!raw_db.contains(".env"));
    assert!(!raw_db.contains("src/main.rs"));
    assert!(!raw_db.contains("node_modules"));
    assert!(!raw_db.contains("generated.local"));
    assert!(!raw_db.contains("local-only"));
}

#[test]
fn daemon_warns_when_large_protected_dependency_trees_are_excluded_without_paths() {
    let temp = tempdir().expect("tempdir");
    let root = Utf8PathBuf::from_path_buf(temp.path().join("secret-project")).expect("utf8 root");
    let state_dir = Utf8PathBuf::from_path_buf(temp.path().join("state")).expect("utf8 state");
    std::fs::create_dir_all(root.join("src")).expect("src dir");
    std::fs::create_dir_all(root.join("node_modules/package")).expect("ignored dir");
    std::fs::write(
        root.join(".cordal.toml"),
        r#"workspace_id = "wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N"
device_id = "dev_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N"
scope_id = "scp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N"
mode = "single_project"
"#,
    )
    .expect("config");
    std::fs::write(root.join(".env"), "DATABASE_URL=postgres://secret").expect("env");
    std::fs::write(root.join("src/main.rs"), "fn main() {}\n").expect("source");
    for index in 0..51 {
        std::fs::write(
            root.join(format!("node_modules/package/chunk-{index}.js")),
            "ignored dependency content",
        )
        .expect("ignored dependency file");
    }

    Command::cargo_bin("cordal-daemon")
        .expect("cordal-daemon binary exists")
        .args([
            "run",
            "--workspace",
            root.as_str(),
            "--state-dir",
            state_dir.as_str(),
            "--once",
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains(
            "cost warning: protected dependency/build/cache trees excluded",
        ))
        .stdout(predicate::str::contains("ignored candidate directories: 1"))
        .stdout(predicate::str::contains("ignored candidate files: 51"))
        .stdout(predicate::str::contains("DATABASE_URL").not())
        .stdout(predicate::str::contains("postgres://secret").not())
        .stdout(predicate::str::contains("secret-project").not())
        .stdout(predicate::str::contains(".env").not())
        .stdout(predicate::str::contains("node_modules").not())
        .stdout(predicate::str::contains("chunk-50.js").not());
}

#[test]
fn daemon_run_foreground_loop_can_be_bounded_for_supervised_smoke_tests() {
    let temp = tempdir().expect("tempdir");
    let root = Utf8PathBuf::from_path_buf(temp.path().join("secret-project")).expect("utf8 root");
    let state_dir = Utf8PathBuf::from_path_buf(temp.path().join("state")).expect("utf8 state");
    std::fs::create_dir_all(&root).expect("workspace dir");
    std::fs::write(
        root.join(".cordal.toml"),
        r#"workspace_id = "wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N"
device_id = "dev_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N"
scope_id = "scp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N"
mode = "single_project"
"#,
    )
    .expect("config");
    std::fs::write(root.join(".env"), "DATABASE_URL=postgres://secret").expect("env");

    Command::cargo_bin("cordal-daemon")
        .expect("cordal-daemon binary exists")
        .args([
            "run",
            "--workspace",
            root.as_str(),
            "--state-dir",
            state_dir.as_str(),
            "--poll-interval-ms",
            "1",
            "--max-iterations",
            "2",
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("daemon run: foreground"))
        .stdout(predicate::str::contains("filesystem watcher: active"))
        .stdout(predicate::str::contains("scan iterations: 2"))
        .stdout(predicate::str::contains("journaled entries: 1"))
        .stdout(predicate::str::contains("pending entries: 1"))
        .stdout(predicate::str::contains("DATABASE_URL").not())
        .stdout(predicate::str::contains("postgres://secret").not())
        .stdout(predicate::str::contains("secret-project").not())
        .stdout(predicate::str::contains(".env").not());
}

#[test]
fn platform_filesystem_watcher_wakes_on_local_change() {
    let temp = tempdir().expect("tempdir");
    let root = Utf8PathBuf::from_path_buf(temp.path().join("watched")).expect("utf8 root");
    std::fs::create_dir_all(&root).expect("workspace dir");
    let waiter = WorkspaceEventWaiter::new(&root).expect("platform watcher starts");
    let changed_file = root.join("save.txt");

    let writer = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(150));
        std::fs::write(changed_file, "saved").expect("write saved file");
    });
    let outcome = waiter.wait_for_event_or_timeout(Duration::from_secs(5), || false);
    writer.join().expect("writer joins");

    assert_eq!(outcome, WatchWaitOutcome::Event);
}

#[test]
fn platform_filesystem_watcher_debounces_editor_temp_file_storm() {
    let temp = tempdir().expect("tempdir");
    let root = Utf8PathBuf::from_path_buf(temp.path().join("watched")).expect("utf8 root");
    std::fs::create_dir_all(&root).expect("workspace dir");
    let waiter = WorkspaceEventWaiter::new(&root).expect("platform watcher starts");

    for index in 0..30 {
        let temp_path = root.join(format!(".main.rs.swp-{index}"));
        std::fs::write(&temp_path, format!("temporary editor contents {index}"))
            .expect("write temp file");
        std::fs::remove_file(&temp_path).expect("remove temp file");
    }
    std::fs::write(root.join("main.rs"), "fn main() {}\n").expect("final save");
    std::thread::sleep(Duration::from_millis(300));

    let first = waiter.wait_for_event_or_timeout(Duration::from_secs(5), || false);
    let second = waiter.wait_for_event_or_timeout(Duration::from_millis(500), || false);

    assert_eq!(first, WatchWaitOutcome::Event);
    assert_eq!(
        second,
        WatchWaitOutcome::Timeout,
        "queued editor storm events should be drained into one wake"
    );
}
