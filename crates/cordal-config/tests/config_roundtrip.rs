use camino::Utf8Path;
use cordal_config::{
    config::{ConfigFile, DependencyRepairApproval, WorkspaceMode},
    ignore_defaults::{
        default_ignore_rules, should_sync_relative_path, should_sync_relative_path_with_patterns,
    },
};

#[test]
fn config_decodes_opaque_workspace_identity_for_runtime_processes() {
    let input = r#"
workspace_id = "wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N"
device_id = "dev_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N"
scope_id = "scp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N"
mode = "single_project"
"#;

    let parsed = ConfigFile::parse(input).expect("config parses");
    let config = parsed.config().expect("typed config is valid");

    assert_eq!(
        config.workspace_id.as_ref().map(ToString::to_string),
        Some("wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N".to_owned())
    );
    assert_eq!(
        config.device_id.as_ref().map(ToString::to_string),
        Some("dev_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N".to_owned())
    );
    assert_eq!(
        config.scope_id.as_ref().map(ToString::to_string),
        Some("scp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N".to_owned())
    );
}

#[test]
fn config_round_trips_without_losing_future_fields() {
    let input = r#"
mode = "projects_folder"

[ignore]
patterns = ["local-only/**", "*.local"]

[dependency_repair]
auto_run = true

[[dependency_repair.approved]]
command = "pnpm install"
lockfile_pattern = "pnpm-lock.yaml"
approved_at = "2026-06-19T20:00:00Z"

[future]
unknown = "kept"
"#;

    let parsed = ConfigFile::parse(input).expect("config parses");
    let config = parsed.config().expect("typed config is valid");

    assert_eq!(config.mode, WorkspaceMode::ProjectsFolder);
    assert_eq!(
        config.ignore.patterns,
        vec!["local-only/**".to_owned(), "*.local".to_owned()]
    );
    assert!(config.dependency_repair.auto_run);
    assert_eq!(
        config.dependency_repair.approved,
        vec![DependencyRepairApproval {
            command: "pnpm install".to_owned(),
            lockfile_pattern: "pnpm-lock.yaml".to_owned(),
            approved_at: "2026-06-19T20:00:00Z".to_owned(),
        }]
    );

    let serialized = parsed.to_toml_string();
    assert!(serialized.contains("[future]"));
    assert!(serialized.contains("unknown = \"kept\""));
}

#[test]
fn dependency_approval_update_replaces_same_lockfile_and_keeps_future_fields() {
    let input = r#"
mode = "projects_folder"

[dependency_repair]
auto_run = true

[[dependency_repair.approved]]
command = "echo DATABASE_URL"
lockfile_pattern = "pnpm-lock.yaml"
approved_at = "2026-06-19T20:00:00Z"

[[dependency_repair.approved]]
command = "npm install"
lockfile_pattern = "package-lock.json"
approved_at = "2026-06-19T20:00:00Z"

[future]
unknown = "kept"
"#;

    let mut parsed = ConfigFile::parse(input).expect("config parses");
    parsed.approve_dependency_command("pnpm-lock.yaml", "pnpm install", "2026-06-23T05:45:00Z");

    let config = parsed.config().expect("typed config is valid");
    assert_eq!(config.dependency_repair.approved.len(), 2);
    assert!(
        config
            .dependency_repair
            .approved
            .contains(&DependencyRepairApproval {
                command: "pnpm install".to_owned(),
                lockfile_pattern: "pnpm-lock.yaml".to_owned(),
                approved_at: "2026-06-23T05:45:00Z".to_owned(),
            })
    );
    assert!(
        config
            .dependency_repair
            .approved
            .contains(&DependencyRepairApproval {
                command: "npm install".to_owned(),
                lockfile_pattern: "package-lock.json".to_owned(),
                approved_at: "2026-06-19T20:00:00Z".to_owned(),
            })
    );

    let serialized = parsed.to_toml_string();
    assert!(serialized.contains("[future]"));
    assert!(serialized.contains("unknown = \"kept\""));
    assert!(!serialized.contains("echo DATABASE_URL"));
}

#[test]
fn dependency_approval_update_enables_automatic_approved_repairs() {
    let input = r#"
mode = "single_project"

[dependency_repair]
auto_run = false
approved = []
"#;

    let mut parsed = ConfigFile::parse(input).expect("config parses");
    parsed.approve_dependency_command("pnpm-lock.yaml", "pnpm install", "2026-06-23T05:52:00Z");

    let config = parsed.config().expect("typed config is valid");
    assert!(config.dependency_repair.auto_run);
    assert_eq!(
        config.dependency_repair.approved,
        vec![DependencyRepairApproval {
            command: "pnpm install".to_owned(),
            lockfile_pattern: "pnpm-lock.yaml".to_owned(),
            approved_at: "2026-06-23T05:52:00Z".to_owned(),
        }]
    );
}

#[test]
fn config_rejects_unsafe_ignore_patterns() {
    let input = r#"
mode = "single_project"

[ignore]
patterns = ["../outside", "!node_modules"]
"#;

    let parsed = ConfigFile::parse(input).expect("config parses");
    let error = parsed
        .config()
        .expect_err("unsafe ignore patterns fail closed");

    assert!(error.to_string().contains("unsafe ignore pattern"));
}

#[test]
fn effective_defaults_sync_env_but_ignore_git_and_dependency_garbage() {
    let rules = default_ignore_rules();

    assert!(should_sync_relative_path(Utf8Path::new(".env"), &rules));
    assert!(should_sync_relative_path(
        Utf8Path::new(".env.local"),
        &rules
    ));
    assert!(!should_sync_relative_path(
        Utf8Path::new(".git/config"),
        &rules
    ));
    assert!(!should_sync_relative_path(
        Utf8Path::new(".cordal.toml"),
        &rules
    ));
    assert!(!should_sync_relative_path(
        Utf8Path::new(".cordal/conflicts.json"),
        &rules
    ));
    assert!(!should_sync_relative_path(
        Utf8Path::new("node_modules/react/index.js"),
        &rules
    ));
    assert!(!should_sync_relative_path(
        Utf8Path::new(".next/cache/file"),
        &rules
    ));
    assert!(!should_sync_relative_path(
        Utf8Path::new("target/debug/app"),
        &rules
    ));
    assert!(!should_sync_relative_path(
        Utf8Path::new("src/main.rs/../.."),
        &rules
    ));
}

#[test]
fn custom_ignore_patterns_are_additive_to_global_defaults() {
    let rules = default_ignore_rules();
    let patterns = vec![
        "local-only/**".to_owned(),
        "*.local".to_owned(),
        "generated".to_owned(),
    ];

    assert!(should_sync_relative_path_with_patterns(
        Utf8Path::new("src/main.rs"),
        &rules,
        &patterns
    ));
    assert!(!should_sync_relative_path_with_patterns(
        Utf8Path::new("local-only/cache.bin"),
        &rules,
        &patterns
    ));
    assert!(!should_sync_relative_path_with_patterns(
        Utf8Path::new("secrets.env.local"),
        &rules,
        &patterns
    ));
    assert!(!should_sync_relative_path_with_patterns(
        Utf8Path::new("packages/app/generated/client.ts"),
        &rules,
        &patterns
    ));
    assert!(!should_sync_relative_path_with_patterns(
        Utf8Path::new("node_modules/react/index.js"),
        &rules,
        &patterns
    ));
}
