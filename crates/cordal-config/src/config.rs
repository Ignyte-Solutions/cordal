use cordal_core::ids::{DeviceId, ScopeId, WorkspaceId};
use serde::{Deserialize, Serialize};
use std::str::FromStr;
use toml_edit::{DocumentMut, Item, Table, value};

#[derive(Clone, Debug)]
pub struct ConfigFile {
    document: DocumentMut,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct WorkspaceConfig {
    #[serde(default)]
    pub workspace_id: Option<WorkspaceId>,
    #[serde(default)]
    pub device_id: Option<DeviceId>,
    #[serde(default)]
    pub scope_id: Option<ScopeId>,
    pub mode: WorkspaceMode,
    #[serde(default)]
    pub ignore: IgnoreConfig,
    #[serde(default)]
    pub dependency_repair: DependencyRepairConfig,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum WorkspaceMode {
    SingleProject,
    ProjectsFolder,
}

#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub struct DependencyRepairConfig {
    #[serde(default)]
    pub auto_run: bool,
    #[serde(default)]
    pub approved: Vec<DependencyRepairApproval>,
}

#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub struct IgnoreConfig {
    #[serde(default)]
    pub patterns: Vec<String>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct DependencyRepairApproval {
    pub command: String,
    pub lockfile_pattern: String,
    pub approved_at: String,
}

#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("invalid TOML config: {0}")]
    Parse(String),
    #[error("invalid cordal config: {0}")]
    Decode(String),
}

impl ConfigFile {
    pub fn parse(input: &str) -> Result<Self, ConfigError> {
        let document =
            DocumentMut::from_str(input).map_err(|error| ConfigError::Parse(error.to_string()))?;
        Ok(Self { document })
    }

    pub fn config(&self) -> Result<WorkspaceConfig, ConfigError> {
        let config: WorkspaceConfig = toml_edit::de::from_document(self.document.clone())
            .map_err(|error| ConfigError::Decode(error.to_string()))?;
        validate_ignore_patterns(&config.ignore.patterns)?;
        Ok(config)
    }

    pub fn to_toml_string(&self) -> String {
        self.document.to_string()
    }

    pub fn approve_dependency_command(
        &mut self,
        lockfile_pattern: &str,
        command: &str,
        approved_at: &str,
    ) {
        let root = self.document.as_table_mut();
        if root
            .get("dependency_repair")
            .and_then(Item::as_table)
            .is_none()
        {
            root.insert("dependency_repair", Item::Table(Table::new()));
        }
        let dependency_repair = root
            .get_mut("dependency_repair")
            .and_then(Item::as_table_mut)
            .expect("dependency_repair table was just inserted");
        dependency_repair.insert("auto_run", value(true));
        let mut approvals = dependency_repair
            .remove("approved")
            .and_then(|item| item.into_array_of_tables().ok())
            .unwrap_or_default();
        approvals.retain(|approval| {
            approval
                .get("lockfile_pattern")
                .and_then(Item::as_str)
                .is_none_or(|approved_lockfile| approved_lockfile != lockfile_pattern)
        });

        let mut approval = Table::new();
        approval.insert("command", value(command));
        approval.insert("lockfile_pattern", value(lockfile_pattern));
        approval.insert("approved_at", value(approved_at));
        approvals.push(approval);
        dependency_repair.insert("approved", Item::ArrayOfTables(approvals));
    }
}

fn validate_ignore_patterns(patterns: &[String]) -> Result<(), ConfigError> {
    for pattern in patterns {
        let normalized = pattern.replace('\\', "/");
        let trimmed = normalized.trim();
        if trimmed.is_empty() {
            return Err(ConfigError::Decode(
                "ignore patterns must not be empty".to_owned(),
            ));
        }
        if trimmed.starts_with('/')
            || trimmed
                .split('/')
                .any(|component| component == "." || component == ".." || component.contains('\0'))
        {
            return Err(ConfigError::Decode(format!(
                "unsafe ignore pattern: {pattern}"
            )));
        }
        if trimmed.starts_with('!') {
            return Err(ConfigError::Decode(
                "ignore patterns are additive; unignore patterns are not supported".to_owned(),
            ));
        }
    }
    Ok(())
}
