use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct DetectedDependencyCommand {
    pub lockfile_pattern: String,
    pub command: String,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct ApprovedDependencyCommand {
    pub lockfile_pattern: String,
    pub command: String,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct RepairCommandSpec {
    pub program: String,
    pub args: Vec<String>,
}

#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub struct RepairPolicy {
    pub auto_run: bool,
    pub approved: Vec<ApprovedDependencyCommand>,
    pub conflicted_lockfiles: Vec<String>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RepairDecision {
    Run { command: String },
    Stale { suggested_command: String },
    ApprovalChanged { suggested_command: String },
    BlockedByConflict { lockfile_pattern: String },
}

pub fn decide_repair(
    policy: &RepairPolicy,
    detected: &DetectedDependencyCommand,
) -> RepairDecision {
    if policy
        .conflicted_lockfiles
        .iter()
        .any(|lockfile| lockfile == &detected.lockfile_pattern)
    {
        return RepairDecision::BlockedByConflict {
            lockfile_pattern: detected.lockfile_pattern.clone(),
        };
    }

    let exact_approval = policy.approved.iter().any(|approval| {
        approval.lockfile_pattern == detected.lockfile_pattern
            && approval.command == detected.command
    });

    if policy.auto_run && exact_approval {
        RepairDecision::Run {
            command: detected.command.clone(),
        }
    } else if !exact_approval
        && policy
            .approved
            .iter()
            .any(|approval| approval.lockfile_pattern == detected.lockfile_pattern)
    {
        RepairDecision::ApprovalChanged {
            suggested_command: detected.command.clone(),
        }
    } else {
        RepairDecision::Stale {
            suggested_command: detected.command.clone(),
        }
    }
}

pub fn repair_command_spec(command: &str) -> Option<RepairCommandSpec> {
    let (program, args) = match command {
        "pnpm install" => ("pnpm", vec!["install"]),
        "npm install" => ("npm", vec!["install"]),
        "yarn install" => ("yarn", vec!["install"]),
        "bun install" => ("bun", vec!["install"]),
        "uv sync" => ("uv", vec!["sync"]),
        "poetry install" => ("poetry", vec!["install"]),
        "go mod download" => ("go", vec!["mod", "download"]),
        "cargo fetch" => ("cargo", vec!["fetch"]),
        "bundle install" => ("bundle", vec!["install"]),
        _ => return None,
    };

    Some(RepairCommandSpec {
        program: program.to_owned(),
        args: args.into_iter().map(ToOwned::to_owned).collect(),
    })
}
