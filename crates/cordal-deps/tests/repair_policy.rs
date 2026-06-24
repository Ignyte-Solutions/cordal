use cordal_deps::repair::{
    ApprovedDependencyCommand, DetectedDependencyCommand, RepairDecision, RepairPolicy,
    decide_repair, repair_command_spec,
};

fn pnpm() -> DetectedDependencyCommand {
    DetectedDependencyCommand {
        lockfile_pattern: "pnpm-lock.yaml".to_owned(),
        command: "pnpm install".to_owned(),
    }
}

#[test]
fn approved_command_auto_runs_after_lockfile_change() {
    let policy = RepairPolicy {
        auto_run: true,
        approved: vec![ApprovedDependencyCommand {
            lockfile_pattern: "pnpm-lock.yaml".to_owned(),
            command: "pnpm install".to_owned(),
        }],
        conflicted_lockfiles: vec![],
    };

    assert_eq!(
        decide_repair(&policy, &pnpm()),
        RepairDecision::Run {
            command: "pnpm install".to_owned()
        }
    );
}

#[test]
fn unapproved_command_marks_dependencies_stale() {
    let policy = RepairPolicy {
        auto_run: false,
        approved: vec![],
        conflicted_lockfiles: vec![],
    };

    assert_eq!(
        decide_repair(&policy, &pnpm()),
        RepairDecision::Stale {
            suggested_command: "pnpm install".to_owned()
        }
    );
}

#[test]
fn changed_approved_command_requires_fresh_approval() {
    let policy = RepairPolicy {
        auto_run: true,
        approved: vec![ApprovedDependencyCommand {
            lockfile_pattern: "pnpm-lock.yaml".to_owned(),
            command: "npm install".to_owned(),
        }],
        conflicted_lockfiles: vec![],
    };

    assert_eq!(
        decide_repair(&policy, &pnpm()),
        RepairDecision::ApprovalChanged {
            suggested_command: "pnpm install".to_owned()
        }
    );
}

#[test]
fn conflicted_lockfile_blocks_repair_even_when_approved() {
    let policy = RepairPolicy {
        auto_run: true,
        approved: vec![ApprovedDependencyCommand {
            lockfile_pattern: "pnpm-lock.yaml".to_owned(),
            command: "pnpm install".to_owned(),
        }],
        conflicted_lockfiles: vec!["pnpm-lock.yaml".to_owned()],
    };

    assert_eq!(
        decide_repair(&policy, &pnpm()),
        RepairDecision::BlockedByConflict {
            lockfile_pattern: "pnpm-lock.yaml".to_owned()
        }
    );
}

#[test]
fn repair_command_specs_are_explicit_instead_of_shell_parsed() {
    let pnpm = repair_command_spec("pnpm install").expect("pnpm command spec");
    assert_eq!(pnpm.program, "pnpm");
    assert_eq!(pnpm.args, vec!["install"]);

    let go = repair_command_spec("go mod download").expect("go command spec");
    assert_eq!(go.program, "go");
    assert_eq!(go.args, vec!["mod", "download"]);

    assert_eq!(repair_command_spec("echo DATABASE_URL"), None);
}
