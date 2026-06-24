use crate::repair::DetectedDependencyCommand;
use camino::Utf8Path;
use std::io;

pub fn detect_dependency_commands(
    root: &Utf8Path,
) -> Result<Vec<DetectedDependencyCommand>, io::Error> {
    let candidates = [
        ("pnpm-lock.yaml", "pnpm install"),
        ("package-lock.json", "npm install"),
        ("yarn.lock", "yarn install"),
        ("bun.lockb", "bun install"),
        ("bun.lock", "bun install"),
        ("uv.lock", "uv sync"),
        ("poetry.lock", "poetry install"),
        ("go.mod", "go mod download"),
        ("go.sum", "go mod download"),
        ("Cargo.lock", "cargo fetch"),
        ("Gemfile.lock", "bundle install"),
    ];

    let mut commands = Vec::new();
    for (lockfile_pattern, command) in candidates {
        if root.join(lockfile_pattern).try_exists()? {
            if command == "bun install"
                && commands
                    .iter()
                    .any(|existing: &DetectedDependencyCommand| existing.command == "bun install")
            {
                continue;
            }
            if command == "go mod download"
                && commands
                    .iter()
                    .any(|existing| existing.command == "go mod download")
            {
                continue;
            }
            commands.push(DetectedDependencyCommand {
                lockfile_pattern: lockfile_pattern.to_owned(),
                command: command.to_owned(),
            });
        }
    }

    Ok(commands)
}
