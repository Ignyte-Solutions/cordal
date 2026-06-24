use camino::Utf8PathBuf;
use cordal_deps::detect::detect_dependency_commands;
use tempfile::tempdir;

fn root() -> Utf8PathBuf {
    Utf8PathBuf::from_path_buf(tempdir().expect("temp dir").keep()).expect("utf8 temp path")
}

#[test]
fn detects_first_release_lockfile_commands() {
    let root = root();
    for file in [
        "pnpm-lock.yaml",
        "package-lock.json",
        "yarn.lock",
        "bun.lock",
        "uv.lock",
        "poetry.lock",
        "go.mod",
        "go.sum",
        "Cargo.lock",
        "Gemfile.lock",
    ] {
        std::fs::write(root.join(file), "").expect("lockfile");
    }

    let commands = detect_dependency_commands(&root).expect("detects commands");
    let labels: Vec<_> = commands
        .iter()
        .map(|command| (command.lockfile_pattern.as_str(), command.command.as_str()))
        .collect();

    assert!(labels.contains(&("pnpm-lock.yaml", "pnpm install")));
    assert!(labels.contains(&("package-lock.json", "npm install")));
    assert!(labels.contains(&("yarn.lock", "yarn install")));
    assert!(labels.contains(&("bun.lock", "bun install")));
    assert!(labels.contains(&("uv.lock", "uv sync")));
    assert!(labels.contains(&("poetry.lock", "poetry install")));
    assert!(labels.contains(&("go.mod", "go mod download")));
    assert!(labels.contains(&("Cargo.lock", "cargo fetch")));
    assert!(labels.contains(&("Gemfile.lock", "bundle install")));
}
