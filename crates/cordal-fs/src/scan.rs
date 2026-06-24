use camino::{Utf8Path, Utf8PathBuf};
use cordal_config::ignore_defaults::{
    default_ignore_rules, should_sync_relative_path_with_patterns,
};
use std::{collections::BTreeMap, fs, io};

const WINDOWS_SAFE_RELATIVE_PATH_MAX_UTF16_UNITS: usize = 240;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FsEntry {
    pub relative_path: Utf8PathBuf,
    pub kind: FsEntryKind,
    pub symlink_target: Option<String>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FsEntryKind {
    File,
    Symlink,
}

#[derive(Debug, thiserror::Error)]
pub enum ScanError {
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
    #[error("path is not valid UTF-8")]
    NonUtf8Path,
    #[error("invalid relative path")]
    InvalidRelativePath,
    #[error("symlink escapes initialized root: {relative_path} -> {target}")]
    SymlinkEscapesRoot {
        relative_path: Utf8PathBuf,
        target: String,
    },
    #[error("case-insensitive path collision: {first} and {second}")]
    CaseInsensitiveCollision {
        first: Utf8PathBuf,
        second: Utf8PathBuf,
    },
    #[error("unsupported platform path name: {path}")]
    UnsupportedPathName { path: Utf8PathBuf },
}

pub fn scan_workspace(root: &Utf8Path) -> Result<Vec<FsEntry>, ScanError> {
    scan_workspace_with_ignores(root, &[])
}

pub fn scan_workspace_with_ignores(
    root: &Utf8Path,
    custom_ignore_patterns: &[String],
) -> Result<Vec<FsEntry>, ScanError> {
    let mut entries = Vec::new();
    let mut case_map = BTreeMap::new();
    scan_dir(
        root,
        root,
        custom_ignore_patterns,
        &mut entries,
        &mut case_map,
    )?;
    entries.sort_by(|left, right| left.relative_path.cmp(&right.relative_path));
    Ok(entries)
}

pub fn detect_case_insensitive_collisions(paths: &[Utf8PathBuf]) -> Result<(), ScanError> {
    let mut case_map = BTreeMap::new();
    for path in paths {
        detect_case_collision(&mut case_map, path)?;
    }
    Ok(())
}

fn scan_dir(
    root: &Utf8Path,
    current: &Utf8Path,
    custom_ignore_patterns: &[String],
    entries: &mut Vec<FsEntry>,
    case_map: &mut BTreeMap<String, Utf8PathBuf>,
) -> Result<(), ScanError> {
    if !current.exists() {
        return Ok(());
    }

    for entry in fs::read_dir(current)? {
        let path = Utf8PathBuf::from_path_buf(entry?.path()).map_err(|_| ScanError::NonUtf8Path)?;
        let relative = path
            .strip_prefix(root)
            .map_err(|_| ScanError::InvalidRelativePath)?
            .to_path_buf();

        if !should_sync_relative_path_with_patterns(
            &relative,
            &default_ignore_rules(),
            custom_ignore_patterns,
        ) {
            continue;
        }

        reject_unsupported_path_names(&relative)?;
        detect_case_collision(case_map, &relative)?;

        let metadata = fs::symlink_metadata(&path)?;
        if metadata.file_type().is_symlink() {
            let target = fs::read_link(&path)?;
            let target_string = target.to_string_lossy().to_string();
            ensure_symlink_stays_inside_root(root, &path, &relative, &target_string)?;
            entries.push(FsEntry {
                relative_path: relative,
                kind: FsEntryKind::Symlink,
                symlink_target: Some(target_string),
            });
        } else if metadata.is_dir() {
            scan_dir(root, &path, custom_ignore_patterns, entries, case_map)?;
        } else if metadata.is_file() {
            entries.push(FsEntry {
                relative_path: relative,
                kind: FsEntryKind::File,
                symlink_target: None,
            });
        }
    }

    Ok(())
}

fn detect_case_collision(
    case_map: &mut BTreeMap<String, Utf8PathBuf>,
    relative: &Utf8Path,
) -> Result<(), ScanError> {
    let key = relative.as_str().to_lowercase();
    if let Some(first) = case_map.get(&key) {
        if first != relative {
            return Err(ScanError::CaseInsensitiveCollision {
                first: first.clone(),
                second: relative.to_path_buf(),
            });
        }
    } else {
        case_map.insert(key, relative.to_path_buf());
    }
    Ok(())
}

fn reject_unsupported_path_names(relative: &Utf8Path) -> Result<(), ScanError> {
    if relative.as_str().encode_utf16().count() > WINDOWS_SAFE_RELATIVE_PATH_MAX_UTF16_UNITS {
        return Err(ScanError::UnsupportedPathName {
            path: relative.to_path_buf(),
        });
    }

    for component in relative.as_str().split('/') {
        if component.ends_with(' ') || component.ends_with('.') || is_windows_reserved(component) {
            return Err(ScanError::UnsupportedPathName {
                path: relative.to_path_buf(),
            });
        }
    }
    Ok(())
}

fn is_windows_reserved(component: &str) -> bool {
    let stem = component
        .split('.')
        .next()
        .unwrap_or(component)
        .to_ascii_uppercase();
    matches!(
        stem.as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    )
}

fn ensure_symlink_stays_inside_root(
    root: &Utf8Path,
    symlink_path: &Utf8Path,
    relative: &Utf8Path,
    target: &str,
) -> Result<(), ScanError> {
    let target_path = Utf8Path::new(target);
    let candidate = if target_path.is_absolute() {
        target_path.to_path_buf()
    } else {
        symlink_path
            .parent()
            .ok_or(ScanError::InvalidRelativePath)?
            .join(target_path)
    };

    let canonical_root =
        Utf8PathBuf::from_path_buf(root.canonicalize()?).map_err(|_| ScanError::NonUtf8Path)?;
    let canonical_target = Utf8PathBuf::from_path_buf(candidate.canonicalize()?)
        .map_err(|_| ScanError::NonUtf8Path)?;

    if !canonical_target.starts_with(&canonical_root) {
        return Err(ScanError::SymlinkEscapesRoot {
            relative_path: relative.to_path_buf(),
            target: target.to_owned(),
        });
    }

    Ok(())
}
