use camino::Utf8Path;

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum IgnoreRule {
    Directory(&'static str),
    File(&'static str),
    Suffix(&'static str),
}

pub fn default_ignore_rules() -> Vec<IgnoreRule> {
    vec![
        IgnoreRule::Directory(".cordal"),
        IgnoreRule::Directory(".git"),
        IgnoreRule::Directory("node_modules"),
        IgnoreRule::Directory(".venv"),
        IgnoreRule::Directory("venv"),
        IgnoreRule::Directory("target"),
        IgnoreRule::Directory("dist"),
        IgnoreRule::Directory("build"),
        IgnoreRule::Directory(".next"),
        IgnoreRule::Directory(".nuxt"),
        IgnoreRule::Directory(".turbo"),
        IgnoreRule::Directory(".cache"),
        IgnoreRule::Directory(".gradle"),
        IgnoreRule::File(".cordal.toml"),
        IgnoreRule::File(".DS_Store"),
        IgnoreRule::File("Thumbs.db"),
        IgnoreRule::Suffix(".pyc"),
    ]
}

pub fn should_sync_relative_path(path: &Utf8Path, rules: &[IgnoreRule]) -> bool {
    should_sync_relative_path_with_patterns(path, rules, &[])
}

pub fn should_sync_relative_path_with_patterns(
    path: &Utf8Path,
    rules: &[IgnoreRule],
    patterns: &[String],
) -> bool {
    if path.is_absolute() {
        return false;
    }

    let components: Vec<&str> = path
        .as_str()
        .split('/')
        .filter(|component| !component.is_empty())
        .collect();
    if components.is_empty()
        || components
            .iter()
            .any(|component| *component == "." || *component == "..")
    {
        return false;
    }

    for component in &components {
        for rule in rules {
            match rule {
                IgnoreRule::Directory(name) | IgnoreRule::File(name) if component == name => {
                    return false;
                }
                IgnoreRule::Suffix(suffix) if component.ends_with(suffix) => return false,
                _ => {}
            }
        }
    }

    if patterns
        .iter()
        .any(|pattern| custom_ignore_matches(path.as_str(), pattern))
    {
        return false;
    }

    true
}

fn custom_ignore_matches(relative_path: &str, pattern: &str) -> bool {
    let normalized = pattern.replace('\\', "/");
    let pattern = normalized
        .trim()
        .trim_start_matches("./")
        .trim_end_matches('/');
    if pattern.is_empty()
        || pattern.starts_with('/')
        || pattern.starts_with('!')
        || pattern
            .split('/')
            .any(|component| component == "." || component == "..")
    {
        return false;
    }

    if let Some(prefix) = pattern.strip_suffix("/**") {
        return relative_path == prefix || relative_path.starts_with(&format!("{prefix}/"));
    }

    if pattern.contains('*') {
        if pattern.contains('/') {
            return glob_matches(pattern.as_bytes(), relative_path.as_bytes());
        }

        return relative_path
            .split('/')
            .any(|component| glob_matches(pattern.as_bytes(), component.as_bytes()));
    }

    if pattern.contains('/') {
        relative_path == pattern || relative_path.starts_with(&format!("{pattern}/"))
    } else {
        relative_path
            .split('/')
            .any(|component| component == pattern)
    }
}

fn glob_matches(pattern: &[u8], text: &[u8]) -> bool {
    if pattern.is_empty() {
        return text.is_empty();
    }

    if pattern.starts_with(b"**") {
        return glob_matches(&pattern[2..], text)
            || (!text.is_empty() && glob_matches(pattern, &text[1..]));
    }

    if pattern[0] == b'*' {
        return glob_matches(&pattern[1..], text)
            || (!text.is_empty() && text[0] != b'/' && glob_matches(pattern, &text[1..]));
    }

    !text.is_empty() && pattern[0] == text[0] && glob_matches(&pattern[1..], &text[1..])
}
