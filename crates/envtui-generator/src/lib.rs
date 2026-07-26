use envtui_audit::{AuditSettings, detect_secret};
use envtui_core::EnvironmentEntry;
use envtui_parser::{ParseError, parse};
use std::{
    collections::{BTreeMap, HashSet},
    fs,
    io::{Read, Write},
    path::{Path, PathBuf},
};
use tempfile::NamedTempFile;
use thiserror::Error;

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ChangeKind {
    Added,
    Removed,
    Changed,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GenerationChange {
    pub key: String,
    pub kind: ChangeKind,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GenerationPreview {
    pub destination: PathBuf,
    pub content: String,
    pub changes: Vec<GenerationChange>,
}

#[derive(Debug, Error)]
pub enum GenerationError {
    #[error("source or destination escapes the project root: {0}")]
    OutsideRoot(PathBuf),
    #[error("destination is a symbolic link: {0}")]
    SymlinkDestination(PathBuf),
    #[error("destination exists; confirmation or --force is required: {0}")]
    Exists(PathBuf),
    #[error("backup already exists: {0}")]
    BackupExists(PathBuf),
    #[error("cannot read {path}: {source}")]
    Read {
        path: PathBuf,
        source: std::io::Error,
    },
    #[error("cannot parse {path}: {source}")]
    Parse { path: PathBuf, source: ParseError },
    #[error("cannot write {path}: {source}")]
    Write {
        path: PathBuf,
        source: std::io::Error,
    },
}

pub fn preview(
    project_root: &Path,
    sources: &[PathBuf],
    destination: &Path,
    settings: &AuditSettings,
) -> Result<GenerationPreview, GenerationError> {
    let root = fs::canonicalize(project_root).map_err(|source| GenerationError::Read {
        path: project_root.to_path_buf(),
        source,
    })?;
    let destination = contained_destination(&root, destination)?;
    let mut entries = Vec::new();
    let mut seen = HashSet::new();
    for source in sources {
        let source = if source.is_absolute() {
            source.clone()
        } else {
            root.join(source)
        };
        let source = fs::canonicalize(&source).map_err(|error| GenerationError::Read {
            path: source.clone(),
            source: error,
        })?;
        if !source.starts_with(&root) {
            return Err(GenerationError::OutsideRoot(source));
        }
        let bytes = fs::read(&source).map_err(|error| GenerationError::Read {
            path: source.clone(),
            source: error,
        })?;
        let parsed = parse(&source, &bytes).map_err(|error| GenerationError::Parse {
            path: source.clone(),
            source: error,
        })?;
        for entry in parsed.entries {
            if seen.insert(entry.key.clone()) {
                entries.push(entry);
            }
        }
    }
    let content = render(&entries, settings);
    let changes = compare_existing(&destination, &content)?;
    Ok(GenerationPreview {
        destination,
        content,
        changes,
    })
}

pub fn write_atomic(
    preview: &GenerationPreview,
    force: bool,
    backup: bool,
) -> Result<(), GenerationError> {
    let destination = &preview.destination;
    if fs::symlink_metadata(destination).is_ok_and(|metadata| metadata.file_type().is_symlink()) {
        return Err(GenerationError::SymlinkDestination(destination.clone()));
    }
    if destination.exists() && !force {
        return Err(GenerationError::Exists(destination.clone()));
    }
    if backup && destination.exists() {
        let backup_path = destination.with_extension(format!(
            "{}bak",
            destination
                .extension()
                .map(|extension| format!("{}.", extension.to_string_lossy()))
                .unwrap_or_default()
        ));
        if backup_path.exists() {
            return Err(GenerationError::BackupExists(backup_path));
        }
        fs::copy(destination, &backup_path).map_err(|source| GenerationError::Write {
            path: backup_path,
            source,
        })?;
    }
    let parent = destination
        .parent()
        .ok_or_else(|| GenerationError::OutsideRoot(destination.clone()))?;
    let permissions = fs::metadata(destination)
        .ok()
        .map(|metadata| metadata.permissions());
    let mut temporary = NamedTempFile::new_in(parent).map_err(|source| GenerationError::Write {
        path: destination.clone(),
        source,
    })?;
    if let Some(permissions) = permissions {
        temporary
            .as_file()
            .set_permissions(permissions)
            .map_err(|source| GenerationError::Write {
                path: destination.clone(),
                source,
            })?;
    }
    temporary
        .write_all(preview.content.as_bytes())
        .and_then(|_| temporary.as_file_mut().flush())
        .and_then(|_| temporary.as_file_mut().sync_all())
        .map_err(|source| GenerationError::Write {
            path: destination.clone(),
            source,
        })?;
    let result = if force {
        temporary.persist(destination)
    } else {
        temporary.persist_noclobber(destination)
    };
    result.map_err(|error| GenerationError::Write {
        path: destination.clone(),
        source: error.error,
    })?;
    Ok(())
}

fn contained_destination(root: &Path, destination: &Path) -> Result<PathBuf, GenerationError> {
    let destination = if destination.is_absolute() {
        destination.to_path_buf()
    } else {
        root.join(destination)
    };
    if fs::symlink_metadata(&destination).is_ok_and(|metadata| metadata.file_type().is_symlink()) {
        return Err(GenerationError::SymlinkDestination(destination));
    }
    let parent = destination
        .parent()
        .ok_or_else(|| GenerationError::OutsideRoot(destination.clone()))?;
    let parent = fs::canonicalize(parent).map_err(|source| GenerationError::Read {
        path: parent.to_path_buf(),
        source,
    })?;
    if !parent.starts_with(root) {
        return Err(GenerationError::OutsideRoot(destination));
    }
    let file_name = destination
        .file_name()
        .ok_or_else(|| GenerationError::OutsideRoot(destination.clone()))?;
    Ok(parent.join(file_name))
}

fn render(entries: &[EnvironmentEntry], settings: &AuditSettings) -> String {
    let mut output = String::new();
    for entry in entries {
        for comment in &entry.comments {
            if safe_comment(comment, settings) {
                output.push_str("# ");
                output.push_str(comment);
                output.push('\n');
            }
        }
        output.push_str(&entry.key);
        output.push('=');
        output.push_str(&placeholder(entry, settings));
        output.push('\n');
    }
    output
}

fn placeholder(entry: &EnvironmentEntry, settings: &AuditSettings) -> String {
    let key = entry.key.to_ascii_uppercase();
    if detect_secret(&entry.key, entry.value.expose(), settings).is_some()
        || key.ends_with("_TOKEN")
        || key.ends_with("_SECRET")
        || key.ends_with("_PASSWORD")
        || key.ends_with("_API_KEY")
        || entry.dynamic
    {
        return String::new();
    }
    if key.ends_with("_PORT")
        && entry
            .value
            .expose()
            .parse::<u16>()
            .is_ok_and(|port| port > 0)
    {
        return entry.value.expose().to_owned();
    }
    if key.ends_with("_HOST") {
        return "localhost".into();
    }
    if key == "DATABASE_URL" {
        return "postgresql://username:password@localhost:5432/database".into();
    }
    if key == "REDIS_URL" {
        return "redis://localhost:6379".into();
    }
    if key.ends_with("_URL") {
        return "https://example.invalid".into();
    }
    if key.ends_with("_ENABLED") {
        return "false".into();
    }
    match key.as_str() {
        "LOG_LEVEL" | "RUST_LOG" => "info".into(),
        "NODE_ENV" => "development".into(),
        _ => String::new(),
    }
}

fn safe_comment(comment: &str, settings: &AuditSettings) -> bool {
    !comment.contains('=')
        && !comment.contains("://")
        && !comment.contains("PRIVATE KEY")
        && comment.len() <= 160
        && !comment.chars().any(char::is_control)
        && detect_secret("COMMENT", comment, settings).is_none()
}

fn compare_existing(
    destination: &Path,
    generated: &str,
) -> Result<Vec<GenerationChange>, GenerationError> {
    let mut generated_map = BTreeMap::new();
    for line in generated.lines() {
        if let Some((key, value)) = line.split_once('=') {
            generated_map.insert(key.to_owned(), value.to_owned());
        }
    }
    let mut existing_map = BTreeMap::new();
    if destination.exists() {
        let mut bytes = Vec::new();
        fs::File::open(destination)
            .and_then(|mut file| file.read_to_end(&mut bytes))
            .map_err(|source| GenerationError::Read {
                path: destination.to_path_buf(),
                source,
            })?;
        let parsed = parse(destination, &bytes).map_err(|source| GenerationError::Parse {
            path: destination.to_path_buf(),
            source,
        })?;
        for entry in parsed.entries {
            existing_map.insert(entry.key, entry.value.expose().to_owned());
        }
    }
    let mut changes = Vec::new();
    for (key, generated_value) in &generated_map {
        let kind = match existing_map.get(key) {
            None => Some(ChangeKind::Added),
            Some(existing_value) if existing_value != generated_value => Some(ChangeKind::Changed),
            _ => None,
        };
        if let Some(kind) = kind {
            changes.push(GenerationChange {
                key: key.clone(),
                kind,
            });
        }
    }
    for key in existing_map.keys() {
        if !generated_map.contains_key(key) {
            changes.push(GenerationChange {
                key: key.clone(),
                kind: ChangeKind::Removed,
            });
        }
    }
    Ok(changes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use envtui_core::Baseline;
    use tempfile::tempdir;

    fn settings() -> AuditSettings {
        AuditSettings {
            baseline: Baseline::Auto,
            allowed_tracked_patterns: vec![],
            sensitive_key_fragments: vec!["SECRET".into(), "API_KEY".into()],
            known_token_prefixes: vec!["sk-".into()],
            entropy_threshold: 3.5,
            mask_prefix_chars: 4,
            mask_suffix_chars: 4,
        }
    }

    #[test]
    fn generated_example_never_copies_sensitive_values() {
        let dir = tempdir().unwrap();
        fs::write(
            dir.path().join(".env"),
            "# sk-comment-secret-that-must-not-copy\nOPENAI_API_KEY=sk-real-secret\nAPP_PORT=3000\n",
        )
        .unwrap();
        let preview = preview(
            dir.path(),
            &[PathBuf::from(".env")],
            Path::new(".env.example"),
            &settings(),
        )
        .unwrap();
        assert!(!preview.content.contains("sk-real-secret"));
        assert!(!preview.content.contains("sk-comment-secret"));
        assert!(preview.content.contains("APP_PORT=3000"));
        write_atomic(&preview, false, false).unwrap();
        assert_eq!(
            fs::read_to_string(dir.path().join(".env.example")).unwrap(),
            preview.content
        );
    }

    #[cfg(unix)]
    #[test]
    fn rejects_symlink_destination() {
        use std::os::unix::fs::symlink;
        let dir = tempdir().unwrap();
        fs::write(dir.path().join(".env"), "A=1").unwrap();
        let outside = tempdir().unwrap();
        symlink(
            outside.path().join("example"),
            dir.path().join(".env.example"),
        )
        .unwrap();
        assert!(matches!(
            preview(
                dir.path(),
                &[PathBuf::from(".env")],
                Path::new(".env.example"),
                &settings()
            ),
            Err(GenerationError::SymlinkDestination(_))
        ));
    }

    #[test]
    fn overwrite_requires_force_and_replaces_atomically() {
        let dir = tempdir().unwrap();
        fs::write(dir.path().join(".env"), "APP_PORT=3000").unwrap();
        fs::write(dir.path().join(".env.example"), "OLD=value\n").unwrap();
        let preview = preview(
            dir.path(),
            &[PathBuf::from(".env")],
            Path::new(".env.example"),
            &settings(),
        )
        .unwrap();
        assert!(matches!(
            write_atomic(&preview, false, false),
            Err(GenerationError::Exists(_))
        ));
        write_atomic(&preview, true, false).unwrap();
        assert_eq!(
            fs::read_to_string(dir.path().join(".env.example")).unwrap(),
            "APP_PORT=3000\n"
        );
    }
}
