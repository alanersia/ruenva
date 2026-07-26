use envtui_core::{CancellationToken, Project, ScanOptions};
use globset::{Glob, GlobSet, GlobSetBuilder};
use ignore::{WalkBuilder, overrides::OverrideBuilder};
use std::{
    collections::HashSet,
    env, fs,
    path::{Path, PathBuf},
    sync::Arc,
};
use thiserror::Error;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CandidateFile {
    pub path: PathBuf,
    pub relative_path: PathBuf,
    pub size: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DiscoveryReport {
    pub root: PathBuf,
    pub candidates: Vec<CandidateFile>,
    pub warnings: Vec<String>,
    pub incomplete: bool,
}

#[derive(Debug, Error)]
pub enum DiscoveryError {
    #[error("project root does not exist: {0}")]
    Missing(PathBuf),
    #[error("project root is not a directory: {0}")]
    NotDirectory(PathBuf),
    #[error("filesystem roots cannot be scanned: {0}")]
    FilesystemRoot(PathBuf),
    #[error("cannot canonicalize project root {path}: {source}")]
    Canonicalize {
        path: PathBuf,
        source: std::io::Error,
    },
    #[error("invalid project glob {pattern:?}: {message}")]
    InvalidGlob { pattern: String, message: String },
}

pub fn validate_root(path: &Path) -> Result<(PathBuf, Vec<String>), DiscoveryError> {
    if !path.exists() {
        return Err(DiscoveryError::Missing(path.to_path_buf()));
    }
    if !path.is_dir() {
        return Err(DiscoveryError::NotDirectory(path.to_path_buf()));
    }
    let root = fs::canonicalize(path).map_err(|source| DiscoveryError::Canonicalize {
        path: path.to_path_buf(),
        source,
    })?;
    if root.parent().is_none() {
        return Err(DiscoveryError::FilesystemRoot(root));
    }
    let mut warnings = Vec::new();
    if env::home_dir()
        .and_then(|home| fs::canonicalize(home).ok())
        .is_some_and(|home| home == root)
    {
        warnings.push("the explicitly selected project root is the entire home directory".into());
    }
    Ok((root, warnings))
}

pub fn discover(
    project: &Project,
    options: &ScanOptions,
    cancellation: &CancellationToken,
) -> Result<DiscoveryReport, DiscoveryError> {
    let (root, mut warnings) = validate_root(&project.path)?;
    let includes = compile_globs(&project.include)?;
    let excludes = compile_globs(&project.exclude)?;
    let mut overrides = OverrideBuilder::new(&root);
    for pattern in ["**/.env", "**/.env.*"]
        .into_iter()
        .chain(project.include.iter().map(String::as_str))
    {
        overrides
            .add(pattern)
            .map_err(|error| DiscoveryError::InvalidGlob {
                pattern: pattern.into(),
                message: error.to_string(),
            })?;
    }
    let overrides = overrides
        .build()
        .map_err(|error| DiscoveryError::InvalidGlob {
            pattern: project.include.join(", "),
            message: error.to_string(),
        })?;
    let hard_excluded: Arc<HashSet<String>> =
        Arc::new(options.excluded_directories.iter().cloned().collect());
    let containment_root = root.clone();
    let excluded = Arc::clone(&hard_excluded);
    let follow = options.follow_symlinks;

    let mut builder = WalkBuilder::new(&root);
    builder
        .hidden(false)
        .follow_links(follow)
        .max_depth(Some(options.max_depth))
        .sort_by_file_name(|left, right| left.cmp(right))
        .git_ignore(options.respect_gitignore)
        .git_global(options.respect_gitignore)
        .git_exclude(options.respect_gitignore)
        .ignore(options.respect_gitignore)
        .overrides(overrides)
        .filter_entry(move |entry| {
            if entry.depth() > 0
                && entry.file_type().is_some_and(|kind| kind.is_dir())
                && excluded.contains(&entry.file_name().to_string_lossy().into_owned())
            {
                return false;
            }
            !follow
                || !entry.path().is_symlink()
                || fs::canonicalize(entry.path())
                    .is_ok_and(|resolved| resolved.starts_with(&containment_root))
        });

    let mut candidates = Vec::new();
    let mut incomplete = false;
    let mut depth_warned = false;
    for result in builder.build() {
        if cancellation.is_cancelled() {
            warnings.push("scan cancelled during discovery".into());
            incomplete = true;
            break;
        }
        let entry = match result {
            Ok(entry) => entry,
            Err(error) => {
                warnings.push(format!("path skipped during discovery: {error}"));
                incomplete = true;
                continue;
            }
        };
        if entry.file_type().is_some_and(|kind| kind.is_dir())
            && entry.depth() == options.max_depth
            && !depth_warned
        {
            warnings.push(format!(
                "traversal depth limit {} reached",
                options.max_depth
            ));
            incomplete = true;
            depth_warned = true;
        }
        if !entry.file_type().is_some_and(|kind| kind.is_file()) {
            continue;
        }
        let path = entry.path();
        let relative = match path.strip_prefix(&root) {
            Ok(relative) => relative,
            Err(_) => {
                warnings.push("a discovered path escaped the project root".into());
                incomplete = true;
                continue;
            }
        };
        if excludes.is_match(relative)
            || !(is_default_candidate(relative) || includes.is_match(relative))
        {
            continue;
        }
        let canonical = match fs::canonicalize(path) {
            Ok(path) if path.starts_with(&root) => path,
            _ => {
                warnings.push(format!(
                    "candidate outside project root skipped: {}",
                    relative.display()
                ));
                incomplete = true;
                continue;
            }
        };
        let metadata = match fs::metadata(&canonical) {
            Ok(metadata) => metadata,
            Err(error) => {
                warnings.push(format!("cannot inspect {}: {error}", relative.display()));
                incomplete = true;
                continue;
            }
        };
        if metadata.len() > options.max_file_size_bytes {
            warnings.push(format!(
                "{} exceeds the {} byte file-size limit",
                relative.display(),
                options.max_file_size_bytes
            ));
            incomplete = true;
            continue;
        }
        if candidates.len() == options.max_candidate_files {
            warnings.push(format!(
                "candidate limit {} reached",
                options.max_candidate_files
            ));
            incomplete = true;
            break;
        }
        candidates.push(CandidateFile {
            path: canonical,
            relative_path: relative.to_path_buf(),
            size: metadata.len(),
        });
    }
    Ok(DiscoveryReport {
        root,
        candidates,
        warnings,
        incomplete,
    })
}

fn compile_globs(patterns: &[String]) -> Result<GlobSet, DiscoveryError> {
    let mut builder = GlobSetBuilder::new();
    for pattern in patterns {
        let glob = Glob::new(pattern).map_err(|error| DiscoveryError::InvalidGlob {
            pattern: pattern.clone(),
            message: error.to_string(),
        })?;
        builder.add(glob);
    }
    builder
        .build()
        .map_err(|error| DiscoveryError::InvalidGlob {
            pattern: patterns.join(", "),
            message: error.to_string(),
        })
}

fn is_default_candidate(path: &Path) -> bool {
    let name = path.file_name().unwrap_or_default().to_string_lossy();
    name == ".env" || name.starts_with(".env.")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use tempfile::tempdir;

    #[test]
    fn stays_scoped_and_skips_hard_exclusions() {
        let dir = tempdir().unwrap();
        fs::write(dir.path().join(".gitignore"), ".env\n").unwrap();
        fs::write(dir.path().join(".env"), "A=1").unwrap();
        fs::create_dir(dir.path().join("node_modules")).unwrap();
        fs::write(dir.path().join("node_modules/.env"), "NO=1").unwrap();
        let project =
            Project::from_canonical_path("test".into(), fs::canonicalize(dir.path()).unwrap());
        let report = discover(
            &project,
            &ScanOptions::default(),
            &CancellationToken::default(),
        )
        .unwrap();
        assert_eq!(report.candidates.len(), 1);
        assert_eq!(report.candidates[0].relative_path, Path::new(".env"));
    }

    #[test]
    fn rejects_filesystem_root() {
        let root = Path::new(std::path::MAIN_SEPARATOR_STR);
        assert!(matches!(
            validate_root(root),
            Err(DiscoveryError::FilesystemRoot(_))
        ));
    }

    #[cfg(unix)]
    #[test]
    fn following_symlinks_still_rejects_outside_targets() {
        use std::os::unix::fs::symlink;
        let root = tempdir().unwrap();
        let outside = tempdir().unwrap();
        fs::write(outside.path().join(".env"), "OUTSIDE=1").unwrap();
        symlink(outside.path(), root.path().join("linked")).unwrap();
        let project =
            Project::from_canonical_path("test".into(), fs::canonicalize(root.path()).unwrap());
        let options = ScanOptions {
            follow_symlinks: true,
            ..ScanOptions::default()
        };
        let report = discover(&project, &options, &CancellationToken::default()).unwrap();
        assert!(report.candidates.is_empty());
    }
}
