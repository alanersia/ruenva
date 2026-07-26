use envtui_core::GitFileStatus;
use git2::{ErrorCode, Repository};
use globset::{Glob, GlobSet, GlobSetBuilder};
use std::path::{Path, PathBuf};
use thiserror::Error;

pub fn libgit2_version() -> String {
    let (major, minor, revision) = git2::Version::get().libgit2_version();
    format!("{major}.{minor}.{revision}")
}

#[derive(Debug, Error)]
pub enum GitError {
    #[error("Git repository operation failed: {0}")]
    Git(#[from] git2::Error),
    #[error("Git repository has no working tree")]
    NoWorkTree,
    #[error("file is outside the Git working tree: {0}")]
    OutsideRepository(PathBuf),
    #[error("invalid allowed tracked pattern {0:?}")]
    InvalidPattern(String),
}

pub struct GitInspector {
    repository: Option<Repository>,
    root: Option<PathBuf>,
    allowed: GlobSet,
}

impl GitInspector {
    pub fn discover(project_root: &Path, allowed_patterns: &[String]) -> Result<Self, GitError> {
        let allowed = compile(allowed_patterns)?;
        let repository = match Repository::discover(project_root) {
            Ok(repository) => Some(repository),
            Err(error) if error.code() == ErrorCode::NotFound => None,
            Err(error) => return Err(error.into()),
        };
        let root = repository
            .as_ref()
            .and_then(Repository::workdir)
            .map(Path::to_path_buf);
        Ok(Self {
            repository,
            root,
            allowed,
        })
    }

    pub fn repository_root(&self) -> Option<&Path> {
        self.root.as_deref()
    }

    pub fn inspect(&self, path: &Path) -> Result<GitFileStatus, GitError> {
        let Some(repository) = &self.repository else {
            return Ok(GitFileStatus::default());
        };
        let root = self.root.as_deref().ok_or(GitError::NoWorkTree)?;
        let relative = path
            .strip_prefix(root)
            .map_err(|_| GitError::OutsideRepository(path.to_path_buf()))?;
        let index = repository.index()?;
        let index_entry = index.get_path(relative, 0);
        let head_entry = repository
            .head()
            .ok()
            .and_then(|head| head.peel_to_tree().ok())
            .and_then(|tree| tree.get_path(relative).ok().map(|entry| entry.id()));
        let staged = match (index_entry.as_ref(), head_entry.as_ref()) {
            (Some(index_entry), Some(head_id)) => index_entry.id != *head_id,
            (Some(_), None) => true,
            _ => false,
        };
        Ok(GitFileStatus {
            in_repository: true,
            committed: head_entry.is_some(),
            staged,
            tracked: index_entry.is_some() || head_entry.is_some(),
            ignored: repository.status_should_ignore(relative)?,
        })
    }

    pub fn tracked_allowed(&self, project_relative_path: &Path) -> bool {
        self.allowed.is_match(project_relative_path)
    }
}

fn compile(patterns: &[String]) -> Result<GlobSet, GitError> {
    let mut builder = GlobSetBuilder::new();
    for pattern in patterns {
        builder.add(Glob::new(pattern).map_err(|_| GitError::InvalidPattern(pattern.clone()))?);
    }
    builder
        .build()
        .map_err(|_| GitError::InvalidPattern(patterns.join(", ")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use tempfile::tempdir;

    #[test]
    fn detects_tracked_and_ignored_files() {
        let dir = tempdir().unwrap();
        let repo = Repository::init(dir.path()).unwrap();
        fs::write(dir.path().join(".gitignore"), ".env\n").unwrap();
        fs::write(dir.path().join(".env"), "SECRET=x").unwrap();
        fs::write(dir.path().join(".env.example"), "SECRET=").unwrap();
        let mut index = repo.index().unwrap();
        index.add_path(Path::new(".env.example")).unwrap();
        index.write().unwrap();
        let inspector = GitInspector::discover(
            dir.path(),
            &[".env.example".into(), ".env.*.example".into()],
        )
        .unwrap();
        assert!(inspector.inspect(&dir.path().join(".env")).unwrap().ignored);
        assert!(
            inspector
                .inspect(&dir.path().join(".env.example"))
                .unwrap()
                .tracked
        );
        assert!(inspector.tracked_allowed(Path::new(".env.example")));
    }
}
