use directories::ProjectDirs;
use envtui_core::{AuditSeverity, Project, ProjectId, ScanOptions, ScanReport};
use globset::Glob;
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    fs,
    io::Write,
    path::{Component, Path, PathBuf},
};
use tempfile::NamedTempFile;
use thiserror::Error;

pub const CONFIG_VERSION: u32 = 1;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    pub version: u32,
    pub projects: Vec<Project>,
    pub scan: ScanOptions,
    pub git: GitConfig,
    pub audit: AuditConfig,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            version: CONFIG_VERSION,
            projects: Vec::new(),
            scan: ScanOptions::default(),
            git: GitConfig::default(),
            audit: AuditConfig::default(),
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct GitConfig {
    pub allowed_tracked_patterns: Vec<String>,
}

impl Default for GitConfig {
    fn default() -> Self {
        Self {
            allowed_tracked_patterns: vec![
                ".env.example".into(),
                ".env.sample".into(),
                ".env.template".into(),
                ".env.*.example".into(),
            ],
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct AuditConfig {
    pub fail_on: AuditSeverity,
    pub sensitive_key_fragments: Vec<String>,
    pub known_token_prefixes: Vec<String>,
    pub entropy_threshold: f64,
    pub mask_prefix_chars: usize,
    pub mask_suffix_chars: usize,
}

impl Default for AuditConfig {
    fn default() -> Self {
        Self {
            fail_on: AuditSeverity::Error,
            sensitive_key_fragments: [
                "SECRET",
                "TOKEN",
                "PASSWORD",
                "PASSWD",
                "PRIVATE_KEY",
                "API_KEY",
                "ACCESS_KEY",
                "CLIENT_SECRET",
                "DATABASE_URL",
                "REDIS_URL",
                "AUTH",
                "CREDENTIAL",
            ]
            .iter()
            .map(|s| (*s).into())
            .collect(),
            known_token_prefixes: ["sk-", "sk-proj-", "ghp_", "github_pat_", "xoxb-", "AKIA"]
                .iter()
                .map(|s| (*s).into())
                .collect(),
            entropy_threshold: 3.5,
            mask_prefix_chars: 8,
            mask_suffix_chars: 4,
        }
    }
}

#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("cannot determine the platform configuration directory")]
    NoConfigDirectory,
    #[error("cannot read configuration {path}: {source}")]
    Read {
        path: PathBuf,
        source: std::io::Error,
    },
    #[error("invalid configuration {path}: {source}")]
    Parse {
        path: PathBuf,
        source: toml::de::Error,
    },
    #[error("cannot encode configuration: {0}")]
    Encode(#[from] toml::ser::Error),
    #[error("cannot encode cache: {0}")]
    CacheEncode(#[from] serde_json::Error),
    #[error("cannot write configuration {path}: {source}")]
    Write {
        path: PathBuf,
        source: std::io::Error,
    },
    #[error("invalid configuration: {0}")]
    Validation(String),
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct MetadataCache {
    pub version: u32,
    pub files: BTreeMap<String, CachedFileMetadata>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CachedFileMetadata {
    pub size: u64,
    pub modified_unix_nanos: u128,
    pub content_fingerprint: Option<String>,
}

pub fn record_scan_metadata(report: &ScanReport) -> Result<(), ConfigError> {
    let path = cache_path()?;
    let mut cache = match fs::read(&path) {
        Ok(bytes) => serde_json::from_slice::<MetadataCache>(&bytes).unwrap_or_default(),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => MetadataCache::default(),
        Err(source) => {
            return Err(ConfigError::Read {
                path: path.clone(),
                source,
            });
        }
    };
    cache.version = 1;
    for file in &report.files {
        if let Ok(metadata) = fs::metadata(&file.path) {
            let modified_unix_nanos = metadata
                .modified()
                .ok()
                .and_then(|modified| modified.duration_since(std::time::UNIX_EPOCH).ok())
                .map_or(0, |duration| duration.as_nanos());
            cache.files.insert(
                file.path.to_string_lossy().into_owned(),
                CachedFileMetadata {
                    size: metadata.len(),
                    modified_unix_nanos,
                    content_fingerprint: None,
                },
            );
        }
    }
    cache.files.retain(|path, cached| {
        fs::metadata(path).is_ok_and(|metadata| {
            let modified = metadata
                .modified()
                .ok()
                .and_then(|time| time.duration_since(std::time::UNIX_EPOCH).ok())
                .map_or(0, |duration| duration.as_nanos());
            metadata.len() == cached.size && modified == cached.modified_unix_nanos
        })
    });
    let parent = path
        .parent()
        .ok_or_else(|| ConfigError::Validation("cache path has no parent".into()))?;
    fs::create_dir_all(parent).map_err(|source| ConfigError::Write {
        path: path.clone(),
        source,
    })?;
    let mut temporary = NamedTempFile::new_in(parent).map_err(|source| ConfigError::Write {
        path: path.clone(),
        source,
    })?;
    temporary
        .write_all(&serde_json::to_vec_pretty(&cache)?)
        .and_then(|_| temporary.as_file_mut().sync_all())
        .map_err(|source| ConfigError::Write {
            path: path.clone(),
            source,
        })?;
    temporary
        .persist(&path)
        .map_err(|error| ConfigError::Write {
            path,
            source: error.error,
        })?;
    Ok(())
}

pub fn cache_status() -> Result<(usize, usize), ConfigError> {
    let path = cache_path()?;
    let bytes = match fs::read(&path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok((0, 0)),
        Err(source) => return Err(ConfigError::Read { path, source }),
    };
    let cache: MetadataCache = serde_json::from_slice(&bytes)?;
    let valid = cache
        .files
        .iter()
        .filter(|(path, cached)| {
            fs::metadata(path).is_ok_and(|metadata| {
                let modified = metadata
                    .modified()
                    .ok()
                    .and_then(|time| time.duration_since(std::time::UNIX_EPOCH).ok())
                    .map_or(0, |duration| duration.as_nanos());
                metadata.len() == cached.size && modified == cached.modified_unix_nanos
            })
        })
        .count();
    Ok((valid, cache.files.len().saturating_sub(valid)))
}

pub fn config_path() -> Result<PathBuf, ConfigError> {
    ProjectDirs::from("", "", "envtui")
        .map(|dirs| dirs.config_dir().join("config.toml"))
        .ok_or(ConfigError::NoConfigDirectory)
}

pub fn cache_path() -> Result<PathBuf, ConfigError> {
    ProjectDirs::from("", "", "envtui")
        .map(|dirs| dirs.cache_dir().join("cache-v1.json"))
        .ok_or(ConfigError::NoConfigDirectory)
}

pub fn log_path() -> Result<PathBuf, ConfigError> {
    ProjectDirs::from("", "", "envtui")
        .map(|dirs| dirs.cache_dir().join("envtui.log"))
        .ok_or(ConfigError::NoConfigDirectory)
}

pub fn load(path: Option<&Path>) -> Result<Config, ConfigError> {
    let explicit = path.is_some();
    let path = path.map(Path::to_path_buf).unwrap_or(config_path()?);
    let mut config = match fs::read_to_string(&path) {
        Ok(text) => toml::from_str(&text).map_err(|source| ConfigError::Parse {
            path: path.clone(),
            source,
        })?,
        Err(source) if !explicit && source.kind() == std::io::ErrorKind::NotFound => {
            Config::default()
        }
        Err(source) => return Err(ConfigError::Read { path, source }),
    };
    for project in &mut config.projects {
        if project.id.0.is_empty() {
            project.id = ProjectId::from_path(&project.path);
        }
    }
    validate(&config)?;
    Ok(config)
}

pub fn save(config: &Config, path: Option<&Path>) -> Result<(), ConfigError> {
    validate(config)?;
    let path = path.map(Path::to_path_buf).unwrap_or(config_path()?);
    let parent = path
        .parent()
        .ok_or_else(|| ConfigError::Validation("configuration path has no parent".into()))?;
    fs::create_dir_all(parent).map_err(|source| ConfigError::Write {
        path: path.clone(),
        source,
    })?;
    let mut temporary = NamedTempFile::new_in(parent).map_err(|source| ConfigError::Write {
        path: path.clone(),
        source,
    })?;
    temporary
        .write_all(toml::to_string_pretty(config)?.as_bytes())
        .and_then(|_| temporary.as_file_mut().sync_all())
        .map_err(|source| ConfigError::Write {
            path: path.clone(),
            source,
        })?;
    temporary
        .persist(&path)
        .map_err(|error| ConfigError::Write {
            path,
            source: error.error,
        })?;
    Ok(())
}

pub fn validate(config: &Config) -> Result<(), ConfigError> {
    if config.version != CONFIG_VERSION {
        return Err(ConfigError::Validation(format!(
            "unsupported version {}; expected {CONFIG_VERSION}",
            config.version
        )));
    }
    let limits = &config.scan;
    if !(1..=64).contains(&limits.max_depth)
        || !(1..=10_000).contains(&limits.max_candidate_files)
        || !(1..=64 * 1_048_576).contains(&limits.max_file_size_bytes)
        || !(1..=32).contains(&limits.max_concurrent_reads)
        || !(1..=1_073_741_824).contains(&limits.max_total_parsed_bytes)
    {
        return Err(ConfigError::Validation(
            "scan limits are outside their safe bounds".into(),
        ));
    }
    if !(1.0..=8.0).contains(&config.audit.entropy_threshold)
        || config.audit.mask_prefix_chars > 16
        || config.audit.mask_suffix_chars > 16
    {
        return Err(ConfigError::Validation(
            "secret detection settings are outside their safe bounds".into(),
        ));
    }
    let mut names = std::collections::BTreeSet::new();
    let mut ids = std::collections::BTreeSet::new();
    for project in &config.projects {
        if project.name.trim().is_empty() || !names.insert(project.name.clone()) {
            return Err(ConfigError::Validation(
                "project names must be non-empty and unique".into(),
            ));
        }
        if !ids.insert(project.id.clone()) {
            return Err(ConfigError::Validation(
                "project paths must be unique".into(),
            ));
        }
        for pattern in project.include.iter().chain(&project.exclude) {
            validate_relative_glob(pattern)?;
        }
    }
    for pattern in &config.git.allowed_tracked_patterns {
        validate_relative_glob(pattern)?;
    }
    Ok(())
}

pub fn validate_relative_glob(pattern: &str) -> Result<(), ConfigError> {
    let path = Path::new(pattern);
    if path.is_absolute()
        || path
            .components()
            .any(|part| matches!(part, Component::ParentDir | Component::Prefix(_)))
    {
        return Err(ConfigError::Validation(format!(
            "glob must stay inside the project root: {pattern}"
        )));
    }
    Glob::new(pattern)
        .map(|_| ())
        .map_err(|error| ConfigError::Validation(format!("invalid glob {pattern:?}: {error}")))
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Workspace {
    pub version: u32,
    pub projects: Vec<Project>,
    #[serde(default)]
    pub scan: ScanOptions,
}

pub fn load_workspace(path: &Path) -> Result<Workspace, ConfigError> {
    let text = fs::read_to_string(path).map_err(|source| ConfigError::Read {
        path: path.to_path_buf(),
        source,
    })?;
    let mut workspace: Workspace = toml::from_str(&text).map_err(|source| ConfigError::Parse {
        path: path.to_path_buf(),
        source,
    })?;
    if workspace.version != CONFIG_VERSION {
        return Err(ConfigError::Validation(
            "unsupported workspace version".into(),
        ));
    }
    for project in &mut workspace.projects {
        if project.id.0.is_empty() {
            project.id = ProjectId::from_path(&project.path);
        }
        for glob in project.include.iter().chain(&project.exclude) {
            validate_relative_glob(glob)?;
        }
    }
    Ok(workspace)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_escape_globs_and_bad_limits() {
        assert!(validate_relative_glob("../*.env").is_err());
        let mut config = Config::default();
        config.scan.max_depth = 0;
        assert!(validate(&config).is_err());
    }

    #[test]
    fn example_configuration_without_ids_parses() {
        let config: Config = toml::from_str(
            "version=1\n[[projects]]\nname='demo'\npath='/tmp/demo'\n[scan]\nmax_depth=8\n[scan.excluded_directories]\nnames=['.git','node_modules']",
        )
        .unwrap();
        assert_eq!(config.projects.len(), 1);
        assert_eq!(config.scan.excluded_directories.len(), 2);
    }
}
