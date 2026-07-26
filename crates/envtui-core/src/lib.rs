use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};
use zeroize::Zeroizing;

#[derive(Clone, Debug, Default, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(transparent)]
pub struct ProjectId(pub String);

impl ProjectId {
    pub fn from_path(path: &Path) -> Self {
        let digest = Sha256::digest(path.as_os_str().to_string_lossy().as_bytes());
        Self(format!("{digest:x}")[..12].to_owned())
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Project {
    #[serde(default)]
    pub id: ProjectId,
    pub name: String,
    pub path: PathBuf,
    #[serde(default)]
    pub include: Vec<String>,
    #[serde(default)]
    pub exclude: Vec<String>,
}

impl Project {
    pub fn from_canonical_path(name: String, path: PathBuf) -> Self {
        Self {
            id: ProjectId::from_path(&path),
            name,
            path,
            include: Vec::new(),
            exclude: Vec::new(),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Serialize, Deserialize)]
pub enum EnvironmentFileKind {
    Local,
    Development,
    Test,
    Staging,
    Production,
    Example,
    Template,
    Ci,
    Docker,
    Other(String),
}

pub fn classify_environment(path: &Path) -> EnvironmentFileKind {
    let name = path.file_name().unwrap_or_default().to_string_lossy();
    if name.ends_with(".example") || matches!(name.as_ref(), ".env.sample") {
        return EnvironmentFileKind::Example;
    }
    match name.as_ref() {
        ".env" | ".env.local" => EnvironmentFileKind::Local,
        ".env.development" | ".env.development.local" => EnvironmentFileKind::Development,
        ".env.test" | ".env.testing" | ".env.test.local" => EnvironmentFileKind::Test,
        ".env.staging" | ".env.staging.local" => EnvironmentFileKind::Staging,
        ".env.production" | ".env.prod" | ".env.production.local" => {
            EnvironmentFileKind::Production
        }
        ".env.template" => EnvironmentFileKind::Template,
        ".env.ci" => EnvironmentFileKind::Ci,
        ".env.docker" => EnvironmentFileKind::Docker,
        _ => EnvironmentFileKind::Other(name.into_owned()),
    }
}

#[derive(Clone, Eq, PartialEq)]
pub struct SensitiveValue(Zeroizing<String>);

impl SensitiveValue {
    pub fn new(value: String) -> Self {
        Self(Zeroizing::new(value))
    }

    pub fn expose(&self) -> &str {
        &self.0
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }
}

impl fmt::Debug for SensitiveValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("<redacted>")
    }
}

#[derive(Clone, Eq, PartialEq)]
pub struct EnvironmentEntry {
    pub key: String,
    pub value: SensitiveValue,
    pub line: usize,
    pub quoted: bool,
    pub exported: bool,
    pub dynamic: bool,
    pub comments: Vec<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ParseDiagnostic {
    pub line: usize,
    pub message: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct EnvironmentFile {
    pub path: PathBuf,
    pub relative_path: PathBuf,
    pub kind: EnvironmentFileKind,
    pub size: u64,
    pub entries: Vec<EnvironmentEntrySummary>,
    pub diagnostics: Vec<ParseDiagnostic>,
    pub git: GitFileStatus,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct EnvironmentEntrySummary {
    pub key: String,
    pub line: usize,
    pub quoted: bool,
    pub exported: bool,
    pub dynamic: bool,
    pub empty: bool,
    pub value_length: usize,
    pub masked_preview: String,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize)]
pub struct GitFileStatus {
    pub in_repository: bool,
    pub committed: bool,
    pub staged: bool,
    pub tracked: bool,
    pub ignored: bool,
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
pub enum AuditSeverity {
    Info,
    Warning,
    Error,
    Critical,
}

impl AuditSeverity {
    pub fn rank(self) -> u8 {
        match self {
            Self::Info => 0,
            Self::Warning => 1,
            Self::Error => 2,
            Self::Critical => 3,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct AuditFinding {
    pub code: String,
    pub severity: AuditSeverity,
    pub project_id: ProjectId,
    pub file: Option<PathBuf>,
    pub line: Option<usize>,
    pub key: Option<String>,
    pub message: String,
    pub remediation: Option<String>,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize)]
pub struct EnvironmentMatrix {
    pub files: Vec<PathBuf>,
    pub rows: BTreeMap<String, BTreeSet<PathBuf>>,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Baseline {
    #[default]
    Auto,
    Union,
    Example,
    Majority,
    File(PathBuf),
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ScanOptions {
    pub max_depth: usize,
    pub max_candidate_files: usize,
    pub max_file_size_bytes: u64,
    pub max_concurrent_reads: usize,
    pub max_total_parsed_bytes: u64,
    pub follow_symlinks: bool,
    pub respect_gitignore: bool,
    #[serde(with = "excluded_directories_serde")]
    pub excluded_directories: Vec<String>,
}

impl Default for ScanOptions {
    fn default() -> Self {
        Self {
            max_depth: 8,
            max_candidate_files: 100,
            max_file_size_bytes: 1_048_576,
            max_concurrent_reads: 4,
            max_total_parsed_bytes: 16_777_216,
            follow_symlinks: false,
            respect_gitignore: true,
            excluded_directories: DEFAULT_EXCLUDED.iter().map(|s| (*s).into()).collect(),
        }
    }
}

pub const DEFAULT_EXCLUDED: &[&str] = &[
    ".git",
    ".hg",
    ".svn",
    "node_modules",
    "target",
    "dist",
    "build",
    ".next",
    ".nuxt",
    ".output",
    ".turbo",
    ".cache",
    ".parcel-cache",
    "coverage",
    "vendor",
    ".venv",
    "venv",
    "__pycache__",
    ".gradle",
    ".idea",
    ".vscode",
];

mod excluded_directories_serde {
    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Value {
        Table { names: Vec<String> },
        List(Vec<String>),
    }

    #[derive(Serialize)]
    struct Table<'a> {
        names: &'a [String],
    }

    pub fn serialize<S>(value: &[String], serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        Table { names: value }.serialize(serializer)
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<Vec<String>, D::Error>
    where
        D: Deserializer<'de>,
    {
        Ok(match Value::deserialize(deserializer)? {
            Value::Table { names } | Value::List(names) => names,
        })
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct ScanReport {
    pub project: Project,
    pub root: PathBuf,
    pub files: Vec<EnvironmentFile>,
    pub matrix: EnvironmentMatrix,
    pub findings: Vec<AuditFinding>,
    pub warnings: Vec<String>,
    pub incomplete: bool,
    pub parsed_bytes: u64,
}

#[derive(Clone, Debug, Default)]
pub struct CancellationToken(Arc<AtomicBool>);

impl CancellationToken {
    pub fn cancel(&self) {
        self.0.store(true, Ordering::Release);
    }

    pub fn is_cancelled(&self) -> bool {
        self.0.load(Ordering::Acquire)
    }
}

#[derive(Clone, Debug)]
pub enum ScanProgress {
    Discovering(usize),
    Parsing { completed: usize, total: usize },
    Auditing,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_compound_names() {
        assert_eq!(
            classify_environment(Path::new(".env.production.local")),
            EnvironmentFileKind::Production
        );
        assert_eq!(
            classify_environment(Path::new(".env.foo.example")),
            EnvironmentFileKind::Example
        );
    }

    #[test]
    fn sensitive_debug_is_redacted() {
        let value = SensitiveValue::new("never-print-me".into());
        assert_eq!(format!("{value:?}"), "<redacted>");
    }
}
