use envtui_core::{
    AuditFinding, AuditSeverity, Baseline, CancellationToken, EnvironmentEntrySummary,
    EnvironmentFile, EnvironmentFileKind, EnvironmentMatrix, Project, ScanOptions, ScanProgress,
    ScanReport, classify_environment,
};
use envtui_discovery::{CandidateFile, DiscoveryError, discover};
use envtui_git::{GitError, GitInspector};
use envtui_parser::{ParsedFile, parse};
use regex::Regex;
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    fs,
    path::{Path, PathBuf},
    sync::{Arc, LazyLock, Mutex, mpsc},
    thread,
};
use strsim::damerau_levenshtein;
use thiserror::Error;
use tracing::info;

#[derive(Clone, Debug)]
pub struct AuditSettings {
    pub baseline: Baseline,
    pub allowed_tracked_patterns: Vec<String>,
    pub sensitive_key_fragments: Vec<String>,
    pub known_token_prefixes: Vec<String>,
    pub entropy_threshold: f64,
    pub mask_prefix_chars: usize,
    pub mask_suffix_chars: usize,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SecretDetection {
    pub detection_type: &'static str,
    pub masked_preview: String,
    pub fingerprint: String,
    pub length: usize,
}

#[derive(Debug, Error)]
pub enum AuditError {
    #[error(transparent)]
    Discovery(#[from] DiscoveryError),
    #[error(transparent)]
    Git(#[from] GitError),
    #[error("scan worker failed")]
    WorkerFailed,
}

struct ParsedCandidate {
    candidate: CandidateFile,
    parsed: ParsedFile,
}

pub fn scan_project<F>(
    project: &Project,
    scan_options: &ScanOptions,
    settings: &AuditSettings,
    cancellation: &CancellationToken,
    progress: F,
) -> Result<ScanReport, AuditError>
where
    F: Fn(ScanProgress),
{
    let started = std::time::Instant::now();
    progress(ScanProgress::Discovering(0));
    let discovery = discover(project, scan_options, cancellation)?;
    progress(ScanProgress::Discovering(discovery.candidates.len()));

    let mut selected = Vec::new();
    let mut parsed_bytes = 0_u64;
    let mut warnings = discovery.warnings;
    let mut incomplete = discovery.incomplete;
    for candidate in discovery.candidates {
        if parsed_bytes.saturating_add(candidate.size) > scan_options.max_total_parsed_bytes {
            warnings.push(format!(
                "total parsed-byte limit {} reached",
                scan_options.max_total_parsed_bytes
            ));
            incomplete = true;
            break;
        }
        parsed_bytes += candidate.size;
        selected.push(candidate);
    }

    let total = selected.len();
    let worker_count = scan_options.max_concurrent_reads.min(total.max(1));
    let (job_tx, job_rx) = mpsc::sync_channel::<CandidateFile>(total.max(1));
    let (result_tx, result_rx) =
        mpsc::sync_channel::<Result<ParsedCandidate, String>>((worker_count * 2).max(1));
    let shared_rx = Arc::new(Mutex::new(job_rx));
    let mut workers = Vec::new();
    for _ in 0..worker_count {
        let jobs = Arc::clone(&shared_rx);
        let results = result_tx.clone();
        let root = discovery.root.clone();
        let cancellation = cancellation.clone();
        let max_size = scan_options.max_file_size_bytes;
        workers.push(thread::spawn(move || {
            loop {
                let job = match jobs.lock().expect("job receiver poisoned").recv() {
                    Ok(job) => job,
                    Err(_) => break,
                };
                if cancellation.is_cancelled() {
                    let _ = results.send(Err("scan cancelled".into()));
                    continue;
                }
                let outcome = read_and_parse(job, &root, max_size);
                if results.send(outcome).is_err() {
                    break;
                }
            }
        }));
    }
    drop(result_tx);
    for candidate in selected {
        if job_tx.send(candidate).is_err() {
            return Err(AuditError::WorkerFailed);
        }
    }
    drop(job_tx);

    let mut parsed = Vec::new();
    for completed in 1..=total {
        match result_rx.recv().map_err(|_| AuditError::WorkerFailed)? {
            Ok(file) => parsed.push(file),
            Err(message) => {
                warnings.push(message);
                incomplete = true;
            }
        }
        progress(ScanProgress::Parsing { completed, total });
    }
    for worker in workers {
        worker.join().map_err(|_| AuditError::WorkerFailed)?;
    }
    parsed.sort_by(|left, right| {
        left.candidate
            .relative_path
            .cmp(&right.candidate.relative_path)
    });
    if cancellation.is_cancelled() {
        incomplete = true;
    }

    progress(ScanProgress::Auditing);
    let git = GitInspector::discover(&discovery.root, &settings.allowed_tracked_patterns)?;
    let matrix = build_matrix(&parsed);
    let mut findings = audit_entries(project, &parsed, &matrix, settings);
    let mut files = Vec::new();
    for item in &parsed {
        let status = git.inspect(&item.candidate.path)?;
        audit_git(
            project,
            item,
            status,
            git.tracked_allowed(&item.candidate.relative_path),
            settings,
            &mut findings,
        );
        files.push(EnvironmentFile {
            path: item.candidate.path.clone(),
            relative_path: item.candidate.relative_path.clone(),
            kind: classify_environment(&item.candidate.relative_path),
            size: item.candidate.size,
            entries: item
                .parsed
                .entries
                .iter()
                .map(|entry| EnvironmentEntrySummary {
                    key: entry.key.clone(),
                    line: entry.line,
                    quoted: entry.quoted,
                    exported: entry.exported,
                    dynamic: entry.dynamic,
                    empty: entry.value.is_empty(),
                    value_length: entry.value.len(),
                    masked_preview: mask_value(
                        entry.value.expose(),
                        settings.mask_prefix_chars,
                        settings.mask_suffix_chars,
                    ),
                })
                .collect(),
            diagnostics: item.parsed.diagnostics.clone(),
            git: status,
        });
    }
    findings.sort_by(|left, right| {
        (left.severity, &left.code, &left.file, left.line, &left.key)
            .cmp(&(
                right.severity,
                &right.code,
                &right.file,
                right.line,
                &right.key,
            ))
            .reverse()
    });
    info!(
        project_id = %project.id.0,
        file_count = files.len(),
        warning_count = warnings.len(),
        elapsed_ms = started.elapsed().as_millis(),
        "project scan completed"
    );
    Ok(ScanReport {
        project: project.clone(),
        root: discovery.root,
        files,
        matrix,
        findings,
        warnings,
        incomplete,
        parsed_bytes,
    })
}

fn read_and_parse(
    candidate: CandidateFile,
    root: &Path,
    max_size: u64,
) -> Result<ParsedCandidate, String> {
    let canonical = fs::canonicalize(&candidate.path).map_err(|error| {
        format!(
            "cannot resolve {}: {error}",
            candidate.relative_path.display()
        )
    })?;
    if !canonical.starts_with(root) {
        return Err(format!(
            "candidate escaped project root: {}",
            candidate.relative_path.display()
        ));
    }
    let metadata = fs::metadata(&canonical).map_err(|error| {
        format!(
            "cannot inspect {}: {error}",
            candidate.relative_path.display()
        )
    })?;
    if metadata.len() > max_size {
        return Err(format!(
            "{} changed and now exceeds the file-size limit",
            candidate.relative_path.display()
        ));
    }
    let bytes = fs::read(&canonical)
        .map_err(|error| format!("cannot read {}: {error}", candidate.relative_path.display()))?;
    let parsed = parse(&candidate.relative_path, &bytes).map_err(|error| error.to_string())?;
    Ok(ParsedCandidate { candidate, parsed })
}

fn build_matrix(files: &[ParsedCandidate]) -> EnvironmentMatrix {
    let mut matrix = EnvironmentMatrix {
        files: files
            .iter()
            .map(|file| file.candidate.relative_path.clone())
            .collect(),
        rows: BTreeMap::new(),
    };
    for file in files {
        for entry in &file.parsed.entries {
            matrix
                .rows
                .entry(entry.key.clone())
                .or_default()
                .insert(file.candidate.relative_path.clone());
        }
    }
    matrix
}

fn audit_entries(
    project: &Project,
    files: &[ParsedCandidate],
    matrix: &EnvironmentMatrix,
    settings: &AuditSettings,
) -> Vec<AuditFinding> {
    let mut findings = Vec::new();
    let baseline = baseline_keys(files, matrix, &settings.baseline);
    let example_keys: BTreeSet<&str> = files
        .iter()
        .filter(|file| {
            classify_environment(&file.candidate.relative_path) == EnvironmentFileKind::Example
        })
        .flat_map(|file| file.parsed.entries.iter().map(|entry| entry.key.as_str()))
        .collect();

    for file in files {
        let path = &file.candidate.relative_path;
        let kind = classify_environment(path);
        let keys: BTreeSet<&str> = file
            .parsed
            .entries
            .iter()
            .map(|entry| entry.key.as_str())
            .collect();
        let mut occurrences: HashMap<&str, Vec<usize>> = HashMap::new();
        for entry in &file.parsed.entries {
            occurrences.entry(&entry.key).or_default().push(entry.line);
            if entry.value.is_empty()
                && baseline.contains(&entry.key)
                && !matches!(
                    kind,
                    EnvironmentFileKind::Example | EnvironmentFileKind::Template
                )
            {
                findings.push(finding(
                    project,
                    "ENV006_EMPTY_VALUE",
                    AuditSeverity::Warning,
                    Some(path),
                    Some(entry.line),
                    Some(&entry.key),
                    "Required runtime key has an empty value",
                    Some("Set the value locally without committing it"),
                ));
            }
            if !matches!(
                kind,
                EnvironmentFileKind::Example | EnvironmentFileKind::Template
            ) && !example_keys.is_empty()
                && !example_keys.contains(entry.key.as_str())
            {
                findings.push(finding(
                    project,
                    "ENV005_EXAMPLE_OUT_OF_SYNC",
                    AuditSeverity::Warning,
                    Some(path),
                    Some(entry.line),
                    Some(&entry.key),
                    "Runtime key is absent from example files",
                    Some("Add the key with a safe placeholder to .env.example"),
                ));
            }
        }
        for (key, lines) in occurrences {
            if lines.len() > 1 {
                findings.push(finding(
                    project,
                    "ENV002_DUPLICATE_KEY",
                    AuditSeverity::Warning,
                    Some(path),
                    lines.get(1).copied(),
                    Some(key),
                    "Key occurs more than once in this file",
                    Some("Keep one authoritative occurrence"),
                ));
            }
        }
        for key in &baseline {
            if !keys.contains(key.as_str()) {
                findings.push(finding(
                    project,
                    "ENV001_MISSING_KEY",
                    AuditSeverity::Warning,
                    Some(path),
                    None,
                    Some(key),
                    "Baseline key is missing from this environment file",
                    Some("Add the key or select a more appropriate baseline"),
                ));
            }
        }
    }
    for (key, present) in &matrix.rows {
        if present.len() == 1 && matrix.files.len() > 1 {
            findings.push(finding(
                project,
                "ENV008_SINGLE_ENV_KEY",
                AuditSeverity::Info,
                present.iter().next(),
                None,
                Some(key),
                "Key exists in only one environment file",
                None,
            ));
        }
    }
    audit_typos_and_case(project, matrix, &mut findings);
    findings
}

fn baseline_keys(
    files: &[ParsedCandidate],
    matrix: &EnvironmentMatrix,
    baseline: &Baseline,
) -> BTreeSet<String> {
    let selected: Vec<&ParsedCandidate> = match baseline {
        Baseline::Auto | Baseline::Example => files
            .iter()
            .filter(|file| {
                classify_environment(&file.candidate.relative_path) == EnvironmentFileKind::Example
            })
            .collect(),
        Baseline::File(path) => files
            .iter()
            .filter(|file| &file.candidate.relative_path == path)
            .collect(),
        Baseline::Union | Baseline::Majority => Vec::new(),
    };
    if matches!(baseline, Baseline::Majority) {
        return matrix
            .rows
            .iter()
            .filter(|(_, files)| files.len() * 2 > matrix.files.len())
            .map(|(key, _)| key.clone())
            .collect();
    }
    if matches!(baseline, Baseline::Union)
        || (matches!(baseline, Baseline::Auto) && selected.is_empty())
    {
        return matrix.rows.keys().cloned().collect();
    }
    selected
        .into_iter()
        .flat_map(|file| file.parsed.entries.iter().map(|entry| entry.key.clone()))
        .collect()
}

fn audit_typos_and_case(
    project: &Project,
    matrix: &EnvironmentMatrix,
    findings: &mut Vec<AuditFinding>,
) {
    let keys: Vec<&String> = matrix.rows.keys().collect();
    for (index, left) in keys.iter().enumerate() {
        if left.len() < 5 {
            continue;
        }
        for right in keys.iter().skip(index + 1) {
            if right.len() < 5 {
                continue;
            }
            let normalized_left = left.replace('-', "_").to_ascii_uppercase();
            let normalized_right = right.replace('-', "_").to_ascii_uppercase();
            if normalized_left == normalized_right {
                findings.push(finding(
                    project,
                    "ENV009_INCONSISTENT_KEY_CASE",
                    AuditSeverity::Warning,
                    matrix.rows.get(*right).and_then(|set| set.iter().next()),
                    None,
                    Some(right),
                    &format!("Key naming differs from {left}"),
                    Some("Use one uppercase underscore spelling"),
                ));
                continue;
            }
            let distance = damerau_levenshtein(&normalized_left, &normalized_right);
            let threshold =
                usize::from(normalized_left.len().max(normalized_right.len()) >= 12) + 1;
            if distance <= threshold {
                findings.push(finding(
                    project,
                    "ENV007_KEY_TYPO",
                    AuditSeverity::Warning,
                    matrix.rows.get(*right).and_then(|set| set.iter().next()),
                    None,
                    Some(right),
                    &format!("Possible typo; similar key: {left}"),
                    Some("Review the spelling; envtui never renames keys"),
                ));
            }
        }
    }
}

fn audit_git(
    project: &Project,
    file: &ParsedCandidate,
    status: envtui_core::GitFileStatus,
    allowed: bool,
    settings: &AuditSettings,
    findings: &mut Vec<AuditFinding>,
) {
    let path = &file.candidate.relative_path;
    let kind = classify_environment(path);
    let runtime = !matches!(
        kind,
        EnvironmentFileKind::Example | EnvironmentFileKind::Template
    );
    if status.in_repository && runtime && !status.ignored {
        findings.push(finding(
            project,
            "ENV004_NOT_GITIGNORED",
            AuditSeverity::Error,
            Some(path),
            None,
            None,
            "Runtime environment file is not ignored by Git",
            Some("Add a sufficiently broad ignore rule after reviewing repository policy"),
        ));
    }
    if status.tracked && runtime && !allowed {
        findings.push(finding(
            project,
            "ENV010_TRACKED_RUNTIME_FILE",
            AuditSeverity::Error,
            Some(path),
            None,
            None,
            "Runtime environment file is tracked by Git",
            Some("Remove it from tracking after preserving required local data"),
        ));
    }
    if status.ignored && matches!(kind, EnvironmentFileKind::Example) {
        findings.push(finding(
            project,
            "ENV011_EXAMPLE_IGNORED",
            AuditSeverity::Warning,
            Some(path),
            None,
            None,
            "Example environment file is ignored by Git",
            Some("Narrow the ignore rule so safe examples can be tracked"),
        ));
    }
    for entry in &file.parsed.entries {
        if matches!(
            kind,
            EnvironmentFileKind::Example | EnvironmentFileKind::Template
        ) && safe_example_value(&entry.key, entry.value.expose())
        {
            continue;
        }
        if let Some(detection) = detect_secret(&entry.key, entry.value.expose(), settings) {
            let (code, severity) = if status.tracked {
                ("ENV003_SECRET_IN_TRACKED_FILE", AuditSeverity::Critical)
            } else {
                ("ENV012_SECRET_LIKE_VALUE", AuditSeverity::Warning)
            };
            findings.push(finding(
                project,
                code,
                severity,
                Some(path),
                Some(entry.line),
                Some(&entry.key),
                &format!(
                    "Potential secret-like value detected ({}, {}, fingerprint {})",
                    detection.detection_type, detection.masked_preview, detection.fingerprint
                ),
                Some("Replace the value, rotate it if exposed, and review Git history"),
            ));
        }
    }
}

pub fn detect_secret(key: &str, value: &str, settings: &AuditSettings) -> Option<SecretDetection> {
    if value.is_empty() || matches!(value, "changeme" | "example" | "development" | "localhost") {
        return None;
    }
    let upper_key = key.to_ascii_uppercase();
    let key_sensitive = settings
        .sensitive_key_fragments
        .iter()
        .any(|fragment| upper_key.contains(&fragment.to_ascii_uppercase()));
    let detection_type = if value.contains("-----BEGIN ") && value.contains("PRIVATE KEY-----") {
        Some("private-key-header")
    } else if settings
        .known_token_prefixes
        .iter()
        .any(|prefix| value.starts_with(prefix))
    {
        Some("known-token-prefix")
    } else if is_jwt(value) {
        Some("jwt-like")
    } else if credentialed_url(value) {
        Some("credentialed-url")
    } else if key_sensitive
        && value.len() >= 8
        && !(upper_key.ends_with("_URL") && value.contains("://"))
    {
        Some("sensitive-key-name")
    } else if value.len() >= 24 && shannon_entropy(value) >= settings.entropy_threshold {
        Some("high-entropy-string")
    } else {
        None
    }?;
    Some(SecretDetection {
        detection_type,
        masked_preview: mask_value(
            value,
            settings.mask_prefix_chars,
            settings.mask_suffix_chars,
        ),
        fingerprint: fingerprint(value),
        length: value.len(),
    })
}

fn safe_example_value(key: &str, value: &str) -> bool {
    let key = key.to_ascii_uppercase();
    value.is_empty()
        || (key == "DATABASE_URL"
            && value == "postgresql://username:password@localhost:5432/database")
        || (key == "REDIS_URL" && value.starts_with("redis://localhost") && !value.contains('@'))
        || (key.ends_with("_PORT") && value.parse::<u16>().is_ok_and(|port| port > 0))
        || (key.ends_with("_HOST") && value == "localhost")
        || (key.ends_with("_ENABLED") && value == "false")
        || (key.ends_with("_URL") && value == "https://example.invalid")
        || (matches!(key.as_str(), "LOG_LEVEL" | "RUST_LOG") && value == "info")
        || (key == "NODE_ENV" && value == "development")
}

fn is_jwt(value: &str) -> bool {
    static JWT: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"^[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}$")
            .expect("valid static regex")
    });
    JWT.is_match(value)
}

fn credentialed_url(value: &str) -> bool {
    value
        .split_once("://")
        .and_then(|(_, rest)| rest.split_once('@').map(|(auth, _)| auth.contains(':')))
        .unwrap_or(false)
}

fn shannon_entropy(value: &str) -> f64 {
    let mut counts = HashMap::new();
    for byte in value.bytes() {
        *counts.entry(byte).or_insert(0_usize) += 1;
    }
    let length = value.len() as f64;
    counts
        .values()
        .map(|count| {
            let probability = *count as f64 / length;
            -probability * probability.log2()
        })
        .sum()
}

pub fn mask_value(value: &str, prefix: usize, suffix: usize) -> String {
    if let Some((scheme, rest)) = value.split_once("://")
        && let Some((authority, tail)) = rest.split_once('@')
        && let Some((user, _)) = authority.split_once(':')
    {
        return format!("{scheme}://{}:****@{}", safe_text(user), safe_text(tail));
    }
    let clean = safe_text(value);
    let chars: Vec<char> = clean.chars().collect();
    if chars.len() <= prefix + suffix {
        return "****".into();
    }
    format!(
        "{}****{}",
        chars[..prefix].iter().collect::<String>(),
        chars[chars.len() - suffix..].iter().collect::<String>()
    )
}

fn safe_text(value: &str) -> String {
    value
        .chars()
        .map(|ch| if ch.is_control() { '�' } else { ch })
        .collect()
}

pub fn fingerprint(value: &str) -> String {
    let digest = Sha256::digest(value.as_bytes());
    format!("{digest:x}")[..12].to_owned()
}

#[allow(clippy::too_many_arguments)]
fn finding(
    project: &Project,
    code: &str,
    severity: AuditSeverity,
    file: Option<&PathBuf>,
    line: Option<usize>,
    key: Option<&str>,
    message: &str,
    remediation: Option<&str>,
) -> AuditFinding {
    AuditFinding {
        code: code.into(),
        severity,
        project_id: project.id.clone(),
        file: file.cloned(),
        line,
        key: key.map(str::to_owned),
        message: message.into(),
        remediation: remediation.map(str::to_owned),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn settings() -> AuditSettings {
        AuditSettings {
            baseline: Baseline::Auto,
            allowed_tracked_patterns: vec![".env.example".into()],
            sensitive_key_fragments: vec!["TOKEN".into(), "PASSWORD".into()],
            known_token_prefixes: vec!["sk-".into()],
            entropy_threshold: 3.5,
            mask_prefix_chars: 4,
            mask_suffix_chars: 4,
        }
    }

    #[test]
    fn secret_output_is_masked_and_stable() {
        let secret = "sk-abcdefghijklmnopqrstuvwxyz";
        let detection = detect_secret("API_TOKEN", secret, &settings()).unwrap();
        assert!(!detection.masked_preview.contains(secret));
        assert_eq!(detection.fingerprint, fingerprint(secret));
        assert!(!format!("{detection:?}").contains(secret));
    }

    #[test]
    fn masks_credentialed_urls() {
        assert_eq!(
            mask_value("postgres://user:password@host/db", 4, 4),
            "postgres://user:****@host/db"
        );
    }

    #[test]
    fn ignores_short_typo_keys() {
        let mut findings = Vec::new();
        let project = Project::from_canonical_path("x".into(), PathBuf::from("/tmp/project"));
        let matrix = EnvironmentMatrix {
            files: vec![PathBuf::from(".env")],
            rows: BTreeMap::from([
                ("DB".into(), BTreeSet::new()),
                ("BD".into(), BTreeSet::new()),
            ]),
        };
        audit_typos_and_case(&project, &matrix, &mut findings);
        assert!(findings.is_empty());
    }

    #[test]
    fn example_baseline_builds_matrix_and_reports_missing_and_duplicates() {
        let project = Project::from_canonical_path("x".into(), PathBuf::from("/tmp/project"));
        let files = vec![
            ParsedCandidate {
                candidate: CandidateFile {
                    path: PathBuf::from("/tmp/project/.env.example"),
                    relative_path: PathBuf::from(".env.example"),
                    size: 8,
                },
                parsed: parse(Path::new(".env.example"), b"ALPHA=\nBETA=\n").unwrap(),
            },
            ParsedCandidate {
                candidate: CandidateFile {
                    path: PathBuf::from("/tmp/project/.env"),
                    relative_path: PathBuf::from(".env"),
                    size: 16,
                },
                parsed: parse(Path::new(".env"), b"ALPHA=1\nALPHA=2\n").unwrap(),
            },
        ];
        let matrix = build_matrix(&files);
        let findings = audit_entries(&project, &files, &matrix, &settings());
        assert_eq!(matrix.rows["ALPHA"].len(), 2);
        assert!(findings.iter().any(|finding| {
            finding.code == "ENV001_MISSING_KEY" && finding.key.as_deref() == Some("BETA")
        }));
        assert!(
            findings
                .iter()
                .any(|finding| finding.code == "ENV002_DUPLICATE_KEY")
        );
    }

    #[test]
    fn masking_removes_terminal_control_characters() {
        let masked = mask_value("sk-abcd\u{1b}[31m-secret-value", 4, 4);
        assert!(!masked.contains('\u{1b}'));
    }
}
