use envtui_audit::{AuditSettings, scan_project};
use envtui_core::{Baseline, CancellationToken, Project, ScanOptions};
use git2::Repository;
use std::{fs, path::Path};
use tempfile::tempdir;

fn settings() -> AuditSettings {
    AuditSettings {
        baseline: Baseline::Auto,
        allowed_tracked_patterns: vec![
            ".env.example".into(),
            ".env.sample".into(),
            ".env.template".into(),
            ".env.*.example".into(),
        ],
        sensitive_key_fragments: vec![
            "SECRET".into(),
            "TOKEN".into(),
            "PASSWORD".into(),
            "API_KEY".into(),
        ],
        known_token_prefixes: vec!["sk-".into()],
        entropy_threshold: 3.5,
        mask_prefix_chars: 6,
        mask_suffix_chars: 4,
    }
}

#[test]
fn scans_ignored_dotenv_and_detects_tracked_secret_without_serializing_it() {
    let dir = tempdir().unwrap();
    let repository = Repository::init(dir.path()).unwrap();
    fs::write(dir.path().join(".gitignore"), ".env\n").unwrap();
    fs::write(dir.path().join(".env"), "DATABASE_URL=localhost\n").unwrap();
    let secret = "sk-this-is-a-real-looking-secret";
    fs::write(
        dir.path().join(".env.production"),
        format!("API_KEY={secret}\n"),
    )
    .unwrap();
    fs::write(
        dir.path().join(".env.example"),
        "API_KEY=\nDATABASE_URL=postgresql://username:password@localhost:5432/database\nREDIS_URL=redis://localhost:6379\n",
    )
    .unwrap();
    fs::create_dir(dir.path().join("node_modules")).unwrap();
    fs::write(dir.path().join("node_modules/.env"), "SHOULD_NOT_EXIST=1").unwrap();

    let mut index = repository.index().unwrap();
    index.add_path(Path::new(".env.production")).unwrap();
    index.add_path(Path::new(".env.example")).unwrap();
    index.write().unwrap();

    let project =
        Project::from_canonical_path("demo".into(), fs::canonicalize(dir.path()).unwrap());
    let report = scan_project(
        &project,
        &ScanOptions::default(),
        &settings(),
        &CancellationToken::default(),
        |_| {},
    )
    .unwrap();

    assert!(
        report
            .files
            .iter()
            .any(|file| file.relative_path == Path::new(".env"))
    );
    assert!(
        !report
            .files
            .iter()
            .any(|file| file.relative_path.starts_with("node_modules"))
    );
    assert!(
        report
            .findings
            .iter()
            .any(|finding| finding.code == "ENV003_SECRET_IN_TRACKED_FILE")
    );
    assert!(
        report
            .findings
            .iter()
            .any(|finding| finding.code == "ENV010_TRACKED_RUNTIME_FILE")
    );
    assert!(!report.findings.iter().any(|finding| {
        finding.code == "ENV003_SECRET_IN_TRACKED_FILE"
            && finding.file.as_deref() == Some(Path::new(".env.example"))
    }));
    let serialized = serde_json::to_string(&report).unwrap();
    assert!(!serialized.contains(secret));
}

#[test]
fn cancellation_and_file_count_limits_return_partial_reports() {
    let dir = tempdir().unwrap();
    fs::write(dir.path().join(".env"), "A=1").unwrap();
    fs::write(dir.path().join(".env.local"), "B=2").unwrap();
    let project =
        Project::from_canonical_path("demo".into(), fs::canonicalize(dir.path()).unwrap());

    let options = ScanOptions {
        max_candidate_files: 1,
        ..ScanOptions::default()
    };
    let limited = scan_project(
        &project,
        &options,
        &settings(),
        &CancellationToken::default(),
        |_| {},
    )
    .unwrap();
    assert!(limited.incomplete);
    assert_eq!(limited.files.len(), 1);

    let cancellation = CancellationToken::default();
    cancellation.cancel();
    let cancelled = scan_project(&project, &options, &settings(), &cancellation, |_| {}).unwrap();
    assert!(cancelled.incomplete);
}

#[test]
fn depth_and_file_size_limits_are_reported() {
    let dir = tempdir().unwrap();
    fs::create_dir(dir.path().join("nested")).unwrap();
    fs::write(dir.path().join("nested/.env"), "A=1").unwrap();
    fs::write(dir.path().join(".env"), vec![b'x'; 64]).unwrap();
    let project =
        Project::from_canonical_path("demo".into(), fs::canonicalize(dir.path()).unwrap());
    let options = ScanOptions {
        max_depth: 1,
        max_file_size_bytes: 16,
        ..ScanOptions::default()
    };
    let report = scan_project(
        &project,
        &options,
        &settings(),
        &CancellationToken::default(),
        |_| {},
    )
    .unwrap();
    assert!(report.incomplete);
    assert!(
        report
            .warnings
            .iter()
            .any(|warning| warning.contains("depth limit"))
    );
    assert!(
        report
            .warnings
            .iter()
            .any(|warning| warning.contains("file-size limit"))
    );
}
