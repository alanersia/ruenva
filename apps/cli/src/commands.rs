use crate::{
    args::{Args, Command, ConfigCommand, OutputFormat},
    terminal,
};
use anyhow::anyhow;
use clap::CommandFactory;
use clap_complete::generate;
use envtui_audit::{AuditSettings, scan_project};
use envtui_config::{Config, config_path, load_workspace};
use envtui_core::{
    AuditSeverity, Baseline, CancellationToken, EnvironmentFileKind, Project, ScanReport,
};
use envtui_discovery::validate_root;
use envtui_generator::{ChangeKind, preview, write_atomic};
use serde::Serialize;
use serde_json::json;
use std::{
    env,
    io::{self, IsTerminal, Write},
    path::{Path, PathBuf},
};

pub struct CommandFailure {
    pub exit_code: u8,
    pub error: anyhow::Error,
}

impl CommandFailure {
    fn config(error: impl Into<anyhow::Error>) -> Self {
        Self {
            exit_code: 2,
            error: error.into(),
        }
    }

    fn scan(error: impl Into<anyhow::Error>) -> Self {
        Self {
            exit_code: 3,
            error: error.into(),
        }
    }

    fn internal(error: impl Into<anyhow::Error>) -> Self {
        Self {
            exit_code: 4,
            error: error.into(),
        }
    }
}

pub fn run(args: Args) -> Result<u8, CommandFailure> {
    let mut config = envtui_config::load(args.config.as_deref()).map_err(CommandFailure::config)?;
    match args.command {
        None => terminal::run(config, args.config.as_deref()).map_err(CommandFailure::internal),
        Some(Command::Scan { path, workspace }) => {
            if let Some(workspace_path) = workspace {
                let mut workspace =
                    load_workspace(&workspace_path).map_err(CommandFailure::config)?;
                let base = workspace_path.parent().unwrap_or(Path::new("."));
                for project in &mut workspace.projects {
                    if project.path.is_relative() {
                        project.path = base.join(&project.path);
                    }
                    let report = scan(project, &workspace.scan, &settings(&config))?;
                    print_scan(&report);
                }
            } else {
                let path = path
                    .map(Ok)
                    .unwrap_or_else(env::current_dir)
                    .map_err(CommandFailure::scan)?;
                let project = transient_project(&path, None)?;
                let report = scan(&project, &config.scan, &settings(&config))?;
                print_scan(&report);
            }
            Ok(0)
        }
        Some(Command::Audit {
            path,
            format,
            fail_on,
            baseline,
            baseline_file,
        }) => {
            let project = transient_project(&path, None)?;
            let mut audit_settings = settings(&config);
            audit_settings.baseline = baseline_file.map(Baseline::File).unwrap_or(match baseline {
                crate::args::BaselineArg::Auto => Baseline::Auto,
                crate::args::BaselineArg::Union => Baseline::Union,
                crate::args::BaselineArg::Example => Baseline::Example,
                crate::args::BaselineArg::Majority => Baseline::Majority,
            });
            let report = scan(&project, &config.scan, &audit_settings)?;
            match format {
                OutputFormat::Terminal => print_audit(&report),
                OutputFormat::Json => print_json(&report)?,
                OutputFormat::Sarif => print_sarif(&report)?,
            }
            let threshold = fail_on
                .map(AuditSeverity::from)
                .unwrap_or(config.audit.fail_on);
            Ok(u8::from(
                report
                    .findings
                    .iter()
                    .any(|finding| finding.severity >= threshold),
            ))
        }
        Some(Command::AddProject { path, name }) => {
            let project = transient_project(&path, name)?;
            for warning in validate_root(&path).map_err(CommandFailure::scan)?.1 {
                eprintln!("warning: {warning}");
            }
            if config
                .projects
                .iter()
                .any(|existing| existing.id == project.id || existing.name == project.name)
            {
                return Err(CommandFailure::config(anyhow!(
                    "a project with this path or name is already registered"
                )));
            }
            println!("registered {} at {}", project.name, project.path.display());
            config.projects.push(project);
            envtui_config::save(&config, args.config.as_deref()).map_err(CommandFailure::config)?;
            Ok(0)
        }
        Some(Command::RemoveProject { name_or_id }) => {
            let before = config.projects.len();
            config
                .projects
                .retain(|project| project.name != name_or_id && project.id.0 != name_or_id);
            if before == config.projects.len() {
                return Err(CommandFailure::config(anyhow!(
                    "registered project not found: {name_or_id}"
                )));
            }
            envtui_config::save(&config, args.config.as_deref()).map_err(CommandFailure::config)?;
            println!("removed project registration {name_or_id}");
            Ok(0)
        }
        Some(Command::ListProjects) => {
            if config.projects.is_empty() {
                println!("No projects registered.");
            }
            for project in &config.projects {
                println!(
                    "{}\t{}\t{}",
                    project.id.0,
                    project.name,
                    project.path.display()
                );
            }
            Ok(0)
        }
        Some(Command::GenerateExample {
            path,
            project,
            source,
            output,
            dry_run,
            force,
            backup,
        }) => generate_example(
            &config, path, project, source, output, dry_run, force, backup,
        ),
        Some(Command::Config { command }) => {
            let path = args
                .config
                .unwrap_or(config_path().map_err(CommandFailure::config)?);
            match command {
                ConfigCommand::Path => println!("{}", path.display()),
                ConfigCommand::Show => {
                    println!(
                        "{}",
                        toml::to_string_pretty(&config).map_err(CommandFailure::config)?
                    );
                }
                ConfigCommand::Validate => {
                    envtui_config::validate(&config).map_err(CommandFailure::config)?;
                    println!("{} is valid (version {})", path.display(), config.version);
                }
            }
            Ok(0)
        }
        Some(Command::Completions { shell }) => {
            let mut command = Args::command();
            generate(shell, &mut command, "envtui", &mut io::stdout());
            Ok(0)
        }
        Some(Command::Doctor) => doctor(&config, args.config.as_deref()),
    }
}

fn transient_project(path: &Path, name: Option<String>) -> Result<Project, CommandFailure> {
    let (canonical, warnings) = validate_root(path).map_err(CommandFailure::scan)?;
    for warning in warnings {
        eprintln!("warning: {warning}");
    }
    let name = name
        .or_else(|| {
            canonical
                .file_name()
                .map(|name| name.to_string_lossy().into_owned())
        })
        .unwrap_or_else(|| "project".into());
    Ok(Project::from_canonical_path(name, canonical))
}

fn settings(config: &Config) -> AuditSettings {
    AuditSettings {
        baseline: Baseline::Auto,
        allowed_tracked_patterns: config.git.allowed_tracked_patterns.clone(),
        sensitive_key_fragments: config.audit.sensitive_key_fragments.clone(),
        known_token_prefixes: config.audit.known_token_prefixes.clone(),
        entropy_threshold: config.audit.entropy_threshold,
        mask_prefix_chars: config.audit.mask_prefix_chars,
        mask_suffix_chars: config.audit.mask_suffix_chars,
    }
}

fn scan(
    project: &Project,
    options: &envtui_core::ScanOptions,
    audit: &AuditSettings,
) -> Result<ScanReport, CommandFailure> {
    let report = scan_project(
        project,
        options,
        audit,
        &CancellationToken::default(),
        |_| {},
    )
    .map_err(CommandFailure::scan)?;
    if let Err(error) = envtui_config::record_scan_metadata(&report) {
        tracing::warn!(category = "cache", error = %error, "metadata cache update skipped");
    }
    Ok(report)
}

fn print_scan(report: &ScanReport) {
    println!(
        "{}: {} environment files, {} keys, {} parsed bytes{}",
        report.project.name,
        report.files.len(),
        report.matrix.rows.len(),
        report.parsed_bytes,
        if report.incomplete { " (partial)" } else { "" }
    );
    for file in &report.files {
        println!(
            "{}\t{:?}\t{} keys",
            file.relative_path.display(),
            file.kind,
            file.entries.len()
        );
    }
    for warning in &report.warnings {
        eprintln!("warning: {warning}");
    }
}

fn print_audit(report: &ScanReport) {
    print_scan(report);
    for finding in &report.findings {
        println!(
            "{:?}\t{}\t{}{}\t{}",
            finding.severity,
            finding.code,
            finding
                .file
                .as_ref()
                .map(|path| path.display().to_string())
                .unwrap_or_else(|| "-".into()),
            finding
                .line
                .map(|line| format!(":{line}"))
                .unwrap_or_default(),
            finding.message
        );
    }
}

#[derive(Serialize)]
struct JsonEnvelope<'a> {
    schema_version: u32,
    report: &'a ScanReport,
}

fn print_json(report: &ScanReport) -> Result<(), CommandFailure> {
    serde_json::to_writer_pretty(
        io::stdout(),
        &JsonEnvelope {
            schema_version: 1,
            report,
        },
    )
    .map_err(CommandFailure::internal)?;
    println!();
    Ok(())
}

fn print_sarif(report: &ScanReport) -> Result<(), CommandFailure> {
    let rules: Vec<_> = report
        .findings
        .iter()
        .map(|finding| {
            json!({
                "id": finding.code,
                "shortDescription": {"text": finding.message}
            })
        })
        .collect();
    let results: Vec<_> = report
        .findings
        .iter()
        .map(|finding| {
            let level = match finding.severity {
                AuditSeverity::Info => "note",
                AuditSeverity::Warning => "warning",
                AuditSeverity::Error | AuditSeverity::Critical => "error",
            };
            json!({
                "ruleId": finding.code,
                "level": level,
                "message": {"text": finding.message},
                "locations": finding.file.as_ref().map(|path| vec![json!({
                    "physicalLocation": {
                        "artifactLocation": {"uri": path.to_string_lossy()},
                        "region": {"startLine": finding.line.unwrap_or(1)}
                    }
                })]).unwrap_or_default()
            })
        })
        .collect();
    let sarif = json!({
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [{
            "tool": {"driver": {"name": "envtui", "rules": rules}},
            "results": results
        }]
    });
    serde_json::to_writer_pretty(io::stdout(), &sarif).map_err(CommandFailure::internal)?;
    println!();
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn generate_example(
    config: &Config,
    path: Option<PathBuf>,
    registered: Option<String>,
    mut sources: Vec<PathBuf>,
    output: PathBuf,
    dry_run: bool,
    force: bool,
    backup: bool,
) -> Result<u8, CommandFailure> {
    let project = if let Some(selector) = registered {
        config
            .projects
            .iter()
            .find(|project| project.name == selector || project.id.0 == selector)
            .cloned()
            .ok_or_else(|| CommandFailure::config(anyhow!("registered project not found")))?
    } else {
        let path = path
            .map(Ok)
            .unwrap_or_else(env::current_dir)
            .map_err(CommandFailure::scan)?;
        transient_project(&path, None)?
    };
    let audit = settings(config);
    if sources.is_empty() {
        let report = scan(&project, &config.scan, &audit)?;
        sources = report
            .files
            .into_iter()
            .filter(|file| {
                !matches!(
                    file.kind,
                    EnvironmentFileKind::Example | EnvironmentFileKind::Template
                )
            })
            .map(|file| file.relative_path)
            .collect();
    }
    if sources.is_empty() {
        return Err(CommandFailure::scan(anyhow!(
            "no runtime environment files found"
        )));
    }
    let preview =
        preview(&project.path, &sources, &output, &audit).map_err(CommandFailure::internal)?;
    print_generation_preview(&preview);
    if dry_run {
        println!("\n{}", preview.content);
        return Ok(0);
    }
    let destination_existed = preview.destination.exists();
    let confirmed = if destination_existed && !force {
        if !io::stdin().is_terminal() {
            return Err(CommandFailure::config(anyhow!(
                "refusing non-interactive overwrite without --force"
            )));
        }
        print!("Overwrite {}? [y/N] ", preview.destination.display());
        io::stdout().flush().map_err(CommandFailure::internal)?;
        let mut answer = String::new();
        io::stdin()
            .read_line(&mut answer)
            .map_err(CommandFailure::internal)?;
        answer.trim().eq_ignore_ascii_case("y")
    } else {
        true
    };
    if !confirmed {
        println!("No file written.");
        return Ok(0);
    }
    write_atomic(&preview, force || destination_existed, backup)
        .map_err(CommandFailure::internal)?;
    println!("wrote {}", preview.destination.display());
    Ok(0)
}

fn print_generation_preview(preview: &envtui_generator::GenerationPreview) {
    println!("Preview for {}:", preview.destination.display());
    for change in &preview.changes {
        let marker = match change.kind {
            ChangeKind::Added => '+',
            ChangeKind::Removed => '-',
            ChangeKind::Changed => '~',
        };
        println!("{marker} {}", change.key);
    }
}

fn doctor(config: &Config, custom_path: Option<&Path>) -> Result<u8, CommandFailure> {
    let config_path = custom_path
        .map(Path::to_path_buf)
        .unwrap_or(config_path().map_err(CommandFailure::config)?);
    println!("config path: {}", config_path.display());
    println!("config version: {}", config.version);
    println!("registered projects: {}", config.projects.len());
    for project in &config.projects {
        println!(
            "  {}: {}",
            project.name,
            if project.path.is_dir() {
                "accessible"
            } else {
                "inaccessible"
            }
        );
    }
    println!("git: embedded libgit2 {}", envtui_git::libgit2_version());
    println!("terminal: tty={}", io::stdout().is_terminal());
    if let Ok((columns, rows)) = crossterm::terminal::size() {
        println!("terminal size: {columns}x{rows}");
    }
    println!(
        "limits: depth={} files={} file_bytes={} workers={} total_bytes={}",
        config.scan.max_depth,
        config.scan.max_candidate_files,
        config.scan.max_file_size_bytes,
        config.scan.max_concurrent_reads,
        config.scan.max_total_parsed_bytes
    );
    match (envtui_config::cache_path(), envtui_config::cache_status()) {
        (Ok(path), Ok((valid, stale))) => {
            println!("cache: {} ({valid} valid, {stale} stale)", path.display())
        }
        (Err(error), _) => println!("cache: unavailable ({error})"),
        (_, Err(error)) => println!("cache: unavailable ({error})"),
    }
    Ok(0)
}
