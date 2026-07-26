use envtui_audit::{AuditSettings, scan_project};
use envtui_config::Config;
use envtui_core::{
    AuditFinding, AuditSeverity, Baseline, CancellationToken, Project, ScanProgress, ScanReport,
};
use envtui_generator::GenerationPreview;
use ratatui::{
    Frame,
    layout::{Constraint, Direction, Layout, Rect},
    style::{Color, Modifier, Style},
    text::{Line, Span},
    widgets::{Block, Borders, Paragraph, Wrap},
};
use std::{
    sync::mpsc::{self, Receiver, TryRecvError},
    thread::JoinHandle,
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum View {
    Projects,
    Matrix,
    Findings,
    FileDetails,
    GeneratePreview,
    Settings,
    Help,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum InputMode {
    Normal,
    Search(String),
    AddProject(String),
    ConfirmRemove,
    ConfirmGenerate,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FindingFilter {
    All,
    Missing,
    Duplicate,
    Tracked,
    Ignored,
    Secret,
    Production,
    Example,
    WarningOrHigher,
    ErrorOrHigher,
}

impl FindingFilter {
    pub fn next(self) -> Self {
        match self {
            Self::All => Self::Missing,
            Self::Missing => Self::Duplicate,
            Self::Duplicate => Self::Tracked,
            Self::Tracked => Self::Ignored,
            Self::Ignored => Self::Secret,
            Self::Secret => Self::Production,
            Self::Production => Self::Example,
            Self::Example => Self::WarningOrHigher,
            Self::WarningOrHigher => Self::ErrorOrHigher,
            Self::ErrorOrHigher => Self::All,
        }
    }
}

pub struct App {
    pub config: Config,
    pub selected_project: usize,
    pub selected_row: usize,
    pub selected_file: usize,
    pub focus: usize,
    pub view: View,
    pub mode: InputMode,
    pub query: String,
    pub filter: FindingFilter,
    pub baseline: Baseline,
    pub report: Option<ScanReport>,
    pub generation_preview: Option<GenerationPreview>,
    pub status: String,
    pub dirty: bool,
    cancellation: Option<CancellationToken>,
    progress_rx: Option<Receiver<ScanProgress>>,
    result_rx: Option<Receiver<Result<ScanReport, String>>>,
    scan_thread: Option<JoinHandle<()>>,
}

impl App {
    pub fn new(config: Config) -> Self {
        let status = if config.projects.is_empty() {
            "No projects registered. Press a to add one.".into()
        } else {
            "Ready".into()
        };
        Self {
            config,
            selected_project: 0,
            selected_row: 0,
            selected_file: 0,
            focus: 0,
            view: View::Projects,
            mode: InputMode::Normal,
            query: String::new(),
            filter: FindingFilter::All,
            baseline: Baseline::Auto,
            report: None,
            generation_preview: None,
            status,
            dirty: true,
            cancellation: None,
            progress_rx: None,
            result_rx: None,
            scan_thread: None,
        }
    }

    pub fn selected_project(&self) -> Option<&Project> {
        self.config.projects.get(self.selected_project)
    }

    pub fn start_selected_scan(&mut self) {
        self.cancel_scan();
        let Some(project) = self.selected_project().cloned() else {
            self.status = "Register a project before scanning".into();
            return;
        };
        let scan = self.config.scan.clone();
        let audit = self.audit_settings();
        let cancellation = CancellationToken::default();
        let thread_cancellation = cancellation.clone();
        let (progress_tx, progress_rx) = mpsc::sync_channel(64);
        let (result_tx, result_rx) = mpsc::sync_channel(1);
        self.scan_thread = Some(std::thread::spawn(move || {
            let result = scan_project(&project, &scan, &audit, &thread_cancellation, |progress| {
                let _ = progress_tx.try_send(progress);
            })
            .map_err(|error| error.to_string());
            let _ = result_tx.send(result);
        }));
        self.cancellation = Some(cancellation);
        self.progress_rx = Some(progress_rx);
        self.result_rx = Some(result_rx);
        self.status = "Scanning selected project…".into();
        self.dirty = true;
    }

    pub fn poll_scan(&mut self) {
        loop {
            let progress = match self.progress_rx.as_ref().map(Receiver::try_recv) {
                Some(Ok(progress)) => progress,
                Some(Err(TryRecvError::Empty)) | None => break,
                Some(Err(TryRecvError::Disconnected)) => break,
            };
            self.status = match progress {
                ScanProgress::Discovering(count) => {
                    format!("Discovering files ({count} found)")
                }
                ScanProgress::Parsing { completed, total } => {
                    format!("Parsing {completed}/{total}")
                }
                ScanProgress::Auditing => "Running audits".into(),
            };
            self.dirty = true;
        }
        let mut disconnected = false;
        let result = self
            .result_rx
            .as_ref()
            .and_then(|receiver| match receiver.try_recv() {
                Ok(result) => Some(result),
                Err(TryRecvError::Empty) => None,
                Err(TryRecvError::Disconnected) => {
                    disconnected = true;
                    None
                }
            });
        if let Some(result) = result {
            match result {
                Ok(report) => {
                    self.status = format!(
                        "{} files, {} findings{}",
                        report.files.len(),
                        report.findings.len(),
                        if report.incomplete { " (partial)" } else { "" }
                    );
                    let _ = envtui_config::record_scan_metadata(&report);
                    self.report = Some(report);
                }
                Err(error) => self.status = error,
            }
            self.finish_scan_thread();
            self.dirty = true;
        } else if disconnected && self.scan_thread.is_some() {
            self.status = "Scan worker stopped unexpectedly".into();
            self.finish_scan_thread();
            self.dirty = true;
        }
    }

    pub fn cancel_scan(&mut self) -> bool {
        let was_running = self.scan_thread.is_some();
        if let Some(cancellation) = self.cancellation.take() {
            cancellation.cancel();
        }
        if let Some(thread) = self.scan_thread.take() {
            let _ = thread.join();
        }
        self.progress_rx = None;
        self.result_rx = None;
        if was_running {
            self.status = "Scan cancelled".into();
            self.dirty = true;
        }
        was_running
    }

    fn finish_scan_thread(&mut self) {
        self.cancellation = None;
        self.progress_rx = None;
        self.result_rx = None;
        if let Some(thread) = self.scan_thread.take() {
            let _ = thread.join();
        }
    }

    pub fn audit_settings(&self) -> AuditSettings {
        AuditSettings {
            baseline: self.baseline.clone(),
            allowed_tracked_patterns: self.config.git.allowed_tracked_patterns.clone(),
            sensitive_key_fragments: self.config.audit.sensitive_key_fragments.clone(),
            known_token_prefixes: self.config.audit.known_token_prefixes.clone(),
            entropy_threshold: self.config.audit.entropy_threshold,
            mask_prefix_chars: self.config.audit.mask_prefix_chars,
            mask_suffix_chars: self.config.audit.mask_suffix_chars,
        }
    }

    pub fn move_down(&mut self) {
        match self.view {
            View::Projects => {
                self.selected_project =
                    (self.selected_project + 1).min(self.config.projects.len().saturating_sub(1));
            }
            View::FileDetails => {
                self.selected_file = (self.selected_file + 1).min(
                    self.report
                        .as_ref()
                        .map_or(0, |report| report.files.len().saturating_sub(1)),
                );
            }
            _ => self.selected_row = self.selected_row.saturating_add(1),
        }
        self.dirty = true;
    }

    pub fn move_up(&mut self) {
        match self.view {
            View::Projects => self.selected_project = self.selected_project.saturating_sub(1),
            View::FileDetails => self.selected_file = self.selected_file.saturating_sub(1),
            _ => self.selected_row = self.selected_row.saturating_sub(1),
        }
        self.dirty = true;
    }

    pub fn cycle_baseline(&mut self) {
        self.baseline = match self.baseline {
            Baseline::Auto => Baseline::Union,
            Baseline::Union => Baseline::Example,
            Baseline::Example | Baseline::File(_) => Baseline::Majority,
            Baseline::Majority => Baseline::Auto,
        };
        self.status = format!("Baseline: {:?}", self.baseline);
        self.dirty = true;
    }

    pub fn visible_findings(&self) -> Vec<&AuditFinding> {
        self.report
            .as_ref()
            .into_iter()
            .flat_map(|report| &report.findings)
            .filter(|finding| {
                let filter = match self.filter {
                    FindingFilter::All => true,
                    FindingFilter::Missing => finding.code == "ENV001_MISSING_KEY",
                    FindingFilter::Duplicate => finding.code == "ENV002_DUPLICATE_KEY",
                    FindingFilter::Tracked => finding.code.contains("TRACKED"),
                    FindingFilter::Ignored => finding.code.contains("IGNORED"),
                    FindingFilter::Secret => finding.code.contains("SECRET"),
                    FindingFilter::Production => self.finding_kind(finding).is_some_and(|kind| {
                        matches!(kind, envtui_core::EnvironmentFileKind::Production)
                    }),
                    FindingFilter::Example => self.finding_kind(finding).is_some_and(|kind| {
                        matches!(
                            kind,
                            envtui_core::EnvironmentFileKind::Example
                                | envtui_core::EnvironmentFileKind::Template
                        )
                    }),
                    FindingFilter::WarningOrHigher => finding.severity >= AuditSeverity::Warning,
                    FindingFilter::ErrorOrHigher => finding.severity >= AuditSeverity::Error,
                };
                filter && self.matches_query(finding)
            })
            .collect()
    }

    fn finding_kind(&self, finding: &AuditFinding) -> Option<&envtui_core::EnvironmentFileKind> {
        let path = finding.file.as_ref()?;
        self.report
            .as_ref()?
            .files
            .iter()
            .find(|file| &file.relative_path == path)
            .map(|file| &file.kind)
    }

    fn matches_query(&self, finding: &AuditFinding) -> bool {
        if self.query.is_empty() {
            return true;
        }
        let query = self.query.to_ascii_lowercase();
        finding.code.to_ascii_lowercase().contains(&query)
            || finding.message.to_ascii_lowercase().contains(&query)
            || finding
                .key
                .as_deref()
                .is_some_and(|key| key.to_ascii_lowercase().contains(&query))
            || finding
                .file
                .as_ref()
                .is_some_and(|file| file.to_string_lossy().to_ascii_lowercase().contains(&query))
            || self
                .selected_project()
                .is_some_and(|project| project.name.to_ascii_lowercase().contains(&query))
    }
}

impl Drop for App {
    fn drop(&mut self) {
        self.cancel_scan();
    }
}

pub fn draw(frame: &mut Frame<'_>, app: &App) {
    if app.config.projects.is_empty() {
        draw_onboarding(frame);
        return;
    }
    let vertical = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Min(8),
            Constraint::Length(5),
            Constraint::Length(1),
        ])
        .split(frame.area());
    let horizontal = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Length(24), Constraint::Min(40)])
        .split(vertical[0]);
    draw_projects(frame, app, horizontal[0]);
    draw_main(frame, app, horizontal[1]);
    draw_alerts(frame, app, vertical[1]);
    frame.render_widget(
        Paragraph::new(format!(
            "{}  |  view: {:?}  filter: {:?}  q quit  ? help",
            app.status, app.view, app.filter
        ))
        .style(Style::default().fg(Color::DarkGray)),
        vertical[2],
    );
}

fn draw_onboarding(frame: &mut Frame<'_>) {
    let text = vec![
        Line::from(Span::styled(
            "Environment Variables TUI",
            Style::default().add_modifier(Modifier::BOLD),
        )),
        Line::from(""),
        Line::from("No projects are registered."),
        Line::from("Press a to register an explicit project root."),
        Line::from("envtui never scans your home directory or machine automatically."),
        Line::from(""),
        Line::from("q quits · ? opens help"),
    ];
    frame.render_widget(
        Paragraph::new(text)
            .block(Block::default().title(" Onboarding ").borders(Borders::ALL))
            .wrap(Wrap { trim: true }),
        frame.area(),
    );
}

fn draw_projects(frame: &mut Frame<'_>, app: &App, area: Rect) {
    let lines: Vec<Line<'_>> = app
        .config
        .projects
        .iter()
        .enumerate()
        .filter(|(_, project)| {
            app.query.is_empty()
                || project
                    .name
                    .to_ascii_lowercase()
                    .contains(&app.query.to_ascii_lowercase())
        })
        .map(|(index, project)| {
            let style = if index == app.selected_project {
                Style::default()
                    .fg(Color::Cyan)
                    .add_modifier(Modifier::BOLD)
            } else {
                Style::default()
            };
            Line::styled(project.name.as_str(), style)
        })
        .collect();
    frame.render_widget(
        Paragraph::new(lines).block(Block::default().title(" Projects ").borders(Borders::ALL)),
        area,
    );
}

fn draw_main(frame: &mut Frame<'_>, app: &App, area: Rect) {
    let (title, lines) = match app.view {
        View::Projects => (
            " Project ",
            app.selected_project()
                .map(|project| {
                    vec![
                        Line::from(format!("Name: {}", project.name)),
                        Line::from(format!("Root: {}", project.path.display())),
                        Line::from("Press r to scan this root."),
                    ]
                })
                .unwrap_or_default(),
        ),
        View::Matrix => (" Environment Matrix ", matrix_lines(app)),
        View::Findings => (" Findings ", finding_lines(app)),
        View::FileDetails => (" File Details ", file_lines(app)),
        View::GeneratePreview => (" Generate .env.example Preview ", preview_lines(app)),
        View::Settings => (" Settings ", settings_lines(app)),
        View::Help => (" Help ", help_lines()),
    };
    frame.render_widget(
        Paragraph::new(lines)
            .block(Block::default().title(title).borders(Borders::ALL))
            .wrap(Wrap { trim: false }),
        area,
    );
}

fn matrix_lines(app: &App) -> Vec<Line<'static>> {
    let Some(report) = &app.report else {
        return vec![Line::from("Scan the selected project to build a matrix.")];
    };
    let query = app.query.to_ascii_lowercase();
    let mut lines = vec![Line::from(format!(
        "KEY  {}",
        report
            .matrix
            .files
            .iter()
            .map(|path| path.display().to_string())
            .collect::<Vec<_>>()
            .join("  ")
    ))];
    lines.extend(
        report
            .matrix
            .rows
            .iter()
            .filter(|(key, _)| query.is_empty() || key.to_ascii_lowercase().contains(&query))
            .map(|(key, present)| {
                Line::from(format!(
                    "{key}  {}",
                    report
                        .matrix
                        .files
                        .iter()
                        .map(|file| if present.contains(file) { "✓" } else { "✗" })
                        .collect::<Vec<_>>()
                        .join("  ")
                ))
            }),
    );
    lines
}

fn finding_lines(app: &App) -> Vec<Line<'static>> {
    let findings = app.visible_findings();
    if findings.is_empty() {
        return vec![Line::from("No findings match the current search/filter.")];
    }
    findings
        .into_iter()
        .map(|finding| {
            Line::from(format!(
                "{:?} {} {}{}",
                finding.severity,
                finding.code,
                finding
                    .file
                    .as_ref()
                    .map(|path| format!("{}: ", path.display()))
                    .unwrap_or_default(),
                finding.message
            ))
        })
        .collect()
}

fn file_lines(app: &App) -> Vec<Line<'static>> {
    let Some(file) = app
        .report
        .as_ref()
        .and_then(|report| report.files.get(app.selected_file))
    else {
        return vec![Line::from("No environment file selected.")];
    };
    let mut lines = vec![
        Line::from(format!("File: {}", file.relative_path.display())),
        Line::from(format!(
            "Git: tracked={} ignored={} staged={}",
            file.git.tracked, file.git.ignored, file.git.staged
        )),
    ];
    lines.extend(file.entries.iter().map(|entry| {
        Line::from(format!(
            "{}:{}  {}  len={}{}",
            file.relative_path.display(),
            entry.line,
            entry.key,
            entry.value_length,
            if entry.dynamic { " dynamic" } else { "" }
        ))
    }));
    lines
}

fn preview_lines(app: &App) -> Vec<Line<'static>> {
    app.generation_preview
        .as_ref()
        .map(|preview| {
            let mut lines = vec![Line::from(format!(
                "Destination: {}",
                preview.destination.display()
            ))];
            lines.extend(
                preview
                    .changes
                    .iter()
                    .map(|change| Line::from(format!("{:?}: {}", change.kind, change.key))),
            );
            lines.push(Line::from(""));
            lines.extend(
                preview
                    .content
                    .lines()
                    .map(|line| Line::from(line.to_owned())),
            );
            lines.push(Line::from(""));
            lines.push(Line::from("Enter to request write confirmation."));
            lines
        })
        .unwrap_or_else(|| {
            vec![Line::from(
                "Press g after scanning to build a safe preview.",
            )]
        })
}

fn settings_lines(app: &App) -> Vec<Line<'static>> {
    vec![
        Line::from(format!("Maximum depth: {}", app.config.scan.max_depth)),
        Line::from(format!(
            "Maximum candidates: {}",
            app.config.scan.max_candidate_files
        )),
        Line::from(format!(
            "Maximum file size: {} bytes",
            app.config.scan.max_file_size_bytes
        )),
        Line::from(format!("Workers: {}", app.config.scan.max_concurrent_reads)),
        Line::from(format!(
            "Follow symlinks: {}",
            app.config.scan.follow_symlinks
        )),
        Line::from(format!(
            "Respect ignore files: {}",
            app.config.scan.respect_gitignore
        )),
        Line::from(format!("Comparison baseline: {:?}", app.baseline)),
        Line::from("Edit the versioned config file to change settings."),
    ]
}

fn help_lines() -> Vec<Line<'static>> {
    [
        "q quit · ? help · j/k/arrows move · h/l switch panel",
        "tab/shift-tab next/previous panel · enter details/confirm",
        "/ search · f cycle filters · esc close/clear",
        "r rescan selected project · a add · d remove",
        "g generate example preview · e inspect file · b baseline",
        "1 projects · 2 matrix · 3 findings · ctrl-c cancel/quit",
        "Values are always masked and cannot be copied by envtui.",
    ]
    .into_iter()
    .map(Line::from)
    .collect()
}

fn draw_alerts(frame: &mut Frame<'_>, app: &App, area: Rect) {
    let mut lines = Vec::new();
    if let Some(report) = &app.report {
        lines.extend(
            report
                .warnings
                .iter()
                .take(2)
                .map(|warning| Line::from(format!("Warning: {warning}"))),
        );
        lines.extend(
            report
                .findings
                .iter()
                .take(2)
                .map(|finding| Line::from(format!("{:?}: {}", finding.severity, finding.message))),
        );
    }
    if lines.is_empty() {
        lines.push(Line::from("No scan warnings."));
    }
    frame.render_widget(
        Paragraph::new(lines).block(Block::default().title(" Alerts ").borders(Borders::ALL)),
        area,
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use tempfile::tempdir;

    #[test]
    fn onboarding_is_the_default_without_projects() {
        let app = App::new(Config::default());
        assert!(app.selected_project().is_none());
        assert!(app.status.contains("No projects"));
    }

    #[test]
    fn filters_cycle_back_to_all() {
        let mut filter = FindingFilter::All;
        for _ in 0..10 {
            filter = filter.next();
        }
        assert_eq!(filter, FindingFilter::All);
    }

    #[test]
    fn active_scan_can_be_cancelled_and_joined() {
        let dir = tempdir().unwrap();
        for index in 0..100 {
            fs::write(dir.path().join(format!(".env.{index:03}")), "KEY=value").unwrap();
        }
        let mut config = Config::default();
        config.projects.push(Project::from_canonical_path(
            "demo".into(),
            fs::canonicalize(dir.path()).unwrap(),
        ));
        let mut app = App::new(config);
        app.start_selected_scan();
        assert!(app.cancel_scan());
    }
}
