use anyhow::{Context, Result};
use crossterm::{
    cursor::Show,
    event::{self, Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers},
    execute,
    terminal::{EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode},
};
use envtui_config::Config;
use envtui_core::{EnvironmentFileKind, Project};
use envtui_discovery::validate_root;
use envtui_generator::{preview, write_atomic};
use envtui_tui::{App, InputMode, View};
use ratatui::{Terminal, backend::CrosstermBackend};
use std::{
    io::{self, Stdout},
    path::{Path, PathBuf},
    time::Duration,
};

pub fn run(config: Config, config_path: Option<&Path>) -> Result<u8> {
    install_panic_hook();
    let mut terminal = TerminalGuard::new()?;
    let mut app = App::new(config);
    if !app.config.projects.is_empty() {
        app.start_selected_scan();
    }
    terminal
        .terminal
        .draw(|frame| envtui_tui::draw(frame, &app))?;
    loop {
        app.poll_scan();
        if event::poll(Duration::from_millis(100))? {
            match event::read()? {
                Event::Key(key) if key.kind == KeyEventKind::Press => {
                    if handle_key(&mut app, key, config_path)? {
                        break;
                    }
                }
                Event::Resize(_, _) => app.dirty = true,
                _ => {}
            }
        }
        if app.dirty {
            terminal
                .terminal
                .draw(|frame| envtui_tui::draw(frame, &app))?;
            app.dirty = false;
        }
    }
    app.cancel_scan();
    Ok(0)
}

fn handle_key(app: &mut App, key: KeyEvent, config_path: Option<&Path>) -> Result<bool> {
    if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('c') {
        return Ok(!app.cancel_scan());
    }
    match &mut app.mode {
        InputMode::Search(value) => {
            match key.code {
                KeyCode::Esc => {
                    app.query.clear();
                    app.mode = InputMode::Normal;
                }
                KeyCode::Enter => app.mode = InputMode::Normal,
                KeyCode::Backspace => {
                    value.pop();
                    app.query.clone_from(value);
                }
                KeyCode::Char(ch) => {
                    value.push(ch);
                    app.query.clone_from(value);
                }
                _ => {}
            }
            app.dirty = true;
            return Ok(false);
        }
        InputMode::AddProject(value) => {
            match key.code {
                KeyCode::Esc => app.mode = InputMode::Normal,
                KeyCode::Backspace => {
                    value.pop();
                    app.status = format!("Project path: {value}");
                }
                KeyCode::Char(ch) => {
                    value.push(ch);
                    app.status = format!("Project path: {value}");
                }
                KeyCode::Enter => {
                    let path = PathBuf::from(value.as_str());
                    match validate_root(&path) {
                        Ok((canonical, warnings)) => {
                            let name = canonical
                                .file_name()
                                .map(|name| name.to_string_lossy().into_owned())
                                .unwrap_or_else(|| "project".into());
                            let project = Project::from_canonical_path(name, canonical);
                            if app.config.projects.iter().any(|existing| {
                                existing.id == project.id || existing.name == project.name
                            }) {
                                app.status = "Project path or name is already registered".into();
                            } else {
                                app.config.projects.push(project);
                                envtui_config::save(&app.config, config_path)?;
                                app.selected_project = app.config.projects.len() - 1;
                                app.mode = InputMode::Normal;
                                app.status = warnings
                                    .first()
                                    .cloned()
                                    .unwrap_or_else(|| "Project registered".into());
                                app.start_selected_scan();
                            }
                        }
                        Err(error) => app.status = error.to_string(),
                    }
                }
                _ => {}
            }
            app.dirty = true;
            return Ok(false);
        }
        InputMode::ConfirmRemove => {
            match key.code {
                KeyCode::Char('y') | KeyCode::Char('Y') => {
                    app.cancel_scan();
                    if app.selected_project < app.config.projects.len() {
                        let removed = app.config.projects.remove(app.selected_project);
                        app.selected_project = app
                            .selected_project
                            .min(app.config.projects.len().saturating_sub(1));
                        envtui_config::save(&app.config, config_path)?;
                        app.report = None;
                        app.status = format!("Removed registration {}", removed.name);
                    }
                    app.mode = InputMode::Normal;
                }
                KeyCode::Esc | KeyCode::Char('n') | KeyCode::Char('N') => {
                    app.mode = InputMode::Normal
                }
                _ => {}
            }
            app.dirty = true;
            return Ok(false);
        }
        InputMode::ConfirmGenerate => {
            match key.code {
                KeyCode::Char('y') | KeyCode::Char('Y') => {
                    if let Some(preview) = &app.generation_preview {
                        let overwrite_confirmed = preview.destination.exists();
                        match write_atomic(preview, overwrite_confirmed, false) {
                            Ok(()) => {
                                app.status = format!("Wrote {}", preview.destination.display());
                            }
                            Err(error) => app.status = error.to_string(),
                        }
                    }
                    app.mode = InputMode::Normal;
                }
                KeyCode::Esc | KeyCode::Char('n') | KeyCode::Char('N') => {
                    app.mode = InputMode::Normal
                }
                _ => {}
            }
            app.dirty = true;
            return Ok(false);
        }
        InputMode::Normal => {}
    }

    match key.code {
        KeyCode::Char('q') => return Ok(true),
        KeyCode::Char('?') => app.view = View::Help,
        KeyCode::Char('j') | KeyCode::Down => app.move_down(),
        KeyCode::Char('k') | KeyCode::Up => app.move_up(),
        KeyCode::Char('h') | KeyCode::Left => {
            app.focus = app.focus.saturating_sub(1);
            app.dirty = true;
        }
        KeyCode::Char('l') | KeyCode::Right => {
            app.focus = (app.focus + 1).min(2);
            app.dirty = true;
        }
        KeyCode::Tab => {
            app.focus = (app.focus + 1) % 3;
            app.dirty = true;
        }
        KeyCode::BackTab => {
            app.focus = (app.focus + 2) % 3;
            app.dirty = true;
        }
        KeyCode::Char('/') => {
            app.mode = InputMode::Search(app.query.clone());
            app.status = format!("Search: {}", app.query);
            app.dirty = true;
        }
        KeyCode::Char('f') => {
            app.filter = app.filter.next();
            app.selected_row = 0;
            app.dirty = true;
        }
        KeyCode::Char('b') => {
            app.cycle_baseline();
            app.start_selected_scan();
        }
        KeyCode::Char('r') => app.start_selected_scan(),
        KeyCode::Char('a') => {
            app.mode = InputMode::AddProject(String::new());
            app.status = "Project path: ".into();
            app.dirty = true;
        }
        KeyCode::Char('d') => {
            if app.selected_project().is_some() {
                app.mode = InputMode::ConfirmRemove;
                app.status = "Remove this project registration? [y/N]".into();
                app.dirty = true;
            }
        }
        KeyCode::Char('g') => build_generation_preview(app),
        KeyCode::Char('e') => {
            app.view = View::FileDetails;
            app.dirty = true;
        }
        KeyCode::Char('1') => {
            app.view = View::Projects;
            app.dirty = true;
        }
        KeyCode::Char('2') => {
            app.view = View::Matrix;
            app.dirty = true;
        }
        KeyCode::Char('3') => {
            app.view = View::Findings;
            app.dirty = true;
        }
        KeyCode::Char('4') => {
            app.view = View::Settings;
            app.dirty = true;
        }
        KeyCode::Enter if app.view == View::GeneratePreview => {
            if app.generation_preview.is_some() {
                app.mode = InputMode::ConfirmGenerate;
                app.status = "Write .env.example atomically? [y/N]".into();
                app.dirty = true;
            }
        }
        KeyCode::Enter if app.view == View::Projects => {
            app.start_selected_scan();
            app.view = View::Matrix;
        }
        KeyCode::Enter => {
            app.view = View::FileDetails;
            app.dirty = true;
        }
        KeyCode::Esc => {
            app.query.clear();
            app.mode = InputMode::Normal;
            app.dirty = true;
        }
        _ => {}
    }
    Ok(false)
}

fn build_generation_preview(app: &mut App) {
    let Some(report) = &app.report else {
        app.status = "Scan the selected project before generating an example".into();
        app.dirty = true;
        return;
    };
    let sources: Vec<PathBuf> = report
        .files
        .iter()
        .filter(|file| {
            !matches!(
                file.kind,
                EnvironmentFileKind::Example | EnvironmentFileKind::Template
            )
        })
        .map(|file| file.relative_path.clone())
        .collect();
    match preview(
        &report.root,
        &sources,
        Path::new(".env.example"),
        &app.audit_settings(),
    ) {
        Ok(preview) => {
            app.generation_preview = Some(preview);
            app.view = View::GeneratePreview;
            app.status = "Safe preview generated; no file has been written".into();
        }
        Err(error) => app.status = error.to_string(),
    }
    app.dirty = true;
}

struct TerminalGuard {
    terminal: Terminal<CrosstermBackend<Stdout>>,
}

impl TerminalGuard {
    fn new() -> Result<Self> {
        enable_raw_mode().context("enable terminal raw mode")?;
        let mut stdout = io::stdout();
        if let Err(error) = execute!(stdout, EnterAlternateScreen) {
            let _ = disable_raw_mode();
            return Err(error).context("enter alternate screen");
        }
        let terminal = Terminal::new(CrosstermBackend::new(stdout))?;
        Ok(Self { terminal })
    }
}

impl Drop for TerminalGuard {
    fn drop(&mut self) {
        let _ = disable_raw_mode();
        let _ = execute!(self.terminal.backend_mut(), LeaveAlternateScreen, Show);
        let _ = self.terminal.show_cursor();
    }
}

fn install_panic_hook() {
    let previous = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let _ = disable_raw_mode();
        let _ = execute!(io::stdout(), LeaveAlternateScreen, Show);
        previous(info);
    }));
}
