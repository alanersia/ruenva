use clap::{Parser, Subcommand, ValueEnum};
use clap_complete::Shell;
use envtui_core::AuditSeverity;
use std::path::PathBuf;

#[derive(Debug, Parser)]
#[command(name = "envtui", version, about)]
pub struct Args {
    #[arg(long, global = true)]
    pub config: Option<PathBuf>,
    #[command(subcommand)]
    pub command: Option<Command>,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    Scan {
        path: Option<PathBuf>,
        #[arg(long, conflicts_with = "path")]
        workspace: Option<PathBuf>,
    },
    Audit {
        path: PathBuf,
        #[arg(long, value_enum, default_value_t = OutputFormat::Terminal)]
        format: OutputFormat,
        #[arg(long, value_enum)]
        fail_on: Option<SeverityArg>,
        #[arg(long, value_enum, default_value_t = BaselineArg::Auto)]
        baseline: BaselineArg,
        #[arg(long, conflicts_with = "baseline")]
        baseline_file: Option<PathBuf>,
    },
    AddProject {
        path: PathBuf,
        #[arg(long)]
        name: Option<String>,
    },
    RemoveProject {
        name_or_id: String,
    },
    ListProjects,
    GenerateExample {
        path: Option<PathBuf>,
        #[arg(long, conflicts_with = "path")]
        project: Option<String>,
        #[arg(long)]
        source: Vec<PathBuf>,
        #[arg(long, default_value = ".env.example")]
        output: PathBuf,
        #[arg(long)]
        dry_run: bool,
        #[arg(long)]
        force: bool,
        #[arg(long)]
        backup: bool,
    },
    Config {
        #[command(subcommand)]
        command: ConfigCommand,
    },
    Completions {
        shell: Shell,
    },
    Doctor,
}

#[derive(Debug, Subcommand)]
pub enum ConfigCommand {
    Path,
    Show,
    Validate,
}

#[derive(Clone, Copy, Debug, ValueEnum)]
pub enum OutputFormat {
    Terminal,
    Json,
    Sarif,
}

#[derive(Clone, Copy, Debug, ValueEnum)]
pub enum SeverityArg {
    Info,
    Warning,
    Error,
    Critical,
}

#[derive(Clone, Copy, Debug, ValueEnum)]
pub enum BaselineArg {
    Auto,
    Union,
    Example,
    Majority,
}

impl From<SeverityArg> for AuditSeverity {
    fn from(value: SeverityArg) -> Self {
        match value {
            SeverityArg::Info => Self::Info,
            SeverityArg::Warning => Self::Warning,
            SeverityArg::Error => Self::Error,
            SeverityArg::Critical => Self::Critical,
        }
    }
}
