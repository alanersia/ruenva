mod args;
mod commands;
mod terminal;

use args::Args;
use clap::Parser;
use std::{
    fs::{self, OpenOptions},
    process::ExitCode,
    sync::Mutex,
};
use tracing_subscriber::EnvFilter;

fn main() -> ExitCode {
    if let Err(error) = init_tracing() {
        eprintln!("envtui: logging unavailable: {error}");
    }
    match commands::run(Args::parse()) {
        Ok(code) => ExitCode::from(code),
        Err(failure) => {
            eprintln!("envtui: {:#}", failure.error);
            ExitCode::from(failure.exit_code)
        }
    }
}

fn init_tracing() -> anyhow::Result<()> {
    let path = envtui_config::log_path()?;
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let file = OpenOptions::new().create(true).append(true).open(path)?;
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("envtui=info")),
        )
        .with_ansi(false)
        .with_writer(Mutex::new(file))
        .try_init()
        .map_err(|error| anyhow::anyhow!(error.to_string()))?;
    Ok(())
}
