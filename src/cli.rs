//! Command-line interface (clap derive).

use std::path::PathBuf;

use clap::{Parser, Subcommand};

use crate::config::ConfigOverrides;

/// EvoCrawl — a fast, self-contained security-testing web crawler (foundation build).
#[derive(Debug, Parser)]
#[command(name = "evocrawl", version, about, long_about = None)]
pub struct Cli {
    /// Path to an optional TOML config file.
    #[arg(short = 'c', long, global = true)]
    pub config: Option<PathBuf>,

    /// Log-level override (e.g. `info`, `debug`, `evocrawl=trace`). `RUST_LOG` still wins.
    #[arg(long, global = true)]
    pub log_level: Option<String>,

    /// Subcommand to run.
    #[command(subcommand)]
    pub command: Command,
}

/// Top-level subcommands.
#[derive(Debug, Subcommand)]
pub enum Command {
    /// Fetch a single URL over rustls HTTPS and print its status + final URL.
    Fetch {
        /// The URL to fetch (http/https).
        url: String,
    },
}

impl Cli {
    /// Extract the CLI-supplied config overrides.
    pub fn overrides(&self) -> ConfigOverrides {
        ConfigOverrides {
            log_level: self.log_level.clone(),
            timeout_secs: None,
        }
    }
}
