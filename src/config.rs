//! Layered configuration: built-in defaults -> optional TOML file -> `EVOCRAWL_*` env ->
//! CLI overrides (highest precedence), composed with [`figment`].

use std::path::Path;

use figment::{
    Figment,
    providers::{Env, Format, Serialized, Toml},
};
use serde::{Deserialize, Serialize};

use crate::error::Result;

/// Resolved runtime configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Config {
    /// Log-level filter (e.g. `info`, `debug`, `evocrawl=trace`). `RUST_LOG` still wins at runtime.
    pub log_level: String,
    /// Per-request timeout in seconds.
    pub timeout_secs: u64,
    /// Whether HTTP redirects are followed.
    pub follow_redirects: bool,
    /// Maximum number of redirects to follow when `follow_redirects` is set.
    pub max_redirects: usize,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            log_level: "info".to_string(),
            timeout_secs: 30,
            follow_redirects: true,
            max_redirects: 10,
        }
    }
}

/// CLI-supplied overrides layered on top of everything else. `None` fields do not override.
#[derive(Debug, Default, Clone)]
pub struct ConfigOverrides {
    /// Overrides [`Config::log_level`].
    pub log_level: Option<String>,
    /// Overrides [`Config::timeout_secs`].
    pub timeout_secs: Option<u64>,
}

impl Config {
    /// Build the layered configuration.
    ///
    /// Precedence, lowest to highest: built-in defaults, then the TOML file at `config_path`
    /// (if given), then `EVOCRAWL_*` environment variables, then the CLI `overrides`.
    pub fn load(config_path: Option<&Path>, overrides: ConfigOverrides) -> Result<Self> {
        let mut fig = Figment::from(Serialized::defaults(Config::default()));

        if let Some(path) = config_path {
            fig = fig.merge(Toml::file(path));
        }

        fig = fig.merge(Env::prefixed("EVOCRAWL_"));

        if let Some(log_level) = overrides.log_level {
            fig = fig.merge(Serialized::default("log_level", log_level));
        }
        if let Some(timeout_secs) = overrides.timeout_secs {
            fig = fig.merge(Serialized::default("timeout_secs", timeout_secs));
        }

        fig.extract().map_err(anyhow::Error::from)
    }
}
