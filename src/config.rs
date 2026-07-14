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
    /// Whether HTTP redirects are followed (single-URL `fetch` only).
    pub follow_redirects: bool,
    /// Maximum number of redirects to follow when `follow_redirects` is set.
    pub max_redirects: usize,

    // --- crawl engine (Phase 2) ---
    /// Max concurrent in-flight fetches (CRAWL-01).
    pub concurrency: usize,
    /// Max crawl depth from the seed (seed = 0) (CRAWL-04).
    pub max_depth: usize,
    /// Max pages fetched before stopping (CRAWL-04).
    pub max_pages: usize,
    /// Overall wall-clock budget in seconds; `0` = unlimited (CRAWL-04).
    pub crawl_timeout_secs: u64,
    /// Additional in-scope hosts beyond the seed authority (CRAWL-03).
    pub scope_hosts: Vec<String>,
    /// URL include substring patterns (CRAWL-03).
    pub include_patterns: Vec<String>,
    /// URL exclude substring patterns (CRAWL-03).
    pub exclude_patterns: Vec<String>,
    /// Per-host request rate (requests/second); `0` disables rate limiting (CRAWL-05).
    pub rate_per_sec: u32,
    /// Honor robots.txt (CRAWL-05).
    pub respect_robots: bool,
    /// Enable the destructive-action filter (CRAWL-06).
    pub destructive_filter: bool,
    /// Destructive-action token blocklist; empty → built-in default (CRAWL-06).
    pub destructive_blocklist: Vec<String>,
    /// User-agent string (robots matching + request header).
    pub user_agent: String,

    // --- output (Phase 3) ---
    /// Optional path to write the machine-readable attack-surface report to (OUT-01).
    pub output: Option<String>,
    /// Report format for `output`: `json` (default) or `ndjson`.
    pub output_format: String,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            log_level: "info".to_string(),
            timeout_secs: 30,
            follow_redirects: true,
            max_redirects: 10,
            concurrency: 8,
            max_depth: 5,
            max_pages: 1000,
            crawl_timeout_secs: 0,
            scope_hosts: Vec::new(),
            include_patterns: Vec::new(),
            exclude_patterns: Vec::new(),
            rate_per_sec: 4,
            respect_robots: true,
            destructive_filter: true,
            destructive_blocklist: Vec::new(),
            user_agent: concat!("evocrawl/", env!("CARGO_PKG_VERSION")).to_string(),
            output: None,
            output_format: "json".to_string(),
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
    /// Overrides [`Config::concurrency`].
    pub concurrency: Option<usize>,
    /// Overrides [`Config::max_depth`].
    pub max_depth: Option<usize>,
    /// Overrides [`Config::max_pages`].
    pub max_pages: Option<usize>,
    /// Overrides [`Config::crawl_timeout_secs`].
    pub crawl_timeout_secs: Option<u64>,
    /// Overrides [`Config::scope_hosts`].
    pub scope_hosts: Option<Vec<String>>,
    /// Overrides [`Config::include_patterns`].
    pub include_patterns: Option<Vec<String>>,
    /// Overrides [`Config::exclude_patterns`].
    pub exclude_patterns: Option<Vec<String>>,
    /// Overrides [`Config::rate_per_sec`].
    pub rate_per_sec: Option<u32>,
    /// Overrides [`Config::respect_robots`].
    pub respect_robots: Option<bool>,
    /// Overrides [`Config::destructive_filter`].
    pub destructive_filter: Option<bool>,
    /// Overrides [`Config::destructive_blocklist`].
    pub destructive_blocklist: Option<Vec<String>>,
    /// Overrides [`Config::output`].
    pub output: Option<String>,
    /// Overrides [`Config::output_format`].
    pub output_format: Option<String>,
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
        if let Some(v) = overrides.concurrency {
            fig = fig.merge(Serialized::default("concurrency", v));
        }
        if let Some(v) = overrides.max_depth {
            fig = fig.merge(Serialized::default("max_depth", v));
        }
        if let Some(v) = overrides.max_pages {
            fig = fig.merge(Serialized::default("max_pages", v));
        }
        if let Some(v) = overrides.crawl_timeout_secs {
            fig = fig.merge(Serialized::default("crawl_timeout_secs", v));
        }
        if let Some(v) = overrides.scope_hosts {
            fig = fig.merge(Serialized::default("scope_hosts", v));
        }
        if let Some(v) = overrides.include_patterns {
            fig = fig.merge(Serialized::default("include_patterns", v));
        }
        if let Some(v) = overrides.exclude_patterns {
            fig = fig.merge(Serialized::default("exclude_patterns", v));
        }
        if let Some(v) = overrides.rate_per_sec {
            fig = fig.merge(Serialized::default("rate_per_sec", v));
        }
        if let Some(v) = overrides.respect_robots {
            fig = fig.merge(Serialized::default("respect_robots", v));
        }
        if let Some(v) = overrides.destructive_filter {
            fig = fig.merge(Serialized::default("destructive_filter", v));
        }
        if let Some(v) = overrides.destructive_blocklist {
            fig = fig.merge(Serialized::default("destructive_blocklist", v));
        }
        if let Some(v) = overrides.output {
            fig = fig.merge(Serialized::default("output", v));
        }
        if let Some(v) = overrides.output_format {
            fig = fig.merge(Serialized::default("output_format", v));
        }

        fig.extract().map_err(anyhow::Error::from)
    }
}
