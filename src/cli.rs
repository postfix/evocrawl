//! Command-line interface (clap derive).

use std::path::PathBuf;

use clap::{Parser, Subcommand};

use crate::config::{ConfigOverrides, Secret};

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

    /// Crawl a target within scope: concurrent frontier, limits, politeness, safety.
    Crawl {
        /// The seed URL to crawl (http/https).
        url: String,

        /// Max concurrent in-flight fetches.
        #[arg(long)]
        concurrency: Option<usize>,

        /// Max crawl depth from the seed (seed = 0).
        #[arg(long)]
        max_depth: Option<usize>,

        /// Max pages fetched before stopping.
        #[arg(long)]
        max_pages: Option<usize>,

        /// Overall wall-clock budget in seconds (0 = unlimited).
        #[arg(long)]
        crawl_timeout: Option<u64>,

        /// Additional in-scope host (repeatable). Bare host matches any port; `host:port` is exact.
        #[arg(long = "scope-host")]
        scope_host: Vec<String>,

        /// URL must contain at least one include pattern, if any given (repeatable).
        #[arg(long = "include")]
        include: Vec<String>,

        /// URL must not contain any exclude pattern (repeatable).
        #[arg(long = "exclude")]
        exclude: Vec<String>,

        /// Per-host request rate (requests/second); 0 disables rate limiting.
        #[arg(long)]
        rate: Option<u32>,

        /// Disable per-host rate limiting (equivalent to `--rate 0`).
        #[arg(long = "no-rate-limit")]
        no_rate_limit: bool,

        /// Do not honor robots.txt.
        #[arg(long = "no-robots")]
        no_robots: bool,

        /// Disable the destructive-action filter (follow logout/delete/... links).
        #[arg(long = "no-destructive-filter")]
        no_destructive_filter: bool,

        /// Replace the destructive-action blocklist with these tokens (repeatable).
        #[arg(long = "destructive")]
        destructive: Vec<String>,

        /// Write the machine-readable attack-surface report to this file (OUT-01).
        #[arg(long, short = 'o')]
        output: Option<PathBuf>,

        /// Output format for `--output`: `json` (default) or `ndjson`.
        #[arg(long)]
        format: Option<String>,

        /// HTTP Basic credentials as `user:pass` (AUTH-02). Prefer `EVOCRAWL_AUTH_BASIC` for secrets.
        #[arg(long = "auth-basic")]
        auth_basic: Option<String>,

        /// HTTP Digest credentials as `user:pass` (AUTH-02). Prefer `EVOCRAWL_AUTH_DIGEST` for secrets.
        #[arg(long = "auth-digest")]
        auth_digest: Option<String>,

        /// Bearer token — sent as `Authorization: Bearer <token>` (AUTH-03). Prefer `EVOCRAWL_AUTH_BEARER`.
        #[arg(long = "auth-bearer")]
        auth_bearer: Option<String>,

        /// API-key header as `Name: Value` — e.g. `X-API-Key: secret` (AUTH-03).
        #[arg(long = "api-key")]
        api_key: Option<String>,

        /// Import cookies from a Netscape `cookies.txt` file into the session jar (AUTH-04).
        #[arg(long = "cookies")]
        cookies: Option<PathBuf>,

        /// Import cookies from a JSON cookie-export file into the session jar (AUTH-04).
        #[arg(long = "cookies-json")]
        cookies_json: Option<PathBuf>,

        /// Load extra request headers (`Name: Value` per line) from a file (AUTH-04).
        #[arg(long = "headers-file")]
        headers_file: Option<PathBuf>,
    },
}

impl Cli {
    /// Base config overrides carried by the global flags.
    pub fn overrides(&self) -> ConfigOverrides {
        ConfigOverrides {
            log_level: self.log_level.clone(),
            ..Default::default()
        }
    }

    /// Full config overrides for a `crawl` invocation: global flags + crawl-specific args. Returns
    /// `None` when the command is not `crawl`.
    pub fn crawl_overrides(&self) -> Option<ConfigOverrides> {
        let Command::Crawl {
            concurrency,
            max_depth,
            max_pages,
            crawl_timeout,
            scope_host,
            include,
            exclude,
            rate,
            no_rate_limit,
            no_robots,
            no_destructive_filter,
            destructive,
            output,
            format,
            auth_basic,
            auth_digest,
            auth_bearer,
            api_key,
            cookies,
            cookies_json,
            headers_file,
            ..
        } = &self.command
        else {
            return None;
        };

        let rate_per_sec = if *no_rate_limit { Some(0) } else { *rate };

        Some(ConfigOverrides {
            log_level: self.log_level.clone(),
            timeout_secs: None,
            concurrency: *concurrency,
            max_depth: *max_depth,
            max_pages: *max_pages,
            crawl_timeout_secs: *crawl_timeout,
            scope_hosts: (!scope_host.is_empty()).then(|| scope_host.clone()),
            include_patterns: (!include.is_empty()).then(|| include.clone()),
            exclude_patterns: (!exclude.is_empty()).then(|| exclude.clone()),
            rate_per_sec,
            respect_robots: no_robots.then_some(false),
            destructive_filter: no_destructive_filter.then_some(false),
            destructive_blocklist: (!destructive.is_empty()).then(|| destructive.clone()),
            output: output
                .as_ref()
                .map(|p| p.to_string_lossy().into_owned()),
            output_format: format.clone(),
            auth_basic: auth_basic.clone().map(Secret),
            auth_digest: auth_digest.clone().map(Secret),
            auth_bearer: auth_bearer.clone().map(Secret),
            api_key: api_key.clone().map(Secret),
            cookies_txt: cookies.as_ref().map(|p| p.to_string_lossy().into_owned()),
            cookies_json: cookies_json.as_ref().map(|p| p.to_string_lossy().into_owned()),
            headers_file: headers_file.as_ref().map(|p| p.to_string_lossy().into_owned()),
        })
    }
}
