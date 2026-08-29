//! Layered configuration: built-in defaults -> optional TOML file -> `EVOCRAWL_*` env ->
//! CLI overrides (highest precedence), composed with [`figment`].

use std::path::Path;

use figment::{
    Figment,
    providers::{Env, Format, Serialized, Toml},
};
use serde::{Deserialize, Serialize};

use crate::error::Result;

/// A secret string (password, token, API-key value) whose `Debug` is **redacted** so it never
/// reaches a log line — even though the enclosing [`Config`] derives `Debug` and is logged at
/// `debug` level. `Deref`s to `str` so call sites read the value transparently; serde is
/// transparent so figment layering (TOML / `EVOCRAWL_*` env / CLI) sees a plain string.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Secret(pub String);

impl std::fmt::Debug for Secret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("<redacted>")
    }
}

impl std::ops::Deref for Secret {
    type Target = str;
    fn deref(&self) -> &str {
        &self.0
    }
}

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

    // --- analysis ladder (Phase 6) ---
    /// Enable Tier 1 (HTML extraction) in the analysis ladder (RENDER-01).
    pub tier1_enabled: bool,
    /// Enable Tier 2 (static JS analysis via oxc) in the analysis ladder (RENDER-02).
    pub tier2_enabled: bool,
    /// Enable Tier 3 (deterministic client-side-pattern handlers) in the ladder (RENDER-03).
    pub tier3_enabled: bool,
    /// Enable Tier 4 (bounded QuickJS execution) in the ladder (RENDER-04); effective only when the
    /// `jstier4_qjs` feature is built.
    pub tier4_enabled: bool,
    /// Escalation threshold: minimum inline-script bytes on a page to justify Tier 2 (RENDER-01).
    pub escalate_min_script_bytes: usize,

    // --- authentication (Phase 4) ---
    /// HTTP Basic credentials as `user:pass` (AUTH-02). Secret — never logged.
    pub auth_basic: Option<Secret>,
    /// HTTP Digest credentials as `user:pass` (AUTH-02). Secret — never logged.
    pub auth_digest: Option<Secret>,
    /// Bearer token (AUTH-03). Secret — never logged.
    pub auth_bearer: Option<Secret>,
    /// API-key header as `Name: Value` (AUTH-03). Secret — never logged.
    pub api_key: Option<Secret>,
    /// Netscape `cookies.txt` file to import into the session jar (AUTH-04).
    pub cookies_txt: Option<String>,
    /// JSON cookie-export file to import into the session jar (AUTH-04).
    pub cookies_json: Option<String>,
    /// Extra-headers file (`Name: Value` per line) injected on in-origin requests (AUTH-04).
    pub headers_file: Option<String>,

    // --- stateful authentication (Phase 5) ---
    /// Form-login page URL; presence selects the form-login mechanism (AUTH-01).
    pub form_login_url: Option<String>,
    /// Login form username/email field name (default `username`).
    pub form_user_field: Option<String>,
    /// Login form password field name (default `password`).
    pub form_pass_field: Option<String>,
    /// Username value to submit (AUTH-01).
    pub form_username: Option<String>,
    /// Password value to submit (AUTH-01). Secret — never logged.
    pub form_password: Option<Secret>,
    /// OAuth2 grant: `client-credentials` or `authorization-code`; presence selects OAuth2 (AUTH-05).
    pub oauth_flow: Option<String>,
    /// OAuth2 client id (AUTH-05).
    pub oauth_client_id: Option<String>,
    /// OAuth2 client secret (AUTH-05). Secret — never logged.
    pub oauth_client_secret: Option<Secret>,
    /// OAuth2 authorization endpoint (authorization-code grant) (AUTH-05).
    pub oauth_auth_url: Option<String>,
    /// OAuth2 token endpoint (AUTH-05).
    pub oauth_token_url: Option<String>,
    /// OAuth2 redirect URL registered for the client (authorization-code grant) (AUTH-05).
    pub oauth_redirect_url: Option<String>,
    /// OAuth2 scopes to request (AUTH-05).
    pub oauth_scopes: Vec<String>,
    /// Pre-obtained OAuth2 authorization code (authorization-code grant). Secret — never logged.
    pub oauth_code: Option<Secret>,
    /// PKCE verifier paired with the challenge used to obtain the code. Secret — never logged.
    pub oauth_pkce_verifier: Option<Secret>,
    /// Max bounded re-login attempts on detected auth loss; `0` disables re-login (AUTH-06).
    pub relogin_max_attempts: usize,
    /// Base backoff between re-login attempts in ms (exponential); `0` = no delay (AUTH-06).
    pub relogin_backoff_ms: u64,
    /// Extra auth-loss marker substrings (redirect target / URL / body) beyond the login heuristic.
    pub relogin_markers: Vec<String>,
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
            tier1_enabled: true,
            tier2_enabled: true,
            tier3_enabled: true,
            tier4_enabled: true,
            escalate_min_script_bytes: 1,
            auth_basic: None,
            auth_digest: None,
            auth_bearer: None,
            api_key: None,
            cookies_txt: None,
            cookies_json: None,
            headers_file: None,
            form_login_url: None,
            form_user_field: None,
            form_pass_field: None,
            form_username: None,
            form_password: None,
            oauth_flow: None,
            oauth_client_id: None,
            oauth_client_secret: None,
            oauth_auth_url: None,
            oauth_token_url: None,
            oauth_redirect_url: None,
            oauth_scopes: Vec::new(),
            oauth_code: None,
            oauth_pkce_verifier: None,
            relogin_max_attempts: 3,
            relogin_backoff_ms: 500,
            relogin_markers: Vec::new(),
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
    /// Overrides [`Config::tier1_enabled`].
    pub tier1_enabled: Option<bool>,
    /// Overrides [`Config::tier2_enabled`].
    pub tier2_enabled: Option<bool>,
    /// Overrides [`Config::tier3_enabled`].
    pub tier3_enabled: Option<bool>,
    /// Overrides [`Config::tier4_enabled`].
    pub tier4_enabled: Option<bool>,
    /// Overrides [`Config::escalate_min_script_bytes`].
    pub escalate_min_script_bytes: Option<usize>,
    /// Overrides [`Config::auth_basic`].
    pub auth_basic: Option<Secret>,
    /// Overrides [`Config::auth_digest`].
    pub auth_digest: Option<Secret>,
    /// Overrides [`Config::auth_bearer`].
    pub auth_bearer: Option<Secret>,
    /// Overrides [`Config::api_key`].
    pub api_key: Option<Secret>,
    /// Overrides [`Config::cookies_txt`].
    pub cookies_txt: Option<String>,
    /// Overrides [`Config::cookies_json`].
    pub cookies_json: Option<String>,
    /// Overrides [`Config::headers_file`].
    pub headers_file: Option<String>,
    /// Overrides [`Config::form_login_url`].
    pub form_login_url: Option<String>,
    /// Overrides [`Config::form_user_field`].
    pub form_user_field: Option<String>,
    /// Overrides [`Config::form_pass_field`].
    pub form_pass_field: Option<String>,
    /// Overrides [`Config::form_username`].
    pub form_username: Option<String>,
    /// Overrides [`Config::form_password`].
    pub form_password: Option<Secret>,
    /// Overrides [`Config::oauth_flow`].
    pub oauth_flow: Option<String>,
    /// Overrides [`Config::oauth_client_id`].
    pub oauth_client_id: Option<String>,
    /// Overrides [`Config::oauth_client_secret`].
    pub oauth_client_secret: Option<Secret>,
    /// Overrides [`Config::oauth_auth_url`].
    pub oauth_auth_url: Option<String>,
    /// Overrides [`Config::oauth_token_url`].
    pub oauth_token_url: Option<String>,
    /// Overrides [`Config::oauth_redirect_url`].
    pub oauth_redirect_url: Option<String>,
    /// Overrides [`Config::oauth_scopes`].
    pub oauth_scopes: Option<Vec<String>>,
    /// Overrides [`Config::oauth_code`].
    pub oauth_code: Option<Secret>,
    /// Overrides [`Config::oauth_pkce_verifier`].
    pub oauth_pkce_verifier: Option<Secret>,
    /// Overrides [`Config::relogin_max_attempts`].
    pub relogin_max_attempts: Option<usize>,
    /// Overrides [`Config::relogin_backoff_ms`].
    pub relogin_backoff_ms: Option<u64>,
    /// Overrides [`Config::relogin_markers`].
    pub relogin_markers: Option<Vec<String>>,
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
        if let Some(v) = overrides.tier1_enabled {
            fig = fig.merge(Serialized::default("tier1_enabled", v));
        }
        if let Some(v) = overrides.tier2_enabled {
            fig = fig.merge(Serialized::default("tier2_enabled", v));
        }
        if let Some(v) = overrides.tier3_enabled {
            fig = fig.merge(Serialized::default("tier3_enabled", v));
        }
        if let Some(v) = overrides.tier4_enabled {
            fig = fig.merge(Serialized::default("tier4_enabled", v));
        }
        if let Some(v) = overrides.escalate_min_script_bytes {
            fig = fig.merge(Serialized::default("escalate_min_script_bytes", v));
        }
        if let Some(v) = overrides.auth_basic {
            fig = fig.merge(Serialized::default("auth_basic", v));
        }
        if let Some(v) = overrides.auth_digest {
            fig = fig.merge(Serialized::default("auth_digest", v));
        }
        if let Some(v) = overrides.auth_bearer {
            fig = fig.merge(Serialized::default("auth_bearer", v));
        }
        if let Some(v) = overrides.api_key {
            fig = fig.merge(Serialized::default("api_key", v));
        }
        if let Some(v) = overrides.cookies_txt {
            fig = fig.merge(Serialized::default("cookies_txt", v));
        }
        if let Some(v) = overrides.cookies_json {
            fig = fig.merge(Serialized::default("cookies_json", v));
        }
        if let Some(v) = overrides.headers_file {
            fig = fig.merge(Serialized::default("headers_file", v));
        }
        if let Some(v) = overrides.form_login_url {
            fig = fig.merge(Serialized::default("form_login_url", v));
        }
        if let Some(v) = overrides.form_user_field {
            fig = fig.merge(Serialized::default("form_user_field", v));
        }
        if let Some(v) = overrides.form_pass_field {
            fig = fig.merge(Serialized::default("form_pass_field", v));
        }
        if let Some(v) = overrides.form_username {
            fig = fig.merge(Serialized::default("form_username", v));
        }
        if let Some(v) = overrides.form_password {
            fig = fig.merge(Serialized::default("form_password", v));
        }
        if let Some(v) = overrides.oauth_flow {
            fig = fig.merge(Serialized::default("oauth_flow", v));
        }
        if let Some(v) = overrides.oauth_client_id {
            fig = fig.merge(Serialized::default("oauth_client_id", v));
        }
        if let Some(v) = overrides.oauth_client_secret {
            fig = fig.merge(Serialized::default("oauth_client_secret", v));
        }
        if let Some(v) = overrides.oauth_auth_url {
            fig = fig.merge(Serialized::default("oauth_auth_url", v));
        }
        if let Some(v) = overrides.oauth_token_url {
            fig = fig.merge(Serialized::default("oauth_token_url", v));
        }
        if let Some(v) = overrides.oauth_redirect_url {
            fig = fig.merge(Serialized::default("oauth_redirect_url", v));
        }
        if let Some(v) = overrides.oauth_scopes {
            fig = fig.merge(Serialized::default("oauth_scopes", v));
        }
        if let Some(v) = overrides.oauth_code {
            fig = fig.merge(Serialized::default("oauth_code", v));
        }
        if let Some(v) = overrides.oauth_pkce_verifier {
            fig = fig.merge(Serialized::default("oauth_pkce_verifier", v));
        }
        if let Some(v) = overrides.relogin_max_attempts {
            fig = fig.merge(Serialized::default("relogin_max_attempts", v));
        }
        if let Some(v) = overrides.relogin_backoff_ms {
            fig = fig.merge(Serialized::default("relogin_backoff_ms", v));
        }
        if let Some(v) = overrides.relogin_markers {
            fig = fig.merge(Serialized::default("relogin_markers", v));
        }

        fig.extract().map_err(anyhow::Error::from)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secret_debug_is_redacted_and_deref_exposes() {
        let s = Secret("hunter2".to_string());
        assert_eq!(format!("{s:?}"), "<redacted>");
        assert_eq!(&*s, "hunter2"); // Deref exposes the value to call sites
    }

    #[test]
    fn config_debug_never_prints_secret_values() {
        let cfg = Config {
            auth_basic: Some(Secret("admin:s3cr3t".into())),
            auth_bearer: Some(Secret("bearer-token-xyz".into())),
            api_key: Some(Secret("api-key-abc".into())),
            ..Default::default()
        };
        let dbg = format!("{cfg:?}");
        assert!(
            !dbg.contains("s3cr3t"),
            "basic secret leaked in Debug: {dbg}"
        );
        assert!(
            !dbg.contains("bearer-token-xyz"),
            "bearer leaked in Debug: {dbg}"
        );
        assert!(
            !dbg.contains("api-key-abc"),
            "api-key leaked in Debug: {dbg}"
        );
        assert!(
            dbg.contains("<redacted>"),
            "secrets should render as <redacted>"
        );
    }
}
