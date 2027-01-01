//! The concurrent crawl engine (CRAWL-01..06, EXTRACT-01, SEC-01).
//!
//! A single coordinator task owns the frontier and dedup set; it drains the frontier spawning
//! bounded worker tasks (each holding a semaphore permit) and absorbs their results, enqueuing
//! newly discovered in-scope, non-destructive links. Termination is natural (frontier + in-flight
//! both empty), by limit (max-pages / depth / deadline), or by Ctrl-C — every path returns a
//! flushed [`CrawlReport`].
//!
//! Redirects are handled manually (client uses `redirect::Policy::none`): a 3xx `Location` is
//! scope-checked *before* it is followed, so an off-scope redirect is recorded but never fetched
//! and a redirect chain cannot leave scope (SEC-01). In-scope redirect targets are pushed back
//! through the frontier so dedup still guarantees each canonical URL is fetched at most once.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use reqwest::header::{CONTENT_TYPE, HeaderMap, LOCATION};
use serde::{Deserialize, Serialize};
use tokio::sync::Semaphore;
use tokio::task::JoinSet;
use url::Url;

use crate::auth::{Auth, AuthContext, AuthScope, OriginScopedJar, build_jar, parse_headers_file};
use crate::config::Config;
use crate::destructive::{default_blocklist, is_destructive};
use crate::error::{EvoError, Result};
use crate::fetch::build_crawl_client;
use crate::frontier::{Frontier, QueueItem};
use crate::ladder::{Ladder, LadderConfig, ResponseCtx};
use crate::login::{self, FormLogin};
use crate::normalize::{Normalized, normalize};
use crate::oauth::{self, OAuth2Grant, OAuth2Settings};
use crate::ratelimit::HostRateLimiter;
use crate::report::{DomCapabilityRow, EvoProvenance, ExecutionXssRecord, RevealEdge, TaintFlowRecord};
use crate::revision::{self, TargetRevision};
use crate::robots::RobotsCache;
use crate::scope::{Scope, authority};
use crate::session::{Outcome, ReAuth, ReloginGuard};
use crate::state::{ControlState, route_class, structure_signature};
#[cfg(feature = "proto")]
use crate::surface::WsEndpoint;
#[cfg(feature = "discover")]
use crate::surface::RestOperation;
use crate::surface::{DiscoveredEndpoint, Form, PageForm};

use crate::detect::harness::{Harness, Identity};
use crate::detect::idor;
use crate::evo::{
    DefaultExecutor, Engine, EngineConfig, EvoEgressConfig, NoReveal, Sequence, SidecarExecutor,
    WeightedFitness, eliminate_navigating_genes,
};
use evocrawl_sidecar_proto as proto;

/// Maximum response body bytes the crawler will read before discarding the body (SEC-EXHAUSTION).
/// A hostile server cannot force unbounded allocation by returning an arbitrarily large body.
const MAX_BODY_BYTES: usize = 10 * 1024 * 1024; // 10 MiB

/// Evo (ESM) run configuration attached to a crawl (EVO-07). `CrawlOptions.evo = None` means evo is
/// OFF and the crawl is byte-identical to pre-P17 behavior. Reuses the P14 [`EngineConfig`] (seed,
/// generations, population/sequence bounds, weights) and the P15 [`EvoEgressConfig`] (submit-forms
/// gate, request sub-ceiling), wired via the existing direct-flag CLI convention (not figment, per P15).
#[derive(Debug, Clone)]
pub struct EvoRunConfig {
    /// GA engine hyperparameters + seed (EVO-03 determinism source).
    pub engine: EngineConfig,
    /// Evo egress policy: `submit_forms` gate + `max_requests` sub-ceiling (EVO-09 / RT:MAJOR-12).
    pub egress: EvoEgressConfig,
    /// Opt-in Tier-5 sidecar binary path (`--sidecar`/`--sidecar-bin`, P19). `None` ⇒ the default
    /// no-browser [`DefaultExecutor`]; `Some` ⇒ drive faithful DOM genes via the out-of-process
    /// `evocrawl-sidecar`. The sidecar binary graph is disjoint from this (default) binary (BUILD-06).
    pub sidecar_bin: Option<String>,
    /// v19.0 UNDOC-01 (opt-in, `#[cfg(feature="discover")]`): enable GA-driven UNDOCUMENTED-op
    /// discovery — `seed_undoc_op_genes` mints QUARANTINED guessed candidates in `run_esm`. OFF ⇒
    /// byte-identical to v15/v18 (no undocumented probes). Requires `--evo`.
    #[cfg(feature = "discover")]
    pub undoc_discovery: bool,
    /// v19.0 UNDOC-01: per-page undocumented-candidate cap `C` (0 ⇒ [`crate::evo::DEFAULT_UNDOC_CANDIDATE_CAP`]).
    #[cfg(feature = "discover")]
    pub undoc_probe_budget: usize,
}

/// Resolved options for a single crawl run, derived from [`Config`] (+ the CLI seed).
#[derive(Debug, Clone)]
pub struct CrawlOptions {
    /// Max concurrent in-flight fetches (CRAWL-01).
    pub concurrency: usize,
    /// Max crawl depth from the seed (seed = 0).
    pub max_depth: usize,
    /// Max number of pages fetched before stopping (CRAWL-04).
    pub max_pages: usize,
    /// Overall wall-clock budget; `None` = unlimited (CRAWL-04).
    pub crawl_timeout: Option<Duration>,
    /// Per-request timeout.
    pub request_timeout: Duration,
    /// Max redirect hops per chain (SEC-01 chain cap).
    pub max_redirects: usize,
    /// Additional in-scope hosts beyond the seed's authority.
    pub scope_hosts: Vec<String>,
    /// URL include substring patterns (URL must contain at least one, if any set).
    pub includes: Vec<String>,
    /// URL exclude substring patterns (URL must contain none).
    pub excludes: Vec<String>,
    /// Per-host request rate (requests/second); `0` disables rate limiting (CRAWL-05).
    pub rate_per_sec: u32,
    /// Whether to honor robots.txt (CRAWL-05).
    pub respect_robots: bool,
    /// Whether the destructive-action filter is active (CRAWL-06).
    pub destructive_filter: bool,
    /// Destructive-action token blocklist (CRAWL-06).
    pub destructive_blocklist: Vec<String>,
    /// User-agent string (robots matching + request header).
    pub user_agent: String,
    /// Authentication mechanism to apply to in-origin requests (AUTH-02/03/04).
    pub auth: Auth,
    /// Netscape `cookies.txt` file to import into the session jar (AUTH-04).
    pub cookies_txt: Option<String>,
    /// JSON cookie-export file to import into the session jar (AUTH-04).
    pub cookies_json: Option<String>,
    /// Extra-headers file to inject on in-origin requests (AUTH-04).
    pub headers_file: Option<String>,
    /// Max bounded re-login attempts on detected auth loss; `0` disables re-login (AUTH-06).
    pub relogin_max_attempts: usize,
    /// Base backoff between re-login attempts (exponential) (AUTH-06).
    pub relogin_backoff: Duration,
    /// Extra auth-loss marker substrings beyond the built-in login heuristic (AUTH-06).
    pub relogin_markers: Vec<String>,
    /// Analysis-ladder configuration: per-tier toggles + escalation threshold (RENDER-01).
    pub ladder: LadderConfig,
    /// Evo (ESM) integration config (EVO-07); `None` = evo OFF = byte-identical pre-P17 behavior.
    pub evo: Option<EvoRunConfig>,
    /// Operator-supplied deployment id (REVISION-04): when set (CLI `--deployment-id` or
    /// `EVOCRAWL_DEPLOYMENT_ID`), it is authoritative and makes `revision_id` deterministic
    /// regardless of the auto signals. Threaded directly in `main` (not figment), like `--evo`.
    pub deployment_id: Option<String>,
}

impl CrawlOptions {
    /// Build crawl options from the resolved [`Config`].
    pub fn from_config(cfg: &Config) -> Self {
        Self {
            concurrency: cfg.concurrency.max(1),
            max_depth: cfg.max_depth,
            max_pages: cfg.max_pages.max(1),
            crawl_timeout: (cfg.crawl_timeout_secs > 0)
                .then(|| Duration::from_secs(cfg.crawl_timeout_secs)),
            request_timeout: Duration::from_secs(cfg.timeout_secs),
            max_redirects: cfg.max_redirects,
            scope_hosts: cfg.scope_hosts.clone(),
            includes: cfg.include_patterns.clone(),
            excludes: cfg.exclude_patterns.clone(),
            rate_per_sec: cfg.rate_per_sec,
            respect_robots: cfg.respect_robots,
            destructive_filter: cfg.destructive_filter,
            destructive_blocklist: if cfg.destructive_blocklist.is_empty() {
                default_blocklist()
            } else {
                cfg.destructive_blocklist.clone()
            },
            user_agent: cfg.user_agent.clone(),
            auth: build_auth(cfg),
            cookies_txt: cfg.cookies_txt.clone(),
            cookies_json: cfg.cookies_json.clone(),
            headers_file: cfg.headers_file.clone(),
            relogin_max_attempts: cfg.relogin_max_attempts,
            relogin_backoff: Duration::from_millis(cfg.relogin_backoff_ms),
            relogin_markers: cfg.relogin_markers.clone(),
            ladder: LadderConfig {
                tier1: cfg.tier1_enabled,
                tier2: cfg.tier2_enabled,
                tier3: cfg.tier3_enabled,
                tier4: cfg.tier4_enabled,
                escalate_min_script_bytes: cfg.escalate_min_script_bytes,
                ..LadderConfig::default()
            },
            // Evo is OFF by default; the `crawl --evo` direct flags populate this in `main` (P15
            // convention), NOT figment, so evo-off crawls stay byte-identical to pre-P17.
            evo: None,
            // Revision deployment id is threaded directly in `main` (like `--evo`), not figment.
            deployment_id: None,
        }
    }
}

/// Derive the auth mechanism from config, preferring the Phase-5 stateful mechanisms (form login,
/// then OAuth2) over the Phase-4 stateless ones. Presence of `form_login_url` selects form login;
/// a recognized `oauth_flow` selects OAuth2; otherwise [`Auth::resolve`] handles the stateless set.
fn build_auth(cfg: &Config) -> Auth {
    if let Some(login_url) = &cfg.form_login_url {
        return Auth::Form(FormLogin {
            login_url: login_url.clone(),
            user_field: cfg
                .form_user_field
                .clone()
                .unwrap_or_else(|| "username".to_string()),
            pass_field: cfg
                .form_pass_field
                .clone()
                .unwrap_or_else(|| "password".to_string()),
            username: cfg.form_username.clone().unwrap_or_default(),
            password: cfg
                .form_password
                .as_deref()
                .map(str::to_string)
                .unwrap_or_default(),
        });
    }
    if let Some(flow) = &cfg.oauth_flow
        && let Some(grant) = OAuth2Grant::parse(flow)
    {
        return Auth::OAuth2(OAuth2Settings {
            grant,
            client_id: cfg.oauth_client_id.clone().unwrap_or_default(),
            client_secret: cfg.oauth_client_secret.as_deref().map(str::to_string),
            auth_url: cfg.oauth_auth_url.clone(),
            token_url: cfg.oauth_token_url.clone().unwrap_or_default(),
            redirect_url: cfg.oauth_redirect_url.clone(),
            scopes: cfg.oauth_scopes.clone(),
            auth_code: cfg.oauth_code.as_deref().map(str::to_string),
            pkce_verifier: cfg.oauth_pkce_verifier.as_deref().map(str::to_string),
        });
    }
    Auth::resolve(
        cfg.auth_basic.as_deref(),
        cfg.auth_digest.as_deref(),
        cfg.auth_bearer.as_deref(),
        cfg.api_key.as_deref(),
        cfg.cookies_txt.is_some() || cfg.cookies_json.is_some() || cfg.headers_file.is_some(),
    )
}

/// Why the crawl stopped.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StopReason {
    /// Still running (internal initial state).
    Running,
    /// Frontier drained naturally.
    Completed,
    /// Hit the max-pages budget.
    MaxPages,
    /// Hit the wall-clock deadline.
    Deadline,
    /// Interrupted by Ctrl-C / signal.
    Signal,
}

/// A page that was fetched.
#[derive(Debug, Clone, Serialize)]
pub struct FetchedPage {
    /// Final URL fetched.
    pub url: String,
    /// HTTP status code.
    pub status: u16,
    /// Depth from the seed.
    pub depth: usize,
    /// Number of in-scope links discovered on the page.
    pub discovered: usize,
    /// The auth state under which the page was reached (mechanism label, or `unauthenticated`).
    pub auth_state: String,
}

/// A recorded (but not followed) off-scope redirect (SEC-01).
#[derive(Debug, Clone, Serialize)]
pub struct RedirectRecord {
    /// The URL that issued the redirect.
    pub from: String,
    /// The `Location` target (off-scope; not fetched).
    pub to: String,
    /// The 3xx status.
    pub status: u16,
}

/// The result of a crawl run.
#[cfg_attr(not(feature = "secretscan"), derive(Debug))]
#[derive(Clone, Serialize)]
#[cfg_attr(feature = "secretscan", serde(remote = "Self"))]
pub struct CrawlReport {
    /// The seed URL.
    pub seed: String,
    /// Pages fetched (in fetch order).
    pub fetched: Vec<FetchedPage>,
    /// Forms discovered across all fetched pages (EXTRACT-02).
    pub forms: Vec<PageForm>,
    /// Endpoints synthesized by the analysis ladder (Tier 2 static-JS / Tier 3 handlers) (RENDER-02/03).
    pub discovered_endpoints: Vec<DiscoveredEndpoint>,
    /// Discovered links skipped as destructive (CRAWL-06).
    pub skipped_destructive: Vec<String>,
    /// Discovered links skipped as robots-disallowed (CRAWL-05).
    pub skipped_robots: Vec<String>,
    /// Discovered links skipped as out-of-scope (CRAWL-03).
    pub off_scope: Vec<String>,
    /// Off-scope redirects recorded but not followed (SEC-01).
    pub off_scope_redirects: Vec<RedirectRecord>,
    /// Per-URL fetch errors.
    pub errors: Vec<(String, String)>,
    /// Why the crawl stopped.
    pub stopped_reason: StopReason,
    /// Bounded re-login attempts made on detected auth loss (AUTH-06).
    pub relogin_attempts: usize,
    /// Re-login attempts that succeeded (AUTH-06).
    pub relogin_succeeded: usize,
    /// Whether re-login exhausted its bound and gave up (AUTH-06) — never an infinite loop.
    pub auth_gave_up: bool,
    /// Additive evo provenance (EVO-08a); empty when evo is off. Skipped from JSON when empty.
    #[serde(default, skip_serializing_if = "EvoProvenance::is_empty")]
    pub evo: EvoProvenance,
    /// Exposed credentials found by the passive secret scan (SECRET-01). Empty when `secretscan` is
    /// off; the field is absent from the default build.
    #[cfg(feature = "secretscan")]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub secret_findings: Vec<crate::secretscan::SecretFinding>,
    #[cfg(feature = "secretscan")]
    #[serde(skip_serializing_if = "crate::secretscan::Coverage::is_complete")]
    pub secret_coverage: crate::secretscan::Coverage,
    /// Where the aggregate admission of this crawl stopped: the sort key of the first group that did
    /// not fit, a cost and a location. The location holds its address as served, which can contain a
    /// credential; it is never serialized, so it exists only while the crawl runs.
    #[cfg(feature = "secretscan")]
    #[serde(skip)]
    pub(crate) secret_admission: crate::secretscan::AdmissionCut,
    /// The authorities that serve the site itself (SECRET-08): the seed's, and those its own
    /// redirect chain reached.
    #[cfg(feature = "secretscan")]
    #[serde(skip)]
    pub(crate) secret_first_party: Vec<String>,
    /// How many captured bodies the provider pass ran over completely (OUT-23): what lets a later
    /// `scan` tell a completed scan without findings from a surface that recorded none.
    #[cfg(feature = "secretscan")]
    #[serde(default, skip_serializing_if = "crate::secretscan::is_zero")]
    pub secret_scanned_bodies: u64,
    /// Scripts whose string literals the syntax walk read during the crawl (SECRET-06): what lets a
    /// later `scan` tell `script-literals` supported from unavailable.
    #[cfg(feature = "secretscan")]
    #[serde(default, skip_serializing_if = "crate::secretscan::is_zero")]
    pub secret_literal_scripts: u64,
    /// Some script got no full-script harvest; limits the literal coverage rows only.
    #[cfg(feature = "secretscan")]
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub secret_literal_incomplete: bool,
    /// The black-box target revision pinned at the seed fetch (REVISION-02). Default (empty) when
    /// the seed could not be observed; serialized as part of the report.
    pub target_revision: TargetRevision,
    /// Recovered WebSocket endpoints (P37, WS-01); empty unless a `proto-ws` adapter feature is on.
    #[cfg(feature = "proto")]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ws_endpoints: Vec<WsEndpoint>,
    /// v15.0 DISCOVER-10 (P85): REST operations discovered by the in-scan discovery loop (recovered
    /// from live realization observations), folded here at the coordinator's determinism barrier and
    /// copied into the detect-engine surface by [`crate::report::AttackSurface::from_report`]. Empty
    /// unless the `discover` feature is on AND a page surfaced an op. Absent under default
    /// (byte-unchanged).
    #[cfg(feature = "discover")]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rest_operations: Vec<RestOperation>,
    /// Undocumented GraphQL query fields that `--undoc-discovery` confirmed; copied into the surface
    /// like `rest_operations`. Empty unless the `discover` feature is on.
    #[cfg(feature = "discover")]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub graphql_operations: Vec<crate::surface::GraphQlOperation>,
    /// Keys of the entries above that are deduplicated while the crawl runs (never serialized).
    #[serde(skip)]
    seen: Seen,
}

/// A page keeps up to this many times the bytes it sent without any limit: the densest ordinary
/// page measured stores about 9 times (rule 1 of the decision on the memory of a crawl).
const FREE_MULTIPLE: usize = 32;

/// What all the pages of one crawl together may keep beyond [`FREE_MULTIPLE`] times what they sent:
/// 1 GiB, taken once and never given back. A page chooses the length of its own address (up to
/// about 65,000 bytes by a redirect), and a short reference on it is stored in full in the frontier
/// and the report, so a page of a few kilobytes can make the crawl keep megabytes. The limit of one
/// page's analysis (see `crate::normalize`) is given back when the analysis ends; this one is not.
pub const MULTIPLIED_TOTAL_BYTES: usize = 1 << 30;

/// The total of [`MULTIPLIED_TOTAL_BYTES`] that is left, and the entries refused for lack of it.
#[derive(Debug, Clone)]
struct Multiplied {
    left: usize,
    left_out: usize,
}

impl Default for Multiplied {
    fn default() -> Self {
        Self::with_total(MULTIPLIED_TOTAL_BYTES)
    }
}

impl Multiplied {
    fn with_total(total: usize) -> Self {
        Self { left: total, left_out: 0 }
    }
}

/// What one page may still keep for free: [`FREE_MULTIPLE`] times the bytes it sent.
struct PageShare {
    free: usize,
}

impl PageShare {
    fn new(received: usize) -> Self {
        Self { free: received.saturating_mul(FREE_MULTIPLE) }
    }

    /// Keep an entry of `bytes`: from the free share of the page, else from the total of the crawl.
    /// `false` when neither has room: the entry is left out and counted.
    fn admit(&mut self, total: &mut Multiplied, bytes: usize) -> bool {
        if bytes <= self.free {
            self.free -= bytes;
            return true;
        }
        if bytes <= total.left {
            total.left -= bytes;
            return true;
        }
        total.left_out += 1;
        false
    }
}

/// Keys of the report lists that skip repeats, so a repeat is found in constant time instead of by
/// comparison with all earlier entries. [`absorb`] and [`enqueue_charged`] are the only writers of
/// these lists during a crawl; the sets are private, so they stay in step with the lists.
#[derive(Debug, Clone, Default)]
struct Seen {
    /// What the crawl keeps beyond what its pages sent (see [`Multiplied`]).
    multiplied: Multiplied,
    endpoints: std::collections::HashSet<(String, String)>,
    #[cfg(feature = "proto")]
    ws: std::collections::HashSet<String>,
    evo_endpoints: std::collections::HashSet<String>,
    /// (method, address) and (address, name) of the confirmed operations listed
    #[cfg(feature = "discover")]
    rest_operations: std::collections::HashSet<(String, String)>,
    #[cfg(feature = "discover")]
    graphql_operations: std::collections::HashSet<(String, String)>,
    robots: std::collections::HashSet<String>,
    destructive: std::collections::HashSet<String>,
    off_scope: std::collections::HashSet<String>,
}

#[cfg(feature = "secretscan")]
impl Serialize for CrawlReport {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        let surface = crate::report::AttackSurface::from_report(self);
        let mut outward = self.clone();
        // one matcher for every location of this report
        let secrets = crate::secretscan::Secrets::new(&self.secret_findings, self.secret_coverage.is_partial());
        let redact = |value: &mut String| secrets.redact(value);
        outward.seed = surface.seed;
        outward.secret_findings = surface.secret_findings;
        for page in &mut outward.fetched {
            redact(&mut page.url);
        }
        outward.forms = surface.forms;
        outward.discovered_endpoints = surface.discovered_endpoints;
        outward.evo = surface.evo;
        outward.target_revision = surface.target_revision;
        #[cfg(feature = "proto")]
        { outward.ws_endpoints = surface.ws_endpoints; }
        #[cfg(feature = "discover")]
        {
            outward.rest_operations = surface.rest_operations;
            outward.graphql_operations = surface.graphql_operations;
        }
        outward.skipped_destructive.iter_mut().for_each(redact);
        outward.skipped_robots.iter_mut().for_each(redact);
        outward.off_scope.iter_mut().for_each(redact);
        for redirect in &mut outward.off_scope_redirects {
            redact(&mut redirect.from);
            redact(&mut redirect.to);
        }
        for (url, error) in &mut outward.errors {
            redact(url);
            *error = "[redacted]".to_owned();
        }
        CrawlReport::serialize(&outward, serializer)
    }
}

#[cfg(feature = "secretscan")]
impl std::fmt::Debug for CrawlReport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("CrawlReport(<redacted>)")
    }
}

impl CrawlReport {
    fn new(seed: &str) -> Self {
        Self {
            seed: seed.to_string(),
            fetched: Vec::new(),
            forms: Vec::new(),
            discovered_endpoints: Vec::new(),
            skipped_destructive: Vec::new(),
            skipped_robots: Vec::new(),
            off_scope: Vec::new(),
            off_scope_redirects: Vec::new(),
            errors: Vec::new(),
            stopped_reason: StopReason::Running,
            relogin_attempts: 0,
            relogin_succeeded: 0,
            auth_gave_up: false,
            evo: EvoProvenance::default(),
            target_revision: TargetRevision::default(),
            #[cfg(feature = "secretscan")]
            secret_findings: Vec::new(),
            #[cfg(feature = "secretscan")]
            secret_coverage: Default::default(),
            #[cfg(feature = "secretscan")]
            secret_admission: Default::default(),
            #[cfg(feature = "secretscan")]
            secret_first_party: Url::parse(seed).ok().and_then(|seed| authority(&seed)).into_iter().collect(),
            #[cfg(feature = "secretscan")]
            secret_scanned_bodies: 0,
            #[cfg(feature = "secretscan")]
            secret_literal_scripts: 0,
            #[cfg(feature = "secretscan")]
            secret_literal_incomplete: false,
            #[cfg(feature = "proto")]
            ws_endpoints: Vec::new(),
            #[cfg(feature = "discover")]
            rest_operations: Vec::new(),
            #[cfg(feature = "discover")]
            graphql_operations: Vec::new(),
            seen: Seen::default(),
        }
    }

    /// A copy of the fields [`crate::report::AttackSurface::from_report`] reads (not the lists of
    /// skipped and off-scope addresses, nor the sets that dedup entries during the crawl).
    pub(crate) fn clone_for_surface(&self) -> CrawlReport {
        CrawlReport {
            stopped_reason: self.stopped_reason,
            fetched: self.fetched.clone(),
            forms: self.forms.clone(),
            discovered_endpoints: self.discovered_endpoints.clone(),
            evo: self.evo.clone(),
            target_revision: self.target_revision.clone(),
            #[cfg(feature = "secretscan")]
            secret_findings: self.secret_findings.clone(),
            #[cfg(feature = "secretscan")]
            secret_coverage: self.secret_coverage,
            #[cfg(feature = "secretscan")]
            secret_scanned_bodies: self.secret_scanned_bodies,
            #[cfg(feature = "secretscan")]
            secret_literal_scripts: self.secret_literal_scripts,
            #[cfg(feature = "secretscan")]
            secret_literal_incomplete: self.secret_literal_incomplete,
            #[cfg(feature = "proto")]
            ws_endpoints: self.ws_endpoints.clone(),
            #[cfg(feature = "discover")]
            rest_operations: self.rest_operations.clone(),
            #[cfg(feature = "discover")]
            graphql_operations: self.graphql_operations.clone(),
            ..CrawlReport::new(&self.seed)
        }
    }

    /// Number of pages fetched.
    pub fn pages_fetched(&self) -> usize {
        self.fetched.len()
    }

    /// Whether a given URL string was fetched.
    pub fn was_fetched(&self, url: &str) -> bool {
        self.fetched.iter().any(|p| p.url == url)
    }

    /// A concise human-readable summary line block (OUT-02 is Phase 3; this is a Phase-2 minimum).
    pub fn summary(&self) -> String {
        #[cfg(feature = "secretscan")]
        let seed = crate::secretscan::Secrets::new(&self.secret_findings, self.secret_coverage.is_partial()).origin(&self.seed);
        #[cfg(not(feature = "secretscan"))]
        let seed = &self.seed;
        format!(
            "crawl of {seed} — {reason:?}\n  fetched:              {fetched}\n  \
             skipped (destructive): {destr}\n  skipped (robots):      {robots}\n  \
             off-scope links:       {off}\n  off-scope redirects:   {redir}\n  \
             errors:                {errs}\n  re-login (ok/att):     {rok}/{ratt}{gaveup}",
            seed = seed,
            reason = self.stopped_reason,
            fetched = self.fetched.len(),
            destr = self.skipped_destructive.len(),
            robots = self.skipped_robots.len(),
            off = self.off_scope.len(),
            redir = self.off_scope_redirects.len(),
            errs = self.errors.len(),
            rok = self.relogin_succeeded,
            ratt = self.relogin_attempts,
            gaveup = if self.auth_gave_up { " (gave up)" } else { "" },
        )
    }
}

/// Shared, cheaply-clonable per-worker context.
#[derive(Clone)]
struct WorkerCtx {
    client: reqwest::Client,
    scope: Arc<Scope>,
    robots: Arc<RobotsCache>,
    rate: Arc<HostRateLimiter>,
    auth: Arc<AuthContext>,
    relogin: Arc<ReloginGuard>,
    ladder: Arc<Ladder>,
    /// `--evo`: learn from the JSON answers.
    #[cfg(feature = "discover")]
    learn: bool,
    /// Complete scans of bundles already seen in this crawl (BUILD-40).
    #[cfg(feature = "secretscan")]
    secret_reuse: Arc<crate::secretscan::ReuseCache>,
}

/// What one page says about the API of the target: the requests of its scripts.
#[cfg(feature = "discover")]
#[derive(Default)]
struct PageLearned {
    calls: std::collections::BTreeSet<crate::evo::api_model::ObservedCall>,
    /// A limit left calls of the page out.
    cut: bool,
    /// The shape of the answer, when it is JSON.
    answer: Option<crate::evo::api_model::Shape>,
}

/// The output of one worker fetch attempt.
enum WorkerOutput {
    Fetched {
        url: Url,
        status: u16,
        depth: usize,
        /// The bytes of the answer that the page sent (what the analysis was given).
        received: usize,
        links: Vec<Normalized>,
        forms: Vec<Form>,
        endpoints: Vec<DiscoveredEndpoint>,
        auth_state: &'static str,
        #[cfg(feature = "proto")]
        ws: Vec<WsEndpoint>,
        #[cfg(feature = "secretscan")]
        secret_findings: crate::secretscan::BodyScan,
        /// What the page says about the API (`--evo`).
        #[cfg(feature = "discover")]
        learned: Box<PageLearned>,
    },
    SkippedRobots {
        url: Url,
    },
    InScopeRedirect {
        to: Url,
        depth: usize,
        hops: usize,
        /// The bytes the redirect answer named its target with (the `Location` value): what the
        /// target is charged against, as for the links of a page (see [`PageShare`]).
        received: usize,
    },
    OffScopeRedirect {
        from: Url,
        to: String,
        status: u16,
    },
    Error {
        url: Url,
        error: String,
    },
    /// `then`, the result of a page that was requested again after a re-login, with the scans of the
    /// answers that were dropped for it.
    #[cfg(feature = "secretscan")]
    Relogged {
        earlier: Vec<crate::secretscan::BodyScan>,
        then: Box<WorkerOutput>,
    },
}

/// Priority score stamped on evo-discovered frontier seeds so, under scored mode, the deep-state
/// URLs the ESM surfaced are explored ahead of the breadth-first backlog (score `0.0`).
const EVO_SEED_SCORE: f64 = 1.0;

/// The opt-in Tier-5 sidecar spec threaded to each ESM task: the sidecar binary path plus the wire
/// egress policy (scope allowlist + destructive gate/blocklist + rate) it enforces client-side via
/// CDP interception (P19, criterion 3). Cheaply clonable per task.
#[derive(Clone)]
struct SidecarSpec {
    /// Path to the `evocrawl-sidecar` binary.
    bin: String,
    /// The egress policy handed to the sidecar over the wire.
    policy: proto::WirePolicy,
}

/// Shared, cheaply-clonable evo context: the single ESM harness (shared budget + rate + scope) and
/// the engine hyperparameters. Present only when `opts.evo` is `Some`.
#[derive(Clone)]
struct EvoCtx {
    /// One shared harness across ALL ESM tasks — its `budget_max` sub-ceiling therefore bounds
    /// TOTAL evo egress (RT:MAJOR-12), and every send still flows through `submit_form_multi`.
    harness: Arc<Harness>,
    /// GA hyperparameters + seed (EVO-03). Copy.
    engine: EngineConfig,
    /// Opt-in Tier-5 sidecar spec (bin path + wire egress policy); `None` ⇒ default no-browser path.
    sidecar: Option<SidecarSpec>,
    /// v15.0 DISCOVER-10 (P85): the coordinator-OWNED adapter registry, handed to every per-page
    /// discovery executor (`register_adapter`). `Arc`-shared read-only ⇒ cheap per-page clone,
    /// data-race-free. `None`/empty when the `discover` feature is off.
    #[cfg(feature = "discover")]
    adapters: Arc<Vec<Arc<dyn crate::protocol::ProtocolAdapter>>>,
    /// v15.0 DISCOVER-10 (P85): the scan-wide discovery policy (active-probe gate + reserved budget
    /// ceiling). Copy.
    #[cfg(feature = "discover")]
    discovery_policy: crate::protocol::DiscoveryPolicy,
    /// v15.0 DISCOVER-10 (P85): the SCAN-SCOPED shared reserved discovery budget. One
    /// [`crate::evo::DiscoveryBudget`] built at the coordinator, CLONED into every per-page executor
    /// — because it wraps `Arc<AtomicUsize>`, all clones decrement the SAME counter, so probe volume
    /// is bounded ACROSS the concurrent `JoinSet` (red-team M5). Never draws from the detect budget.
    #[cfg(feature = "discover")]
    discovery_budget: crate::evo::DiscoveryBudget,
    /// v19.0 UNDOC-01 (opt-in): mint QUARANTINED guessed candidates in `run_esm` when set.
    #[cfg(feature = "discover")]
    undoc_discovery: bool,
    /// v19.0 UNDOC-01: per-page guessed-candidate cap `C` handed to `seed_undoc_op_genes`.
    #[cfg(feature = "discover")]
    undoc_probe_budget: usize,
}

/// One ESM task's buffered result — folded into the frontier + surface at the coordinator's
/// determinism barrier (never enqueued from the concurrent task).
struct EsmOutput {
    /// The page the ESM ran on — the STABLE sort key at the barrier (each page runs one ESM task).
    page_url: String,
    /// The page's crawl depth (evo seeds enqueue at `depth + 1`, like child links).
    depth: usize,
    /// The bytes the page sent: what its evo finds are charged against (see [`PageShare`]).
    received: usize,
    /// URLs the ESM surfaced (response-body links + redirect-nav targets), deduped, in first-seen
    /// order — the frontier feed (content-deduped again via `idor::normalize` before enqueue).
    seed_urls: Vec<String>,
    /// Forms the ESM surfaced (evo provenance for the enriched surface).
    discovered_forms: Vec<Form>,
    /// Reveal edges observed by the ESM (EVO-06; evo provenance).
    reveal_edges: Vec<RevealEdge>,
    /// Execution-confirmed XSS observations from the opt-in Tier-5 sidecar (EVO-10); empty on the
    /// DEFAULT no-browser path.
    execution_xss: Vec<ExecutionXssRecord>,
    /// Confirmed source→sink taint flows from the opt-in Tier-5 sidecar surfaced as `xss: taint`
    /// findings (TAINT-02); empty on the DEFAULT no-browser path.
    taint_flows: Vec<TaintFlowRecord>,
    /// v20.0 DOM-XSS capability-coverage rows (OUT-22) from the P113
    /// `SidecarExecutor::capabilities()` channel; empty on the DEFAULT no-browser path.
    dom_capabilities: Vec<DomCapabilityRow>,
    /// v15.0 DISCOVER-10 (P85): ops recovered from live realization this page, folded into the
    /// detect-engine surface (`rest_operations`) + frontier (concrete GET endpoints) at the barrier.
    #[cfg(feature = "discover")]
    discovered_ops: Vec<crate::protocol::RecoveredOperation>,
    /// Snapshot of this page's completed evo engine (config/generation/population/ChaCha position)
    /// for crash-safe checkpointing (PERSIST-01/03). Populated only under the `persist` feature.
    #[cfg(feature = "persist")]
    engine_snapshot: Option<crate::persist::EvoSnapshot>,
}

/// Run one per-page ESM task (EVO-07): evolve fill→submit→reveal sequences over `forms` for
/// `engine.generations`, looping the executor's [`ObservedRevealMap`] across generations (the P16
/// follow-up, wired via [`crate::evo::Engine::run`]'s `observed_reveal` precedence), then distil
/// the discovered URLs + provenance. ALL egress goes through the shared harness (`submit_form_multi`
/// send-monopoly); a gate-denied submit is neutral and sends nothing.
#[cfg_attr(not(feature = "discover"), allow(unused_variables))]
async fn run_esm(
    evo: EvoCtx,
    forms: Vec<Form>,
    page_url: String,
    depth: usize,
    received: usize,
    endpoints: Vec<DiscoveredEndpoint>,
) -> EsmOutput {
    let mut out = EsmOutput {
        page_url: page_url.clone(),
        depth,
        received,
        seed_urls: Vec::new(),
        discovered_forms: Vec::new(),
        reveal_edges: Vec::new(),
        execution_xss: Vec::new(),
        taint_flows: Vec::new(),
        dom_capabilities: Vec::new(),
        #[cfg(feature = "discover")]
        discovered_ops: Vec::new(),
        #[cfg(feature = "persist")]
        engine_snapshot: None,
    };

    // Opt-in Tier-5 sidecar path (EVO-10): drive faithful DOM-interaction genes + MutationObserver
    // dependency tracking + execution-confirmed XSS via the separate `evocrawl-sidecar` process. The
    // core stays browser-free — it exchanges JSON over the child's stdio. On spawn failure we fall
    // back to the default no-browser executor (graceful — never a panic).
    if let Some(spec) = &evo.sidecar {
        #[cfg(feature = "secretscan")]
        let diagnostic_page = crate::secretscan::REDACTED_LOCATION;
        #[cfg(not(feature = "secretscan"))]
        let diagnostic_page = &page_url;
        match SidecarExecutor::spawn(
            &spec.bin,
            page_url.clone(),
            spec.policy.clone(),
            evo.engine.seed,
        ) {
            Ok(mut exec) => {
                let pool = exec.gene_pool(&forms);
                if pool.is_empty() {
                    exec.shutdown().await;
                    return out; // no submittable fields on this page
                }
                let fitness = WeightedFitness::new(evo.engine.weights);
                let mut engine = Engine::new(evo.engine);
                let _log = engine.run(&pool, &mut exec, &fitness, &NoReveal).await;
                #[cfg(feature = "persist")]
                {
                    out.engine_snapshot = Some(crate::persist::EvoSnapshot {
                        config: evo.engine,
                        generation: evo.engine.generations,
                        population: _log.final_population.clone(),
                        rng_stream: engine.get_stream(),
                        rng_word_pos: engine.get_word_pos(),
                    });
                }
                out.seed_urls = exec.discovered_urls().to_vec();
                out.reveal_edges = exec
                    .reveal_map()
                    .edges()
                    .into_iter()
                    .map(|(trigger, revealed)| RevealEdge {
                        trigger: trigger.as_str().to_string(),
                        revealed: revealed.iter().map(|r| r.as_str().to_string()).collect(),
                    })
                    .collect();
                if !exec.execution_xss().is_empty() {
                    tracing::warn!(
                        page = %diagnostic_page,
                        count = exec.execution_xss().len(),
                        "sidecar confirmed EXECUTION-confirmed XSS (fidelity: xss=execution)"
                    );
                    out.execution_xss = exec
                        .execution_xss()
                        .iter()
                        .map(|x| ExecutionXssRecord {
                            url: x.url.clone(),
                            detail: x.detail.clone(),
                        })
                        .collect();
                }
                if !exec.taint_findings().is_empty() {
                    tracing::warn!(
                        page = %diagnostic_page,
                        count = exec.taint_findings().len(),
                        "sidecar confirmed DOM source→sink taint (fidelity: xss=taint)"
                    );
                    out.taint_flows = exec
                        .taint_findings()
                        .iter()
                        .map(|f| TaintFlowRecord {
                            url: f.url.clone(),
                            source: f.source.clone(),
                            sink: f.sink.clone(),
                            confidence: f.confidence,
                        })
                        .collect();
                }
                // v20.0 two-axis §9.3 CAPABILITY axis (OUT-22): map the P113 capability channel
                // (`SidecarExecutor::capabilities()`) 1:1 into serde-friendly report rows — the
                // complement of the `xss: taint` fidelity flows above. Empty ⇒ nothing rendered.
                out.dom_capabilities = exec
                    .capabilities()
                    .iter()
                    .map(|c| DomCapabilityRow {
                        family: c.family.clone(),
                        status: c.status.clone(),
                        reason: c.reason.clone(),
                    })
                    .collect();
                if exec.failed() {
                    tracing::warn!(page = %diagnostic_page, "sidecar reported a mid-run failure; partial evo result");
                }
                exec.shutdown().await;
                return out;
            }
            Err(e) => {
                tracing::warn!(
                    error = %e, bin = %spec.bin,
                    "sidecar spawn failed; falling back to the default no-browser executor"
                );
            }
        }
    }

    // Default no-browser path (byte-identical to pre-P19 behavior when `discover` is off).
    #[cfg(feature = "discover")]
    let harness = Arc::clone(&evo.harness);
    let mut exec = DefaultExecutor::new(evo.harness, forms);

    // v15.0 DISCOVER-10 (P85): hand the coordinator-owned adapter registry + the SCAN-SCOPED shared
    // reserved discovery budget to this per-page executor. The budget clone shares the same
    // `Arc<AtomicUsize>`, so realized-Invoke probe volume is bounded ACROSS the concurrent JoinSet.
    #[cfg(feature = "discover")]
    for adapter in evo.adapters.iter() {
        exec.register_adapter(adapter.clone());
    }
    #[cfg(feature = "discover")]
    exec.set_discovery_budget(evo.discovery_budget.clone());

    #[cfg_attr(not(feature = "discover"), allow(unused_mut))]
    let mut pool = exec.gene_pool(&[]);

    // v19.0 UNDOC-01 (opt-in, ✎RT-B1): mint QUARANTINED guessed undocumented-op candidates ONLY
    // when the operator opted in via `--undoc-discovery`. OFF ⇒ byte-identical to v15/v18 (no
    // guessed genes). Guessed candidates ride the SAME metered path but are isolated from the
    // confirm/reward chain by the executor's quarantine guard; all confirm-crediting is deferred
    // to P108/P109. Capped at `undoc_probe_budget` (✎RT-m1); the reserve is the single shared Arc.
    // The recovered operations are only what the guesses start from: a recovered operation names
    // no host in its gene, so a gene of it alone could send nothing.
    #[cfg(feature = "discover")]
    if evo.undoc_discovery {
        let mut mini = CrawlReport::new(&page_url);
        mini.fetched.push(FetchedPage {
            url: page_url.clone(),
            status: 200,
            depth,
            discovered: 0,
            auth_state: String::new(),
        });
        mini.discovered_endpoints = endpoints;
        let surface = crate::report::AttackSurface::from_report(&mini);
        let mut candidates: Vec<crate::protocol::RecoveredOperation> = Vec::new();
        for adapter in evo.adapters.iter() {
            candidates.extend(adapter.discover(&surface, &evo.discovery_policy));
        }
        // GraphQL fields are probed at the first address of the page that answers as GraphQL.
        // They have their own allowance of `undoc_probe_budget`: the REST candidates come
        // first and would otherwise take the whole one.
        let adapter = crate::protocol::graphql::GraphQlAdapter::new();
        let mut graphql: Vec<crate::protocol::RecoveredOperation> = Vec::new();
        for endpoint in graphql_candidates(&surface, &harness.config).into_iter().take(MAX_GRAPHQL_CHECKS) {
            if crate::evo::discover::graphql_answers(&adapter, &harness, &evo.discovery_budget, &endpoint).await {
                graphql.push(crate::protocol::RecoveredOperation {
                    adapter: crate::protocol::graphql::GraphQlAdapter::CAPABILITY_ID.to_string(),
                    endpoint,
                    ..Default::default()
                });
                break;
            }
        }
        candidates.retain(|op| op.adapter != crate::protocol::graphql::GraphQlAdapter::CAPABILITY_ID);
        pool.extend(crate::evo::seed_undoc_op_genes(&candidates, evo.undoc_probe_budget));
        pool.extend(crate::evo::seed_undoc_op_genes(&graphql, evo.undoc_probe_budget));
    }

    if pool.is_empty() {
        return out; // no submittable fields AND no discoverable ops on this page
    }

    let fitness = WeightedFitness::new(evo.engine.weights);
    let mut engine = Engine::new(evo.engine);
    // `NoReveal` is only the seed reveal map; once the executor observes edges, `run` prefers its
    // accumulated `ObservedRevealMap` per generation (PM↔ESM loop).
    let log = engine.run(&pool, &mut exec, &fitness, &NoReveal).await;
    #[cfg(feature = "persist")]
    {
        out.engine_snapshot = Some(crate::persist::EvoSnapshot {
            config: evo.engine,
            generation: evo.engine.generations,
            population: log.final_population.clone(),
            rng_stream: engine.get_stream(),
            rng_word_pos: engine.get_word_pos(),
        });
    }

    // Gene elimination (paper §III-B-3): navigating genes' discovered URLs (redirect targets).
    let final_seqs: Vec<Sequence> = log
        .final_population
        .iter()
        .map(|s| s.item.clone())
        .collect();
    let elim = eliminate_navigating_genes(&pool, &final_seqs, exec.nav_observations());

    // Frontier feed = response-body links (the deep-state reveal) ∪ redirect-nav targets, deduped.
    let mut seed_urls: Vec<String> = exec.discovered_urls().to_vec();
    for u in elim.discovered_urls {
        if !seed_urls.contains(&u) {
            seed_urls.push(u);
        }
    }
    out.seed_urls = seed_urls;
    out.discovered_forms = exec.discovered_forms().to_vec();
    out.reveal_edges = exec
        .reveal_map()
        .edges()
        .into_iter()
        .map(|(trigger, revealed)| RevealEdge {
            trigger: trigger.as_str().to_string(),
            revealed: revealed.iter().map(|r| r.as_str().to_string()).collect(),
        })
        .collect();
    // v15.0 DISCOVER-10 (P85): the ops recovered from live realization this page. Folded into the
    // detect-engine surface + frontier at the coordinator's determinism barrier (`apply_esm_batch`),
    // NOT here — so scheduling order cannot leak into surface/frontier order.
    #[cfg(feature = "discover")]
    {
        out.discovered_ops = exec.recovered_operations().to_vec();
    }
    out
}

/// How many addresses of one page are asked whether they speak GraphQL.
#[cfg(feature = "discover")]
const MAX_GRAPHQL_CHECKS: usize = 3;

/// The addresses of a page's surface where GraphQL may be asked for, in the order of the surface: in
/// scope, without a blocked word, and not seen only with `PUT`, `PATCH` or `DELETE`. A probe is a
/// `POST`, so without the permission to submit forms the path must say `graphql`; `/query` alone
/// is also the name of ordinary endpoints that write.
#[cfg(feature = "discover")]
fn graphql_candidates(surface: &crate::report::AttackSurface, config: &crate::detect::harness::ScanConfig) -> Vec<String> {
    let writes = |method: &str| ["PUT", "PATCH", "DELETE"].iter().any(|m| method.eq_ignore_ascii_case(m));
    // looked up once: a page names as many addresses as it likes
    let readable: std::collections::HashSet<&str> = surface
        .pages
        .iter()
        .map(|page| page.url.as_str())
        .chain(surface.discovered_endpoints.iter().filter(|d| !writes(&d.method)).map(|d| d.url.as_str()))
        .collect();
    crate::protocol::graphql::GraphQlAdapter::discover_endpoints(surface)
        .into_iter()
        .filter(|endpoint| readable.contains(endpoint.as_str()))
        .filter(|endpoint| {
            Url::parse(endpoint).is_ok_and(|url| {
                config.scope.in_scope(&url)
                    && !is_destructive(&url, &config.destructive_blocklist)
                    && (config.allow_destructive || url.path().to_ascii_lowercase().contains("graphql"))
            })
        })
        .collect()
}

/// List the confirmed GraphQL query fields, once for each endpoint and name, charged to the page
/// like the other results of its pass. `recovery` holds the evidence tags; an argument is listed
/// when its value was reflected.
#[cfg(feature = "discover")]
fn fold_graphql_ops(ops: Vec<crate::protocol::RecoveredOperation>, report: &mut CrawlReport, share: &mut PageShare) {
    for op in ops {
        let Some((op_type, name)) = op.id.split_once(' ') else {
            continue;
        };
        let key = (op.endpoint.clone(), name.to_string());
        if report.seen.graphql_operations.contains(&key)
            || !share.admit(&mut report.seen.multiplied, op.endpoint.len() + name.len())
        {
            continue;
        }
        report.seen.graphql_operations.insert(key);
        let args = if op.evidence.iter().any(|tag| tag == crate::surface::GRAPHQL_ARG_CONFIRMED) {
            vec![crate::surface::GraphQlArg {
                name: crate::evo::discover::UNDOC_GRAPHQL_ARG.to_string(),
                type_name: "String".to_string(),
                required: false,
            }]
        } else {
            Vec::new()
        };
        report.graphql_operations.push(crate::surface::GraphQlOperation {
            name: name.to_string(),
            op_type: op_type.to_string(),
            mutating: op_type != "query",
            recovery: op.evidence.join("+"),
            schema_existence: true,
            operation_reachable: op.reachable,
            endpoint: op.endpoint,
            args,
            return_type: String::new(),
        });
    }
}

/// Fold a batch of ESM outputs into the frontier + surface at the coordinator's determinism
/// barrier. The batch is SORTED by the stable `page_url` key first (so scheduling nondeterminism
/// cannot leak into frontier order or the surface), then each output's evo-discovered URLs are
/// content-deduped via `idor::normalize` (RT:MINOR-3) and enqueued as SCORED seeds; forms + reveal
/// edges are recorded as additive evo provenance (EVO-08a).
///
/// Known limitation (RT:MINOR-2): `idor::normalize` strips URL tokens (UUID/epoch/csrf-nonce), so
/// an app that carries a REQUIRED capability token IN the URL may have a valid deep seed collapsed
/// with a prior key and skipped, or (if enqueued) fetched with the token normalized away — a
/// documented gap for token-in-URL apps.
fn apply_esm_batch(
    mut batch: Vec<EsmOutput>,
    frontier: &mut Frontier,
    report: &mut CrawlReport,
    opts: &CrawlOptions,
    scope: &Scope,
    evo_seen: &mut std::collections::HashSet<String>,
    control_states: &mut std::collections::HashMap<u64, ControlState>,
) {
    batch.sort_by(|a, b| a.page_url.cmp(&b.page_url));
    for esm in batch {
        // STATE-04: assign this page's ControlState at the determinism barrier (AFTER the stable
        // `page_url` sort, so assignment order cannot leak scheduling nondeterminism). Novelty = a
        // NEW `state_id` (the promoted R_state-novelty semantics); a re-observed state collapses and
        // is `confirm`ed. `client_class` is 0 here — the ESM form/link plane does not carry the
        // page's ladder tier `Signals` (documented caveat, CONTEXT).
        {
            let rc = Url::parse(&esm.page_url)
                .map(|u| route_class(&u))
                .unwrap_or_else(|_| esm.page_url.clone());
            let sig = structure_signature(&esm.seed_urls, &esm.discovered_forms);
            let cs = ControlState::new(report.target_revision.revision_id.clone(), rc, sig, 0);
            control_states
                .entry(cs.state_id)
                .and_modify(ControlState::confirm)
                .or_insert(cs);
        }
        let base = Url::parse(&esm.page_url).ok();
        let child_depth = esm.depth + 1;
        // What the evo finds of this page keep is charged like what an ordinary page names: against
        // its free share, then the total of the crawl (see [`Multiplied`]).
        let mut share = PageShare::new(esm.received);
        for raw in &esm.seed_urls {
            // Content-dedup: fold nonce/token-only-differing URLs to one key so they don't
            // re-enqueue across generations/pages (RT:MINOR-3).
            let key = idor::normalize(raw);
            if evo_seen.contains(&key) || !share.admit(&mut report.seen.multiplied, key.len()) {
                continue;
            }
            evo_seen.insert(key);
            let normalized = base
                .as_ref()
                .and_then(|b| normalize(b, raw))
                .or_else(|| Url::parse(raw).ok().and_then(|u| normalize(&u, u.as_str())));
            if let Some(n) = normalized {
                // Record as evo provenance BEFORE the scope/depth gates so the surface reflects
                // everything the ESM surfaced, even seeds the crawl declines to fetch.
                let seed_url = n.fetch_url.to_string();
                // the address is kept in the list and in the set that dedups it
                let bytes = 2 * seed_url.len() + "GET".len() + "evo:reveal".len();
                if !report.seen.evo_endpoints.contains(&seed_url)
                    && share.admit(&mut report.seen.multiplied, bytes)
                {
                    report.seen.evo_endpoints.insert(seed_url.clone());
                    report.evo.discovered_endpoints.push(DiscoveredEndpoint {
                        url: seed_url,
                        method: "GET".to_string(),
                        source: "evo:reveal".to_string(),
                    });
                }
                let mut charge = |total: &mut Multiplied, bytes| share.admit(total, bytes);
                let _ = enqueue_charged(
                    n,
                    child_depth,
                    0,
                    EVO_SEED_SCORE,
                    frontier,
                    report,
                    opts,
                    scope,
                    &mut charge,
                );
            }
        }
        // The address of the page is stored once and shared by its forms: charged with the first.
        let page_url: std::sync::Arc<str> = std::sync::Arc::from(esm.page_url.as_str());
        let mut page_charged = false;
        for mut form in esm.discovered_forms {
            if *form.action == *esm.page_url.as_str() {
                form.action = page_url.clone();
            }
            let pf = PageForm {
                url: page_url.clone(),
                form,
            };
            if report.evo.discovered_forms.contains(&pf) {
                continue;
            }
            let own = if std::sync::Arc::ptr_eq(&pf.form.action, &page_url) { 0 } else { pf.form.action.len() };
            let bytes = own + if page_charged { 0 } else { esm.page_url.len() };
            if share.admit(&mut report.seen.multiplied, bytes) {
                page_charged = true;
                report.evo.discovered_forms.push(pf);
            }
        }
        for edge in esm.reveal_edges {
            if report.evo.reveal_edges.contains(&edge) {
                continue;
            }
            let bytes = edge.trigger.len() + edge.revealed.iter().map(String::len).sum::<usize>();
            if share.admit(&mut report.seen.multiplied, bytes) {
                report.evo.reveal_edges.push(edge);
            }
        }
        for x in esm.execution_xss {
            if !report.evo.execution_xss.contains(&x) {
                report.evo.execution_xss.push(x);
            }
        }
        for tf in esm.taint_flows {
            if !report.evo.taint_flows.contains(&tf) {
                report.evo.taint_flows.push(tf);
            }
        }
        // v20.0 two-axis §9.3 CAPABILITY axis (OUT-22): merge this page's DOM capability-coverage rows
        // (the P113 `SidecarExecutor::capabilities()` channel) into the report deduped first-seen —
        // mirrors the taint_flows merge. Empty on the default no-browser path ⇒ nothing merged.
        for c in esm.dom_capabilities {
            if !report.evo.dom_capabilities.contains(&c) {
                report.evo.dom_capabilities.push(c);
            }
        }
        // v15.0 DISCOVER-10 (P85, part d): fold this page's discovered ops into the detect-engine
        // surface (`report.rest_operations`, deduped) and enqueue their concrete reachable-GET
        // endpoints as scored frontier seeds (through the SAME content-dedup + scope/depth gates the
        // evo reveal seeds use). Deterministic — the batch is already `page_url`-sorted above.
        // GraphQL fields have no path of their own: they are listed by name, not as REST operations.
        #[cfg(feature = "discover")]
        let (graphql_ops, rest_ops): (Vec<_>, Vec<_>) = esm
            .discovered_ops
            .into_iter()
            .partition(|op| op.adapter == crate::protocol::graphql::GraphQlAdapter::CAPABILITY_ID);
        #[cfg(feature = "discover")]
        fold_graphql_ops(graphql_ops, report, &mut share);
        // the REST operations are charged the same way; one that is listed is not charged again
        #[cfg(feature = "discover")]
        let rest_ops: Vec<_> = rest_ops
            .into_iter()
            .filter(|op| {
                let key = (op.method.to_ascii_uppercase(), op.endpoint.clone());
                if report.seen.rest_operations.contains(&key) {
                    return false;
                }
                let admitted = share.admit(&mut report.seen.multiplied, op.endpoint.len() + op.id.len());
                if admitted {
                    report.seen.rest_operations.insert(key);
                }
                admitted
            })
            .collect();
        #[cfg(feature = "discover")]
        for op_url in crate::evo::fold_ops_into_surface(
            &rest_ops,
            &mut report.rest_operations,
        ) {
            let key = idor::normalize(&op_url);
            if evo_seen.contains(&key) || !share.admit(&mut report.seen.multiplied, key.len()) {
                continue;
            }
            evo_seen.insert(key);
            let normalized = base
                .as_ref()
                .and_then(|b| normalize(b, &op_url))
                .or_else(|| Url::parse(&op_url).ok().and_then(|u| normalize(&u, u.as_str())));
            if let Some(n) = normalized {
                let mut charge = |total: &mut Multiplied, bytes| share.admit(total, bytes);
                let _ = enqueue_charged(
                    n,
                    child_depth,
                    0,
                    EVO_SEED_SCORE,
                    frontier,
                    report,
                    opts,
                    scope,
                    &mut charge,
                );
            }
        }
    }
}

/// The seed probe's revision, and whether it is known.
///
/// A revision is **unknown** when the probe could not observe the start page: it was cut by its
/// time limit, its request failed, its transfer broke off, or it answered with any status that is
/// not 2xx (a block, an expired session, a redirect to a login page and a missing page say nothing
/// about the page). An unknown revision is not a changed one: it is empty of page signals whatever
/// the page is, so the crawl must not take its key for a different target (see
/// [`crate::persist::CheckpointDriver::for_crawl`]). A page that answers 2xx but is not HTML, or is
/// above the size limit, is observed: its degraded revision is the same on each run and is known.
struct SeedProbe {
    revision: TargetRevision,
    /// Read only by the checkpoint, which exists with `persist`.
    #[cfg_attr(not(feature = "persist"), allow(dead_code))]
    known: bool,
}

/// Seed-only target-revision probe (REVISION-01/02). Performs ONE authenticated GET of the seed and
/// fingerprints the response: build/version headers, the seed page's OWN links + forms
/// (`schema_fingerprint`, `[RT:BLOCKER-1]`), and its static-asset paths. The per-request hot path
/// (`fetch_one`) is untouched — this is a separate, seed-only observation, not on the detect/evo
/// send-monopoly plane. Fail-soft: any error / non-HTML / oversized body yields a degraded revision
/// from whatever signals were captured (headers, if any) + the operator `deployment_id`.
///
/// `limit` is the longest the probe may take, for the request and the reading of the body together
/// (the crawl passes `--crawl-timeout`). When it ends, the headers that were already received are
/// kept, as for a failed read.
async fn build_seed_revision(
    client: &reqwest::Client,
    auth: &AuthContext,
    seed: &Url,
    deployment_id: Option<String>,
    limit: Option<Duration>,
) -> SeedProbe {
    use std::collections::BTreeMap;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let end = limit.map(|d| Instant::now() + d);
    let degraded = |headers: BTreeMap<String, String>, deployment_id: Option<String>, known: bool| SeedProbe {
        revision: TargetRevision::compute(&[], &[], Vec::new(), headers, deployment_id, now),
        known,
    };

    let sent = match end {
        Some(end) => tokio::time::timeout_at(end.into(), auth.send(client.get(seed.clone()), seed))
            .await
            .ok(),
        None => Some(auth.send(client.get(seed.clone()), seed).await),
    };
    let resp = match sent {
        Some(Ok(r)) => r,
        Some(Err(e)) => {
            #[cfg(feature = "secretscan")]
            let e = { let _ = e; "[redacted]" };
            tracing::warn!(error = %e, "seed revision probe failed; using a degraded target revision");
            return degraded(BTreeMap::new(), deployment_id, false);
        }
        None => {
            tracing::warn!(
                "seed revision probe reached its time limit; using a degraded target revision"
            );
            return degraded(BTreeMap::new(), deployment_id, false);
        }
    };

    // REVISION-02 seed-only header widening: read the seed response headers ONLY.
    let build_headers = revision::extract_build_headers(resp.headers());

    // Every status that is not 2xx says nothing about the page (a server error, a request timeout,
    // a throttled request, a block, an expired session, a redirect to a login page, a missing
    // page): unknown, with the headers it sent.
    if !resp.status().is_success() {
        return degraded(build_headers, deployment_id, false);
    }

    let content_type = resp
        .headers()
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_ascii_lowercase();
    let is_html = content_type.is_empty()
        || content_type.contains("text/html")
        || content_type.contains("application/xhtml");
    // Degrade (headers-only) for a non-HTML / oversized seed — still a valid, known revision.
    if !is_html
        || resp
            .content_length()
            .is_some_and(|l| l > MAX_BODY_BYTES as u64)
    {
        return degraded(build_headers, deployment_id, true);
    }
    let mut resp = resp;
    let read = match end {
        Some(end) => {
            tokio::time::timeout_at(end.into(), crate::crawl::read_body_capped(&mut resp, MAX_BODY_BYTES))
                .await
                .ok()
        }
        None => Some(crate::crawl::read_body_capped(&mut resp, MAX_BODY_BYTES).await),
    };
    let bytes = match read {
        Some(Ok(b)) => b,
        // above the limit: the same on each run
        Some(Err(BodyError::TooLarge { .. })) => return degraded(build_headers, deployment_id, true),
        // the transfer broke off, or the time limit ended it
        Some(Err(BodyError::Read(_))) | None => {
            return degraded(build_headers, deployment_id, false);
        }
    };
    let body = String::from_utf8_lossy(&bytes).into_owned();

    // The SEED page's OWN links + forms + static assets (before any crawl edge is followed).
    let signals = revision::seed_signals(&body, seed);

    SeedProbe {
        revision: TargetRevision::compute(
            &signals.links,
            &signals.forms,
            signals.assets,
            build_headers,
            deployment_id,
            now,
        ),
        known: true,
    }
}

/// Why a body was not read: it is larger than the limit, or the transfer failed (including the
/// time limit of the client, which covers the reading of the body).
#[derive(Debug)]
pub enum BodyError {
    /// The answer is larger than `limit` bytes (by its `Content-Length`, or because more came).
    TooLarge {
        /// The limit that was exceeded.
        limit: usize,
    },
    /// The transfer failed or timed out. The cause is kept for [`std::error::Error::source`]; with
    /// `secretscan` it holds no address.
    Read(reqwest::Error),
}

impl BodyError {
    /// A failed transfer. With `secretscan` the address of the request is removed from the error.
    fn read(e: reqwest::Error) -> Self {
        #[cfg(feature = "secretscan")]
        let e = e.without_url();
        Self::Read(e)
    }
}

impl std::fmt::Display for BodyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::TooLarge { limit } => {
                write!(f, "answer is larger than the limit of {limit} bytes")
            }
            // the cause is not repeated here: it is the `source`
            Self::Read(_) => write!(f, "reading the answer failed"),
        }
    }
}

impl std::error::Error for BodyError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::TooLarge { .. } => None,
            Self::Read(e) => Some(e),
        }
    }
}

/// Read the body of `resp` in pieces, at most `limit` bytes. The first piece that would pass the
/// limit ends the read with [`BodyError::TooLarge`] and nothing beyond the limit is kept; the rest
/// of the answer is never requested, so dropping the response closes the connection. A
/// `Content-Length` above the limit is refused before any byte is read. The time limit is the
/// client's own: its timeout covers the whole transfer, body included.
pub async fn read_body_capped(
    resp: &mut reqwest::Response,
    limit: usize,
) -> std::result::Result<Vec<u8>, BodyError> {
    if resp.content_length().is_some_and(|l| l > limit as u64) {
        return Err(BodyError::TooLarge { limit });
    }
    // The announced length is a hint only (a server may lie): never reserve more than a small start.
    let mut body: Vec<u8> = Vec::with_capacity(
        resp.content_length()
            .map_or(0, |l| usize::try_from(l).unwrap_or(0))
            .min(64 * 1024),
    );
    while let Some(chunk) = resp.chunk().await.map_err(BodyError::read)? {
        if chunk.len() > limit - body.len() {
            return Err(BodyError::TooLarge { limit });
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

/// [`read_body_capped`], decoded to text exactly as `Response::text` decodes it (the charset of the
/// `Content-Type` when the client has the `charset` feature, UTF-8 with replacement characters
/// otherwise): the bytes are handed back to `reqwest` as a finished response with the same headers.
pub async fn read_text_capped(
    mut resp: reqwest::Response,
    limit: usize,
) -> std::result::Result<String, BodyError> {
    let bytes = read_body_capped(&mut resp, limit).await?;
    let mut done = http::Response::new(bytes);
    *done.status_mut() = resp.status();
    *done.headers_mut() = resp.headers().clone();
    reqwest::Response::from(done)
        .text()
        .await
        .map_err(BodyError::read)
}

/// Crawl from `seed` under `opts`, returning a flushed report. Pure in-memory (default): with the
/// `persist` feature OFF, or ON but without `--persist`/`--resume`, behavior is byte-identical to
/// the pre-P23 crawl.
///
/// One process runs one crawl at a time when a `crawl_timeout` is set: the deadline for script
/// analysis is a single value of the process (see [`crate::jsanalyze::set_crawl_deadline`]), so a
/// second crawl that overlaps the first replaces its deadline, and the first to end clears it for
/// both. The command line runs one crawl per process.
///
/// Pages in flight at the deadline keep the full analysis of ordinary scripts for a short, bounded
/// grace time (see the grace section of [`crate::jsanalyze`]). The crawl returns after the deadline by the time of the
/// work still running at it: the grace time (8 s in all for parses begun after it), and one running
/// parse per worker, which is not stopped (up to 8 scripts of at most 4,000 tokens at the
/// deadline, 1.2 s of CPU each in the worst shape measured), and the requests in flight.
///
/// What a crawl with a `crawl_timeout` takes, part by part. Before the clock of the crawl starts:
/// the login (the login page and the form, up to two `request_timeout`s) or the OAuth token (one),
/// then the probe of the start page (at most `crawl_timeout`, see [`build_seed_revision`]; the
/// crawl deadline starts after it). Then the crawl time itself (`crawl_timeout`). Then what is
/// still running at the deadline, for each page in flight: its `robots.txt` (up to one more
/// `request_timeout`), the wait for the rate limit, its request (up to `request_timeout`; the start
/// page too: after a probe that was cut it is requested again and may run just as long), by reading
/// a new login with its waiting time, the second request of digest authentication and the running
/// `--evo` tasks, and the script analysis described above. These parts are not added up to a
/// bound here: the deadline is checked when a page is taken from the queue, not again inside its
/// fetch.
///
/// Those parts are not the whole overrun either. The work on a page that has been fetched has no time limit
/// of its own: the HTML analysis (parse and extraction of links, forms and script addresses), the
/// regex sweep over the scripts, the collection of addresses and the writing of the report all run
/// to their end, and a page that waits for a permit for a large analysis stops waiting at the
/// deadline but is then analysed within its guaranteed share. Their time grows with the size of
/// the pages and of the report, so there is no fixed upper bound on the end of a crawl.
pub async fn crawl(seed: &str, opts: CrawlOptions) -> Result<CrawlReport> {
    crawl_core(
        seed,
        opts,
        #[cfg(feature = "persist")]
        None,
    )
    .await
}

/// Crawl with redb checkpoint/resume (PERSIST-01..04). `persist.resume` selects continue-from-last
/// vs fresh-checkpoint; either way the crawl checkpoints to `persist.path`.
#[cfg(feature = "persist")]
pub async fn crawl_resumable(
    seed: &str,
    opts: CrawlOptions,
    persist: crate::persist::PersistOptions,
) -> Result<CrawlReport> {
    crawl_core(seed, opts, Some(persist)).await
}

/// The crawl core. The `persist` parameter exists only under the `persist` feature; the default
/// build has the exact pre-P23 signature + body (no checkpoint code compiled).
async fn crawl_core(
    seed: &str,
    opts: CrawlOptions,
    #[cfg(feature = "persist")] persist: Option<crate::persist::PersistOptions>,
) -> Result<CrawlReport> {
    #[cfg_attr(feature = "secretscan", allow(unused_variables))]
    let diagnostic_seed = seed;
    #[cfg(feature = "secretscan")]
    let diagnostic_seed = "[redacted]";
    let seed_url = Url::parse(seed).map_err(|e| EvoError::Url {
        url: diagnostic_seed.to_string(),
        source: e,
    })?;
    if !matches!(seed_url.scheme(), "http" | "https") {
        anyhow::bail!("seed must be an http(s) URL: {diagnostic_seed}");
    }

    let scope = Arc::new(Scope::new(
        &seed_url,
        &opts.scope_hosts,
        &opts.includes,
        &opts.excludes,
    ));

    // Build the auth scope (SEC-02 authenticated origin) + the shared cookie jar (imports + capture).
    let auth_scope = AuthScope::new(&seed_url);
    let jar = build_jar(
        opts.cookies_txt.as_deref().map(std::path::Path::new),
        opts.cookies_json.as_deref().map(std::path::Path::new),
    )?;
    let extra_headers = match opts.headers_file.as_deref() {
        Some(path) => parse_headers_file(std::path::Path::new(path))?,
        None => HeaderMap::new(),
    };

    // Establish the stateful session up front (AUTH-01 form login / AUTH-05 OAuth2 token) and build
    // the re-authentication mechanism the bounded re-login guard (AUTH-06) will re-run on auth loss.
    let mut oauth_token: Option<Arc<parking_lot::RwLock<String>>> = None;
    let reauth: ReAuth = match &opts.auth {
        Auth::Form(login) => {
            // Login client shares the jar (captured Set-Cookie authenticates the crawl) and follows
            // redirects (login flows depend on the post-login 302).
            let login_provider =
                Arc::new(OriginScopedJar::new(Arc::clone(&jar), auth_scope.clone()));
            // the credentials go only to the host of the login address and to the --scope-host hosts
            let login_guard = login::LoginGuard::new(&login.login_url, &opts.scope_hosts);
            let login_client = login::guarded_client(
                &opts.user_agent,
                opts.request_timeout,
                opts.max_redirects,
                login_provider,
                &login_guard,
            )?;
            match login::submit_guarded(login, &login_client, &login_guard).await {
                Ok(true) => tracing::info!("form login succeeded"),
                Ok(false) => tracing::warn!(
                    "form login POST did not clearly succeed; relying on the re-login guard"
                ),
                Err(e) => {
                    #[cfg(feature = "secretscan")]
                    let e = { let _ = e; "[redacted]" };
                    tracing::warn!(error = %format_args!("{e:#}"), "form login request failed");
                }
            }
            ReAuth::Form {
                login: login.clone(),
                client: login_client,
                guard: login_guard,
            }
        }
        Auth::OAuth2(settings) => {
            // SSRF-safe token client: rustls (ring), NO redirects (STACK §3).
            let token_client = oauth::build_token_client(&opts.user_agent, opts.request_timeout)?;
            let token = oauth::obtain_token(settings, &token_client).await?;
            tracing::info!("oauth2 token obtained");
            let cell = Arc::new(parking_lot::RwLock::new(token));
            oauth_token = Some(Arc::clone(&cell));
            ReAuth::OAuth {
                settings: settings.clone(),
                http: token_client,
                token: cell,
            }
        }
        _ => ReAuth::None,
    };

    // Capture the crawl session for AUTHENTICATED evo egress (P18) BEFORE these pieces are moved
    // into the crawl's own AuthContext / cookie provider below. The evo harness identity is built
    // from the SAME credentials the BFS workers use (Auth + extra headers + OAuth cell) sharing the
    // SAME cookie jar, so a form-login/OAuth `Set-Cookie` captured during the crawl authenticates
    // evo form-submission too (SEC-02 origin-scoped). Only allocated when evo is enabled.
    let evo_session = opts.evo.as_ref().map(|_| {
        (
            opts.auth.clone(),
            auth_scope.clone(),
            extra_headers.clone(),
            Arc::clone(&jar),
            oauth_token.clone(),
        )
    });

    let auth = Arc::new(AuthContext::new(
        opts.auth.clone(),
        auth_scope.clone(),
        extra_headers,
        oauth_token,
    ));
    let relogin = Arc::new(ReloginGuard::new(
        reauth,
        opts.relogin_max_attempts,
        opts.relogin_backoff,
        opts.relogin_markers.clone(),
    ));

    // Gate cookie sending on the authenticated origin too (cookie_store is port-blind) — SEC-02.
    let cookie_provider = Arc::new(OriginScopedJar::new(Arc::clone(&jar), auth_scope));
    let client = build_crawl_client(&opts.user_agent, opts.request_timeout, cookie_provider)?;
    let robots = Arc::new(RobotsCache::new(
        opts.respect_robots,
        opts.user_agent.clone(),
        client.clone(),
    ));
    let rate = Arc::new(HostRateLimiter::new(opts.rate_per_sec));
    let ladder = Ladder::new(opts.ladder);
    #[cfg(feature = "discover")]
    let ladder = ladder.learning(opts.evo.is_some());
    let ladder = Arc::new(ladder);

    let mut report = CrawlReport::new(seed);
    let mut frontier = Frontier::new();
    if let Some(n) = normalize(&seed_url, seed_url.as_str()) {
        frontier.enqueue(n, 0);
    }

    // REVISION-01/02: pin the black-box target revision at the seed. A dedicated seed-only
    // fingerprint probe (one GET of the seed via the same client + auth the crawl uses) captures
    // the seed's headers + body BEFORE the crawl loop, so `revision_id` exists to stamp the report
    // AND to fold into `persist::config_hash` (computed below, before the resume-restore). The
    // per-request hot path (`fetch_one`) is byte-identical — this probe is a separate observation
    // and does not touch the detect/evo send-monopoly plane. Fail-soft: an unreachable/errored seed
    // yields a degraded (empty-signal) revision and the crawl proceeds.
    //
    // The probe is limited to the length of `--crawl-timeout` (a start page that never ends cannot
    // hold the crawl) and does not count against it: the crawl deadline starts after the probe, as
    // it did before the probe was limited, so no page is lost. Without a `crawl_timeout` the probe
    // is bounded by the client's request timeout, which covers the reading of the body.
    let probe = build_seed_revision(
        &client,
        &auth,
        &seed_url,
        opts.deployment_id.clone(),
        opts.crawl_timeout,
    )
    .await;
    #[cfg(feature = "persist")]
    let revision_known = probe.known;
    let target_revision = probe.revision;
    let deadline = opts.crawl_timeout.map(|d| Instant::now() + d);
    report.target_revision = target_revision.clone();

    // Evo (ESM) integration (EVO-07): a SECOND async JoinSet, rate-gated, feeding the frontier +
    // enriched surface. `None` ⇒ evo off ⇒ everything below is byte-identical to pre-P17.
    let evo_ctx: Option<EvoCtx> = match &opts.evo {
        Some(evo_cfg) => {
            // Scored-priority pop so evo-surfaced deep-state seeds lead the BFS backlog.
            frontier.enable_scored();
            // ONE shared harness across ALL ESM tasks: its `budget_max` sub-ceiling therefore bounds
            // TOTAL evo egress (RT:MAJOR-12); it reuses the crawl scope + destructive blocklist and a
            // per-host rate limiter at the crawl's rate. The evo identity is built from the crawl's
            // session (P18): it shares the crawl cookie jar + Auth + extra headers + OAuth cell, so
            // evo submits forms behind the same login (SEC-02 origin-scoped credentials); the send
            // monopoly is unchanged (all egress still flows through `submit_form_multi`).
            let scan_cfg = evo_cfg.egress.to_scan_config(
                (*scope).clone(),
                opts.destructive_blocklist.clone(),
                HostRateLimiter::new(opts.rate_per_sec),
            );
            let (evo_auth, evo_scope, evo_headers, evo_jar, evo_oauth) =
                evo_session.expect("evo_session is Some whenever opts.evo is Some");
            let identity = Identity::from_crawl_session(
                "evo",
                evo_auth,
                evo_scope,
                evo_headers,
                evo_jar,
                evo_oauth,
            )?;
            let harness = Arc::new(Harness {
                config: Arc::new(scan_cfg),
                identity: Arc::new(identity),
            });
            // Opt-in Tier-5 sidecar spec (P19): the same scope/destructive/rate policy the harness
            // gate enforces, re-expressed for the out-of-process browser to enforce via CDP
            // interception (criterion 3). `None` ⇒ the default no-browser executor.
            let sidecar = evo_cfg.sidecar_bin.clone().map(|bin| SidecarSpec {
                bin,
                policy: proto::WirePolicy {
                    allowed_hosts: scope.allowed_specs(),
                    allow_destructive: evo_cfg.egress.submit_forms,
                    destructive_blocklist: opts.destructive_blocklist.clone(),
                    rate_per_sec: opts.rate_per_sec,
                },
            });
            // v15.0 DISCOVER-10 (P85): the coordinator builds + OWNS the adapter registry and the
            // SCAN-SCOPED shared reserved discovery budget ONCE here; both are handed to every
            // per-page executor (registry Arc-cloned; budget clone shares the same Arc<AtomicUsize>
            // so probe volume is bounded across the concurrent JoinSet — red-team M5). The reserved
            // partition ceiling reuses the evo egress sub-ceiling (`max_requests`); it never draws
            // from the shared detect budget (RT-13). `allow_active_probe` follows the egress gate.
            #[cfg(feature = "discover")]
            let adapters: Arc<Vec<Arc<dyn crate::protocol::ProtocolAdapter>>> = Arc::new(vec![
                Arc::new(crate::protocol::openapi::OpenApiAdapter::new())
                    as Arc<dyn crate::protocol::ProtocolAdapter>,
                Arc::new(crate::protocol::graphql::GraphQlAdapter::new()),
            ]);
            #[cfg(feature = "discover")]
            let discovery_policy = crate::protocol::DiscoveryPolicy {
                allow_active_probe: evo_cfg.egress.submit_forms,
                enum_budget: evo_cfg.egress.max_requests,
            };
            #[cfg(feature = "discover")]
            let discovery_budget = crate::evo::DiscoveryBudget::new(evo_cfg.egress.max_requests);
            Some(EvoCtx {
                harness,
                engine: evo_cfg.engine,
                sidecar,
                #[cfg(feature = "discover")]
                adapters,
                #[cfg(feature = "discover")]
                discovery_policy,
                #[cfg(feature = "discover")]
                discovery_budget,
                #[cfg(feature = "discover")]
                undoc_discovery: evo_cfg.undoc_discovery,
                #[cfg(feature = "discover")]
                undoc_probe_budget: evo_cfg.undoc_probe_budget,
            })
        }
        None => None,
    };
    // The ESM task set + the content-dedup key set for evo-discovered URL feedback (idor::normalize).
    let mut esm_set: JoinSet<EsmOutput> = JoinSet::new();
    let mut evo_seen: std::collections::HashSet<String> = std::collections::HashSet::new();
    // STATE-04: the deterministic control-state index (state_id → ControlState), assigned at the
    // `apply_esm_batch` barrier and round-tripped through the persist checkpoint.
    let mut control_states: std::collections::HashMap<u64, ControlState> =
        std::collections::HashMap::new();

    // PERSIST: build the checkpoint driver and, when resuming, restore the frontier + dedup sets
    // from the last valid checkpoint (fail-open on corrupt/incompatible/mismatched — see persist).
    #[cfg(feature = "persist")]
    let mut checkpoint = persist.map(|p| {
        // REVISION-03: fold the seed revision into the resume-validation key. A drifted revision_id
        // changes the hash ⇒ the existing fail-open mismatch path invalidates the checkpoint. A run
        // that could not observe the start page compares the key without the revision instead (see
        // `CheckpointDriver::for_crawl`).
        let ch = crate::persist::config_hash(seed, &opts, &target_revision.revision_id);
        let id = crate::persist::identity_hash(seed, &opts);
        crate::persist::CheckpointDriver::for_crawl(&p, ch, id, revision_known)
    });
    #[cfg(feature = "persist")]
    if let Some(driver) = checkpoint.as_mut()
        && let Some(restored) = driver.take_resume()
    {
        // Already-crawled surface (visited) + remaining ordered work (queue) + scored flag resume
        // exactly; evo_seen + the evo engine snapshot resume too (PERSIST-02/03).
        // The queue passes the rules of a new address (destructive, scope, depth, redirect hops)
        // through the same function as the links of a page, so an edited checkpoint cannot send
        // what a crawl would refuse; refused addresses appear in the report as in a crawl. An
        // unedited queue passes unchanged, in its order. The restored entries cost nothing in the
        // total of [`MULTIPLIED_TOTAL_BYTES`]: the crawl that stored them charged them, and a
        // checkpoint holds at most what one crawl may keep.
        let mut visited: std::collections::HashSet<String> = restored.visited.into_iter().collect();
        let mut queued: Vec<(Normalized, QueueItem, bool)> =
            Vec::with_capacity(restored.queue.len() + restored.deferred.len() + 1);
        // The run that stored the checkpoint could not see the start page, so it never read its
        // links: the start page goes back FIRST (it counts once against the page limit like any
        // entry), and the pages that are already visited stay visited (resume-v1-1).
        if restored.requeue_seed
            && let Some(n) = normalize(&seed_url, seed_url.as_str())
        {
            visited.remove(&n.key);
            let q = QueueItem { url: n.fetch_url.clone(), depth: 0, redirect_hops: 0, score: 0.0, seq: 0 };
            queued.push((n, q, false));
        }
        // Entries that an earlier run deferred were queued before everything that is queued now.
        // One that is visited meanwhile (a link of a page found it) is not queued twice.
        for q in restored.deferred {
            if let Some(n) = normalize(&q.url, q.url.as_str())
                && !visited.contains(&n.key)
            {
                queued.push((n, q, true));
            }
        }
        for q in restored.queue {
            match normalize(&q.url, q.url.as_str()) {
                Some(n) => {
                    // the key of a queued address is in the visited set; the push below puts it back
                    visited.remove(&n.key);
                    queued.push((n, q, false));
                }
                None => report.errors.push((
                    q.url.to_string(),
                    "restored queue entry is not an http(s) address".to_string(),
                )),
            }
        }
        // Pages that ended the process in earlier runs are not requested again (resume-v1-4).
        for url in restored.abandoned {
            report.errors.push((
                url,
                format!(
                    "not requested again: the page was in flight when {} earlier runs ended",
                    crate::persist::MAX_RESTORES + 1
                ),
            ));
        }
        frontier = Frontier::restore(Vec::new(), restored.next_seq, restored.scored, visited.into_iter().collect());
        let mut deferred = Vec::new();
        for (n, q, _was_deferred) in queued {
            let kept = q.clone();
            let outcome = enqueue_charged(
                n,
                q.depth,
                q.redirect_hops,
                q.score,
                &mut frontier,
                &mut report,
                &opts,
                &scope,
                &mut |_, _| true,
            );
            // Refused only for the depth or the redirect limit of this run: kept in the file for a
            // run that allows it (resume-v1-3). Everything else that is refused is refused for good.
            if outcome == Enqueued::OverLimit {
                deferred.push(kept);
            }
        }
        if !deferred.is_empty() {
            // the number only, never an address
            tracing::warn!(
                "{} queued page(s) deferred: the depth or redirect limit of this run refuses them; \
                 they stay in the checkpoint for a run that allows them",
                deferred.len()
            );
        }
        driver.set_deferred(deferred);
        for k in restored.evo_seen {
            evo_seen.insert(k);
        }
        for cs in restored.control_states {
            control_states.insert(cs.state_id, cs);
        }
        if let Some(snap) = restored.evo {
            driver.record_evo(snap);
        }
        #[cfg(feature = "secretscan")]
        restore_secret(restored.secret, &mut report);
        tracing::info!(
            queued = frontier.pending_len(),
            visited = frontier.visited_count(),
            "checkpoint restored"
        );
        // A raised count of restores is on disk before any page is requested.
        if restored.needs_save {
            driver.checkpoint_now(&frontier, &[], &evo_seen, &control_states);
        }
    }

    // Ctrl-C → graceful stop.
    let stop = Arc::new(AtomicBool::new(false));
    {
        let stop = stop.clone();
        tokio::spawn(async move {
            if tokio::signal::ctrl_c().await.is_ok() {
                stop.store(true, Ordering::SeqCst);
            }
        });
    }

    let sem = Arc::new(Semaphore::new(opts.concurrency));
    let mut join_set: JoinSet<WorkerOutput> = JoinSet::new();
    // Script analysis children must not outlast the crawl.
    #[cfg(feature = "jstier2")]
    let _script_deadline = crate::jsanalyze::set_crawl_deadline(deadline);
    // A page that waits for a permit for a large analysis stops waiting at the deadline.
    let _permit_deadline = crate::normalize::set_permit_deadline(deadline);
    let mut spawned = 0usize;
    // The pages that workers are fetching: they left the frontier, and a checkpoint writes them at
    // the front of the stored queue until their result is merged (resume-v1-4). Kept only when the
    // run stores a checkpoint.
    #[cfg(feature = "persist")]
    let mut in_flight: Vec<(tokio::task::Id, QueueItem)> = Vec::new();

    let ctx = WorkerCtx {
        client,
        scope: scope.clone(),
        robots,
        rate,
        auth,
        relogin: Arc::clone(&relogin),
        ladder,
        #[cfg(feature = "discover")]
        learn: opts.evo.is_some(),
        #[cfg(feature = "secretscan")]
        secret_reuse: Arc::new(crate::secretscan::ReuseCache::new()),
    };

    loop {
        if stop.load(Ordering::SeqCst) {
            report.stopped_reason = StopReason::Signal;
            break;
        }
        // Spawn while permits + frontier + page budget allow.
        while spawned < opts.max_pages && !frontier.is_empty() {
            let Ok(permit) = sem.clone().try_acquire_owned() else {
                break; // all workers busy; wait for one to finish
            };
            let item = frontier.pop().expect("frontier non-empty");
            spawned += 1;
            let ctx = ctx.clone();
            #[cfg(feature = "persist")]
            let tracked = checkpoint.is_some().then(|| item.clone());
            let _task = join_set.spawn(async move {
                let _permit = permit;
                // the same request, which also keeps the scans of answers that a re-login drops
                #[cfg(feature = "secretscan")]
                use fetch_keeping_scans as fetch_one;
                fetch_one(ctx, item).await
            });
            #[cfg(feature = "persist")]
            if let Some(item) = tracked {
                in_flight.push((_task.id(), item));
            }
        }

        // Reached the page budget with nothing in flight → stop by limit. Drain any pending ESM
        // tasks first so the enriched surface reflects their provenance (deterministic barrier).
        if spawned >= opts.max_pages && join_set.is_empty() {
            report.stopped_reason = StopReason::MaxPages;
            if !esm_set.is_empty() {
                let mut batch = Vec::new();
                while let Some(res) = esm_set.join_next().await {
                    if let Ok(o) = res {
                        batch.push(o);
                    }
                }
                #[cfg(feature = "persist")]
                if let Some(driver) = checkpoint.as_mut() {
                    for o in &batch {
                        if let Some(s) = &o.engine_snapshot {
                            driver.record_evo(s.clone());
                        }
                    }
                }
                apply_esm_batch(
                    batch,
                    &mut frontier,
                    &mut report,
                    &opts,
                    &scope,
                    &mut evo_seen,
                    &mut control_states,
                );
            }
            break;
        }

        // Wait for the next worker to finish, honoring the deadline.
        let next = match deadline {
            Some(dl) => {
                tokio::select! {
                    _ = tokio::time::sleep_until(dl.into()) => {
                        report.stopped_reason = StopReason::Deadline;
                        // Drain in-flight workers so their results are flushed, then finish.
                        while let Some(res) = join_set.join_next().await {
                            if let Ok(out) = res {
                                absorb(out, &mut frontier, &mut report, &opts, &scope);
                            }
                        }
                        // every result is merged
                        #[cfg(feature = "persist")]
                        in_flight.clear();
                        // Best-effort: drain pending ESM so the surface reflects finished tasks.
                        let mut batch = Vec::new();
                        while let Some(res) = esm_set.join_next().await {
                            if let Ok(o) = res {
                                batch.push(o);
                            }
                        }
                        #[cfg(feature = "persist")]
                        if let Some(driver) = checkpoint.as_mut() {
                            for o in &batch {
                                if let Some(s) = &o.engine_snapshot {
                                    driver.record_evo(s.clone());
                                }
                            }
                        }
                        apply_esm_batch(
                            batch,
                            &mut frontier,
                            &mut report,
                            &opts,
                            &scope,
                            &mut evo_seen,
                            &mut control_states,
                        );
                        break;
                    }
                    res = join_set.join_next_with_id() => res,
                }
            }
            None => join_set.join_next_with_id().await,
        };

        match next {
            Some(Ok((_id, out))) => {
                // its result is taken over now: a checkpoint no longer lists the page as in flight
                #[cfg(feature = "persist")]
                in_flight.retain(|(id, _)| *id != _id);
                #[cfg(feature = "secretscan")]
                let out = take_earlier(out, &mut report);
                // Evo: a fetched page with forms spawns a per-page ESM task (SECOND JoinSet). Peek
                // the forms + url + depth off the output BEFORE `absorb` consumes it.
                if let Some(evo) = &evo_ctx
                    && let WorkerOutput::Fetched {
                        url,
                        depth,
                        received,
                        forms,
                        endpoints,
                        ..
                    } = &out
                    && !forms.is_empty()
                {
                    let forms = forms.clone();
                    let page_url = url.to_string();
                    let depth = *depth;
                    let received = *received;
                    let endpoints = endpoints.clone();
                    let evo = evo.clone();
                    esm_set
                        .spawn(async move { run_esm(evo, forms, page_url, depth, received, endpoints).await });
                }
                absorb(out, &mut frontier, &mut report, &opts, &scope);
                // PERSIST: count this fetched page toward the ~50-URL checkpoint interval.
                #[cfg(feature = "persist")]
                if let Some(driver) = checkpoint.as_mut() {
                    let listed: Vec<&QueueItem> = in_flight.iter().map(|(_, q)| q).collect();
                    #[cfg(feature = "secretscan")]
                    driver.record_secret(secret_carry(&report));
                    driver.on_page(&frontier, &listed, &evo_seen, &control_states);
                }
            }
            Some(Err(e)) => {
                #[cfg(feature = "persist")]
                in_flight.retain(|(id, _)| *id != e.id());
                report.errors.push(("<join>".to_string(), e.to_string()));
            }
            None => {
                // No BFS workers in flight. First drain any pending ESM tasks at the DETERMINISM
                // BARRIER (buffer → sort by stable key → enqueue); this may surface evo deep-state
                // seeds for the next spawn cycle. Only once the ESM set is also drained AND the
                // frontier is empty is the crawl complete.
                if !esm_set.is_empty() {
                    let mut batch = Vec::new();
                    while let Some(res) = esm_set.join_next().await {
                        if let Ok(o) = res {
                            batch.push(o);
                        }
                    }
                    // PERSIST: capture the latest completed evo engine snapshot before it's folded.
                    #[cfg(feature = "persist")]
                    if let Some(driver) = checkpoint.as_mut() {
                        for o in &batch {
                            if let Some(s) = &o.engine_snapshot {
                                driver.record_evo(s.clone());
                            }
                        }
                    }
                    apply_esm_batch(
                        batch,
                        &mut frontier,
                        &mut report,
                        &opts,
                        &scope,
                        &mut evo_seen,
                        &mut control_states,
                    );
                    continue;
                }
                if frontier.is_empty() {
                    if report.stopped_reason == StopReason::Running {
                        report.stopped_reason = StopReason::Completed;
                    }
                    break;
                }
            }
        }
    }

    // One warning for the crawl, with the number only (never an address).
    if report.seen.multiplied.left_out > 0 {
        tracing::warn!(
            left_out = report.seen.multiplied.left_out,
            total_bytes = MULTIPLIED_TOTAL_BYTES,
            "entries beyond {FREE_MULTIPLE} times the bytes of their pages used up the total for the crawl; further such entries were left out"
        );
    }

    // PERSIST: force a final durable checkpoint on graceful stop / completion (design fork).
    #[cfg(feature = "persist")]
    if let Some(driver) = checkpoint.as_mut() {
        // after a stop by signal, the pages still in flight are written at the front of the queue
        let listed: Vec<&QueueItem> = in_flight.iter().map(|(_, q)| q).collect();
        #[cfg(feature = "secretscan")]
        driver.record_secret(secret_carry(&report));
        driver.checkpoint_now(&frontier, &listed, &evo_seen, &control_states);
    }

    // AUTH-06 report: bounded re-login stats (attempts/successes + whether it gave up).
    let (attempts, succeeded, gave_up) = relogin.stats().await;
    report.relogin_attempts = attempts;
    report.relogin_succeeded = succeeded;
    report.auth_gave_up = gave_up;

    #[cfg(feature = "discover")]
    {
        report.evo.api.finalize();
        report.evo.api.project(&mut report.rest_operations);
        if report.evo.api.truncated {
            tracing::warn!("the learned API model is cut: a limit left calls, forms or operations out");
        }
    }

    Ok(report)
}

/// The state of the secret scan that a checkpoint keeps for a resumed run.
#[cfg(all(feature = "persist", feature = "secretscan"))]
fn secret_carry(report: &CrawlReport) -> crate::persist::SecretCarry {
    crate::persist::SecretCarry {
        found: !report.secret_findings.is_empty(),
        partial: report.secret_coverage.is_partial(),
        literal_incomplete: report.secret_literal_incomplete,
        first_party: report.secret_first_party.clone(),
    }
}

/// Take over the state of the earlier runs. Their credentials are not in this report, so no address
/// that can hold one is written: coverage is partial, which withholds every ordinary address.
#[cfg(all(feature = "persist", feature = "secretscan"))]
fn restore_secret(earlier: crate::persist::SecretCarry, report: &mut CrawlReport) {
    if earlier.found || earlier.partial {
        report.secret_coverage = crate::secretscan::Coverage::Partial;
    }
    report.secret_literal_incomplete |= earlier.literal_incomplete;
    for own in earlier.first_party {
        if !report.secret_first_party.contains(&own) {
            report.secret_first_party.push(own);
        }
    }
    if earlier.found {
        tracing::warn!(
            "an earlier run of this crawl found credentials: they are only in the report of that run, \
             and this report withholds its addresses"
        );
    } else if earlier.partial {
        tracing::warn!(
            "the earlier secret scan of this crawl was partial or is not recorded: this report \
             withholds its addresses"
        );
    }
}

/// Absorb one worker result into the report + frontier.
fn absorb(
    out: WorkerOutput,
    frontier: &mut Frontier,
    report: &mut CrawlReport,
    opts: &CrawlOptions,
    scope: &Scope,
) {
    match out {
        WorkerOutput::Fetched {
            url,
            status,
            depth,
            received,
            links,
            forms,
            endpoints,
            auth_state,
            #[cfg(feature = "proto")]
            ws,
            #[cfg(feature = "secretscan")]
            secret_findings,
            #[cfg(feature = "discover")]
            learned,
        } => {
            #[cfg(feature = "discover")]
            {
                // an origin outside the scope takes no place in the model
                let in_scope = |address: &str| Url::parse(address).is_ok_and(|url| scope.in_scope(&url));
                for call in learned.calls {
                    if in_scope(&call.url) {
                        report.evo.api.add_call(call);
                    }
                }
                report.evo.api.truncated |= learned.cut;
                if opts.evo.is_some() {
                    // identical forms of one page count once; reads and writes have their own limit
                    let mut kept = [std::collections::BTreeSet::new(), std::collections::BTreeSet::new()];
                    for call in forms.iter().filter_map(crate::evo::api_model::form_call) {
                        if !in_scope(&call.url) {
                            continue;
                        }
                        let kind = &mut kept[usize::from(call.method != "GET")];
                        if kind.len() < crate::ladder::MAX_PAGE_CALLS {
                            kind.insert(call);
                        } else {
                            report.evo.api.truncated |= !kind.contains(&call);
                        }
                    }
                    for call in kept.into_iter().flatten() {
                        report.evo.api.add_form(call);
                    }
                }
                if let Some(shape) = learned.answer {
                    report.evo.api.add_answer(&url, shape);
                }
            }
            report.fetched.push(FetchedPage {
                url: url.to_string(),
                status,
                depth,
                discovered: links.len(),
                auth_state: auth_state.to_string(),
            });
            #[cfg(feature = "secretscan")]
            absorb_scan(report, secret_findings);
            // What the frontier and the report keep for this page is compared with what it sent
            // (see [`Multiplied`]): each entry is charged with the bytes it is stored in, which is
            // its address again for a set that dedups it.
            let mut share = PageShare::new(received);
            // The address of the page is stored once and shared by all of its forms, so it is
            // charged once (with the first form that is kept) and a form by its action only.
            let mut page_url: Option<std::sync::Arc<str>> = None;
            for mut form in forms {
                let first = if page_url.is_none() { url.as_str().len() } else { 0 };
                // an action that is the address of the page shares its allocation: it costs nothing
                let own = if *form.action == *url.as_str() { 0 } else { form.action.len() };
                if share.admit(&mut report.seen.multiplied, first + own) {
                    let page = page_url
                        .get_or_insert_with(|| std::sync::Arc::from(url.as_str()))
                        .clone();
                    if own == 0 {
                        form.action = page.clone();
                    }
                    report.forms.push(PageForm { url: page, form });
                }
            }
            // Record ladder-synthesized endpoints (deduped) so JS-only surface reaches the report
            // even when an endpoint is never fetched (POST-only / unreachable).
            for ep in endpoints {
                // the address is kept in the list and in the set that dedups it
                let bytes = 2 * ep.url.len() + ep.method.len() + ep.source.len();
                let key = (ep.method.clone(), ep.url.clone());
                // a repeat is not stored, so it is not charged
                if !report.seen.endpoints.contains(&key)
                    && share.admit(&mut report.seen.multiplied, bytes)
                {
                    report.seen.endpoints.insert(key);
                    report.discovered_endpoints.push(ep);
                }
            }
            // Fold recovered WS endpoints into the report (deduped by URL) — the typed WS channel
            // kept distinct from http(s) `discovered_endpoints` (P37, WS-01).
            #[cfg(feature = "proto")]
            for we in ws {
                if !report.seen.ws.contains(&we.url)
                    && share.admit(&mut report.seen.multiplied, 2 * we.url.len())
                {
                    report.seen.ws.insert(we.url.clone());
                    report.ws_endpoints.push(we);
                }
            }
            let child_depth = depth + 1;
            for link in links {
                let mut charge = |total: &mut Multiplied, bytes| share.admit(total, bytes);
                let _ = enqueue_charged(link, child_depth, 0, 0.0, frontier, report, opts, scope, &mut charge);
            }
        }
        WorkerOutput::SkippedRobots { url } => {
            push_unique(
                &mut report.skipped_robots,
                &mut report.seen.robots,
                url.to_string(),
            );
        }
        WorkerOutput::InScopeRedirect { to, depth, hops, received } => {
            // A redirect keeps the depth of its entry, and every other address is deeper than the
            // seed: at depth 0 this is a step of the seed's own chain.
            #[cfg(feature = "secretscan")]
            if depth == 0
                && let Some(own) = authority(&to)
                && !report.secret_first_party.contains(&own)
            {
                report.secret_first_party.push(own);
            }
            if let Some(n) = normalize(&to, to.as_str()) {
                let mut share = PageShare::new(received);
                let mut charge = |total: &mut Multiplied, bytes| share.admit(total, bytes);
                let _ = enqueue_charged(n, depth, hops, 0.0, frontier, report, opts, scope, &mut charge);
            }
        }
        WorkerOutput::OffScopeRedirect { from, to, status } => {
            report.off_scope_redirects.push(RedirectRecord {
                from: from.to_string(),
                to,
                status,
            });
        }
        WorkerOutput::Error { url, error } => {
            report.errors.push((url.to_string(), error));
        }
        #[cfg(feature = "secretscan")]
        out @ WorkerOutput::Relogged { .. } => {
            let then = take_earlier(out, report);
            absorb(then, frontier, report, opts, scope);
        }
    }
}

/// Merge the secret scan of one body into the report.
#[cfg(feature = "secretscan")]
fn absorb_scan(report: &mut CrawlReport, scan: crate::secretscan::BodyScan) {
    let crate::secretscan::BodyScan { findings, partial: worker_partial, scanned, literal_scripts, literal_incomplete } = scan;
    report.secret_literal_incomplete |= literal_incomplete;
    report.secret_literal_scripts = report.secret_literal_scripts.saturating_add(literal_scripts);
    if scanned {
        report.secret_scanned_bodies = report.secret_scanned_bodies.saturating_add(1);
    }
    let first_party = Some(report.secret_first_party.as_slice()).filter(|list| !list.is_empty());
    let aggregate_partial = crate::secretscan::admit_findings(
        &mut report.secret_findings, findings, 512 * 1024, first_party, &mut report.secret_admission,
    );
    if worker_partial || aggregate_partial {
        report.secret_coverage = crate::secretscan::Coverage::Partial;
    }
}

/// Merge the scans of the answers that a re-login dropped, and hand back the result of the request
/// that replaced them. The address counts once among the scanned bodies: with that result when it
/// was scanned.
#[cfg(feature = "secretscan")]
fn take_earlier(out: WorkerOutput, report: &mut CrawlReport) -> WorkerOutput {
    let WorkerOutput::Relogged { earlier, then } = out else { return out };
    let mut counted = matches!(&*then, WorkerOutput::Fetched { secret_findings, .. } if secret_findings.scanned);
    for mut scan in earlier {
        scan.scanned &= !counted;
        counted |= scan.scanned;
        absorb_scan(report, scan);
    }
    *then
}

/// What [`enqueue_charged`] did with an entry. Only the restore of a checkpoint reads it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Enqueued {
    /// The entry is in the frontier.
    Queued,
    /// Refused only because of this run's limit of depth or of redirect hops: a run with a larger
    /// limit would accept it.
    OverLimit,
    /// Refused for good (scope, destructive words, a repeat, the total of the crawl).
    Refused,
}

/// Apply scope / destructive / depth / hop filters to a candidate URL and enqueue it if it passes.
/// `score` biases scored-mode pop (evo seeds pass a positive score; BFS/redirect links pass `0.0`,
/// preserving byte-identical FIFO behavior when evo is off). `charge` is asked for the bytes of each entry that would be
/// stored, with the crawl's [`Multiplied`] total; `false` leaves the entry out. A repeat, an
/// entry that is too deep and one that is dropped for another reason is not stored and so not
/// asked for: a page that names one address many times costs it once.
#[allow(clippy::too_many_arguments)]
fn enqueue_charged(
    n: Normalized,
    depth: usize,
    hops: usize,
    score: f64,
    frontier: &mut Frontier,
    report: &mut CrawlReport,
    opts: &CrawlOptions,
    scope: &Scope,
    charge: &mut dyn FnMut(&mut Multiplied, usize) -> bool,
) -> Enqueued {
    if opts.destructive_filter && is_destructive(&n.fetch_url, &opts.destructive_blocklist) {
        let s = n.fetch_url.to_string();
        // an address kept as a list entry and in the set that dedups it
        if !report.seen.destructive.contains(&s) && charge(&mut report.seen.multiplied, 2 * s.len()) {
            push_unique(&mut report.skipped_destructive, &mut report.seen.destructive, s);
        }
        return Enqueued::Refused;
    }
    if !scope.in_scope(&n.fetch_url) {
        let s = n.fetch_url.to_string();
        if !report.seen.off_scope.contains(&s) && charge(&mut report.seen.multiplied, 2 * s.len()) {
            push_unique(&mut report.off_scope, &mut report.seen.off_scope, s);
        }
        return Enqueued::Refused;
    }
    if depth > opts.max_depth {
        return Enqueued::OverLimit; // too deep
    }
    if hops > opts.max_redirects {
        report.errors.push((
            n.fetch_url.to_string(),
            format!("redirect chain exceeded {} hops", opts.max_redirects),
        ));
        return Enqueued::OverLimit;
    }
    // the queue keeps the address, the visited set keeps the key; counted as before with the
    // address twice (the string of a long address keeps room to grow)
    if frontier.has_key(&n.key) {
        return Enqueued::Refused;
    }
    if !charge(
        &mut report.seen.multiplied,
        2 * n.fetch_url.as_str().len() + n.key.len(),
    ) {
        return Enqueued::Refused;
    }
    if score != 0.0 {
        // Evo-discovered scored seed (hops always 0 for a freshly surfaced URL).
        frontier.push_scored(n, depth, score);
    } else {
        frontier.enqueue_redirect(n, depth, hops);
    }
    Enqueued::Queued
}

fn push_unique(v: &mut Vec<String>, seen: &mut std::collections::HashSet<String>, s: String) {
    if seen.insert(s.clone()) {
        v.push(s);
    }
}

/// A per-request decision from the re-login guard.
enum RetryDecision {
    /// Re-issue the request with the fresh session (carries the new generation to observe).
    Retry(u64),
    /// Do not retry (re-auth disabled, failed this round, or the bound was exhausted).
    Stop,
}

/// Coordinate one bounded re-login attempt for `fetch_one` (AUTH-06). `local_retries` caps
/// per-request retries at the guard's attempt bound so a single request can never spin, on top of
/// the guard's own global bound.
async fn handle_reauth(ctx: &WorkerCtx, seen_gen: u64, local_retries: &mut usize) -> RetryDecision {
    if *local_retries >= ctx.relogin.max_attempts() {
        return RetryDecision::Stop;
    }
    match ctx.relogin.ensure(seen_gen).await {
        Outcome::Reauthed(g) | Outcome::Refreshed(g) => {
            *local_retries += 1;
            RetryDecision::Retry(g)
        }
        Outcome::Failed | Outcome::GaveUp | Outcome::Disabled => RetryDecision::Stop,
    }
}

/// Fetch one item: robots gate → rate limit → GET (manual scope-checked redirect) → link extract.
///
/// On the authenticated origin, detected auth loss (a redirect to the login page, or a configured
/// marker in the URL/body) triggers a **bounded** re-authentication via the shared re-login guard
/// (AUTH-06): on success the request is re-issued once with the fresh session; once the guard's
/// attempt bound is exhausted it gives up and the page is returned as-is — never an infinite loop.
// `earlier` receives the scans of the answers that a re-login drops (at most one per retry).
async fn fetch_one(ctx: WorkerCtx, item: QueueItem, #[cfg(feature = "secretscan")] earlier: &mut Vec<crate::secretscan::BodyScan>) -> WorkerOutput {
    let url = item.url;

    if !ctx.robots.allowed(&url).await {
        return WorkerOutput::SkippedRobots { url };
    }

    if let Some(host_authority) = authority(&url) {
        ctx.rate.wait(&host_authority).await;
    }

    // The auth-state label for this page (mechanism when the URL is an authenticated origin, else
    // `unauthenticated`). Re-login detection only applies where auth is actually active.
    let auth_state = ctx.auth.state_for(&url);
    let reauth_relevant = ctx.relogin.enabled() && auth_state != "unauthenticated";

    let mut seen_gen = ctx.relogin.generation().await;
    let mut local_retries = 0usize;

    loop {
        // SEC-02: credentials are attached by the auth context ONLY when `url` is an authenticated
        // origin; an off-origin request carries no Authorization/API-key header. Cookies are
        // domain-scoped by the jar itself.
        let resp = match ctx.auth.send(ctx.client.get(url.clone()), &url).await {
            Ok(r) => r,
            Err(_e) => {
                return WorkerOutput::Error {
                    url,
                    #[cfg(feature = "secretscan")]
                    error: "crawl request failed".to_owned(),
                    #[cfg(not(feature = "secretscan"))]
                    error: _e.to_string(),
                };
            }
        };

        let status = resp.status();

        if status.is_redirection() {
            let loc = resp
                .headers()
                .get(LOCATION)
                .and_then(|v| v.to_str().ok())
                .map(|s| s.to_string());

            // AUTH-06: a redirect to the login page signals auth loss → bounded re-auth + retry.
            if reauth_relevant
                && let Some(l) = &loc
                && ctx.relogin.detects(Some(l), url.as_str(), None)
                && let RetryDecision::Retry(g) =
                    handle_reauth(&ctx, seen_gen, &mut local_retries).await
            {
                seen_gen = g;
                continue;
            }

            let Some(loc) = loc else {
                // Redirect without a Location — nothing to follow; record as a fetched terminal.
                return WorkerOutput::Fetched {
                    url,
                    status: status.as_u16(),
                    depth: item.depth,
                    received: 0,
                    links: Vec::new(),
                    forms: Vec::new(),
                    endpoints: Vec::new(),
                    #[cfg(feature = "proto")]
                    ws: Vec::new(),
                    auth_state,
                    #[cfg(feature = "secretscan")]
                    secret_findings: Default::default(),
                    #[cfg(feature = "discover")]
                    learned: Default::default(),
                };
            };
            let target = match url.join(&loc) {
                Ok(t) => t,
                Err(_) => {
                    return WorkerOutput::Error {
                        url,
                        #[cfg(feature = "secretscan")]
                        error: "unparseable redirect target".to_owned(),
                        #[cfg(not(feature = "secretscan"))]
                        error: format!("unparseable redirect target: {loc}"),
                    };
                }
            };
            // SEC-01: scope-check BEFORE following.
            if !ctx.scope.in_scope(&target) {
                return WorkerOutput::OffScopeRedirect {
                    from: url,
                    to: target.to_string(),
                    status: status.as_u16(),
                };
            }
            return WorkerOutput::InScopeRedirect {
                to: target,
                depth: item.depth,
                hops: item.redirect_hops + 1,
                received: loc.len(),
            };
        }

        // Terminal (non-redirect) response.
        let content_type = resp
            .headers()
            .get(CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_ascii_lowercase();
        // the crawler decompresses nothing: the scan cannot read such a body
        #[cfg(feature = "secretscan")]
        let compressed = resp
            .headers()
            .get_all(reqwest::header::CONTENT_ENCODING)
            .iter()
            .any(|v| crate::secretscan::is_compression(v.as_bytes()));
        let is_html = content_type.is_empty()
            || content_type.contains("text/html")
            || content_type.contains("application/xhtml");
        let is_js = content_type.contains("javascript")
            || content_type.contains("ecmascript")
            || content_type.contains("application/js")
            || url.path().ends_with(".js")
            || url.path().ends_with(".mjs")
            || url.path().ends_with(".cjs");

        // The ladder handles HTML (Tier 1/3) and JavaScript (Tier 2) responses; other content types
        // (images, config text, …) carry no navigable surface and are recorded as terminal fetches. A
        // 2xx `application/json` response matches `is_js` and so takes the ladder path too.
        // `--evo`: `application/*+json` is read too, for the learned answer (no tier runs on it)
        #[cfg(feature = "discover")]
        let learns_answer = ctx.learn && crate::evo::api_model::is_json_media(&content_type);
        #[cfg(not(feature = "discover"))]
        let learns_answer = false;
        if status.is_success() && (is_html || is_js || learns_answer) {
            // SEC-EXHAUSTION: reject oversized bodies before they allocate.
            if resp
                .content_length()
                .is_some_and(|l| l > MAX_BODY_BYTES as u64)
            {
                return WorkerOutput::Fetched {
                    url,
                    status: status.as_u16(),
                    depth: item.depth,
                    received: 0,
                    links: vec![],
                    forms: vec![],
                    endpoints: vec![],
                    #[cfg(feature = "proto")]
                    ws: Vec::new(),
                    auth_state,
                    #[cfg(feature = "secretscan")]
                    secret_findings: crate::secretscan::BodyScan::rejected(),
                    #[cfg(feature = "discover")]
                    learned: Default::default(),
                };
            }
            // Read in pieces up to the limit (never the whole answer first): what is above the limit
            // is a fetched page without surface, as before; a failed transfer is as before too.
            let mut resp = resp;
            let bytes = match crate::crawl::read_body_capped(&mut resp, MAX_BODY_BYTES).await {
                Ok(b) => b,
                #[cfg(not(feature = "secretscan"))]
                Err(crate::crawl::BodyError::Read(e)) => {
                    return WorkerOutput::Error {
                        url,
                        error: e.to_string(),
                    };
                }
                Err(_) => {
                    return WorkerOutput::Fetched {
                        url,
                        status: status.as_u16(),
                        depth: item.depth,
                        received: 0,
                        links: vec![],
                        forms: vec![],
                        endpoints: vec![],
                        #[cfg(feature = "proto")]
                        ws: Vec::new(),
                        auth_state,
                        #[cfg(feature = "secretscan")]
                        secret_findings: crate::secretscan::BodyScan::rejected(),
                        #[cfg(feature = "discover")]
                        learned: Default::default(),
                    };
                }
            };
            let received = bytes.len();

            // SECRET-01: scan the body while it is live in the worker, off the async executor, then
            // let it be discarded on the closure's return exactly as before: no body is retained.
            // HTML is scanned as inline script, a 2xx JSON response (it reaches this ladder path
            // because `is_js` matches `application/json`) as `api_json`, and other JavaScript as an
            // external bundle; config and error bodies take the capture branch below. The buffer moves
            // into the blocking task and back, so the ladder below sees it as before.
            #[cfg(feature = "secretscan")]
            let (bytes, secret_findings, secret_kind) = {
                let kind = crate::secretscan::body_kind(is_html, is_js, &content_type, url.path())
                    .unwrap_or(crate::secretscan::SourceKind::InlineScript);
                let scanned_url = url.to_string();
                let reuse = Arc::clone(&ctx.secret_reuse);
                let labelled = content_type.clone();
                let (bytes, scan) = tokio::task::spawn_blocking(move || {
                    // a panicking scan reads as a rejected body, and the buffer still goes back to the ladder
                    let scan = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                        crate::secretscan::scan_reusing(&reuse, &bytes, &scanned_url, kind)
                    }))
                    .unwrap_or_else(|_| crate::secretscan::BodyScan::rejected());
                    let mut scan = scan;
                    scan.mark_unreadable(compressed, &labelled, &bytes);
                    (bytes, scan)
                })
                .await
                // only a cancelled task loses the buffer: nothing was scanned, and the ladder gets no body
                .unwrap_or_else(|_| (Vec::new(), crate::secretscan::BodyScan::rejected()));
                (bytes, scan, kind)
            };
            // the ladder sends back what its script walk read (SECRET-06)
            #[cfg(feature = "secretscan")]
            let (literal_tx, literal_rx) = std::sync::mpsc::channel();

            // The text copy is made after the scan, so the scratch of the JSON walk over a JSON body is
            // freed first. The JSON data scripts of a page are walked later, by the ladder's script
            // walk, while the body and this copy are held.
            let body = String::from_utf8_lossy(&bytes).into_owned();

            // AUTH-06: a login/logout marker in a returned HTML page also signals auth loss.
            if is_html
                && reauth_relevant
                && ctx.relogin.detects(None, url.as_str(), Some(&body))
                && let RetryDecision::Retry(g) =
                    handle_reauth(&ctx, seen_gen, &mut local_retries).await
            {
                seen_gen = g;
                // the answer is dropped, not what was found in it; no walk reads its scripts
                #[cfg(feature = "secretscan")]
                {
                    let mut dropped = secret_findings;
                    dropped.literal_incomplete |= crate::secretscan::unwalked_scripts(&bytes, secret_kind);
                    earlier.push(dropped);
                }
                continue;
            }

            // Run the cost-graduated analysis ladder off the async executor (CPU-bound + sync).
            let ladder = Arc::clone(&ctx.ladder);
            let rctx = ResponseCtx {
                url: url.clone(),
                status: status.as_u16(),
                content_type,
                body,
            };
            #[cfg(feature = "discover")]
            let (learned_tx, learned_rx) = std::sync::mpsc::channel();
            #[cfg(feature = "discover")]
            let learn = ctx.learn;
            #[cfg(feature = "proto")]
            let (links, forms, endpoints, ws) = tokio::task::spawn_blocking(move || {
                // read first, so that the parsed answer is gone before the ladder runs
                #[cfg(feature = "discover")]
                let answer = learn.then(|| crate::evo::api_model::answer_shape(&rctx.content_type, &rctx.body)).flatten();
                let out = ladder.run(&rctx);
                #[cfg(feature = "secretscan")]
                let _ = literal_tx.send(out.discovered.secret_literals);
                #[cfg(feature = "discover")]
                let _ = learned_tx.send(PageLearned { calls: out.discovered.calls, cut: out.discovered.calls_cut, answer });
                (
                    out.discovered.links,
                    out.discovered.forms,
                    out.discovered.endpoints,
                    out.discovered.ws,
                )
            })
            .await
            .unwrap_or_default();
            #[cfg(not(feature = "proto"))]
            let (links, forms, endpoints) = tokio::task::spawn_blocking(move || {
                // read first, so that the parsed answer is gone before the ladder runs
                #[cfg(feature = "discover")]
                let answer = learn.then(|| crate::evo::api_model::answer_shape(&rctx.content_type, &rctx.body)).flatten();
                let out = ladder.run(&rctx);
                #[cfg(feature = "secretscan")]
                let _ = literal_tx.send(out.discovered.secret_literals);
                #[cfg(feature = "discover")]
                let _ = learned_tx.send(PageLearned { calls: out.discovered.calls, cut: out.discovered.calls_cut, answer });
                (
                    out.discovered.links,
                    out.discovered.forms,
                    out.discovered.endpoints,
                )
            })
            .await
            .unwrap_or_default();
            // a ladder that panicked or was cancelled sent nothing: the merge reads that as partial
            #[cfg(feature = "secretscan")]
            let secret_findings = crate::secretscan::merge_literals(secret_findings, literal_rx.try_recv().ok(), url.as_str(), secret_kind);
            return WorkerOutput::Fetched {
                url,
                status: status.as_u16(),
                depth: item.depth,
                received,
                links,
                forms,
                endpoints,
                #[cfg(feature = "proto")]
                ws,
                auth_state,
                #[cfg(feature = "secretscan")]
                secret_findings,
                #[cfg(feature = "discover")]
                learned: learned_rx.try_recv().map(Box::new).unwrap_or_default(),
            };
        }

        // SECRET-01: a JSON, config or terminal non-2xx body is read for credentials only (no ladder,
        // no login marker, no links): the page stays as without the feature. A 2xx body that is none
        // of these classes is not read; a non-2xx body of any class is, as config text if need be.
        #[cfg(feature = "secretscan")]
        let secret_findings = {
            let kind = crate::secretscan::body_kind(is_html, is_js, &content_type, url.path());
            match kind.or_else(|| (!status.is_success()).then_some(crate::secretscan::SourceKind::ConfigBody)) {
                Some(kind) => capture_scan(resp, &url, kind, compressed, &content_type).await,
                None => Default::default(),
            }
        };
        return WorkerOutput::Fetched {
            url,
            status: status.as_u16(),
            depth: item.depth,
            received: 0,
            links: Vec::new(),
            forms: Vec::new(),
            endpoints: Vec::new(),
            #[cfg(feature = "proto")]
            ws: Vec::new(),
            auth_state,
            #[cfg(feature = "secretscan")]
            secret_findings,
            #[cfg(feature = "discover")]
            learned: Default::default(),
        };
    }
}

/// [`fetch_one`], keeping the scans of the answers that a re-login dropped.
#[cfg(feature = "secretscan")]
async fn fetch_keeping_scans(ctx: WorkerCtx, item: QueueItem) -> WorkerOutput {
    let mut earlier = Vec::new();
    let then = fetch_one(ctx, item, &mut earlier).await;
    if earlier.is_empty() { then } else { WorkerOutput::Relogged { earlier, then: Box::new(then) } }
}

/// Read the body of `resp` under `MAX_BODY_BYTES` and scan it for credentials off the async executor.
/// An advertised or actual overflow, or a broken transfer, is a rejected body: nothing is scanned. The
/// body moves into the blocking closure and is dropped when it returns; nothing of it, the URL or an
/// error reaches a log line or an error string.
#[cfg(feature = "secretscan")]
async fn capture_scan(
    mut resp: reqwest::Response,
    url: &Url,
    kind: crate::secretscan::SourceKind,
    compressed: bool,
    content_type: &str,
) -> crate::secretscan::BodyScan {
    let Ok(bytes) = crate::crawl::read_body_capped(&mut resp, MAX_BODY_BYTES).await else {
        return crate::secretscan::BodyScan::rejected();
    };
    let url = url.to_string();
    let content_type = content_type.to_owned();
    tokio::task::spawn_blocking(move || {
        let mut scan = crate::secretscan::scan_captured(&bytes, &url, kind);
        // no script analysis runs for a body read here
        scan.literal_incomplete |= crate::secretscan::unwalked_scripts(&bytes, kind);
        scan.mark_unreadable(compressed, &content_type, &bytes);
        scan
    })
        .await
        .unwrap_or_else(|_| crate::secretscan::BodyScan::rejected())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fetched(depth: usize, links: Vec<Normalized>, endpoints: Vec<DiscoveredEndpoint>) -> WorkerOutput {
        WorkerOutput::Fetched {
            url: Url::parse("http://in.test/").unwrap(),
            status: 200,
            depth,
            received: 0,
            links,
            forms: Vec::new(),
            endpoints,
            auth_state: "unauthenticated",
            #[cfg(feature = "proto")]
            ws: Vec::new(),
            #[cfg(feature = "secretscan")]
            secret_findings: Default::default(),
            #[cfg(feature = "discover")]
            learned: Default::default(),
        }
    }

    /// A page that names very many distinct addresses must not make the report slower than linear:
    /// each new endpoint and each skipped link was once compared with all earlier ones.
    #[test]
    fn absorbing_very_many_distinct_addresses_takes_linear_time() {
        const PAGES: usize = 150;
        const PER_PAGE: usize = 1000;
        let mut opts = CrawlOptions::from_config(&Config::default());
        opts.max_depth = 0; // nothing is queued: only the report and the skip lists grow
        let seed = Url::parse("http://in.test/").unwrap();
        let scope = Scope::new(&seed, &[], &[], &[]);
        let mut frontier = Frontier::new();
        let mut report = CrawlReport::new(seed.as_str());
        let t = Instant::now();
        for page in 0..PAGES {
            let links = (0..PER_PAGE)
                .map(|i| {
                    // Out of scope: each one lands in `report.off_scope`.
                    normalize(&seed, &format!("http://other.test/p{page}x{i}")).unwrap()
                })
                .collect();
            let endpoints = (0..PER_PAGE)
                .map(|i| DiscoveredEndpoint {
                    url: format!("http://in.test/e{page}x{i}"),
                    method: "GET".into(),
                    source: "t".into(),
                })
                .collect();
            absorb(fetched(0, links, endpoints), &mut frontier, &mut report, &opts, &scope);
            assert!(
                t.elapsed() < Duration::from_secs(20),
                "{} of {} pages took {:?}",
                page + 1,
                PAGES,
                t.elapsed()
            );
        }
        assert_eq!(report.discovered_endpoints.len(), PAGES * PER_PAGE);
        assert_eq!(report.off_scope.len(), PAGES * PER_PAGE);
    }

    /// A page that sent `received` bytes and names `n` off-scope links of `len` bytes each.
    fn page_with_links(received: usize, n: usize, len: usize, seed: &Url) -> WorkerOutput {
        let links = (0..n)
            .map(|i| normalize(seed, &format!("http://other.test/{i:0>w$}", w = len - 18)).unwrap())
            .collect();
        match fetched(0, links, Vec::new()) {
            WorkerOutput::Fetched { url, status, depth, links, forms, endpoints, auth_state, .. } => {
                WorkerOutput::Fetched {
                    url,
                    status,
                    depth,
                    received,
                    links,
                    forms,
                    endpoints,
                    auth_state,
                    #[cfg(feature = "proto")]
                    ws: Vec::new(),
                    #[cfg(feature = "secretscan")]
                    secret_findings: Default::default(),
                    #[cfg(feature = "discover")]
                    learned: Default::default(),
                }
            }
            _ => unreachable!(),
        }
    }

    fn absorb_fixture() -> (CrawlOptions, Url, Scope, Frontier, CrawlReport) {
        let mut opts = CrawlOptions::from_config(&Config::default());
        opts.max_depth = 0;
        let seed = Url::parse("http://in.test/").unwrap();
        let scope = Scope::new(&seed, &[], &[], &[]);
        let report = CrawlReport::new(seed.as_str());
        (opts, seed, scope, Frontier::new(), report)
    }

    /// Rule 1: up to 32 times the bytes a page sent is kept without limit, and what goes beyond is
    /// taken from one total for the crawl, which is not given back.
    #[test]
    fn what_a_page_keeps_beyond_32_times_its_bytes_comes_from_the_total_of_the_crawl() {
        let (opts, seed, scope, mut frontier, mut report) = absorb_fixture();
        // an off-scope link of 40 bytes costs 2 * 40 = 80 bytes (the list entry and the set that dedups it)
        report.seen.multiplied = Multiplied::with_total(12_000);
        // the page sent 100 bytes: 3,200 bytes free, that is 40 links; the total of 12,000 adds 150
        absorb(page_with_links(100, 500, 40, &seed), &mut frontier, &mut report, &opts, &scope);
        assert_eq!(report.off_scope.len(), 190, "40 free and 150 from the total");
        assert_eq!(report.seen.multiplied.left_out, 310);
        assert_eq!(report.seen.multiplied.left, 0);
        // not given back, and a later page has only its own free share
        // (41 bytes each: different addresses, so none is a repeat; 82 bytes each, 39 are free)
        absorb(page_with_links(100, 40, 41, &seed), &mut frontier, &mut report, &opts, &scope);
        assert_eq!(report.off_scope.len(), 190 + 39, "{}", report.off_scope.len());
    }

    /// An ordinary page, even a dense one, stays within its free share and never touches the total.
    #[test]
    fn an_ordinary_page_never_takes_from_the_total() {
        let (opts, seed, scope, mut frontier, mut report) = absorb_fixture();
        let before = report.seen.multiplied.left;
        // 44 KB of `<a href=/pNNNN>` is about 2,900 links of 28 bytes each
        absorb(page_with_links(44 * 1024, 2_900, 28, &seed), &mut frontier, &mut report, &opts, &scope);
        assert_eq!(report.seen.multiplied.left, before);
        assert_eq!(report.seen.multiplied.left_out, 0);
        assert_eq!(report.off_scope.len(), 2_900);
    }

    /// A page with `n` forms (action `/fN`, a few bytes) at an address of `len` bytes.
    fn page_with_forms(received: usize, n: usize, len: usize) -> WorkerOutput {
        let form = |i: usize| Form {
            method: "GET".into(),
            action: format!("/f{i}").into(),
            inputs: Vec::new(),
            enctype: None,
        };
        WorkerOutput::Fetched {
            url: Url::parse(&format!("http://in.test/{}", "p".repeat(len - 15))).unwrap(),
            status: 200,
            depth: 0,
            received,
            links: Vec::new(),
            forms: (0..n).map(form).collect(),
            endpoints: Vec::new(),
            auth_state: "unauthenticated",
            #[cfg(feature = "proto")]
            ws: Vec::new(),
            #[cfg(feature = "secretscan")]
            secret_findings: Default::default(),
            #[cfg(feature = "discover")]
            learned: Default::default(),
        }
    }

    /// The report stores the address of a page once and shares it between its forms, so a form is
    /// charged with its action only and the address once for the page (robustness7-1).
    #[test]
    fn forms_share_the_address_of_their_page_and_are_charged_by_their_action() {
        let (opts, _seed, scope, mut frontier, mut report) = absorb_fixture();
        // no free share: everything that is kept comes out of the total
        report.seen.multiplied = Multiplied::with_total(1_000_000);
        // 5,000 forms with actions of 3 to 6 bytes under an address of 60,000 bytes
        absorb(page_with_forms(0, 5_000, 60_000), &mut frontier, &mut report, &opts, &scope);
        assert_eq!(report.forms.len(), 5_000);
        assert_eq!(report.seen.multiplied.left_out, 0);
        let actions: usize = report.forms.iter().map(|f| f.form.action.len()).sum();
        assert_eq!(1_000_000 - report.seen.multiplied.left, 60_000 + actions);
        // one allocation for the page: every form points at it
        let first = &report.forms[0].url;
        assert!(report.forms.iter().all(|f| std::sync::Arc::ptr_eq(first, &f.url)));
        assert_eq!(std::sync::Arc::strong_count(first), 5_000);
    }

    /// A page whose address does not fit keeps none of its forms, as before.
    #[test]
    fn forms_of_a_page_whose_address_does_not_fit_are_left_out() {
        let (opts, _seed, scope, mut frontier, mut report) = absorb_fixture();
        report.seen.multiplied = Multiplied::with_total(0);
        // 3,200 free bytes: the address of 5,000 bytes never fits, so no form is stored
        absorb(page_with_forms(100, 50, 5_000), &mut frontier, &mut report, &opts, &scope);
        assert_eq!(report.forms.len(), 0);
        assert_eq!(report.seen.multiplied.left_out, 50);
    }

    fn esm_output(page_url: &str, received: usize, seeds: Vec<String>) -> EsmOutput {
        EsmOutput {
            page_url: page_url.to_string(),
            depth: 0,
            received,
            seed_urls: seeds,
            discovered_forms: Vec::new(),
            reveal_edges: Vec::new(),
            execution_xss: Vec::new(),
            taint_flows: Vec::new(),
            dom_capabilities: Vec::new(),
            #[cfg(feature = "discover")]
            discovered_ops: Vec::new(),
            #[cfg(feature = "persist")]
            engine_snapshot: None,
        }
    }

    /// Run one evo output through the barrier.
    fn apply_one(esm: EsmOutput, report: &mut CrawlReport, frontier: &mut Frontier, scope: &Scope) {
        let mut opts = CrawlOptions::from_config(&Config::default());
        opts.max_depth = 3;
        let mut evo_seen = std::collections::HashSet::new();
        let mut states = std::collections::HashMap::new();
        apply_esm_batch(vec![esm], frontier, report, &opts, scope, &mut evo_seen, &mut states);
    }

    /// An operation that the pass of a page confirmed.
    #[cfg(feature = "discover")]
    fn confirmed(adapter: &str, id: &str, method: &str, endpoint: &str) -> crate::protocol::RecoveredOperation {
        crate::protocol::RecoveredOperation {
            adapter: adapter.into(),
            id: id.into(),
            method: method.into(),
            endpoint: endpoint.into(),
            ..Default::default()
        }
    }

    /// Confirmed GraphQL fields and REST operations are charged like the other results of the pass:
    /// a page with no room left keeps none, and a repeat is listed once.
    #[cfg(feature = "discover")]
    #[test]
    fn confirmed_operations_are_charged_to_the_page() {
        let (_opts, _seed, scope, mut frontier, mut report) = absorb_fixture();
        let found = |received| {
            let mut esm = esm_output("http://in.test/", received, Vec::new());
            esm.discovered_ops = vec![
                confirmed("graphql", "query admin", "query", "http://in.test/graphql"),
                confirmed("openapi", "GET http://in.test/admin", "GET", "http://in.test/admin"),
            ];
            esm
        };
        report.seen.multiplied = Multiplied::with_total(0);
        apply_one(found(0), &mut report, &mut frontier, &scope);
        assert!(report.graphql_operations.is_empty(), "{:?}", report.graphql_operations);
        assert!(report.rest_operations.is_empty(), "{:?}", report.rest_operations);
        assert_eq!(report.seen.multiplied.left_out, 2);

        report.seen.multiplied = Multiplied::with_total(1_000);
        apply_one(found(0), &mut report, &mut frontier, &scope);
        // "http://in.test/graphql" + "admin"
        assert_eq!((report.graphql_operations.len(), report.rest_operations.len()), (1, 1));
        let left = report.seen.multiplied.left;
        assert!(left <= 1_000 - 27, "{left}");
        apply_one(found(0), &mut report, &mut frontier, &scope);
        assert_eq!((report.graphql_operations.len(), report.rest_operations.len()), (1, 1));
        assert_eq!(report.seen.multiplied.left, left, "a repeat is charged again");
    }

    /// The written report does not hold a credential that the address of a confirmed field carries.
    #[cfg(all(feature = "discover", feature = "secretscan"))]
    #[test]
    fn the_written_report_redacts_the_address_of_a_confirmed_field() {
        let (_opts, _seed, scope, mut frontier, mut report) = absorb_fixture();
        let token = "ghp_0123456789abcdefghij0123456789abcdef";
        let mut esm = esm_output("http://in.test/", 10_000, Vec::new());
        esm.discovered_ops =
            vec![confirmed("graphql", "query admin", "query", &format!("http://in.test/graphql?k={token}"))];
        apply_one(esm, &mut report, &mut frontier, &scope);
        // the pages of the crawl reported the credential
        report.secret_findings =
            crate::secretscan::scan_body(token, "http://in.test/", crate::secretscan::SourceKind::InlineScript);
        assert_eq!(report.graphql_operations.len(), 1);
        // the findings carry the credential by design; the list of operations does not
        let written = serde_json::to_value(&report).unwrap();
        let listed = written["graphql_operations"].to_string();
        assert!(listed.contains("admin") && !listed.contains(token), "{listed}");
    }

    /// What `--evo` stores is charged like what a page names: the seeds, their provenance list and
    /// the set that dedups them come out of the free share of the page, then the total of the crawl
    /// (robustness7-3). A page of 100 bytes that surfaces 50 seeds of 20,000 bytes keeps what
    /// 3,200 free bytes and the total of 400,000 allow, not all 50.
    #[test]
    fn evo_seeds_are_charged_against_the_page_and_the_total() {
        let (_opts, seed, scope, mut frontier, mut report) = absorb_fixture();
        report.seen.multiplied = Multiplied::with_total(400_000);
        let seeds: Vec<String> = (0..50).map(|i| format!("http://in.test/{i:0>20000}")).collect();
        apply_one(esm_output("http://in.test/page", 100, seeds), &mut report, &mut frontier, &scope);
        let _ = seed;
        // each seed is stored in the dedup set of the crawl, the provenance list (twice) and the frontier
        let kept = report.evo.discovered_endpoints.len();
        assert!(kept > 0 && kept < 50, "{kept} seeds kept");
        assert!(report.seen.multiplied.left_out > 0);
        assert!(
            report.seen.multiplied.left < 400_000,
            "the total was not touched: {}",
            report.seen.multiplied.left
        );
        let stored: usize = report.evo.discovered_endpoints.iter().map(|e| e.url.len()).sum();
        // everything stored (provenance twice, plus set and queue) fits within free share + total
        assert!(2 * stored <= 3_200 + 400_000, "{stored} bytes of addresses");
    }

    /// An ordinary page's evo finds are kept whole and never touch the total.
    #[test]
    fn ordinary_evo_seeds_are_all_kept() {
        let (_opts, _seed, scope, mut frontier, mut report) = absorb_fixture();
        let before = report.seen.multiplied.left;
        let seeds: Vec<String> = (0..40).map(|i| format!("http://in.test/s{i}")).collect();
        apply_one(esm_output("http://in.test/page", 20_000, seeds), &mut report, &mut frontier, &scope);
        assert_eq!(report.evo.discovered_endpoints.len(), 40);
        assert_eq!(report.seen.multiplied.left, before);
        assert_eq!(report.seen.multiplied.left_out, 0);
    }

    /// The target of a redirect is stored in the frontier: it is charged against what the answer
    /// sent, then the total of the crawl, like a link (robustness7-6). A short `Location` on a page
    /// with a long address names a target as long as that address.
    #[test]
    fn a_redirect_target_is_charged_like_a_link() {
        let (mut opts, _seed, scope, mut frontier, mut report) = absorb_fixture();
        opts.max_depth = 3;
        report.seen.multiplied = Multiplied::with_total(10_000);
        let long = Url::parse(&format!("http://in.test/{}", "r".repeat(30_000))).unwrap();
        let redirect = |to: Url, received| WorkerOutput::InScopeRedirect { to, depth: 0, hops: 1, received };
        // 10 bytes sent: 320 free; neither that nor the total of 10,000 holds 60,000+ bytes
        absorb(redirect(long, 10), &mut frontier, &mut report, &opts, &scope);
        assert!(frontier.is_empty());
        assert_eq!(report.seen.multiplied.left_out, 1);
        // an ordinary target is kept, from the free share of the answer
        let short = Url::parse("http://in.test/next").unwrap();
        absorb(redirect(short, 100), &mut frontier, &mut report, &opts, &scope);
        assert!(!frontier.is_empty());
        assert_eq!(report.seen.multiplied.left, 10_000);
    }

    /// An address the page names again is not stored again, so it is not charged again: the total
    /// of the crawl falls by the first one only (an endpoint, an off-scope link, an in-scope link).
    #[test]
    fn a_repeated_address_costs_nothing() {
        let (mut opts, seed, scope, mut frontier, mut report) = absorb_fixture();
        opts.max_depth = 3;
        let total = report.seen.multiplied.left;
        let ep = DiscoveredEndpoint {
            url: format!("http://in.test/{}", "e".repeat(1_000)),
            method: "GET".into(),
            source: "t".into(),
        };
        let off = normalize(&seed, &format!("http://other.test/{}", "o".repeat(1_000))).unwrap();
        let inn = normalize(&seed, &format!("/{}", "i".repeat(1_000))).unwrap();
        // no free share: every byte that is kept comes out of the total
        let page = |received| WorkerOutput::Fetched {
            url: seed.clone(),
            status: 200,
            depth: 0,
            received,
            links: (0..500).flat_map(|_| [off.clone(), inn.clone()]).collect(),
            forms: Vec::new(),
            endpoints: (0..500).map(|_| ep.clone()).collect(),
            auth_state: "unauthenticated",
            #[cfg(feature = "proto")]
            ws: Vec::new(),
            #[cfg(feature = "secretscan")]
            secret_findings: Default::default(),
            #[cfg(feature = "discover")]
            learned: Default::default(),
        };
        absorb(page(0), &mut frontier, &mut report, &opts, &scope);
        let once = (2 * ep.url.len() + 3 + 1) + 2 * (off.fetch_url.as_str().len())
            + (2 * inn.fetch_url.as_str().len() + inn.key.len());
        assert_eq!(total - report.seen.multiplied.left, once);
        assert_eq!(report.seen.multiplied.left_out, 0);
        // the same page again: all repeats
        absorb(page(0), &mut frontier, &mut report, &opts, &scope);
        assert_eq!(total - report.seen.multiplied.left, once);
        assert_eq!(report.seen.multiplied.left_out, 0);
    }

    /// Repeats are dropped and the order is the order of first sight, as before.
    #[test]
    fn absorb_keeps_first_seen_order_and_drops_repeats() {
        let mut opts = CrawlOptions::from_config(&Config::default());
        opts.max_depth = 0;
        let seed = Url::parse("http://in.test/").unwrap();
        let scope = Scope::new(&seed, &[], &[], &[]);
        let mut frontier = Frontier::new();
        let mut report = CrawlReport::new(seed.as_str());
        let ep = |m: &str, p: &str| DiscoveredEndpoint {
            url: format!("http://in.test{p}"),
            method: m.into(),
            source: "t".into(),
        };
        let off = |p: &str| normalize(&seed, &format!("http://other.test{p}")).unwrap();
        absorb(
            fetched(0, vec![off("/b"), off("/a")], vec![ep("GET", "/b"), ep("POST", "/b")]),
            &mut frontier,
            &mut report,
            &opts,
            &scope,
        );
        absorb(
            fetched(0, vec![off("/a"), off("/c")], vec![ep("GET", "/a"), ep("GET", "/b")]),
            &mut frontier,
            &mut report,
            &opts,
            &scope,
        );
        let eps: Vec<(&str, &str)> = report
            .discovered_endpoints
            .iter()
            .map(|e| (e.method.as_str(), e.url.as_str()))
            .collect();
        assert_eq!(
            eps,
            [
                ("GET", "http://in.test/b"),
                ("POST", "http://in.test/b"),
                ("GET", "http://in.test/a")
            ]
        );
        assert_eq!(
            report.off_scope,
            ["http://other.test/b", "http://other.test/a", "http://other.test/c"]
        );
    }
}
