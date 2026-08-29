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
    /// v19.0 UNDOC-01: per-scan undocumented-candidate cap `C` (0 ⇒ [`crate::evo::DEFAULT_UNDOC_CANDIDATE_CAP`]).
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
#[derive(Debug, Clone, Serialize)]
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
            #[cfg(feature = "proto")]
            ws_endpoints: Vec::new(),
            #[cfg(feature = "discover")]
            rest_operations: Vec::new(),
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
        format!(
            "crawl of {seed} — {reason:?}\n  fetched:              {fetched}\n  \
             skipped (destructive): {destr}\n  skipped (robots):      {robots}\n  \
             off-scope links:       {off}\n  off-scope redirects:   {redir}\n  \
             errors:                {errs}\n  re-login (ok/att):     {rok}/{ratt}{gaveup}",
            seed = self.seed,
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
}

/// The output of one worker fetch attempt.
enum WorkerOutput {
    Fetched {
        url: Url,
        status: u16,
        depth: usize,
        links: Vec<Normalized>,
        forms: Vec<Form>,
        endpoints: Vec<DiscoveredEndpoint>,
        auth_state: &'static str,
        #[cfg(feature = "proto")]
        ws: Vec<WsEndpoint>,
    },
    SkippedRobots {
        url: Url,
    },
    InScopeRedirect {
        to: Url,
        depth: usize,
        hops: usize,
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
    /// v19.0 UNDOC-01: per-scan guessed-candidate cap `C` handed to `seed_undoc_op_genes`.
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
    endpoints: Vec<DiscoveredEndpoint>,
) -> EsmOutput {
    let mut out = EsmOutput {
        page_url: page_url.clone(),
        depth,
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
                        page = %page_url,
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
                        page = %page_url,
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
                    tracing::warn!(page = %page_url, "sidecar reported a mid-run failure; partial evo result");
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

    // v15.0 DISCOVER-10 (P85, red-team M3): seed PRODUCER `Invoke` genes so `Engine::run`'s op-pass
    // can fire. Recovered ops come from each registered adapter's pure `discover` over a minimal
    // per-page surface (this page's URL + its ladder-discovered endpoints). No I/O here — the
    // realization sends happen in the executor's metered path during `engine.run`.
    #[cfg(feature = "discover")]
    {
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
        pool.extend(crate::evo::seed_op_genes(&candidates));
        // v19.0 UNDOC-01 (opt-in, ✎RT-B1): mint QUARANTINED guessed undocumented-op candidates ONLY
        // when the operator opted in via `--undoc-discovery`. OFF ⇒ byte-identical to v15/v18 (no
        // guessed genes). Guessed candidates ride the SAME metered path but are isolated from the
        // confirm/reward chain by the executor's quarantine guard; all confirm-crediting is deferred
        // to P108/P109. Capped at `undoc_probe_budget` (✎RT-m1); the reserve is the single shared Arc.
        if evo.undoc_discovery {
            pool.extend(crate::evo::seed_undoc_op_genes(&candidates, evo.undoc_probe_budget));
        }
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
        for raw in &esm.seed_urls {
            // Content-dedup: fold nonce/token-only-differing URLs to one key so they don't
            // re-enqueue across generations/pages (RT:MINOR-3).
            if !evo_seen.insert(idor::normalize(raw)) {
                continue;
            }
            let normalized = base
                .as_ref()
                .and_then(|b| normalize(b, raw))
                .or_else(|| Url::parse(raw).ok().and_then(|u| normalize(&u, u.as_str())));
            if let Some(n) = normalized {
                // Record as evo provenance BEFORE the scope/depth gates so the surface reflects
                // everything the ESM surfaced, even seeds the crawl declines to fetch.
                if !report
                    .evo
                    .discovered_endpoints
                    .iter()
                    .any(|e| e.url == n.fetch_url.as_str())
                {
                    report.evo.discovered_endpoints.push(DiscoveredEndpoint {
                        url: n.fetch_url.to_string(),
                        method: "GET".to_string(),
                        source: "evo:reveal".to_string(),
                    });
                }
                enqueue_candidate(
                    n,
                    child_depth,
                    0,
                    EVO_SEED_SCORE,
                    frontier,
                    report,
                    opts,
                    scope,
                );
            }
        }
        for form in esm.discovered_forms {
            let pf = PageForm {
                url: esm.page_url.clone(),
                form,
            };
            if !report.evo.discovered_forms.contains(&pf) {
                report.evo.discovered_forms.push(pf);
            }
        }
        for edge in esm.reveal_edges {
            if !report.evo.reveal_edges.contains(&edge) {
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
        #[cfg(feature = "discover")]
        for op_url in crate::evo::fold_ops_into_surface(
            &esm.discovered_ops,
            &mut report.rest_operations,
        ) {
            if !evo_seen.insert(idor::normalize(&op_url)) {
                continue;
            }
            let normalized = base
                .as_ref()
                .and_then(|b| normalize(b, &op_url))
                .or_else(|| Url::parse(&op_url).ok().and_then(|u| normalize(&u, u.as_str())));
            if let Some(n) = normalized {
                enqueue_candidate(
                    n,
                    child_depth,
                    0,
                    EVO_SEED_SCORE,
                    frontier,
                    report,
                    opts,
                    scope,
                );
            }
        }
    }
}

/// Seed-only target-revision probe (REVISION-01/02). Performs ONE authenticated GET of the seed and
/// fingerprints the response: build/version headers, the seed page's OWN links + forms
/// (`schema_fingerprint`, `[RT:BLOCKER-1]`), and its static-asset paths. The per-request hot path
/// (`fetch_one`) is untouched — this is a separate, seed-only observation, not on the detect/evo
/// send-monopoly plane. Fail-soft: any error / non-HTML / oversized body yields a degraded revision
/// from whatever signals were captured (headers, if any) + the operator `deployment_id`.
async fn build_seed_revision(
    client: &reqwest::Client,
    auth: &AuthContext,
    seed: &Url,
    deployment_id: Option<String>,
) -> TargetRevision {
    use std::collections::BTreeMap;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);

    let resp = match auth.send(client.get(seed.clone()), seed).await {
        Ok(r) => r,
        Err(e) => {
            tracing::warn!(error = %e, "seed revision probe failed; using a degraded target revision");
            return TargetRevision::compute(
                &[],
                &[],
                Vec::new(),
                BTreeMap::new(),
                deployment_id,
                now,
            );
        }
    };

    // REVISION-02 seed-only header widening: read the seed response headers ONLY.
    let build_headers = revision::extract_build_headers(resp.headers());

    let content_type = resp
        .headers()
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_ascii_lowercase();
    let is_html = content_type.is_empty()
        || content_type.contains("text/html")
        || content_type.contains("application/xhtml");
    // Degrade (headers-only) for a non-2xx / non-HTML / oversized seed — still a valid revision.
    if !resp.status().is_success()
        || !is_html
        || resp
            .content_length()
            .is_some_and(|l| l > MAX_BODY_BYTES as u64)
    {
        return TargetRevision::compute(&[], &[], Vec::new(), build_headers, deployment_id, now);
    }
    let bytes = match resp.bytes().await {
        Ok(b) if b.len() <= MAX_BODY_BYTES => b,
        _ => {
            return TargetRevision::compute(
                &[],
                &[],
                Vec::new(),
                build_headers,
                deployment_id,
                now,
            );
        }
    };
    let body = String::from_utf8_lossy(&bytes).into_owned();

    // The SEED page's OWN links + forms + static assets (before any crawl edge is followed).
    let links = crate::extract::extract_links(&body, seed);
    let forms = crate::extract::extract_forms(&body, seed);
    let assets = revision::extract_asset_paths(&body, seed);

    TargetRevision::compute(&links, &forms, assets, build_headers, deployment_id, now)
}

/// Crawl from `seed` under `opts`, returning a flushed report. Pure in-memory (default): with the
/// `persist` feature OFF, or ON but without `--persist`/`--resume`, behavior is byte-identical to
/// the pre-P23 crawl.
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
    let seed_url = Url::parse(seed).map_err(|e| EvoError::Url {
        url: seed.to_string(),
        source: e,
    })?;
    if !matches!(seed_url.scheme(), "http" | "https") {
        anyhow::bail!("seed must be an http(s) URL: {seed}");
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
            let login_client = crate::fetch::build_login_client(
                &opts.user_agent,
                opts.request_timeout,
                opts.max_redirects,
                login_provider,
            )?;
            match login::submit(login, &login_client).await {
                Ok(true) => tracing::info!("form login succeeded"),
                Ok(false) => tracing::warn!(
                    "form login POST did not clearly succeed; relying on the re-login guard"
                ),
                Err(e) => tracing::warn!(error = %e, "form login request failed"),
            }
            ReAuth::Form {
                login: login.clone(),
                client: login_client,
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
    let ladder = Arc::new(Ladder::new(opts.ladder));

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
    let target_revision =
        build_seed_revision(&client, &auth, &seed_url, opts.deployment_id.clone()).await;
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
        // changes the hash ⇒ the existing fail-open mismatch path invalidates the checkpoint.
        let ch = crate::persist::config_hash(seed, &opts, &target_revision.revision_id);
        crate::persist::CheckpointDriver::new(&p, ch)
    });
    #[cfg(feature = "persist")]
    if let Some(driver) = checkpoint.as_mut()
        && let Some(restored) = driver.take_resume()
    {
        // Already-crawled surface (visited) + remaining ordered work (queue) + scored flag resume
        // exactly; evo_seen + the evo engine snapshot resume too (PERSIST-02/03).
        frontier = Frontier::restore(
            restored.queue,
            restored.next_seq,
            restored.scored,
            restored.visited,
        );
        for k in restored.evo_seen {
            evo_seen.insert(k);
        }
        for cs in restored.control_states {
            control_states.insert(cs.state_id, cs);
        }
        if let Some(snap) = restored.evo {
            driver.record_evo(snap);
        }
        tracing::info!(
            queued = frontier.pending_len(),
            visited = frontier.visited_count(),
            "checkpoint restored"
        );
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
    let deadline = opts.crawl_timeout.map(|d| Instant::now() + d);
    let mut spawned = 0usize;

    let ctx = WorkerCtx {
        client,
        scope: scope.clone(),
        robots,
        rate,
        auth,
        relogin: Arc::clone(&relogin),
        ladder,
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
            join_set.spawn(async move {
                let _permit = permit;
                fetch_one(ctx, item).await
            });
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
                    res = join_set.join_next() => res,
                }
            }
            None => join_set.join_next().await,
        };

        match next {
            Some(Ok(out)) => {
                // Evo: a fetched page with forms spawns a per-page ESM task (SECOND JoinSet). Peek
                // the forms + url + depth off the output BEFORE `absorb` consumes it.
                if let Some(evo) = &evo_ctx
                    && let WorkerOutput::Fetched {
                        url,
                        depth,
                        forms,
                        endpoints,
                        ..
                    } = &out
                    && !forms.is_empty()
                {
                    let forms = forms.clone();
                    let page_url = url.to_string();
                    let depth = *depth;
                    let endpoints = endpoints.clone();
                    let evo = evo.clone();
                    esm_set
                        .spawn(async move { run_esm(evo, forms, page_url, depth, endpoints).await });
                }
                absorb(out, &mut frontier, &mut report, &opts, &scope);
                // PERSIST: count this fetched page toward the ~50-URL checkpoint interval.
                #[cfg(feature = "persist")]
                if let Some(driver) = checkpoint.as_mut() {
                    driver.on_page(&frontier, &evo_seen, &control_states);
                }
            }
            Some(Err(e)) => report.errors.push(("<join>".to_string(), e.to_string())),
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

    // PERSIST: force a final durable checkpoint on graceful stop / completion (design fork).
    #[cfg(feature = "persist")]
    if let Some(driver) = checkpoint.as_mut() {
        driver.checkpoint_now(&frontier, &evo_seen, &control_states);
    }

    // AUTH-06 report: bounded re-login stats (attempts/successes + whether it gave up).
    let (attempts, succeeded, gave_up) = relogin.stats().await;
    report.relogin_attempts = attempts;
    report.relogin_succeeded = succeeded;
    report.auth_gave_up = gave_up;

    Ok(report)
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
            links,
            forms,
            endpoints,
            auth_state,
            #[cfg(feature = "proto")]
            ws,
        } => {
            report.fetched.push(FetchedPage {
                url: url.to_string(),
                status,
                depth,
                discovered: links.len(),
                auth_state: auth_state.to_string(),
            });
            let page_url = url.to_string();
            for form in forms {
                report.forms.push(PageForm {
                    url: page_url.clone(),
                    form,
                });
            }
            // Record ladder-synthesized endpoints (deduped) so JS-only surface reaches the report
            // even when an endpoint is never fetched (POST-only / unreachable).
            for ep in endpoints {
                if !report
                    .discovered_endpoints
                    .iter()
                    .any(|x| x.method == ep.method && x.url == ep.url)
                {
                    report.discovered_endpoints.push(ep);
                }
            }
            // Fold recovered WS endpoints into the report (deduped by URL) — the typed WS channel
            // kept distinct from http(s) `discovered_endpoints` (P37, WS-01).
            #[cfg(feature = "proto")]
            for we in ws {
                if !report.ws_endpoints.iter().any(|x| x.url == we.url) {
                    report.ws_endpoints.push(we);
                }
            }
            let child_depth = depth + 1;
            for link in links {
                enqueue_candidate(link, child_depth, 0, 0.0, frontier, report, opts, scope);
            }
        }
        WorkerOutput::SkippedRobots { url } => {
            push_unique(&mut report.skipped_robots, url.to_string());
        }
        WorkerOutput::InScopeRedirect { to, depth, hops } => {
            if let Some(n) = normalize(&to, to.as_str()) {
                enqueue_candidate(n, depth, hops, 0.0, frontier, report, opts, scope);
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
    }
}

/// Apply scope / destructive / depth / hop filters to a candidate URL and enqueue it if it passes.
/// `score` biases scored-mode pop (evo seeds pass a positive score; BFS/redirect links pass `0.0`,
/// preserving byte-identical FIFO behavior when evo is off).
#[allow(clippy::too_many_arguments)]
fn enqueue_candidate(
    n: Normalized,
    depth: usize,
    hops: usize,
    score: f64,
    frontier: &mut Frontier,
    report: &mut CrawlReport,
    opts: &CrawlOptions,
    scope: &Scope,
) {
    if opts.destructive_filter && is_destructive(&n.fetch_url, &opts.destructive_blocklist) {
        push_unique(&mut report.skipped_destructive, n.fetch_url.to_string());
        return;
    }
    if !scope.in_scope(&n.fetch_url) {
        push_unique(&mut report.off_scope, n.fetch_url.to_string());
        return;
    }
    if depth > opts.max_depth {
        return; // too deep
    }
    if hops > opts.max_redirects {
        report.errors.push((
            n.fetch_url.to_string(),
            format!("redirect chain exceeded {} hops", opts.max_redirects),
        ));
        return;
    }
    if score != 0.0 {
        // Evo-discovered scored seed (hops always 0 for a freshly surfaced URL).
        frontier.push_scored(n, depth, score);
    } else {
        frontier.enqueue_redirect(n, depth, hops);
    }
}

fn push_unique(v: &mut Vec<String>, s: String) {
    if !v.contains(&s) {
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
async fn fetch_one(ctx: WorkerCtx, item: QueueItem) -> WorkerOutput {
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
            Err(e) => {
                return WorkerOutput::Error {
                    url,
                    error: e.to_string(),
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
                    links: Vec::new(),
                    forms: Vec::new(),
                    endpoints: Vec::new(),
                    #[cfg(feature = "proto")]
                    ws: Vec::new(),
                    auth_state,
                };
            };
            let target = match url.join(&loc) {
                Ok(t) => t,
                Err(_) => {
                    return WorkerOutput::Error {
                        url,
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
            };
        }

        // Terminal (non-redirect) response.
        let content_type = resp
            .headers()
            .get(CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_ascii_lowercase();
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
        // (images, JSON data, …) carry no navigable surface and are recorded as terminal fetches.
        if status.is_success() && (is_html || is_js) {
            // SEC-EXHAUSTION: reject oversized bodies before they allocate.
            if resp
                .content_length()
                .is_some_and(|l| l > MAX_BODY_BYTES as u64)
            {
                return WorkerOutput::Fetched {
                    url,
                    status: status.as_u16(),
                    depth: item.depth,
                    links: vec![],
                    forms: vec![],
                    endpoints: vec![],
                    #[cfg(feature = "proto")]
                    ws: Vec::new(),
                    auth_state,
                };
            }
            let bytes = match resp.bytes().await {
                Ok(b) => b,
                Err(e) => {
                    return WorkerOutput::Error {
                        url,
                        error: e.to_string(),
                    };
                }
            };
            if bytes.len() > MAX_BODY_BYTES {
                return WorkerOutput::Fetched {
                    url,
                    status: status.as_u16(),
                    depth: item.depth,
                    links: vec![],
                    forms: vec![],
                    endpoints: vec![],
                    #[cfg(feature = "proto")]
                    ws: Vec::new(),
                    auth_state,
                };
            }
            let body = String::from_utf8_lossy(&bytes).into_owned();

            // AUTH-06: a login/logout marker in a returned HTML page also signals auth loss.
            if is_html
                && reauth_relevant
                && ctx.relogin.detects(None, url.as_str(), Some(&body))
                && let RetryDecision::Retry(g) =
                    handle_reauth(&ctx, seen_gen, &mut local_retries).await
            {
                seen_gen = g;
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
            #[cfg(feature = "proto")]
            let (links, forms, endpoints, ws) = tokio::task::spawn_blocking(move || {
                let out = ladder.run(&rctx);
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
                let out = ladder.run(&rctx);
                (
                    out.discovered.links,
                    out.discovered.forms,
                    out.discovered.endpoints,
                )
            })
            .await
            .unwrap_or_default();
            return WorkerOutput::Fetched {
                url,
                status: status.as_u16(),
                depth: item.depth,
                links,
                forms,
                endpoints,
                #[cfg(feature = "proto")]
                ws,
                auth_state,
            };
        }

        return WorkerOutput::Fetched {
            url,
            status: status.as_u16(),
            depth: item.depth,
            links: Vec::new(),
            forms: Vec::new(),
            endpoints: Vec::new(),
            #[cfg(feature = "proto")]
            ws: Vec::new(),
            auth_state,
        };
    }
}
