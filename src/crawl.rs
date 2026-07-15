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
use crate::robots::RobotsCache;
use crate::scope::{Scope, authority};
use crate::session::{Outcome, ReAuth, ReloginGuard};
use crate::surface::{DiscoveredEndpoint, Form, PageForm};

/// Maximum response body bytes the crawler will read before discarding the body (SEC-EXHAUSTION).
/// A hostile server cannot force unbounded allocation by returning an arbitrarily large body.
const MAX_BODY_BYTES: usize = 10 * 1024 * 1024; // 10 MiB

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

/// Crawl from `seed` under `opts`, returning a flushed report.
pub async fn crawl(seed: &str, opts: CrawlOptions) -> Result<CrawlReport> {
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

        // Reached the page budget with nothing in flight → stop by limit.
        if spawned >= opts.max_pages && join_set.is_empty() {
            report.stopped_reason = StopReason::MaxPages;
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
                        break;
                    }
                    res = join_set.join_next() => res,
                }
            }
            None => join_set.join_next().await,
        };

        match next {
            Some(Ok(out)) => absorb(out, &mut frontier, &mut report, &opts, &scope),
            Some(Err(e)) => report.errors.push(("<join>".to_string(), e.to_string())),
            None => {
                // No workers in flight. If the frontier is also empty we are done; otherwise the
                // spawn loop above will pick the remaining items up on the next iteration.
                if frontier.is_empty() {
                    if report.stopped_reason == StopReason::Running {
                        report.stopped_reason = StopReason::Completed;
                    }
                    break;
                }
            }
        }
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
            let child_depth = depth + 1;
            for link in links {
                enqueue_candidate(link, child_depth, 0, frontier, report, opts, scope);
            }
        }
        WorkerOutput::SkippedRobots { url } => {
            push_unique(&mut report.skipped_robots, url.to_string());
        }
        WorkerOutput::InScopeRedirect { to, depth, hops } => {
            if let Some(n) = normalize(&to, to.as_str()) {
                enqueue_candidate(n, depth, hops, frontier, report, opts, scope);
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
fn enqueue_candidate(
    n: Normalized,
    depth: usize,
    hops: usize,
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
    frontier.enqueue_redirect(n, depth, hops);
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
            if resp.content_length().is_some_and(|l| l > MAX_BODY_BYTES as u64) {
                return WorkerOutput::Fetched {
                    url,
                    status: status.as_u16(),
                    depth: item.depth,
                    links: vec![],
                    forms: vec![],
                    endpoints: vec![],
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
            auth_state,
        };
    }
}
