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
use crate::extract::extract_page;
use crate::fetch::build_crawl_client;
use crate::frontier::{Frontier, QueueItem};
use crate::normalize::{Normalized, normalize};
use crate::ratelimit::HostRateLimiter;
use crate::robots::RobotsCache;
use crate::scope::{Scope, authority};
use crate::surface::{Form, PageForm};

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
            auth: Auth::resolve(
                cfg.auth_basic.as_deref(),
                cfg.auth_digest.as_deref(),
                cfg.auth_bearer.as_deref(),
                cfg.api_key.as_deref(),
                cfg.cookies_txt.is_some()
                    || cfg.cookies_json.is_some()
                    || cfg.headers_file.is_some(),
            ),
            cookies_txt: cfg.cookies_txt.clone(),
            cookies_json: cfg.cookies_json.clone(),
            headers_file: cfg.headers_file.clone(),
        }
    }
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
}

impl CrawlReport {
    fn new(seed: &str) -> Self {
        Self {
            seed: seed.to_string(),
            fetched: Vec::new(),
            forms: Vec::new(),
            skipped_destructive: Vec::new(),
            skipped_robots: Vec::new(),
            off_scope: Vec::new(),
            off_scope_redirects: Vec::new(),
            errors: Vec::new(),
            stopped_reason: StopReason::Running,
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
             off-scope links:       {off}\n  off-scope redirects:   {redir}\n  errors:                {errs}",
            seed = self.seed,
            reason = self.stopped_reason,
            fetched = self.fetched.len(),
            destr = self.skipped_destructive.len(),
            robots = self.skipped_robots.len(),
            off = self.off_scope.len(),
            redir = self.off_scope_redirects.len(),
            errs = self.errors.len(),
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
}

/// The output of one worker fetch attempt.
enum WorkerOutput {
    Fetched {
        url: Url,
        status: u16,
        depth: usize,
        links: Vec<Normalized>,
        forms: Vec<Form>,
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

    // Build the auth context (AUTH-02/03/04) + credential-leak guard (SEC-02).
    let auth_scope = AuthScope::new(&seed_url);
    let jar = build_jar(
        opts.cookies_txt.as_deref().map(std::path::Path::new),
        opts.cookies_json.as_deref().map(std::path::Path::new),
    )?;
    let extra_headers = match opts.headers_file.as_deref() {
        Some(path) => parse_headers_file(std::path::Path::new(path))?,
        None => HeaderMap::new(),
    };
    let auth = Arc::new(AuthContext::new(
        opts.auth.clone(),
        auth_scope.clone(),
        extra_headers,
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
            Some(Err(e)) => report
                .errors
                .push(("<join>".to_string(), e.to_string())),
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

/// Fetch one item: robots gate → rate limit → GET (manual scope-checked redirect) → link extract.
async fn fetch_one(ctx: WorkerCtx, item: QueueItem) -> WorkerOutput {
    let url = item.url;

    if !ctx.robots.allowed(&url).await {
        return WorkerOutput::SkippedRobots { url };
    }

    if let Some(host_authority) = authority(&url) {
        ctx.rate.wait(&host_authority).await;
    }

    // The auth-state label for this page (mechanism when the URL is an authenticated origin, else
    // `unauthenticated`). Computed before `url` is consumed by the output.
    let auth_state = ctx.auth.state_for(&url);

    // SEC-02: credentials are attached by the auth context ONLY when `url` is an authenticated
    // origin; an off-origin request (incl. an in-scope redirect target on a different origin)
    // carries no Authorization/API-key header. Cookies are domain-scoped by the jar itself.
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
        let Some(loc) = loc else {
            // Redirect without a Location — nothing to follow; record as a fetched terminal.
            return WorkerOutput::Fetched {
                url,
                status: status.as_u16(),
                depth: item.depth,
                links: Vec::new(),
                forms: Vec::new(),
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

    if status.is_success() && is_html {
        let body = match resp.text().await {
            Ok(b) => b,
            Err(e) => {
                return WorkerOutput::Error {
                    url,
                    error: e.to_string(),
                };
            }
        };
        let base = url.clone();
        // HTML parsing is CPU-bound sync → off the async executor.
        let (links, forms) = tokio::task::spawn_blocking(move || {
            let pe = extract_page(&body, &base);
            (pe.links, pe.forms)
        })
        .await
        .unwrap_or_default();
        WorkerOutput::Fetched {
            url,
            status: status.as_u16(),
            depth: item.depth,
            links,
            forms,
            auth_state,
        }
    } else {
        WorkerOutput::Fetched {
            url,
            status: status.as_u16(),
            depth: item.depth,
            links: Vec::new(),
            forms: Vec::new(),
            auth_state,
        }
    }
}
