//! Shared injection harness (ENGINE-02, SEC-03, SEC-04, MAJOR-2).
//!
//! **Send monopoly**: this is the ONLY file under `src/detect/` that may import `reqwest` or call
//! `.send()`/`.execute()` directly (ENGINE-02 / REVIEW-03). All other detect modules go through
//! [`Harness::inject`].

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use url::Url;

use crate::auth::{Auth, AuthContext, AuthScope, OriginScopedJar, build_jar};
use crate::destructive::{has_blocked_word, is_destructive};
use crate::fetch::rustls_config;
use crate::ratelimit::HostRateLimiter;
use crate::scope::{Scope, authority};

use super::candidate::{Candidate, Locus};
use super::findings::ReproducibleRequest;
use super::relation::RelationAttrs;

// ── Identity ─────────────────────────────────────────────────────────────────

/// An isolated scan identity: its own reqwest client, cookie jar, and auth context (MAJOR-2).
///
/// Each identity is provably isolated: it has its own `OriginScopedJar` so cookies from one
/// identity never contaminate another, and its `AuthContext` only attaches credentials to URLs
/// that match the configured `AuthScope`.
pub struct Identity {
    /// Human-readable label (`"anonymous"`, `"owner"`, `"other"`, …).
    pub label: String,
    /// Own reqwest client — no redirects (SEC-01), with origin-scoped cookie jar.
    pub client: reqwest::Client,
    /// Auth context for this identity (SEC-02: credentials gated on `AuthScope`).
    pub auth_ctx: AuthContext,
    /// Data-only relation attributes (PRINCIPAL-01, Phase 27). `None` == attribute-free ==
    /// byte-identical v4 (MH-01 / RT:MINOR-4). Never influences the send path or gate chain;
    /// consumed only by post-response relation classification.
    pub relation: Option<RelationAttrs>,
}

impl Identity {
    /// Build an **anonymous** identity: no credentials, empty cookie jar, dummy scope that never
    /// allows any origin (proves no cookies or auth headers can be sent accidentally).
    pub fn anonymous() -> anyhow::Result<Self> {
        let tls = rustls_config()?;
        let jar = build_jar(None, None)?;
        // AuthScope::none() → origin is None → allows() always returns false → jar never serves
        // cookies and no Authorization header is ever attached (even if jar were seeded).
        let scope = AuthScope::none();
        let scoped_jar = Arc::new(OriginScopedJar::new(jar, scope.clone()));
        let client = reqwest::Client::builder()
            .use_preconfigured_tls(tls)
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(30))
            .cookie_provider(scoped_jar)
            .build()?;
        let auth_ctx = AuthContext::new(Auth::None, scope, Default::default(), None);
        Ok(Self {
            label: "anonymous".to_string(),
            client,
            auth_ctx,
            relation: None,
        })
    }

    /// Build an **authenticated** identity from an explicit `Auth` + `AuthScope`.
    pub fn authenticated(
        label: impl Into<String>,
        auth: Auth,
        scope: AuthScope,
        extra_headers: reqwest::header::HeaderMap,
        oauth_token: Option<Arc<parking_lot::RwLock<String>>>,
    ) -> anyhow::Result<Self> {
        let tls = rustls_config()?;
        let jar = build_jar(None, None)?;
        let scoped_jar = Arc::new(OriginScopedJar::new(jar, scope.clone()));
        let client = reqwest::Client::builder()
            .use_preconfigured_tls(tls)
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(30))
            .cookie_provider(scoped_jar)
            .build()?;
        let auth_ctx = AuthContext::new(auth, scope, extra_headers, oauth_token);
        Ok(Self {
            label: label.into(),
            client,
            auth_ctx,
            relation: None,
        })
    }

    /// Build an authenticated identity with a PRE-SEEDED cookie jar (for imported sessions).
    ///
    /// Same isolation as [`Identity::authenticated`] (own client + own `OriginScopedJar`), but the
    /// jar is seeded from imported cookie files so a logged-in session — including one established
    /// out of band by form-login / OAuth2 and exported to a cookie file — can drive an identity.
    pub fn authenticated_with_jar(
        label: impl Into<String>,
        auth: Auth,
        scope: AuthScope,
        extra_headers: reqwest::header::HeaderMap,
        jar: Arc<reqwest_cookie_store::CookieStoreMutex>,
    ) -> anyhow::Result<Self> {
        let tls = rustls_config()?;
        let scoped_jar = Arc::new(OriginScopedJar::new(jar, scope.clone()));
        let client = reqwest::Client::builder()
            .use_preconfigured_tls(tls)
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(30))
            .cookie_provider(scoped_jar)
            .build()?;
        let auth_ctx = AuthContext::new(auth, scope, extra_headers, None);
        Ok(Self {
            label: label.into(),
            client,
            auth_ctx,
            relation: None,
        })
    }

    /// Build an evo identity that **shares the live crawl session** (P18, EVO-11 / SEC-02).
    ///
    /// The evolutionary search module submits forms behind the same login the BFS workers use, so
    /// its identity must carry the crawl's credentials: the crawl's shared cookie jar (a form-login
    /// / OAuth2 `Set-Cookie` captured DURING the crawl authenticates evo egress too), the crawl's
    /// `Auth` mechanism + extra headers, and its OAuth token cell — all gated on the same
    /// origin-scoped `AuthScope` (SEC-02: credentials never leave the seed origin). Isolation is
    /// preserved exactly as [`Identity::authenticated_with_jar`] (own client + own `OriginScopedJar`
    /// wrapping the shared store); only the *session state* is shared, by design.
    pub fn from_crawl_session(
        label: impl Into<String>,
        auth: Auth,
        scope: AuthScope,
        extra_headers: reqwest::header::HeaderMap,
        jar: Arc<reqwest_cookie_store::CookieStoreMutex>,
        oauth_token: Option<Arc<parking_lot::RwLock<String>>>,
    ) -> anyhow::Result<Self> {
        let tls = rustls_config()?;
        let scoped_jar = Arc::new(OriginScopedJar::new(jar, scope.clone()));
        let client = reqwest::Client::builder()
            .use_preconfigured_tls(tls)
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(30))
            .cookie_provider(scoped_jar)
            .build()?;
        let auth_ctx = AuthContext::new(auth, scope, extra_headers, oauth_token);
        Ok(Self {
            label: label.into(),
            client,
            auth_ctx,
            relation: None,
        })
    }

    /// v16.0 H2-02: an anonymous identity carrying a caller-supplied **version-pinned** client (the
    /// h2 / h1-pinned PAIR from [`crate::fetch::build_h2_client`] / [`build_h1_pinned_client`]). Same
    /// isolation as [`Identity::anonymous`] (`AuthScope::none()` ⇒ the jar never serves cookies and
    /// no `Authorization` is ever attached) — ONLY the client's HTTP-version pinning differs, so the
    /// PAIR routes through the IDENTICAL gate chain + the ONE gated door ([`Harness::inject_as_gated`])
    /// as every other identity (an extension, not a 2nd egress).
    #[cfg(feature = "h2probe")]
    pub fn anonymous_with_client(client: reqwest::Client) -> anyhow::Result<Self> {
        let scope = AuthScope::none();
        let auth_ctx = AuthContext::new(Auth::None, scope, Default::default(), None);
        Ok(Self {
            label: "h2probe".to_string(),
            client,
            auth_ctx,
            relation: None,
        })
    }

    /// Attach data-only relation attributes (PRINCIPAL-01, Phase 27). Builder form: consumes and
    /// returns `self`. Touches **only** the `relation` field — the client, cookie jar, and auth
    /// context are untouched, so an identity with attrs makes byte-identical requests through the
    /// same gate chain as the equivalent attribute-free identity (MH-01 / RT:MINOR-4).
    pub fn with_relation(mut self, relation: RelationAttrs) -> Self {
        self.relation = Some(relation);
        self
    }

    /// This identity's relation attributes, if declared (`None` == attribute-free == byte-identical
    /// v4). Used by post-response relation classification only.
    pub fn relation(&self) -> Option<&RelationAttrs> {
        self.relation.as_ref()
    }
}

/// v9.0 auth/session families ([RT:jwt-token], AUTHVULN-01): cfg-gated passthrough to the identity's
/// baseline bearer/OAuth token for the v9 JWT oracle (P57). Gated `authvuln`.
#[cfg(feature = "authvuln")]
impl Identity {
    /// The raw baseline bearer token this identity would present in-origin, for the JWT oracle to forge
    /// from. Delegates to [`crate::auth::AuthContext::baseline_bearer_token`]. **SEC-02:** in-process
    /// only — never into any finding/NDJSON/SARIF/log.
    pub fn baseline_bearer_token(&self) -> Option<String> {
        self.auth_ctx.baseline_bearer_token()
    }
}

// ── Harness gates ─────────────────────────────────────────────────────────────

/// Reasons the harness may reject an injection before sending any request.
#[derive(Debug)]
pub enum HarnessError {
    /// URL is outside the configured crawl scope (SEC-01 / SEC-03).
    OutOfScope(String),
    /// Non-idempotent method blocked without `allow_destructive` (SEC-04).
    MethodDenied { method: String },
    /// URL matched a destructive-action blocklist token (SEC-04).
    DestructiveUrl(String),
    /// The injection budget (`budget_max`) was reached; scan should stop.
    BudgetExhausted,
    /// The underlying reqwest call failed.
    Request(anyhow::Error),
}

impl HarnessError {
    /// A gate said no before any request left: out of scope, method denied, destructive URL, or
    /// the budget is spent. The single place that names these four; a `Request` error is not one.
    pub fn is_refusal(&self) -> bool {
        !matches!(self, HarnessError::Request(_))
    }

    /// No connection to the target came up, so nothing of the request left. A total time limit that
    /// ends while connecting is not recognized as this (see `is_timeout`): that request "may have left".
    pub fn never_connected(&self) -> bool {
        matches!(self, HarnessError::Request(e)
            if e.chain().any(|c| c.downcast_ref::<reqwest::Error>().is_some_and(reqwest::Error::is_connect)))
    }

    /// The request MAY have left and was then ended by the client's time limit (a `reqwest` timeout
    /// in the error chain that is not a connect timeout). The identity clients have only a total
    /// limit, no connect limit: a connection that never came up also ends as this timeout, so
    /// `true` means "may have been sent", never "was received".
    #[cfg(feature = "oast")]
    pub fn is_timeout(&self) -> bool {
        matches!(self, HarnessError::Request(e)
            if e.chain().any(|c| c.downcast_ref::<reqwest::Error>()
                .is_some_and(|e| e.is_timeout() && !e.is_connect())))
    }
}

impl std::fmt::Display for HarnessError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            HarnessError::OutOfScope(u) => write!(f, "out of scope: {u}"),
            HarnessError::MethodDenied { method } => write!(f, "method denied: {method}"),
            HarnessError::DestructiveUrl(u) => write!(f, "destructive URL: {u}"),
            HarnessError::BudgetExhausted => write!(f, "injection budget exhausted"),
            HarnessError::Request(e) => write!(f, "request error: {e}"),
        }
    }
}

/// How the body of an answer ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BodyEnd {
    /// The whole body was read.
    Complete,
    /// The body is larger than the cap (or its announced length is): not read.
    TooLarge,
    /// The transfer broke off before the end.
    Broken,
    /// The client's time limit ended the transfer after the header.
    TimedOut,
}

/// The result of one injection attempt.
#[derive(Debug)]
pub struct HarnessResult {
    /// HTTP status code.
    pub status: u16,
    /// Response body as UTF-8 text. Only a body that ended `Complete` is the whole answer: for
    /// `TooLarge`, `Broken` and `TimedOut` it is empty (the read is not partial), and status and
    /// headers are still those of the answer. A caller that reads a missing text as "not there"
    /// ("the page does not contain it", "the two answers are equal") must check `end` first.
    pub body: String,
    /// How `body` ended. `Complete` also for a door that reads no body (none today: every door
    /// that returns a `HarnessResult` reads its body through the capped reader).
    pub end: BodyEnd,
    /// Fully-redacted reproducible request snapshot (for findings output).
    pub request: ReproducibleRequest,
    /// Retained response headers (lowercased name → value): `location`, `set-cookie`,
    /// `content-type`, `content-length`. Empty when absent. (RT:BLOCKER-1)
    pub headers: Vec<(String, String)>,
    /// Final request URL after any followed redirects; with `redirect(none)` this is the request
    /// URL, and a 3xx keeps its `location` in [`HarnessResult::headers`]. (RT:BLOCKER-1)
    pub final_url: String,
    /// v16.0 H2-02: the ACTUALLY-negotiated HTTP version (`response.version()`, owned `String` for
    /// wire-stability — e.g. `"HTTP/2.0"` / `"HTTP/1.1"`). The ground-truth readback the h2 oracles
    /// key on; NEVER the *requested* version. Gated `#[cfg(feature = "h2probe")]` so the default
    /// `HarnessResult` is byte-identical.
    #[cfg(feature = "h2probe")]
    pub version: String,
}

#[cfg(feature = "race")]
/// Per-response record from [`Harness::race_burst`] (RACE-01): when the branch started, which
/// identity carried it, and the gated send outcome. `started` is a `std::time::Instant` = runtime
/// EVIDENCE only (arrival ordering) — the pure verdict ([`crate::detect::race::RaceContract`]) never
/// asserts on it (red-team MI-3), so no default-gate test depends on wall-clock timing.
#[derive(Debug)]
pub struct RaceResponse {
    /// When this burst branch began its gated send (runtime evidence only — never asserted).
    pub started: std::time::Instant,
    /// The label of the identity that carried this branch (round-robin over the supplied slice).
    pub identity_label: String,
    /// The gated-send outcome — `Ok(HarnessResult)` or the gate/transport `Err` (never swallowed).
    pub result: Result<HarnessResult, HarnessError>,
}

/// Per-response record from a COMPLETED [`Harness::rapid_reset_burst`] measurement burst
/// (H2DESYNC-03), reduced to the reqwest-observable oracle proxies. `errored` captures a transport
/// failure / connection reset; `latency_ms` is wall-clock RUNTIME evidence fed to the PURE
/// [`crate::detect::h2desync::contract`] only as a relative magnitude (never absolute-asserted —
/// red-team MI-3 / MINOR-2: GOAWAY is unreadable through reqwest, so the burst keys on error-rate /
/// latency-climb alone). Cancel bursts return no samples (the storm IS the perturbation).
#[cfg(feature = "h2probe")]
#[derive(Debug, Clone, Copy)]
pub struct RapidResetSample {
    /// The completed send errored (transport failure / connection reset) — the rapid-reset proxy.
    pub errored: bool,
    /// Round-trip latency in milliseconds (a relative magnitude, never absolute-asserted).
    pub latency_ms: u64,
}

/// The resolved outcome of a [`Harness::replay_flow`] attempt (MULTISTEP-02). Records the
/// `gate_result` for EACH step — GET-login-page then POST-creds — so the caller knows exactly which
/// gate fired and whether session state was established. Both steps route through the EXISTING
/// `inject_as_gated` gate chain (scope → method → destructive → budget → rate → send); a gate
/// denial is recorded as `Err(HarnessError)`, never silently swallowed.
#[cfg(feature = "multistep")]
#[derive(Debug)]
pub struct ReplayFlowResult {
    /// Step 1 — GET-login-page via a read-locus `Candidate` through `inject_as_gated`. `Ok` if the
    /// page was fetched; `Err` records which gate denied it (scope/destructive-URL/budget/rate).
    pub get_login_page: Result<HarnessResult, HarnessError>,
    /// Step 2 — POST-creds via a `FormField` `Candidate` through `inject_as_gated`. `None` when the
    /// GET step was gate-denied or the form could not be parsed (step 2 never attempted).
    pub post_credentials: Option<Result<HarnessResult, HarnessError>>,
    /// Whether the login appeared to succeed (the POST landed off the login page at a 2xx). `false`
    /// when the POST was not attempted or bounced back to the login page.
    pub authenticated: bool,
}

/// One in-memory file part for a [`Harness::submit_form_multipart`] send (UPLOAD-01).
///
/// Synthesized upstream by the evo `UploadGen` (benign, size-bounded, non-traversing; UPLOAD-04).
/// The harness turns each into a `reqwest::multipart::Part::bytes` with the given filename + MIME.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MultipartFile {
    /// The form field name the file attaches to.
    pub field: String,
    /// The synthesized filename (the `esm_upload{n}` reveal canary; never target-derived).
    pub filename: String,
    /// The in-memory file bytes (fixed benign content; size-bounded at synthesis).
    pub content: Vec<u8>,
    /// The part MIME type derived from the filename (deterministic).
    pub mime: String,
}

/// Shared, immutable scan configuration threaded through all injections.
pub struct ScanConfig {
    /// Allowed URL scope — injections outside this scope are rejected.
    pub scope: Scope,
    /// If false, POST/PUT/PATCH/DELETE candidates are denied by the method gate.
    pub allow_destructive: bool,
    /// Destructive-URL blocklist tokens (matched case-insensitively on path+query).
    pub destructive_blocklist: Vec<String>,
    /// Per-host GCRA rate limiter.
    pub rate_limiter: HostRateLimiter,
    /// Remaining injection budget (decremented on each injection). Zero means budgeted is exhausted.
    pub budget: Arc<AtomicUsize>,
    /// Budget ceiling; 0 means unlimited (no decrement applied).
    pub budget_max: usize,
}

/// A **reserved request-budget partition** for a bounded auxiliary pass (BOLA sibling enumeration).
///
/// Mirrors [`ScanConfig`]'s `(budget, budget_max)` pair exactly (as `EvoEgressConfig::budget_max`
/// mirrors it for evo egress). The BOLA enumeration pass draws from its OWN counter, so its reads
/// can never deduct from the shared detect budget XSS / same-object IDOR consume — the non-starving
/// guarantee is a *mechanism*, not a naming convention (RT:MAJOR-1). `max == 0` means unlimited.
#[derive(Debug, Clone)]
pub struct EnumBudget {
    budget: Arc<AtomicUsize>,
    budget_max: usize,
}

impl EnumBudget {
    /// Build a reserved partition with ceiling `max` (`0` ⇒ unlimited, never decremented).
    pub fn new(max: usize) -> Self {
        let initial = if max == 0 { usize::MAX } else { max };
        Self {
            budget: Arc::new(AtomicUsize::new(initial)),
            budget_max: max,
        }
    }

    /// Remaining reserved requests (for tests / observability).
    pub fn remaining(&self) -> usize {
        self.budget.load(Ordering::Acquire)
    }

    /// Spend one unit of this reserved partition (v7.0, INJ-01). Un-gated since v13.0 (P76): the
    /// discovery active-probe budget also draws from a reserved `EnumBudget` partition under
    /// `discover` (DISCOVER-03 / RT-13), and `discover` does NOT imply `inject`. The per-family
    /// injection budget model (INJ-01) AND the discovery active-probe budget both draw per-probe
    /// units from OWN partitions via this, so one consumer can never deduct another's or the shared
    /// detect budget's counter. `BudgetExhausted` on an empty partition (neutral: caller treats it
    /// as "stop", never an error).
    pub fn try_spend_one(&self) -> Result<(), HarnessError> {
        try_spend(&self.budget, self.budget_max)
    }

    /// Whether this partition is exhausted (v13.0, P76). A non-consuming check used by the
    /// discovery active-probe loop to detect overdraw BEFORE issuing the next trial — the actual
    /// spend happens inside the metered send door (`replay_as_metered` / `inject_json_read_metered`,
    /// gate 4), NOT here. `max == 0` (unlimited) is never exhausted.
    pub fn is_exhausted(&self) -> bool {
        self.budget_max > 0 && self.remaining() == 0
    }
}

/// Atomically spend one unit of a request budget (the gate-4 decrement, shared by every send path).
///
/// `budget_max == 0` means unlimited (no decrement). Otherwise a `fetch_update` fails when the
/// counter is already `0`, yielding [`HarnessError::BudgetExhausted`] — so a budget-exhausted send
/// is rejected BEFORE any request leaves, and the neutral-denial guarantee holds.
fn try_spend(budget: &AtomicUsize, budget_max: usize) -> Result<(), HarnessError> {
    if budget_max > 0 {
        let result = budget.fetch_update(Ordering::AcqRel, Ordering::Acquire, |n| {
            if n == 0 { None } else { Some(n - 1) }
        });
        if result.is_err() {
            return Err(HarnessError::BudgetExhausted);
        }
    }
    Ok(())
}

/// The least time that each stream of the reset storm gets to reach the server before it is dropped
/// (the window on a host that is not busy). Nothing in reqwest, hyper or h2 says when a stream's
/// HEADERS are written (hyper hands the request to a connection task that writes it later), so the
/// storm can only give each stream a time. See [`storm_open_window`].
#[cfg(feature = "h2probe")]
const RAPID_RESET_STREAM_OPEN_MIN: std::time::Duration = std::time::Duration::from_millis(2);
/// The most that the window may grow to, however busy the host is: a connection that never opens a
/// stream must not hold the storm for long. Far above the lag of a loaded host (a lag of 12 ms
/// already gives 240 ms).
#[cfg(feature = "h2probe")]
const RAPID_RESET_STREAM_OPEN_MAX: std::time::Duration = std::time::Duration::from_millis(250);
/// The window is this many times the measured lag. A stream reaches the server after a few
/// scheduling steps (the send future, the pool, the connection task that writes the HEADERS), each
/// of which a busy host may delay by about the measured lag; 20 allows those steps about five times
/// the delay measured just before.
#[cfg(feature = "h2probe")]
const RAPID_RESET_LAG_FACTOR: u32 = 20;
/// Sleeps of 1 ms timed before a storm (15 to 25 ms in all); the worst one is the lag. The timer's
/// own overshoot is discounted ([`timer_lag`]), so the window is only 2 ms on an idle host and a
/// busy host must show its load in one of these: 3 samples missed it in 2 of 15 runs at load 130.
#[cfg(feature = "h2probe")]
const RAPID_RESET_LAG_SAMPLES: usize = 12;

/// The window for each stream of the storm: [`RAPID_RESET_LAG_FACTOR`] times the `lag` of the
/// runtime, between `floor` (production: [`RAPID_RESET_STREAM_OPEN_MIN`]) and
/// [`RAPID_RESET_STREAM_OPEN_MAX`]; a `floor` above the maximum gives the maximum.
#[cfg(feature = "h2probe")]
fn storm_open_window(lag: std::time::Duration, floor: std::time::Duration) -> std::time::Duration {
    lag.saturating_mul(RAPID_RESET_LAG_FACTOR)
        .clamp(floor.min(RAPID_RESET_STREAM_OPEN_MAX), RAPID_RESET_STREAM_OPEN_MAX)
}

/// The floor of the storm window in milliseconds; production keeps [`RAPID_RESET_STREAM_OPEN_MIN`].
#[cfg(feature = "h2probe")]
static STORM_WINDOW_FLOOR_MS: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(RAPID_RESET_STREAM_OPEN_MIN.as_millis() as u64);

/// Test seam: raise the floor of the storm window for this process, so that a scheduling stall on
/// a busy host cannot drop a stream of an integration test (a stall after the lag was measured is
/// outside what the storm guarantees). The scaling with the lag is covered by the `storm_window`
/// unit tests. Nothing in the product calls this.
#[doc(hidden)]
#[cfg(feature = "h2probe")]
pub fn set_storm_window_floor(floor: std::time::Duration) {
    STORM_WINDOW_FLOOR_MS.store(floor.as_millis() as u64, std::sync::atomic::Ordering::Relaxed);
}

#[cfg(feature = "h2probe")]
fn storm_window_floor() -> std::time::Duration {
    let ms = STORM_WINDOW_FLOOR_MS.load(std::sync::atomic::Ordering::Relaxed);
    std::time::Duration::from_millis(ms)
}

/// How late the runtime this runs on wakes a task: the worst of [`RAPID_RESET_LAG_SAMPLES`] sleeps
/// of 1 ms, by how much each ended after its time, less the up to 2 ms that the timer itself adds
/// on an idle host (see [`timer_lag`]), so an idle host shows no lag. A busy host delays the tasks
/// of a runtime (the ones that send the streams too) by about this much.
#[cfg(feature = "h2probe")]
async fn runtime_lag() -> std::time::Duration {
    const TICK: std::time::Duration = std::time::Duration::from_millis(1);
    let mut worst = std::time::Duration::ZERO;
    for _ in 0..RAPID_RESET_LAG_SAMPLES {
        let started = std::time::Instant::now();
        tokio::time::sleep(TICK).await;
        worst = worst.max(timer_lag(started.elapsed(), TICK));
    }
    worst
}

/// How late a sleep of `tick` that took `elapsed` ended, less what the timer does on an idle host.
/// tokio rounds a deadline up to the end of a millisecond (`deadline_to_tick` adds 999,999 ns) and
/// wakes up to about a millisecond after that, so a sleep that starts just after a tick ends up to
/// 2 ms (twice the timer's resolution, here 2 x `tick`) late with nothing else running. That
/// overshoot is not lag: counted as lag, the 2 ms window would be 20 ms on an idle host. Lateness
/// beyond it is lag in full.
#[cfg(feature = "h2probe")]
fn timer_lag(elapsed: std::time::Duration, tick: std::time::Duration) -> std::time::Duration {
    elapsed.saturating_sub(tick.saturating_mul(3))
}

/// Non-idempotent HTTP methods gated by the destructive filter.
const DESTRUCTIVE_METHODS: &[&str] = &["POST", "PUT", "PATCH", "DELETE"];

/// The injection harness: enforces all gates (scope → method → destructive → budget → rate)
/// before issuing a single request through `identity.auth_ctx.send()`.
pub struct Harness {
    pub config: Arc<ScanConfig>,
    pub identity: Arc<Identity>,
}

impl Harness {
    /// Issue one injection: apply `payload` at `candidate.locus`, enforce all gates in order,
    /// then return the response via `HarnessResult`.
    ///
    /// Gate order (all enforced before any request is sent):
    /// 1. Scope check (`SEC-01` / `SEC-03`)
    /// 2. Method gate (`SEC-04`)
    /// 3. Destructive-URL filter (`SEC-04`)
    /// 4. Budget decrement (`ENGINE-03`)
    /// 5. Per-host rate limit (`CRAWL-05`)
    /// 6. Build request with payload substituted at locus
    /// 7. `identity.auth_ctx.send()` — SEC-02 enforced inside `AuthContext`
    pub async fn inject(
        &self,
        candidate: &Candidate,
        payload: &str,
    ) -> Result<HarnessResult, HarnessError> {
        self.inject_as(&self.identity, candidate, payload).await
    }

    /// Inject using an **explicitly-supplied identity** (multi-identity replay, IDOR / MAJOR-2).
    ///
    /// Identical gate order and semantics to [`Harness::inject`], but the request is built and
    /// sent through `identity`'s isolated client + auth context instead of `self.identity`.
    /// `inject` delegates here with `&self.identity`, so all gate logic lives in one place and
    /// send-monopoly (ENGINE-02 / REVIEW-03) still holds — every send flows through this file.
    pub async fn inject_as(
        &self,
        identity: &Identity,
        candidate: &Candidate,
        payload: &str,
    ) -> Result<HarnessResult, HarnessError> {
        self.inject_as_gated(identity, candidate, payload, true, None)
            .await
    }

    /// [`Harness::inject_as_snap`] without the snapshot.
    async fn inject_as_gated(
        &self,
        identity: &Identity,
        candidate: &Candidate,
        payload: &str,
        enforce_method_gate: bool,
        metered: Option<&EnumBudget>,
    ) -> Result<HarnessResult, HarnessError> {
        self.inject_as_snap(identity, candidate, payload, enforce_method_gate, metered, &mut None, None)
            .await
    }

    /// Like [`Harness::inject`] for a caller that learns its result out of band (a collaborator
    /// callback): returns, with the result, the request as it was built whenever it may have left,
    /// also when the send then failed or timed out. `None` means that nothing left: a gate refused the
    /// request. `Some(request)` means that every gate passed, so the request MAY have left, not that it
    /// did: a refused connection gives `Some` too, so does a connection that never came up (there is
    /// only a total time limit), and so does a header value that the client refuses to send.
    #[cfg(any(feature = "oast", feature = "multistep"))]
    pub async fn inject_recorded(
        &self,
        candidate: &Candidate,
        payload: &str,
    ) -> (Result<HarnessResult, HarnessError>, Option<ReproducibleRequest>) {
        let mut sent = None;
        let result = self
            .inject_as_snap(&self.identity, candidate, payload, true, None, &mut sent, None)
            .await;
        (result, sent)
    }

    /// The single gate-chain implementation shared by [`Harness::inject_as`] and the read-classified
    /// JSON door. `enforce_method_gate` toggles ONLY gate 2 (the destructive-method check): every
    /// caller keeps gates 1/3/4/5 (scope, destructive-URL, budget, rate) and the sole `send()`.
    ///
    /// `enforce_method_gate = false` is used ONLY by [`Harness::inject_json_read`] for operations the
    /// caller has classified side-effect-free (a GraphQL **query**, never a mutation): a GraphQL
    /// query is a read the protocol overloads onto POST, so the destructive-METHOD gate does not
    /// apply — but the destructive-URL gate, budget, rate, and scope all still do, so no state-
    /// changing request can slip through (§9.5 read-only default; mutations stay POLICY_BLOCKED
    /// upstream and never reach here).
    ///
    /// `configured` names a form field whose value the USER gave (the login name of
    /// [`Harness::replay_flow`]): the field rule, which judges text of the target, does not touch it.
    #[allow(clippy::too_many_arguments)] // private; the public doors take at most seven
    async fn inject_as_snap(
        &self,
        identity: &Identity,
        candidate: &Candidate,
        payload: &str,
        enforce_method_gate: bool,
        metered: Option<&EnumBudget>,
        snapshot: &mut Option<ReproducibleRequest>,
        configured: Option<&str>,
    ) -> Result<HarnessResult, HarnessError> {
        // Parse original URL once (used for scope/destructive checks and rate key).
        let base_url = Url::parse(&candidate.url)
            .map_err(|e| HarnessError::Request(anyhow::anyhow!("invalid candidate URL: {e}")))?;

        // Gate 1 — Scope check (SEC-01 / SEC-03)
        if !self.config.scope.in_scope(&base_url) {
            return Err(HarnessError::OutOfScope(candidate.url.clone()));
        }
        let base_url = self.without_foreign_user_info(base_url);

        // A request body that is one GraphQL query document is a read the protocol overloads onto
        // POST, so gate 2 does not judge it (as for `inject_json_read`); every other gate holds. The
        // exemption is judged on the body AS IT WILL BE SENT (`base` with `path`/`payload` applied),
        // not on `base` alone (security-2-8): a candidate whose `base` looks like a query but whose
        // injected path turns it into something else must not borrow the query's read-safety.
        #[cfg(feature = "proto")]
        let enforce_method_gate = enforce_method_gate && !is_graphql_query_request(candidate, payload);
        // Gate 2 — Method gate (SEC-04): deny non-idempotent methods unless explicitly allowed.
        // Skipped ONLY for a caller-classified read (GraphQL query over POST); see the doc above.
        // The method judged here is the method that goes on the wire (see `wire_method`).
        let method_upper = wire_method(candidate);
        if enforce_method_gate
            && !self.config.allow_destructive
            && DESTRUCTIVE_METHODS.contains(&method_upper.as_str())
        {
            return Err(HarnessError::MethodDenied {
                method: method_upper.clone(),
            });
        }

        // Gate 3 — Destructive URL filter (SEC-04): applies even to GET (e.g. /logout?action=delete)
        if is_destructive(&base_url, &self.config.destructive_blocklist) {
            return Err(HarnessError::DestructiveUrl(candidate.url.clone()));
        }
        // The name of the tested parameter counts as in a link, never the payload.
        let is_read = method_upper == "GET";
        let tested = match &candidate.locus {
            Locus::QueryParam(name) => Some(url_with_param(&base_url, name, "")),
            Locus::FormField { field, .. } if is_read => Some(get_form_address(&base_url, &[(field, "")])),
            _ => None,
        };
        if tested.is_some_and(|u| is_destructive(&u, &self.config.destructive_blocklist)) {
            return Err(HarnessError::DestructiveUrl(candidate.url.clone()));
        }

        // Gates 1 and 3 again, for the address of a GET form with its fields, as for a link. What the
        // form sends is decided first, because the address results from it. That work grows with the
        // form, so a spent budget ends the candidate before it, and a write decides after gate 5.
        let blocklist = &self.config.destructive_blocklist;
        let mut fields = Vec::new();
        if is_read && matches!(candidate.locus, Locus::FormField { .. }) {
            let spent = match metered {
                Some(budget) => budget.is_exhausted(),
                None => self.config.budget_max > 0 && self.config.budget.load(Ordering::Acquire) == 0,
            };
            if spent {
                return Err(HarnessError::BudgetExhausted);
            }
            fields = form_fields(&candidate.locus, payload, configured, blocklist);
            let address = get_form_address(&base_url, &fields);
            if !self.config.scope.in_scope(&address) {
                return Err(HarnessError::OutOfScope(candidate.url.clone()));
            }
            if is_destructive(&address, blocklist) {
                return Err(HarnessError::DestructiveUrl(candidate.url.clone()));
            }
        }

        // Gate 4 — Budget (ENGINE-03): spend one unit. `metered` draws from a RESERVED EnumBudget
        // partition (bounded GraphQL fallback probing, SC3/§9.5) so it never decrements the shared
        // detect budget; otherwise the detect budget. Neutral on deny (BudgetExhausted, no send).
        match metered {
            Some(eb) => try_spend(&eb.budget, eb.budget_max)?,
            None => try_spend(&self.config.budget, self.config.budget_max)?,
        }

        // Gate 5 — Rate limit (CRAWL-05): per-host GCRA; uses original URL authority
        let auth_str = authority(&base_url)
            .unwrap_or_else(|| base_url.host_str().unwrap_or("unknown").to_string());
        self.config.rate_limiter.wait(&auth_str).await;

        // Gate 6 — Build injected URL + request builder (via the supplied identity's client)
        if !is_read {
            fields = form_fields(&candidate.locus, payload, configured, blocklist);
        }
        let (injected_url, mut rb, form_body) =
            self.build_request(identity, &base_url, candidate, payload, &fields)?;
        // A write without a body still says so: some servers answer 411 to a POST without a length.
        let empty_write = form_body.is_none() && DESTRUCTIVE_METHODS.contains(&method_upper.as_str());
        if empty_write {
            rb = rb.header("content-length", "0");
        }

        // The request as built, kept before the send: it may have left even if no answer comes back.
        // A huge form body is shortened in the report.
        let shown_body = form_body.map(|b| shown_form(&fields, 1, "&", |k, v| urlencoded(&[(k, v)])).unwrap_or(b));
        let request = build_repr_request_with(
            &method_upper,
            &injected_url,
            identity,
            shown_body,
            &body_content_type(&candidate.locus),
            &sent_headers(candidate, payload, empty_write),
        );
        if injected_url.as_str().len() <= MAX_ADDRESS_BYTES {
            *snapshot = Some(request.clone());
        }

        // Gate 7 — Send via the supplied identity's auth context (SEC-02 enforced inside send())
        let response = identity
            .auth_ctx
            .send(rb, &injected_url)
            .await
            .map_err(HarnessError::Request)?;

        let status = response.status().as_u16();
        let headers = retain_headers(&response);
        let final_url = response.url().to_string();
        #[cfg(feature = "h2probe")]
        let version = format!("{:?}", response.version());
        let (body, end) = read_capped_body(response).await;

        Ok(HarnessResult {
            status,
            body,
            end,
            request,
            headers,
            final_url,
            #[cfg(feature = "h2probe")]
            version,
        })
    }

    /// Gated JSON-body send door (SEND-01) — the shared substrate GraphQL / JSON-REST execution
    /// needs (P36). Builds a [`Locus::JsonBody`] candidate (payload injected at `path` into
    /// `base_body`) and routes it through [`Harness::inject_as`] — the IDENTICAL `scope → method →
    /// destructive → budget → rate` chain and the sole `identity.auth_ctx.send()`. No parallel
    /// client, no new gate. JSON is serialized in-tree (`serde_json`) and sent via `.body(..)` +
    /// an explicit `content-type: application/json` header — NOT reqwest's `json` feature, so the
    /// default dep graph is unchanged. A body-bearing method (POST/PUT/PATCH/DELETE) is
    /// destructive-gated by gate 2 (SEND-02): a JSON send without `allow_destructive` is denied
    /// neutrally (no request leaves, budget intact).
    #[cfg(feature = "proto")]
    pub async fn inject_json(
        &self,
        identity: &Identity,
        url: &str,
        method: &str,
        base_body: &str,
        path: &[String],
        payload: &str,
    ) -> Result<HarnessResult, HarnessError> {
        let candidate = Candidate {
            method: method.to_uppercase(),
            url: url.to_string(),
            locus: Locus::JsonBody {
                base: base_body.to_string(),
                path: path.to_vec(),
            },
            endpoint_template: url.to_string(),
        };
        self.inject_as(identity, &candidate, payload).await
    }

    /// Read-classified JSON-body send door (GRAPHQL-01/03) — a JSON POST the CALLER has classified
    /// side-effect-free (a GraphQL **query** / introspection, never a mutation). Identical to
    /// [`Harness::inject_json`] EXCEPT gate 2 (the destructive-method check) is skipped: a GraphQL
    /// query is a read the protocol overloads onto POST, so `allow_destructive` is NOT required to
    /// exercise it. Gates 1/3/4/5 (scope, destructive-URL, budget, rate) and the sole `send()` all
    /// still apply, so no state-changing request can slip through. The GraphQL adapter routes ONLY
    /// `op_type = query` operations here (mutations/subscriptions stay `POLICY_BLOCKED` upstream and
    /// never reach this method). Flagged for security review as an intentional, semantically-justified
    /// read path.
    #[cfg(feature = "proto")]
    pub async fn inject_json_read(
        &self,
        identity: &Identity,
        url: &str,
        base_body: &str,
        path: &[String],
        payload: &str,
    ) -> Result<HarnessResult, HarnessError> {
        let candidate = Candidate {
            method: "POST".to_string(),
            url: url.to_string(),
            locus: Locus::JsonBody {
                base: base_body.to_string(),
                path: path.to_vec(),
            },
            endpoint_template: url.to_string(),
        };
        // enforce_method_gate = false: the caller guarantees a read (GraphQL query).
        self.inject_as_gated(identity, &candidate, payload, false, None)
            .await
    }

    /// Metered read-classified JSON door (GRAPHQL-02, SC3) — like [`Harness::inject_json_read`] but
    /// gate 4 spends the supplied RESERVED [`EnumBudget`] partition instead of the shared detect
    /// budget, so bounded GraphQL fallback probing can NEVER starve XSS/IDOR/BOLA detection. An
    /// exhausted partition yields `HarnessError::BudgetExhausted` (neutral: no send) — the caller
    /// treats that as "budget exhausted, stop" (UNASSESSED), never an error.
    #[cfg(feature = "proto")]
    pub async fn inject_json_read_metered(
        &self,
        identity: &Identity,
        url: &str,
        base_body: &str,
        path: &[String],
        payload: &str,
        enum_budget: &EnumBudget,
    ) -> Result<HarnessResult, HarnessError> {
        let candidate = Candidate {
            method: "POST".to_string(),
            url: url.to_string(),
            locus: Locus::JsonBody {
                base: base_body.to_string(),
                path: path.to_vec(),
            },
            endpoint_template: url.to_string(),
        };
        self.inject_as_gated(identity, &candidate, payload, false, Some(enum_budget))
            .await
    }

    /// Gated POST-body door for SOAP + gRPC-Web (ADAPTER-04, [RT:door], v10.0) — the shared substrate
    /// families P61/P62 execute through. ONE generic door for BOTH: builds a [`Locus::ProtoBody`]
    /// candidate (caller-chosen `content_type` + an ALLOWLISTED header set) and routes it through
    /// [`Harness::inject_as`] — the IDENTICAL `scope → method → destructive → budget → rate` chain and
    /// the sole `identity.auth_ctx.send()`. No parallel client, no new gate. `body` IS the raw request
    /// body (a SOAP envelope / a base64 `grpc-web-text` frame). A body-bearing POST is
    /// destructive-gated by gate 2 (SEND-02): a SOAP/gRPC-Web send without `allow_destructive` is
    /// denied neutrally (no request leaves, budget intact). The header allowlist
    /// ([`PROTO_ALLOWED_HEADERS`] — `SOAPAction`/`x-grpc-web` only; NEVER `te:trailers`) is enforced
    /// HERE at construction: any other header is dropped and never forwarded.
    #[cfg(any(feature = "proto-soap", feature = "proto-grpcweb"))]
    pub async fn inject_proto(
        &self,
        identity: &Identity,
        url: &str,
        content_type: &str,
        headers: &[(String, String)],
        body: &str,
    ) -> Result<HarnessResult, HarnessError> {
        let candidate = Candidate {
            method: "POST".to_string(),
            url: url.to_string(),
            locus: Locus::ProtoBody {
                base: body.to_string(),
                content_type: content_type.to_string(),
                headers: allowlist_proto_headers(headers),
                field_path: Vec::new(),
            },
            endpoint_template: url.to_string(),
        };
        self.inject_as(identity, &candidate, body).await
    }

    /// Read-classified gRPC-Web POST-body door (GRPCWEB-05, v17.0 P96) — the reflect sibling of
    /// [`Harness::inject_proto`]. Builds the IDENTICAL [`Locus::ProtoBody`] candidate (same allowlisted
    /// header set, same content-type) and routes it through the SAME gated chain, EXCEPT gate 2 (the
    /// destructive-method check) is skipped: a gRPC server-reflection `ServerReflectionRequest`
    /// (list_services / file_containing_symbol) is a READ the protocol overloads onto a POST body, so
    /// `allow_destructive` is NOT required to exercise it — exactly mirroring [`Harness::inject_json_read`]
    /// (the GraphQL-query read door). Gates 1/3/4/5 (scope, destructive-URL, budget, rate) and the sole
    /// `identity.auth_ctx.send()` ALL still apply, so no state-changing request can slip through. NO new
    /// client, NO 2nd egress, NO `te:trailers` — the reflect recon (P97) routes ONLY reflection reads
    /// here. Flagged for security review as an intentional, semantically-justified read path.
    #[cfg(feature = "proto-grpcweb-reflect")]
    pub async fn inject_proto_read(
        &self,
        identity: &Identity,
        url: &str,
        content_type: &str,
        headers: &[(String, String)],
        body: &str,
    ) -> Result<HarnessResult, HarnessError> {
        // NEGATIVE CONTROL (SEC-17 door-body): the recursive send-monopoly scan EXEMPTS harness.rs, so
        // the door-body-scoped assertion (`tests/sec_regression.rs`) is the only guard on this method.
        // This `#[cfg(feature = "test-bypass")]` direct-client construction lets that body-scan FIRE
        // under `--features test-bypass`, proving it is not vacuous. Never in production/regular builds.
        #[cfg(feature = "test-bypass")]
        let _inject_proto_read_bypass = reqwest::Client::new();
        let candidate = Candidate {
            method: "POST".to_string(),
            url: url.to_string(),
            locus: Locus::ProtoBody {
                base: body.to_string(),
                content_type: content_type.to_string(),
                headers: allowlist_proto_headers(headers),
                field_path: Vec::new(),
            },
            endpoint_template: url.to_string(),
        };
        // enforce_method_gate = false: reflection list/describe is a read (mirrors inject_json_read).
        self.inject_as_gated(identity, &candidate, body, false, None)
            .await
    }

    /// **H2GRPC-03 — the gated native-h2 server-reflection READ door (v18.0 P105, Leg 1).** The
    /// anonymous, read-only recon path to the walled SECOND physical egress socket
    /// ([`crate::transport::h2grpc`]). Runs the SAME read-classified gate chain
    /// (scope → **skip method** [reflection is a read] → destructive-URL → budget → rate), then
    /// DELEGATES to the transport — so `harness.rs` holds only the call + the gate chain, no raw `h2`
    /// token (`no_smuggle` stays green over `src/detect/**`). The transport connects ONLY to the
    /// gate-1-approved `authority` (NO redirect / alt-svc following) and issues ONE fixed-path
    /// `ServerReflectionInfo` request-then-half-close.
    ///
    /// **Returns a NON-transport type** — a decoded [`crate::protocol::grpcweb_reflect::ServerReflectionResponse`]
    /// (owned `Vec<u8>` descriptor bytes / service names / an honest error), NEVER an `h2`
    /// `SendStream`/`Connection` handle. This is what lets the caller-scope scan
    /// (`tests/sec_regression.rs`) ban the bare `h2grpc` identifier everywhere except {this file,
    /// `src/transport/**`}: no non-door caller can name the walled module.
    ///
    /// **Anonymous by construction:** unlike the other read doors this door takes NO
    /// identity — the raw h2 socket carries no seed credentials (SEC-02 auth-attachment is sidestepped
    /// by scoping recon to unauthenticated reads). A gate denial returns `Err(HarnessError)` (neutral:
    /// no socket opened); a connect/TLS/h2 failure maps to `HarnessError::Request` (honest `Degraded`
    /// at the caller). `authority` is an origin URL (`scheme://host[:port]`).
    #[cfg(feature = "proto-h2-reflect")]
    pub async fn inject_h2_reflect(
        &self,
        authority_url: &str,
        service: &str,
    ) -> Result<crate::protocol::grpcweb_reflect::ServerReflectionResponse, HarnessError> {
        let base_url = Url::parse(authority_url).map_err(|e| {
            HarnessError::Request(anyhow::anyhow!("invalid h2-reflect authority: {e}"))
        })?;

        // Gate 1 — Scope (SEC-01 / SEC-03).
        if !self.config.scope.in_scope(&base_url) {
            return Err(HarnessError::OutOfScope(authority_url.to_string()));
        }
        // The addresses this call asks for: the service and each reflection path the transport may
        // use (`v1`, then the `v1alpha` fallback). `--exclude` and the blocked words hold for each of
        // them, as for any address of the target: an excluded service or path gets no connection.
        let mut asked = Vec::new();
        for path in std::iter::once(format!("/{service}")).chain(crate::transport::h2grpc::reflection_paths()) {
            let full = base_url.join(&path).map_err(|_| HarnessError::OutOfScope(format!("{authority_url}{path}")))?;
            if !self.config.scope.in_scope(&full) {
                return Err(HarnessError::OutOfScope(full.to_string()));
            }
            asked.push(full);
        }
        let base_url = self.without_foreign_user_info(base_url);
        // Gate 2 — Method: SKIPPED. Server reflection is a READ (like the grpc-web-text read door).
        // Gate 3 — Destructive-URL filter (SEC-04): applies even to a read.
        if is_destructive(&base_url, &self.config.destructive_blocklist) {
            return Err(HarnessError::DestructiveUrl(authority_url.to_string()));
        }
        if let Some(full) = asked.iter().find(|u| is_destructive(u, &self.config.destructive_blocklist)) {
            return Err(HarnessError::DestructiveUrl(full.to_string()));
        }
        // Gate 4 — Budget (ENGINE-03): spend one unit from the shared detect budget (neutral on deny).
        try_spend(&self.config.budget, self.config.budget_max)?;
        // Gate 5 — Rate limit (CRAWL-05): per-host GCRA on the gate-approved authority.
        let auth_str = authority(&base_url)
            .unwrap_or_else(|| base_url.host_str().unwrap_or("unknown").to_string());
        self.config.rate_limiter.wait(&auth_str).await;

        // Delegate to the walled transport (the SECOND physical egress). Connects ONLY to the
        // gate-approved authority; returns a decoded NON-transport `ServerReflectionResponse`.
        crate::transport::h2grpc::reflect(&base_url, service, &self.config.rate_limiter)
            .await
            .map_err(HarnessError::Request)
    }

    /// Metered POST-body door for SOAP discovery (SOAP-04, FORK 3, v15.0 P87) — the reserved-budget
    /// sibling of [`Harness::inject_proto`]. Builds the IDENTICAL [`Locus::ProtoBody`] candidate
    /// (same allowlisted header set, same content-type) but routes it through
    /// [`Harness::inject_as_gated`] with `metered = Some(enum_budget)`, so gate 4 spends the RESERVED
    /// [`EnumBudget`] partition instead of the shared detect budget (RT-13 / locked-constraint #7):
    /// realized SOAP discovery probes can NEVER starve XSS/IDOR/BOLA detection. The destructive-method
    /// gate (gate 2) STILL applies — a SOAP POST without `allow_destructive` is denied neutrally
    /// (`MethodDenied`, no request leaves, budget intact). This is NOT a one-arg swap of `inject_proto`
    /// (which calls `inject_as` = `inject_as_gated` with `metered = None`, interrogator F6); it threads
    /// the reserved partition through the SAME gated chain / SAME client — NO new egress, NO new
    /// send-class, NO new Harness door. The `src/detect/**` scan EXEMPTS harness.rs, so a door-body-
    /// scoped no-new-egress assertion (`tests/sec_regression.rs`) guards this method; the in-body
    /// `#[cfg(feature = "test-bypass")]` control below lets that scan FIRE.
    #[cfg(feature = "discover")]
    pub async fn inject_proto_metered(
        &self,
        identity: &Identity,
        url: &str,
        content_type: &str,
        headers: &[(String, String)],
        body: &str,
        enum_budget: &EnumBudget,
    ) -> Result<HarnessResult, HarnessError> {
        // NEGATIVE CONTROL (SEC-17 door-body): the recursive send-monopoly scan EXEMPTS harness.rs,
        // so the door-body-scoped assertion (`tests/sec_regression.rs`) is the only guard on this
        // method. This `#[cfg(feature = "test-bypass")]` direct-client construction lets that body-scan
        // FIRE under `--features test-bypass`, proving it is not vacuous. Never in production/regular builds.
        #[cfg(feature = "test-bypass")]
        let _inject_proto_metered_bypass = reqwest::Client::new();
        let candidate = Candidate {
            method: "POST".to_string(),
            url: url.to_string(),
            locus: Locus::ProtoBody {
                base: body.to_string(),
                content_type: content_type.to_string(),
                headers: allowlist_proto_headers(headers),
                field_path: Vec::new(),
            },
            endpoint_template: url.to_string(),
        };
        self.inject_as_gated(identity, &candidate, body, true, Some(enum_budget))
            .await
    }

    /// Maximum WebSocket messages read after a send + the per-read window (WS-02/SEND-03, M3). Bounds
    /// the one-shot exchange to a DETERMINISTIC, non-amplifying read: at most N frames, each waited
    /// at most `WS_READ_WINDOW`, then a clean close. A server that pushes indefinitely cannot stall
    /// or amplify the scan.
    #[cfg(feature = "proto-ws")]
    const MAX_WS_MESSAGES: usize = 8;
    #[cfg(feature = "proto-ws")]
    const WS_READ_WINDOW: std::time::Duration = std::time::Duration::from_millis(500);
    /// Time limit of one whole exchange, from the connect to the close: the one of an HTTP request.
    #[cfg(feature = "proto-ws")]
    const WS_EXCHANGE_LIMIT: std::time::Duration = std::time::Duration::from_secs(30);

    /// Gated one-shot WebSocket send (SEND-03, the first non-reqwest-shaped egress). Connect → send
    /// one text frame → read a BOUNDED window of frames → clean close, all through the identity's
    /// EXISTING reqwest client via `reqwest-websocket`'s `RequestBuilder::upgrade()` — inheriting the
    /// process ring TLS provider (H1: no second crypto provider) + the origin-scoped cookie jar. The
    /// same gate chain as every other send is re-applied: scope (1) → destructive (2, a WS frame is a
    /// write-ish egress ⇒ needs `allow_destructive`) → destructive-URL (3) → budget (4) → rate (5).
    /// SEC-02/SEC-07 origin-scoping: scoped auth is decorated via `decorate_for_upgrade` and cookies
    /// ride the scoped jar, so a cross-origin WS carries NO seed credentials. Returns the received
    /// text frames (normalized). Send-monopoly: this is the SOLE WS egress; no adapter opens a socket.
    #[cfg(feature = "proto-ws")]
    pub async fn ws_send(
        &self,
        identity: &Identity,
        ws_url: &str,
        message: &str,
    ) -> Result<Vec<String>, HarnessError> {
        // Unmetered: gate 4 spends the shared detect budget (the v6 SEND-03 behavior).
        self.ws_send_gated(identity, ws_url, message, None).await
    }

    /// Metered one-shot WebSocket send (ASYNCAPI-04, FORK 3, v15.0 P88) — the reserved-budget
    /// sibling of [`Harness::ws_send`]. Threads the reserved [`EnumBudget`] partition through the
    /// SAME hand-rolled gate chain (via the private [`Harness::ws_send_gated`]) so gate 4 spends the
    /// RESERVED partition instead of the shared detect budget (RT-13 / locked-constraint #7): realized
    /// AsyncAPI ws-publish probes can NEVER starve XSS/IDOR/BOLA detection. The destructive gate
    /// (gate 2) STILL applies — a WS frame is write-ish egress ⇒ denied without `allow_destructive`
    /// (`MethodDenied`, no frame leaves, budget intact). This is NOT a one-arg swap of `ws_send`
    /// (which hand-rolls its gate chain with NO budget param, interrogator F6); it reuses the SAME
    /// chain / SAME client via the shared private core — NO new egress, NO new send-class, NO new
    /// Harness door. NB: a ws-publish is fire-and-forget with no same-socket echo, so `discover_active`
    /// PolicyBlocks it (`classify_probe` WS ⇒ `Mutating`) and it can NEVER render `Confirmed` (BLOCKER
    /// F2); this door exists for the metered realize path + honest coverage, never for a false confirm.
    /// The `src/detect/**` scan EXEMPTS harness.rs, so a door-body-scoped no-new-egress assertion
    /// (`tests/sec_regression.rs`) guards this method; the in-body `#[cfg(feature = "test-bypass")]`
    /// control below lets that scan FIRE.
    #[cfg(feature = "discover")]
    pub async fn ws_send_metered(
        &self,
        identity: &Identity,
        ws_url: &str,
        message: &str,
        enum_budget: &EnumBudget,
    ) -> Result<Vec<String>, HarnessError> {
        // NEGATIVE CONTROL (SEC-17 door-body): the recursive send-monopoly scan EXEMPTS harness.rs,
        // so the door-body-scoped assertion (`tests/sec_regression.rs`) is the only guard on this
        // method. This `#[cfg(feature = "test-bypass")]` direct-client construction lets that body-scan
        // FIRE under `--features test-bypass`, proving it is not vacuous. Never in production/regular builds.
        #[cfg(feature = "test-bypass")]
        let _ws_send_metered_bypass = reqwest::Client::new();
        self.ws_send_gated(identity, ws_url, message, Some(enum_budget))
            .await
    }

    /// The single hand-rolled WS gate-chain shared by [`Harness::ws_send`] (unmetered) and
    /// [`Harness::ws_send_metered`] (reserved-budget). `metered` toggles ONLY gate 4's budget source
    /// (a RESERVED [`EnumBudget`] partition vs the shared detect budget); every caller keeps gates
    /// 1/2/3/5 (scope, destructive, destructive-URL, rate) and the sole WS `.upgrade().send()`.
    ///
    /// Gated one-shot WebSocket send (SEND-03, the first non-reqwest-shaped egress). Connect → send
    /// one text frame → read a BOUNDED window of frames → clean close, all through the identity's
    /// EXISTING reqwest client via `reqwest-websocket`'s `RequestBuilder::upgrade()` — inheriting the
    /// process ring TLS provider (H1: no second crypto provider) + the origin-scoped cookie jar. The
    /// same gate chain as every other send is re-applied: scope (1) → destructive (2, a WS frame is a
    /// write-ish egress ⇒ needs `allow_destructive`) → destructive-URL (3) → budget (4) → rate (5).
    /// SEC-02/SEC-07 origin-scoping: scoped auth is decorated via `decorate_for_upgrade` and cookies
    /// ride the scoped jar, so a cross-origin WS carries NO seed credentials. Returns the received
    /// text frames (normalized). Send-monopoly: this is the SOLE WS egress; no adapter opens a socket.
    ///
    /// A message may have [`MAX_INJECTION_BODY_BYTES`], the exchange `WS_EXCHANGE_LIMIT`. Past either
    /// the exchange is cut: the messages received before it are returned, and without any the result is
    /// an error, so that the caller does not read it as "the server sent nothing".
    #[cfg(feature = "proto-ws")]
    async fn ws_send_gated(
        &self,
        identity: &Identity,
        ws_url: &str,
        message: &str,
        metered: Option<&EnumBudget>,
    ) -> Result<Vec<String>, HarnessError> {
        use futures::{SinkExt, TryStreamExt};
        use reqwest_websocket::{Message, Upgrade};

        let base_url = Url::parse(ws_url)
            .map_err(|e| HarnessError::Request(anyhow::anyhow!("invalid WS URL: {e}")))?;

        // Gate 1 — Scope (SEC-01/SEC-03). A `ws://`/`wss://` upgrade shares the origin of its
        // `http://`/`https://` authority, but `Scope::in_scope` only admits http(s) schemes — so
        // check the scheme-mapped equivalent (ws→http, wss→https), preserving host+port (the origin).
        let scope_url_str = match ws_url.split_once("://") {
            Some(("wss", rest)) => format!("https://{rest}"),
            Some(("ws", rest)) => format!("http://{rest}"),
            _ => ws_url.to_string(),
        };
        let scope_url = Url::parse(&scope_url_str)
            .map_err(|e| HarnessError::Request(anyhow::anyhow!("invalid WS URL: {e}")))?;
        if !self.config.scope.in_scope(&scope_url) {
            return Err(HarnessError::OutOfScope(ws_url.to_string()));
        }
        // The user info is compared on the same http(s) form; then the address gets its scheme back.
        let scheme = base_url.scheme().to_string();
        let mut base_url = self.without_foreign_user_info(scope_url);
        let _ = base_url.set_scheme(&scheme);
        // Gate 2 — Destructive (SEND-03): a WS frame transmits data (write-ish) ⇒ gated like a
        // non-idempotent send; no WS frame leaves without `allow_destructive`. Neutral on deny.
        if !self.config.allow_destructive {
            return Err(HarnessError::MethodDenied {
                method: "WS".to_string(),
            });
        }
        // Gate 3 — Destructive-URL filter (SEC-04).
        if is_destructive(&base_url, &self.config.destructive_blocklist) {
            return Err(HarnessError::DestructiveUrl(ws_url.to_string()));
        }
        // Gate 4 — Budget (ENGINE-03): `metered` draws from the RESERVED EnumBudget partition (the
        // discovery ws-publish probe path, never the shared detect budget — RT-13); otherwise the
        // shared detect budget. Neutral on deny (no connect).
        match metered {
            Some(eb) => try_spend(&eb.budget, eb.budget_max)?,
            None => try_spend(&self.config.budget, self.config.budget_max)?,
        }
        // Gate 5 — Rate limit (CRAWL-05).
        let auth_str = authority(&base_url)
            .unwrap_or_else(|| base_url.host_str().unwrap_or("unknown").to_string());
        self.config.rate_limiter.wait(&auth_str).await;

        // Build the upgrade request via the identity's client (origin-scoped jar → scoped cookies) +
        // scoped auth decoration (cross-origin ⇒ no creds). Auth is applied BEFORE `.upgrade()`.
        let rb = identity.client.get(base_url.as_str());
        let rb = identity.auth_ctx.decorate_for_upgrade(rb, &base_url);
        // The crate does not export its config type: the first call names it, the second sets it.
        let mut limits = Default::default();
        let rb = rb.upgrade().web_socket_config(limits);
        limits.max_message_size = Some(MAX_INJECTION_BODY_BYTES);
        limits.max_frame_size = Some(MAX_INJECTION_BODY_BYTES);
        let rb = rb.web_socket_config(limits);

        let mut received = Vec::new();
        // `Ok(Some(why))`: the exchange was cut, what was received before stays.
        let exchange = async {
            let response = rb
                .send()
                .await
                .map_err(|e| HarnessError::Request(anyhow::anyhow!("WS upgrade failed: {e}")))?;
            let mut ws = response
                .into_websocket()
                .await
                .map_err(|e| HarnessError::Request(anyhow::anyhow!("WS handshake failed: {e}")))?;

            ws.send(Message::Text(message.into()))
                .await
                .map_err(|e| HarnessError::Request(anyhow::anyhow!("WS send failed: {e}")))?;

            // Bounded, deterministic read window (M3): at most MAX_WS_MESSAGES frames, each waited at
            // most WS_READ_WINDOW; break on close/error/timeout. Never loops unbounded.
            let mut cut = None;
            for _ in 0..Self::MAX_WS_MESSAGES {
                match tokio::time::timeout(Self::WS_READ_WINDOW, ws.try_next()).await {
                    Ok(Ok(Some(Message::Text(t)))) => received.push(t.to_string()),
                    Ok(Ok(Some(Message::Binary(b)))) => {
                        received.push(format!("<binary {} bytes>", b.len()))
                    }
                    Ok(Ok(Some(_))) => {}  // ping/pong/close control frames — skip
                    Ok(Ok(None)) => break, // stream closed by peer
                    // A message over the size limit, or a transfer that broke off.
                    Ok(Err(e)) => {
                        cut = Some(e.to_string());
                        break;
                    }
                    Err(_) => break, // read-window elapsed (deterministic bound)
                }
            }
            // Deterministic clean close (Sink close sends a Close frame + flushes).
            let _ = SinkExt::close(&mut ws).await;
            Ok(cut)
        };
        let cut = match tokio::time::timeout(Self::WS_EXCHANGE_LIMIT, exchange).await {
            Ok(done) => done?,
            Err(_) => Some("time limit".to_string()),
        };
        // Silence is an answer ("nothing came back"); an exchange that was cut before the first
        // message is not.
        match cut {
            Some(why) if received.is_empty() => {
                Err(HarnessError::Request(anyhow::anyhow!("WS exchange cut: {why}")))
            }
            _ => Ok(received),
        }
    }

    /// Fill **every** field of a form and submit it in one gated request (EVO-04 multi-locus).
    ///
    /// The single-locus [`Harness::inject`]/[`Candidate`] API can only vary one field at a time;
    /// the evolutionary executor needs to fill all inputs at once, so this is a **new API surface**
    /// that shares the exact same gate chain + send-monopoly as `inject_as` (all sends still
    /// originate in this file). Gate order is IDENTICAL to `inject_as`: scope (1) → method (2) →
    /// destructive-URL (3) → budget (4) → rate (5). A `GET` submit encodes `fields` as the query;
    /// `POST`, `PUT`, `PATCH` and `DELETE` encode them as an `x-www-form-urlencoded` body; any other
    /// method is sent as a `GET`. The scope and the blocked words hold for the address with the
    /// fields, which are first decided as for `inject` ([`sent_value`]). The budget decrement stays at
    /// gate 4, so a scope/method/destructive denial sends NO request AND leaves the budget untouched
    /// (the neutral guarantee EVO-09/RT:BLOCKER-3 relies on).
    pub async fn submit_form_multi(
        &self,
        identity: &Identity,
        url: &str,
        method: &str,
        fields: &[(String, String)],
    ) -> Result<HarnessResult, HarnessError> {
        let base_url = Url::parse(url)
            .map_err(|e| HarnessError::Request(anyhow::anyhow!("invalid submit URL: {e}")))?;
        // What is sent is decided first: the gates judge the address that results from it.
        let fields = &sent_pairs(fields, &self.config.destructive_blocklist)[..];

        // Only POST, PUT, PATCH and DELETE are writes and are sent as themselves; any other method is a
        // read: a GET that carries its fields in the address. The gates judge that address too.
        let method_upper = method.to_uppercase();
        let write = DESTRUCTIVE_METHODS.contains(&method_upper.as_str());
        let get_address = (!write).then(|| url_with_fields(&base_url, fields));

        // Gate 1 — Scope check (SEC-01 / SEC-03)
        if !self.config.scope.in_scope(&base_url)
            || get_address.as_ref().is_some_and(|u| !self.config.scope.in_scope(u))
        {
            return Err(HarnessError::OutOfScope(url.to_string()));
        }
        let base_url = self.without_foreign_user_info(base_url);

        // Gate 2 — Method gate (SEC-04): deny non-idempotent methods unless explicitly allowed
        if !self.config.allow_destructive && write {
            return Err(HarnessError::MethodDenied {
                method: method.to_string(),
            });
        }

        // Gate 3 — Destructive URL filter (SEC-04), before the budget is spent.
        if is_destructive(&base_url, &self.config.destructive_blocklist)
            || get_address.is_some_and(|u| is_destructive(&u, &self.config.destructive_blocklist))
        {
            return Err(HarnessError::DestructiveUrl(url.to_string()));
        }

        // Gate 4 — Budget (ENGINE-03): decremented ONLY after the deny gates above have passed.
        try_spend(&self.config.budget, self.config.budget_max)?;

        // Gate 5 — Rate limit (CRAWL-05): per-host GCRA on the target authority
        let auth_str = authority(&base_url)
            .unwrap_or_else(|| base_url.host_str().unwrap_or("unknown").to_string());
        self.config.rate_limiter.wait(&auth_str).await;

        // Gate 6 — Build the request via the supplied identity's client. GET → query; else → form.
        let method_upper = if write { method_upper } else { "GET".to_string() };
        let (get_url, rb, form_body) = if !write {
            // Encode all fields as the query string (append to any existing query).
            let url = url_with_fields(&base_url, fields);
            let rb = identity.client.get(url.as_str());
            (url, rb, None)
        } else {
            let body = urlencoded(fields);
            (
                base_url.clone(),
                identity
                    .client
                    .request(
                        reqwest::Method::from_bytes(method_upper.as_bytes()).map_err(|e| {
                            HarnessError::Request(anyhow::anyhow!("invalid method: {e}"))
                        })?,
                        base_url.as_str(),
                    )
                    .header("content-type", FORM_CONTENT_TYPE)
                    .body(body.clone()),
                Some(body),
            )
        };

        // Gate 7 — Send via the supplied identity's auth context (SEC-02 enforced inside send()).
        let response = identity
            .auth_ctx
            .send(rb, &get_url)
            .await
            .map_err(HarnessError::Request)?;

        let status = response.status().as_u16();
        let headers = retain_headers(&response);
        let final_url = response.url().to_string();
        #[cfg(feature = "h2probe")]
        let version = format!("{:?}", response.version());
        let (body, end) = read_capped_body(response).await;
        let shown_body = form_body.map(|b| shown_form(fields, 0, "&", |k, v| urlencoded(&[(k, v)])).unwrap_or(b));
        let request = build_repr_request(&method_upper, &get_url, identity, shown_body, FORM_CONTENT_TYPE);

        Ok(HarnessResult {
            status,
            body,
            end,
            request,
            headers,
            final_url,
            #[cfg(feature = "h2probe")]
            version,
        })
    }

    /// Submit a form as `multipart/form-data` through the IDENTICAL gate chain as
    /// [`Harness::submit_form_multi`], with text parts + in-memory file parts (UPLOAD-01).
    ///
    /// Gate order is IDENTICAL — scope (1) → method (2) → destructive-URL (3) → budget (4) →
    /// rate (5) — so send-monopoly (ENGINE-02) and the neutral-denial guarantee (EVO-09) hold, and
    /// every send still originates in this file via `identity.auth_ctx.send`. Multipart is
    /// inherently a body-bearing **POST**, so the method gate is enforced against `POST`: an upload
    /// can never leave without `allow_destructive` (UPLOAD-05), whatever the form's declared method.
    ///
    /// **Digest × multipart (UPLOAD-05):** the diqwest 401 replay re-sends the request, but a
    /// consumed multipart body cannot be replayed — so a Digest-authenticated origin is refused
    /// explicitly (documented unsupported; Bearer/API-key/cookie/Basic send the body once and work).
    ///
    /// The reproducible request is built by the **multipart-aware** [`build_multipart_repr_request`]
    /// (RT:MAJOR-3): `Content-Type: multipart/form-data`, the text fields, and each file as
    /// `file:<name> (<len> bytes, <mime>)` — NEVER the random boundary/wire bytes.
    pub async fn submit_form_multipart(
        &self,
        identity: &Identity,
        url: &str,
        text_fields: &[(String, String)],
        files: &[MultipartFile],
    ) -> Result<HarnessResult, HarnessError> {
        let base_url = Url::parse(url)
            .map_err(|e| HarnessError::Request(anyhow::anyhow!("invalid submit URL: {e}")))?;
        let text_fields = &sent_pairs(text_fields, &self.config.destructive_blocklist)[..];

        // Gate 1 — Scope check (SEC-01 / SEC-03)
        if !self.config.scope.in_scope(&base_url) {
            return Err(HarnessError::OutOfScope(url.to_string()));
        }
        let base_url = self.without_foreign_user_info(base_url);

        // Gate 2 — Method gate (SEC-04): multipart is ALWAYS a body-bearing POST, so the
        // destructive gate is enforced against POST — no upload leaves without `allow_destructive`.
        if !self.config.allow_destructive {
            return Err(HarnessError::MethodDenied {
                method: "POST".to_string(),
            });
        }

        // Gate 3 — Destructive URL filter (SEC-04)
        if is_destructive(&base_url, &self.config.destructive_blocklist) {
            return Err(HarnessError::DestructiveUrl(url.to_string()));
        }

        // Gate 4 — Budget (ENGINE-03): decremented ONLY after the deny gates above have passed.
        try_spend(&self.config.budget, self.config.budget_max)?;

        // Gate 5 — Rate limit (CRAWL-05): per-host GCRA on the target authority
        let auth_str = authority(&base_url)
            .unwrap_or_else(|| base_url.host_str().unwrap_or("unknown").to_string());
        self.config.rate_limiter.wait(&auth_str).await;

        // Digest × multipart incompatibility (UPLOAD-05): the diqwest 401 replay cannot re-send a
        // consumed multipart body. Refuse explicitly rather than emit a corrupt request. `state_for`
        // returns "digest" only for a Digest identity ON its authenticated origin (off-origin sends
        // carry no credentials and are unaffected). This gate runs AFTER the safety gates, so a
        // denied-by-scope/method/etc. upload is still neutral; and it is a hard error, not a send.
        if identity.auth_ctx.state_for(&base_url) == "digest" {
            return Err(HarnessError::Request(anyhow::anyhow!(
                "multipart upload is unsupported with HTTP Digest auth: the multipart body cannot \
                 be replayed on the 401 challenge (use Bearer/API-key/cookie/Basic instead)"
            )));
        }

        // Gate 6 — Build the multipart body: text parts + in-memory `Part::bytes` file parts.
        // reqwest owns the random boundary; we NEVER record it (RT:MAJOR-3).
        let mut form = reqwest::multipart::Form::new();
        for (k, v) in text_fields {
            form = form.text(k.to_string(), v.to_string());
        }
        for f in files {
            let part = reqwest::multipart::Part::bytes(f.content.clone())
                .file_name(f.filename.clone())
                .mime_str(&f.mime)
                .map_err(|e| HarnessError::Request(anyhow::anyhow!("bad part MIME: {e}")))?;
            form = form.part(f.field.clone(), part);
        }
        let rb = identity.client.post(base_url.as_str()).multipart(form);

        // Gate 7 — Send via the supplied identity's auth context (SEC-02 enforced inside send()).
        let response = identity
            .auth_ctx
            .send(rb, &base_url)
            .await
            .map_err(HarnessError::Request)?;

        let status = response.status().as_u16();
        let headers = retain_headers(&response);
        let final_url = response.url().to_string();
        #[cfg(feature = "h2probe")]
        let version = format!("{:?}", response.version());
        let (body, end) = read_capped_body(response).await;
        let request = build_multipart_repr_request("POST", &base_url, identity, text_fields, files);

        Ok(HarnessResult {
            status,
            body,
            end,
            request,
            headers,
            final_url,
            #[cfg(feature = "h2probe")]
            version,
        })
    }

    /// The harness's primary (owner) identity — the one `inject`/`observe` use by default.
    ///
    /// Exposed so multi-identity detectors (IDOR) can replay a candidate under the *owner*
    /// identity via [`Harness::replay_as`] without duplicating the identity plumbing.
    pub fn owner(&self) -> &Identity {
        &self.identity
    }

    /// Replay a candidate's **original concrete request verbatim** under `identity` — no payload
    /// substitution (cross-identity IDOR replay, IDOR-01/02).
    ///
    /// Unlike [`Harness::inject`], the candidate's `url` is GETed exactly as observed (the id at
    /// the locus is *not* overwritten), so the same object is fetched under each identity. Runs the
    /// same gates as inject in order: scope (1) → method (2) → destructive (3) → budget (4) →
    /// rate (5). **Read-only default (IDOR-03)**: replay only ever issues a GET; a non-GET
    /// candidate is denied by the method gate unless `allow_destructive`, so a POST candidate is
    /// rejected with `MethodDenied` and never sent.
    pub async fn replay_as(
        &self,
        identity: &Identity,
        candidate: &Candidate,
    ) -> Result<HarnessResult, HarnessError> {
        let base_url = Url::parse(&candidate.url)
            .map_err(|e| HarnessError::Request(anyhow::anyhow!("invalid candidate URL: {e}")))?;

        // Gate 1 — Scope check (SEC-01 / SEC-03)
        if !self.config.scope.in_scope(&base_url) {
            return Err(HarnessError::OutOfScope(candidate.url.clone()));
        }
        let base_url = self.without_foreign_user_info(base_url);

        // Gate 2 — Method gate (SEC-04 / IDOR-03): replay is GET-only; non-GET denied unless allowed
        let method_upper = candidate.method.to_uppercase();
        if !self.config.allow_destructive && DESTRUCTIVE_METHODS.contains(&method_upper.as_str()) {
            return Err(HarnessError::MethodDenied {
                method: candidate.method.clone(),
            });
        }

        // Gate 3 — Destructive URL filter (SEC-04)
        if is_destructive(&base_url, &self.config.destructive_blocklist) {
            return Err(HarnessError::DestructiveUrl(candidate.url.clone()));
        }

        // Gate 4 — Budget (ENGINE-03)
        try_spend(&self.config.budget, self.config.budget_max)?;

        // Gate 5 — Rate limit (CRAWL-05)
        let auth_str = authority(&base_url)
            .unwrap_or_else(|| base_url.host_str().unwrap_or("unknown").to_string());
        self.config.rate_limiter.wait(&auth_str).await;

        // Read-only GET of the verbatim URL via the supplied identity (SEC-02 inside send()).
        let rb = identity.client.get(base_url.as_str());
        let response = identity
            .auth_ctx
            .send(rb, &base_url)
            .await
            .map_err(HarnessError::Request)?;

        let status = response.status().as_u16();
        let headers = retain_headers(&response);
        let final_url = response.url().to_string();
        #[cfg(feature = "h2probe")]
        let version = format!("{:?}", response.version());
        let (body, end) = read_capped_body(response).await;
        let request = build_repr_request("GET", &base_url, identity, None, FORM_CONTENT_TYPE);

        Ok(HarnessResult {
            status,
            body,
            end,
            request,
            headers,
            final_url,
            #[cfg(feature = "h2probe")]
            version,
        })
    }

    /// Replay a candidate verbatim under `identity`, GET-only, drawing from a **reserved budget
    /// partition** (`enum_budget`) instead of the shared detect budget (BOLA sibling enumeration,
    /// BOLA-02 / RT:MAJOR-1).
    ///
    /// Gate order and semantics are IDENTICAL to [`Harness::replay_as`] — scope (1) → method (2,
    /// GET-only) → destructive (3) → budget (4) → rate (5) — and every send still originates in this
    /// file, so send-monopoly (ENGINE-02 / REVIEW-03) holds. The ONLY difference is gate 4: the unit
    /// is spent from `enum_budget`, so an exhausted enumeration partition yields `BudgetExhausted`
    /// while the shared detect budget is left untouched (XSS / same-object IDOR cannot be starved).
    pub async fn replay_as_metered(
        &self,
        identity: &Identity,
        candidate: &Candidate,
        enum_budget: &EnumBudget,
    ) -> Result<HarnessResult, HarnessError> {
        let base_url = Url::parse(&candidate.url)
            .map_err(|e| HarnessError::Request(anyhow::anyhow!("invalid candidate URL: {e}")))?;

        // Gate 1 — Scope check (SEC-01 / SEC-03)
        if !self.config.scope.in_scope(&base_url) {
            return Err(HarnessError::OutOfScope(candidate.url.clone()));
        }
        let base_url = self.without_foreign_user_info(base_url);

        // Gate 2 — Method gate (SEC-04 / IDOR-03): GET-only; non-GET denied unless allowed
        let method_upper = candidate.method.to_uppercase();
        if !self.config.allow_destructive && DESTRUCTIVE_METHODS.contains(&method_upper.as_str()) {
            return Err(HarnessError::MethodDenied {
                method: candidate.method.clone(),
            });
        }

        // Gate 3 — Destructive URL filter (SEC-04)
        if is_destructive(&base_url, &self.config.destructive_blocklist) {
            return Err(HarnessError::DestructiveUrl(candidate.url.clone()));
        }

        // Gate 4 — Budget (ENGINE-03): spend from the RESERVED enumeration partition, never the
        // shared detect budget (RT:MAJOR-1). A denial here is neutral (no request sent).
        try_spend(&enum_budget.budget, enum_budget.budget_max)?;

        // Gate 5 — Rate limit (CRAWL-05)
        let auth_str = authority(&base_url)
            .unwrap_or_else(|| base_url.host_str().unwrap_or("unknown").to_string());
        self.config.rate_limiter.wait(&auth_str).await;

        // Read-only GET of the verbatim URL via the supplied identity (SEC-02 inside send()).
        let rb = identity.client.get(base_url.as_str());
        let response = identity
            .auth_ctx
            .send(rb, &base_url)
            .await
            .map_err(HarnessError::Request)?;

        let status = response.status().as_u16();
        let headers = retain_headers(&response);
        let final_url = response.url().to_string();
        #[cfg(feature = "h2probe")]
        let version = format!("{:?}", response.version());
        let (body, end) = read_capped_body(response).await;
        let request = build_repr_request("GET", &base_url, identity, None, FORM_CONTENT_TYPE);

        Ok(HarnessResult {
            status,
            body,
            end,
            request,
            headers,
            final_url,
            #[cfg(feature = "h2probe")]
            version,
        })
    }

    /// Re-observe a URL with a gated, read-only GET (ENGINE-04b re-observation pass).
    ///
    /// Used by the stored-XSS pass to re-fetch surface pages **through the harness** so the
    /// send-monopoly invariant (ENGINE-02 / REVIEW-03) still holds: detectors never touch
    /// reqwest directly. This honors the same safety gates as `inject`, in order:
    /// scope (1) → destructive-URL (3) → budget (4) → rate-limit (5). The method gate (2) is
    /// not applicable because `observe` only ever issues a GET.
    pub async fn observe(&self, url: &str) -> Result<HarnessResult, HarnessError> {
        let base_url = Url::parse(url)
            .map_err(|e| HarnessError::Request(anyhow::anyhow!("invalid observe URL: {e}")))?;

        // Gate 1 — Scope check (SEC-01 / SEC-03)
        if !self.config.scope.in_scope(&base_url) {
            return Err(HarnessError::OutOfScope(url.to_string()));
        }
        let base_url = self.without_foreign_user_info(base_url);

        // Gate 3 — Destructive URL filter (SEC-04)
        if is_destructive(&base_url, &self.config.destructive_blocklist) {
            return Err(HarnessError::DestructiveUrl(url.to_string()));
        }

        // Gate 4 — Budget (ENGINE-03)
        try_spend(&self.config.budget, self.config.budget_max)?;

        // Gate 5 — Rate limit (CRAWL-05)
        let auth_str = authority(&base_url)
            .unwrap_or_else(|| base_url.host_str().unwrap_or("unknown").to_string());
        self.config.rate_limiter.wait(&auth_str).await;

        // GET via auth context (SEC-02 enforced inside send()).
        let rb = self.identity.client.get(base_url.as_str());
        let response = self
            .identity
            .auth_ctx
            .send(rb, &base_url)
            .await
            .map_err(HarnessError::Request)?;

        let status = response.status().as_u16();
        let headers = retain_headers(&response);
        let final_url = response.url().to_string();
        #[cfg(feature = "h2probe")]
        let version = format!("{:?}", response.version());
        let (body, end) = read_capped_body(response).await;
        let request = build_repr_request("GET", &base_url, &self.identity, None, FORM_CONTENT_TYPE);

        Ok(HarnessResult {
            status,
            body,
            end,
            request,
            headers,
            final_url,
            #[cfg(feature = "h2probe")]
            version,
        })
    }

    /// **MULTISTEP-02** — auth-transition-only login-replay orchestrator (destructive-gated,
    /// metered, bounded by the AUTH-06 `ReloginGuard` DISCIPLINE). Routes TWO existing-door calls
    /// through [`Harness::inject_as_gated`] — the IDENTICAL `scope → method → destructive → budget
    /// → rate` chain — NOT a new send-class, NOT a widening of `inject_json_read`
    /// ([RT:replay-flow-door-shape]):
    ///
    /// 1. **GET-login-page** — a read-locus `Candidate` (`GET`, `QueryParam("_evo_replay")`)
    ///    through `inject_as_gated(.., enforce_method_gate=true, Some(witness_budget))`. The
    ///    benign `_evo_replay` self-marker is appended to the login URL (harmless for form parsing).
    /// 2. **parse** — `crate::login::parse_form` (pub(crate)) on the GET response body, merging
    ///    the configured credentials.
    /// 3. **POST-creds** — a `FormField` `Candidate` (password field injectable, other fields
    ///    frozen at their parsed values) through `inject_as_gated(.., enforce_method_gate=true,
    ///    Some(witness_budget))`. The POST is method-gated (gate 2): without `--allow-destructive`
    ///    it is denied neutrally (`MethodDenied`, no request leaves, budget intact).
    ///
    /// **Auth-transition-only** ([RT:replay-flow-not-generalizable]): establishes pre-probe session
    /// state. P71 privileged-step probes use the EXISTING `inject_*` doors with the baseline-
    /// authenticated identity — NOT this method. Both steps spend the supplied `witness_budget`
    /// (a reserved `EnumBudget` partition, [RT:observe-budget-free] option 2) so login-replay can
    /// never starve the shared detect budget. Returns a [`ReplayFlowResult`] recording both steps'
    /// gate outcomes + the `authenticated` heuristic.
    #[cfg(feature = "multistep")]
    pub async fn replay_flow(
        &self,
        identity: &Identity,
        login: &crate::login::FormLogin,
        witness_budget: &EnumBudget,
    ) -> Result<ReplayFlowResult, HarnessError> {
        // Step 1 — GET the login page via a read-locus candidate through inject_as_gated.
        let get_candidate = Candidate {
            method: "GET".to_string(),
            url: login.login_url.clone(),
            locus: Locus::QueryParam("_evo_replay".to_string()),
            endpoint_template: login.login_url.clone(),
        };
        let get_result = self
            .inject_as_gated(identity, &get_candidate, "", true, Some(witness_budget))
            .await;

        let get_resp = match get_result {
            Ok(r) => r,
            Err(e) => {
                // Gate denied on the GET step — record + short-circuit (POST never attempted).
                return Ok(ReplayFlowResult {
                    get_login_page: Err(e),
                    post_credentials: None,
                    authenticated: false,
                });
            }
        };

        // Step 2 — parse the form in-tree (pub(crate) login::parse_form).
        let base = Url::parse(&login.login_url).map_err(|e| {
            HarnessError::Request(anyhow::anyhow!("invalid login_url for replay_flow: {e}"))
        })?;
        let parsed = crate::login::parse_form(&get_resp.body, &base, login);

        // Step 3 — POST creds via a FormField candidate through inject_as_gated. The password field
        // is the injectable `field` (payload = password); all other fields are frozen at their
        // parsed values (username + hidden CSRF tokens).
        let pass_field = login.pass_field.clone();
        let controls = parsed
            .fields
            .into_iter()
            .map(|(name, value)| crate::surface::Input { name, kind: String::new(), value: Some(value), placeholder: None })
            .collect();
        let post_candidate = Candidate {
            method: parsed.method.clone(),
            url: parsed.action.clone(),
            locus: Locus::FormField {
                field: pass_field,
                controls,
            },
            endpoint_template: parsed.action.clone(),
        };
        let post_result = self
            .inject_as_snap(
                identity,
                &post_candidate,
                &login.password,
                true,
                Some(witness_budget),
                &mut None,
                Some(&login.user_field),
            )
            .await;

        // Adapted login_succeeded heuristic on the HarnessResult (final_url + status). The harness
        // records the FINAL url after redirects + the final status, so the redirect-detection part
        // of login_succeeded is subsumed: success = final_url is NOT a login page + status is 2xx.
        let authenticated = match &post_result {
            Ok(r) => {
                !crate::login::is_login_location(&r.final_url) && (200..300).contains(&r.status)
            }
            Err(_) => false,
        };

        Ok(ReplayFlowResult {
            get_login_page: Ok(get_resp),
            post_credentials: Some(post_result),
            authenticated,
        })
    }

    /// **RACE-01** — issue **K concurrent** state-changing sends by driving K borrows of `&self`
    /// through [`futures::future::join_all`], each routing through the EXISTING private
    /// [`Harness::inject_as_gated`] 7-gate chain (scope → method → destructive → budget → rate →
    /// send). **No new egress door, no new send-class** — the concurrent sibling of
    /// [`Harness::replay_flow`] (`join_all` instead of sequential). reqwest opens K distinct
    /// HTTP/1.1 connections natively for K concurrent requests (uncapped pool), so the naive burst
    /// genuinely overlaps without a second egress (`[FORK:race-burst-mechanism]`).
    ///
    /// The K sends are distributed **round-robin** over `identities` (FORK 2 Option A): with ≥2
    /// supplied identities the branches carry DISTINCT `auth_ctx`/cookie jars (defeats per-session
    /// serialization false-negatives, MA-3); an empty slice falls back to `self.identity` (a
    /// single-identity burst — the caller reports the `Degraded` session-lock note via
    /// [`crate::detect::race::race_burst_degraded`]).
    ///
    /// Both the burst AND the `warm` connection-warming reads meter the reserved `race_budget`
    /// (an [`EnumBudget`] partition, [`crate::detect::race::RaceBudgets`]) at gate 4 — they can NEVER
    /// decrement the shared detect budget (`ScanConfig::budget`), so a burst cannot starve the
    /// XSS/IDOR/injection oracles (non-starvation, red-team MI-4). Warming issues `warm`
    /// non-destructive `GET` reads to the candidate URL through the SAME gate chain (connection-setup
    /// skew defence, FP-mode c); budget-exhaustion stops warming neutrally.
    ///
    /// The state-changing burst is **method-gated** (gate 2): a destructive `POST` is denied
    /// (`MethodDenied`, no request leaves, budget intact) unless `--allow-destructive` — so the burst
    /// is `PolicyBlocked`, never a false clean (MI-2). Returns one [`RaceResponse`] per branch
    /// (`Instant` = runtime evidence only, never asserted — MI-3).
    #[cfg(feature = "race")]
    pub async fn race_burst(
        &self,
        identities: &[Arc<Identity>],
        candidate: &Candidate,
        payload: &str,
        k: usize,
        warm: usize,
        race_budget: &EnumBudget,
    ) -> Vec<RaceResponse> {
        // NEGATIVE CONTROL (SEC-16 / MA-1): the recursive send-monopoly scan EXEMPTS harness.rs, so
        // the NEW `race_burst`-body-scoped assertion (`tests/sec_regression.rs`) is the only guard on
        // this method. This `#[cfg(feature = "test-bypass")]` direct-client construction lets that
        // body-scan FIRE under `--features test-bypass`, proving it is not vacuous. Never compiled in
        // production/regular builds.
        #[cfg(feature = "test-bypass")]
        let _race_burst_bypass = reqwest::Client::new();

        // Round-robin identity picker: the supplied slice (distinct auth contexts) or, when empty,
        // the harness's own identity (single-identity burst — caller flags Degraded).
        let pick = |i: usize| -> &Identity {
            if identities.is_empty() {
                &self.identity
            } else {
                &identities[i % identities.len()]
            }
        };

        // Connection warming (FP-mode c): a few inconsequential GET reads through the gate, metered
        // against the reserved race_budget (NOT the detect budget). GET is non-destructive so it
        // passes gate 2 regardless of `--allow-destructive`. Budget-exhaust ⇒ stop warming neutrally.
        for i in 0..warm {
            let warm_candidate = Candidate {
                method: "GET".to_string(),
                url: candidate.url.clone(),
                locus: Locus::QueryParam("_evo_warm".to_string()),
                endpoint_template: candidate.endpoint_template.clone(),
            };
            if let Err(HarnessError::BudgetExhausted) = self
                .inject_as_gated(pick(i), &warm_candidate, "", true, Some(race_budget))
                .await
            {
                break;
            }
        }

        // The burst: K borrows of &self driven concurrently within THIS future (no task spawn, no
        // 'static requirement). Each branch routes through the EXISTING inject_as_gated — no new door.
        let futs = (0..k).map(|i| {
            let identity = pick(i);
            async move {
                let started = std::time::Instant::now();
                let result = self
                    .inject_as_gated(identity, candidate, payload, true, Some(race_budget))
                    .await;
                RaceResponse {
                    started,
                    identity_label: identity.label.clone(),
                    result,
                }
            }
        });
        futures::future::join_all(futs).await
    }

    /// **H2DESYNC-03** — a bounded rapid-reset resilience burst: the h2 reset-storm TWIN of the v14
    /// race-family burst primitive (RACE-01 precedent). Drives `k` borrows of `&self` through the
    /// EXISTING private
    /// [`Harness::inject_as_gated`] gate chain via [`futures::future::join_all`] — **NO new egress
    /// door, NO new send-class, NO raw h2 codec**. Single connection: every branch reuses
    /// `self.identity` (no identity fan-out), so reqwest pools the concurrent h2 streams onto ONE
    /// connection. `k` is hard-capped in
    /// [`crate::detect::h2desync::knobs::RapidResetKnobs`] (~5-10) — NEVER a flood.
    ///
    /// Two modes:
    /// - `cancel = true` (the RESET STORM): each of the `k` concurrent sends runs for at most
    ///   [`storm_open_window`] (at least 2 ms, more on a busy host: 20 times the lag of the runtime
    ///   measured just before, at most 250 ms), long enough for the h2 stream to reach the server, then is
    ///   ABANDONED: the timeout drops the in-flight send future. A future-drop cancels the in-flight
    ///   h2 request, which reqwest/h2 surfaces on the wire as `RST_STREAM`. No response is measured
    ///   (the storm IS the perturbation). Returns an empty vec.
    /// - `cancel = false` (a COMPLETED measurement burst): `k` concurrent sends run to completion,
    ///   each reduced to a [`RapidResetSample`] (`errored` + wall-clock `latency_ms`, runtime evidence
    ///   fed to the PURE contract only — never asserted directly, MI-3).
    ///
    /// Both modes meter the RESERVED `budget` partition
    /// ([`crate::detect::h2desync::budget::RapidResetBudget`]) at gate 4 — they can NEVER decrement the
    /// shared detect budget (`ScanConfig::budget`), so the burst cannot starve the XSS/IDOR/injection
    /// oracles (non-starvation). GET is non-destructive so gate 2 passes; the DETECTOR enforces the
    /// `--allow-destructive` policy BEFORE ever calling this (a reset storm is destructive-gated ⇒
    /// `PolicyBlocked`).
    #[cfg(feature = "h2probe")]
    pub async fn rapid_reset_burst(
        &self,
        candidate: &Candidate,
        k: usize,
        cancel: bool,
        budget: &EnumBudget,
    ) -> Vec<RapidResetSample> {
        // NEGATIVE CONTROL (SEC-18 / MA-1): the recursive send-monopoly scan EXEMPTS harness.rs, so
        // the `rapid_reset_burst`-body-scoped assertion (`tests/sec_regression.rs`) is the only guard
        // on this method. This `#[cfg(feature = "test-bypass")]` direct-client construction lets that
        // body-scan FIRE under `--features test-bypass`, proving it is not vacuous. Never compiled in
        // production/regular builds.
        #[cfg(feature = "test-bypass")]
        let _rapid_reset_bypass = reqwest::Client::new();

        if cancel {
            // The reset storm: k concurrent sends, each given a short bounded time to reach the
            // server (a single poll returns `Pending` before the HEADERS are written, so most
            // streams never opened), then dropped (future-drop ⇒ RST_STREAM). No response is awaited
            // beyond that moment. No raw frame control — the drop IS the cancel primitive.
            // The window follows the load of the host (measured right before): a fixed 2 ms left
            // streams on a busy host unwritten when they were dropped, a weaker storm than asked.
            let window = storm_open_window(runtime_lag().await, storm_window_floor());
            let storm = (0..k).map(|_| async move {
                let send = self.inject_as_gated(&self.identity, candidate, "", true, Some(budget));
                let _ = tokio::time::timeout(window, send).await;
            });
            futures::future::join_all(storm).await;
            return Vec::new();
        }

        // A completed measurement burst: k concurrent sends to completion, reduced to the oracle
        // signal (transport error + wall-clock latency).
        let futs = (0..k).map(|_| async move {
            let started = std::time::Instant::now();
            let result = self
                .inject_as_gated(&self.identity, candidate, "", true, Some(budget))
                .await;
            RapidResetSample {
                errored: result.is_err(),
                latency_ms: started.elapsed().as_millis() as u64,
            }
        });
        futures::future::join_all(futs).await
    }

    /// `url` without its user info, unless that is what the user gave with the seed (`Scope` knows it).
    /// reqwest sends user info as Basic credentials, so an address of the target (`http://a:b@host/`)
    /// could choose the login of a request. Applied after gate 1, which judges the address as found.
    fn without_foreign_user_info(&self, mut url: Url) -> Url {
        if !self.config.scope.has_seed_user_info(&url) {
            // Both fail only for an address without a host, which gate 1 refused.
            let _ = url.set_username("");
            let _ = url.set_password(None);
        }
        url
    }

    /// Build the request builder and (possibly modified) URL for a given locus + payload.
    fn build_request(
        &self,
        identity: &Identity,
        base_url: &Url,
        candidate: &Candidate,
        payload: &str,
        fields: &[(&str, &str)],
    ) -> Result<(Url, reqwest::RequestBuilder, Option<String>), HarnessError> {
        match &candidate.locus {
            Locus::QueryParam(name) => {
                let url = url_with_param(base_url, name, payload);
                let rb = identity.client.request(reqwest_method(candidate)?, url.as_str());
                Ok((url, rb, None))
            }

            Locus::PathSegment(idx) => {
                let mut url = base_url.clone();
                let segs: Vec<String> = url
                    .path_segments()
                    .map(|it| it.map(str::to_string).collect())
                    .unwrap_or_default();

                let mut new_segs = segs;
                if *idx < new_segs.len() {
                    new_segs[*idx] = payload.to_string();
                }
                url.set_path(&format!("/{}", new_segs.join("/")));

                let rb = identity.client.request(reqwest_method(candidate)?, url.as_str());
                Ok((url, rb, None))
            }

            Locus::FormField { .. } => {
                let mut url = base_url.clone();
                let method = reqwest_method(candidate)?;
                if method == reqwest::Method::GET {
                    // A GET form sends its fields in the query, as a browser does: the query of the
                    // action is replaced and there is no body.
                    url.query_pairs_mut().clear().extend_pairs(fields);
                    let rb = identity.client.get(url.as_str());
                    return Ok((url, rb, None));
                }
                // The report shows this same text: the body as it was sent.
                let body = urlencoded(fields);
                let rb = identity
                    .client
                    .request(method, url.as_str())
                    .header("content-type", FORM_CONTENT_TYPE)
                    .body(body.clone());
                Ok((url, rb, Some(body)))
            }

            #[cfg(feature = "proto")]
            Locus::JsonBody { base, path } => {
                // JSON body: inject the payload at the object-key path, send via .body(String) +
                // an explicit content-type header (no reqwest `json` feature → default graph intact).
                let url = base_url.clone();
                let body = inject_json_at_path(base, path, payload)?;
                // The method of the candidate (`wire_method`): a PUT-only endpoint is never sent a POST.
                let rb = identity
                    .client
                    .request(reqwest_method(candidate)?, url.as_str())
                    .header("content-type", "application/json")
                    .body(body.clone());
                Ok((url, rb, Some(body)))
            }

            #[cfg(feature = "inject")]
            Locus::Header { name } => {
                // Inject the payload as the value of a named request header on an otherwise-
                // unmodified GET (INJ-02, HDR-01). Reuses the EXISTING send() door: the returned
                // RequestBuilder flows through the SAME `identity.auth_ctx.send()` at gate 7 as every
                // other locus — no new send method, no new send token. An invalid header name/value
                // surfaces neutrally at send time (build error → no bytes leave; gates already passed).
                let url = base_url.clone();
                let rb = identity
                    .client
                    .request(reqwest_method(candidate)?, url.as_str())
                    .header(name, payload);
                Ok((url, rb, None))
            }

            #[cfg(feature = "oast")]
            Locus::XmlBody { .. } => {
                // Send the injected payload as a raw XML request body (XXE external-entity, P51).
                // POST with an XML content-type through the EXISTING send() door — no new send method
                // or token; the SAME gate chain + `identity.auth_ctx.send()` apply. `base` is kept on
                // the candidate for re-issuability; the injected `payload` IS the XML document body.
                let url = base_url.clone();
                let rb = identity
                    .client
                    .post(url.as_str())
                    .header("content-type", "application/xml")
                    .body(payload.to_string());
                Ok((url, rb, Some(payload.to_string())))
            }

            #[cfg(any(feature = "proto-soap", feature = "proto-grpcweb"))]
            Locus::ProtoBody {
                content_type,
                headers,
                ..
            } => {
                // Send the injected payload as a raw POST body with a caller-chosen content-type + an
                // already-allowlisted header set (SOAPAction / x-grpc-web), through the EXISTING
                // send() door — no new send method or token; the SAME gate chain +
                // `identity.auth_ctx.send()` apply. `base` is kept on the candidate for
                // re-issuability; the injected `payload` IS the request body ([RT:door]).
                let url = base_url.clone();
                let mut rb = identity
                    .client
                    .post(url.as_str())
                    .header("content-type", content_type.as_str())
                    .body(payload.to_string());
                for (name, value) in headers {
                    rb = rb.header(name.as_str(), value.as_str());
                }
                Ok((url, rb, Some(payload.to_string())))
            }
        }
    }
}

/// Whether `candidate` sends exactly one GraphQL **query** document by POST: a JSON body of the two
/// keys `query` and `variables` whose `query` is a single `query` operation (no mutation,
/// subscription, fragment, second operation, comment or string literal). Such a request is read-safe
/// (§9.5), so it needs no `--allow-destructive`; anything else, a write method included, is judged by
/// the method gate as before. The document is checked on the body AS BUILT — `base` with `path` and
/// `payload` applied (security-2-8), the same body `inject_json_at_path` would send — not trusted
/// from the caller, so a hand-built candidate cannot pass a write off as a query by putting one in
/// `base` while `path`/`payload` inject something else.
#[cfg(feature = "proto")]
fn is_graphql_query_request(candidate: &Candidate, payload: &str) -> bool {
    let Locus::JsonBody { base, path } = &candidate.locus else { return false };
    if wire_method(candidate) != "POST" {
        return false;
    }
    let Ok(built) = inject_json_at_path(base, path, payload) else { return false };
    let Ok(serde_json::Value::Object(body)) = serde_json::from_str::<serde_json::Value>(&built) else { return false };
    let (2, Some(serde_json::Value::String(query)), Some(serde_json::Value::Object(_))) =
        (body.len(), body.get("query"), body.get("variables"))
    else {
        return false;
    };
    is_single_query_document(query)
}

/// One `query` operation and nothing else: names, variables, `:`, `!`, `,`, brackets and braces only;
/// the braces open once and close at the very end.
#[cfg(feature = "proto")]
fn is_single_query_document(doc: &str) -> bool {
    let doc = doc.trim();
    let Some(rest) = doc.strip_prefix("query") else { return false };
    if !rest.starts_with(|c: char| c == '(' || c == '{' || c.is_whitespace()) {
        return false;
    }
    if !doc.chars().all(|c| c.is_ascii_alphanumeric() || c.is_ascii_whitespace() || "_$:!,()[]{}".contains(c)) {
        return false;
    }
    if doc.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_')).any(|t| matches!(t, "mutation" | "subscription" | "fragment")) {
        return false;
    }
    let (mut depth, mut parens) = (0i32, 0i32);
    for (i, c) in doc.char_indices() {
        match c {
            '{' => depth += 1,
            '}' => {
                depth -= 1;
                // the braces close only at the end of the document
                if depth < 0 || (depth == 0 && i + 1 != doc.len()) {
                    return false;
                }
            }
            '(' => parens += 1,
            ')' => parens -= 1,
            _ => {}
        }
        if parens < 0 {
            return false;
        }
    }
    depth == 0 && parens == 0 && doc.ends_with('}')
}

/// The method that goes on the wire for `candidate`, upper-cased, and the one the method gate and
/// the reported request use, so the gate judges what is sent and the report shows what was sent.
///
/// POST, PUT, PATCH and DELETE are sent as themselves at every locus: an API that accepts only PUT
/// must receive a PUT, and a form built with `method="put"` sends a PUT (the crawler records a page's
/// form with such a method as GET, as a browser submits it). Any other method is a read.
/// Where the locus decides the method, the locus wins: XML and proto bodies are POST by protocol,
/// and a JSON body with a read method is sent as POST, as before (the gate then judges POST). At
/// every other locus a read method is a GET (a GET form sends its fields in the query).
pub(crate) fn wire_method(candidate: &Candidate) -> String {
    let method = candidate.method.to_uppercase();
    let write = DESTRUCTIVE_METHODS.contains(&method.as_str());
    match &candidate.locus {
        #[cfg(feature = "oast")]
        Locus::XmlBody { .. } => "POST".to_string(),
        #[cfg(any(feature = "proto-soap", feature = "proto-grpcweb"))]
        Locus::ProtoBody { .. } => "POST".to_string(),
        #[cfg(feature = "proto")]
        Locus::JsonBody { .. } if !write => "POST".to_string(),
        _ if write => method,
        _ => "GET".to_string(),
    }
}

/// [`wire_method`] as the `reqwest` type.
fn reqwest_method(candidate: &Candidate) -> Result<reqwest::Method, HarnessError> {
    reqwest::Method::from_bytes(wire_method(candidate).as_bytes())
        .map_err(|e| HarnessError::Request(anyhow::anyhow!("invalid method: {e}")))
}

/// The content type of the body that `locus` sends, as shown in the reported request.
fn body_content_type(locus: &Locus) -> String {
    match locus {
        #[cfg(feature = "proto")]
        Locus::JsonBody { .. } => "application/json".to_string(),
        #[cfg(feature = "oast")]
        Locus::XmlBody { .. } => "application/xml".to_string(),
        #[cfg(any(feature = "proto-soap", feature = "proto-grpcweb"))]
        Locus::ProtoBody { content_type, .. } => content_type.clone(),
        _ => FORM_CONTENT_TYPE.to_string(),
    }
}

/// Headers whose value the report shows: none of them carries a credential. Any other header that a
/// probe injects (a forged token, a cookie) is named with the value `REDACTED`.
const SHOWN_HEADERS: [&str; 6] = ["content-length", "host", "x-forwarded-host", "origin", "soapaction", "x-grpc-web"];

/// The headers, besides the content type, that the request carried and the report names: the zero
/// length of a write without a body, the injected header, the protocol headers (see
/// [`SHOWN_HEADERS`]).
fn sent_headers(candidate: &Candidate, payload: &str, empty_write: bool) -> Vec<(String, String)> {
    let mut out = Vec::new();
    if empty_write {
        out.push(("Content-Length".to_string(), "0".to_string()));
    }
    match &candidate.locus {
        #[cfg(feature = "inject")]
        Locus::Header { name } => out.push((name.clone(), payload.to_string())),
        #[cfg(any(feature = "proto-soap", feature = "proto-grpcweb"))]
        Locus::ProtoBody { headers, .. } => out.extend(headers.iter().cloned()),
        _ => {}
    }
    let _ = payload; // only a header locus uses it
    for (name, value) in &mut out {
        if !SHOWN_HEADERS.contains(&name.to_ascii_lowercase().as_str()) {
            *value = "REDACTED".to_string();
        }
    }
    out
}

/// The fields that a form candidate sends, in order: the tested one with the payload, then the other
/// controls as [`sent_value`] decides. Empty for every other locus.
///
/// When the tested field itself has a blocked name, the request may do what the name says: the others
/// are then all sent, empty, so that it carries neither the id nor the token of a real object.
// ponytail: every request judges every field again (0.2 s for 20,000 fields); keep the decision next to
// the shared list if such forms matter.
fn form_fields<'a>(
    locus: &'a Locus,
    payload: &'a str,
    configured: Option<&str>,
    blocklist: &[String],
) -> Vec<(&'a str, &'a str)> {
    let Locus::FormField { field, controls } = locus else {
        return Vec::new();
    };
    let all_empty = has_blocked_word(field, blocklist);
    let others = controls.iter().filter(|c| !c.name.is_empty() && c.name != *field).filter_map(|c| {
        let value = c.value.as_deref().unwrap_or_default();
        let sent = if configured == Some(c.name.as_str()) {
            Some(value)
        } else if all_empty {
            Some("")
        } else {
            sent_value(&c.name, value, &c.kind, blocklist)
        };
        sent.map(|v| (c.name.as_str(), v))
    });
    std::iter::once((field.as_str(), payload)).chain(others).collect()
}

/// The value to send for a form field that is not tested; `None` leaves the field out. `kind` is the
/// control's type, empty where it is not known.
///
/// The recorded value is sent, because a page often needs it to answer at all. Two things are not:
/// a button, a box or a choice, which a browser sends only when it is clicked or set (the crawl does
/// not know which is), is empty; and a field with a blocked word must not make the form do what the
/// word says: a blocked name, and a button or box with a blocked value, is left out, because many
/// servers test only whether it is present, and any other blocked value is sent empty.
fn sent_value<'a>(name: &str, value: &'a str, kind: &str, blocklist: &[String]) -> Option<&'a str> {
    if has_blocked_word(name, blocklist) {
        return None;
    }
    let unset = matches!(kind, "submit" | "image" | "button" | "reset" | "checkbox" | "radio");
    // Name and value together, so that a word of the user such as `mode=wipe` counts as in a link.
    match (unset, has_blocked_word(&format!("{name}={value}"), blocklist)) {
        (true, true) => None,
        (false, false) => Some(value),
        _ => Some(""),
    }
}

/// [`sent_value`] for the functions that fill a whole form: their pairs have no kind.
fn sent_pairs<'a>(fields: &'a [(String, String)], blocklist: &[String]) -> Vec<(&'a str, &'a str)> {
    fields.iter().filter_map(|(k, v)| sent_value(k, v, "", blocklist).map(|v| (k.as_str(), v))).collect()
}

/// The address of a GET form as the browser builds it from `fields` (the query of the action is
/// replaced), without the payload: the address that the scope and the blocked words are applied to.
fn get_form_address(base_url: &Url, fields: &[(&str, &str)]) -> Url {
    let mut url = base_url.clone();
    // The tested field comes first.
    let pairs = fields.iter().enumerate().map(|(i, (k, v))| (*k, if i == 0 { "" } else { *v }));
    url.query_pairs_mut().clear().extend_pairs(pairs);
    url
}

/// `base` with `value` in its query parameter `name`, added when the address does not have it.
fn url_with_param(base: &Url, name: &str, value: &str) -> Url {
    let mut pairs: Vec<(String, String)> = base.query_pairs().into_owned().collect();
    if !pairs.iter().any(|(k, _)| k == name) {
        pairs.push((name.to_string(), String::new()));
    }
    for (_, v) in pairs.iter_mut().filter(|(k, _)| k == name) {
        *v = value.to_string();
    }
    let mut url = base.clone();
    url.query_pairs_mut().clear().extend_pairs(pairs);
    url
}

/// `base` with `fields` appended to its query (a read carries its form fields in the address).
fn url_with_fields(base: &Url, fields: &[(&str, &str)]) -> Url {
    let mut url = base.clone();
    url.query_pairs_mut().extend_pairs(fields);
    url
}

/// The HTTP client refuses a longer address (`http::Uri`), so such a request never leaves.
const MAX_ADDRESS_BYTES: usize = 65_534;
/// Most bytes of the recorded value of another field that a report shows.
const SHOWN_VALUE_BYTES: usize = 64 * 1024;
/// Most bytes of a form body that a report shows, unless the tested field alone is larger.
const SHOWN_FORM_BYTES: usize = 256 * 1024;

/// The body of a form that is too large to be reported as it was sent; `None` for every other form.
///
/// Each finding keeps its request, so one huge value of the target would be held once per finding. A
/// value over the limit is replaced by its size and never cut, because the redaction does not
/// recognise half a credential. The list ends at the first field that does not fit and names the
/// number left out. The first `tested` fields are always shown whole. `part` writes one field, `sep`
/// stands between two. No encoded body holds `[` or a space, so the notes cannot be taken for a value.
fn shown_form(fields: &[(&str, &str)], tested: usize, sep: &str, part: impl Fn(&str, &str) -> String) -> Option<String> {
    // An encoded byte takes at most three, a field two more for its separators.
    if fields.iter().map(|(k, v)| 3 * (k.len() + v.len()) + 2).sum::<usize>() <= SHOWN_VALUE_BYTES {
        return None;
    }
    let hidden = |i: usize, v: &str| i >= tested && v.len() > SHOWN_VALUE_BYTES;
    let mut parts: Vec<String> = Vec::with_capacity(fields.len());
    for (i, (k, v)) in fields.iter().enumerate() {
        parts.push(if hidden(i, v) { format!("{}[{} bytes not shown]", part(k, ""), v.len()) } else { part(k, v) });
    }
    let total = parts.iter().map(|p| p.len() + sep.len()).sum::<usize>() - sep.len();
    if total <= SHOWN_FORM_BYTES {
        let replaced = fields.iter().enumerate().any(|(i, (_, v))| hidden(i, v));
        return replaced.then(|| parts.join(sep));
    }
    let note = |left: usize| format!("[{left} more fields not shown]");
    let mut used = note(fields.len()).len();
    let fits = parts.iter().enumerate().take_while(|(i, p)| {
        used += p.len() + sep.len();
        *i < tested || used <= SHOWN_FORM_BYTES
    });
    let shown = fits.count();
    parts.truncate(shown);
    if shown < fields.len() {
        parts.push(note(fields.len() - shown));
    }
    Some(parts.join(sep))
}

/// `fields` as the body of a form.
fn urlencoded(fields: &[(&str, &str)]) -> String {
    url::form_urlencoded::Serializer::new(String::new()).extend_pairs(fields).finish()
}

const FORM_CONTENT_TYPE: &str = "application/x-www-form-urlencoded";

/// Inject `payload` into `base` at the object-key `path` (SEND-01): a JSON string value, unless the
/// existing leaf at `path` is a JSON number or boolean, in which case a `payload` that parses as one
/// is sent as that type instead (so a server that only accepts a typed leaf is tested).
///
/// Parses `base` as JSON, walks `path` creating intermediate objects when a key is absent, sets the
/// leaf, and reserializes. An empty path with `payload == SEND_BASE` sends `base` as it is
/// (unchanged); any other empty-path payload makes the whole body that payload, as a JSON string.
/// A parse error or a path that traverses a non-object yields `HarnessError::Request` — neutral,
/// since `build_request` runs only after the safety gates and a build error sends nothing.
#[cfg(feature = "proto")]
fn inject_json_at_path(base: &str, path: &[String], payload: &str) -> Result<String, HarnessError> {
    use serde_json::{Map, Value};
    if path.is_empty() {
        return Ok(if payload == SEND_BASE { base.to_string() } else { Value::String(payload.to_string()).to_string() });
    }
    let mut root: Value = serde_json::from_str(base)
        .map_err(|e| HarnessError::Request(anyhow::anyhow!("invalid base JSON body: {e}")))?;
    let mut cur = &mut root;
    for key in &path[..path.len() - 1] {
        if !cur.is_object() {
            return Err(HarnessError::Request(anyhow::anyhow!(
                "JSON path traverses a non-object at `{key}`"
            )));
        }
        cur = cur
            .as_object_mut()
            .expect("checked is_object")
            .entry(key.clone())
            .or_insert_with(|| Value::Object(Map::new()));
    }
    let leaf = &path[path.len() - 1];
    let obj = cur.as_object_mut().ok_or_else(|| {
        HarnessError::Request(anyhow::anyhow!(
            "JSON path parent is not an object at `{leaf}`"
        ))
    })?;
    // A leaf that holds a JSON number or boolean in `base` takes such a payload as one, so a server
    // that accepts only that type is tested; everywhere else the payload stays text.
    let value = match (obj.get(leaf), json_number(payload), payload.parse::<bool>()) {
        (Some(Value::Number(_)), Some(n), _) => Value::Number(n),
        (Some(Value::Bool(_)), _, Ok(flag)) => Value::Bool(flag),
        _ => Value::String(payload.to_string()),
    };
    obj.insert(leaf.clone(), value);
    serde_json::to_string(&root)
        .map_err(|e| HarnessError::Request(anyhow::anyhow!("reserialize JSON body: {e}")))
}

/// A payload that, with an empty path, sends the base body of a [`Locus::JsonBody`] as it is. No
/// text of a target equals it by chance: it starts with a NUL.
#[cfg(feature = "proto")]
pub const SEND_BASE: &str = "\0base";

/// `text` as a JSON number when it is one written the way serde_json writes it (`-1`, `-56.05`, `0`),
/// so the number sent reads the same as the text it replaces. `None` for `010`, `1e3`, `+1`, `NaN`.
#[cfg(feature = "proto")]
fn json_number(text: &str) -> Option<serde_json::Number> {
    let n: serde_json::Number = text.parse().ok()?;
    (n.to_string() == text).then_some(n)
}

/// `candidate` with every number of its JSON body written as text (`{"q":0}` becomes `{"q":"0"}`; a
/// cross-field body holds several), or `None` when the body holds no number at the probed leaf. Used
/// for the second attempt at a field whose server refused the number.
#[cfg(feature = "proto")]
pub fn with_text_numbers(candidate: &Candidate) -> Option<Candidate> {
    use serde_json::Value;
    fn textify(v: &mut Value) {
        match v {
            Value::Number(n) => *v = Value::String(n.to_string()),
            Value::Array(a) => a.iter_mut().for_each(textify),
            Value::Object(o) => o.values_mut().for_each(textify),
            _ => {}
        }
    }
    let Locus::JsonBody { base, path } = &candidate.locus else { return None };
    let mut root: Value = serde_json::from_str(base).ok()?;
    let mut leaf = &root;
    for key in path {
        leaf = leaf.as_object()?.get(key)?;
    }
    if !leaf.is_number() {
        return None;
    }
    textify(&mut root);
    let mut out = candidate.clone();
    out.locus = Locus::JsonBody { base: serde_json::to_string(&root).ok()?, path: path.clone() };
    Some(out)
}

/// The ONLY request headers a SOAP / gRPC-Web adapter may set through [`Harness::inject_proto`]
/// ([RT:door]). Compared case-insensitively; anything else is dropped at the door. `te:trailers` is
/// deliberately excluded (gRPC-Web over HTTP/1.1 does not use it, [RT:grpcweb-status]).
#[cfg(any(feature = "proto-soap", feature = "proto-grpcweb"))]
const PROTO_ALLOWED_HEADERS: &[&str] = &["soapaction", "x-grpc-web"];

/// Filter caller-supplied headers down to [`PROTO_ALLOWED_HEADERS`] (case-insensitive), preserving
/// the caller's original name/value casing for the ones that survive. Enforced at the door so no
/// arbitrary header can ride a SOAP/gRPC-Web send.
#[cfg(any(feature = "proto-soap", feature = "proto-grpcweb"))]
fn allowlist_proto_headers(headers: &[(String, String)]) -> Vec<(String, String)> {
    headers
        .iter()
        .filter(|(name, _)| PROTO_ALLOWED_HEADERS.contains(&name.to_ascii_lowercase().as_str()))
        .cloned()
        .collect()
}

/// Build a fully-redacted `ReproducibleRequest` for a completed injection.
///
/// Authorization headers are added as `REDACTED` when the identity has non-trivial
/// auth that was applied to this URL (state_for returns non-"unauthenticated").
/// The body is the one that was sent, except for a huge form, where a note stands for a value or for
/// the last fields (see [`shown_form`]): such a `curl` line cannot be replayed as it is. The recorded
/// values of a form (a token, a filled-in password) stay visible in it, and for a GET form in the
/// address: the user accepts credentials in findings, and the surface part of the report shows the
/// same values. `secretscan` withholds the credentials that it reports itself.
fn build_repr_request(
    method: &str,
    url: &Url,
    identity: &Identity,
    body: Option<String>,
    content_type: &str,
) -> ReproducibleRequest {
    build_repr_request_with(method, url, identity, body, content_type, &[])
}

/// [`build_repr_request`] with the further headers that were sent (see [`sent_headers`]).
fn build_repr_request_with(
    method: &str,
    url: &Url,
    identity: &Identity,
    body: Option<String>,
    content_type: &str,
    extra: &[(String, String)],
) -> ReproducibleRequest {
    let mut headers: Vec<(String, String)> = Vec::new();

    // Reflect auth if credentials were applied to this URL (SEC-02 state check)
    // the header names the credential really travels in; the values are never shown
    for name in identity.auth_ctx.credential_header_names(url) {
        headers.push((name, "REDACTED".to_string()));
    }
    if body.is_some() {
        headers.push(("Content-Type".to_string(), content_type.to_string()));
    }
    headers.extend_from_slice(extra);

    ReproducibleRequest::from_redacted(method, url.as_str(), headers, body)
}

/// Build a **multipart-aware**, semantic [`ReproducibleRequest`] (RT:MAJOR-3 / UPLOAD-01).
///
/// Records `Content-Type: multipart/form-data` (WITHOUT the random boundary), the text fields as
/// `k=v`, and each file as `file:<filename> (<len> bytes, <mime>)`. The reqwest boundary and raw
/// wire bytes NEVER appear, so for a fixed seed the repr is byte-identical across runs (UPLOAD-04).
/// Distinct from [`build_repr_request`], which hardcodes the urlencoded Content-Type — that one is
/// NOT reused for multipart.
fn build_multipart_repr_request(
    method: &str,
    url: &Url,
    identity: &Identity,
    text_fields: &[(&str, &str)],
    files: &[MultipartFile],
) -> ReproducibleRequest {
    let mut headers: Vec<(String, String)> = Vec::new();

    // Reflect auth if credentials were applied to this URL (SEC-02 state check).
    // the header names the credential really travels in; the values are never shown
    for name in identity.auth_ctx.credential_header_names(url) {
        headers.push((name, "REDACTED".to_string()));
    }
    // Semantic Content-Type — NO boundary token (the boundary is nondeterministic wire detail).
    headers.push((
        "Content-Type".to_string(),
        "multipart/form-data".to_string(),
    ));

    // Semantic body: text fields as `k=v`; each file summarized by name/len/mime — never its bytes.
    let line = |k: &str, v: &str| format!("{k}={v}");
    let mut lines: Vec<String> = match shown_form(text_fields, 0, "\n", line) {
        Some(shown) => vec![shown],
        None => text_fields.iter().map(|(k, v)| line(k, v)).collect(),
    };
    for f in files {
        lines.push(format!(
            "file:{} ({} bytes, {})",
            f.filename,
            f.content.len(),
            f.mime
        ));
    }
    let body = if lines.is_empty() {
        None
    } else {
        Some(lines.join("\n"))
    };

    ReproducibleRequest::from_redacted(method, url.as_str(), headers, body)
}

/// Response headers retained on every [`HarnessResult`] (RT:BLOCKER-1).
///
/// Only the four names below are kept, with lowercased names, so downstream oracles (Phase 16
/// fitness / redirect-following) can read the redirect target and content signals without
/// re-issuing a request. Values are copied verbatim; missing headers simply do not appear.
/// `set-cookie` may legitimately repeat, so all occurrences are retained in order.
fn retain_headers(response: &reqwest::Response) -> Vec<(String, String)> {
    // AUTHVULN-02 / [RT:hdr] / [RT:grpcweb-status]: RETAINED is a set of WHOLE-const cfg alternatives
    // (never element-cfg — a fn-local const is invisible to the `nm` cfg-coverage gate, so the
    // byte-unchanged proof rides on the behavior test below, which asserts each build's set exactly).
    // The DEFAULT build keeps EXACTLY the four v1 headers (byte-identical). `authvuln` additionally
    // retains the three CORS response headers the CORS oracle reads; `proto-grpcweb` additionally
    // retains `grpc-status`/`grpc-message` for trailers-only gRPC-Web errors (emitted as HTTP headers
    // under HTTP 200, no body trailer frame). The four cfg combinations compose so `authvuln` ×
    // `proto-grpcweb` is well-defined; each is a fully-materialized whole const (nm-safe).
    #[cfg(all(not(feature = "authvuln"), not(feature = "proto-grpcweb")))]
    const RETAINED: &[&str] = &["location", "set-cookie", "content-type", "content-length"];
    #[cfg(all(feature = "authvuln", not(feature = "proto-grpcweb")))]
    const RETAINED: &[&str] = &[
        "location",
        "set-cookie",
        "content-type",
        "content-length",
        "access-control-allow-origin",
        "access-control-allow-credentials",
        "vary",
    ];
    #[cfg(all(not(feature = "authvuln"), feature = "proto-grpcweb"))]
    const RETAINED: &[&str] = &[
        "location",
        "set-cookie",
        "content-type",
        "content-length",
        "grpc-status",
        "grpc-message",
    ];
    #[cfg(all(feature = "authvuln", feature = "proto-grpcweb"))]
    const RETAINED: &[&str] = &[
        "location",
        "set-cookie",
        "content-type",
        "content-length",
        "access-control-allow-origin",
        "access-control-allow-credentials",
        "vary",
        "grpc-status",
        "grpc-message",
    ];
    response
        .headers()
        .iter()
        .filter_map(|(name, value)| {
            let lname = name.as_str().to_ascii_lowercase();
            if RETAINED.contains(&lname.as_str()) {
                value.to_str().ok().map(|v| (lname, v.to_string()))
            } else {
                None
            }
        })
        .collect()
}

/// Maximum injection/replay/observe response-body bytes read before discarding (SEC-EXHAUSTION,
/// F13-01). Mirrors `crawl.rs::MAX_BODY_BYTES`: a hostile in-scope target cannot force unbounded
/// allocation via an oversized injection/replay/observe response. IDOR replays the same body once
/// per identity, so the cap bounds N reads per candidate too.
const MAX_INJECTION_BODY_BYTES: usize = 10 * 1024 * 1024; // 10 MiB

/// Read a response body as UTF-8 text, capped at [`MAX_INJECTION_BODY_BYTES`] (F13-01).
///
/// An oversized body — by declared `Content-Length` (precheck, before allocation) or by actual
/// bytes read — yields an empty string, so downstream oracles simply observe no content rather than
/// letting a hostile server drive unbounded allocation. A read error also yields an empty string
/// (matching the prior `unwrap_or_default()` behavior).
async fn read_capped_body(mut response: reqwest::Response) -> (String, BodyEnd) {
    // The shared reader: pieces up to the cap, never the whole answer. Over the cap, or broken off,
    // is the empty body, and the ending says which.
    match crate::crawl::read_body_capped(&mut response, MAX_INJECTION_BODY_BYTES).await {
        Ok(bytes) => (String::from_utf8_lossy(&bytes).into_owned(), BodyEnd::Complete),
        Err(crate::crawl::BodyError::TooLarge { .. }) => (String::new(), BodyEnd::TooLarge),
        Err(crate::crawl::BodyError::Read(e)) if e.is_timeout() => (String::new(), BodyEnd::TimedOut),
        Err(crate::crawl::BodyError::Read(_)) => (String::new(), BodyEnd::Broken),
    }
}

// ── Negative control (test-bypass feature only) ───────────────────────────────

/// NEGATIVE CONTROL — exists only to prove the send-monopoly spec fires on a bypass.
///
/// This function is **never** enabled in production or regular test builds; it is compiled only
/// when `--features test-bypass` is passed explicitly, which should only happen when running the
/// SMTC send-monopoly spec to verify it can catch a direct-reqwest path inside detect::.
#[cfg(feature = "test-bypass")]
pub async fn _bypass_direct_send(url: &str) -> anyhow::Result<reqwest::Response> {
    let client = reqwest::Client::new();
    Ok(client.get(url).send().await?)
}

// ── security-2-8: the GraphQL read exemption judges the body AS BUILT ──────────

#[cfg(all(test, feature = "proto"))]
mod graphql_exemption_tests {
    use super::{is_graphql_query_request, Candidate, Locus, SEND_BASE};

    fn candidate(base: &str, path: &[&str]) -> Candidate {
        Candidate {
            method: "POST".to_string(),
            url: "https://api.example.com/graphql".to_string(),
            locus: Locus::JsonBody { base: base.to_string(), path: path.iter().map(|s| s.to_string()).collect() },
            endpoint_template: "https://api.example.com/graphql".to_string(),
        }
    }

    /// A plain query document, sent as `base` unchanged (`SEND_BASE`, an empty path): exempt (the
    /// existing, still-true case).
    #[test]
    fn a_plain_query_is_exempt() {
        let base = r#"{"query":"query { user(id: 1) { name } }","variables":{}}"#;
        assert!(is_graphql_query_request(&candidate(base, &[]), SEND_BASE));
    }

    /// `base` alone reads as a query, but the candidate injects the payload AT a path inside the
    /// query text itself — the body as it will be sent is no longer one clean query document, so
    /// the exemption must not apply (security-2-8: judging only `base` would wrongly exempt this).
    #[test]
    fn an_injection_into_the_query_text_loses_the_exemption() {
        let base = r#"{"query":"query { user(id: 1) { name } }","variables":{}}"#;
        let probe = candidate(base, &["query"]);
        // the payload replaces the whole `query` field with a mutation: no longer a query document
        assert!(!is_graphql_query_request(&probe, "mutation { deleteUser(id: 1) }"));
    }
}

// ── AUTHVULN-02 retain_headers behavior test ([RT:hdr], load-bearing) ───────────

#[cfg(test)]
mod retain_headers_tests {
    use super::retain_headers;
    use std::collections::BTreeSet;

    fn resp_with(headers: &[(&str, &str)]) -> reqwest::Response {
        let mut b = http::Response::builder();
        for (k, v) in headers {
            b = b.header(*k, *v);
        }
        reqwest::Response::from(b.body(Vec::<u8>::new()).expect("build response"))
    }

    fn set(items: &[&str]) -> BTreeSet<String> {
        items.iter().map(|s| s.to_string()).collect()
    }

    /// AUTHVULN-02 / [RT:hdr]: the RETAINED set is EXACTLY the four v1 headers by default, and under
    /// `authvuln` ADDS EXACTLY the three CORS response headers — BOTH directions asserted so the
    /// whole-const cfg swap is proven (the fn-local const is invisible to the `nm` cfg-coverage gate,
    /// so this behavior test is the load-bearing byte-unchanged proof for the additive).
    #[test]
    fn retained_set_is_exact_for_this_build() {
        let resp = resp_with(&[
            ("location", "/x"),
            ("set-cookie", "a=b"),
            ("content-type", "text/html"),
            ("content-length", "0"),
            ("access-control-allow-origin", "*"),
            ("access-control-allow-credentials", "true"),
            ("vary", "Origin"),
            ("grpc-status", "0"),
            ("grpc-message", "OK"),
            ("x-frame-options", "DENY"), // never retained (control: a header outside the set)
            ("server", "nginx"),         // never retained
        ]);
        let retained: BTreeSet<String> =
            retain_headers(&resp).into_iter().map(|(k, _)| k).collect();

        #[cfg(all(not(feature = "authvuln"), not(feature = "proto-grpcweb")))]
        let expected = set(&["content-length", "content-type", "location", "set-cookie"]);
        #[cfg(all(feature = "authvuln", not(feature = "proto-grpcweb")))]
        let expected = set(&[
            "access-control-allow-credentials",
            "access-control-allow-origin",
            "content-length",
            "content-type",
            "location",
            "set-cookie",
            "vary",
        ]);
        #[cfg(all(not(feature = "authvuln"), feature = "proto-grpcweb"))]
        let expected = set(&[
            "content-length",
            "content-type",
            "grpc-message",
            "grpc-status",
            "location",
            "set-cookie",
        ]);
        #[cfg(all(feature = "authvuln", feature = "proto-grpcweb"))]
        let expected = set(&[
            "access-control-allow-credentials",
            "access-control-allow-origin",
            "content-length",
            "content-type",
            "grpc-message",
            "grpc-status",
            "location",
            "set-cookie",
            "vary",
        ]);

        assert_eq!(
            retained, expected,
            "retain_headers set must be EXACTLY the expected set for this build (authvuln={})",
            cfg!(feature = "authvuln")
        );
    }
}

#[cfg(feature = "h2probe")]
#[cfg(test)]
mod storm_window_tests {
    use super::{runtime_lag, storm_open_window, timer_lag, RAPID_RESET_STREAM_OPEN_MIN};
    use std::time::Duration;

    /// The window for a stream to reach the server is 20 times the lag of the runtime, never below
    /// 2 ms and never above 250 ms.
    #[test]
    fn the_storm_window_follows_the_lag_between_its_bounds() {
        let ms = Duration::from_millis;
        assert_eq!(storm_open_window(Duration::ZERO, RAPID_RESET_STREAM_OPEN_MIN), ms(2));
        assert_eq!(storm_open_window(ms(1), RAPID_RESET_STREAM_OPEN_MIN), ms(20));
        assert_eq!(storm_open_window(ms(3), RAPID_RESET_STREAM_OPEN_MIN), ms(60));
        assert_eq!(storm_open_window(ms(12), RAPID_RESET_STREAM_OPEN_MIN), ms(240));
        assert_eq!(storm_open_window(ms(13), RAPID_RESET_STREAM_OPEN_MIN), ms(250));
        assert_eq!(storm_open_window(Duration::MAX, RAPID_RESET_STREAM_OPEN_MIN), ms(250));
    }

    /// A test may raise the floor (the integration tests do, so that a scheduling stall on a busy
    /// CI host cannot drop a stream): the window is then at least the floor, still scaled by the
    /// lag above it and capped at 250 ms.
    #[test]
    fn a_raised_floor_lifts_the_window_and_the_lag_still_scales_above_it() {
        let ms = Duration::from_millis;
        assert_eq!(storm_open_window(Duration::ZERO, ms(200)), ms(200));
        assert_eq!(storm_open_window(ms(11), ms(200)), ms(220));
        assert_eq!(storm_open_window(ms(13), ms(200)), ms(250));
        assert_eq!(storm_open_window(Duration::ZERO, Duration::from_secs(5)), ms(250));
    }

    /// A runtime that is stalled (here: a task that blocks its thread for 30 ms, queued before the
    /// measurement) shows as lag: a sleep of 1 ms ends 30 ms late, and the measurement says so.
    #[tokio::test(flavor = "current_thread")]
    async fn a_stalled_runtime_shows_as_lag() {
        let hog = tokio::spawn(async { std::thread::sleep(Duration::from_millis(30)) });
        let lag = runtime_lag().await;
        hog.await.unwrap();
        assert!(lag >= Duration::from_millis(25), "{lag:?}");
    }

    /// The timer rounds a deadline up to the end of a millisecond and wakes up to about a
    /// millisecond late (tokio `time/source.rs`: `deadline_to_tick` adds 999,999 ns), so a 1 ms
    /// sleep ends 1 to 2 ms late on an idle host. That is not lag: the window stays at its 2 ms.
    #[test]
    fn the_timers_own_rounding_is_not_lag() {
        let tick = Duration::from_millis(1);
        for idle in [1000, 1069, 1083, 1500, 1999, 2000] {
            let lag = timer_lag(Duration::from_micros(tick.as_micros() as u64 + idle), tick);
            assert_eq!(lag, Duration::ZERO, "idle overshoot of {idle} us");
            let min = RAPID_RESET_STREAM_OPEN_MIN;
            assert_eq!(storm_open_window(lag, min), min);
        }
        // Lateness beyond the rounding is lag, in full: a loaded host keeps its 20 times.
        let lag = timer_lag(Duration::from_millis(1 + 2 + 10), tick);
        assert_eq!(lag, Duration::from_millis(10));
        assert_eq!(storm_open_window(lag, RAPID_RESET_STREAM_OPEN_MIN), Duration::from_millis(200));
    }

    /// A runtime that is not stalled shows little: far below the cap that the window may reach.
    #[tokio::test(flavor = "current_thread")]
    async fn an_idle_runtime_shows_little_lag() {
        assert!(runtime_lag().await < Duration::from_millis(100));
    }
}
