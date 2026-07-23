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
use crate::destructive::is_destructive;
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

/// The result of one injection attempt.
#[derive(Debug)]
pub struct HarnessResult {
    /// HTTP status code.
    pub status: u16,
    /// Response body as UTF-8 text.
    pub body: String,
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
    async fn inject_as_gated(
        &self,
        identity: &Identity,
        candidate: &Candidate,
        payload: &str,
        enforce_method_gate: bool,
        metered: Option<&EnumBudget>,
    ) -> Result<HarnessResult, HarnessError> {
        // Parse original URL once (used for scope/destructive checks and rate key).
        let base_url = Url::parse(&candidate.url)
            .map_err(|e| HarnessError::Request(anyhow::anyhow!("invalid candidate URL: {e}")))?;

        // Gate 1 — Scope check (SEC-01 / SEC-03)
        if !self.config.scope.in_scope(&base_url) {
            return Err(HarnessError::OutOfScope(candidate.url.clone()));
        }

        // Gate 2 — Method gate (SEC-04): deny non-idempotent methods unless explicitly allowed.
        // Skipped ONLY for a caller-classified read (GraphQL query over POST); see the doc above.
        let method_upper = candidate.method.to_uppercase();
        if enforce_method_gate
            && !self.config.allow_destructive
            && DESTRUCTIVE_METHODS.contains(&method_upper.as_str())
        {
            return Err(HarnessError::MethodDenied {
                method: candidate.method.clone(),
            });
        }

        // Gate 3 — Destructive URL filter (SEC-04): applies even to GET (e.g. /logout?action=delete)
        if is_destructive(&base_url, &self.config.destructive_blocklist) {
            return Err(HarnessError::DestructiveUrl(candidate.url.clone()));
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
        let (injected_url, rb, form_body) =
            self.build_request(identity, &base_url, candidate, payload)?;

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
        let body = read_capped_body(response).await;

        let request = build_repr_request(&method_upper, &injected_url, identity, form_body);

        Ok(HarnessResult {
            status,
            body,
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
        // Gate 2 — Method: SKIPPED. Server reflection is a READ (like the grpc-web-text read door).
        // Gate 3 — Destructive-URL filter (SEC-04): applies even to a read.
        if is_destructive(&base_url, &self.config.destructive_blocklist) {
            return Err(HarnessError::DestructiveUrl(authority_url.to_string()));
        }
        // Gate 4 — Budget (ENGINE-03): spend one unit from the shared detect budget (neutral on deny).
        try_spend(&self.config.budget, self.config.budget_max)?;
        // Gate 5 — Rate limit (CRAWL-05): per-host GCRA on the gate-approved authority.
        let auth_str = authority(&base_url)
            .unwrap_or_else(|| base_url.host_str().unwrap_or("unknown").to_string());
        self.config.rate_limiter.wait(&auth_str).await;

        // Delegate to the walled transport (the SECOND physical egress). Connects ONLY to the
        // gate-approved authority; returns a decoded NON-transport `ServerReflectionResponse`.
        crate::transport::h2grpc::reflect(&base_url, service)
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
        let response = rb
            .upgrade()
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
        let mut received = Vec::new();
        for _ in 0..Self::MAX_WS_MESSAGES {
            match tokio::time::timeout(Self::WS_READ_WINDOW, ws.try_next()).await {
                Ok(Ok(Some(Message::Text(t)))) => received.push(t.to_string()),
                Ok(Ok(Some(Message::Binary(b)))) => {
                    received.push(format!("<binary {} bytes>", b.len()))
                }
                Ok(Ok(Some(_))) => {}  // ping/pong/close control frames — skip
                Ok(Ok(None)) => break, // stream closed by peer
                Ok(Err(_)) => break,   // WS protocol error
                Err(_) => break,       // read-window elapsed (deterministic bound)
            }
        }
        // Deterministic clean close (Sink close sends a Close frame + flushes).
        let _ = SinkExt::close(&mut ws).await;
        Ok(received)
    }

    /// Fill **every** field of a form and submit it in one gated request (EVO-04 multi-locus).
    ///
    /// The single-locus [`Harness::inject`]/[`Candidate`] API can only vary one field at a time;
    /// the evolutionary executor needs to fill all inputs at once, so this is a **new API surface**
    /// that shares the exact same gate chain + send-monopoly as `inject_as` (all sends still
    /// originate in this file). Gate order is IDENTICAL to `inject_as`: scope (1) → method (2) →
    /// destructive-URL (3) → budget (4) → rate (5). A `GET` submit encodes `fields` as the query;
    /// any other method (typically `POST`) encodes them as an `x-www-form-urlencoded` body. The
    /// budget decrement stays at gate 4, so a scope/method/destructive denial sends NO request AND
    /// leaves the budget untouched (the neutral guarantee EVO-09/RT:BLOCKER-3 relies on).
    pub async fn submit_form_multi(
        &self,
        identity: &Identity,
        url: &str,
        method: &str,
        fields: &[(String, String)],
    ) -> Result<HarnessResult, HarnessError> {
        let base_url = Url::parse(url)
            .map_err(|e| HarnessError::Request(anyhow::anyhow!("invalid submit URL: {e}")))?;

        // Gate 1 — Scope check (SEC-01 / SEC-03)
        if !self.config.scope.in_scope(&base_url) {
            return Err(HarnessError::OutOfScope(url.to_string()));
        }

        // Gate 2 — Method gate (SEC-04): deny non-idempotent methods unless explicitly allowed
        let method_upper = method.to_uppercase();
        if !self.config.allow_destructive && DESTRUCTIVE_METHODS.contains(&method_upper.as_str()) {
            return Err(HarnessError::MethodDenied {
                method: method.to_string(),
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

        // Gate 6 — Build the request via the supplied identity's client. GET → query; else → form.
        let (get_url, rb, form_body) = if method_upper == "GET" {
            // Encode all fields as the query string (append to any existing query).
            let mut url = base_url.clone();
            {
                let mut ser = url.query_pairs_mut();
                for (k, v) in fields {
                    ser.append_pair(k, v);
                }
            }
            let rb = identity.client.get(url.as_str());
            (url, rb, None)
        } else {
            // Human-readable body repr (not percent-encoded — clarity over exactness).
            let body_repr = fields
                .iter()
                .map(|(k, v)| format!("{k}={v}"))
                .collect::<Vec<_>>()
                .join("&");
            (
                base_url.clone(),
                identity.client.post(base_url.as_str()).form(fields),
                Some(body_repr),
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
        let body = read_capped_body(response).await;
        let request = build_repr_request(&method_upper, &get_url, identity, form_body);

        Ok(HarnessResult {
            status,
            body,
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

        // Gate 1 — Scope check (SEC-01 / SEC-03)
        if !self.config.scope.in_scope(&base_url) {
            return Err(HarnessError::OutOfScope(url.to_string()));
        }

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
            form = form.text(k.clone(), v.clone());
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
        let body = read_capped_body(response).await;
        let request = build_multipart_repr_request("POST", &base_url, identity, text_fields, files);

        Ok(HarnessResult {
            status,
            body,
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
        let body = read_capped_body(response).await;
        let request = build_repr_request("GET", &base_url, identity, None);

        Ok(HarnessResult {
            status,
            body,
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
        let body = read_capped_body(response).await;
        let request = build_repr_request("GET", &base_url, identity, None);

        Ok(HarnessResult {
            status,
            body,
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
        let body = read_capped_body(response).await;
        let request = build_repr_request("GET", &base_url, &self.identity, None);

        Ok(HarnessResult {
            status,
            body,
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
        let other_fields: Vec<(String, String)> = parsed
            .fields
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .filter(|(k, _)| *k != pass_field)
            .collect();
        let post_candidate = Candidate {
            method: parsed.method.clone(),
            url: parsed.action.clone(),
            locus: Locus::FormField {
                field: pass_field,
                other_fields,
            },
            endpoint_template: parsed.action.clone(),
        };
        let post_result = self
            .inject_as_gated(identity, &post_candidate, &login.password, true, Some(witness_budget))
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
    /// - `cancel = true` (the RESET STORM): each of the `k` concurrent sends is polled once to kick
    ///   off the h2 stream, then ABANDONED —
    ///   [`futures::future::select`] against an immediately-ready future makes the ready side win, so
    ///   the in-flight send future is DROPPED. A future-drop cancels the in-flight h2 request, which
    ///   reqwest/h2 surfaces on the wire as `RST_STREAM`. No response is measured (the storm IS the
    ///   perturbation). Returns an empty vec.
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
            // The reset storm: k concurrent sends, each polled once to open the h2 stream then dropped
            // (future-drop ⇒ RST_STREAM). No raw frame control — the drop IS the cancel primitive.
            let storm = (0..k).map(|_| async move {
                let send = self.inject_as_gated(&self.identity, candidate, "", true, Some(budget));
                futures::pin_mut!(send);
                // Poll the send once to kick off the stream, then abandon it (the ready() side wins
                // and `send` is dropped ⇒ the in-flight h2 request resets).
                let _ = futures::future::select(send, futures::future::ready(())).await;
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

    /// Build the request builder and (possibly modified) URL for a given locus + payload.
    fn build_request(
        &self,
        identity: &Identity,
        base_url: &Url,
        candidate: &Candidate,
        payload: &str,
    ) -> Result<(Url, reqwest::RequestBuilder, Option<String>), HarnessError> {
        match &candidate.locus {
            Locus::QueryParam(name) => {
                let mut url = base_url.clone();
                // Collect existing pairs, replace target param (or add if missing)
                let pairs: Vec<(String, String)> = url
                    .query_pairs()
                    .map(|(k, v)| (k.into_owned(), v.into_owned()))
                    .collect();

                {
                    let mut ser = url.query_pairs_mut();
                    ser.clear();
                    let mut found = false;
                    for (k, v) in &pairs {
                        if k == name {
                            ser.append_pair(k, payload);
                            found = true;
                        } else {
                            ser.append_pair(k, v);
                        }
                    }
                    if !found {
                        ser.append_pair(name, payload);
                    }
                }

                let rb = identity.client.get(url.as_str());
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

                let rb = identity.client.get(url.as_str());
                Ok((url, rb, None))
            }

            Locus::FormField {
                field,
                other_fields,
            } => {
                let url = base_url.clone();
                let mut pairs: Vec<(String, String)> = vec![(field.clone(), payload.to_string())];
                for (k, v) in other_fields {
                    pairs.push((k.clone(), v.clone()));
                }
                // Human-readable body repr (not percent-encoded — clarity over exactness)
                let body_repr = pairs
                    .iter()
                    .map(|(k, v)| format!("{k}={v}"))
                    .collect::<Vec<_>>()
                    .join("&");
                let rb = identity.client.post(url.as_str()).form(&pairs);
                Ok((url, rb, Some(body_repr)))
            }

            #[cfg(feature = "proto")]
            Locus::JsonBody { base, path } => {
                // JSON body: inject the payload at the object-key path, send via .body(String) +
                // an explicit content-type header (no reqwest `json` feature → default graph intact).
                let url = base_url.clone();
                let body = inject_json_at_path(base, path, payload)?;
                let rb = identity
                    .client
                    .post(url.as_str())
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
                let rb = identity.client.get(url.as_str()).header(name, payload);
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

/// Inject `payload` (as a JSON string value) into `base` at the object-key `path` (SEND-01).
///
/// Parses `base` as JSON, walks `path` creating intermediate objects when a key is absent, sets the
/// leaf to a JSON string, and reserializes. An empty `path` makes the whole body the payload string.
/// A parse error or a path that traverses a non-object yields `HarnessError::Request` — neutral,
/// since `build_request` runs only after the safety gates and a build error sends nothing.
#[cfg(feature = "proto")]
fn inject_json_at_path(base: &str, path: &[String], payload: &str) -> Result<String, HarnessError> {
    use serde_json::{Map, Value};
    if path.is_empty() {
        return Ok(Value::String(payload.to_string()).to_string());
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
    obj.insert(leaf.clone(), Value::String(payload.to_string()));
    serde_json::to_string(&root)
        .map_err(|e| HarnessError::Request(anyhow::anyhow!("reserialize JSON body: {e}")))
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
/// The form body is recorded as-is (no secrets expected in form values for Phase 10).
fn build_repr_request(
    method: &str,
    url: &Url,
    identity: &Identity,
    body: Option<String>,
) -> ReproducibleRequest {
    let mut headers: Vec<(String, String)> = Vec::new();

    // Reflect auth if credentials were applied to this URL (SEC-02 state check)
    if identity.auth_ctx.state_for(url) != "unauthenticated" {
        headers.push(("Authorization".to_string(), "REDACTED".to_string()));
    }
    if body.is_some() {
        headers.push((
            "Content-Type".to_string(),
            "application/x-www-form-urlencoded".to_string(),
        ));
    }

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
    text_fields: &[(String, String)],
    files: &[MultipartFile],
) -> ReproducibleRequest {
    let mut headers: Vec<(String, String)> = Vec::new();

    // Reflect auth if credentials were applied to this URL (SEC-02 state check).
    if identity.auth_ctx.state_for(url) != "unauthenticated" {
        headers.push(("Authorization".to_string(), "REDACTED".to_string()));
    }
    // Semantic Content-Type — NO boundary token (the boundary is nondeterministic wire detail).
    headers.push((
        "Content-Type".to_string(),
        "multipart/form-data".to_string(),
    ));

    // Semantic body: text fields as `k=v`; each file summarized by name/len/mime — never its bytes.
    let mut lines: Vec<String> = text_fields
        .iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect();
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
async fn read_capped_body(response: reqwest::Response) -> String {
    if response
        .content_length()
        .is_some_and(|l| l > MAX_INJECTION_BODY_BYTES as u64)
    {
        return String::new();
    }
    match response.bytes().await {
        Ok(b) if b.len() <= MAX_INJECTION_BODY_BYTES => String::from_utf8_lossy(&b).into_owned(),
        _ => String::new(),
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
