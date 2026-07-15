# v2 Research Candidate — Detection Engine Architecture + v1 Security Review Structure

> Scope: (A) the pluggable detection-engine architecture that drives payload injection + oracles
> over v1's attack surface (reflected+stored XSS, IDOR), and (B) the structure of the independent
> security review of v1 (phase 1, gates everything else). Single-static-musl / rustls / no-browser
> constraints apply throughout. Grounded against v1 symbols by file:name; external claims cited.

---

## Part A — Detection Engine Architecture

### A0. Framing: what v1 already gives us (do not rebuild)

The detector layer is a **consumer** of v1 output, not a re-crawl. v1 produces
`report::AttackSurface` from a `crawl::CrawlReport`, containing exactly the injection candidates a
detector needs:

- `surface::PageForm { url, form: Form { method, action, inputs: Vec<Input{name,kind}> } }` — the
  form/input attack surface (EXTRACT-02).
- `surface::Endpoint { template, params: Vec<String> }` — normalized endpoint + observed param names,
  dynamic segments collapsed to `{id}` (EXTRACT-03). **The `{id}` collapse is the IDOR signal** —
  the surface already told us which path/query positions are object references.
- `surface::DiscoveredEndpoint { url, method, source }` — JS-discovered endpoints (Tier-2/3/4),
  including POST-only/never-fetched API endpoints. These are prime injection targets a naive
  link-crawler would miss.

The v1 HTTP/credential/politeness machinery is **already the right injection harness** and MUST be
reused verbatim rather than re-implemented:

- `fetch::build_crawl_client` — rustls(ring)+webpki-roots reqwest client, **redirects disabled**
  (`redirect::Policy::none`) for manual SEC-01 scope-checking, shared origin-gated cookie jar.
- `auth::AuthContext::send(rb, url)` — the single credential-attach path. Attaches Basic/Bearer/
  OAuth2/API-key/Digest **only when `url` is an authenticated origin** (`AuthScope::allows`), else
  strips them (SEC-02). Cookies are additionally port-scoped by `auth::OriginScopedJar`.
- `scope::Scope::in_scope` — authority + include/exclude gate (SEC-01).
- `ratelimit::HostRateLimiter::wait(authority)` — per-host GCRA politeness (CRAWL-05).
- `destructive::is_destructive(url, blocklist)` — state-changing-action guard (CRAWL-06).
- `session::ReloginGuard` — bounded re-auth if the injection campaign outlives the session (AUTH-06).

**Design rule:** a detector never constructs its own `reqwest::Client` and never calls `.send()`
directly. It goes through a shared harness that funnels every request through
`scope → destructive → ratelimit → AuthContext::send`, so target-safety is enforced *by
construction* for injections exactly as it is for crawling. This is the single most important
architectural constraint: **an active scanner is more dangerous than a crawler** (it mutates state,
amplifies request volume, and can be redirected), so the safety invariants cannot be re-derived per
detector — they must be inherited.

### A1. The pluggable detector model

Mirror the proven v1 ladder pattern (`ladder::Tier` trait + `ladder::Ladder` ordered registry +
`LadderConfig` per-detector toggles). That pattern is already the codebase's idiom for
"pluggable, individually-toggleable analysis units," so a `Detector` trait is a natural sibling to
`Tier` rather than a new paradigm.

Proposed core trait (new module `src/detect/mod.rs`):

```rust
/// A pluggable active-detection module (XSS, IDOR, …). Object-safe, Send+Sync like `ladder::Tier`.
#[async_trait::async_trait]              // OR hand-rolled BoxFuture to avoid the async-trait dep
pub trait Detector: Send + Sync {
    fn id(&self) -> DetectorId;          // Xss, Idor, … (mirrors ladder::TierId)

    /// Phase 1: from the frozen attack surface, emit the injection candidates this detector wants.
    /// Pure/synchronous — no I/O. Lets the engine batch, dedup, budget, and schedule all probes.
    fn candidates(&self, surface: &AttackSurface) -> Vec<Candidate>;

    /// Phase 2: given the harness response(s) for a candidate's probe, decide if it fired.
    /// The oracle. Returns 0..n Findings. Also pure — all I/O already happened in the harness.
    fn judge(&self, probe: &ProbeResult) -> Vec<Finding>;
}
```

Why this **candidate → probe → judge** split (rather than "detector owns its own request loop"):

- **Safety is centralized.** Only the engine's harness issues requests; the detector cannot bypass
  scope/rate/destructive/SEC-02. A detector that owned its own loop would be a second place to get
  target-safety wrong.
- **Scheduling is centralized.** The engine sees *all* probes across *all* detectors up front, so it
  can globally rate-limit per host, cap total injection volume, dedup identical probes, and enforce a
  request budget — impossible if each detector fires independently.
- **Oracles stay black-box and testable.** `judge` is a pure function of request+response, unit-
  testable with a canned `ProbeResult` and no network.

Registration mirrors `ladder::Ladder`: an ordered `Vec<DetectorEntry { id, enabled, Box<dyn
Detector> }>`, built from config (`--detect xss,idor`, each toggleable), exactly like
`LadderConfig`'s per-tier flags.

### A2. The shared injection/replay harness

A new `src/detect/harness.rs` owns a `WorkerCtx`-shaped context (compare `crawl::WorkerCtx`):

```rust
pub struct InjectCtx {
    client: reqwest::Client,        // fetch::build_crawl_client (redirects OFF)
    scope: Arc<Scope>,
    rate: Arc<HostRateLimiter>,
    auth: Arc<AuthContext>,         // primary identity
    alt_auth: Option<Arc<AuthContext>>, // second identity for IDOR differential replay (see A6)
    destructive_blocklist: Arc<Vec<String>>,
    relogin: Arc<ReloginGuard>,
    budget: RequestBudget,          // hard cap on total injections (new — safety, see A5)
}
```

A `Probe` describes one request to issue; the harness turns it into a real request through the same
gates the crawler uses:

```rust
pub struct Probe {
    pub method: String,            // GET/POST from Form.method / Endpoint / DiscoveredEndpoint
    pub url: Url,                  // target (already-substituted template → concrete URL)
    pub body: Option<Body>,        // urlencoded form fields, or JSON for API endpoints
    pub inject_param: String,      // which param carries the payload (for the Finding)
    pub payload: String,           // the marker/payload
    pub identity: Identity,        // Primary | Alt | Anonymous  (drives which AuthContext, IDOR)
}
```

Harness `send(probe)` pipeline (each step is a v1 primitive):

1. `scope.in_scope(&probe.url)` — refuse off-scope injection (SEC-01). MUST hold even though the
   target came from our own surface: a stored payload or an open-redirect param could point the probe
   off-origin.
2. `destructive::is_destructive(&probe.url, &blocklist)` — **for injection this must be stricter than
   crawling.** v1 only *skips* destructive links; the scanner *fabricates* requests, so it MUST NOT
   POST to a delete/logout/state-destroying endpoint even if the surface contains it. Default-deny
   mutating methods on blocklisted targets; require an explicit `--allow-destructive` opt-in.
3. `budget.try_acquire()` — decrement the global injection budget; stop the campaign cleanly when
   exhausted (see A5).
4. `rate.wait(authority)` — same per-host GCRA spacing as the crawl (CRAWL-05).
5. Build `RequestBuilder`, set method/body, then `auth.send(rb, &url)` (or `alt_auth`/none per
   `probe.identity`) — credentials attached under the SEC-02 origin gate exactly as in
   `crawl::fetch_one`. Redirects are manual: a 3xx is scope-checked before following, and an off-scope
   redirect is recorded, never followed (SEC-01) — reuse `crawl::fetch_one`'s redirect logic.
6. Capture `ProbeResult { probe, status, final_url, headers, body, elapsed }` and hand to
   `Detector::judge`.

`ProbeResult` retains the full request+response so the oracle can inspect reflection context and so
the `Finding` can carry a reproducible request record (A4).

### A3. Source→sink / taint reasoning for a black-box scanner

We have **no target instrumentation** this milestone (Tier-5 DOM taint is explicitly deferred to
v3 per MILESTONES.md). So taint is *inferred externally*, not traced internally — the standard
black-box model used by DalFox, ZAP, Burp, and Invicti [1][2]:

- **Source = the parameter we control.** Every `Input.name`, `Endpoint.param`, form field, and
  (optionally) header we inject into is a taint source *by construction* — we placed the taint, so we
  know its provenance exactly (the injected marker is the taint tag).
- **Sink = an observable effect in a later response.** For XSS the sink is *reflection of the marker
  into HTML/JS in a dangerous context*; for IDOR the sink is *an authorization boundary yielding
  another identity's object*. We never see the server's internal dataflow — we assert taint reached a
  sink because our uniquely-tagged marker reappeared where it shouldn't, or an unauthorized response
  succeeded.
- **The marker IS the taint label.** Use a high-entropy per-probe token (e.g. `evoc<rand8>`) so a
  reflection is unambiguously attributable to *this* probe/param, and so stored reflections observed
  much later (different page, different request) can still be traced back to their injection point —
  the entry-point→exit-point mapping that makes stored XSS hard [1][3].

This reframes v1's taint story: v1's `AttackSurface` is the **source inventory**; the detection
engine's oracles are the **sink detectors**; the harness is the **propagation channel**. It is a
black-box approximation of source→sink dataflow, honest about its limits (no path/context
sensitivity, no DOM sink — a WAF-encoded reflection or a DOM-only sink is a known false-negative
class we accept until v3).

### A4. Findings model (extends `src/report.rs`)

v1's `report::AttackSurface` is descriptive (what exists). v2 adds a **findings** section (what is
*wrong*). Keep them separate: the surface still serializes as today; findings are a new top-level
array so existing consumers don't break.

Proposed schema (new `report::Finding`, serialized alongside `AttackSurface`, and as an NDJSON
`"kind":"finding"` record via the existing `report::tag` mechanism):

```rust
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Finding {
    pub id: String,                 // stable per-finding id (hash of detector+endpoint+param)
    pub detector: String,           // "xss.reflected" | "xss.stored" | "idor"
    pub severity: Severity,         // Critical|High|Medium|Low|Info  (see rubric B7)
    pub confidence: Confidence,     // Firm | Tentative  (oracle certainty; mirrors ZAP/Burp)
    pub cwe: Option<u32>,           // 79 (XSS), 639/566 (IDOR/authz)  — machine-mappable
    pub title: String,
    pub description: String,        // human explanation of what fired and why

    // Where — tie to the v1 surface by the same identifiers already emitted.
    pub endpoint: String,           // Endpoint.template or the concrete URL
    pub method: String,
    pub param: String,              // the injected source param (Input.name / Endpoint param)
    pub auth_state: String,         // reuse crawl auth_state label at time of probe

    // What — the injection + evidence.
    pub payload: String,            // exact payload/marker injected
    pub reflection_context: Option<String>, // "html_text"|"attr_double"|"attr_single"|"js_string"|"url" (XSS)
    pub evidence: Evidence,         // reflected snippet w/ offsets, or the diff (IDOR)

    // Reproduction — the reproducible request record (A4.1).
    pub request: RequestRecord,
    pub response_summary: ResponseSummary, // status, len, content-type, notable headers
}
```

#### A4.1 Reproducibility — the request record (table stakes)

Every finding MUST be independently reproducible without the tool. Emit a **structured request
record** plus a rendered **curl-equivalent**, the way Burp/ZAP ship a raw request with each issue:

```rust
pub struct RequestRecord {
    pub method: String,
    pub url: String,
    pub headers: Vec<(String, String)>,   // credentials REDACTED (see below)
    pub body: Option<String>,
    pub curl: String,                     // ready-to-paste `curl` reproduction
}
```

- **Redaction is mandatory and reuses v1's discipline.** v1 already marks credential headers
  *sensitive* (`auth::sensitive_value`) and redacts secrets in `Debug` for `Auth`/`OAuth2Settings`/
  `FormLogin`. The `RequestRecord` MUST NOT serialize live `Authorization`/`Cookie`/API-key values —
  emit `Authorization: Bearer <redacted>` and a note of *which* identity was used, so the report is
  safe to share (this is SEC-02's spirit extended to output). Provide an opt-in `--unsafe-emit-creds`
  only for local debugging.
- The `curl` string is generated from the same `RequestRecord`, with a placeholder for the redacted
  credential (`-H 'Authorization: Bearer $TOKEN'`), so a human pastes their own token to reproduce.

#### A4.2 Human summary (extends `report::AttackSurface::summary`)

Add a findings block to the OUT-02 terminal summary: counts by severity, then the top-N findings as
`  [HIGH] reflected-xss  GET /search?q=…  (param: q, context: html_text)`. Mirror the existing
`notable forms`/`notable endpoints` take(5)+"… and N more" style so it reads consistently.

#### A4.3 Interop (differentiator, cheap)

Offer `--format sarif` in addition to `json|ndjson` (extend `report::ReportFormat`). SARIF 2.1.0 is
the OASIS-standard JSON schema for scanner findings [4]; a `Finding`→SARIF `result` mapping is
mechanical (`ruleId`←detector, `level`←severity mapped to error/warning/note, `locations`←endpoint
URI, `properties.security-severity`←CVSS, `partialFingerprints`←finding id). This makes EvoCrawl
findings ingestible by GitHub code-scanning / GitLab / DefectDojo without a bespoke parser — a real
differentiator for a CI-deployable single binary. `serde_json` already present; no new dep.

### A5. Concurrency, politeness, budget, and interleave-vs-after

- **Same limits as the crawler, shared instances.** Detectors reuse the *same* `Arc<Scope>`,
  `Arc<HostRateLimiter>`, `Arc<AuthContext>`, and destructive blocklist — not copies. Injection
  requests count against the *same* per-host GCRA bucket as crawl requests, so total request pressure
  on the target is bounded regardless of how many detectors run.
- **Bounded worker pool**, same as `crawl::crawl`'s semaphore-gated workers. Probes are scheduled
  through one pool with a concurrency cap so a fan-out of thousands of candidates can't stampede.
- **A new hard injection budget** (`RequestBudget`): total injections and per-endpoint injections are
  capped (config-driven), and the campaign stops *cleanly* (flush partial findings) when exhausted —
  the same "graceful stop, always flush" contract as `crawl::StopReason`. This is a safety control
  unique to active scanning: a combinatorial `params × payloads × identities` blowup must be bounded
  by design, not by luck.
- **Crawl-then-inject by default (two phases).** Run the full crawl to a *frozen* `AttackSurface`,
  then run detectors over it. Rationale: (1) the surface must be complete before IDOR can reason about
  which endpoints exist; (2) a frozen surface makes the run reproducible and the budget analyzable;
  (3) it cleanly separates "reconnaissance" from "attack" for audit/logging.
- **Stored-XSS forces a partial interleave / second pass.** A stored payload injected during phase 2
  only manifests on a *later* fetch of a *different* page. So the stored-XSS detector needs an
  **inject → re-observe** step: after injecting markers, re-fetch the surface (or a targeted subset)
  and scan every response body for any probe's marker — the deferred-oracle pattern [1][3]. Model this
  as a third mini-phase: `crawl → inject(+record markers) → re-crawl(scan for markers)`. Reuse the
  crawl loop for the re-crawl (it already dedups + respects scope/rate).

### A6. The two detectors

#### A6.1 XSS detector (reflected + stored; NO DOM this milestone)

Oracle pipeline, per candidate param (the DalFox black-box method [2], adapted to our no-browser
constraint):

1. **Reflection probe.** Inject a benign high-entropy canary (`evoc<rand>`, no HTML metachars). Issue
   via harness. `judge`: is the exact canary present in the response body? No → done (param doesn't
   reflect). This cheap first pass avoids paying for payloads on non-reflecting params [2].
2. **Context classification.** If reflected, locate the canary in the response and classify its HTML
   context using v1's existing `scraper` HTML parser (already a dep, used by `login.rs`): HTML text,
   double/single-quoted attribute value, inside `<script>` (JS string), URL attribute (`href`/`src`),
   comment, etc. [2]. This is server-rendered HTML analysis — fully in scope, no DOM needed.
3. **Context-fitted breakout probe.** Inject a marker that would *break out* of the classified
   context (`</tag>`, `">`, `';`, etc.) with a unique tag, e.g. `evoc<rand><svg/onload=…>` for text,
   `"><svg…>` for a double-quoted attr, `';…//` for a JS string [2]. Issue via harness.
4. **Oracle = structural reflection, not execution.** Because there's no browser, we CANNOT confirm
   execution. Instead the oracle asserts: *did the breakout marker reflect **unencoded** such that the
   HTML parser now sees our injected element/attribute as live markup* (i.e. re-parse the response;
   is there now an `<svg>` element / an `onload` attribute that came from our input)? That is a
   high-confidence *reflected-XSS* signal at `confidence: Firm` when the metachars survived unencoded,
   `Tentative` when only partially. Honestly label this "reflection with unencoded breakout in
   <context>" — we assert injectability, and defer execution-confirmation to the v3 Tier-5 DOM tier.
   This is the correct and defensible black-box claim.
5. **Stored variant.** Same payloads, but the oracle runs on the **re-crawl pass** (A5): every stored
   marker is registered with its injection point; any later response containing an unencoded breakout
   of a registered marker is a *stored*-XSS finding, with both the injection request and the observing
   request recorded (entry-point→exit-point) [1][3].

Payload source: a small static, context-bucketed payload set embedded in the binary (musl-clean; no
external wordlist). Table-stakes = reflected + stored + context fitting; differentiator = SARIF out +
redacted reproducible request; **anti-features this milestone** = DOM/blind-XSS callback
infrastructure (needs a browser / external collaborator server — v3), WAF-evasion payload mutation
(scope creep, and noisy against production targets).

#### A6.2 IDOR detector (differential-access replay)

The v1 surface already flags object references: any `Endpoint` whose `template` contains `{id}` (the
`surface::is_dynamic`/`is_uuid` collapse) or whose `params` include id-like names is an IDOR
candidate. Technique = **two-identity differential replay** [5][6][7]:

Prerequisite: **two authenticated identities.** v1's auth subsystem already produces one
`AuthContext`; v2 config accepts a *second* credential set → a second `AuthContext` (`alt_auth` in
`InjectCtx`). This is a genuinely new config surface but reuses every existing mechanism
(form/basic/bearer/oauth/imported) unchanged. Also support an `Anonymous` identity (no
`AuthContext`) for the "authn-not-enforced-at-all" case.

Oracle pipeline per id-bearing endpoint:

1. **Establish A's baseline.** As identity A, fetch the resource with A's own object id (an id A
   legitimately owns, harvested from A's crawl). Record `resp_A_own`.
2. **Cross-identity replay.** Replay the *same* request but (a) swap the object id to one belonging to
   B, and/or (b) swap the identity to B/anonymous while keeping A's id — the differential-access core
   [5]. The harness's `probe.identity` selects which `AuthContext` attaches credentials; SEC-02
   guarantees B's/anon's request carries B's/no credentials, never A's.
3. **Oracle = response differential.** Compare `resp_cross` against `resp_A_own` and against a known
   *denied* baseline (e.g. A requesting a nonexistent/forbidden id). An IDOR fires when the
   cross-identity request **succeeds and returns another identity's object** — 2xx + body strongly
   similar to the owner's response (and materially different from the denied baseline) [5][7]. Use a
   robust similarity signal (status + normalized length + content hash / token-set similarity), not
   exact match, to survive per-request nonces/timestamps.
4. **Confidence.** `Firm` when B's data is provably returned to A (or anon); `Tentative` when only a
   status/length differential suggests it. Report the owning-vs-cross diff as `Evidence`.

**Safety is paramount here** — IDOR probes replay real requests under real identities. GET/read
replay is the default; mutating replay (PUT/DELETE/POST to test write-IDOR) is **off by default**
behind `--allow-destructive` and always subject to `destructive::is_destructive`. Autorize/AuthMatrix
note false positives especially on delete ops [5]; we avoid that class by not mutating by default.

Table-stakes = read-IDOR via two-identity replay; differentiator = leveraging the *already-normalized*
`{id}` surface (most IDOR tools re-derive object positions; we get them free from EXTRACT-03);
anti-feature = automated account provisioning / brute-forcing sequential ids at volume (destructive,
noisy — bounded by the injection budget A5).

### A7. Engine architecture summary (data flow)

```mermaid
flowchart LR
  Crawl[v1 crawl loop] --> Surface[report::AttackSurface<br/>PageForm / Endpoint / DiscoveredEndpoint]
  Surface --> Cand[Detector::candidates]
  Cand --> Sched[Engine scheduler<br/>budget + pool]
  Sched --> Harness[InjectCtx::send<br/>scope→destructive→budget→rate→AuthContext::send]
  Harness --> Probe[ProbeResult]
  Probe --> Judge[Detector::judge oracle]
  Judge --> Find[report::Finding]
  Find --> Out[JSON / NDJSON / SARIF + human summary]
  Harness -. stored re-observe .-> Recrawl[re-crawl scan for markers] --> Judge
```

---

## Part B — v1 Security Review Structure (Phase 1 deliverable)

This is a *real* phase deliverable: an **independent** threat model + source→sink taint audit of v1,
which **gates** all detector work (MILESTONES.md: "Do this before relying on the tool against
untrusted targets"). It's independent because v1 shipped with the review explicitly deferred as
tracked debt. The audit must be *adversarial* toward v1's own claims — treat SEC-01/SEC-02 as
hypotheses to falsify, not as facts.

### B1. Method

- **Threat model:** STRIDE-style enumeration of the tool-as-target (the crawler is a program that
  ingests fully attacker-controlled input — every response body, header, redirect, cookie, and JS
  snippet comes from a potentially hostile target) [OWASP Threat Modeling]. The novel angle: a
  security *tool* pointed at a hostile target is itself an attack surface (SSRF pivot, credential
  exfil, RCE via the JS engine, self-DoS).
- **Taint audit:** for each trust boundary, enumerate **sources** (attacker-controlled inputs),
  **sinks** (dangerous operations), and **sanitizers/gates** (the code that's supposed to make it
  safe), then verify the gate actually dominates every source→sink path. This is where SMTC earns its
  keep (B6) — Rust is first-classed by SMTC per PROJECT.md.
- **Verdict per target:** `PASS` (gate provably dominates all paths; no bypass found) vs
  `gaps_found` (at least one source→sink path with a missing/bypassable gate; each gap gets a severity
  B7 + a concrete repro + a fix).

### B2. Trust boundaries / sources (v1)

| Source (attacker-controlled) | Enters via |
|---|---|
| Response bodies (HTML/JS) | `crawl::fetch_one` → `ladder`/`extract`/`qjs` |
| Redirect `Location` headers | `crawl::fetch_one` (manual redirect) |
| `Set-Cookie` headers | `auth::OriginScopedJar` / shared jar |
| Page JS (inline + bundled) | `jsanalyze` (Tier-2), `qjs` (Tier-4 executes it) |
| Login page HTML (CSRF fields) | `login::parse_form` / `collect_fields` |
| OAuth redirect (`code`, `state`) | `oauth::authorize_url` / `exchange_code` |
| `robots.txt`, target URLs | `crawl`, `texting_robots` |
| Imported cookie/header files | `auth::parse_netscape`/`parse_json_cookies`/`parse_headers_file` |

### B3. Audit scope — the usable checklist (target → what to check → tool → severity ceiling)

#### B3.1 Auth / credential handling (all 5 mechanisms) — `auth.rs`, `oauth.rs`, `session.rs`, `login.rs`
- **SEC-02 origin gate is the crown jewel.** Verify `AuthContext::apply` and `AuthContext::send`
  attach credentials *only* when `AuthScope::allows(url)` for **every** mechanism: Basic, Bearer,
  OAuth2 token, API-key header, extra headers, and Digest (`send_digest_auth` path). Check the gate is
  `authority`-keyed (host+**port**), so same-host-different-port is off-origin. *What to check:* is
  there ANY request-building path that bypasses `apply`/`send` and could attach a credential
  off-origin? (grep every `.bearer_auth`/`.basic_auth`/`.header(AUTHORIZATION…)`/`default_headers`
  call site — the module doc explicitly warns `default_headers` would leak). → **taint** (source =
  redirect/scope-spanning URL; sink = credential header) → **severity ceiling: Critical** (credential
  exfil to attacker host).
- **Cookie port-blindness.** `OriginScopedJar` exists precisely because `cookie_store` matching is
  RFC6265 port-blind. Verify the wrapper *offers* cookies only to the authenticated origin while still
  *capturing* all `Set-Cookie`. *Check:* a same-host different-port redirect target receives no
  `Cookie`. → Critical.
- **Secret non-leak to logs/output.** Verify `Debug` redaction on `Auth`, `OAuth2Settings`,
  `FormLogin`, and `sensitive_value` marking hold on *every* path that could print/serialize a
  request (crucially the new v2 `RequestRecord`, A4.1). → **severity: High** (credential disclosure
  via report/logs).
- **OAuth2 flow integrity.** `oauth.rs`: token client uses `redirect::Policy::none` (SSRF-safe token
  exchange — confirm); PKCE verifier/`state` generated with a CSPRNG and `state` actually verified on
  callback; secrets redacted. → High.
- **Re-login bound.** `session::ReloginGuard`: confirm attempts are truly bounded + backed off and
  `Outcome::GaveUp` is terminal (no unbounded re-login loop — the POC's LANDMINE-D). Single-flight
  mutex prevents thundering-herd. → **severity: Medium** (self-DoS / target hammering, not
  disclosure).
- **Login form parsing on hostile HTML.** `login::parse_form`/`collect_fields` run `scraper` on
  attacker HTML; confirm no panic/unbounded-alloc on adversarial forms. → Medium.

#### B3.2 SEC-01 redirect scope / SSRF — `scope.rs`, `crawl.rs`
- Verify `crawl::fetch_one` scope-checks the redirect **target before following** (client has
  `redirect::Policy::none`), records off-scope redirects (`OffScopeRedirect`) and never fetches them,
  and that a redirect *chain* cannot escape scope (each hop re-checked; `redirect_hops` bounded).
- Verify `scope::Scope::in_scope` / `authority` cannot be bypassed by URL tricks: userinfo `@`,
  case/trailing-dot host, IDN/punycode, embedded credentials, `0.0.0.0`/`[::]`/decimal-IP forms,
  `file:`/`gopher:`/non-http schemes, DNS-rebinding (name resolves in-scope at check, out at fetch).
- **SSRF ceiling:** the tool can be aimed at internal ranges. Check whether scope alone prevents
  reaching `169.254.169.254` / RFC1918 when the seed is external. Cross-ref OWASP SSRF prevention
  (allowlist > blocklist; validate post-resolution) [8].
- *Tools:* `smtc taint` (source = `Location`/target URL; sink = `client.get`/`.send`), manual URL-
  parser adversarial cases. → **severity ceiling: High** (SSRF pivot / internal access), Critical if
  credentials also leak on the SSRF hop (compounds with SEC-02).

#### B3.3 QuickJS Tier-4 sandbox — `qjs.rs`
The one place v1 **executes** attacker-controlled code. Highest-consequence target.
- **Resource bounds are DoS controls, not memory-safety controls.** Confirm all three bounds fire:
  `set_memory_limit` (memory ceiling), `set_max_stack_size` (stack), `set_interrupt_handler`
  (wall-clock) — and that they degrade to `BoundedOutcome::Bounded` (never hang/segfault), matching
  the `tests/qjs_bound.rs` evidence. *Check:* the crate does **not** enable rquickjs
  `rust-alloc`/`allocator` (the doc + Cargo.toml comment warn it silently NO-OPs `set_memory_limit`)
  — verify in `Cargo.toml` features and CI. → Medium (self-DoS) if a bound is bypassable.
- **Escape surface = host bindings.** The real memory-safety risk is that QuickJS/quickjs-ng is C and
  the guest shares the host address space; resource limits do nothing against a memory-corruption bug
  in the engine, and the engine has a track record of heap-overflow/UAF CVEs in typed-array/atomics
  code paths reachable from pure guest JS [9][10][11]. *Check:* (a) enumerate every host callback
  exposed to the guest — `qjs.rs` installs `__ev_req`/`__ev_route` sinks + the `HARNESS` shims;
  confirm they **only record** into Rust `Vec`s and perform **no real I/O** (no fetch, no fs, no
  timers that fire, no process access) — the doc claims this, verify it against the `HARNESS` source
  and every `JS_NewCFunction`-equivalent binding; (b) confirm capture is via Rust host callbacks (not
  a post-mortem JS read of a possibly-OOM/poisoned context, per the module doc); (c) pin the rquickjs
  version and track upstream QuickJS CVEs — treat engine-version currency as a standing obligation.
- *Tools:* `smtc analyze sinks`/`analyze security` on `qjs.rs`, manual review of the `HARNESS` string
  + every binding, fuzz `run_page_logic` with hostile scripts. → **severity ceiling: Critical** (guest
  JS → host RCE if any binding does I/O or an engine memory-corruption bug is reachable); Medium for
  bound-bypass DoS alone.

#### B3.4 Parser / resource-exhaustion surface — `extract`, `jsanalyze` (oxc/tree-sitter), `scraper`, `report`
- Hostile HTML/JS/bundles into `scraper`/oxc/tree-sitter: check for panics, unbounded recursion/alloc,
  quadratic blowup (billion-laughs-style, deeply nested DOM, giant minified bundle). A panic in a
  worker must not abort the run; an unbounded alloc is self-DoS. → **severity: Medium** (self-DoS /
  availability).
- NDJSON/JSON output on huge surfaces: confirm streaming (`write_ndjson`) doesn't buffer the whole
  doc; confirm no attacker-controlled value can break out of the JSON encoding (serde handles this —
  verify no manual string interpolation into output). → Low/Medium.

### B4. What PASS vs gaps_found looks like (per target)

- **PASS:** for the target's every source→sink path, the responsible gate provably dominates
  (SMTC taint shows no unguarded path + manual confirmation of the gate logic), with a one-line
  rationale and the evidence tier (e.g. "SEC-02: all 6 credential attach sites route through
  `AuthContext::{apply,send}` behind `AuthScope::allows`; SMTC taint from redirect-`Location` to any
  credential header finds no path — CONFIRMED").
- **gaps_found:** ≥1 finding, each a `report::Finding`-shaped record (reuse the A4 schema for the
  audit output too!) with: target, source→sink path, why the gate fails/is bypassable, a concrete
  repro (test URL / hostile fixture), severity (B7), and a fix. The phase does not "pass" until every
  Critical/High gap is remediated or explicitly risk-accepted by the co-driver.

### B5. Manual review checklist (condensed, per target)

- [ ] Every credential-attach call site routes through the SEC-02 gate (no `default_headers`, no
      stray `.bearer_auth`/`.header(AUTHORIZATION)`).
- [ ] Off-origin (incl. same-host-diff-port, redirect target) → zero credentials + zero cookies.
- [ ] Redirect target scope-checked before follow; chain can't escape; hop count bounded.
- [ ] URL/authority parsing resists userinfo/IDN/decimal-IP/scheme/rebinding tricks.
- [ ] Secrets redacted in `Debug`, logs, and the new `RequestRecord`/report.
- [ ] OAuth token exchange redirect-disabled; PKCE+`state` CSPRNG-generated and `state` verified.
- [ ] Re-login bounded + backed off + single-flight; `GaveUp` terminal.
- [ ] QuickJS: 3 bounds fire → `Bounded`; `rust-alloc`/`allocator` OFF; every host binding is
      record-only (no I/O); rquickjs pinned + CVE-tracked.
- [ ] Parsers (scraper/oxc/tree-sitter) don't panic/OOM on hostile input; worker panic ≠ run abort.

### B6. Tooling — SMTC (source→sink is its lane)

Run these against the v1 tree (SMTC first-classes Rust):
- `smtc analyze entry-points` — enumerate attacker-reachable entry points (validate against B2).
- `smtc analyze sinks` — dangerous ops (credential attach, `client.send`, QuickJS eval, fs/output).
- `smtc analyze taint` — the core audit: e.g. taint from redirect `Location` → any credential header
  (must be empty = SEC-02 holds); from response body/JS → QuickJS host bindings; from target URL →
  `client.get` without a scope gate.
- `smtc analyze security` — composed taint/injection/defense-gap verdict per module.
- Pair with the harness's own `smtc_*` MCP tools (`taint_trace`, `protocol_check` for
  auth-before-request order, `impact` before any remediation edit). SMTC verdicts are the *evidence*;
  the reviewer's checklist + adversarial repro is the *confirmation*. Grade each finding by evidence
  tier (SMTC CONFIRMED/PARTIAL/REFUTED + manual repro).

### B7. Severity rubric

Use CVSS v3.1 (or v4.0) base scores mapped to Critical/High/Medium/Low so findings are comparable and
SARIF-exportable (`properties.security-severity`) [12]:

| Sev | CVSS | Class in this audit |
|---|---|---|
| Critical | 9.0–10.0 | Credential exfil to attacker host (SEC-02 bypass); guest-JS→host RCE (QuickJS) |
| High | 7.0–8.9 | SSRF to internal/metadata; credential disclosure in report/logs; OAuth state/PKCE flaw |
| Medium | 4.0–6.9 | Self-DoS (bound bypass, parser OOM, unbounded re-login); resource exhaustion |
| Low | 0.1–3.9 | Info leak w/o creds; minor output-encoding nit |
| Info | 0.0 | Hardening suggestion, no exploit path |

Ceiling logic: a finding's severity follows the *evidence* (a demonstrated cross-origin credential
send is Critical; a theoretical one with an intact gate is Info). Compounding raises severity (SSRF
that also leaks credentials → Critical).

---

## Risks & prevention (engine)

- **Runaway injection volume / target damage.** → hard `RequestBudget` (A5), shared per-host rate
  limiter, crawl-then-inject phasing, mutating methods default-denied behind `--allow-destructive`.
- **Detector bypasses a safety gate by issuing its own request.** → detectors are pure
  `candidates`/`judge`; ONLY the harness sends (A1/A2). Enforce with a review rule + no `reqwest`
  import inside `detect::` except the harness.
- **Credential leak via findings output.** → reuse `sensitive_value`/`Debug`-redaction; redact
  `RequestRecord` by default (A4.1).
- **False positives (XSS reflection ≠ execution; IDOR nonce noise).** → honest confidence labels;
  structural re-parse oracle for XSS (not substring); similarity-not-equality diff for IDOR; DOM/blind
  XSS explicitly deferred to v3 (no fake fallback).
- **musl/static-binary regressions.** → no new C/OpenSSL deps: `scraper` (already in), `serde_json`
  (already in) cover HTML re-parse + SARIF; `async-trait` is pure-Rust (or hand-roll `BoxFuture` to
  avoid it). Second-identity IDOR reuses existing auth crates. **Flag:** nothing here requires a new
  non-musl dep — verify at plan time.

---

## Sources

1. PortSwigger Web Security Academy — Stored XSS; unique-marker / entry-point→exit-point mapping.
   https://portswigger.net/web-security/cross-site-scripting/stored
2. DalFox (hahwul) — black-box reflected-XSS: canary marker → context analysis → context-fitted
   payloads. https://github.com/hahwul/dalfox  ·  https://dalfox.hahwul.com
3. OWASP WSTG — Testing for Stored/Reflected Cross Site Scripting (WSTG-INPV-01/02).
   https://owasp.org/www-project-web-security-testing-guide/
4. SARIF v2.1.0 (OASIS) — `result` object schema (ruleId/level/locations/properties/fingerprints).
   https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html
5. Autorize (Burp extension) — differential authorization testing by replaying with a
   low-priv/unauth token and comparing responses. https://github.com/Quitten/Autorize
6. OWASP API Security Top 10 (2023) — API1:2023 Broken Object Level Authorization (BOLA/IDOR).
   https://owasp.org/API-Security/editions/2023/en/0xa1-broken-object-level-authorization/
7. OWASP WSTG — Testing for Insecure Direct Object References (WSTG-ATHZ-04): two-identity replay.
   https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/05-Authorization_Testing/04-Testing_for_Insecure_Direct_Object_References
8. OWASP SSRF Prevention Cheat Sheet — allowlist + validate-after-resolution.
   https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html
9. QuickJS embedding security — guest shares host address space; escape surface = host bindings;
   resource limits ≠ memory safety. https://bellard.org/quickjs/  ·  rquickjs
   https://github.com/DelSkayn/rquickjs
10. quickjs-ng — engine repo; history of heap-overflow / UAF fixes in typed-array/atomics paths
    reachable from guest JS (track advisories for the pinned version).
    https://github.com/quickjs-ng/quickjs/security
11. OWASP Threat Modeling (STRIDE) — https://owasp.org/www-community/Threat_Modeling
12. FIRST CVSS v3.1 / v4.0 — severity scoring. https://www.first.org/cvss/v3-1/ ·
    https://www.first.org/cvss/v4-0/

> Version notes (verify at plan time): reqwest 0.13, rquickjs 0.12, oxc 0.140, scraper 0.27,
> serde_json 1.0, oauth2 5.0 are the v1-pinned versions (Cargo.toml). No new non-musl/C dependency
> is required by this design; `async-trait` (if used) is pure-Rust. SARIF target = 2.1.0.
