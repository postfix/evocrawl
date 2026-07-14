# Requirements: EvoCrawl (Rust) — v1.0 Foundation Crawler

Milestone type: **greenfield build**. Deliver an authenticated, hybrid security-testing
crawler that produces a structured attack-surface inventory, as a single static Rust binary.
Every requirement is **testable** and user/behavior-centric. Ideas borrowed from the POC are
noted `(POC: …)` with a pointer to `.planning/reference/evocrawl-poc/`.

REQ-ID format: `CATEGORY-NN`. Categories: CRAWL, EXTRACT, AUTH, SEC, RENDER, OUT, BUILD.

## v1.0 Requirements

### CRAWL — Crawl engine
- [ ] **CRAWL-01**: Crawls a target concurrently with a bounded, configurable worker pool (async/tokio); throughput scales with the concurrency setting.
- [ ] **CRAWL-02**: Maintains a URL frontier with normalization + dedup — the same canonical URL is never fetched twice in a run.
- [ ] **CRAWL-03**: Enforces crawl scope — restricts to configured host(s) with include/exclude URL patterns; never fetches out-of-scope URLs. *(POC: `heavy_pages`/`logout_keywords` blocklists.)*
- [ ] **CRAWL-04**: Honors depth, max-pages, and time limits, and stops gracefully (flushing output) on limit or signal.
- [ ] **CRAWL-05**: Is polite — per-host rate limiting + robots.txt respect, both configurable/toggleable.
- [ ] **CRAWL-06**: Default-denies destructive actions — does not follow logout / delete / obviously state-changing links, nor auto-submit destructive forms, by default; the destructive-action blocklist is configurable. *(POC: `logout_keywords`; avoids the POC's own self-logout/state-corruption footguns.)*

### EXTRACT — Attack-surface extraction
- [ ] **EXTRACT-01**: Extracts navigable links from fetched HTML (anchors, form actions, etc.) and feeds them to the frontier within scope.
- [ ] **EXTRACT-02**: Extracts forms with method, action, and each input's name/type — the form/input attack surface. *(POC: form/input exercising, `simplecrawler.js`/`evolutionarycrawler.js`.)*
- [ ] **EXTRACT-03**: Builds a normalized parameter/endpoint inventory (query + path parameters) with dynamic-value normalization so near-duplicate URLs collapse. *(POC: `clusterURL`/`replaceRandom`, `random_names.json`.)*

### AUTH — Authentication subsystem (headline; all five)
- [ ] **AUTH-01**: Form login — submits credentials to a login form and captures + reuses the resulting session cookies for the rest of the crawl. *(POC: `utils-evo/login.js`.)*
- [ ] **AUTH-02**: HTTP Basic and Digest authentication.
- [ ] **AUTH-03**: Bearer token / API-key injection (Authorization header or custom header).
- [ ] **AUTH-04**: Imports a pre-existing session — load cookies from a file (Netscape/JSON) and/or a headers file — and crawl as that session.
- [ ] **AUTH-05**: OAuth2 — obtains a token via authorization-code (with PKCE) and client-credentials flows and attaches it to requests.
- [ ] **AUTH-06**: Auth-aware session — detects loss of authentication (redirect to login / logout markers) and re-authenticates to stay logged in, with **bounded retries + backoff** (no unbounded re-login loop). *(POC: `logout_keywords`, `second_login`; avoids POC LANDMINES-D silent/unbounded-retry.)*

### SEC — Tool target-safety (a security tool must not be a liability)
- [ ] **SEC-01**: Redirects are validated against crawl scope — an off-scope / cross-origin redirect is not auto-followed (recorded, not crawled); a redirect chain cannot pull the crawler out of scope (SSRF/target-safety).
- [ ] **SEC-02**: Authentication material (Authorization headers, cookies, bearer/OAuth tokens) is **never** sent to a host outside the authenticated origin/scope — credentials do not leak across a redirect to an attacker-influenced host.

### RENDER — Tiered content-analysis ladder (escalate only when justified)
> Replaces a headless-browser fallback with a cost-graduated escalation: cheapest-first,
> higher tiers only when a rule/heuristic justifies. Tiers 1–4 remain a single static binary;
> Tier 5 (Servo/WebKit + taint) is deferred to v2. Tier 1 = native HTML extraction (EXTRACT-*).
- [ ] **RENDER-01**: A tiered analysis pipeline processes each response cheapest-first and escalates to a higher tier only when a rule/heuristic justifies it (scripts present, SPA markers, unresolved client routes). Tiers are pluggable and individually toggleable.
- [ ] **RENDER-02**: Tier 2 — static JavaScript analysis: parses page + bundle JS **without executing** to extract routes, endpoints, and request templates into the frontier + attack surface. *(POC: JS event/route discovery.)*
- [ ] **RENDER-03**: Tier 3 — deterministic built-in handlers recognize known client-side patterns/frameworks and synthesize endpoints/requests without execution.
- [ ] **RENDER-04**: Tier 4 — bounded QuickJS execution (an instrumented JS **logic** engine, not a browser): executes request-construction, route registration, event handlers, validation, basic DOM manipulation, API-response processing, and simple state reducers under **enforced memory + stack + interrupt (time) limits**. Statically embeddable (`rquickjs`) — preserves the single-binary build.
- [ ] **RENDER-05**: The default build (Tiers 1–4) is a single static musl binary; only the optional Tier-5 renderer would introduce an external/heavy dependency, and it is out of scope for v1.

### OUT — Output
- [ ] **OUT-01**: Emits a structured, machine-readable (JSON) attack-surface report: discovered URLs, forms+inputs, parameters/endpoints, and per-URL auth state / status.
- [ ] **OUT-02**: Emits a concise human-readable summary (counts + notable findings) to the terminal.

### BUILD — Packaging, CLI, quality
- [ ] **BUILD-01**: Produces a single statically-linked `x86_64-unknown-linux-musl` binary (rustls, no OpenSSL/C-lib runtime deps) via a documented, reproducible build.
- [ ] **BUILD-02**: Driven by a CLI + optional config file (target, auth config, scope, concurrency/limits, output path, render mode).
- [ ] **BUILD-03**: Has a deterministic, network-free test suite (unit + integration against a bundled local test server) that a maintainer can run to verify behavior.

## v2.0+ (Deferred — the product vision on this foundation)
- Evolutionary/genetic state-exploration search over interaction sequences *(POC: `evolutionarycrawler.js` — genes, fitness, crossover/mutate)*.
- Active vulnerability detection: XSS (injected-sink oracle) and IDOR (differential-access replay) *(POC: `attack-js/event.js`, `replay/`)*.
- Coverage-feedback fitness (requires target instrumentation) *(POC: `experiments/` xdebug harness, `inputs_detection/` DB-insertion signal)*.
- Distributed/multi-node crawling; additional OS release targets.
- Tier-5 full rendering (Servo/WebKit) + **taint analysis** — the self-containment-breaking last resort; pairs naturally with active vuln detection (data-flow from source to sink through the rendered page).

## Out of Scope (v1.0, with reasoning)
- **Vuln detection / evolutionary search** — the scanner is worthless without a crawler that reaches the surface; foundation first (risk-first).
- **Reproducing the paper's experiments** — this is a new product, not a replication.
- **Non-Linux release engineering** — musl static binary is the v1 deliverable.

## Traceability
*(Phase mapping filled in by ROADMAP.md.)*

| REQ-ID | Phase |
|---|---|
| BUILD-02, BUILD-03 (scaffold), BUILD-01 (proof) | 1 |
| CRAWL-01, CRAWL-02, CRAWL-03, CRAWL-04, CRAWL-05, CRAWL-06, EXTRACT-01, SEC-01 | 2 |
| EXTRACT-02, EXTRACT-03, OUT-01, OUT-02 | 3 |
| AUTH-02, AUTH-03, AUTH-04, SEC-02 | 4 |
| AUTH-01, AUTH-05, AUTH-06 | 5 |
| RENDER-01, RENDER-02, RENDER-03 | 6 |
| RENDER-04, RENDER-05 | 7 |
| BUILD-01 (final), BUILD-03 (final) | 8 |
