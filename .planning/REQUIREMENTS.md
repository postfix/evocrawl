# Requirements: EvoCrawl (Rust) — v1.0 Foundation Crawler

Milestone type: **greenfield build**. Deliver an authenticated, hybrid security-testing
crawler that produces a structured attack-surface inventory, as a single static Rust binary.
Every requirement is **testable** and user/behavior-centric. Ideas borrowed from the POC are
noted `(POC: …)` with a pointer to `.planning/reference/evocrawl-poc/`.

REQ-ID format: `CATEGORY-NN`. Categories: CRAWL, EXTRACT, AUTH, RENDER, OUT, BUILD.

## v1.0 Requirements

### CRAWL — Crawl engine
- [ ] **CRAWL-01**: Crawls a target concurrently with a bounded, configurable worker pool (async/tokio); throughput scales with the concurrency setting.
- [ ] **CRAWL-02**: Maintains a URL frontier with normalization + dedup — the same canonical URL is never fetched twice in a run.
- [ ] **CRAWL-03**: Enforces crawl scope — restricts to configured host(s) with include/exclude URL patterns; never fetches out-of-scope URLs. *(POC: `heavy_pages`/`logout_keywords` blocklists.)*
- [ ] **CRAWL-04**: Honors depth, max-pages, and time limits, and stops gracefully (flushing output) on limit or signal.
- [ ] **CRAWL-05**: Is polite — per-host rate limiting + robots.txt respect, both configurable/toggleable.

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
- [ ] **AUTH-06**: Auth-aware session — detects loss of authentication (redirect to login / logout markers) and re-authenticates to stay logged in during a long crawl. *(POC: `logout_keywords`, `second_login`.)*

### RENDER — Hybrid rendering
- [ ] **RENDER-01**: HTTP-first rendering is the default and requires no browser.
- [ ] **RENDER-02**: Opt-in headless-browser fallback renders JS-heavy pages and extracts links/forms from the live DOM (used per-page or per-rule, not globally).
- [ ] **RENDER-03**: The default build has the browser feature OFF and is a single static binary; the browser is a cargo-feature-gated, runtime-optional dependency (external Chrome) that never breaks the default self-contained build.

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

## Out of Scope (v1.0, with reasoning)
- **Vuln detection / evolutionary search** — the scanner is worthless without a crawler that reaches the surface; foundation first (risk-first).
- **Reproducing the paper's experiments** — this is a new product, not a replication.
- **Non-Linux release engineering** — musl static binary is the v1 deliverable.

## Traceability
*(Phase mapping filled in by ROADMAP.md.)*

| REQ-ID | Phase |
|---|---|
| CRAWL-01..05 | TBD |
| EXTRACT-01..03 | TBD |
| AUTH-01..06 | TBD |
| RENDER-01..03 | TBD |
| OUT-01..02 | TBD |
| BUILD-01..03 | TBD |
