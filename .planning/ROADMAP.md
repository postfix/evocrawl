# Roadmap: EvoCrawl (Rust) — v1.0 Foundation Crawler

## Overview

Build a fast, self-contained Rust security-testing crawler — single static musl binary,
authenticated, with a cost-graduated content-analysis ladder — from an empty repo to a
shippable v1.0. **Risk-first:** Phase 1 retires the existential build risk (can we even
produce a static musl rustls single binary, and do the C-dependency crates — ring, mimalloc,
QuickJS — link statically?) before any feature work. Each phase after that adds one coherent,
independently demoable capability, ending with release engineering. Evolutionary search and
active vuln detection are deliberately v2 — this milestone builds the foundation they need.

## Phases

**Phase Numbering:** integer phases are planned milestone work; decimals (2.1) are urgent insertions.

- [ ] **Phase 1: Foundation & static-binary proof** - scaffold + CLI/config/logging + a static musl rustls binary that fetches one URL; smoke-link the risky C deps
- [ ] **Phase 2: Crawl engine** - concurrent frontier with normalized dedup, scope, limits, robots + politeness; links feed the frontier
- [ ] **Phase 3: Attack-surface extraction & output** - forms/inputs + parameter/endpoint inventory; structured JSON + human summary
- [ ] **Phase 4: Authentication subsystem** - all five auth mechanisms + auth-aware re-login; crawl authenticated surface
- [ ] **Phase 5: Analysis ladder — framework + static JS (Tiers 1-3)** - pluggable escalation; static-JS route/endpoint extraction; deterministic handlers
- [ ] **Phase 6: Analysis ladder — bounded QuickJS (Tier 4)** - embed rquickjs with hard memory/stack/interrupt limits; run request-construction/route/handler logic
- [ ] **Phase 7: Release engineering & hardening** - reproducible static musl release, feature flags, size/strip, full test suite + docs

## Phase Details

### Phase 1: Foundation & static-binary proof
**Goal**: Prove the build premise and lay the scaffold — a single statically-linked
`x86_64-unknown-linux-musl` binary, built with reqwest+rustls, that fetches one URL and
prints status; plus the CLI/config/logging/error skeleton every later phase builds on.
**Depends on**: Nothing (first phase)
**Requirements**: BUILD-01 (proof), BUILD-02 (skeleton), BUILD-03 (test scaffold)
**Success Criteria** (what must be TRUE):
  1. `cargo build --target x86_64-unknown-linux-musl --release` yields a binary where `ldd` reports "not a dynamic executable" (fully static)
  2. Running it against a URL performs a rustls HTTPS GET and prints the status + final URL
  3. CLI (clap) + layered config (figment) + tracing logging + typed errors are wired and covered by a smoke test
  4. A **risk spike** confirms the C-dependency crates (ring, mimalloc, rquickjs) each compile+link statically on musl (feature-gated, not yet used) — retiring the static-C risk up front
**Plans**: TBD

### Phase 2: Crawl engine
**Goal**: A concurrent crawler that walks a target within scope: normalized-dedup frontier,
bounded worker pool, depth/page/time limits, robots.txt + per-host rate limiting, extracting
links to feed the frontier.
**Depends on**: Phase 1
**Requirements**: CRAWL-01, CRAWL-02, CRAWL-03, CRAWL-04, CRAWL-05, EXTRACT-01
**Success Criteria**:
  1. Crawls a bundled local test site concurrently (configurable worker count) and never fetches the same canonical URL twice
  2. Stays within configured scope (host + include/exclude) and stops cleanly at depth/page/time limits
  3. Honors robots.txt and a per-host rate limit (both toggleable), verifiable from request timing/logs
  4. Discovered in-scope links are enqueued and crawled transitively
**Plans**: TBD

### Phase 3: Attack-surface extraction & output
**Goal**: Turn crawled pages into a structured attack-surface inventory — forms with inputs,
parameters and endpoints, normalized to collapse near-duplicates — emitted as machine-readable
JSON and a human summary.
**Depends on**: Phase 2
**Requirements**: EXTRACT-02, EXTRACT-03, OUT-01, OUT-02
**Success Criteria**:
  1. Every discovered form is captured with method, action, and each input's name/type
  2. A normalized parameter/endpoint inventory collapses dynamic-value duplicates (e.g. `?id=1` / `?id=2`)
  3. A run emits a structured JSON report (URLs, forms, params, per-URL status) consumable by a downstream tool
  4. A concise human-readable summary (counts + notable items) prints to the terminal
**Plans**: TBD

### Phase 4: Authentication subsystem
**Goal**: Reach authenticated surface via all five mechanisms, staying logged in across a
long crawl.
**Depends on**: Phase 2 (crawl loop), Phase 3 (surface output shows the gained surface)
**Requirements**: AUTH-01, AUTH-02, AUTH-03, AUTH-04, AUTH-05, AUTH-06
**Success Criteria**:
  1. Form login submits credentials (incl. hidden CSRF fields), captures session cookies, and subsequent requests are authenticated
  2. HTTP Basic/Digest, Bearer/API-key, and cookie/session import each authenticate a crawl against a matching test endpoint
  3. OAuth2 (authorization-code+PKCE and client-credentials) obtains a token that is attached to requests
  4. On session loss (login redirect / logout marker) the crawler re-authenticates and continues
  5. An authenticated crawl reaches pages an unauthenticated crawl cannot (demonstrable surface delta)
**Plans**: TBD

### Phase 5: Analysis ladder — framework + static JS (Tiers 1-3)
**Goal**: Introduce the pluggable, cost-graduated analysis pipeline; add Tier-2 static
JavaScript analysis (extract routes/endpoints/request templates without executing) and Tier-3
deterministic built-in handlers; escalate only when a rule justifies it.
**Depends on**: Phase 3 (extraction + surface model)
**Requirements**: RENDER-01, RENDER-02, RENDER-03
**Success Criteria**:
  1. Each response passes through the tiered pipeline cheapest-first and escalates to a higher tier only when a rule/heuristic fires; tiers are individually toggleable
  2. Static JS analysis extracts endpoints/routes/request templates from inline + bundled JS (no execution) and feeds them into the frontier + attack surface
  3. Deterministic handlers synthesize endpoints/requests for at least one recognized client-side pattern
  4. On a JS-driven test page, the ladder discovers surface that Tier-1 HTML extraction alone misses
**Plans**: TBD

### Phase 6: Analysis ladder — bounded QuickJS (Tier 4)
**Goal**: Add the bounded QuickJS logic tier — an instrumented JS engine (not a browser) that
executes request-construction, route registration, event handlers, validation, DOM-lite, and
API-response processing under hard memory/stack/interrupt limits — while keeping the default
build a single static binary.
**Depends on**: Phase 5 (ladder framework)
**Requirements**: RENDER-04, RENDER-05
**Success Criteria**:
  1. QuickJS execution is feature-gated (`jsexec`) and the default build remains a single static musl binary; `--features jsexec` still produces a static binary
  2. Enforced memory limit, stack limit, and interrupt/timeout are demonstrably applied (a hostile/looping script is bounded and killed, not the crawler)
  3. On a test page whose endpoints are only reachable via client-side request-construction, Tier-4 discovers requests that Tiers 1-3 miss, feeding them to the surface
  4. QuickJS runs only when the ladder escalates to it (justified), not on every page
**Plans**: TBD

### Phase 7: Release engineering & hardening
**Goal**: Ship it — a reproducible, size-optimized static musl release, clean feature-flag
matrix, a full deterministic test suite, and user + contributor docs.
**Depends on**: Phases 1-6
**Requirements**: BUILD-01 (final), BUILD-03 (final)
**Success Criteria**:
  1. A documented, reproducible release build (ring/webpki-roots or cargo-zigbuild) produces a stripped static musl binary; `Cargo.lock` + `rust-toolchain.toml` pinned
  2. Feature flags (`perf-alloc`, `persist`, `jsexec`; `render`/Tier-5 explicitly absent/deferred) build cleanly in every valid combination; default is fully static
  3. A deterministic, network-free test suite (unit + integration against a bundled local server) passes end to end
  4. README + contributor docs let a new user go from clone to a running authenticated crawl
**Plans**: TBD

## Progress

**Execution Order:** 1 → 2 → 3 → 4 → 5 → 6 → 7

| Phase | Plans Complete | Status | Completed |
|-------|----------------|--------|-----------|
| 1. Foundation & static-binary proof | 0/TBD | Not started | - |
| 2. Crawl engine | 0/TBD | Not started | - |
| 3. Attack-surface extraction & output | 0/TBD | Not started | - |
| 4. Authentication subsystem | 0/TBD | Not started | - |
| 5. Analysis ladder — framework + static JS | 0/TBD | Not started | - |
| 6. Analysis ladder — bounded QuickJS | 0/TBD | Not started | - |
| 7. Release engineering & hardening | 0/TBD | Not started | - |

## Requirement → Phase traceability

| Phase | Requirements |
|---|---|
| 1 | BUILD-01 (proof), BUILD-02, BUILD-03 (scaffold) |
| 2 | CRAWL-01, CRAWL-02, CRAWL-03, CRAWL-04, CRAWL-05, EXTRACT-01 |
| 3 | EXTRACT-02, EXTRACT-03, OUT-01, OUT-02 |
| 4 | AUTH-01, AUTH-02, AUTH-03, AUTH-04, AUTH-05, AUTH-06 |
| 5 | RENDER-01, RENDER-02, RENDER-03 |
| 6 | RENDER-04, RENDER-05 |
| 7 | BUILD-01 (final), BUILD-03 (final) |

_All 24 v1.0 requirements mapped. Coverage: 100%._
