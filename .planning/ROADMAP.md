# Roadmap: EvoCrawl (Rust) — v1.0 Foundation Crawler

## Overview

Build a fast, self-contained Rust security-testing crawler — single static musl binary,
authenticated, with a cost-graduated content-analysis ladder — from an empty repo to a
shippable v1.0. **Risk-first:** Phase 1 retires the existential build risk (static musl
rustls single binary; do the C-dependency crates — ring, mimalloc, QuickJS — link statically,
*and does QuickJS's interrupt actually bound a hostile script*) before any feature work. Each
later phase adds one coherent, independently demoable capability. Evolutionary search and
active vuln detection are deliberately v2 — this milestone builds the foundation they need.

> Incorporates the independent roadmap red-team (`.planning/ROADMAP-REDTEAM.md`, verdict
> SHIP-WITH-CHANGES): auth split into stateless/stateful phases; new SEC target-safety
> requirements; destructive-action avoidance (CRAWL-06); bounded re-login; the single-binary
> invariant promoted to a standing per-phase check; the QuickJS bound proven functionally in
> Phase 1, not just linked.

## Standing invariants (verified EVERY phase)

- **Single static binary:** the default-feature build for `x86_64-unknown-linux-musl` stays
  fully static — every phase's verification includes `ldd target/…/evocrawl` → "not a dynamic
  executable". Guards against a silent regression (e.g. a dep pulling reqwest 0.12 + a second
  TLS stack, or OpenSSL) between the Phase-1 and Phase-8 bookends.
- **rustls only:** no `native-tls`/OpenSSL in the dependency tree (checked each phase).
- **Deterministic tests:** no phase introduces a network-dependent or flaky test.

## Phases

- [ ] **Phase 1: Foundation & static-binary proof** - scaffold + CLI/config/logging + a static musl rustls binary that fetches one URL; smoke-link AND functionally smoke-bound the risky C deps
- [ ] **Phase 2: Crawl engine** - concurrent frontier w/ normalized dedup, scope, limits, robots + politeness, destructive-action + redirect-scope safety; links feed the frontier
- [ ] **Phase 3: Attack-surface extraction & output** - forms/inputs + parameter/endpoint inventory; structured JSON + human summary
- [ ] **Phase 4: Stateless authentication** - Basic/Digest, Bearer/API-key, cookie/session import; credential-leak safety
- [ ] **Phase 5: Stateful authentication** - form login (session cookies), OAuth2, auth-aware bounded re-login
- [ ] **Phase 6: Analysis ladder — framework + static JS (Tiers 1-3)** - pluggable escalation; static-JS route/endpoint extraction; deterministic handlers
- [ ] **Phase 7: Analysis ladder — bounded QuickJS (Tier 4)** - embed rquickjs with hard memory/stack/interrupt limits; run request-construction/route/handler logic
- [ ] **Phase 8: Release engineering & hardening** - reproducible static musl release, feature flags, size/strip, full test suite + docs

## Phase Details

### Phase 1: Foundation & static-binary proof
**Goal**: Prove the build premise and lay the scaffold — a single statically-linked
`x86_64-unknown-linux-musl` binary, built with reqwest+rustls, that fetches one URL and prints
status; plus the CLI/config/logging/error skeleton every later phase builds on.
**Depends on**: Nothing (first phase)
**Requirements**: BUILD-02, BUILD-03 (scaffold), BUILD-01 (proof)
**Success Criteria** (what must be TRUE):
  1. `cargo build --target x86_64-unknown-linux-musl --release` yields a binary where `ldd` reports "not a dynamic executable"
  2. Running it against a URL performs a rustls HTTPS GET (via the ring/webpki-roots path) and prints status + final URL
  3. CLI (clap) + layered config (figment) + tracing logging + typed errors are wired and smoke-tested
  4. **Risk spike (retires the two deepest risks up front):** (a) ring, mimalloc, and rquickjs each compile+link statically on musl (feature-gated, unused); (b) a *functional* rquickjs smoke proves an `set_interrupt_handler` kills an infinite-loop script and `set_max_stack_size` bounds deep recursion — so the QuickJS-bounding premise is validated in Phase 1, not discovered in Phase 7
**Plans**: TBD

### Phase 2: Crawl engine
**Goal**: A concurrent crawler that walks a target within scope: normalized-dedup frontier,
bounded worker pool, depth/page/time limits, robots + per-host rate limiting, destructive-action
avoidance and redirect-scope safety, extracting links to feed the frontier.
**Depends on**: Phase 1
**Requirements**: CRAWL-01, CRAWL-02, CRAWL-03, CRAWL-04, CRAWL-05, CRAWL-06, EXTRACT-01, SEC-01
**Success Criteria**:
  1. Crawls a bundled local test site concurrently (configurable workers) and never fetches the same canonical URL twice
  2. Stays within configured scope and stops cleanly at depth/page/time limits; **an off-scope redirect is recorded but not followed** (SEC-01)
  3. Honors robots.txt + a per-host rate limit (both toggleable), verifiable from timing/logs
  4. **Does not follow logout/delete/state-changing links or auto-submit destructive forms** by default (CRAWL-06), verifiable against a test site with a `/logout` and a delete link
  5. Discovered in-scope links are enqueued and crawled transitively
**Plans**: TBD

### Phase 3: Attack-surface extraction & output
**Goal**: Turn crawled pages into a structured attack-surface inventory — forms with inputs,
parameters and endpoints, normalized to collapse near-duplicates — emitted as JSON and a summary.
**Depends on**: Phase 2
**Requirements**: EXTRACT-02, EXTRACT-03, OUT-01, OUT-02
**Success Criteria**:
  1. Every discovered form is captured with method, action, and each input's name/type
  2. A normalized parameter/endpoint inventory collapses dynamic-value duplicates (e.g. `?id=1`/`?id=2`)
  3. A run emits a structured JSON report (URLs, forms, params, per-URL status) consumable downstream
  4. A concise human-readable summary (counts + notable items) prints to the terminal
**Plans**: TBD

### Phase 4: Stateless authentication (credential injection)
**Goal**: Authenticate via the stateless mechanisms — nothing to keep alive, just correct
per-request credentials — with credential-leak safety.
**Depends on**: Phase 2 (crawl loop)
**Requirements**: AUTH-02, AUTH-03, AUTH-04, SEC-02
**Success Criteria**:
  1. HTTP Basic and Digest each authenticate a crawl against a matching test endpoint
  2. Bearer token / API-key (Authorization or custom header) is injected on every in-scope request
  3. A pre-existing session imported from a cookie file (Netscape/JSON) and/or headers file authenticates a crawl
  4. **Credentials never leak off-scope** (SEC-02): on a redirect to a cross-origin host, no Authorization header / cookie / token is sent — verifiable against a test redirect to a sink host
**Plans**: TBD

### Phase 5: Stateful authentication (session lifecycle)
**Goal**: The stateful mechanisms — establish and maintain a login session across a long crawl.
**Depends on**: Phase 4 (shared auth config + credential-leak guard), Phase 3 (surface delta shows gained access)
**Requirements**: AUTH-01, AUTH-05, AUTH-06
**Success Criteria**:
  1. Form login submits credentials (incl. hidden CSRF fields), captures session cookies, and subsequent requests are authenticated
  2. OAuth2 (authorization-code+PKCE and client-credentials) obtains a token (via the reqwest-0.13 client, no second TLS stack) that is attached to requests
  3. On session loss (login redirect / logout marker) the crawler re-authenticates and continues, with **bounded retries + backoff** (a permanently-failing login gives up instead of looping)
  4. An authenticated crawl reaches pages an unauthenticated crawl cannot (demonstrable surface delta)
**Plans**: TBD

### Phase 6: Analysis ladder — framework + static JS (Tiers 1-3)
**Goal**: The pluggable, cost-graduated analysis pipeline; Tier-2 static JavaScript analysis
(routes/endpoints/request templates without executing) and Tier-3 deterministic handlers.
**Depends on**: Phase 3 (extraction + surface model)
**Requirements**: RENDER-01, RENDER-02, RENDER-03
**Success Criteria**:
  1. Each response passes through the tiered pipeline cheapest-first and escalates only when a rule/heuristic fires; tiers are individually toggleable
  2. Static JS analysis (oxc) extracts endpoints/routes/request templates from inline + bundled JS (no execution) into the frontier + attack surface
  3. Deterministic handlers synthesize endpoints/requests for at least one recognized client-side pattern
  4. On a JS-driven test page, the ladder discovers surface that Tier-1 HTML extraction alone misses
**Plans**: TBD

### Phase 7: Analysis ladder — bounded QuickJS (Tier 4)
**Goal**: The bounded QuickJS logic tier — an instrumented JS engine (not a browser) running
request-construction/route/handler/validation/DOM-lite logic under hard limits — keeping the
default build a single static binary.
**Depends on**: Phase 6 (ladder framework); Phase 1 (QuickJS bounding already proven functionally)
**Requirements**: RENDER-04, RENDER-05
**Success Criteria**:
  1. QuickJS is feature-gated (`jstier4_qjs`); the default build stays a single static musl binary and `--features jstier4_qjs` still produces a static binary (`ldd` clean)
  2. Enforced memory limit, stack limit, and interrupt/timeout are demonstrably applied to a hostile/looping script (it is bounded and killed, not the crawler). **The build does not enable rquickjs `rust-alloc`/`allocator`** (which would silently NO-OP `set_memory_limit`) — verified
  3. On a test page whose endpoints are only reachable via client-side request-construction, Tier-4 discovers requests Tiers 1-3 miss, feeding them to the surface
  4. QuickJS runs only when the ladder escalates to it (justified), not on every page
**Plans**: TBD

### Phase 8: Release engineering & hardening
**Goal**: Ship it — a reproducible, size-optimized static musl release, clean feature-flag
matrix, a full deterministic test suite, and user + contributor docs.
**Depends on**: Phases 1-7
**Requirements**: BUILD-01 (final), BUILD-03 (final)
**Success Criteria**:
  1. A documented, reproducible release build (ring/webpki-roots or cargo-zigbuild) produces a stripped static musl binary; `Cargo.lock` + `rust-toolchain.toml` pinned
  2. Every declared feature flag (`jstier2` default, `jstier2_ts`, `jstier4_qjs`, `perf-alloc`) builds cleanly in each valid combination and the default stays fully static (`persist`/redb is explicitly v2-optional/experimental, not part of the required matrix; `render`/Tier-5 absent)
  3. A deterministic, network-free test suite (unit + integration against a bundled local server) passes end to end
  4. README + contributor docs let a new user go from clone to a running authenticated crawl
**Plans**: TBD

## Progress

**Execution Order:** 1 → 2 → 3 → 4 → 5 → 6 → 7 → 8

| Phase | Plans Complete | Status | Completed |
|-------|----------------|--------|-----------|
| 1. Foundation & static-binary proof | 0/TBD | Not started | - |
| 2. Crawl engine | 0/TBD | Not started | - |
| 3. Attack-surface extraction & output | 0/TBD | Not started | - |
| 4. Stateless authentication | 0/TBD | Not started | - |
| 5. Stateful authentication | 0/TBD | Not started | - |
| 6. Analysis ladder — framework + static JS | 0/TBD | Not started | - |
| 7. Analysis ladder — bounded QuickJS | 0/TBD | Not started | - |
| 8. Release engineering & hardening | 0/TBD | Not started | - |

## Requirement → Phase traceability

| Phase | Requirements |
|---|---|
| 1 | BUILD-02, BUILD-03 (scaffold), BUILD-01 (proof) |
| 2 | CRAWL-01, CRAWL-02, CRAWL-03, CRAWL-04, CRAWL-05, CRAWL-06, EXTRACT-01, SEC-01 |
| 3 | EXTRACT-02, EXTRACT-03, OUT-01, OUT-02 |
| 4 | AUTH-02, AUTH-03, AUTH-04, SEC-02 |
| 5 | AUTH-01, AUTH-05, AUTH-06 |
| 6 | RENDER-01, RENDER-02, RENDER-03 |
| 7 | RENDER-04, RENDER-05 |
| 8 | BUILD-01 (final), BUILD-03 (final) |

_All 27 v1.0 requirements mapped (CRAWL 6, EXTRACT 3, AUTH 6, SEC 2, RENDER 5, OUT 2, BUILD 3). Coverage: 100%._
