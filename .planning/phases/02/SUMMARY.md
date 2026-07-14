# Phase 2 — Summary: Crawl engine

**Verdict: PASSED.** All five Phase-2 ROADMAP success criteria hold with real test/command
evidence (see `VERIFICATION.md`). `evocrawl crawl <URL>` walks a target within scope over a
concurrent normalized-dedup frontier, honors depth/page/time limits with graceful stop, is polite
(per-host rate limit + robots.txt, both toggleable), avoids destructive actions, and enforces
redirect-scope safety (SEC-01). The single-static-musl invariant still holds.

## What shipped

Nine new modules under `src/` (built on the Phase-1 scaffold; the POC files at repo root untouched):

- `normalize.rs` — `normalize(base, raw) -> Normalized { fetch_url, key }`: resolve-against-base,
  http(s)-only, strip fragment, drop default port (url crate), and for the **dedup key** sort query
  pairs + strip tracking params (`utm_*`, `fbclid`, `gclid`, …). Fetch URL keeps original query order.
- `scope.rs` — `Scope` keyed on the URL **authority** (`host:port`); seed authority auto-allowed;
  extra hosts match host-only or exact `host:port`; plus include/exclude substring patterns (CRAWL-03).
- `destructive.rs` — `DEFAULT_BLOCKLIST` (logout/signout/logoff/delete/remove/destroy/drop/…) +
  `is_destructive(url, list)` (case-insensitive on path+query, never host) (CRAWL-06).
- `extract.rs` — `extract_links(html, base)` via **scraper** (`a[href], area[href]`), normalized +
  in-page deduped; run in `spawn_blocking` (CPU-bound sync) (EXTRACT-01).
- `robots.rs` — `RobotsCache` (per-origin `texting_robots::Robot`, fetched once, cached in a
  `DashMap`); missing/unreachable robots → allow-all; toggleable (CRAWL-05).
- `ratelimit.rs` — `HostRateLimiter` = a **governor** keyed GCRA limiter (`with_period` ⇒ strict
  even spacing, burst 1) keyed on authority; `0` disables it (CRAWL-05).
- `frontier.rs` — `Frontier` = coordinator-owned FIFO `VecDeque` + a **dashmap** `DashSet` visited
  set keyed on the normalized key; dedup at enqueue (CRAWL-02).
- `crawl.rs` — the engine: `CrawlOptions`, `CrawlReport` (Serialize), `crawl(seed, opts)`. A single
  coordinator owns the frontier and drains it spawning semaphore-bounded worker tasks
  (`try_acquire_owned` + `JoinSet::join_next`), absorbing discovered links (CRAWL-01, CRAWL-04). The
  crawl reqwest client uses `redirect::Policy::none()`; each 3xx `Location` is scope-checked **before**
  following — off-scope → recorded, not fetched; in-scope → re-enqueued through the frontier so dedup
  still guarantees at-most-once fetch and the chain cannot leave scope (SEC-01). Graceful stop on
  Ctrl-C / deadline / max-pages flushes the report.
- `cli.rs` / `config.rs` / `main.rs` — `crawl` subcommand + config fields + overrides for every knob
  (concurrency, depth, max-pages, crawl-timeout, scope-host, include/exclude, rate, no-rate-limit,
  no-robots, no-destructive-filter, destructive) with figment layering; wired into `main`.
- `fetch.rs` — refactored to expose `rustls_config()` (shared ring/webpki TLS) reused by both the
  single-URL fetch client and the crawl client.

Tests: `tests/crawl.rs` — an in-process raw-tokio HTTP/1.1 fixture server on `127.0.0.1:ephemeral`
(+ a second cross-origin listener) with per-path request counters + a peak-concurrency gauge, 11
deterministic integration tests. Plus new unit tests in each module (normalize/scope/destructive/
extract/frontier/robots/ratelimit). `tests/smoke.rs` updated for the added CLI variant.

## Actual resolved crate versions (from `Cargo.lock`)

| crate | resolved | notes |
|---|---|---|
| scraper | 0.27.0 | DOM + CSS selectors (link extraction); pulls html5ever 0.39.0, selectors 0.38.0, ego-tree 0.11.0 |
| dashmap | 6.2.1 | concurrent visited-set + robots cache |
| governor | 0.10.4 | per-host keyed GCRA rate limiter |
| futures | 0.3.32 | combinators (available; coordinator uses tokio Semaphore/JoinSet) |
| texting_robots | 0.2.2 | robots.txt parse + `allowed()` |

All match STACK-core.md's stated versions exactly. `tokio` gained the `sync` feature (Semaphore/mpsc);
`io-util` added as a **dev-dependency only** (the fixture server), kept out of the release binary.
No new TLS/OpenSSL surface — the tree still shows only pure-Rust `openssl-probe` (a CA-path finder).

## Design decisions (derived; no design fork)

1. **Coordinator-owned frontier + semaphore-bounded workers** — a single loop owns the queue (no
   lock) and drains it via `try_acquire_owned` (never blocks the coordinator) + `JoinSet::join_next`;
   termination is natural when frontier + in-flight both empty. Concurrency = the semaphore.
2. **In-scope redirects re-enqueued through the frontier** (not followed inline) so a target reachable
   both directly and via redirect is still fetched at most once (strict CRAWL-02); every hop is
   scope-checked and loops are capped by dedup, length by max-pages + the per-item `redirect_hops`
   cap. Off-scope redirects are recorded in `off_scope_redirects`, never fetched (SEC-01).
3. **Scope on authority (host:port)** so a same-host different-port listener is off-scope — the exact
   cross-origin boundary the scope + SEC-01 tests exercise with a second local listener.
4. **Politeness split into two independent knobs** — concurrency cap (semaphore) vs per-host request
   rate (governor) — plus robots; each toggleable per STACK guidance.

## Deviations from plan (recorded, none faked)

1. **`futures` is a declared dep but the coordinator uses tokio `Semaphore` + `JoinSet`** rather than
   `buffer_unordered` — the dynamic producer/consumer frontier (workers discover new work) maps more
   cleanly onto an owned queue + JoinSet than a static stream. `futures` stays for later phases.
2. **`max_redirects` repurposed as a per-item redirect-hop cap** (checked in the coordinator when
   enqueuing a redirect target) since the crawl client sets `Policy::none()` and redirects are handled
   manually; reqwest's own redirect limiter is unused on the crawl path.
3. **Rate limiter uses `Quota::with_period` (burst 1)** rather than `Quota::per_second(n)` — the latter
   seeds a full burst of `n` cells (no throttling for the first `n` requests). `with_period` enforces
   even spacing from the first request, which is what a polite crawler wants and what the timing test
   asserts.
4. **`io-util` added as a tokio *dev-dependency*** (needed only by the fixture server's raw
   read/write); it is excluded from the release binary's tokio feature set, so the static build is
   unchanged.

## Standing invariants — status this phase

- Single static musl binary (default build): ✅ `file` → `statically linked, stripped`;
  `ldd` → `not a dynamic executable` (see VERIFICATION).
- rustls only, no OpenSSL/native-tls: ✅ `cargo tree -e no-dev | grep -iE 'openssl|native-tls|aws-lc'`
  → only pure-Rust `openssl-probe` (no `openssl-sys`/`native-tls`/`aws-lc`).
- Deterministic, network-free tests: ✅ all 33 tests use the in-process fixture server or pure logic;
  the live example.com crawl is manual CLI evidence, not a test.
