# Phase 2 — Context: Crawl engine

## Goal (from ROADMAP Phase 2)

A concurrent crawler that walks a target within scope: normalized-dedup frontier, bounded
worker pool, depth/page/time limits, robots + per-host rate limiting, destructive-action
avoidance and redirect-scope safety, extracting links to feed the frontier. Ships an
`evocrawl crawl <URL>` subcommand built on the Phase-1 scaffold.

## Requirements in scope

| REQ | Meaning | Where |
|---|---|---|
| CRAWL-01 | Concurrent, bounded, configurable worker pool (tokio) | `crawl.rs` (Semaphore + JoinSet coordinator) |
| CRAWL-02 | Frontier w/ URL normalization + dedup — never fetch same canonical URL twice | `frontier.rs` (DashSet on normalized key) + `normalize.rs` |
| CRAWL-03 | Scope: host allow + include/exclude patterns; never fetch out-of-scope | `scope.rs` |
| CRAWL-04 | depth / max-pages / time limits + graceful stop flushing output | `crawl.rs` (limits + signal + deadline) |
| CRAWL-05 | Politeness: per-host rate limit + robots.txt, both toggleable | `ratelimit.rs` (governor keyed) + `robots.rs` (texting_robots) |
| CRAWL-06 | Destructive-action avoidance (logout/delete/... links), configurable blocklist; never auto-submit forms | `destructive.rs` |
| EXTRACT-01 | Extract in-scope links from HTML → frontier | `extract.rs` (scraper) |
| SEC-01 | Off-scope/cross-origin redirect recorded but NOT followed; chain cannot leave scope | `crawl.rs` (manual redirect loop, Policy::none) |

**Non-goals (later phases):** form/param inventory (Phase 3), auth (4/5), analysis ladder (6/7).
EXTRACT-01 (navigable links feeding the frontier) IS in scope; form-action extraction is deferred
to Phase 3's form work. Forms are never submitted in Phase 2, so "no auto-submit destructive
forms" holds by construction.

## What Phase 1 already provides (build on, don't rescaffold)

- Cargo lib+bin `evocrawl`; `src/{main,lib,cli,config,error,fetch,qjs}.rs`.
- `fetch.rs::build_client` — a rustls (ring + webpki-roots) reqwest client; TLS setup to reuse.
- `cli.rs` clap-derive with global `--config/-c`, `--log-level`, subcommand `fetch`.
- `config.rs` figment layering (defaults → TOML → `EVOCRAWL_*` env → CLI overrides).
- `error.rs` typed `EvoError` + defaulted `Result` alias.
- Static-musl build via `cargo zigbuild --release --target x86_64-unknown-linux-musl` (host has
  no `musl-gcc`; zig cc supplies the C toolchain for ring). `Cargo.lock` + `rust-toolchain.toml` pinned.

## Stack decisions locked (from STACK-core.md, versions confirmed in Cargo.lock this phase)

- **scraper 0.27.0** — DOM + CSS selectors for link extraction; run parse in `spawn_blocking` (CPU-bound sync).
- **dashmap 6.2.1** — concurrent visited-set (`DashSet`) + per-host robots cache.
- **governor 0.10.4** — keyed per-host rate limiter (`RateLimiter::keyed` + `until_key_ready`).
- **futures 0.3.32** — combinators (available; coordinator uses tokio Semaphore + JoinSet).
- **texting_robots 0.2.2** — `Robot::new(agent, bytes)` / `robot.allowed(url)` / `robot.delay`.
- **url 2.5.8** — WHATWG parse/join; drops default ports & lowercases host on parse.
- **tokio 1.52** — added `sync` feature (Semaphore/mpsc); `signal` already present (Ctrl-C).

## Design decisions (derived, no fork)

1. **Coordinator-owned frontier, semaphore-bounded workers.** A single coordinator loop owns a
   `VecDeque` frontier (no lock needed) + a `DashSet` visited-set; it drains the frontier spawning
   worker tasks each holding an `OwnedSemaphorePermit` (`try_acquire_owned` — never block the
   coordinator), then awaits `JoinSet::join_next` to reclaim permits and absorb discovered links.
   Termination: frontier empty AND JoinSet empty → `join_next` returns `None`. Concurrency is
   bounded by the semaphore = configurable `concurrency`.
2. **Normalization → dedup key, original → fetch.** `normalize(base, raw)` resolves relative,
   strips fragment, drops default port (url does this), sorts query pairs, strips tracking params
   (`utm_*`, `fbclid`, `gclid`, ...). Dedup key = normalized string; fetch URL = resolved (fragment
   removed) so query-order-sensitive servers still get the original order.
3. **Scope keyed on authority (host:port).** Seed authority auto-allowed. Extra `--scope-host`
   entries match host-only (no port) or host:port (with port). This makes a same-host different-port
   listener off-scope — exactly the cross-origin case the SEC-01 / scope tests exercise.
4. **SEC-01 via manual redirects.** Crawl client uses `redirect::Policy::none()`. On a 3xx, resolve
   `Location` against the request URL, scope-check BEFORE following: in-scope → follow (loop, capped
   by `max_redirects`); off-scope → record `off_scope_redirect`, do not follow. The chain re-checks
   scope every hop, so it cannot leave scope.
5. **Destructive avoidance at enqueue.** Discovered links matching the blocklist (default:
   logout/signout/signoff/logoff/delete/remove/destroy/drop) are recorded `skipped_destructive` and
   never enqueued. Applies to discovered links only — an explicit seed URL is honored. Configurable
   list; toggleable. Forms are never submitted this phase.
6. **Robots + rate in the worker.** robots.txt fetched once per authority (cached, not rate-limited),
   `robot.allowed` gates the page GET (disallowed → `skipped_robots`); the per-host governor limiter
   is awaited before each page GET. Both independently toggleable (`respect_robots`, `rate_per_sec`=0 off).

## Anti-patterns to avoid (POC LANDMINES)

- **No silent-failure orchestration** (LM-D): limits/robots/scope decisions are recorded in the
  report, not swallowed; a stop reason is always emitted.
- **No unscoped teardown** (LM-22): graceful stop only affects this crawl's own tasks.
- **No hardcoded env** (LM-C): every knob (concurrency/limits/scope/rate/robots/blocklist/UA) is a
  CLI flag + config field with a sane default; the test server binds an ephemeral 127.0.0.1 port.
- **Bounded everything** (LM-24/26): redirect chains capped; no fixed sleeps as readiness; deadline
  + max-pages + depth all enforced.

## Verification plan (deterministic, network-free)

An in-process raw-tokio HTTP/1.1 fixture server on `127.0.0.1:ephemeral` (zero new deps, full
control) serves a small site: linked pages (`/ /a /b /c`), a cycle (`/a`↔`/b`), dedup variants
(`/a#frag`, `/a?utm_source=x`), a `/logout` + `/delete/item` (destructive), `/private/secret`
(robots-disallowed), `/redir-in`→`/c` (in-scope 302), `/redir-off`→ second listener (off-scope
302), and an off-scope link to the second listener. Per-path request counters + a peak-concurrency
gauge on the server give the evidence. Tests assert each success criterion; `cargo test` runs them.
Then rebuild `--release --target x86_64-unknown-linux-musl` and re-check `file`/`ldd` static.
