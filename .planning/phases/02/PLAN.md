# Phase 2 — Plan: Crawl engine

Build order is bottom-up: leaf helpers first (pure, unit-testable), then the engine that composes
them, then CLI/config wiring, then the integration test harness.

## Modules (new, under `src/`)

1. **`normalize.rs`** — `pub fn normalize(base: &Url, raw: &str) -> Option<Normalized>` where
   `Normalized { fetch_url: Url, key: String }`. Resolve `base.join(raw)`; reject non-http(s);
   strip fragment; sort query pairs + drop tracking params for the key; keep original query order in
   `fetch_url`. `TRACKING_PARAMS` const set.
2. **`scope.rs`** — `pub struct Scope { allowed: Vec<HostSpec>, includes, excludes }`;
   `Scope::new(seed: &Url, hosts, includes, excludes)`; `fn in_scope(&self, url: &Url) -> bool`
   (authority match AND include-any (if any) AND exclude-none). `authority(url) -> Option<String>`.
3. **`destructive.rs`** — `pub const DEFAULT_BLOCKLIST` + `pub fn is_destructive(url: &Url, list: &[String]) -> bool`
   (case-insensitive substring on path+query).
4. **`extract.rs`** — `pub fn extract_links(html: &str, base: &Url) -> Vec<Normalized>`: scraper
   parse, select `a[href], area[href]`, normalize each; dedup within page. Sync (call via `spawn_blocking`).
5. **`robots.rs`** — `pub struct RobotsCache { enabled, ua, client, cache: DashMap<String, Arc<Option<Robot>>> }`;
   `async fn allowed(&self, url: &Url) -> bool` (fetch+parse robots.txt once per authority; missing/err → allow).
6. **`ratelimit.rs`** — `pub struct HostRateLimiter(Option<RateLimiter<String,...>>)`;
   `HostRateLimiter::new(per_sec: u32)`; `async fn wait(&self, authority: &str)` (no-op when disabled).
7. **`frontier.rs`** — `pub struct Frontier { queue: VecDeque<QueueItem>, visited: DashSet<String> }`;
   `QueueItem { url: Url, depth: usize }`; `enqueue(&self-mut, n: Normalized, depth) -> bool` (dedup),
   `pop`, `is_empty`, `visited_count`.
8. **`crawl.rs`** — the engine:
   - `pub struct CrawlOptions` (concurrency, max_depth, max_pages, crawl_timeout, scope bits, rate,
     respect_robots, destructive on/off + list, user_agent, max_redirects, timeout) built from `Config` + seed.
   - `pub struct CrawlReport` (fetched pages w/ status+depth, skipped_destructive, skipped_robots,
     off_scope, off_scope_redirects, errors, stopped_reason, pages_fetched) + `Serialize` + `summary()`.
   - `async fn crawl(seed: &str, opts: CrawlOptions) -> Result<CrawlReport>` — coordinator loop.
   - internal `async fn fetch_one(...) -> WorkerOutput` — robots+rate gate, manual redirect loop
     (SEC-01), body read + `spawn_blocking` link extract.
   - `build_crawl_client(...)` — reqwest client w/ `Policy::none()` reusing the rustls-ring path.

## Wiring

- **`fetch.rs`**: extract the rustls `ClientConfig` builder into `pub fn rustls_config() -> Result<ClientConfig>`;
  `build_client` reuses it; `crawl.rs` builds its own no-redirect client from it.
- **`config.rs`**: extend `Config` with crawl fields (all defaulted; existing fields untouched so the
  `config_defaults_are_sane` test still passes). Extend `ConfigOverrides` with the new optional fields.
- **`cli.rs`**: add `Command::Crawl { url, --concurrency, --max-depth, --max-pages, --timeout(crawl),
  --scope-host(multi), --include(multi), --exclude(multi), --rate, --no-robots, --no-rate-limit,
  --no-destructive-filter, --destructive(multi) }`; a `crawl_overrides()` builder.
- **`lib.rs`**: `pub mod {normalize, scope, destructive, extract, robots, ratelimit, frontier, crawl};`
- **`main.rs`**: handle `Command::Crawl` → build opts → `crawl(...)` → print `report.summary()`.

## Tests — `tests/crawl.rs` (deterministic, no external network)

In-process raw-tokio HTTP/1.1 server (helper `spawn_fixture()` returns base URL + `Arc<ServerState>`
with per-path `AtomicUsize` counters + peak-concurrency gauge; a second `spawn_offhost()` for
cross-origin). Fixture routes per CONTEXT. Tests:

- `t_concurrency_and_no_double_fetch` (CRAWL-01/02): concurrency=4, robots/rate off; assert peak
  in-flight ≥ 2 and `/a` fetched exactly once despite 3 dedup variants + a cycle.
- `t_scope_offhost_never_fetched` (CRAWL-03): off-host counter == 0; link recorded in `off_scope`.
- `t_max_pages_stops` + `t_max_depth_stops` (CRAWL-04): fetched ≤ limit; deep page not fetched;
  report `stopped_reason` populated.
- `t_deadline_stops` (CRAWL-04 time + graceful flush): slow server + tiny crawl_timeout → returns
  (no hang) with `stopped_reason == Deadline` and a non-empty flushed report.
- `t_robots_respected` + `t_robots_toggle_off` (CRAWL-05 robots).
- `t_rate_limiter_throttles` (CRAWL-05 rate): unit on `HostRateLimiter` — 3 waits @ 5/s ≥ ~0.35s.
- `t_destructive_skipped` + `t_destructive_toggle_off` (CRAWL-06): `/logout`,`/delete/item` not
  fetched by default, recorded; fetched when disabled.
- `t_redirect_offscope_not_followed` (SEC-01): off-host `/evil` counter == 0; recorded in
  `off_scope_redirects`; in-scope `/redir-in`→`/c` IS followed (`/c` fetched).
- `t_transitive_crawl` (EXTRACT-01/SC5): `/a /b /c` all fetched from seed `/`.
- Plus pure unit tests for `normalize` (fragment/tracking/query-sort/relative) and `scope`.

## Standing-invariant re-check (end of phase)

`cargo test` green → `cargo zigbuild --release --target x86_64-unknown-linux-musl` →
`file` (statically linked) + `ldd` (not a dynamic executable) →
`cargo tree -e no-dev | grep -iE 'openssl|native-tls|aws-lc'` (only pure-Rust openssl-probe).
