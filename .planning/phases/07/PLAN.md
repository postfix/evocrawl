# Phase 7 — Plan: Analysis ladder — bounded QuickJS (Tier 4)

## Design
Tier 4 is a new `Tier` impl (`QjsTier`) compiled only under `jstier4_qjs`, registered in the ladder
above Tier 3. It runs the page's executable JS inside a **bounded QuickJS runtime** with an
**instrumented shim harness** so page logic runs without a browser and its constructed
requests/routes are captured in Rust, then fed to the surface + frontier via the existing
`record_discovered` path.

### 1. `src/qjs.rs` — bounded logic engine + Tier impl (extend, keep Phase-1 fns)
- Keep `BoundedOutcome`, `run_with_time_limit`, `run_with_stack_limit` (Phase-1 evidence).
- Add:
  - `pub struct QjsBounds { memory_bytes, stack_bytes, time: Duration }` + `Default` (16 MiB / 512 KiB / 250 ms).
  - `pub struct CapturedRequest { kind, method, url, body: Option<String> }`.
  - `pub struct CapturedRoute { kind, path }`.
  - `pub struct PageLogic { requests: Vec<CapturedRequest>, routes: Vec<CapturedRoute>, outcome: BoundedOutcome }`.
  - `pub fn run_page_logic(scripts: &[String], bounds: &QjsBounds) -> PageLogic`:
    1. `Runtime::new`; `set_max_stack_size(stack)`.
    2. `Context::full`; in `ctx.with`: register host sinks (`Function::new` closures capturing
       `Arc<Mutex<Vec<…>>>`) as `globalThis.__ev_req` / `__ev_route`; eval `HARNESS` preamble
       (strict:false).
    3. `set_memory_limit(memory)` (AFTER setup so setup isn't starved) + `set_interrupt_handler`
       (wall-clock deadline).
    4. `ctx.with`: eval the joined user scripts (strict:false) as `Value` (ignore); map `Err` →
       `BoundedOutcome::Bounded(text)`, `Ok` → `Completed`.
    5. `set_interrupt_handler(None)`; drain the `Arc<Mutex<Vec>>` sinks into `PageLogic`.
  - `HARNESS` const: instrumented shims — `fetch`, `XMLHttpRequest`, `axios(.get/.post/…)` →
    `__ev_req`; `history.pushState/replaceState`, `location.assign/replace`/`href` setter →
    `__ev_route`; DOM-lite (`document`, `__el()` stub, `window=globalThis`, `navigator`, `console`,
    `localStorage/sessionStorage`, `setTimeout` runs cb once, `addEventListener` fires load) so page
    logic runs without throwing. All record instead of performing.
  - `pub struct QjsTier { bounds: QjsBounds }` + `QjsTier::new(bounds)` `impl Tier`:
    - `id() -> TierId::Qjs`.
    - `analyze`: gather scripts (`is_javascript` → `[body]`; else re-extract inline via
      `extract_page(body,url).scripts` — Tier 2 already drained `acc.scripts`); if empty → return
      `Signals::default()`. Call `run_page_logic`; for each request `record_discovered(acc, url,
      req.url, req.method, "jstier4:{kind}")`; for each route `record_discovered(acc, url, path,
      "GET", "jstier4:{kind}")`. Graceful: a `Bounded`/error outcome still records partial captures
      and never panics. Return `Signals::default()`.

### 2. `src/ladder.rs`
- `TierId::Qjs` + `label()="tier4-qjs"`.
- `LadderConfig`: add `tier4: bool` (default true) + `tier4_memory_bytes/tier4_stack_bytes/
  tier4_time_ms` (defaults 16 MiB / 512 KiB / 250). Update the explicit ctor in crawl.rs.
- `EscalationPolicy::justifies`: `TierId::Qjs => s.is_javascript || s.has_scripts`.
- `Ladder::new`: after Tier 3, `#[cfg(feature="jstier4_qjs")]` push `TierEntry{Qjs, cfg.tier4,
  Box::new(crate::qjs::QjsTier::new(QjsBounds{…from cfg}))}`.

### 3. `src/config.rs` + `src/cli.rs` + `src/crawl.rs`
- `Config.tier4_enabled: bool` (default true) + override plumbing; CLI `--no-tier4`.
- `CrawlOptions::from_*`: set `ladder.tier4 = cfg.tier4_enabled` + bounds from defaults.

### 4. Tests (deterministic, network-free, `#![cfg(feature="jstier4_qjs")]`) — `tests/qjs_tier4.rs`
- **(a) JS-constructed discovery** — fixture page whose endpoint is built at runtime
  (`fetch('/api/item/' + id)` with `id` computed) → Tier-4 crawl discovers `/api/item/42` on the
  surface AND it is fetched (frontier); with `tier4:false` it is NOT found (Tiers 1-3 miss it). Also
  a `history.pushState('/spa/profile')` route captured.
- **(b) hostile scripts bounded** — `run_page_logic` unit tests (watchdog-guarded, Phase-1 idiom):
  infinite loop, deep recursion, allocation bomb — each returns `Bounded`, terminates < watchdog.
  Plus an integration crawl where one page's inline JS is `while(true){}`: the crawl COMPLETES
  (tokio timeout) and a sibling good page is still crawled.
- **(c) escalate-only-when-justified** — unit test on `Ladder`: a plain-HTML `ResponseCtx` →
  `tiers_run` excludes `Qjs`; a scripted `ResponseCtx` → includes `Qjs`.
- Run `cargo test` (default, still green) + `cargo test --features jstier4_qjs`.

### 5. Standing-invariant verification
`cargo zigbuild --release --target x86_64-unknown-linux-musl` (default) AND `… --features
jstier4_qjs`; `file` + `ldd` on BOTH (expect "statically linked"/"not a dynamic executable"); grep
Cargo.lock for openssl/native-tls/aws-lc (none) + reqwest count (1); grep Cargo.toml rquickjs line
(no rust-alloc/allocator).

## Non-goals
Tier-5 render (v2); release engineering (Phase 8); async host functions / real network from JS.
