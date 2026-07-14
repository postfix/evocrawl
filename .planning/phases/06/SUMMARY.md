# Phase 6 — Summary: Analysis ladder (framework + static JS, Tiers 1–3)

**Verdict: PASSED.** All four Phase-6 ROADMAP success criteria hold with real, network-free test
evidence (see `VERIFICATION.md`). EvoCrawl now runs every fetched response through a **pluggable,
cost-graduated analysis ladder**: Tier 1 (HTML extraction) always runs; the ladder escalates to
Tier 2 (static JavaScript analysis via **oxc**, no execution) and Tier 3 (deterministic client-side
handlers) **only when a justification rule fires** (scripts present / SPA markers / route manifest /
data-endpoint attrs). JavaScript-only endpoints — from inline `<script>`, linked bundles, route
tables, JSON manifests, and `data-*` conventions — now reach the frontier + attack surface that
Tier-1 HTML extraction alone misses (RENDER-01/02/03). The single-static-musl + rustls-only + single-
reqwest invariants still hold; tests are deterministic (**94 passed**, up from ~75).

## What shipped

Three new modules + a shared discovery model + extraction/crawl/report/CLI/config wiring (POC files
untouched):

- **`src/ladder.rs`** (new) — the ladder framework (RENDER-01):
  - `ResponseCtx{url,status,content_type,body}` with `is_html()`/`is_javascript()` classifiers.
  - `trait Tier { id(); analyze(&ResponseCtx,&mut Discovered) -> Signals }` — pluggable tiers.
  - `Signals` (is_javascript / has_scripts / script_bytes / spa_markers / route_manifest /
    data_endpoints / unresolved_routes) that **accumulate** across tiers (a route table found in
    Tier 2 can justify Tier 3), `merge`d monotonically.
  - `EscalationPolicy::justifies(next, &Signals)` — Tier 1 always; Tier 2 iff JS / SPA markers /
    unresolved routes / inline-script bytes ≥ threshold; Tier 3 iff SPA markers / manifest / data-attrs.
  - `Ladder{tiers, policy}` + `LadderConfig{tier1,tier2,tier3,escalate_min_script_bytes}` +
    `run()->LadderOutcome{discovered,tiers_run,signals}` (cheapest-first, escalate-only-when-justified,
    per-tier toggles). Tier 2 is `#[cfg(feature="jstier2")]`-assembled.
  - `HtmlTier` (Tier 1) wraps the existing `extract_page` behind the trait; it also stashes inline
    scripts + enqueues `<script src>` bundles and emits the escalation markers.
  - Shared helpers `looks_like_url`, `substitute_placeholders` (`${x}`/`{p}` → `1`), and
    `record_discovered` (endpoint always; concrete GET → also a frontier link).
- **`src/jsanalyze.rs`** (new, `#[cfg(feature="jstier2")]`) — Tier 2 static JS (RENDER-02):
  - `StaticJsTier` parses the response body (JS bundles) or Tier-1's stashed inline scripts with
    **oxc** (`SourceType::mjs().with_jsx(true)`, no execution). A `UrlVisitor` (`oxc_ast_visit::Visit`)
    collects URL-shaped string + template literals and `fetch`/`axios.<m>`/`XMLHttpRequest.open`/
    generic `.get/.post/…` call URLs with their HTTP method (arg spans tracked so a request-call URL
    isn't double-recorded as a spurious GET by the literal sweep). Template literals reconstruct
    `${…}` → `{param}`. `has_route_table` sets the Tier-3 escalation signal.
  - **Regex fallback** (`URL_LITERAL` `LazyLock<Regex>`) runs on `panicked`/partial parses so
    minified/broken bundles still yield URLs instead of being dropped.
- **`src/handlers.rs`** (new) — Tier 3 deterministic handlers (RENDER-03), execution-free:
  1. **JSON route manifest** (`<script type="application/json">` — plain path arrays, arrays of
     `{path}` objects, or `{routes|children|paths:[…]}`) → a GET endpoint per path.
  2. **`data-endpoint`/`data-url`/`data-api`** attribute convention → endpoint with method from
     `data-method` (default GET).
- **`src/surface.rs`** (extended) — `DiscoveredEndpoint{url,method,source}`: a tier-synthesized
  endpoint carried through the report with provenance (distinct from the normalized `Endpoint`).
- **`src/extract.rs`** (extended) — `PageExtract` gained `scripts` (inline bodies), `script_srcs`
  (resolved bundle links), and `HtmlMarkers{spa,json_scripts,data_endpoints}`, all from the single
  parse pass. `<script type="application/json">` and templates are excluded from executable scripts.
- **`src/crawl.rs`** (wired) — `CrawlOptions.ladder`; `WorkerCtx.ladder: Arc<Ladder>` (built once);
  `fetch_one` now reads the body for successful **HTML or JS** responses and runs `ladder.run(...)`
  in `spawn_blocking`; `WorkerOutput::Fetched` + `CrawlReport` carry `discovered_endpoints` (deduped);
  ladder links flow through the existing scope/destructive/depth `enqueue_candidate` path. Linked
  bundles are enqueued as links, fetched by the normal frontier, and re-enter the ladder as a JS
  `ResponseCtx` (no side-channel fetch).
- **`src/report.rs`** (extended) — `AttackSurface.discovered_endpoints`; `from_report` also observes
  each discovered endpoint URL into the normalized inventory (so JS-only + POST-only endpoints reach
  the surface even when never fetched); NDJSON + human summary include them.
- **`src/config.rs` + `src/cli.rs`** — `tier1_enabled`/`tier2_enabled`/`tier3_enabled` +
  `escalate_min_script_bytes` config (figment-layered) + CLI `--no-tier1/2/3`,
  `--escalate-min-script-bytes N`.
- **`Cargo.toml`** — `jstier2` (default) now enables `oxc_allocator/oxc_ast/oxc_ast_visit/oxc_parser/
  oxc_span` (pure Rust); `regex` added as a direct dep for the fallback.

Tests: `tests/ladder.rs` (new, 5 integration tests over an in-process JS-driven fixture: JS-only
discovery reaching the surface; Tier-1-only misses them; Tier-3 manifest+data-attr synthesis; Tier-3
toggle; pure-HTML escalation guard) + unit tests in `ladder.rs` (5), `jsanalyze.rs` (5), `handlers.rs`
(4), `extract.rs` (existing, still green).

## Actual resolved crate versions (from `Cargo.lock`)

| crate | resolved | notes |
|---|---|---|
| oxc_allocator / oxc_ast / oxc_ast_visit / oxc_parser / oxc_span | 0.140.0 | Tier-2 static JS. Pure Rust, musl-clean, MSRV 1.95 (builds on local rustc 1.96). Version-locked in lockstep. |
| regex | 1.13.0 | Tier-2 regex fallback (already transitive; now a direct dep). Pure Rust. |

No TLS/HTTP change: reqwest stays **0.13.4** (count 1); no openssl/native-tls/aws-lc/boring in the
lock; rustls + ring + webpki-roots unchanged.

## Design decisions (derived; no design fork)

1. **Escalation via accumulating signals.** Tiers run in cost order; a higher tier runs iff enabled
   AND its justification rule fires against the signals gathered so far — so a route table found in
   Tier 2 can justify Tier 3, and a pure-HTML page never invokes Tier 2/3.
2. **Bundles via the frontier, not a side channel.** `<script src>` becomes a frontier link; when
   fetched, its JS response re-enters the ladder (`is_javascript` seeds the Tier-2 signal). One code
   path, reuses scope/robots/rate/dedup.
3. **Both an endpoint record and a frontier link.** Concrete GET URLs feed the frontier (→ fetched →
   surface); every discovery is also a `DiscoveredEndpoint` observed into the inventory, so POST-only
   or unreachable JS endpoints still reach the surface. Non-GET / templated URLs are surface-only
   (never blindly GET a declared-POST endpoint, never GET a guessed `${id}` URL).
4. **Literal sweep + call visitor, de-duplicated by span.** All URL-shaped literals are GET
   candidates (route tables, config URLs); request calls add method precision. The URL argument of a
   request call is span-tracked so it isn't re-recorded as a spurious GET.
5. **Regex fallback is degraded-mode, not primary** — only on `panicked`/partial oxc parses, so a
   minified/broken bundle yields URLs instead of being dropped (STACK guidance).
6. **No module cycle:** `ladder` → {`extract`,`normalize`,`surface`,`jsanalyze`,`handlers`};
   `jsanalyze`/`handlers` → `ladder` (trait + helpers) + `surface`/`normalize`; `crawl`/`report` →
   `ladder`. (`jsanalyze`/`handlers` depend on `ladder` for the trait; `ladder` references them only
   through `Box<dyn Tier>` in its constructor — no type cycle.)

## Standing invariants — status this phase

- Single static musl binary (default build): PASS — `file` → `statically linked, stripped`;
  `ldd` → `not a dynamic executable` (5.3M). Built with `cargo zigbuild` (host has no musl-gcc).
  oxc is pure Rust and introduced no C/TLS dep.
- rustls only, no OpenSSL/native-tls/aws-lc: PASS — `Cargo.lock` grep clean; reqwest count 1 (0.13.4).
- Deterministic, network-free tests: PASS — 94 tests, all in-process fixture or pure logic.
- Feature gating: PASS — `--no-default-features` compiles (Tier 2 cfg-compiled out).

## Not done (correctly out of scope)

Tier 4 bounded QuickJS (Phase 7 — `jstier4_qjs` stays off, rquickjs untouched), Tier 5 render (v2),
`jstier2_ts` tree-sitter path (optional, deferred), and release engineering (Phase 8). A pre-existing
ordering-dependent flake in two `session.rs` unit tests (a reqwest client built before any test
installed the rustls ring provider) was made self-sufficient with the same `install_default()` idiom
already used in `robots.rs` — no behavior change.
