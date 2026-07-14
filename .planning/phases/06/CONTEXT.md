# Phase 6 — Context: Analysis ladder (framework + static JS, Tiers 1–3)

## Goal (from ROADMAP)
The pluggable, cost-graduated analysis pipeline plus Tier-2 static JavaScript analysis
(routes/endpoints/request templates without executing) and Tier-3 deterministic handlers.

Requirements: **RENDER-01** (pluggable, cheapest-first, escalate-only-when-justified, toggleable),
**RENDER-02** (Tier-2 static JS via oxc — no execution), **RENDER-03** (Tier-3 deterministic
handlers for ≥1 client-side pattern). Non-goal here: Tier-4 QuickJS (Phase 7), Tier-5 render (v2).

## Success criteria (must be TRUE)
1. Each response passes through the tiered pipeline cheapest-first and escalates only when a
   rule/heuristic fires; tiers are individually toggleable.
2. Static JS analysis (oxc) extracts endpoints/routes/request templates from inline + bundled JS
   (no execution) into the frontier + attack surface.
3. Deterministic handlers synthesize endpoints/requests for ≥1 recognized client-side pattern.
4. On a JS-driven test page, the ladder discovers surface that Tier-1 HTML extraction alone misses.

## Existing base (Phases 1–5) — where Phase 6 plugs in
- `src/extract.rs` — Tier-1 material: `extract_page(html,&base) -> PageExtract{links,forms}` via
  `scraper`. Links are `Normalized` (fetch_url + dedup key). This is CPU-bound sync, already run
  inside `spawn_blocking` by the crawl loop.
- `src/surface.rs` — attack-surface domain model: `Input`, `Form`, `PageForm`, `Endpoint`, and
  `SurfaceInventory` (`observe(&Url)` canonicalizes → endpoint templates collapsing dynamic values).
- `src/report.rs` — `AttackSurface::from_report(&CrawlReport)` builds the report: observes every
  fetched page URL + every form action into the inventory; JSON/NDJSON + human summary.
- `src/crawl.rs` — `fetch_one` (per-page worker) fetches, and on a successful HTML response runs
  `extract_page` in `spawn_blocking`, returning `WorkerOutput::Fetched{links,forms,...}`. `absorb`
  records the page + forms and enqueues each discovered link via `enqueue_candidate` (scope /
  destructive / depth filters). `CrawlReport` carries `fetched`, `forms`, skip buckets, etc.
- `src/normalize.rs` — `normalize(base, raw) -> Option<Normalized>` (resolve+dedup key; http(s) only).
- `src/scope.rs` — `Scope::in_scope(&Url)`; `enqueue_candidate` already scope-filters.
- `src/config.rs`, `src/cli.rs` — figment-layered config + clap flags (the `--no-*` toggle idiom).

## STACK decisions (STACK-jstier.md, index-verified 2026-07-14)
- Tier-2 primary: `oxc_parser` (+ `oxc_ast`, `oxc_allocator`, `oxc_ast_visit`, `oxc_span`) **0.140.0**,
  pure-Rust, musl-clean, MSRV **1.95.0**. Local toolchain is rustc **1.96.0** ✅ (builds).
  `Parser::new(&alloc,&src,SourceType).parse() -> ParserReturn{program,diagnostics,panicked}`.
- Tier-2 fallback: `regex` (already transitive) for minified/unparseable chunks.
- Feature layout: Tier-2 behind the **default** `jstier2` feature (already declared empty in Phase 1).
  Do NOT enable QuickJS here (`jstier4_qjs`, Phase 7). tree-sitter (`jstier2_ts`) stays optional/off.

## Standing invariants (re-verify at end)
- Default `cargo build --release --target x86_64-unknown-linux-musl` stays fully static
  (`file`/`ldd` → "not a dynamic executable"). Host has no musl-gcc → build with `cargo zigbuild`
  (same as Phase 3). oxc is pure Rust so it cannot pull a C/TLS dep.
- rustls-only: `Cargo.lock` has no `openssl-sys`/`native-tls`/`aws-lc-sys`; single `reqwest` 0.13.
- Tests deterministic + network-free (in-process tokio fixture, same pattern as tests/surface.rs).

## POC anti-patterns to avoid
Reference POC (`.planning/reference/…`) is idea-only: borrow JS route/endpoint-discovery *ideas*,
avoid its hardcoded per-app maps, unpinned deps, silent-failure orchestration. Let cargo resolve
real versions; record actuals in SUMMARY.
