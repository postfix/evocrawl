# Phase 7 — Summary: Analysis ladder — bounded QuickJS (Tier 4)

**Verdict: PASSED.** All four Phase-7 ROADMAP success criteria hold with real, network-free
evidence (see `VERIFICATION.md`). EvoCrawl gains **Tier 4** of the analysis ladder: an instrumented
JS **logic** engine (NOT a browser) that executes page JavaScript under **three enforced bounds**
(memory ceiling, max JS stack, wall-clock interrupt), captures the requests/routes the logic
constructs via instrumented shims, and feeds them (scope-normalized) into the crawl surface +
frontier. It is feature-gated (`jstier4_qjs`, OFF by default); both the default and feature musl
builds remain single fully-static binaries. Standing invariants (static, rustls-only, single
reqwest, deterministic tests) all hold: **94** default tests / **105** feature tests, 0 failed.

## What shipped

Built directly on the Phase-1 proven bound spike (`src/qjs.rs`) and the Phase-6 ladder framework
(`src/ladder.rs` `Tier` trait + escalation). POC JS/Python at repo root untouched.

- **`src/qjs.rs`** (feature `jstier4_qjs`) — extended from the Phase-1 spike into the Tier-4 engine:
  - Kept `run_with_time_limit` / `run_with_stack_limit` + `BoundedOutcome` (Phase-1 evidence intact).
  - `QjsBounds{memory_bytes, stack_bytes, time}` (default 16 MiB / 512 KiB / 250 ms).
  - `run_page_logic(scripts, base, &bounds) -> PageLogic{requests, routes, outcome}` — one bounded
    QuickJS runtime per invocation: `set_max_stack_size` up front; register Rust **host sinks**
    (`__ev_req`/`__ev_route`) via `Function::new`; eval the `HARNESS` browser-lite shims; THEN
    `set_memory_limit` (after setup, so the harness is never starved) + `set_interrupt_handler`
    (wall-clock deadline); eval the page scripts (sloppy/global) under all three bounds. Captures land
    in Rust `Arc<parking_lot::Mutex<Vec>>` so they survive a bound firing (no post-mortem JS read of a
    poisoned/OOM context). Never panics on hostile input.
  - `HARNESS` — instrumented, execution-free shims: `fetch`/`XMLHttpRequest`/`axios(.get/.post/…)`/
    jQuery-`$.ajax`/`WebSocket`/`EventSource` RECORD request URL+method+body instead of performing
    them; `history.pushState/replaceState` + `location.assign/replace`/`href` setter RECORD routes; a
    DOM-lite (`document`, element stub, `window=globalThis`, `navigator`, `console`, `localStorage`,
    `setTimeout` runs its callback once, `addEventListener` fires `load`/`DOMContentLoaded`, minimal
    `URL`/`URLSearchParams`) lets request-construction / route-registration / validation /
    state-reducer logic run without a browser and without throwing.
  - `QjsTier{bounds}` implementing `ladder::Tier` (`TierId::Qjs`): gathers executable JS (a JS
    response body, or an HTML page's inline scripts re-extracted via `extract_page` — Tier 2 drains
    `acc.scripts`), runs `run_page_logic`, and records each captured request/route through the shared
    `record_discovered` path (surface always; concrete GET → also a frontier link) with
    `jstier4:{kind}` provenance. A `Bounded`/error outcome degrades gracefully — partial captures are
    still recorded, the crawl never aborts.
- **`src/ladder.rs`** — `TierId::Qjs` (+ `label "tier4-qjs"`); `LadderConfig` gained `tier4` +
  `tier4_memory_bytes/tier4_stack_bytes/tier4_time_ms`; `EscalationPolicy::justifies(Qjs) =
  is_javascript || has_scripts` (executable JS present → escalate; pure HTML never pays); `Ladder::new`
  pushes the `QjsTier` after Tier 3 under `#[cfg(feature="jstier4_qjs")]`.
- **`src/config.rs` / `src/cli.rs` / `src/crawl.rs`** — `tier4_enabled` config (figment-layered,
  default true) + override plumbing + `--no-tier4` CLI; `CrawlOptions` wires `ladder.tier4` from
  config (bounds from `LadderConfig` defaults). The ladder still runs inside `spawn_blocking`
  (QuickJS is CPU-bound + synchronous — the exact model the interrupt handler assumes).
- **`tests/qjs_tier4.rs`** (new, `#![cfg(feature="jstier4_qjs")]`, 9 tests) — (a) runtime-constructed
  endpoint discovered by Tier 4 + missed with `tier4:false` + engine-level fetch/XHR/route capture;
  (b) infinite loop / deep recursion / allocation bomb each bounded (watchdog-guarded) + a hostile
  inline-loop page does not hang the crawl (60s outer timeout); (c) escalate-only-when-justified
  (skipped on pure HTML, runs on scripted page, respects the toggle).
- **`tests/ladder.rs`** — the Phase-6 `tier1_only_misses_js_endpoints` test now also sets
  `tier4:false` (its intent is "Tier 1 alone"; under the feature build Tier 4 would otherwise
  correctly execute the inline JS and discover the endpoints).

## Actual resolved crate versions (from `Cargo.lock`)

| crate | resolved | notes |
|---|---|---|
| rquickjs / rquickjs-sys | 0.12.1 / 0.12.1 | Tier-4 engine. features `loader,futures,parallel` — **no `rust-alloc`/`allocator`**. QuickJS C via `cc`, static, no runtime `.so`. Already in-lock since Phase 1; no lock change this phase. |

No new dependency added (`rquickjs` was already an optional dep from Phase 1). `parking_lot` (already
in tree) used for the capture mutex per the repo's `std::sync::Mutex` → `parking_lot` rule. reqwest
stays 0.13.4 (count 1); no openssl/native-tls/aws-lc/boring in the musl dep graph.

## Design decisions (derived; no design fork)

1. **Capture via Rust host callbacks, not post-eval JS reads.** `Function::new` sinks push into
   `Arc<Mutex<Vec>>` as the shims fire, so whatever the logic recorded before a bound (interrupt /
   stack overflow / OOM) is retained — robust exactly on hostile input, where reading a JS global
   afterward could itself be interrupted or fail to allocate.
2. **Memory limit set AFTER harness setup.** `set_memory_limit` is an absolute ceiling; setting it
   before installing the shims could starve setup. Setting it just before the page eval bounds only
   the page's allocations.
3. **Escalation = executable JS present.** Tier 4 executes JS, so the natural, testable "justified"
   gate is `is_javascript || has_scripts`. Script-free pages (a large fraction of any crawl) never
   invoke QuickJS (SC4). Bounds protect the pages that do escalate.
4. **Re-extract inline scripts in Tier 4.** Tier 2 destructively drains `acc.scripts`; rather than
   change Tier-2's borrow-avoiding `mem::take`, Tier 4 re-extracts inline scripts from the HTML body
   (Tier 4 is escalation-only, so the extra parse is rare).
5. **Instrument, don't perform.** Every network/nav shim records and returns a chainable thenable
   stub; nothing performs real I/O from JS — discovered requests flow to the frontier through the
   crawler's existing scope/robots/rate/dedup path, never a side channel.

## Standing invariants — status this phase

- Single static musl binary (default): PASS — `statically linked, stripped` / `not a dynamic
  executable` (5.46 MB). Built with `cargo zigbuild` (host has no musl-gcc).
- Single static musl binary (`--features jstier4_qjs`): PASS — same (6.27 MB; +0.8 MB = statically
  linked QuickJS C, no runtime `.so`).
- rustls only: PASS — no openssl/native-tls/aws-lc/boring in the musl dep graph (only Windows-only
  `schannel`, not compiled on musl); reqwest count 1 (0.13.4).
- No rquickjs `rust-alloc`/`allocator`: PASS — `set_memory_limit` functionally enforced (alloc-bomb
  test bounded by the byte ceiling).
- Deterministic, network-free tests: PASS — 94 default / 105 feature, 0 failed.
- Feature gating: PASS — `--no-default-features --features jstier4_qjs` compiles (Tier 4 independent
  of Tier 2).

## Not done (correctly out of scope)

Tier-5 render (v2); release engineering (Phase 8); async host functions / real network or top-level
`await` from JS (the engine is a synchronous bounded logic sandbox by design).
