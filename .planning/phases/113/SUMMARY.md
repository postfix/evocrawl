---
author: architect
responsible: engineer
phase: 113
status: complete
verdict: passed
phase_type: implementation
hard_bar: true
security_relevant: true
requirements: [DOMSPA-01, DOMSPA-02, DOMSPA-03, SEC-21, OUT-22]
---

# Phase 113 — Summary (SPA/shadow reach + event-driven settle + per-sequence isolation + capability channel)

**The SPA surface is now reachable, the real-Chrome determinism fix (bounded event-driven settle) is in,
per-sequence browser-context isolation makes the `w_dom` per-eval delta correct from P113 onward, and the
capability-status+reason wire channel exists (P118 renders it).** All six criteria met, exercised against
real Chrome 150. **DEFAULT dep-graph sha `a7753795…` unchanged; `Cargo.lock` default diff empty; ZERO new
crate in ANY graph (SPA reach + isolation are pure JS + already-generated `chromiumoxide_cdp-0.9.1` CDP
commands); default output byte-identical (both new `proto` fields skip-if-empty); default suite 403→405
(+2 additive net-free tests); dom-xss 408→410; proto 3→4; sidecar 4→6; clippy 0 new.**

## What was built (criterion → edit)

- **SC1 — SPA route reveal → frontier (DOMSPA-01):** `INIT_SCRIPT` (`sidecar/src/main.rs`) adds
  `spa_routes: []` to `st` and hooks `history.pushState`/`replaceState` + `hashchange`/`popstate` →
  `recordRoute()` (pushes the absolute `location.href`, deduped). New wire field
  `SidecarResponse.spa_routes: Vec<String>` (`proto/src/lib.rs:200`, `serde(default,
  skip_serializing_if="Vec::is_empty")`). `run` reads them via `read_spa_routes` (`main.rs:610`) and
  **scope-filters through the EXISTING `filter_scope` gate** (`main.rs:418`, DEC-113-2 — one gate, not
  two). The core `absorb` (`src/evo/sidecar_executor.rs:340`) merges `resp.spa_routes` into
  `discovered_urls` deduped first-seen. Navigation is IN-PAGE (history API) — no `page.goto` to a guessed
  URL. **Real-Chrome witness:** pushState/replaceState routes surfaced scope-clean into the frontier
  (`["…/?spa=dashboard","…/?spa=orders"]`).
- **SC2 — open shadow-root sinks + closed-root honesty (DOMSPA-02):** `INIT_SCRIPT` re-hooks
  `Element.prototype.attachShadow` (`main.rs:169`): OPEN roots get a reveal `MutationObserver`
  (`observeTree`, since observers do not pierce shadow boundaries); CLOSED roots are NOT walked
  (anti-feature) — a `shadow-dom` `NotObserved` capability row is recorded instead. The shared-prototype
  sink hooks on `Element.prototype` already fire **mode-agnostically**, so a marker→`innerHTML` inside a
  `mode:'closed'` root IS observed (✎I-m4). **Real-Chrome witness:** a `location→innerHTML` flow observed
  from writes inside BOTH an open and a closed root; the closed root produced the `NotObserved` row.
- **SC3 — capability-status+reason wire channel (OUT-22, ✎RT-M2/✎I-M4):** new `proto::WireCapability
  {family,status,reason}` (`proto/src/lib.rs:125`) + `SidecarResponse.capabilities: Vec<WireCapability>`
  (`:205`, serde default + skip-if-empty). Sidecar records rows via `recordCap` (closed-shadow
  introspection opacity; a `settle`/`Degraded` row when the hard cap was hit), read back by
  `read_capabilities` (`main.rs:616`). The core `SidecarExecutor` gains a `capabilities` field
  (`sidecar_executor.rs:99`), accumulates deduped in `absorb` (`:348`), and exposes `capabilities()`
  (`:207`) for the P118 renderer.
- **SC4 — event-driven bounded settle (DOMSPA-03):** `INIT_SCRIPT` installs `window.__evocrawl_settle`
  (`main.rs:185`) — a Promise resolving on MutationObserver quiescence (`st.lastMutation` updated in the
  shared `onMutations`) for `SETTLE_QUIET_MS=32` with a microtask drain, or a hard `SETTLE_CAP_MS=400`
  cap. `settle` (`main.rs:715`) awaits it via `Page::evaluate_function` (documented promise-await),
  returning whether the cap was hit; `run` ORs the flag across nav/per-gene/final settles and records the
  `settle`/`Degraded` capability on a cap hit. Flow accumulation stays idempotent append-dedup (unchanged
  `read_flows` + `absorb` dedup). Replaced the fixed 120 ms sleep (fallback 120 ms only if the helper is
  absent, e.g. nav failed). **Real-Chrome witness:** two evals settled in 0.33 s total (vs the old fixed
  ~5×120 ms/eval).
- **SC5 — per-sequence incognito isolation (SEC-21 ✎I-M5, DEC-113-1):** `run` calls
  `start_incognito_context()` before `new_page` (`main.rs:332`) and `quit_incognito_context()` after
  `page.close()` (`:456`) — a FRESH cookie/cache/storage jar per sequence, disposing the prior one. Uses
  the pre-generated `Target.createBrowserContext`/`disposeBrowserContext` CDP commands via chromiumoxide's
  API — ZERO new crate. **Real-Chrome witness:** a `localStorage` value written in eval 1 does NOT carry
  into eval 2 (the distinct `carryover` sentinel never fires); a shared-context build fires it.
- **SC6 — tests + gates (BUILD-37/38, SEC-21):**
  - DEFAULT pure-Rust set-membership tests (`sidecar_executor.rs` `mod tests`, via the net-free
    `cat_executor` stand-in): `absorb_folds_spa_routes_into_discovered_urls_deduped` (HashSet membership,
    cross-eval idempotence) + `absorb_accumulates_capability_channel_deduped`. **+2 default (403→405).**
  - `url_allowed` denial unit tests (`sidecar/src/main.rs` `mod tests`, net-free pure fn):
    `pushstate_route_triggered_offscope_fetch_is_denied` + `web_component_internal_request_is_scope_and_method_gated`.
    **+2 sidecar (4→6).**
  - proto round-trip + skip-if-empty test (`spa_routes_and_capabilities_round_trip_and_are_omitted_when_empty`).
    **+1 proto (3→4).** This is the DEFAULT-output byte-identity proof: `SidecarResponse::default()` serializes
    with NO `spa_routes`/`capabilities` keys.
  - Real-Chrome `#[cfg(feature="sidecar")]`+`#[ignore]` E2E (`tests/dom_xss_spa_reach.rs` +
    `tests/fixtures/spa_shadow.html`): SPA-route reveal + open/closed-shadow sink + closed-shadow
    `NotObserved` capability + per-eval isolation, over an in-process loopback HTTP/1.1 fixture (the
    established `tests/common` pattern) on an in-scope `127.0.0.1` origin — because the egress gate denies
    `file:` by design (SEC-21), a real target is http(s). Set-membership, NOT in the default gate.

## Files touched

| File | Change |
|---|---|
| `proto/src/lib.rs` | NEW `WireCapability{family,status,reason}` (`:125`); `SidecarResponse.spa_routes` (`:200`) + `.capabilities` (`:205`), both serde default + skip-if-empty; NEW round-trip/skip-empty test. |
| `src/evo/sidecar_executor.rs` | NEW `capabilities` field (`:99`) + `spawn` init (`:147`) + `capabilities()` accessor (`:207`); `absorb` merges `spa_routes` into `discovered_urls` (`:340`) + accumulates `capabilities` deduped (`:348`); +2 net-free default tests. |
| `sidecar/src/main.rs` | `INIT_SCRIPT`: `st.spa_routes`/`capabilities`/`lastMutation`, `nowTs`/`recordRoute`/`recordCap`, history+hash hooks, `onMutations`/`observeTree`, `attachShadow` re-hook (`:169`), `window.__evocrawl_settle` (`:185`). `run`: incognito start (`:332`) + quit (`:456`), event-driven `settle` threading, `read_spa_routes`+`read_capabilities` reads + settle-timeout row. `settle` rewritten event-driven (`:715`); NEW `read_spa_routes` (`:610`)/`read_capabilities` (`:616`); +2 url_allowed denial tests. |
| `tests/dom_xss_spa_reach.rs` | NEW `#[cfg(feature="sidecar")]`+`#[ignore]` real-Chrome E2E (loopback http fixture server). |
| `tests/fixtures/spa_shadow.html` | NEW fixture: open+closed shadow sink writes, pushState/replaceState routes, localStorage carryover isolation probe. |

## Honest capability statuses / decisions / deferrals

- **DEC-113-1 (isolation):** fresh incognito browser context per sequence (roadmap criterion 5 option A;
  NOT a design fork — the roadmap grants EITHER incognito or storage-clear). chromiumoxide 0.9.1 ships
  `start_incognito_context`/`quit_incognito_context` (verified). Confirmed working over http in the E2E.
- **DEC-113-2 (spa_routes gate):** routes are scope-filtered through the SINGLE existing `filter_scope`
  gate sidecar-side; the core `absorb` merges them into the frontier. One gate order (SEC-21), not two.
- **DEC-113-3 (closed shadow):** closed-root introspection is `NotObserved` (never `NotPresent`), never
  tree-walked (anti-feature); shared-prototype sink hooks still cover closed-root sinks.
- **`file:` fixtures are correctly UN-navigable through the egress gate.** P112's `#[ignore]` E2E was only
  compile-checked (`--no-run`), so this was never observed before; the P113 E2E therefore serves its
  fixture over an in-scope loopback http origin (a real crawl target is http(s); `file:` deny is a SEC-21
  invariant). This is a test-harness correction, NOT a sidecar regression — real http navigation is
  allowed by the interceptor and worked end-to-end.
- **Deferred (per assignment / roadmap):** gadget families (P115/P116), broadened sinks/sources (P114),
  higher-fidelity char provenance (P117), §9.3 output RENDERING (P118 consumes this capability channel).
- Working tree left as-is (prior-session dirty state); no commit/stash/revert performed.
