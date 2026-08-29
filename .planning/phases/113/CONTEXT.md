---
author: architect
responsible: architect
phase: 113
status: complete
phase_type: implementation
hard_bar: true
security_relevant: true
design_fork: false
parent_artifacts:
  - .planning/ROADMAP.md
  - .planning/REQUIREMENTS.md
  - .planning/phases/112/SUMMARY.md
requirements: [DOMSPA-01, DOMSPA-02, DOMSPA-03, SEC-21, OUT-22]
---

# Phase 113 — CONTEXT (SPA/shadow reach + event-driven settle + per-sequence isolation + capability channel)

## Contract (Hoare P / Q)

**P (precondition — the shipped ground, verified on disk):** The v4 Tier-5 sidecar
(`sidecar/src/main.rs`) drives a real Chrome over CDP; `INIT_SCRIPT` hooks sinks + a top-level
`MutationObserver`; egress is gated by `url_allowed` in the order `file:`-deny → scope →
destructive-URL → method (`:435-472`). The dep-free `proto` crate carries `SidecarResponse` with
`taint_flows`/`discovered_urls` (`serde(default)`, `taint_flows` `skip_serializing_if` empty). The
core `SidecarExecutor::absorb` (`src/evo/sidecar_executor.rs:269-355`) folds a wire response into a
`SequenceOutcome`, merges `discovered_urls` deduped, and (P112) computes the `dom-xss`-gated
Firm-only `taint_flow_count` delta. Settle is a FIXED 120 ms sleep (`settle()`, `:599-602`).
DEFAULT dep-graph sha == `a7753795…`; default `cargo test` = 403/0.

**Q (postcondition — what this phase must make true):**
1. The SPA surface is reachable: `history.pushState`/`replaceState` + `hashchange`/`popstate` are
   hooked in `INIT_SCRIPT` → `st.spa_routes`; a NEW `SidecarResponse.spa_routes: Vec<String>`
   (`serde(default, skip_serializing_if="Vec::is_empty")`) carries them; the core `absorb` merges
   them into `discovered_urls` (crawl frontier). Navigation is IN-PAGE (history API / dispatched
   events) — no `page.goto` to a guessed URL (SEC-21).
2. Open shadow-root sinks are covered; `attachShadow` re-hooked; shared-prototype sink hooks fire
   mode-agnostically (a marker→innerHTML inside a `mode:'closed'` root IS observed); only
   closed-root introspection / per-root sink discovery is opaque and **records** `NotObserved` +
   reason sidecar-side.
3. A capability-status+reason wire channel exists: `SidecarResponse.capabilities:
   Vec<WireCapability{family,status,reason}>` (`serde(default, skip_serializing_if="Vec::is_empty")`);
   the sidecar populates the closed-shadow-introspection `NotObserved` row (and a settle-timeout row
   when the hard cap is hit); the core absorbs + exposes them for P118.
4. Settle is event-driven + bounded: MutationObserver quiescence + microtask drain under a hard cap
   replaces the fixed 120 ms sleep; flow accumulation stays idempotent append-dedup.
5. Per-sequence browser-context isolation: a FRESH incognito browser context per sequence
   (`start_incognito_context` → `new_page` → … → `quit_incognito_context`), so context-persisted
   sources (localStorage/sessionStorage/cookies/window.name) cannot game the `w_dom` per-eval delta.
6. DEFAULT output byte-identical (both new `proto` fields skip-if-empty); DEFAULT suite green +
   deterministic + net-free (new pure-Rust set-membership tests via the `cat` stand-in); settle /
   isolation / SPA-reach behavior exercised only in `#[cfg(feature="sidecar")]`+`#[ignore]` tests;
   `url_allowed` denial cases added for a pushState-triggered off-scope `fetch` AND a
   web-component-internal request; DEFAULT dep-graph sha == `a7753795…`; `Cargo.lock` default diff
   empty; ZERO new crate in ANY graph; clippy 0 new.

**Invariant frame (held throughout):** DEFAULT dep-graph byte-stability (sha `a7753795…`); ZERO new
crate (every CDP command — `Target.createBrowserContext`/`disposeBrowserContext` via
`start_incognito_context`/`quit_incognito_context`, `Runtime.evaluate` promise-await via
`Page::evaluate_function`, `Fetch.*` — is ALREADY generated in `chromiumoxide_cdp-0.9.1` and reached
through the existing `chromiumoxide` API); SEC-21 egress gate order preserved (SPA reach + isolation
add NO bypass — the routes are frontier data, and every request a route triggers still rides the
same `url_allowed` gate).

## Decisions (typed gate_result / decision records)

### DEC-113-1 — Per-sequence isolation: fresh incognito browser context (roadmap criterion 5, option A)
- **Fork status:** NOT a genuine design fork. ROADMAP criterion 5 EXPLICITLY allows EITHER a fresh
  incognito context OR clearing storage/cookies before each eval. Both are roadmap-consistent.
- **Choice:** fresh incognito context per sequence.
- **Rationale:** chromiumoxide 0.9.1 ships `Browser::start_incognito_context()` /
  `quit_incognito_context()` (verified in the registry source: `browser/mod.rs:322-356`), which wrap
  the CDP `Target.createBrowserContext` / `disposeBrowserContext` commands. `new_page` opens in the
  active context (`browser/mod.rs:382-397`), so a per-run start→new_page→…→quit gives a genuinely
  fresh cookie/cache/storage jar — the strongest form of ✎I-M5 ("A fresh *page* alone defeats only
  realm-scoped prototype-pollution carryover"). Storage-clear is strictly weaker (it must run before
  the taint seed script and cannot un-share cache). ZERO new crate. **Chosen without escalation
  because the roadmap grants the choice and the tradeoff is unambiguous.**

### DEC-113-2 — spa_routes scope-filtering: the EXISTING sidecar gate, merged core-side
- **Choice:** the sidecar scope-filters `st.spa_routes` through the SAME `filter_scope` gate that
  already filters `discovered_urls` (`sidecar/src/main.rs:577-597`) BEFORE putting them on the wire;
  the core `absorb` then merges the (already-gated) routes into `self.discovered_urls` deduped
  first-seen.
- **Rationale:** SEC-21 mandates ONE gate order, not two. Duplicating a scope filter in the
  browser-free core would create a second, drift-prone gate. Routing spa_routes through the single
  existing `filter_scope` is the correct security posture and satisfies "scope-filtered through the
  existing gate → crawl frontier". The core edit ("absorb spa_routes into discovered_urls") is the
  frontier MERGE; the gate is the sidecar's shared `filter_scope`.

### DEC-113-3 — Closed shadow roots: record NotObserved, never tree-walk
- **Choice:** the `attachShadow` hook, on `mode:'closed'`, records a `shadow-dom` `NotObserved`
  capability row (reason: introspection/per-root sink discovery opaque; shared-prototype sink hooks
  still fire) and does NOT walk the returned closed root. Open roots get a MutationObserver attached
  (observers do not pierce shadow boundaries). Shared-prototype sink hooks (on `Element.prototype`)
  already fire mode-agnostically inside ANY root — no change needed for closed-root sink coverage.
- **Rationale:** DOMSPA-02 + Out-of-Scope: "Closed shadow-DOM introspection / tree-walk" is a
  web-platform impossibility and an explicit anti-feature; `NotObserved` ≠ `NotPresent`.

## Non-goals (deferred, per assignment)
- NO gadget families (DOM-clobbering P115 / prototype-pollution P116), NO broadened sinks/sources
  (P114), NO higher-fidelity char/substring provenance (P117), NO §9.3 output RENDERING (P118
  consumes the capability channel this phase builds).
