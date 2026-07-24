# Project Research Summary — v20.0 Deep DOM-XSS

**Project:** EvoCrawl (Rust DAST crawler)
**Domain:** Deep client-side (DOM) XSS / taint detection on the shipped Tier-5 chromiumoxide sidecar
**Researched:** 2026-07-24
**Confidence:** HIGH
**Inputs:** `v20-STACK.md`, `v20-FEATURES.md`, `v20-ARCHITECTURE.md`, `v20-PITFALLS.md` (all HIGH-confidence, grounded against `sidecar/src/main.rs`, `src/evo/{sidecar_executor,fitness,mod,execute,default_executor}.rs`, `proto/src/lib.rs`, `src/report.rs`, `src/detect/sarif.rs` + external literature).

## Executive Summary

v20.0 deepens the ALREADY-SHIPPED v4 Tier-5 chromiumoxide sidecar (real-Chrome over CDP, opt-in, disjoint dep graph) into a first-class **deep client-side detection** capability across four axes — **NO engine swap** (co-driver FORK-0 lock). The single most important research verdict: **all four axes are achievable with ZERO new crates and a byte-unchanged DEFAULT dependency graph (`a7753795…`)**. Every capability is either (a) a CDP command already code-generated into `chromiumoxide_cdp-0.9.1` (reachable via `Page::execute<T: Command>` even at `default-features=false`), or (b) more sophisticated JS injected into the sidecar's `INIT_SCRIPT`/seed scripts, wired through the existing dep-free `proto` wire types by adding `#[serde(default)]` fields — the exact pattern that added `taint_markers` in v4. The core-side `w_dom` fitness term is pure GA math consuming an already-produced signal; it needs no crate and no CDP.

The two milestone-invalidating hazards are **false-positive discipline** and **real-Chrome determinism** — both explicitly the headline concerns, not incidental. Client-side gadget families (Trusted-Types, DOM clobbering, prototype pollution) are *the* most FP-prone class in the DAST literature: they are two-stage (source → consuming gadget → execution sink), and tools routinely over-claim on stage-1 alone. The mitigation is the shipped per-family discipline: a real oracle that fires on execution + a FIRING negative control that stays `NotObserved` when the consuming gadget is removed, and confidence tiered exactly as v4 (`Firm` = flow+execution on the same run; `Tentative` = flow-alone; stage-1-only = surface fact, never a finding). Determinism is preserved by mirroring the v4 real-Chrome test partition (`#[cfg(feature="sidecar")]` + `#[ignore]`, never in default `cargo test`) and replacing the fixed 120 ms `settle()` sleep with bounded event-driven waits.

The flagship deliverable is the **`w_dom` GA fitness term** — the first time a client-side observation steers GA selection, closing the loop v4 explicitly deferred (taint has "never fed the GA"). It reuses the v19-P110 `let-f` rebind + cfg-gate discipline so the default fitness stays byte-identical, rewards ONLY the confirmed subset (never raw reachability), and carries a pre-registered ablation.

## Key Findings

### Recommended Stack

**Verdict: no new dependency, default graph byte-unchanged.** All depth lives in injected JS + already-generated CDP commands + serde-default wire fields.

**Core technologies (all already present):**
- **chromiumoxide 0.9.1 (sidecar graph only)**: the whole DevTools protocol is code-generated; raw `Page::execute<T: Command>` reaches any command even in the no-fetcher build. Relevant: `Page.addScriptToEvaluateOnNewDocument` (the existing `INIT_SCRIPT` mechanism), `Page.navigatedWithinDocument` + `Page.frameNavigated`/`lifecycleEvent` (hash/pushState detection), `DOM.describeNode{pierce:true}` + `DOM.shadowRootPushed/Popped` (open shadow DOM), `Fetch` `RequestPattern`/`RequestStage` (egress interception — already covers new SPA sub-resource requests).
- **Injected `INIT_SCRIPT` JS (pure strings, zero crate)**: Trusted-Types (`window.trustedTypes` wrapping), DOM-clobbering probes, prototype-pollution `Object.prototype` sentinels, char/substring provenance (longest-matched-span instead of `indexOf` full-marker), SPA route-driving — all JS the sidecar injects.
- **`evocrawl-sidecar-proto` (dep-free wire)**: extended with `#[serde(default)]` fields (`WireTaintMarker.anchor`, `WireTaintFlow.{partial,sanitizer_bypassed,gadget_chain}`, `SidecarResponse.spa_routes`) — default output byte-identical.
- **Only-if-Rust-side matching were ever needed**: `memchr`/`aho-corasick` are pure-Rust, banned-class-clean, and would land ONLY in the disjoint sidecar graph — **v20 does not need them** (matching stays in JS).

Closed shadow DOM (`mode:'closed'` → `shadowRoot === null`) is a genuine web-platform limit, NOT a chromiumoxide limit — it is honestly `NotObserved`, not solvable.

### Expected Features

Co-driver LOCKED all four axes for v20.0. The FEATURES agent's MVP/v20.x split is advisory; gadget families (Axis 3) and sanitizer-bypass (Axis 4) stay IN v20.0, sequenced late via build order.

**Must have (table stakes / core):**
- Broadened native sink oracle — `document.writeln`, `Range.createContextualFragment`, iframe `srcdoc`, `script.text/.textContent`, `setAttributeNS`, `window.open`, `fetch()`/`XHR.open` URLs (beyond the current 11 sinks).
- Expanded sources — `document.cookie`, `window.opener`, `location.searchParams` (extend `TAINT_SOURCES` from 5 to 8).
- Trusted-Types mode observation + honest downgrade — enforcing-TT-blocked sink → `NotObserved`, never a finding; report-only TT = non-mitigating (live flow + note).
- SPA route reveal (hash + pushState/replaceState/popstate) + open shadow-DOM traversal — the reach without which deeper oracles see one page.
- `w_dom` GA fitness term (flagship) — closes the v4-deferred detection↔fitness loop.
- Char/substring provenance (entropy-thresholded) + partial-flow (`Tentative`) — fidelity uplift + firing control.

**Should have (differentiators, in-scope, sequenced after the core):**
- Prototype-pollution source detection (Firm-able source finding) + known-gadget *reachability* (Tentative).
- DOM-clobbering named-collision oracle (gated on sink reachability).
- Sanitizer-bypass witnesses (Firm ONLY when the bypass payload executes; firing control where the sanitizer correctly neutralizes → stays `NotObserved`).

**Anti-features (explicitly OUT — cannot be claimed honestly black-box):**
- Novel-gadget *discovery* (vs known-gadget reachability).
- Closed-shadow-DOM introspection / tree-walk (web-platform impossibility).
- Full dynamic taint-tracking VM (engine LOCKED to chromiumoxide+Chrome).
- Lowering the substring threshold to "catch more" (FP flood, determinism hazard).
- `Firm` on flow-alone; a "gadget chain" without execution.
- Exhaustive per-library sink hooking (brittle/double-count) — jQuery-family hooks are a deferrable conditional add.

### Architecture Approach

The critical gap v20 closes: `taint_findings()` is accumulated in `SidecarExecutor` but never surfaced into `SequenceOutcome`, so `WeightedFitness::score` never sees it. Every axis adds depth on that base, integration points named at file:line in `v20-ARCHITECTURE.md`.

**Major components (NEW vs MODIFIED):**
1. **Wire substrate** (`proto/src/lib.rs`) — NEW serde-default fields: `WireTaintMarker.anchor`, `WireTaintFlow.{partial,sanitizer_bypassed,gadget_chain}`, `SidecarResponse.spa_routes`. No behavior change; default JSON byte-identical.
2. **Core type substrate** — MODIFIED: `SequenceOutcome.taint_flow_count` (cfg-gated, per-eval DELTA not cumulative), `absorb` emits the delta (`pre_len` snapshot before the flow loop), `TaintFinding`/`TaintFlowRecord` new fields, `TAINT_SOURCES` expansion, anchor-aware marker minting.
3. **Fitness** (`src/evo/fitness.rs`) — MODIFIED: `Weights.w_dom` (cfg-gated, appended after existing cfg fields; default 15.0 = `w_state`, below `w_surface` 20), `score()` `let-f` rebind appended at END of the chain. Rewards ONLY the confirmed/Firm subset. Default `Weights` stays the 5-field byte-identical struct.
4. **Sidecar JS** (`sidecar/src/main.rs` `INIT_SCRIPT`) — MODIFIED: SPA hooks (history/hashchange/popstate + `attachShadow` re-hook), new sink hooks + source seeding, Trusted-Types observation, char/substring `taintCheck` path, event-driven settle. Zero crate.
5. **Report/SARIF** (`src/report.rs`, `src/detect/sarif.rs`) — MODIFIED: render new `xss: taint` provenance carriers (skip-if-empty ⇒ default byte-identical).

**Build order (dependency-respecting):** wire types → core type substrate → (sidecar JS ∥ SARIF render) → fitness integration LAST (it consumes the substrate). `w_dom` requires the oracles first (nothing to steer toward without countable detection events).

### Critical Pitfalls

1. **Gadget-family over-claim (reachability ≠ exploitability) — THE central FP risk.** Every gadget family (TT/clobbering/prototype-pollution) ships a real oracle that fires on execution + a FIRING negative control that stays `NotObserved` when the consuming gadget is removed. Stage-1-only observation is surface fact, never a finding, and never feeds `w_dom` at `Firm` weight. Prefer PoC-execution confirmation (drive the polluted/clobbered state, observe `__xss` fire) over static gadget matching.
2. **Real-Chrome non-determinism leaking into the default gate — THE determinism risk.** Every real-Chrome test is `#[cfg(feature="sidecar")]` + `#[ignore]`, never in default `cargo test`. Replace the fixed 120 ms `settle()` sleep with bounded event-driven waits + idempotent append-dedup polling. Assert set-membership of flows, never Vec order.
3. **`w_dom` fitness destabilization.** cfg-gate the field + use the v19-P110 `let-f` rebind verbatim + reward ONLY the confirmed subset + pre-register the ablation (delta must == `count·weight`, no fixture noise). Default `Weights` stays 5 fields; default fitness golden byte-identical; no new RNG draw (persist-resume determinism holds).
4. **Dep-graph / self-containment leak.** Prefer ZERO crates (JS injection). Re-assert `cargo tree -e no-dev` sha `a7753795…` + empty default `Cargo.lock` diff at EVERY phase boundary. Any embedded JS payload in a default-carrier path must be under the client-side cfg (guard the `.rodata` blind spot — nm cfg-coverage is symbol-blind, sha is graph-blind); enroll new default-carrier symbols in the cfg-coverage marker list.
5. **Egress-policy bypass via new SPA nav / shadow-DOM sinks.** Drive navigation IN-PAGE (dispatched events/router API) so any resulting request hits the CDP Fetch interceptor; NEVER `page.goto()` a guessed/page-derived URL that skips the gate. `url_allowed` unit tests add denial cases for pushState-triggered off-scope fetch, clobbered-form POST, web-component internal request. Destructive/mutating stays `PolicyBlocked`.
6. **Honesty-ceiling traps.** No `Firm` without execution; a gadget "chain" is a finding only with execution; `NotObserved` ≠ `NotPresent` (render the reason on closed-shadow/un-traversed-framework/settle-timeout); enforcing-TT sink → downgrade; sanitizer-bypass needs a firing control (correct-sanitize fixture stays `NotObserved`).

## Implications for Roadmap

Suggested phase structure (phases number from **112**; axis→pitfall ownership is load-bearing). This is a starting point for the ROADMAP; the red-team will finalize the cut.

### Phase 112: Wire + core substrate + `w_dom` fitness (foundation)
**Rationale:** the flagship term + the plumbing everything else rides; build the byte-stable substrate first so later phases add oracles, not plumbing.
**Delivers:** serde-default wire fields; `SequenceOutcome.taint_flow_count` (per-eval delta); `absorb` delta emit; `Weights.w_dom` + `score()` rebind; the pre-registered ablation (delta == `count·weight`, multi-seed panel).
**Addresses:** Axis 1 (flagship `w_dom`). **Avoids:** Pitfall 3 (fitness destabilization) — its centerpiece gate is the byte-identical default `Weights`/fitness golden + cfg-coverage.

### Phase 113: SPA / framework reach + open shadow DOM + event-driven settle
**Rationale:** reach must precede breadth — deeper oracles see one page without route/shadow traversal; this phase owns the determinism fix.
**Delivers:** history/hashchange/popstate route reveal → `spa_routes` → frontier; open shadow-DOM sink traversal; bounded event-driven settle replacing the fixed sleep; `url_allowed` denial cases for the new nav vectors.
**Addresses:** Axis 2 (SPA reach). **Avoids:** Pitfall 2 (non-determinism), Pitfall 5 (egress bypass).

### Phase 114–115: Broadened sinks/sources + Trusted-Types + client-side gadget families
**Rationale:** breadth on the now-reachable surface; each family lands WITH its firing negative control.
**Delivers:** broadened native sink oracle + expanded `TAINT_SOURCES`; Trusted-Types mode observation + honest downgrade; prototype-pollution source detection + known-gadget reachability; DOM-clobbering named-collision oracle — each family a real oracle + FIRING control.
**Addresses:** Axis 3. **Avoids:** Pitfall 1 (gadget over-claim — headline FP), Pitfall 6 (TT downgrade).

### Phase 116: Higher-fidelity taint (char/substring provenance, partial flows, sanitizer-bypass)
**Rationale:** the fidelity uplift depends on the sink value-context capture from the breadth phases.
**Delivers:** anchor-based char/substring provenance (entropy-thresholded); partial-flow (`Tentative`); sanitizer-bypass witnesses (Firm only on executing bypass; correct-sanitize firing control).
**Addresses:** Axis 4. **Avoids:** Pitfall 6 (Firm without execution; sub-threshold FP).

### Phase 117: Honest output + safety + determinism + musl release (close)
**Rationale:** render + prove what the milestone built; re-assert every invariant.
**Delivers:** two-axis §9.3 coverage across JSON/NDJSON/SARIF; send-monopoly (fires under `test-bypass`) + CDP-interceptor gate re-assert; dep-graph sha `a7753795…` + nm cfg-coverage + banned-dep; comprehensive net-free E2E + `#[ignore]` real-Chrome partition; musl static-PIE release (default + sidecar) ldd-clean.
**Addresses:** OUT + SEC + BUILD. **Avoids:** Pitfall 4 (dep-graph leak — per-phase clause re-asserted at close).

### Phase Ordering Rationale
- **Substrate + `w_dom` first** because it is the byte-stability risk and every oracle produces the countable events it consumes — but `w_dom` is only WIRED to a family once that family's oracle is proven non-vacuous.
- **Reach (SPA/shadow) before breadth (sinks/gadgets)** because oracles see one page without route traversal, and the determinism fix must land before flaky async surface is exercised.
- **Fidelity last** because char-provenance depends on the value-context capture the breadth phases add.
- **Gadget families carry the FP headline** — no family lands without its firing negative control in the same phase.

### Research Flags
- **P114–115 (gadget families):** deeper planning-time research on the exact known-gadget reachability corpus + PoC-execution confirmation shape (DOM Invader model); the FP boundary is subtle.
- **P116 (sanitizer-bypass):** the sanitizer-bypass witness FP boundary (NDSS'18 `encodeURI` partial-match trap) needs a concrete firing-control fixture design.
- Standard patterns (skip deep research): P112 (fitness — reuses v19-P110 pattern exactly), P113 (CDP/JS hooks well-documented), P117 (close battery reused from v10–v19).

## Confidence Assessment

| Area         | Confidence | Notes |
| ------------ | ---------- | ----- |
| Stack        | HIGH | CDP commands verified against local chromiumoxide_cdp source; zero-new-crate verdict solid. |
| Features     | HIGH | ~18 primary sources (W3C TT, PortSwigger, OWASP, USENIX'25, NDSS'18); anti-features clearly bounded. |
| Architecture | HIGH | Every integration point named at file:line against real code; build order dependency-respecting. |
| Pitfalls     | HIGH | FP + determinism grounded in real code + literature; axis→pitfall mapping explicit. |

**Overall confidence:** HIGH.

### Gaps to Address
- **`w_dom` default weight** (15.0 proposed) — validate in the P112 pre-registered ablation; it is an ablation knob (zero disables).
- **Event-driven settle signal** — which framework-router completion signal is usable for a deterministic wait (React Router/Vue Router/Angular) — resolve in P113 planning; fall back to MutationObserver-quiescence + hard cap.
- **Known-gadget PP reachability corpus** — curated gadget-prop set; resolve in P114–115 planning. Novel-gadget discovery stays OUT.

## Sources

### Primary (HIGH)
- chromiumoxide_cdp 0.9.1 crate source (CDP command surface, verified locally).
- W3C Trusted Types spec; MDN CSP/History API/Hash routing; Chrome Navigation API.
- PortSwigger Web Security Academy (DOM XSS, DOM clobbering, prototype pollution) + DOM Invader docs/blog.
- OWASP DOM Clobbering cheatsheet; DOM-based XSS Sources-and-Sinks cheatsheet.
- USENIX Security 2025 "The DOMino Effect" (gadget exploitation underdeveloped); NDSS 2018 "Riding out DOMsday" (byte-precise provenance, `encodeURI` sanitizer FP).

### Secondary (MEDIUM)
- TT-XSS (JPDC 2018), Taintaru (IJRASET) — async-flow + context-sensitive sanitization gaps.
- ACM WWW 2021 hybrid ML DOM-XSS — execution-confirmed ground truth model.

### Internal (this repo, read at HEAD)
- `sidecar/src/main.rs`, `src/evo/{sidecar_executor,fitness,mod,execute,default_executor}.rs`, `proto/src/lib.rs`, `src/report.rs`, `src/detect/sarif.rs`, `tests/sidecar_exec_xss.rs`, `.planning/codebase/MAP.md` (v3/v4 addenda), `.planning/REQUIREMENTS-INTERROGATION-v19.md` (sha/cfg-coverage nature).

---
*Research completed: 2026-07-24*
*Ready for roadmap: yes*
