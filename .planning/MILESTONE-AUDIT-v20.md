---
author: architect
responsible: architect
milestone: v20.0
kind: milestone_audit
verdict: PASS
grounding: HIGH
date: 2026-07-25
parent_artifacts: [ROADMAP.md, REQUIREMENTS.md, "phases/112..118/*", SECURITY-REVIEW-v20.md]
---

# Milestone Audit — v20.0 Deep DOM-XSS (evolutionary taint, SPA reach, client-side gadget chains)

**Refinement question (does the concrete system satisfy the abstract intent?):** v20.0's milestone
intent (co-driver FORK-0 lock, kickoff 2026-07-24): *deepen the ALREADY-SHIPPED v4 Tier-5
chromiumoxide sidecar into a first-class deep client-side DOM-XSS detection capability — **NO engine
swap** — across four axes: (1) a `w_dom` GA fitness term closing the v4-deferred detection↔fitness
loop; (2) SPA/framework-aware reach; (3) a broadened sink/source oracle + client-side gadget families;
(4) higher-fidelity taint.* The built system **refines that intent faithfully** — deepen-not-swap
held (still chromiumoxide; zero new default-graph crate; DEFAULT dep-graph sha byte-unchanged), the
detection↔fitness loop is closed and gate-proven byte-stable, and the FP-headline discipline
(per-candidate execution-gated gadget `Firm`, decoupled from the per-run stamp; every family ships a
FIRING negative control) is real and — at close — **executed on real Chrome 150**, not merely
compile-checked.

**Grounding = HIGH.** This audit rests on the driver's own per-phase re-verification against CODE
REALITY (not the phase SUMMARYs): the DEFAULT dep-graph sha was re-computed after every phase, the
load-bearing tests re-run, the musl static-PIE release binary inspected (`file`/`ldd`), the SEC-21
consolidated denial suite + the anchor-redaction test re-run, and the sole security finding (F-01)
fixed by the driver and re-verified GREEN on real Chrome. The independent security review executed
and returned tech_debt (now resolved). cargo is authoritative (OMP `agents_installed:false`).

## Requirement traceability (15/15 mapped, evidence driver-verified)

| Req | Intent | Phase | Shipped evidence (driver-verified) | Status |
|---|---|---|---|---|
| DOMFIT-01 | `w_dom` rewards per-candidate-confirmed gadget executions | 112 (base) + 116 (gadget) | `gadget_firm_count()` = `Firm && !gadget_chain.is_empty()` feeds a SEPARATE `w_dom` sub-term (`fitness.rs:165`) counting ONLY `gadget_chain[].executed`; NEVER the coarse per-run delta (✎RT-B1); ablation `delta==(k+g)·w_dom` — `dom_xss_fitness` 8/0 | ✅ |
| DOMFIT-02 | `w_dom` base term rewards Firm-only per-eval taint-flow delta | 112 | `#[cfg(dom-xss)] SequenceOutcome.taint_flow_count` = Firm-only delta via `firm_flow_count()`; `let f = f + taint_flow_count·w_dom` appended at END of let-f chain; default `score()`/5-field `Weights` byte-identical; real-Chrome witness `taint_flow_count=1` (F-01 fix, GREEN) | ✅ |
| DOMSPA-01 | client-routing SPA reach into the frontier | 113 | `INIT_SCRIPT` hooks pushState/replaceState + hashchange/popstate → `spa_routes`; merged into `discovered_urls` scope-filtered through the SINGLE existing gate; in-page nav, no guessed `page.goto` | ✅ |
| DOMSPA-02 | open shadow-DOM / web-component sink coverage | 113 | `attachShadow` re-hooked (open-root MutationObserver); shared-prototype sink hooks fire mode-agnostically (closed-root innerHTML observed); closed-root introspection → `NotObserved` capability, never tree-walk | ✅ |
| DOMSPA-03 | deterministic event-driven settle | 113 | MutationObserver quiescence + microtask-drain under a hard cap replaces the fixed 120 ms sleep; idempotent append-dedup; default suite net-free + set-membership | ✅ |
| DOMSINK-01 | broadened native sink oracle | 114 | `INIT_SCRIPT` hooks `document.writeln`, `Range.createContextualFragment`, iframe `srcdoc`, `script.text`/`.textContent`, `setAttributeNS`, `window.open`, fetch/XHR URLs as distinct labeled sinks (JS, disjoint graph) | ✅ |
| DOMSINK-02 | broadened sources + Trusted-Types honest downgrade | 114 | `static DOM_XSS_TAINT_SOURCES` (cookie/opener/searchParams) nm-enrolled under dom-xss, ABSENT default (`dom_xss_cfg_coverage` 2/0), default `TAINT_SOURCES` still 5-entry + `.rodata` byte-unchanged; TT enforcing→`NotObserved` downgrade + report-only FIRING control (real Chrome, GREEN) | ✅ |
| DOMSINK-03 | DOM-clobbering gadget family, per-candidate `Firm` | 115 | per-candidate oracle drives ONE clobber state, observes `__xss` for THAT probe → `WireTaintFlow.gadget_chain` (serde-default, EXCLUDED from dedup key); FIRING control keeps per-run `xss_execution=true` yet yields NO Firm gadget finding (decoupling proof); clobbered-form POST DENIED w/o `--allow-destructive` — `dom_xss_clobber` 2/0 real Chrome | ✅ |
| DOMSINK-04 | prototype-pollution gadget family (two kinds) | 116 | (a) `dom: prototype-pollution-source` finding (confirmed `Object.prototype` write, NOT XSS); (b) full source→gadget→sink chain Firm ONLY on per-candidate execution; FIRING control per kind; cross-eval no-leak via P113 incognito context — `dom_xss_pp` 4/0 real Chrome | ✅ |
| DOMTAINT-01 | char/substring provenance, non-leaking anchor | 117 | `taintCheck` char/substring match above a 64-bit high-entropy sub-window; `WireTaintMarker.anchor` = offset+length + one-way FNV-1a digest, NEVER marker bytes (`anchor_never_serializes_marker_bytes` GREEN); `partial`→Tentative; below-threshold→NotObserved | ✅ |
| DOMTAINT-02 | sanitizer-bypass witnesses | 117 | `WireTaintFlow.sanitizer_bypassed`; `Firm` ONLY on an executing bypass; correct-neutralization fixture stays NotObserved/Tentative (FIRING control); never Firm on a partial flow without execution — `dom_xss_taint` 4/0 real Chrome | ✅ |
| OUT-22 | honest two-axis §9.3 output | 118 | per-family capability × per-observation fidelity across JSON/NDJSON/SARIF 2.1.0; `report::DomCapabilityRow{family,status,reason}` (String status, NO `NotPresent` variant) from `capabilities()` (P113); DOM rows feature-gated (default byte-identical) with an in-code divergence comment — `dom_xss_two_axis_output` 2/0 | ✅ |
| SEC-21 | egress + marker hygiene + isolation | 118 (spine 113/115) | consolidated `url_allowed` denial suite 9/0 (file:/off-scope/web-component/clobbered-form + gate order file:→scope→destructive→method); mutating `PolicyBlocked` w/o `--allow-destructive`; send-monopoly FIRES under `test-bypass` (`sec_regression` non-vacuous over v20 files); anchor hygiene proven; per-sequence isolation proven | ✅ |
| BUILD-37 | dep-graph-unchanged default + nm cfg-coverage + banned-dep | 118 (spine every phase) | DEFAULT `cargo tree -e no-dev` sha256 == `a7753795b130…c6f34` UNCHANGED; `git diff Cargo.lock` EMPTY; ZERO new crate any graph (only the `dom-xss=[]` feature added); nm cfg-coverage over all dom-xss symbols; banned-dep + `.rodata` guards hold | ✅ |
| BUILD-38 | determinism + musl release | 118 | deterministic seeded net-free DEFAULT suite; EVERY real-Chrome test `#[cfg(sidecar)]`+`#[ignore]`; net-free E2E witness green; musl static-PIE release ldd-clean (default + dom-xss + dom-xss,sidecar: "statically linked / static-pie linked, stripped"); clippy 0 new | ✅ |

## Locked invariants — held (driver-verified)

- **Deepen, not swap.** Still chromiumoxide (CDP → user-provided Chrome); every capability is a CDP
  command already generated in `chromiumoxide_cdp-0.9.1` or richer injected `INIT_SCRIPT` JS, wired
  through the dep-free `proto` crate via `#[serde(default)]`. No engine-trait / remote-browser rewrite.
- **Single-static-musl DEFAULT byte-stable.** DEFAULT dep-graph sha `a7753795b130fcedf4d01ed4c55d0acccba70f739664c5faa04910406e0c6f34`
  re-computed after every phase and at close — UNCHANGED; `Cargo.lock` default diff EMPTY; the
  `sidecar/` crate + chromiumoxide remain the ONLY self-containment breaker, disjoint from the default
  graph (BUILD-06). All client-side depth behind off-by-default `dom-xss` (core carriers) + `sidecar`
  (real-Chrome worker); default output byte-identical (skip-if-empty carriers + feature-gated §9.3 rows).
- **ONE gated send chokepoint.** `src/detect/harness.rs` order preserved; the CDP Fetch interceptor
  mirrors it client-side (`url_allowed`: file:→scope→destructive→method); send-monopoly fires under
  `test-bypass` non-vacuously over the new v20 files.
- **Black-box / read-safe.** Mutating/destructive stays `PolicyBlocked` without `--allow-destructive`;
  the core half issues no HTTP.
- **Honest fidelity.** `xss: taint` distinct from `xss: structural`/`xss: execution`; `Firm`=flow+
  execution, `Tentative`=flow-alone; `NotObserved`≠`NotPresent` (no `NotPresent` enum variant); the
  per-run Firm attribution ceiling is documented; gadget families are known-gadget reachability with
  per-candidate execution-gated Firm; every family ships a real oracle + a FIRING negative control
  (all executed on real Chrome 150 at close).

## Deviations ratified (roadmap-consistent, in-phase; not drift)

- **DEC-114-1** — the roadmap spelled the source item a `const`; a Rust `const` emits no `nm` symbol,
  so nm-enrollability (✎RT-M4) is realized only by a `static`. Shipped as
  `#[cfg(dom-xss)] pub static DOM_XSS_TAINT_SOURCES` — intent (nm-enrollable, default `.rodata`
  unchanged) satisfied over the literal wording. **Ratified.**
- **DEC-116-1** — `w_dom` gadget reward via a NEW `SequenceOutcome.gadget_flow_count` on its OWN
  let-f sub-term (same weight) rather than summing into the base term — textual separation of the
  ✎RT-B1 contract + clean per-field ablation attributability; default `score()` byte-identical.
  **Ratified.**
- **DEC-118-1/2** — `DomCapabilityRow` uses a black-box `String` status (reusing the inject-gated
  `CapabilityStatus` would drag inject/proto into the dom-xss graph — a dep-graph breach); the SARIF
  property is `#[cfg(any(dom-xss,sidecar))]`-gated to satisfy the v18 always-compiled source-diff
  guard. **Ratified.**

## Close disposition

- **Security review (independent):** verdict **tech_debt → RESOLVED**. Security POSTURE PASSED — ZERO
  shipped vulnerability at any severity; v20 is more locked-down than v19 (the new `file:`-deny closes
  a local-file vector). Sole finding **F-01** (a P112 `#[ignore]` real-Chrome E2E loading over
  `file://`, which the egress gate correctly aborts) was fixed by the architect at close — the TEST
  now serves over the loopback HTTP harness, the gate untouched — and re-verified GREEN on real Chrome
  150 (`taint_flow_count=1`, `location→innerHTML` Firm). 2 info notes accepted. No findings open.
- **Documentation:** README.md + docs/ARCHITECTURE.md verified accurate against real code (no
  overclaim, honest ceilings); `.planning/codebase/MAP.md` corrected (test-count drift 411→414) and
  refreshed for the v20 subsystem changes. Byte-stability claim verified true.

## Measurability (close)

- `debt query`: **raw_debt=0 normalized=0**.
- `measure refusal-rate`: 55 gates, 0 material findings, 0 refusals — `clean_streak=0/3` (the
  tech-debt finding + two honest in-phase bugs found+fixed live confirm the spine EXERCISED the work,
  not a rubber-stamp).
- `measure kb`: 18 notes across all five seats (architect=13, engineer=2, qa=1, security-engineer=1,
  archaeologist=1).

## Test posture (driver re-run at close)

- DEFAULT `cargo test`: **414 passed / 0 failed** (byte-stable default; +3 additive net-free over the
  v19 baseline).
- `--features dom-xss`: **424 passed / 0 failed**.
- Real-Chrome partition (`#[cfg(sidecar)]`+`#[ignore]`, run individually on Chrome 150): clobber 2/0,
  pp 4/0 (incl. per-sequence no-leak), taint 4/0, sink_tt 4/0, spa 1/0, P112 firm witness 1/0.
- musl static-PIE release: default + dom-xss + dom-xss,sidecar all ldd-clean.

---

*MILESTONE-AUDIT v20.0 — PASS (HIGH grounding). 15 requirements 100% mapped + driver-verified; all
locked invariants held (deepen-not-swap, DEFAULT dep-graph sha `a7753795…` byte-unchanged, zero new
crate, one gated chokepoint, honest fidelity + firing controls executed on real Chrome); independent
security review PASSED (F-01 resolved at close, 2 info notes accepted); 4 deviations ratified. default
414/0, dom-xss 424/0, debt=0. Authored 2026-07-25.*
