---
gsd_state_version: 1.0
status: executing
stopped_at: "v20.0 KICKOFF COMPLETE (2026-07-24). Scope + engine fork LOCKED; research + both independence gates folded; 15 requirements / 7 phases (112-118) LOCKED. NEXT: /anvil-discuss-phase 112."
last_updated: "2026-07-24T19:06:39.773Z"
last_activity: 2026-07-24 - Milestone v20.0 started (kickoff; scope + engine fork locked; research-first).
progress:
  total_phases: 0
  completed_phases: 0
  total_plans: 0
  completed_plans: 0
  percent: 0
---

# Project State

## Project Reference

See: .planning/PROJECT.md (updated 2026-07-24)

**Core value:** Reach the surface other crawlers can't — authenticated + JS-rendered — as one fast static Rust binary.
**Current focus:** v20.0 — Deep DOM-XSS: evolutionary taint, SPA reach & client-side gadget chains. Deepen the shipped Tier-5 **chromiumoxide** sidecar (NO engine swap) into a first-class deep client-side detection capability across four axes: (1) a DOM-XSS-reveal `w_dom`-class GA fitness term closing the v4-deferred detection↔fitness loop; (2) SPA/framework-aware reach (client routing, shadow DOM, web components); (3) broadened sink/source oracle + client-side gadget families (Trusted-Types, DOM clobbering, prototype pollution); (4) higher-fidelity taint (char provenance, partial flows, sanitizer-bypass). Sidecar stays the ONLY self-containment breaker; DEFAULT dep-graph sha `a7753795…` unchanged + nm cfg-coverage + zero new default-graph crate.
**Status:** **v20.0 KICKOFF IN PROGRESS (2026-07-24).** Scope + engine fork LOCKED; research-first selected. Requirements + roadmap not yet defined.

## Current Position

Phase: Not started (kickoff complete; ready to discuss phase 112)
Plan: -
Status: Requirements + roadmap LOCKED (both independence gates folded)
Milestone: v20.0 — deep client-side DOM-XSS detection on the shipped chromiumoxide sidecar (no engine swap); 15 requirements / 7 phases (112-118).
Last activity: 2026-07-24 - v20.0 kickoff COMPLETE (research → requirements-interrogation → requirements → roadmap → roadmap-red-team, all folded; co-driver approved).

Total Phases: v1.0=8 (1-8), v2.0=5 (9-13), v3.0=7 (14-20), v4.0=6 (21-26), v5.0=6 (27-32), v6.0=7 (33-39), v7.0=6 (40-45), v8.0=7 (46-52), v9.0=7 (53-59), v10.0=5 (60-64), v11.0=5 (65-69), v12.0=4 (70-73), v13.0=6 (74-79), v14.0=4 (80-83), v15.0=7 (84-90), v16.0=5 (91-95), v17.0=5 (96-100), v18.0=6 (101-106), v19.0=5 (107-111). **v20.0 numbers from 112.**
Completed Phases (all milestones): 1-111. **v1.0-v19.0 ALL SHIPPED+CLOSED.**

## Accumulated Context

### Decisions

Full log in PROJECT.md. v1.0-v19.0 as before. **v20.0 (kickoff, 2026-07-24):**

- **Scope [FORK 0, co-driver]:** deepen the shipped Tier-5 chromiumoxide sidecar into deep client-side DOM-XSS detection across ALL FOUR depth axes — NOT a new capability layer, NOT an engine swap.
- **Engine fork [co-driver, load-bearing]:** KEEP chromiumoxide (CDP → user-provided Chrome, opt-in `sidecar/` GNU member, graph disjoint from the core per BUILD-06). NO pivot to WPE-WebKit/Servo; NO engine-trait/remote-browser transport. All milestone effort goes to DOM-XSS depth, not a render-substrate rewrite.
- **Depth axes (all in-scope):** (1) `w_dom`-class GA fitness term (close the v4-deferred detection↔fitness loop; pre-registered ablation; must not destabilize the byte-stable default fitness contract); (2) SPA/framework-aware reach (hash/history/pushState routing, framework view transitions, shadow-DOM / web-component sinks); (3) broadened sink/source oracle + client-side gadget families (Trusted-Types-aware, DOM clobbering, prototype-pollution→gadget chains); (4) higher-fidelity taint (char/sub-string provenance beyond full-marker-only, partial-flow, sanitizer-bypass).
- **Honest ceiling:** every new family ships with a real oracle + a firing negative control; fidelity vocab preserved (`xss: taint` distinct from `xss: structural`/`xss: execution`; Firm = flow+execution, Tentative = flow-alone; `NotObserved` ≠ `NotPresent`).

### Locked invariants (carried, all milestones)

- Single-static-musl DEFAULT **dependency-graph sha `a7753795…` unchanged + nm cfg-coverage** (zero new default-graph crate; cargo-tree gate). All new client-side capability lives in the **disjoint sidecar graph** (chromiumoxide-only additions) + feature-gated core carriers. The sidecar remains the ONLY self-containment breaker (BUILD-06).
- **ONE gated send chokepoint** `src/detect/harness.rs` (scope→method→destructive→budget→rate); extend never bypass; fires under `test-bypass`. The sidecar enforces the SAME order client-side via **CDP Fetch interception** (`request_allowed`, mirroring the core gate order).
- Black-box / read-safe; mutating ops stay `PolicyBlocked` without `--allow-destructive`.
- Deterministic (seeded ChaCha) net-free tests; the GA fitness change carries a pre-registered ablation (v13/v15 discipline).

### Subsystem reuse points (v20 touches — verify against `.planning/codebase/MAP.md` + intake research)

- `sidecar/src/main.rs` — the chromiumoxide Tier-5 worker: `INIT_SCRIPT` sink hooks, `taintCheck`, `taint_seed_script`, `read_flows`, CDP Fetch-interception egress policy. Widen sinks/sources; add SPA routing + shadow-DOM traversal; higher-fidelity provenance.
- `src/evo/sidecar_executor.rs` — `SidecarExecutor` (musl-clean IPC client, `Executor` impl): `TaintGen`/`TaintFinding`, marker minting, `absorb` flow→finding mapping (Firm/Tentative). Carries taint into the GA.
- `src/evo/fitness.rs` — fitness contract; the new `w_dom`-class term folds here (extend, don't destabilize the byte-stable default).
- `src/evo/mod.rs` — `Engine` GA loop (`observed_reveal()` preference); DOM-XSS-reveal feedback into the next generation.
- `proto/src/lib.rs` (`evocrawl-sidecar-proto`) — dep-free JSON-over-stdio wire types (`WireTaintMarker`, `WireTaintFlow`, `SidecarRequest`/`Response`); extend serde-default so default output stays byte-identical.
- `src/report.rs` / `src/crawl.rs` / `src/detect/sarif.rs` — `xss: taint` finding + `EvoProvenance.taint_flows` rendering across JSON/NDJSON/SARIF.
- Gates to extend (never bypass): `.smtc/analyzers/send-monopoly.yaml` (+ evo source-scan test), `scripts/isolation-gate.sh` (+ `--negative-control`), `scripts/banned-dep-gate.sh`, nm cfg-coverage gate.

### Pending Todos

None blocking. v20.0 requirements + roadmap LOCKED; both independence gates (✎I requirements-interrogation 1B+6M+7m, ✎RT roadmap-red-team 1B+5M+5m — 8/8 reuse anchors re-verified) folded. Load-bearing folds to carry into execution: gadget-family `Firm` is per-candidate oracle execution decoupled from the coarse per-run `xss_execution` (✎RT-B1); the `dom-xss` source extension is a NAMED nm-enrollable item, never cfg-literals in the anonymous-.rodata `TAINT_SOURCES` (✎I-B1); per-sequence browser-context isolation (P113) is load-bearing for `w_dom` delta correctness (✎I-M5); anchor provenance = offset/length, never marker bytes (✎I-M2). NEXT: `/anvil-discuss-phase 112`.

### Blockers/Concerns

- **FP / over-claim risk (client-side):** "a sink was reached" is easy to overclaim; Trusted-Types / prototype-pollution / DOM-clobbering families are especially prone to false gadget-chains. The real-oracle + firing-negative-control discipline + the Firm/Tentative fidelity ceiling are load-bearing (intake research + requirements-interrogation must stress this).
- **Fitness-contract stability:** the `w_dom`-class term must not destabilize the shipped GA fitness / determinism (v13/v15 ablation discipline; default fitness proven byte-stable via the `let-f` rebind pattern in v19-P110).
- **Chromiumoxide non-determinism:** real-Chrome execution paths are non-deterministic — the DOM-XSS-reveal integration surface must stay net-free/seeded in the default gate; real-Chrome tests stay `#[ignore]` + feature-gated (`sidecar`), like the v4 execution-XSS test.
- **Dep-graph-unchanged default:** all sidecar-side additions stay in the disjoint chromiumoxide graph; any named gated symbols in the core carriers ship as NAMED symbols visible to nm cfg-coverage; dep-graph sha + nm cfg-coverage re-verified.
- Substrate note: SMTC LSP may be cold — cap cert tiers at Structural; cargo authoritative for Rust. OMP `agents_installed:false` ⇒ machine-typed `gate_result` records partial (VERIFICATION.md verdicts on disk); subagents via OMP `task`, not `anvil-cc spawn`.
- Untracked SMTC memory notes (`.smtc/memories/architect-*`) from prior closes remain untracked (do not sweep).

## Session Continuity

Last session: 2026-07-24 (v20.0 kickoff COMPLETE — scope + engine fork locked; 4-agent research + requirements-interrogation + roadmap-red-team all ran + folded; PROJECT.md set to v20.0 + v17/v18/v19 backfilled into Validated; REQUIREMENTS.md + ROADMAP.md LOCKED; co-driver approved requirements + roadmap).
Stopped at: v20.0 KICKOFF COMPLETE. NEXT: `/anvil-discuss-phase 112`.

---
*Project state — v20.0 (Deep DOM-XSS) KICKOFF COMPLETE (2026-07-24). Deepen the shipped chromiumoxide Tier-5 sidecar into deep client-side DOM-XSS detection (no engine swap) across four axes; sidecar stays the only self-containment breaker, DEFAULT dep-graph sha `a7753795…` unchanged, zero new default crate. 15 requirements / 7 phases (112-118); both independence gates folded. NEXT: discuss phase 112. Last updated: 2026-07-24.*
