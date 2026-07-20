# Project Research Summary — v12.0 Multi-step business-logic (workflow bypass + source-to-sink)

**Project:** EvoCrawl (Rust DAST crawler)
**Domain:** Black-box web/API security scanning — stateful business-logic + stored-taint detection
**Researched:** 2026-07-20
**Confidence:** HIGH

## Executive Summary

v12.0 adds the two remaining state-aware business-logic families — **workflow bypass** (step
skip/replay/reorder) and **source-to-sink chains** (stored input reaching non-XSS sinks on a
later request). Both are additive `Detector` impls behind ONE new off-by-default `multistep`
feature pulling `bizlogic`+`authvuln` (composition only, **zero new crates in any graph**). The
v12 substrate is pure extension of shipped primitives: a new bounded `Harness::replay_flow`
login-replay door (destructive-gated, metered — extends never bypasses), the v5
`ControlState::workflow_phase` (promoted from its hard-`None` since v5 — v12 earns it), and the
v2 stored-XSS plant→observe + v8 `MintedToken`/`PendingRegistry` correlation discipline
generalized to a `TaintChainRegistry` with sink-typed handlers.

**Critical MITRE-verified correction:** PROJECT.md's kickoff claim that "CWE-840 is the ONE
exception where black-box CAN map it for workflow bypass" is **WRONG**. MITRE CWE-840 is a
CATEGORY with mapping status **PROHIBITED** ("must not be used to map to real-world
vulnerabilities"). The precise workflow-bypass CWE is **CWE-841** (Improper Enforcement of
Behavioral Workflow, Class, mapping **ALLOWED**); **CWE-837** (Single Unique Action, ALLOWED)
covers step-replay. Both are `HasMember` children of 840. So v11's anti-CWE-840 stance is **NOT
relaxed — it is made precise**: workflow→841, replay→837, chains→sink's CWE (89/78/918/79/601/
639). This correction is folded into PROJECT.md + REQUIREMENTS at authoring time.

Key risks, all with designed mitigations: state pollution from stateful probes (idempotent
self-identifying sentinels via `TaintGen::mint_markers` verbatim + `PendingRegistry::take`
run-scoped unguessable tokens + one-baseline-account discipline), login-replay is itself
state-changing (destructive-gated, bounded `ReloginGuard` AUTH-06 precedent), and the honesty
floor — no Firm without an effect/sink-execution witness (strict superset of v11's
[FLAG:read-only-firm-bar]).

## Key Findings

### Recommended Stack

**Zero new crates in ANY graph.** All three dimensions are pure in-tree extensions: (a)
login-replay door = `reqwest`+`reqwest_cookie_store`+`cookie_store` + `ReproducibleRequest` + the
Harness gate chain + `Identity::authenticated_with_jar` (all default-graph); (b) stored-taint
store = `dashmap` 6.2.1 (the `PendingRegistry` precedent) + `serde` + in-tree `Finding`; (c)
sentinel/marker = `rand`+`rand_chacha` (the `MintedToken` discipline) + format-strings
(`EVOXSS`/`EVOSTORED` markers). Feature: `multistep = ["bizlogic", "authvuln"]` — dep-free,
byte-unchanged default by construction.

**NOT to add:** any new crate; `tonic`/`prost`/`h2`/`aws-lc`; a state-machine-inference library;
a static-taint framework (black-box has no source).

### Expected Features

**Workflow bypass** (OWASP WSTG-BUSL-06): oracle = prerequisite-witness — privileged action
accepted WITHOUT the prerequisite step + non-destructive read-back confirms state persisted via
`Harness::observe`. Four probes: step-skip / step-replay (CWE-837) / step-reorder /
step-state-param-forge. Composes v5 `ControlState`/`ActorStateOverlay` (read expected order,
equality-collapse untouched) + v11 probe 4-way matrix + v11 `honest_status`. Acceptance-only ⇒
Degraded; Firm needs the effect-witness read-back.

**Source-to-sink chains** (OWASP WSTG-INPV-14 "Incubated Vulnerability"): oracle = deterministic
sentinel planted at source A surfaces at privileged sink B on a LATER request. Generalizes the v2
stored-XSS `stored_pass` plant→observe (`xss.rs:117-205`) to non-XSS sinks via a per-sink-type
oracle table: SQLi→CWE-89 (v7), cmdi→CWE-78 (v7+v8), SSRF→CWE-918 (v8 OAST+MintedToken),
redirect→CWE-601 (v7 open_redirect via `retain_headers`), authz→CWE-639 (v5+v2 IDOR),
XSS→CWE-79 (v2). Reuses v8 `Collaborator`/`MintedToken`/`PendingRegistry` for blind-sink OOB
correlation unchanged. Reflection-only ⇒ Degraded; Firm needs the sink oracle to fire.

**Anti-features (both):** learned/inferred state machines (v11 type-level guard carries over —
Declared|SpecDerived flows ONLY); static taint tracking (black-box has no source); race/TOCTOU
(explicitly OUT per co-driver); cross-host chains without declared topology.

### Architecture Approach

New `src/detect/multistep/` module mirroring the v11 `bizlogic/` four-part shape, plugged into the
shipped `Detector` registry. ONE new gated door: `Harness::replay_flow` (destructive-gated,
metered — NOT a `session_fixation_probe` extension, because `login.rs` owns its own client +
fresh jar + runs NO gates + is deliberately outside send-monopoly; privileged-step probes MUST
cross the `scope→method→destructive→budget→rate` chain). Source-to-sink adds a
`TaintChainRegistry` + `drain_and_correlate_chains` as a sibling to `oast/`; NO collaborator
(the later request is a synchronous `Harness::observe`).

**Major components:**
1. **Login-replay door** — `Harness::replay_flow`: replay a captured auth sequence to establish
   session state before a probe; destructive-gated + metered; reuses `login::parse_form`/
   `login_succeeded`.
2. **Workflow-bypass oracles** — promote `ControlState::workflow_phase` (state.rs:65, hard-`None`
   since v5 — v12 earns it); `WorkflowFlow`/`Step`/`FlowVariant` declared-only (anti-inference);
   bypass = privileged step's `ControlState` reached WITHOUT the prerequisite's `workflow_phase`
   in history = effect-witnessed violation.
3. **Source-to-sink registry + oracles** — `TaintChainRegistry` + `drain_and_correlate_chains`
   (sibling to `oast/`); plant at any shipped `Locus` via `Harness::inject`; observe at sink via
   `Harness::observe` (GET) or `inject_as` (non-GET destructive); `xss.rs::stored_pass` becomes
   one of 5-6 chain handlers.

**Build sequence (dependency-ordered):** A foundation (feature+skeleton+reserved+`replay_flow`
door+`TaintChainRegistry`+`workflow_phase` promotion+gates) → B workflow-bypass oracles (HARD
DEP on replay_flow door + workflow_phase) ∥ C source-to-sink oracles (HARD DEP on registry) → D
close. B and C touch disjoint files → parallelizable after A.

### Critical Pitfalls (top 5)

1. **MUST NOT extend `inject_json_read` for workflow/login-replay sends** — re-opens the v6
   `[RT:door]` gate-bypass anti-pattern; needs a new destructive-gated send-class with its own
   gate classification.
2. **Privileged-action effect witness = the ONLY Firm gate for workflow bypass** —
   acceptance-only=Tentative, readback=Degraded, side-effect-confirmed=Firm (strict superset of
   v11 [FLAG:read-only-firm-bar]).
3. **Source-to-sink Firm needs a per-sink-class execution witness** (cmdi arithmetic canary / SQLi
   error / SSRF HTTP callback) — generalizes v8 `ConfidenceRule::ByProtocol`.
4. **State pollution** — workflow + stored-taint probes persistently mutate the target account
   (junk orders, profile fields); idempotent self-identifying probes (`TaintGen::mint_markers`
   verbatim), one-baseline-account, cleanup tier opt-in through the destructive gate.
5. **Login-replay is itself state-changing + destructive** (creates sessions) — bounded
   `ReloginGuard` AUTH-06 precedent; the replay_flow door is destructive-gated by default.

## Implications for Roadmap

### Phase 70: Foundation, honesty spine & login-replay door
**Rationale:** Both families depend on the replay_flow door + TaintChainRegistry + workflow_phase;
risk-first substrate before any oracle (mirrors v11 P65). **Delivers:** `multistep` feature,
`src/detect/multistep/` skeleton, reserved detectors, `Harness::replay_flow` (destructive-gated,
metered), `TaintChainRegistry`, `ControlState::workflow_phase` promotion (declared-only), gate
extensions. **Avoids:** pitfall #1 (new send-class, not inject_json_read widening).

### Phase 71: Workflow-bypass oracles
**Rationale:** Depends on the P70 door + workflow_phase; the effect-witnessed step-skip/replay/
reorder oracle. **Delivers:** 4 probe types + effect-witness ladder (CWE-841/837). **Avoids:**
pitfall #2 (no Firm without effect witness).

### Phase 72: Source-to-sink chain oracles
**Rationale:** Depends on the P70 TaintChainRegistry; the per-sink-class plant→observe oracle.
Parallelizable with P71 after P70 (disjoint files). **Delivers:** 5-6 sink-class handlers
(CWE-89/78/918/601/639/79) + per-sink execution witness. **Avoids:** pitfall #3 (per-sink
execution witness).

### Phase 73: Honest output, safety, determinism & close
**Rationale:** The shipped close-phase shape (v11 P69). **Delivers:** finding kinds + CWE bindings
across JSON/NDJSON/SARIF, coverage table, SEC gate (state-pollution + hygiene + send-monopoly
grandchild), BUILD gates, docs, security review, MILESTONE-AUDIT.

### Research Flags

- **Phase 70:** `replay_flow` door shape (new send-class vs replay_as extension) + workflow_phase
  collapse-key status (recommend keep OUT of state_id) — design forks for discuss.
- **Phase 71:** SpecDerived workflow sourcing (defer to v12.x?); partial-vs-total step-order.
- **Phase 72:** StoredXss handler dedup vs v2 XSS detector; chain plant destructive-gating
  (recommend PolicyBlocked without --allow-destructive, mass-assignment precedent).

## Confidence Assessment

| Area         | Confidence | Notes |
| ------------ | ---------- | ----- |
| Stack        | HIGH       | All in-tree, zero new crates verified via cargo tree + code reads |
| Features     | HIGH       | MITRE CWE mapping fetched directly (840 PROHIBITED → 841/837 ALLOWED); OWASP WSTG-BUSL-06 + WSTG-INPV-14 verbatim; code verified |
| Architecture | HIGH       | Every integration point verified at HEAD (harness doors, state.rs v5, oast v8, bizlogic v11, xss.rs v2, capability.rs) |
| Pitfalls     | HIGH       | 22 pitfalls each grounded in a shipped primitive; 4 items honestly marked [INFERENCE] |

**Overall confidence:** HIGH

### Gaps to Address

- **`replay_flow` door exact shape** — new 7th send-class with its own gate classification vs
  `replay_as` extension; resolve at P70 plan (pitfall #1 is load-bearing).
- **`workflow_phase` collapse-key** — keep OUT of `state_id` (equality-collapse invariant);
  confirm at P70 plan.
- **StoredXss handler dedup** — the v2 XSS detector already does plant→observe for XSS; the v12
  source-to-sink XSS handler must dedup or delegate, not double-report. Resolve at P72 plan.

## Sources

### Primary (HIGH confidence)
- MITRE CWE-840 (PROHIBITED mapping) / CWE-841 (Improper Enforcement of Behavioral Workflow, ALLOWED) / CWE-837 (Single Unique Action, ALLOWED) — fetched directly
- OWASP WSTG v4.2: WSTG-BUSL-01/02/03/06, WSTG-INPV-02/14, WSTG-ATHN-03/07, WSTG-ATHZ-02/03/04, WSTG-SESS-05/08
- PortSwigger business-logic-vulnerabilities + sqli-cheat-sheet + stored-XSS labs; nuclei `workflows/` dir confirmed
- EvoCrawl code at HEAD: harness.rs doors, state.rs v5, oast/ v8, bizlogic/ v11, xss.rs v2, login.rs v9, capability.rs

### Secondary (MEDIUM confidence)
- Felmetsger USENIX'10 (cited from CWE-840 REF-801); RESTler (inference anti-pattern)

### Tertiary (LOW confidence)
- Vendor stateful-scanner internals (AppSpider/Invicti) — deliberately not depended on; 4 [INFERENCE] items in PITFALLS.md

---
*Research completed: 2026-07-20*
*Ready for roadmap: yes*
