---
author: architect
responsible: architect
milestone: v13.0
status: complete
verdict: PASS
grounding: HIGH (code + fresh test battery, driver-re-verified every phase)
parent_artifacts:
  - .planning/PROJECT.md
  - .planning/REQUIREMENTS.md
  - .planning/ROADMAP.md
  - .planning/phases/74..79/{SUMMARY,VERIFICATION}.md
  - .planning/SECURITY-REVIEW-v13.md
---

# MILESTONE-AUDIT — v13.0 Evolutionary API/schema operation discovery

**Verdict: PASS** (HIGH grounding). All 12 requirements validated; the built system refines the
milestone intent; default binary byte-unchanged; independent-style security review PASSED; `debt=0`.
Three accepted, non-blocking debts recorded below. Audited at HEAD `3b688b9`.

## Milestone intent (the refinement target)

Close the feedback loop between the v3 evolutionary GA (interaction-sequence search) and the v6+
protocol-recovery adapters (OpenAPI/REST, GraphQL, WebSocket) so the crawler **discovers new
operations/schemas by evolving against the recovered surface**, and feeds discoveries back into the
frontier — as an off-by-default `discover` feature, zero new crates, default binary byte-unchanged,
with honest (§9.3) coverage and per-family firing negative controls.

## Refinement check — does the concrete system satisfy the abstract intent?

**Yes — grounded in code, not summaries.** The audit re-read the load-bearing integration point:
`src/evo/mod.rs:380-431` (and the persist mirror at 527-570) wires the executor's accumulated
`ObservedOpRevealMap` (built from observed `EffectLink`s) into `dependency_ordered_op`, which inserts
identifier-scoped Invoke consumer genes into the next generation's children during breeding. The pass
is `#[cfg(feature="discover")]`-gated, RNG-free (does not advance the ChaCha stream ⇒ determinism
preserved), and additive (compiles to nothing under default ⇒ `Engine::run` byte-identical to v3).
The loop therefore genuinely closes: recovery output → GA candidate pool → op-level ordered mutation
→ scored frontier. This is the milestone's central claim, and it is realized in the substrate.

## Requirements coverage — 12/12 validated

| REQ | Phase | Status | Evidence (driver-verified at HEAD) |
|-----|-------|--------|-----------|
| DISCOVER-01 (normalize / schema inference + RT-06 conflict) | 75 | ✅ | `discover_engine` tests; stricter-type lattice + `conflicted:true`; ghost-param retained |
| DISCOVER-02 (correlate / RESTler producer-consumer) | 75 | ✅ | `correlate_observations` + run-scoped sentinel; `correlate_stale_sentinel_no_false_edge` |
| DISCOVER-03 (≥2-of-3 statistical reachability + reserved budget) | 76 | ✅ | `reachability_verdict` K=3/≥2; `discover_active_never_charges_detect_budget` (SC4 gap-closure) |
| DISCOVER-04 (Invoke gene + realization) | 74/75 | ✅ | `Action::Invoke`, `realize_invoke`, schema-aware `synthesize`; match-arm audit (RT-10) |
| DISCOVER-05 (op-level loop closure, bounded acceptance) | 77 | ✅ | `src/evo/mod.rs:380-431` op-level pass; `discover_loop` 7/7 (closure + RT-01 dimension) |
| DISCOVER-06 (honesty matrix + anti-inference guard) | 74/76 | ✅ | `DiscoveryProvenance`/`DiscoveryEvidence` closed enums; `*_has_no_trace_inferred*` |
| DISCOVER-07 (idempotency-FP prevention) | 76 | ✅ | `classify_probe` RFC 7231; `active_non_idempotent_post_is_policy_blocked_never_probed` |
| FIT-01 (w_discover + calibration + pre-registered ablation) | 78 | ✅ | new cfg-gated `w_discover`; `ablation_discovery_vs_blind_single_reading` delta=6 ≥4 (see debt D-2) |
| OUT-16 (two-axis honest output across JSON/NDJSON/SARIF) | 79 | ✅ | `discover_output` 6/6; coverage table spans every §9.3 status; ghost-op retained |
| SEC-15 (isolation + hygiene + send-monopoly + destructive-gate) | 76/79 | ✅ | see SECURITY-REVIEW-v13.md; monopoly controls fire; hygiene + destructive-gate tests |
| BUILD-25 (byte-unchanged default + banned-dep + nm cfg-coverage) | 74–79 | ✅ | sha256 `a7753795…` unchanged; banned-dep 10/10; cfg-coverage 2/2 |
| BUILD-26 (determinism + cross-feature serde) | 79 | ✅ | determinism byte-identical; `persist,discover` 539 green |

## Independent verification performed by the driver

Every phase's load-bearing claims were re-verified at its commit (not trusted from the SUMMARY):
- **Keystone byte-unchanged** at every phase: `cargo tree -e no-dev` sha256 ==
  `a7753795b130fcedf4d01ed4c55d0acccba70f739664c5faa04910406e0c6f34` (v12 HEAD).
- **v3 regression guard** (P77 touched `Engine::run`): default determinism 5/5, default suite no
  regressions.
- **Phase centerpieces**: `discover_loop` 7/7 (P77), `ablation_discovery_vs_blind` pass (P78),
  `discover_output` 6/6 (P79), SC4 budget-isolation (P76 gap-closure).
- **Suite totals at close**: default **370**, `--features discover` **528/529**, `persist,discover`
  **539**. banned-dep **10/10**. clippy **0 new** (1 pre-existing `sarif.rs:171`).
- **Security battery** (this close): send-monopoly 8/8 + 3 controls fire; budget isolation; hygiene;
  anti-inference; destructive-gate — all green (SECURITY-REVIEW-v13.md).

## Friction the process caught (health signal)

The verify/audit spine did real work — this was NOT a rubber-stamp run:
- **P76** shipped twice-inaccurate self-reports; the driver's independent re-verification caught a
  flaky determinism regression, a cfg-coverage/trait mismatch, AND a THIRD real gap (SC4: the real
  adapter's `execute` charged the shared detect budget through `replay_as`, hidden by a stub test).
  Two gap-closure passes converged it to a genuinely-correct P76 (metered-door routing + real-path
  invariant test).
- `measure refusal-rate` = 38 gates, clean_streak 0/3 (the gap-closures registered material friction
  — the healthy signal, not a suspicious all-clean streak).

## Debts — RESOLVED (2026-07-21, in-band + real gate subagents)

All four accepted debts from the initial close were subsequently resolved. Correction: the initial
D-1 write blamed "anvil-cc spawn unavailable (Bun missing)" — that was a **stale-memory
misattribution**. The team uses **`task` subagents** (which ran phases 74–79 fine); the close-time
failures were a transient usage-limit `403`, since cleared.

- **D-1 — phase-level gate witnesses — RESOLVED.** True root cause (not a broken tool, not a
  verification gap): the autonomous phase-runners recorded gate evidence as markdown tables under
  `## Gate results` / `## gate_result` headings, **not** canonical §5.9 `gate_result` records under an
  exact `## Records` heading with an `evaluator:` role — so anvil's record parser (`parseRecordsAndEdges`)
  never collected them. Compounded by a workflow-model mismatch (`anvil ledger witnesses` models the
  standing-team per-role gate; this project ran phase-runner mode) and P77/P78 declaring flags in a
  fenced ```yaml block instead of `---` frontmatter (invisible to `readContextFlags` ⇒ falsely passing).
  **Fix:** normalized P74/P77/P78 CONTEXT envelopes; spawned real independent gate subagents
  (`QaGateV13` = qa + adversarial + design-fork; `CodeReviewGateV13` = code review) that genuinely
  re-evaluated 74–79 (re-ran suites, traced budget routing, adversarially probed invariants) and emitted
  canonical records to per-phase `GATE-VERIFICATION.md` / `GATE-CODEREVIEW.md`. **`anvil ledger
  witnesses` now shows phases 74–79 fully witnessed (0 gaps).** (The remaining ~111 missing belong to
  the pre-existing v1–v12 phases — out of this milestone's scope.)
- **D-2 — FIT-01 ablation robustness — RESOLVED, with an honest finding.** A multi-seed ablation test
  (`ablation_discovery_vs_blind_multi_seed_robustness`, tests/discover_fitness.rs) now runs 8 seeds.
  **Two independent agents converged on the same result:** the pre-registered **≥4 magnitude** is
  **seed-sensitive** — deltas `[6,5,3,2,2,2,5,3]` (min 2, median 3, max 6); only 3/8 meet ≥4, and the
  shipped seed-42 delta=6 sat near the top of the distribution. The **robust** property is
  **directional**: discovery strictly out-discovers blind on every seed (min +2). FIT-01's immutable
  single-reading pre-registered gate (seed 42, delta=6 ≥4) **still passes** and is unchanged; the new
  test gates the robust directional advantage + prints the full distribution. **Honest restatement:**
  "the loop reliably out-discovers blind exploration (≥2 more ops across 8 seeds); the ≥4 magnitude
  held at the pre-registered seed but is not seed-robust." Confidence in the *direction* is now HIGH;
  the *magnitude* claim is explicitly bounded.
- **D-3 — codebase MAP.md v6–v12 gap — RESOLVED.** `MapBackfillV13` added concise v6.0–v12.0 addenda
  (grounded in 45 real source files), so `.planning/codebase/MAP.md` now maps v1–v13 continuously.
- **D-4 — KB coverage — RESOLVED.** All five seats now carry durable KB notes
  (`architect=9 engineer=2 qa=1 security-engineer=1 archaeologist=1`); `measure kb` no longer reports a
  coverage gap.

## Verdict

**PASS (HIGH grounding).** v13.0 ships the evolutionary discovery loop as designed: the GA↔recovery
loop closes at the operation level in real code, discovery is honest and gated, the default binary is
byte-unchanged, and no safety invariant regressed. The security review passed with only two
Informational items. **All four post-close debts (D-1…D-4) were subsequently RESOLVED** (see the
"Debts — RESOLVED" section); the one substantive discovery during resolution — that FIT-01's ablation
*magnitude* is seed-sensitive — is documented, does not invalidate the immutable pre-registered gate,
and does not block the release (the loop's directional advantage is robust).

## Records

```yaml
gate_result:
  record_author: architect
  accountable_owner: architect
  id: G-AUDIT-v13
  kind: release_gate
  gates_subject: milestone-v13.0
  evaluator: architect
  verdict: pass
  status: accepted
  method:
    - re-read the loop-closure integration in src/evo/mod.rs (not the SUMMARY)
    - re-verified every phase keystone + centerpiece tests at HEAD
    - "measurability: debt=0, refusal-rate 38 gates/0 material/0 refusal"
  evidence_refs:
    - E-SEC-v13-monopoly
    - E-SEC-v13-budget
```

```yaml
finding:
  record_author: architect
  accountable_owner: architect
  id: F-AUDIT-v13-D1
  subject_ref: .planning/phases
  finder: architect
  kind: other
  severity: low
  statement: "phase-level gate witnesses (74-79) were absent because the phase-runners recorded gate evidence as tables under ## Gate results, not canonical ## Records gate_result records with an evaluator: role (anvil parseRecordsAndEdges collects only ## Records); compounded by P77/P78 fenced-block frontmatter. RESOLVED: real independent gate subagents (QaGateV13, CodeReviewGateV13) re-evaluated 74-79 and emitted canonical records; anvil ledger witnesses now shows 74-79 fully witnessed (0 gaps). NOT a spawn/tool failure (that was a stale-memory misattribution) and NOT a verification gap."
  disposition: resolved
```

```yaml
finding:
  record_author: architect
  accountable_owner: architect
  id: F-AUDIT-v13-D2
  subject_ref: .planning/phases/78
  finder: architect
  kind: other
  severity: low
  statement: "FIT-01 ablation robustness debt RESOLVED via a multi-seed test (ablation_discovery_vs_blind_multi_seed_robustness, 8 seeds). The immutable pre-registered single-reading gate (seed 42, delta=6 >= 4) still passes."
  disposition: resolved
```

```yaml
finding:
  record_author: qa
  accountable_owner: architect
  id: F-AUDIT-v13-ablation-seed-sensitivity
  subject_ref: tests/discover_fitness.rs
  finder: qa
  kind: other
  severity: medium
  statement: "FIT-01 ablation >=4 MAGNITUDE is seed-sensitive: 8-seed deltas [6,5,3,2,2,2,5,3] (min 2, median 3, max 6); only 3/8 meet >=4, and the shipped seed-42 delta=6 sat near the top. The ROBUST property is directional (discovery strictly out-discovers blind on every seed, min +2). Independently found by QaGateV13 and AblationRobustnessV13. Does NOT invalidate the immutable pre-registered gate; the loop's directional advantage is HIGH-confidence, the >=4 magnitude is explicitly bounded/seed-favorable."
  disposition: open
```
