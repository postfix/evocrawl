---
author: architect
responsible: architect
phase: 110
status: ready_for_planning
parent_artifacts: [.planning/ROADMAP.md, .planning/REQUIREMENTS.md, .planning/STATE.md, .planning/phases/107/CONTEXT.md, .planning/phases/107/SUMMARY.md, .planning/phases/108/CONTEXT.md, .planning/phases/108/SUMMARY.md, .planning/phases/109/CONTEXT.md, .planning/phases/109/SUMMARY.md, .planning/research/v19-technique.md, .planning/research/v19-oracle.md, .planning/research/v19-pitfalls.md]
requirements: [UNDOC-02, UNDOC-05]
phase_type: implementation
hard_bar: true
security_relevant: true
design_fork: false
---

# Phase 110 — Context (Novel-surface fitness + cooperative feedback + provenance output)

## Phase boundary

Close the cooperative loop. The P108/P109 oracles now MINT `Confirmed` witnesses (a confirmed guessed
op/param/method/field lifts the P107 quarantine → credits `calibrated_ops` + pushes a `Guessed`-tagged
`RecoveredOperation` into `recovered_ops_detail`). P110 makes the GA CONSUME those witnesses:

- **UNDOC-02 (steering):** a NEW `#[cfg(discover)] w_novel_ops` dimension on `Weights` rewards
  `confirmed_undoc_ops` (the CONFIRMED-undocumented subset) so the search STEERS toward undocumented
  surface — appended at the END of `WeightedFitness::score()`'s `let-f` rebind chain, dead-code-eliminated
  under the default build.
- **UNDOC-05 (fold-back):** the confirmed guessed op folds back into the crawl frontier + the v2
  detect-engine surface, tagged with the `Guessed` evidence-string on `RestOperation.provenance` (the P107
  ✎RT-M3 carrier), deduped by `(method,path)` so a guessed op never collides with a spec op. Unconfirmed
  candidates NEVER enter the frontier as confirmed surface and NEVER become findings.

**OUT of this phase (non-goals):** output honesty rendering / per-family ceiling statement (OUT-21, P111);
the comprehensive E2E witness `tests/discover_undocumented.rs` (BUILD-36, P111); release, docs, milestone
close (P111); the oracles themselves (done P108/P109). P110 carries a MINIMAL in-phase ablation fixture so
`w_novel_ops` is derived AND verified in-phase (✎RT-M2) — NOT deferred to P111's comprehensive fixture.

## The Hoare {P}{S}{Q} contract

- **{P} Precondition (holds on disk — verified).**
  - The oracle witnesses EXIST: `undoc_oracle_confirm` (P108, `discover.rs`) + `undoc_graphql_oracle_confirm`
    (P109) return `Some(RecoveredOperation{ provenance: Guessed, evidence: [GUESSED_EVIDENCE_TAG, …],
    evidence_status: Confirmed })` on a FP-guarded witness, `None` otherwise. `realize_invokes`
    (`default_executor.rs:657-668`) credits `calibrated_ops += 1` + pushes the op ONLY on `Some`.
  - The `let-f` fitness chain (`fitness.rs:94-115`) rebinds `let f = …` and ends with the P77/FIT-01
    `#[cfg(discover)] let f = f + (o.calibrated_ops as f64)*w.w_discover;` → bare `f`. NEVER `let mut f`.
  - The `Guessed` carrier is live: `RestOperation.provenance: Vec<String>` (always-compiled surface type);
    `fold_ops_into_surface` (`discover.rs:1940`) already dedups `rest_ops` by `(method,path)` and copies
    `provenance: op.evidence.clone()`. The full v15 pipeline `recovered_operations()` → `run_esm`
    `out.discovered_ops` → `apply_esm_batch` → `fold_ops_into_surface` + `enqueue_candidate` is intact
    (`crawl.rs:715,824-848`).
  - Reserved `DiscoveryBudget` = a distinct `EnumBudget` partition; the harness metered door spends it, NOT
    the shared detect budget (`harness.rs:490-496`).

- **{S} Step (the P110 change).**
  1. Add `#[cfg(discover)] w_novel_ops: f64` to `Weights` (Default = 12.0, mirroring `w_discover`; below
     `w_surface`=20 so surface exploration still leads if noisy, above `w_submit`=10 as a confirmed
     undocumented op is high-value). Add `novel_undoc_ops` + `confirmed_undoc_ops` (`usize`,
     `#[cfg(discover)]` + `#[serde(default, skip_serializing_if = "usize_is_default")]`) to
     `SequenceOutcome`, matching `calibrated_ops` exactly.
  2. Append the reward at the END of `score()` via ANOTHER `let-f` rebind:
     `#[cfg(discover)] let f = f + (o.confirmed_undoc_ops as f64) * w.w_novel_ops;`. Reads ONLY
     `confirmed_undoc_ops` (the confirmed subset) — NOT `novel_undoc_ops` — so an unconfirmed guessed probe
     contributes ZERO reward (B1 quarantine held in the reward path).
  3. In `realize_invokes`' guessed branch: `tally.novel_undoc_ops += 1` for every REALIZED guessed probe
     (honest reveal count, distinct provenance); `tally.confirmed_undoc_ops += 1` ONLY inside
     `if let Some(op) = confirmed` (alongside the existing `calibrated_ops += 1`). Copy both from the tally
     into `SequenceOutcome` at the 4 outcome-construction sites (mirroring `calibrated_ops`).
  4. Fold-back: reuse the intact v15 pipeline (confirmed guessed op already flows to
     `fold_ops_into_surface`). Confirm/lock the `(method,path)` non-collision (a guessed op with a spec op's
     key is skipped — spec provenance preserved; a novel guessed op folds Guessed-tagged + seeds the
     frontier). No behavioural change to `fold_ops_into_surface` (doc-only clarification of the now
     load-bearing UNDOC-05 role).

- **{Q} Postcondition (the acceptance the verifier checks against code REALITY).**
  1. **Default fitness byte/behaviour-STABLE:** under the default build, both new fields + the new term are
     cfg-eliminated; `score()` is byte-identical to v18; every existing fitness test (unit + `evo_value_gate`
     + `discover_fitness` under default where applicable) is GREEN unchanged.
  2. **Confirmed-only reward:** a Confirmed guessed op ⇒ `confirmed_undoc_ops > 0` ⇒ the fitness gains
     exactly `w_novel_ops * confirmed_undoc_ops`. An UNCONFIRMED guessed probe (oracle `None`) ⇒
     `confirmed_undoc_ops == 0` ⇒ ZERO `w_novel_ops` contribution (a test proves it).
  3. **In-phase ablation (✎RT-M2):** a minimal fixture (one confirmable undocumented REST op + one
     confirmable GraphQL field, discovery ON vs OFF) shows an ATTRIBUTABLE `w_novel_ops` delta > 0; the
     measured delta is recorded in VERIFICATION.md.
  4. **UNDOC-05 fold-back:** the confirmed op enters `report.rest_operations` tagged `GUESSED_EVIDENCE_TAG`
     + seeds the frontier; a guessed op sharing `(method,path)` with a pre-existing spec op does NOT collide
     (spec provenance preserved, no duplicate, no Guessed pollution); an unconfirmed candidate NEVER folds
     as confirmed surface / never becomes a finding.
  5. **Determinism + budget:** fixed-seed ⇒ byte-identical run (test); the reserved `DiscoveryBudget` is
     spent while the shared detect budget is asserted UNTOUCHED.
  6. All invariant gates GREEN (dep-graph sha `a7753795…`, Cargo.lock/toml clean, both builds,
     discover_cfg_coverage, sec_regression, banned_dep, P107/P108/P109 unregressed, clippy 0 new, full
     suites 0 failures).

## The fitness-stability invariant (✎I-M2/H2 — load-bearing)

`score()` uses a `let f = expr; … let f = f + term; f` rebind chain, NEVER `let mut f`. The v19 term is a
SEPARATE `#[cfg(discover)] let f = f + …;` appended AFTER the existing `w_discover` rebind. Under `default`
BOTH cfg lines vanish, leaving `let f = <5-proxy expr>; f` — a trivial binding ⇒ the shipped fitness is
byte- AND behaviour-identical (proven by the unchanged default fitness suite). New `Weights.w_novel_ops`
field is `#[cfg(discover)]` (absent from the default 5-field struct); new `SequenceOutcome` fields are
`#[cfg(discover)]` + serde-default/skip-if-zero (a default reader tolerates a discover-written outcome;
a zero-discovery discover outcome serializes byte-identically to v18).

## The in-phase ablation obligation (✎RT-M2)

The weight is derived AND verified HERE, not on a backward edge to P111. A minimal net-free fixture
confirms ONE undocumented REST op (a 200-vs-404 calibrated differential) and ONE GraphQL field (a D107-U1
type-error differential) through the PRODUCTION adapters over the reserved metered door, producing a
`SequenceOutcome` with `confirmed_undoc_ops == 2`. Scoring that outcome with `w_novel_ops` ON vs OFF (all
other weights held constant — RT-14 isolation) yields the attributable delta `= 2 * w_novel_ops > 0`,
recorded in VERIFICATION.md. This is minimal (one op + one field), distinct from P111's comprehensive
production-adapter E2E ablation.

## Records

- **D110-REWARD-CARRIER:** `w_novel_ops` rewards `confirmed_undoc_ops` (the confirmed subset), NOT
  `novel_undoc_ops`. `novel_undoc_ops` is an HONEST reveal count (every realized guessed probe) kept for
  distinct-provenance output (P111), deliberately NOT rewarded so the B1 quarantine holds in the reward
  path (an unconfirmed probe increments `novel_undoc_ops` but never `confirmed_undoc_ops`).
- **D110-DOUBLE-CREDIT (accepted, additive):** a Confirmed guessed op increments BOTH `calibrated_ops`
  (P108/P109, lifts quarantine + feeds the shipped `w_discover`) AND `confirmed_undoc_ops` (new, feeds
  `w_novel_ops`). This is intentional additive steering — a confirmed UNDOCUMENTED op earns the generic
  discovery reward PLUS the novel-surface reward, so the GA is steered specifically toward undocumented
  surface with its own tunable dimension. Under default both terms are dead ⇒ byte-stable.
- **D110-FOLDBACK-REUSE:** the UNDOC-05 fold-back plumbing (confirmed op → `recovered_ops_detail` →
  `discovered_ops` → `fold_ops_into_surface` + `enqueue_candidate`) ALREADY exists from v15 + P108/P109;
  P110 adds the fitness reward + locks the fold-back with tests (non-collision, Guessed-tag, confirmed-only)
  rather than re-plumbing. No behavioural change to `fold_ops_into_surface`.
- **CARRY-FORWARD:** D108-METHOD (method witness = 405-vs-404 STATUS, not `Allow`) still rides to P111's
  per-family ceiling statement.

## Fork check

NO unresolved design fork. The reward carrier (confirmed_undoc_ops), the double-credit additivity, and the
fold-back reuse are derived from the shipped seams + the locked ✎I-M2/H2/✎RT-M2/M3 invariants. `design_fork:
false`.
