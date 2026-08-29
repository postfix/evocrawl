---
author: architect
responsible: engineer
phase: 110
status: ready_for_execution
requirements: [UNDOC-02, UNDOC-05]
parent_artifacts: [.planning/phases/110/CONTEXT.md]
---

# Phase 110 — Plan (Novel-surface fitness + cooperative feedback + provenance output)

Grounded against REAL code (file:line confirmed 2026-07-24). All changes `#[cfg(feature="discover")]`.

## Ground truth (confirmed)

- `src/evo/fitness.rs:24-41` `Weights` struct — 5 always-compiled fields + `#[cfg(discover)] w_discover`
  (line 39-40). Default at `:48-60`. `score()` at `:94-115`: `let f = <5-proxy sum>;` (`:102-106`) then
  `#[cfg(discover)] let f = f + (o.calibrated_ops as f64)*w.w_discover;` (`:112-113`) then bare `f`
  (`:114`). NEVER `let mut f`. ✓ the ✎I-M2/H2 chain.
- `src/evo/execute.rs:29-74` `SequenceOutcome` — discover fields `recovered_ops`/`inferred_schemas`/
  `correlated_links`/`calibrated_ops` (`:56-73`), each `#[cfg(discover)] #[serde(default, skip_serializing_if)]`.
  `usize_is_default` helper at `:77`.
- `src/evo/default_executor.rs`: `DiscoveryTally` struct `:717-724` (recovered_ops/inferred_schemas/
  correlated_links/calibrated_ops). `realize_invokes` guessed branch `:638-668` — `confirmed = Some(op)` ⇒
  `tally.calibrated_ops += 1` + push (`:657-666`). Outcome copy sites: `:796-802`, `:810-816`, `:903-910`,
  `:918-924`.
- `src/evo/discover.rs:1940-1982` `fold_ops_into_surface` — dedup `rest_ops` by `(method,path)`
  (`:1958-1963`), push `RestOperation{ provenance: op.evidence.clone(), reachable, mutating: !is_read_method }`
  (`:1964-1976`), return `concrete_get_endpoints` URLs. Confirmed guessed op built by `undoc_confirmed_op`
  (`:1699-1711`, evidence=[GUESSED_EVIDENCE_TAG,kind]) / `undoc_graphql_confirmed_op` (`:1820`).
- `src/crawl.rs:715` `out.discovered_ops = exec.recovered_operations()`; `:824-848` `fold_ops_into_surface`
  + `enqueue_candidate`. `src/detect/harness.rs:490-496` reserved `EnumBudget` vs detect budget.
- Full-literal sites needing the 2 new fields: `execute.rs:225-242` (EchoExecutor), `fitness.rs:131-148`
  (test `outcome()`), `sidecar_executor.rs:305-328`. Full-literal `Weights` sites: `fitness.rs:153-161,
  191-199, 226-234`; `tests/discover_fitness.rs:29-37, 82-88, 116-121, 235-243, 328-335`.

## Steps

### 1 — Weights + SequenceOutcome fields (fitness.rs, execute.rs)
- `fitness.rs`: after `w_discover` field add `#[cfg(discover)] pub w_novel_ops: f64,` (doc: rewards the
  CONFIRMED-undocumented subset `confirmed_undoc_ops`; UNDOC-02; below `w_surface`, above `w_submit`).
  In `Default` add `#[cfg(discover)] w_novel_ops: 12.0,`.
- `execute.rs`: after `calibrated_ops` add two `#[cfg(discover)] #[serde(default, skip_serializing_if =
  "usize_is_default")] pub novel_undoc_ops: usize,` and `pub confirmed_undoc_ops: usize,` (docs: novel =
  every realized guessed probe reveal, honest count NOT rewarded; confirmed = the FP-guarded oracle subset,
  the ONLY quantity `w_novel_ops` rewards — B1 quarantine held in the reward path).

### 2 — The reward term (fitness.rs score(), the let-f END)
- After `:113` append `#[cfg(discover)] let f = f + (o.confirmed_undoc_ops as f64) * w.w_novel_ops;`
  (comment: UNDOC-02; consumes the P108/P109 witnesses; confirmed-only ⇒ unconfirmed contributes 0; dead
  under default ⇒ shipped fitness byte-identical). Keep bare `f` last.

### 3 — Crediting (default_executor.rs)
- `DiscoveryTally`: add `novel_undoc_ops: usize,` + `confirmed_undoc_ops: usize,`.
- guessed branch: right after `if super::discover::gene_is_guessed(gene) {` computes `confirmed`, add
  `tally.novel_undoc_ops += 1;` (a realized guessed probe = a novel reveal); inside `if let Some(op) =
  confirmed {` add `tally.confirmed_undoc_ops += 1;` alongside `tally.calibrated_ops += 1;`.
- 4 outcome-copy sites: add `out.novel_undoc_ops = disc.novel_undoc_ops; out.confirmed_undoc_ops =
  disc.confirmed_undoc_ops;` (and the struct-literal `#[cfg(discover)] novel_undoc_ops: disc..., confirmed_undoc_ops: disc...,`).

### 4 — Full-literal fixups (compile)
- Add `#[cfg(discover)] w_novel_ops: 0.0,` to the 3 `fitness.rs` test `Weights` literals; add
  `w_novel_ops: 0.0,` to the 5 `discover_fitness.rs` `Weights` literals (file is `#![cfg(discover)]`).
- Add the 2 new fields (value 0) to the 3 SequenceOutcome full literals (EchoExecutor, `outcome()`, sidecar).

### 5 — fold_ops_into_surface (discover.rs) — doc-only
- Extend the doc comment: on a Confirmed guessed op (evidence carries `GUESSED_EVIDENCE_TAG`) the
  `(method,path)` dedup keeps the FIRST entry ⇒ a spec op is never overwritten/polluted by a guessed op
  (non-collision); a novel guessed op folds Guessed-tagged + seeds the frontier (UNDOC-05). No behaviour
  change.

### 6 — Tests
- `tests/discover_fitness.rs`: add a `w_novel_ops`-isolation unit block — (a) `confirmed_undoc_ops`
  rewarded exactly `n*w_novel_ops`; (b) `novel_undoc_ops` alone (confirmed=0) ⇒ ZERO reward (quarantine in
  the reward path); (c) `w_novel_ops=0` isolates (blind-control). Pure, net-free.
- NEW `tests/discover_novel_fitness.rs` (`#![cfg(discover)]`, net-free `FixtureServer`, PRODUCTION adapters):
  - **ablation (✎RT-M2):** confirm one REST op (200-vs-404) + one GraphQL field (D107-U1) through
    `exec.evaluate`; assert `out.confirmed_undoc_ops == 2`; score with `w_novel_ops` ON vs OFF (other
    weights constant) ⇒ delta `== 2*w_novel_ops > 0`; print the delta (recorded in VERIFICATION.md).
  - **confirmed-only:** an unconfirmed guessed probe (soft-404-everything) ⇒ `confirmed_undoc_ops == 0` ⇒
    zero `w_novel_ops` reward, while `novel_undoc_ops >= 1` (reveal counted, not rewarded).
  - **fold-back non-collision (UNDOC-05):** `fold_ops_into_surface` — (i) a confirmed guessed op at a novel
    `(method,path)` folds into `rest_ops` with `GUESSED_EVIDENCE_TAG` in provenance + yields a GET frontier
    seed; (ii) a guessed op sharing `(method,path)` with a pre-seeded spec op is skipped (spec provenance
    intact, no duplicate); (iii) an unconfirmed candidate (oracle `None`) never folds.
  - **determinism:** two `exec.evaluate` runs of the SAME confirmable fixture at a fixed setup ⇒ identical
    `(confirmed_undoc_ops, novel_undoc_ops, calibrated_ops)` + identical folded surface + reserved budget
    spent while detect budget asserted UNTOUCHED.
- Register NO new `DISCOVER_MARKERS` (P110 adds inline terms/fields + reuses `fold_ops_into_surface`; no new
  NAMED gated symbol emits an `nm` symbol) — note this explicitly in SUMMARY; the cfg-coverage gate stays
  non-vacuous + GREEN on the existing markers.

### 7 — Gates (paste all)
dep-graph sha; Cargo.lock/toml clean; `cargo build` + `--features discover`; discover_cfg_coverage;
sec_regression (no new source file ⇒ no new firing control needed; scan stays fireable); banned_dep;
discover_witness + discover_undoc_oracle + discover_undoc_quarantine + discover_undoc_graphql; discover_fitness
+ discover_novel_fitness; evo_value_gate (default + discover — fitness stability); clippy 0 new; full default
+ discover suites.

## Risks / guards
- **Fitness drift:** the ONLY always-compiled edit to `score()` is a cfg-gated `let f = f + …` line ⇒ under
  default it vanishes. Guard: run `evo_value_gate` + `fitness` unit tests under DEFAULT and confirm unchanged.
- **Serde back-compat:** new SequenceOutcome fields serde-default/skip-if-zero ⇒ a v18 JSON reads clean and a
  zero-discovery discover outcome serializes byte-identically. Guard: existing serde round-trip tests green.
- **Quarantine leak in reward:** reward reads `confirmed_undoc_ops` ONLY. Guard: the confirmed-only test.
