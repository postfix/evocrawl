---
author: architect
responsible: engineer
phase: 110
verdict: passed
requirements: [UNDOC-02, UNDOC-05]
---

# Phase 110 — Summary (Novel-surface fitness + cooperative feedback + provenance output)

**The cooperative loop is CLOSED: the GA now CONSUMES the P108/P109 oracle witnesses.** A NEW
`#[cfg(discover)] w_novel_ops` fitness dimension rewards `confirmed_undoc_ops` (the FP-guarded
CONFIRMED-undocumented subset) so the evolutionary search STEERS toward undocumented surface (UNDOC-02),
and confirmed undocumented ops/fields fold back into the crawl frontier + the v2 detect-engine surface,
`Guessed`-tagged, without colliding with spec ops (UNDOC-05). ONLY confirmed discoveries are rewarded/folded
— an unconfirmed guessed probe reveals novel surface (`novel_undoc_ops`) but earns ZERO reward and never
becomes surface/a finding (the ✎RT-B1 quarantine held in the reward path). All new code is
`#[cfg(feature="discover")]`; ZERO new `[dependencies]`, no new cargo feature; the DEFAULT dep-graph sha
`a7753795…` is unchanged and the shipped fitness is byte/behaviour-identical under default.

## What was built

- **`w_novel_ops` fitness dimension (`src/evo/fitness.rs`):** a `#[cfg(discover)] w_novel_ops: f64`
  (Default 12.0 — below `w_surface`=20 so surface exploration still leads if noisy, above `w_submit`=10 as a
  confirmed undocumented op is high-value) appended at the END of `WeightedFitness::score()`'s `let-f`
  rebind chain — `#[cfg(discover)] let f = f + (o.confirmed_undoc_ops as f64) * w.w_novel_ops;` — NEVER
  `let mut f` (✎I-M2/H2). Reads `confirmed_undoc_ops` ONLY. Dead-code-eliminated under default.
- **`SequenceOutcome` fields (`src/evo/execute.rs`):** `novel_undoc_ops` (every realized guessed probe — the
  honest reveal count, NOT rewarded) + `confirmed_undoc_ops` (the FP-guarded oracle subset — the ONLY
  quantity `w_novel_ops` rewards), both `#[cfg(discover)]` + `#[serde(default, skip_serializing_if =
  "usize_is_default")]` (a default reader tolerates a discover outcome; a zero-discovery outcome serializes
  byte-identically to v18).
- **Crediting (`src/evo/default_executor.rs` `realize_invokes`):** the guessed branch now increments
  `tally.novel_undoc_ops += 1` for every realized guessed probe and `tally.confirmed_undoc_ops += 1` ONLY on
  a Confirmed witness (`if let Some(op) = confirmed`, alongside the existing `calibrated_ops += 1` —
  D110-DOUBLE-CREDIT: additive steering). `DiscoveryTally` gained both fields; all 4 outcome-construction
  sites copy them.
- **UNDOC-05 fold-back (verified + locked):** the confirmed guessed op already flows through the intact v15
  pipeline (`recovered_operations()` → `run_esm` `discovered_ops` → `apply_esm_batch` →
  `fold_ops_into_surface` + `enqueue_candidate`), landing `GUESSED_EVIDENCE_TAG`-tagged in
  `report.rest_operations` + seeding the frontier. `fold_ops_into_surface`'s first-wins `(method,path)` dedup
  is UNCHANGED (behaviour-preserving) — proven non-colliding: a guessed op sharing a spec op's `(method,path)`
  leaves the spec provenance intact (no overwrite/dup/pollution).
- **In-phase ablation fixture (✎RT-M2):** `tests/discover_novel_fitness.rs` confirms one REST op + one
  GraphQL field through the PRODUCTION adapters and measures the attributable `w_novel_ops` delta IN-PHASE.
- **UNTOUCHED:** the P108 REST oracle + P109 GraphQL oracle + P107 quarantine spine; the honesty lattice
  (zero new variant); the shipped v3/v13 fitness terms (byte-identical under default).

## Files touched

| File | Change |
|---|---|
| `src/evo/fitness.rs` | `Weights.w_novel_ops` (`#[cfg(discover)]`, Default 12.0); `score()` appends the UNDOC-02 reward term at the END of the let-f chain (reads `confirmed_undoc_ops`); test `Weights`/`SequenceOutcome` literal fixups. |
| `src/evo/execute.rs` | `SequenceOutcome.novel_undoc_ops` + `confirmed_undoc_ops` (`#[cfg(discover)]`, serde default/skip); EchoExecutor literal fixup. |
| `src/evo/default_executor.rs` | `DiscoveryTally` fields; `realize_invokes` credits novel (every realized guessed probe) + confirmed (Confirmed-only); 4 outcome-copy sites. |
| `src/evo/sidecar_executor.rs` | SequenceOutcome literal fixup (fields = 0). |
| `src/evo/discover.rs` | `fold_ops_into_surface` doc-only clarification of the now-load-bearing UNDOC-05 non-collision role (behaviour UNCHANGED). |
| `tests/discover_fitness.rs` | 3 new `w_novel_ops` isolation unit tests (rewards confirmed / unconfirmed-zero / isolatable+additive) + `Weights` literal fixups. |
| `tests/discover_novel_fitness.rs` | NEW — ablation (✎RT-M2), confirmed-only reward, fold-back Guessed-tag + `(method,path)` non-collision, determinism + reserved-budget/detect-budget-untouched. |
| `tests/discover_witness.rs` | `Weights` literal fixup. |

## Measured ablation delta (✎RT-M2, recorded)

`P110 ABLATION: confirmed_undoc_ops=2, w_novel_ops=12.0 => ATTRIBUTABLE weight_delta = 24.0` (= 2 ×
w_novel_ops, isolated with all other weights held constant — RT-14). The full discovery-ON-vs-OFF run
advantage is 48.0 (= 2×w_discover + 2×w_novel_ops, the D110-DOUBLE-CREDIT); the w_novel_ops MARGINAL
contribution to that advantage is exactly 24.0 (> 0). The weight is derived AND verified in-phase.

## Gate results (pasted, cargo authoritative)

```
cargo tree -e no-dev | sha256sum → a7753795b130fcedf4d01ed4c55d0acccba70f739664c5faa04910406e0c6f34 ✓ (== pinned)
git status --short Cargo.lock Cargo.toml → (empty) ✓
cargo build                     → Finished ✓
cargo build --features discover → Finished ✓
cargo test --features discover --test discover_cfg_coverage     → 2 passed; 0 failed ✓
cargo test --features discover --test sec_regression            → 17 passed; 0 failed ✓
cargo test --features discover --test banned_dep_gate           → 16 passed; 0 failed ✓
cargo test --features discover --test discover_witness          → 4 passed; 0 failed ✓ (v15 unregressed)
cargo test --features discover --test discover_undoc_oracle     → 7 passed; 0 failed ✓ (P108 unregressed)
cargo test --features discover --test discover_undoc_quarantine → 5 passed; 0 failed ✓ (P107 unregressed)
cargo test --features discover --test discover_undoc_graphql    → 9 passed; 0 failed ✓ (P109 unregressed)
cargo test --features discover --test discover_fitness          → 10 passed; 0 failed ✓ (7 shipped + 3 new)
cargo test --features discover --test discover_novel_fitness    → 5 passed; 0 failed ✓ (NEW P110)
cargo test              --test evo_value_gate                   → 7 passed; 0 failed ✓ (FITNESS STABILITY default)
cargo test --features discover --test evo_value_gate            → 7 passed; 0 failed ✓ (fitness stability discover)
cargo test              --lib evo::fitness                      → 5 passed; 0 failed ✓ (default fitness unit tests unchanged)
cargo clippy --features discover → 1 warning, src/detect/sarif.rs:171 (UNTOUCHED, pre-existing) → 0 NEW ✓
cargo test              (full default suite)  → 0 failures ✓
cargo test --features discover (full suite)   → 672 passed; 0 failures ✓ (664 P109 baseline + 8 new)
```

## Notes

- **Fitness stability PROVEN:** under default the two new fields + the score term cfg-eliminate to `let f =
  <5-proxy expr>; f` (byte-identical); the DEFAULT `evo_value_gate` (7/7) + `evo::fitness` lib tests (5/5)
  are GREEN unchanged, and `discover_cfg_coverage` confirms no discover-only symbol leaks.
- **Confirmed-only reward PROVEN:** `unconfirmed_probe_reveals_but_earns_zero_reward` — an unconfirmed
  guessed probe yields `confirmed_undoc_ops == 0` + `novel_undoc_ops >= 1` + empty `recovered_operations()`
  + `score(out) == score(default)` ⇒ zero `w_novel_ops` reward. B1 quarantine holds in the reward path.
- **No new `DISCOVER_MARKERS`:** P110 adds inline fitness terms + `#[cfg(discover)]` struct fields + reuses
  `fold_ops_into_surface` — no new NAMED gated symbol emits an `nm` symbol, so nothing to register; the
  cfg-coverage gate stays non-vacuous + GREEN on the existing markers.
- **Independent verification:** reviewer `Phase110Runner.P110Verify-2` (`overall_correctness: correct`, conf
  0.97, ZERO findings) re-checked all 4 criteria against code reality + re-ran the gates; three adversarial
  hunts (default-fitness drift / unconfirmed-reward leak / fold-back collision) all NEGATIVE. See
  VERIFICATION.md.
- **CARRY-FORWARD to P111:** D108-METHOD (method witness = 405-vs-404 STATUS, not `Allow`) for the per-family
  ceiling statement; the honest output rendering of `novel_undoc_ops`/`confirmed_undoc_ops` + `Guessed`
  provenance + the comprehensive E2E witness are P111 (OUT-21, BUILD-36).
- `.smtc/memories/architect-*` remain untracked (not swept).
