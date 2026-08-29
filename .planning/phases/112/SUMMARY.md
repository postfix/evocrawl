---
author: architect
responsible: engineer
phase: 112
verdict: passed
requirements: [DOMFIT-01, DOMFIT-02]
---

# Phase 112 — Summary (`w_dom` fitness loop closure, byte-stable default)

**The v4-deferred detection↔fitness loop is CLOSED — the v20.0 flagship.** The `SidecarExecutor` now
surfaces the per-eval delta of NEW `Firm`-tier (flow + execution on the same run) client-side taint
flows into `SequenceOutcome.taint_flow_count`, and the GA fitness gains a `dom-xss`-gated `w_dom` term
that rewards ONLY that Firm-only delta (a `Tentative` flow-alone contributes zero). The whole capability
is feature-gated behind a NEW off-by-default `dom-xss` feature, and the DEFAULT dep-graph, `Cargo.lock`,
scalar fitness, and `Weights` struct are PROVEN byte-unchanged. `w_dom` is NOT yet wired to any gadget
family (deferred to P116 — ✎RT-B1). **ZERO new crate in ANY graph; DEFAULT `cargo tree -e no-dev` sha
`a7753795…` unchanged; `Cargo.lock` default diff empty; default suite green (401→403, +2 additive nm
cfg-coverage tests); dom-xss suite green (408); nm cfg-coverage enrolls `firm_flow_count`; clippy 0 new.**

## What was built (criterion → edit)

- **SC1 — `SequenceOutcome.taint_flow_count` + Firm-delta (`src/evo/execute.rs`, `src/evo/sidecar_executor.rs`):**
  New `#[cfg(feature="dom-xss")] #[serde(default, skip_serializing_if="usize_is_default")] pub
  taint_flow_count: usize` (`execute.rs:88-95`). `usize_is_default` re-gated to
  `#[cfg(any(feature="discover", feature="dom-xss"))]` (`execute.rs:99`) so `dom-xss`-without-`discover`
  compiles (✎I-m1). In `absorb`, a NAMED helper `firm_flow_count()` (`sidecar_executor.rs:254-265`)
  counts `confidence == Firm` findings; `absorb` snapshots it BEFORE the flow loop (`:297-300`) and
  writes the post-loop delta (`:316-318`) into the returned outcome (`:352-353`). A Tentative flow-alone
  never increments the Firm count ⇒ zero delta (✎I-M1). Flow dedup identity is UNCHANGED — `(source,
  sink)` on `TaintFinding`'s `Eq`; no provenance field added to the key (✎RT-m4).
- **SC2 — `Weights.w_dom` + score term (`src/evo/fitness.rs`):** `#[cfg(feature="dom-xss")] pub w_dom:
  f64` appended AFTER the existing cfg-gated fields (`:50-60`); `Default` appends `w_dom: 15.0`
  (`:85-89`, mirroring `w_state` — a real-execution-confirmed flow is high-value). `WeightedFitness::score`
  appends `#[cfg(feature="dom-xss")] let f = f + (o.taint_flow_count as f64) * w.w_dom;` at the END of
  the let-`f` rebind chain (`:150-155`, v19-P110 pattern — never `let mut f`). Default `Weights` stays
  **5 fields**; default `score()` is byte-identical; NO new RNG draw.
- **SC3 — net-free synthetic-outcome ablation (`tests/dom_xss_fitness.rs`, NEW, 5 tests):**
  `#![cfg(feature="dom-xss")]`, deterministic, net-free (pure fitness math, NO GA engine, NO RNG).
  Pre-registered protocol/threshold in a doc block BEFORE the assertions. Proves: score of `k` Firm
  flows == `k·w_dom` exactly (swept k); `w_dom=0` blind control earns zero; additive to the v5 proxies;
  and a FIXED 8-seed panel where each seed's synthetic outcome yields ON−OFF delta == `k·w_dom` EXACTLY
  (multi-reading equality gate) + per-seed determinism.
- **SC4 — real-Chrome Firm E2E (`tests/dom_xss_sidecar_e2e.rs` + `tests/fixtures/taint_firm.html`, NEW):**
  `#![cfg(all(feature="sidecar", feature="dom-xss"))] #[ignore]` (NOT in the default gate; the field
  needs both features — the milestone's "`w_dom` real-Chrome tests need `--features dom-xss,sidecar`").
  Drives a SINGLE isolated empty-sequence eval against the new fixture (`location.hash → innerHTML` WITH
  an executing `<img onerror>` on the same assignment → per-run Firm), asserts `outcome.taint_flow_count
  >= 1` (set-membership) and the `location→innerHTML` finding is `Firm`.
- **SC5 — honest steering wording:** the `w_dom` doc-comment (`fitness.rs:50-60`) states it **reinforces
  execution-confirmed client-side-injectable lineages**, that run-level Firm attribution is a documented
  ceiling (per-RUN, `sidecar_executor.rs:279-298`), and that `w_dom` is NOT yet wired to any gadget
  family (deferred to P116, after each gadget oracle is non-vacuous AND per-candidate — ✎RT-B1).
- **SC6 — dep-graph + nm gates:** `dom-xss = []` added to `Cargo.toml` (`:178-183`), dep-free, OFF by
  default. New nm cfg-coverage gate `tests/dom_xss_cfg_coverage.rs` (mirrors `discover_cfg_coverage.rs`)
  with marker `firm_flow_count` — absent from the default rlib, present under `--features dom-xss`.

## Files touched

| File | Change |
|---|---|
| `Cargo.toml` | NEW `dom-xss = []` dep-free OFF-by-default feature (`:178-183`). |
| `src/evo/execute.rs` | `SequenceOutcome.taint_flow_count` field (`:88-95`); `usize_is_default` re-gated `any(discover, dom-xss)` (`:99`); EchoExecutor literal field (`:268-269`). |
| `src/evo/fitness.rs` | `Weights.w_dom` field (`:50-60`) + Default (`:85-89`); `score` let-f term (`:150-155`); 3 test `Weights` literals + `outcome()` literal patched for dom-xss. |
| `src/evo/sidecar_executor.rs` | NAMED `firm_flow_count()` helper (`:254-265`); Firm pre-loop snapshot (`:297-300`) + post-loop delta (`:316-318`); `taint_flow_count` in absorb's outcome literal (`:352-353`). |
| `src/evo/default_executor.rs` | `taint_flow_count: 0` in the full submit-path outcome literal (`:927-928`). |
| `tests/dom_xss_fitness.rs` | NEW — the DEFAULT-gate net-free multi-seed synthetic ablation (5 tests). |
| `tests/dom_xss_sidecar_e2e.rs` | NEW — the `#[ignore]` real-Chrome Firm E2E witness. |
| `tests/fixtures/taint_firm.html` | NEW — `location.hash→innerHTML` WITH execution (per-run Firm fixture). |
| `tests/dom_xss_cfg_coverage.rs` | NEW — the nm cfg-coverage gate (marker `firm_flow_count`). |

## Gate results (pasted, cargo authoritative)

```
cargo tree -e no-dev | sha256sum → a7753795b130fcedf4d01ed4c55d0acccba70f739664c5faa04910406e0c6f34 ✓ (== pinned)
git diff --stat Cargo.lock → (empty) ✓
cargo build                     → Finished ✓
cargo build --features dom-xss  → Finished ✓
cargo test                      → 403 passed; 0 failed; 0 ignored ✓ (401 baseline + 2 new dom_xss_cfg_coverage; the 5 ablation tests are dom-xss-gated ⇒ 0 under default)
cargo test --features dom-xss   → 408 passed; 0 failed; 0 ignored ✓ (403 + 5 ablation)
cargo test --features dom-xss --test dom_xss_fitness       → 5 passed; 0 failed ✓
cargo test --features dom-xss --test dom_xss_cfg_coverage  → 2 passed; 0 failed ✓
nm default rlib  | grep firm_flow_count → 0 ✓ (absent from default)
nm dom-xss rlib  | grep firm_flow_count → _ZN8evocrawl3evo16sidecar_executor15SidecarExecutor15firm_flow_count… ✓ (present)
cargo test --features sidecar,dom-xss --test dom_xss_sidecar_e2e --no-run → Finished ✓ (compiles; 1 #[ignore] test, out of default gate)
cargo clippy                    → 1 warning src/detect/sarif.rs:171 (UNTOUCHED, pre-existing) → 0 NEW ✓
cargo clippy --features dom-xss → 1 warning src/detect/sarif.rs:171 (same pre-existing) → 0 NEW ✓
```

## Notes / deferrals

- **Deferred to P116 (DOMFIT-01 completion):** wiring `w_dom` to a gadget family. Per ✎RT-B1 a
  gadget-family flow earns `Firm` by PER-CANDIDATE oracle execution on `WireTaintFlow.gadget_chain`
  with its OWN confidence — decoupled from the coarse per-run `xss_execution`; `w_dom`'s gadget
  contribution must count ONLY those per-candidate-confirmed executions, NEVER the run-level
  `taint_flow_count` Firm delta. Base `w_dom` (this phase) rewards the shipped v4 marker flows only.
- **Documented ceiling:** run-level Firm attribution is per-RUN (one executing XSS stamps all
  co-occurring flows Firm — `sidecar_executor.rs:279-298`). Optionally tightened later by per-flow
  execution linkage on the wire (NOT required for v20; no wire change this phase).
- **discover+dom-xss is not a supported/tested combo** — the required gate set is default, `dom-xss`,
  `dom-xss,sidecar`; the discover-gated test files (all `#![cfg(feature="discover")]`) build full
  Weights/SequenceOutcome literals without the dom-xss field and never compile in the required set. The
  new dom-xss ablation helper cfg-attributes the discover fields so it compiles under `dom-xss` alone
  AND `dom-xss,discover`.
- **No wire change:** reuses the shipped `taint_flows` + `xss_execution`; the `proto` crate is untouched.
- Working tree left as-is (prior-session dirty state); no commit/stash/revert performed.
