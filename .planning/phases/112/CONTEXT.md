---
author: architect
responsible: architect
phase: 112
status: complete
phase_type: implementation
hard_bar: true
security_relevant: false
design_fork: false
parent_artifacts: [ROADMAP.md, REQUIREMENTS.md]
---

# Phase 112 — Context: `w_dom` fitness loop closure (byte-stable default)

## Goal (verbatim intent)

Close the v4-deferred **detection↔fitness loop** — the flagship of v20.0. Surface the **Firm-only
per-eval taint-flow delta** into `SequenceOutcome`, add the `dom-xss`-gated `w_dom` fitness term, and
**PROVE the default fitness / `Weights` / dep-graph are byte-unchanged**. The highest-risk invariant
(byte-stable default fitness) is proven FIRST, before any client-side depth lands. Because v4 already
ships Firm flows (`location.hash→innerHTML` with execution sets `xss_execution`, stamping the flow
`Firm`), `w_dom` has a real signal to reward at the foundation phase — no bootstrapping gap.

Requirements: **DOMFIT-01** (base term; gadget-family wiring completes in P116) and **DOMFIT-02**.

## Hoare triple

**P (precondition / assumptions — the shipped v4 taint machinery):**
- `SidecarExecutor::absorb` (`src/evo/sidecar_executor.rs:256`) already folds `resp.taint_flows` into
  `self.taint_findings: Vec<TaintFinding>`, tiering each `Firm` iff `resp.xss_execution` holds on the
  SAME run (`:279-298`), else `Tentative`. Dedup identity is `(source, sink)` on the `#[derive(PartialEq,
  Eq)]` `TaintFinding` — a finding is pushed only when `!contains(&finding)`.
- `SequenceOutcome` (`src/evo/execute.rs:30-88`) is the black-box observation vector; its `discover`
  fields already establish the `#[cfg(feature=…)] #[serde(default, skip_serializing_if=…)]` pattern, and
  `usize_is_default` (`:91-95`) is the serde helper, today `#[cfg(feature="discover")]`.
- `Weights` (`src/evo/fitness.rs:24-50`) is a 5-field default struct with TWO appended
  `#[cfg(feature="discover")]` fields (`w_discover:40`, `w_novel_ops:49`); `Default` mirrors them
  (`:57-73`). `WeightedFitness::score` (`:108-135`) is a `let f = <5-term sum>;` followed by TWO
  `#[cfg(feature="discover")] let f = f + …;` rebinds appended at the END of the chain (the v19-P110
  dead-code-under-default mechanism — never `let mut f`).
- The `dom-xss` feature does **not yet exist** in `Cargo.toml`; it must be ADDED (empty, OFF by default).
- The wire crate `proto` (`WireTaintFlow`={source,sink}) is frozen — NO wire change this phase.

**Q (postcondition / what must be true after):**
1. `#[cfg(feature="dom-xss")] SequenceOutcome.taint_flow_count: usize` = the per-eval delta of NEW
   **Firm-tier** flows: `absorb` snapshots the Firm-filtered count BEFORE the flow loop and writes the
   post-loop delta. A `Tentative` flow-alone contributes **zero** (it never increments the Firm count).
2. `#[cfg(feature="dom-xss")] Weights.w_dom: f64` appended AFTER the existing cfg-gated fields; `score`
   appends `let f = f + (o.taint_flow_count as f64) * w.w_dom;` at the END of the let-`f` chain.
3. Default (`dom-xss` OFF) `Weights` stays **5 fields**; default `score()` is **byte-identical**; NO new
   RNG draw; the DEFAULT `cargo tree -e no-dev` sha stays `a7753795…` and `Cargo.lock` default diff EMPTY.
4. A DEFAULT-gated net-free deterministic multi-seed synthetic-outcome ablation proves ON−OFF delta ==
   `k·w_dom` EXACTLY with a `w_dom=0` blind control; a SEPARATE `#[cfg(sidecar)]+#[ignore]` real-Chrome
   E2E proves a non-zero **Firm** `taint_flow_count` on a known-injectable fixture (single isolated eval).
5. nm cfg-coverage enrolls the new `dom-xss` NAMED symbol(s), absent from default; default `cargo test`
   count unchanged (except the additive DEFAULT ablation test file); clippy 0 new.

## Cross-cutting invariants (LOCKED — violating any is phase failure)

- **DEFAULT dep-graph byte-stability:** `cargo tree -e no-dev | sha256sum` == `a7753795b130fcedf4d01ed4c
  55d0acccba70f739664c5faa04910406e0c6f34`; `git diff Cargo.lock` for the default set EMPTY; ZERO new
  default-graph crate. `dom-xss = []` is dep-free.
- **Everything new is `#[cfg(feature="dom-xss")]`-gated**, OFF by default; the default build / binary /
  `.rodata` / fitness are byte-identical to baseline.
- **nm cfg-coverage:** new `dom-xss` symbols are NAMED items (nm-enrollable), present under
  `--features dom-xss`, absent from default.
- **Honest fidelity vocab:** `Firm` = flow+execution; `Tentative` = flow-alone. `w_dom` rewards only the
  Firm subset. Run-level Firm attribution is a documented ceiling (per-RUN, `sidecar_executor.rs:279-298`).
  `w_dom` is NOT yet wired to any gadget family (deferred to P116 — ✎RT-B1: gadget Firm needs
  per-candidate oracle execution, decoupled from the coarse per-run delta).
- **Flow dedup identity stays `(source, sink[, kind])`** — provenance fields added later are NOT part of
  the `Eq` dedup key (✎RT-m4). No `Eq` change this phase.
- Deterministic seeded net-free DEFAULT tests; real-Chrome tests are `#[cfg(feature="sidecar")]`+`#[ignore]`,
  NEVER in the default `cargo test` gate. NO new RNG draw (persist-resume determinism holds).
- Working tree already dirty (prior-session v19 source + untracked phase dirs) — build on top; no
  commit/stash/revert/clean.

## Design decisions (resolved from roadmap/research — NO open fork)

- **`w_dom` default value = 15.0** — mirrors `w_state` (a real-JS-execution-confirmed client-side flow is
  a high-value signal), and matches the discover-precedent of a strong-but-non-dominating weight. Any
  positive value satisfies the criteria; the ablation asserts the exact `k·w_dom` identity for whatever
  value is set, so this is a tuning choice, not a fork.
- **absorb Firm-delta via a NAMED `#[cfg(feature="dom-xss")] fn firm_flow_count(&self) -> usize`** — a
  genuine DRY helper (the Firm count is read twice: pre-loop snapshot + post-loop), which additionally
  gives the nm cfg-coverage gate a reliably-emitted NAMED `dom-xss`-only symbol (a field or an inline
  `let` binding emits no nm symbol). Honest, non-vacuous, not scaffolding.
- **E2E test gated `#[cfg(all(feature="sidecar", feature="dom-xss"))]`** — `taint_flow_count` is a
  `dom-xss` field, so the real-Chrome E2E reading it needs BOTH features (the milestone's "`w_dom`
  real-Chrome tests need `--features dom-xss,sidecar`"). Still `#[ignore]`, never in the default gate.
- **New fixture `tests/fixtures/taint_firm.html`** — `location.hash → innerHTML` (records the flow with
  the core-minted marker) with an `<img onerror>` on the same assignment that ACTUALLY EXECUTES (sets
  `xss_execution`), so the per-run mechanism stamps the co-occurring flow `Firm`. This is the milestone's
  stated canonical Firm shape. (`taint_hash.html` alone is Tentative — plain marker, no execution.)
- **discover+dom-xss is NOT a supported/tested combo** — the discover-gated test files build full
  `Weights`/`SequenceOutcome` literals without cfg-attributing the dom-xss field (matching existing
  project precedent; those files are `#![cfg(feature="discover")]` and never compile in the required
  gate set: default, `dom-xss`, `dom-xss,sidecar`). The new dom-xss ablation helper cfg-attributes the
  discover fields so it compiles cleanly under `dom-xss` alone AND `dom-xss,discover`.

No genuine design fork encountered — every decision is derivable from the roadmap + REQUIREMENTS + the
shipped v4/v19 code.
