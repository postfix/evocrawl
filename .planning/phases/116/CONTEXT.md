---
author: architect
responsible: architect
phase: 116
status: complete
phase_type: implementation
hard_bar: true
security_relevant: true
design_fork: false
parent_artifacts:
  - .planning/ROADMAP.md
  - .planning/REQUIREMENTS.md
  - .planning/phases/112/SUMMARY.md
  - .planning/phases/113/SUMMARY.md
  - .planning/phases/115/SUMMARY.md
---

# Phase 116 — Context (Prototype-pollution gadget family + `w_dom` gadget wiring, FP headline part 2)

## P (precondition — the ground truth on disk)

- **P115 shipped the gadget substrate** (verified against source):
  - `proto::WireGadgetStep{family,name,sink,executed}` (`proto/src/lib.rs:113-125`) + `WireTaintFlow.gadget_chain`
    (`:148-149`, serde default + skip-if-empty, EXCLUDED from the `(source,sink)` dedup key via manual `PartialEq`
    `:156-161`).
  - `TaintFinding.gadget_chain` (`sidecar_executor.rs:71`) + manual `Eq` over `(url,source,sink,confidence)`
    (`:76-84`) — chain excluded.
  - `absorb` (`:338-368`) maps a gadget flow with PER-CANDIDATE confidence: `any(gadget_chain[].executed)` ⇒ `Firm`,
    consumed-but-unexecuted ⇒ `Tentative`, empty chain ⇒ legacy per-run tier. NEVER reads `resp.xss_execution` for
    the gadget confidence (✎RT-B1).
  - **`firm_flow_count()` (`:296-302`) narrowed to `Firm && gadget_chain.is_empty()`** — a gadget `Firm` is RECORDED
    but EXCLUDED from the per-run `taint_flow_count` base reward (DEC-115-3). The gadget reward was deferred to THIS
    phase.
  - The DOM-clobbering sidecar oracle (`INIT_SCRIPT` `__evocrawl_clobber_candidates`/`_clobber_oracle` `:258-351`,
    driven by `run_clobber_oracle` `:902-907` from `Driver::run` `:561`) is the per-candidate oracle pattern to
    mirror: register a per-candidate marker, drive ONE candidate state, poll the per-candidate `__xss` delta
    (decoupled from the per-run stamp), enrich `st.flows[].gadget_chain`, else a `NotObserved` cap.
- **P112 base term:** `Weights.w_dom` (default 15.0, `fitness.rs:59-60,88-89`), `score()` ends with
  `#[cfg(feature="dom-xss")] let f = f + (o.taint_flow_count as f64) * w.w_dom;` (`:154-155`). Default `Weights` = 5
  fields; default `score()` byte-identical. Ablation `tests/dom_xss_fitness.rs` proves `delta == k·w_dom`.
- **P113 isolation:** fresh incognito browser context per sequence (`main.rs:483` start / `:608-612` dispose) —
  load-bearing so PP state does not leak across evals.
- Baseline: DEFAULT `cargo tree -e no-dev | sha256sum` == `a7753795b130fcedf4d01ed4c55d0acccba70f739664c5faa04910406e0c6f34`;
  `git diff Cargo.lock` empty; default `cargo test` = 406/0 (RE-CONFIRMED this session).

## Q (postcondition — what must be true after this phase)

1. **A prototype-pollution oracle across TWO DISTINCT finding kinds:**
   - **(a) `dom: prototype-pollution-source`** — a NEW finding KIND (NOT `xss: taint`, NOT rendered as an XSS
     finding) whose `Firm` basis is the pollution PRIMITIVE observably executing: the app writes
     `Object.prototype[key]` and an accessor sentinel installed by the oracle catches the live write. Per-candidate,
     decoupled from the per-run `xss_execution`. A pollutable path with NO observed write is a stage-1 surface fact —
     NOT a finding (a `prototype-pollution-source`/`NotObserved` capability row).
   - **(b) a gadget CHAIN** — an `xss: taint` finding carrying a `gadget_chain` (family `prototype-pollution`), a
     finding ONLY when the full source→gadget→sink path executes per-candidate (`__xss` fires for THAT probe),
     reusing the P115 `gadget_chain` mechanism verbatim. Consumed-but-unexecuted ⇒ `Tentative`.
   - Known-gadget reachability only; novel-gadget discovery OUT. A FIRING negative control per kind.
2. **`w_dom` gadget wiring (DOMFIT-01 completion, ✎RT-B1):** a per-candidate-confirmed gadget execution (clobbering
   P115 + prototype-pollution here) contributes to `w_dom` via a path that counts ONLY `gadget_chain` per-candidate
   confirmations — SEPARATE from the coarse `taint_flow_count` Firm delta. NEVER rewards reachability-only. The P112
   synthetic ablation is EXTENDED to prove the gadget contribution is attributable: `delta == gadget_count · w_dom`
   exactly, with a blind control; the base term still holds.
3. Fresh browser context per sequence (P113) confirmed load-bearing: PP state (a polluted `Object.prototype`) does
   not leak across evals (SEC-21).
4. DEFAULT sha + `Cargo.lock` re-asserted; ZERO new crate any graph; default `Weights` stays 5 fields; default
   `score()` byte-identical; per-family firing controls green (or honestly compile-checked); send-monopoly fires
   under `test-bypass`.

## Design decisions (typed)

- **DEC-116-1 (LOAD-BEARING — how `w_dom` consumes the gadget count):** a NEW
  `#[cfg(feature="dom-xss")] SequenceOutcome.gadget_flow_count: usize` field, DISTINCT from `taint_flow_count`, fed by
  a NEW NAMED `SidecarExecutor::gadget_firm_count()` helper that counts `confidence == Firm && !gadget_chain.is_empty()`
  — the EXACT complement of `firm_flow_count()`'s `Firm && is_empty()`, so the two partition the Firm findings and
  neither double-counts. `absorb` snapshots it pre-loop and writes the post-loop delta (mirroring `taint_flow_count`).
  `score()` appends a SEPARATE `let f = f + (o.gadget_flow_count as f64) * w.w_dom;` rebind AFTER the base term.
  **Chosen over "sum both counts into the same `taint_flow_count` term"** because (1) it keeps the two paths textually
  SEPARATE (the ✎RT-B1 contract is auditable at a glance, not folded into one arithmetic expression), (2) it mirrors
  the existing per-dimension `let-f` rebind pattern (each dimension = its own line — the v19-P110 discipline), and
  (3) the ablation can isolate each field independently (`gadget_flow_count=k, taint_flow_count=0` ⇒
  `delta == k·w_dom`). Uses the SAME weight `w_dom` (roadmap: the gadget execution "contributes to `w_dom`"), so the
  default `Weights` stays 5 fields — NO new weight field. Byte-identical default: both `let-f` lines are
  `dom-xss`-gated and compile to nothing under default.
- **DEC-116-2 (kind (a) is a distinct finding type, not a taint flow):** kind (a) has NO sink and is NOT an XSS
  finding, so it cannot ride `WireTaintFlow`. NEW wire `proto::WireProtoPollution{key,executed}` +
  `SidecarResponse.proto_pollution: Vec<_>` (serde default + skip-if-empty ⇒ default output byte-identical) → NEW core
  `ProtoPollutionFinding{url,key,confidence}` with `KIND = "dom: prototype-pollution-source"`, accumulated in a NEW
  `SidecarExecutor.proto_pollution_findings` field with a `proto_pollution_findings()` accessor. ZERO new crate.
- **DEC-116-3 (kind (a) does NOT feed `w_dom`):** only per-candidate gadget-CHAIN executions (kind (b)) feed
  `gadget_flow_count`. The source primitive (kind (a)) is a separate finding type never touched by `firm_flow_count`
  or `gadget_firm_count` (both operate only on `taint_findings`). This keeps the `w_dom` gadget reward strictly
  "per-candidate-confirmed gadget executions", per criterion 2.
- **DEC-116-4 (oracle never self-pollutes — the P115 DEC-115-6 discipline extended):** the accessor sentinel only
  RECORDS a write; the oracle NEVER writes `Object.prototype` itself. The oracle drives the page's OWN vulnerable
  merge/parse (via an in-page `evocrawl:pp` re-trigger carrying the payload in `detail` + a hash seed) and observes
  whether the page's primitive fired. So only a genuine PAGE pollution primitive records kind (a), and only a genuine
  PAGE gadget records kind (b). The per-candidate canary keys are a FIXED known-gadget corpus (documented ceiling:
  known-gadget reachability only). Each candidate's sentinel property is removed before the next (no cross-candidate
  bleed).
- **DEC-116-5 (nm enrollment):** `gadget_firm_count` is added to the `dom_xss_cfg_coverage.rs` marker list — a NAMED
  `dom-xss`-only method (called in `absorb`, reliably nm-emitted like `firm_flow_count`), keeping the nm gate covering
  the new P116 carrier.

## Contract classification

- `phase_type: implementation`; `hard_bar: true` (FP-prone gadget family — the milestone headline);
  `security_relevant: true`; `design_fork: false` (DEC-116-1's field-vs-subterm choice is a roadmap-consistent
  implementation choice, resolved above; no genuine unresolvable fork).
