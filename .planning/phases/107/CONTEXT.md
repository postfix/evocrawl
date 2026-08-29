---
author: architect
responsible: architect
phase: 107
status: ready_for_planning
parent_artifacts: [.planning/ROADMAP.md, .planning/REQUIREMENTS.md, .planning/STATE.md, .planning/research/v19-SUMMARY.md, .planning/research/v19-reuse-map.md, .planning/research/v19-pitfalls.md]
requirements: [UNDOC-01, BUILD-35, SEC-20]
phase_type: implementation
hard_bar: true
security_relevant: true
design_fork: false
---

# Phase 107 — Context (Foundation: opt-in gene-source, quarantine spine & gates)

## Phase boundary

The FOUNDATION phase of v19.0 (evolutionary undocumented-operation discovery). It lands the opt-in
undocumented-candidate **gene-source** with its guessed candidates **QUARANTINED** from the legacy
confirm/reward path (✎RT-B1), the `Guessed` **provenance carrier** (✎RT-M3), the **named gated
corpus** + extended gates, the concrete **probe-volume bound** (✎RT-m1), and the hoisted **U1 GraphQL
error-string survey** (✎RT-m3) — all **BEFORE** any oracle code. Guessed candidates MINT but are
behaviourally **INERT**: no `calibrated_ops` credit, no `recovered_ops_detail` surface promotion, no
`w_discover` reward, no findings.

**OUT of this phase (non-goals):** the REST calibrated oracle (P108); the GraphQL field-existence
oracle & arg-rendering (P109); the `w_novel_ops` fitness term & cooperative feedback (P110); output
honesty / comprehensive E2E witness / release (P111). **Method-widening candidates are NOT minted
here** — they land in P108 co-located with their 405/`Allow` witness (✎RT-m2).

## The Hoare {P}{S}{Q} contract

- **{P} Precondition.** DEFAULT `cargo tree -e no-dev` sha == `a7753795b130fcedf4d01ed4c55d0acccba70f739664c5faa04910406e0c6f34`; `Cargo.lock`/`Cargo.toml` clean; default + `discover` builds green; the shipped v15/v18 discovery loop (`realize_invoke_metered` → `execute_for_discovery` → metered door on the reserved `DiscoveryBudget`) intact; `canary_echo` (`default_executor.rs:949`) fires only on an `is_canary_marker` (`esm<digit>`) token; `RestOperation.provenance: Vec<String>` is the always-compiled free-form evidence bag; `DiscoveryProvenance` (`mod.rs:158-174`) is wholly `#[cfg(feature="discover")]`.
- **{S} Statement (the change).** Add, all under `#[cfg(feature="discover")]`: (1) a runtime opt-in `--undoc-discovery` (+ `--undoc-probe-budget`), OFF by default even under a `discover` build; (2) `seed_undoc_op_genes()` beside `seed_op_genes()`, called in `run_esm()`, minting REST path-mutation/hidden-param + GraphQL query-field/argument candidates as `Action::Invoke` genes carrying a reserved guessed-marker binding + NON-canary bindings; (3) an executor QUARANTINE guard in `realize_invokes()` isolating guessed genes from `calibrated_ops`/`recovered_ops_detail`/`op_reveal`; (4) the `Guessed` provenance carrier (`DiscoveryProvenance::Guessed` value + a reserved `RestOperation.provenance` evidence-string); (5) a NAMED gated corpus (fns, not bare `const &[&str]`) added to `DISCOVER_MARKERS`; (6) the quarantine + cfg-coverage tests; (7) a concrete candidate-cap `C`.
- **{Q} Postcondition.** With `--undoc-discovery` OFF, a `discover` scan is behaviourally byte-identical to v15/v18 (no undocumented probes minted). With it ON, guessed candidates are minted and REALIZED (sent, budget spent) but produce ZERO `calibrated_ops`, ZERO surface promotion, ZERO reward, ZERO findings. DEFAULT dep-graph sha unchanged; `Cargo.lock` clean; every new v19 symbol proven ABSENT from the default rlib; send-monopoly + banned-dep gates green over the new files; clippy 0 new.

## Invariants this phase MUST preserve

1. **DEFAULT dep-graph sha `a7753795…` unchanged + nm cfg-coverage** — every v19 symbol `#[cfg(feature="discover")]`; the corpus is a NAMED fn (not a bare `const &[&str]`, which is inlined/unsymbolized ⇒ invisible ⇒ vacuous — ✎RT-M4) added to `DISCOVER_MARKERS`. ZERO new `[dependencies]`; NO new cargo feature (rides the existing `discover`).
2. **ONE gated send chokepoint on the reserved `DiscoveryBudget`** — guessed probes ride the EXISTING `realize_invoke_metered` → `execute_for_discovery` → metered door. NO new send-class / NO new door. Send-monopoly holds recursively over `src/evo/**` + `src/protocol/**`, fires under `test-bypass`.
3. **✎RT-B1 QUARANTINE (load-bearing)** — a guessed candidate is isolated from the legacy `canary_echo`→`calibrated_ops`→`w_discover`→`recovered_ops_detail` chain. Two mechanisms compose: (a) NON-canary bindings (no `esm<digit>` token) so `canary_echo` structurally cannot fire; (b) an executor guard that skips ALL tally-contribution for a guessed gene. ALL confirm-crediting deferred to P108/P109.
4. **NOT a per-root sub-reserve (✎I-M3)** — the reserve stays the single shared `DiscoveryBudget::new(evo_cfg.egress.max_requests)` Arc built at `crawl.rs:1123`. `--undoc-probe-budget` sizes the candidate-cap `C`; NO additive Arc.
5. **Black-box / read-safe** — guessed candidates are `Action::Invoke` (submit-class, GET/query read path); mutating discovered ops stay `PolicyBlocked` (unchanged). Scope/SSRF dual-check (door gate 1 + frontier) unchanged.
6. **Opt-in, off by default** — `--undoc-discovery` OFF even within a `discover` build; OFF ⇒ byte-identical to v15/v18.
7. **Zero new honesty-lattice variant** — `Guessed` is a `DiscoveryProvenance` (SOURCING) value + a reserved evidence-string, NOT a `CapabilityStatus`/`DiscoveryEvidence` variant.

## Design fork check

**NO unresolved design fork.** FORK 0 (reuse-not-rebuild) is locked; ✎RT-B1 (quarantine mechanism),
✎RT-M3 (evidence-string carrier), ✎RT-M4 (named-symbol corpus), ✎I-M3 (no sub-reserve), ✎RT-m2
(method-widening deferred to P108) are all resolved in the roadmap/requirements. One terminology note
resolved without a fork below.

- **Note (resolved, not a fork): "Scan subcommand" vs `run_esm`.** Criterion 1 names the "Scan
  subcommand"; UNDOC-01 names `crawl.rs::run_esm()`. The evolutionary discovery loop runs in the
  CRAWL path (`run_esm`), where `--evo`/`--evo-*` live and where `seed_op_genes` is called
  (`crawl.rs:639`). The Scan subcommand ALSO parses `--evo-*` flags (inert, logged — `main.rs:379-388`).
  **Resolution:** add `--undoc-discovery`/`--undoc-probe-budget` to BOTH the Crawl and Scan
  subcommands (mirroring the shipped dual-`--evo-*` pattern); the CRAWL one is functionally wired into
  `run_esm` (satisfying UNDOC-01), the SCAN one follows the existing inert-evo-flag convention
  (satisfying criterion 1's literal "Scan subcommand"). This follows the shipped pattern — no new
  convention, no fork.

## Records

~~~yaml
decision:
  record_author: architect
  accountable_owner: architect
  id: D107-U1
  subject_ref: UNDOC-04a (P109 pre-work; ✎RT-m3 U1 source pass hoisted into P107)
  statement: >
    The GraphQL field-not-found error-string set is LOCKED, source-verified across the four major
    engines, as a suggestion-INDEPENDENT case-insensitive regex alternation:
    (?i)(cannot query field|unknown field|doesn'?t exist on type)
  rationale: >
    P109's field-existence oracle (UNDOC-04a) confirms a guessed query field is present iff it yields
    NO field-not-found error while a bogus control field DOES. The oracle must match the field-not-found
    error across engines WITHOUT depending on "Did you mean" suggestions (which all engines can disable).
    Source-verified templates:
      - graphql-js (FieldsOnCorrectTypeRule.ts): `Cannot query field "X" on type "Y".` [+ Did you mean];
        hideSuggestions is graphql-js v17-only. Apollo Server 4 (graphql 16.x) passes this through
        byte-identical (extensions.code=GRAPHQL_VALIDATION_FAILED), suggestions on by default.
      - async-graphql (fields_on_correct_type.rs): `Unknown field "X" on type "Y".` [+ Did you mean];
        disable via SchemaBuilder::disable_suggestions(). ALSO emits graphql-js-style `Cannot query
        field ...` from an execution-time fallback (subscription.rs/container.rs) — oracle matches both.
      - graphql-ruby (fields_are_defined_on_type.rb): `Field 'X' doesn't exist on type 'Y'` (single
        quotes, no period) [+ (Did you mean `a`?)]; disable via did_you_mean(nil).
    HONESTY CEILING CONFIRMED: every engine can mask BOTH the suggestion AND a distinguishable error
    (Apollo formatError, async-graphql custom error handler, graphql-ruby rescue_from / a masked
    200+data:null). Against such a target the present-vs-absent differential collapses ⇒ the P109
    oracle MUST report `Degraded`, never a false `Confirmed`. This validates the 04a Confirmed ceiling
    BEFORE the oracle is designed.
  author: architect
  status: accepted
  evidence: >
    Source pass by the U1GraphqlErrors librarian (agent://Phase107Runner.U1GraphqlErrors), file:line
    citations to graphql-js 17.0.2, async-graphql 8.0.0-rc.5, graphql-ruby 2.6.6, Apollo Server 4 docs.
    Zero new deps (regex + serde_json only; no strsim — server computes distance, we regex-extract).

decision:
  record_author: architect
  accountable_owner: architect
  id: D107-QUARANTINE
  subject_ref: UNDOC-01 / ✎RT-B1
  statement: >
    Guessed candidates are quarantined by TWO composing mechanisms: (a) NON-canary bindings — a guessed
    gene's binding VALUES never contain an `esm<digit>` token, so canary_echo (which requires
    is_canary_marker, default_executor.rs:932/949) structurally cannot fire even against a
    blanket-echo/soft-404 target; (b) a reserved binding-key marker (GUESSED_BINDING_KEY) that
    gene_is_guessed() detects, and the realize_invokes() executor guard skips ALL tally-contribution
    (calibrated_ops, recovered_ops_detail, op_reveal) for a guessed gene. The marker is STRIPPED before
    synthesize so it is never sent. The guessed probe IS realized (sent, budget spent) — proving the
    quarantine isolates a REALIZED probe, not an un-sent one.
  rationale: >
    Routing a guessed candidate over the shipped metered path would otherwise fire canary_echo →
    calibrated_ops → w_discover reward + recovered_ops_detail promotion — a false confirm + steering
    reward BEFORE the calibrated oracle exists (the soft-404 hazard UNDOC-03 kills). Both mechanisms are
    net-free-testable; the executor guard is the load-bearing isolation, the non-canary bindings are
    defense-in-depth.
  author: architect
  status: accepted

decision:
  record_author: architect
  accountable_owner: architect
  id: D107-PROBEBOUND
  subject_ref: SEC-20 / ✎RT-m1 / ✎I-M3
  statement: >
    seed_undoc_op_genes caps minted candidates at C (default DEFAULT_UNDOC_CANDIDATE_CAP=64;
    --undoc-probe-budget overrides). The reserve stays the SINGLE shared DiscoveryBudget::new(
    evo_cfg.egress.max_requests) Arc (crawl.rs:1123) — NO per-root sub-reserve / additive Arc. The
    documented worst-case bound (forward-compat for P108's oracle controls) is C × ~8 metered
    sends/candidate ≤ the reserved ceiling; in P107 each guessed candidate is ~1 metered send.
  rationale: >
    A per-root sub-reserve would be additive egress, not a bound (✎I-M3). The candidate-cap-before-minting
    plus the shipped shared reserve is the sound bound; the door's gate-4 spend on the single Arc is the
    ONLY spend source of truth (no double-charging).
  author: architect
  status: accepted
~~~

## Canonical refs

- `.planning/ROADMAP.md` (Phase 107) — success criteria 1–7 + the ✎I/✎RT Overview corrections.
- `.planning/REQUIREMENTS.md` — UNDOC-01 (:43), BUILD-35 (:130), SEC-20 (:109) + locked invariants.
- `.planning/STATE.md` — Locked invariants + Subsystem reuse points + Blockers.
- `.planning/research/v19-reuse-map.md` §1–6 (file:line seams), `v19-pitfalls.md` Areas 1–6, `v19-SUMMARY.md`.
- `agent://Phase107Runner.U1GraphqlErrors` — the U1 source-verified survey (D107-U1 evidence).

## Code context (real symbols, file:line confirmed)

- **Gene-source seam:** `src/evo/discover.rs::seed_op_genes` (:1202) — mirror as `seed_undoc_op_genes`; called at `src/crawl.rs::run_esm` (:639), inside the existing `#[cfg(feature="discover")]` block (:623-640).
- **Realization / quarantine seam:** `src/evo/discover.rs::realize_invoke_metered` (:484) strips the marker before synthesize; `src/evo/default_executor.rs::realize_invokes` (:619) — the quarantine guard skips the tally block (calibrated_ops :667-669, recovered_ops_detail :649-655, op_reveal :659-662) for guessed genes.
- **Calibration oracle:** `canary_echo` (:949) + `is_canary_marker` (:932) — fires only on `esm<digit>`; NON-canary bindings never fire it.
- **Provenance carrier:** `src/protocol/mod.rs::DiscoveryProvenance` (:158-174) — add `Guessed`; `RestOperation.provenance: Vec<String>` via `fold_ops_into_surface` (:1263).
- **Reserve:** `DiscoveryBudget` (`discover.rs:904`), the single shared Arc at `crawl.rs:1123`.
- **Config plumbing:** `EvoEgressConfig` (`default_executor.rs`, exported `evo/mod.rs:44`); `EvoRunConfig`/`EvoCtx` (`crawl.rs:64/434`); CLI `Command::{Crawl,Scan}` (`cli.rs`); `main.rs` Crawl/Scan arms.
- **Gates:** `tests/discover_cfg_coverage.rs` (`DISCOVER_MARKERS` :17-53), `tests/sec_regression.rs` (send-monopoly evo/protocol recursive scans + fires under `test-bypass`), `tests/banned_dep_gate.rs`, the witness pattern `tests/discover_witness.rs` (clone for the quarantine test).

## Disciplines (lenses)

~~~yaml
disciplines:
  - section: "inline"
    name: "quarantine-by-construction"
    scope: ["src/evo/discover.rs::seed_undoc_op_genes", "src/evo/default_executor.rs::realize_invokes"]
    guidance: >
      Prefer STRUCTURAL isolation of guessed candidates from the confirm/reward path (non-canary
      bindings that cannot echo + an explicit executor skip) over a runtime flag that could be
      forgotten. The quarantine should hold even if a future caller mis-wires the opt-in.
    rationale: >
      The soft-404 false-Confirmed is the milestone's #1 hazard; the isolation must be a mechanism,
      not a convention (mirrors the reserved-DiscoveryBudget "mechanism not naming convention" pattern).
    override_signals:
      - "P108 lands the calibrated oracle and DELIBERATELY lifts the REST quarantine for confirmed ops — the skip is then conditioned on the oracle verdict, not removed wholesale."
  - section: "inline"
    name: "named-gated-corpus"
    scope: ["src/evo/discover.rs corpus fns", "tests/discover_cfg_coverage.rs DISCOVER_MARKERS"]
    guidance: >
      Ship the wordlist as a NAMED #[cfg(feature="discover")] fn (emits an nm symbol) and register it
      in DISCOVER_MARKERS, not as a bare `const &[&str]` (inlined/unsymbolized ⇒ the gate cannot see it
      ⇒ vacuous coverage).
    rationale: "✎RT-M4 — a bare const passes the gate silently while leaking nothing the gate can check."
    override_signals:
      - "A corpus so small it is unconditionally a compile-time literal used ONLY inside another already-marked fn AND provably absent from the default rlib via that fn's marker — then the enclosing fn's marker suffices. (Not the case here: the corpus is its own pub fn.)"
~~~
