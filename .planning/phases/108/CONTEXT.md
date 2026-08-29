---
author: architect
responsible: architect
phase: 108
status: ready_for_planning
parent_artifacts: [.planning/ROADMAP.md, .planning/REQUIREMENTS.md, .planning/STATE.md, .planning/phases/107/CONTEXT.md, .planning/phases/107/SUMMARY.md, .planning/phases/107/VERIFICATION.md, .planning/research/v19-oracle.md, .planning/research/v19-pitfalls.md]
requirements: [UNDOC-03]
phase_type: implementation
hard_bar: true
security_relevant: true
design_fork: false
---

# Phase 108 — Context (REST Confirmed-witness oracle: calibrated differential)

## Phase boundary

The load-bearing **anti-ghost-op** phase. It ships the NEW runtime calibrated differential oracle
that lets an undocumented REST **operation / parameter / method** reach `Confirmed` ONLY on a
false-positive-guarded differential witness, and **LIFTS the P107 REST quarantine for confirmed
ops** — the exact confirm-crediting P107 deliberately deferred. Builds ON the P107 spine
(opt-in gene-source, `Guessed` provenance carrier, reserved `DiscoveryBudget`, the unconditional
`gene_is_guessed` executor guard); does not re-do it.

**OUT of this phase (non-goals):** the GraphQL field-existence oracle & arg-rendering (P109 — guessed
`op:graphql:*` genes stay quarantined here); the `w_novel_ops` fitness term & cooperative feedback
(P110 — confirm credits `calibrated_ops` + folds as `Guessed` surface, but is NOT rewarded via
fitness here); output honesty / comprehensive E2E / release (P111).

## The Hoare {P}{S}{Q} contract

- **{P} Precondition.** P107 spine on disk: guessed genes carry `GUESSED_BINDING_KEY` + NON-canary
  bindings + `DiscoveryProvenance::Guessed`/`GUESSED_EVIDENCE_TAG="guessed"`; the executor guard
  `if gene_is_guessed(gene) { continue; }` (`default_executor.rs:647-649`) sits AFTER
  `realize_invoke_metered` returns but BEFORE normalize→`recovered_ops_detail`/`op_reveal`/
  `calibrated_ops`, so a guessed gene contributes ZERO. The reserved `DiscoveryBudget` is the single
  shared Arc (`crawl.rs:1145`), spent at the metered door (`Harness::replay_as_metered`, GET-only,
  gate 4 = reserved partition, `harness.rs:1250`). `ProtocolObservation`={endpoint,status,body} (no
  headers); `retain_headers` allowlist (`harness.rs:1907`) EXCLUDES `Allow`. Spec-recovery
  `OpenApiAdapter::confirm_reachable` (`openapi.rs:338`, `status != 404`) exists, spec-only. dep-graph
  sha `a7753795b130fcedf4d01ed4c55d0acccba70f739664c5faa04910406e0c6f34`; both builds + all P107 gates
  GREEN.
- **{S} Statement (the change).** Add, all `#[cfg(feature="discover")]`: (1) PURE calibrated-differential
  primitives in `src/evo/discover.rs` — `ResponseFingerprint`/`MissProfile` (status set + word/line
  variance envelope; owned `String` only, NO `serde_json::Value`), `op_differential_confirmed`
  (calibrated status/body-shape, stable ≥2-of-3), `param_reflection_confirmed` (≥2-of-3 full-token
  reflection reusing `reachability_verdict`/`CONFIRM_THRESHOLD`/`K_TRIALS` PAIRED with a random-non-param
  -key control that must NOT reflect), `method_widening_confirmed` (405-vs-calibrated-miss); (2) the
  async orchestrator `undoc_oracle_confirm` that fingerprints K≥3 known-absent control paths FIRST then
  the candidate K=3, riding the reserved metered door DIRECTLY (`Harness::replay_as_metered`, all GET,
  read-safe); (3) `seed_undoc_op_genes` extended to MINT method-widening candidates (`GUESSED_METHOD_KEY`
  marker, ✎RT-m2); (4) restructure `default_executor.rs::realize_invokes` so a guessed gene is routed to
  the oracle BEFORE the normal path — `Confirmed` LIFTS the quarantine (credit `calibrated_ops` + push a
  `Guessed`-tagged `RecoveredOperation` into `recovered_ops_detail`), UNCONFIRMED stays quarantined
  (zero, exactly P107). Register the new NAMED symbols in `DISCOVER_MARKERS`. Strengthen the P107
  quarantine fixture to a TRUE soft-404-everything (fixture-server catch-all) so it stays a valid
  UNCONFIRMED control under the oracle.
- **{Q} Postcondition.** An undocumented op/param/method reaches `Confirmed` ONLY on the FP-guarded
  differential witness. The P107 quarantine HOLDS for UNCONFIRMED guessed candidates — soft-404-
  everything / WAF-rate-limit-200 / blanket-echo → all `Unconfirmed` → zero `calibrated_ops`, zero
  surface (P107 `discover_undoc_quarantine` still GREEN). A PAIRED POSITIVE fixture (a real
  undocumented op + param the oracle DOES `Confirm`) credits `calibrated_ops` + folds as a `Guessed`-
  tagged `RecoveredOperation`; an always-`Unconfirmed` mutant FAILS the positive fixture
  (discrimination proven by test). `status != 404` is NEVER a discovery witness; `confirm_reachable`
  UNTOUCHED + not reused. dep-graph sha unchanged; `Cargo.lock` clean; every new symbol ABSENT from
  the default rlib; `discover_witness`/`sec_regression`/`banned_dep`/clippy GREEN.

## Invariants this phase MUST preserve

1. **DEFAULT dep-graph sha `a7753795…` unchanged + nm cfg-coverage** — every new symbol
   `#[cfg(feature="discover")]`; new witnesses are NAMED fns/impl-bearing types registered in
   `DISCOVER_MARKERS`. ZERO new `[dependencies]`; NO new cargo feature (rides `discover`). Calibration
   is pure Rust (status set + word/line/JSON-key-set diff over `String`); no `serde_json::Value` on any
   `Eq`-carrying surface struct (RT:B1).
2. **ONE gated send chokepoint on the reserved `DiscoveryBudget`** — the oracle rides the SAME metered
   door `execute_for_discovery` rides (`Harness::replay_as_metered`, gate 4 = reserved partition); the
   shared detect budget is UNTOUCHED (asserted). NO new door / NO new send-class. Send-monopoly holds
   recursively over `src/evo/**` (no `reqwest`; oracle homed in `discover.rs`, which already carries
   `_discover_bypass_direct_send`) — no new source file ⇒ no new firing control required.
3. **FP-GUARD (the new load-bearing invariant).** `Confirmed` for an OP requires a CALIBRATED
   differential (status/shape ∉ the miss-fingerprint variance, STABLE ≥2-of-3); a reflection or
   `status != 404` alone NEVER confirms an OP. `Confirmed` for a PARAM requires ≥2-of-3 full-token
   reflection AND the paired random-non-param-key control NOT reflecting (blanket-echo ⇒ both reflect ⇒
   NOT confirmed). `Confirmed` for a METHOD requires a 405-vs-404-miss differential. K≥3 controls
   fingerprinted FIRST; candidate must EXCEED the miss variance.
4. **Read-safe / black-box.** Every oracle probe is a GET (RFC 7231 §4.2.2 safe); mutating discovered
   ops stay `PolicyBlocked` (unchanged); scope/SSRF dual-check (door gate 1 + frontier) unchanged.
5. **Quarantine EXTENDED, not deleted (P107 override_signal).** The `gene_is_guessed` guard now
   conditions crediting on the oracle verdict — `Confirmed` ⇒ credit; else ⇒ the P107 zero-credit path.
   The skip is not removed wholesale.
6. **Zero new honesty-lattice variant** — confirm reuses `DiscoveryEvidence::Confirmed` +
   `DiscoveryProvenance::Guessed` (both shipped in P107). No new `CapabilityStatus`/`DiscoveryEvidence`.
7. **Spec-recovery paths untouched.** `OpenApiAdapter::confirm_reachable` (`openapi.rs:338`, `status !=
   404`) is unchanged for spec ops and explicitly NOT reused for discovery (the soft-404 trap it is
   vulnerable to is exactly what this oracle exists to kill).

## Design fork check

**NO unresolved design fork.** FORK 0 (reuse-not-rebuild) is locked; the roadmap resolves the witness
shape (✎I-M1 new runtime code, ✎RT-M1 in-phase positives, ✎RT-m2 method-widening minted here). Four
terminology/observability notes are resolved below WITHOUT a fork (each keeps the shipped surface).

- **Note (resolved): method-widening witness = the 405 STATUS differential, NOT the `Allow` header.**
  The shipped observation surface carries only `{status, body}`; `retain_headers` (`harness.rs:1907`)
  EXCLUDES `Allow`, and every metered read door is GET-only (`replay_as_metered` hardcodes `.get()`).
  So the honest, observable, read-safe method-widening witness is a GET returning **405 Method Not
  Allowed** on a known path (the path exists but rejects GET ⇒ an undocumented non-GET method serves
  it) vs a calibrated 404 miss. This satisfies "405/`Allow`-header differential" on the **405** leg;
  the per-method `Allow` enumeration is out-of-ceiling and honestly deferred (adding `allow` to the
  retain allowlist would touch the load-bearing AUTHVULN-02 header-retention behavior test —
  out of scope, no gate weakened). Resolution recorded as D108-METHOD.
- **Note (resolved): the oracle rides `Harness::replay_as_metered` DIRECTLY, not
  `adapter.execute_for_discovery`.** It fingerprints self-constructed calibration/candidate/reflection/
  control URLs and needs their raw `(status, body)`; `execute_for_discovery` threads a `_disc` binding
  we do not want and adds nothing. This is the SAME sanctioned door `execute_for_discovery` calls (the
  executor already calls harness doors directly — `submit_form_multi`); reserved partition, GET-only,
  gates 1-5. NO new door / NO new send-class; send-monopoly holds (no `reqwest`).
- **Note (resolved): the oracle is homed in `src/evo/discover.rs` + wired in
  `default_executor.rs::realize_invokes`.** No new source file ⇒ no new `_*_bypass_direct_send`
  required (`discover.rs` already carries `_discover_bypass_direct_send`; the recursive
  `src/evo/**` send-monopoly scan stays fireable + GREEN over the existing files).
- **Note (resolved): the P107 quarantine fixture is strengthened to a TRUE soft-404-everything.** The
  P107 `register_blanket_echo` registered echo ONLY at `/api/admin` (200) with 404 elsewhere — under
  the P108 oracle that is a genuine 200-vs-404 status differential (⇒ Confirmed), NOT the soft-404
  negative control it claims to be. A fixture-server catch-all fallback makes it 200+echo for EVERY
  path (including the calibration misses) ⇒ the oracle correctly returns `Unconfirmed` ⇒
  `calibrated_ops == 0` holds. This preserves the P107 test's contract (UNCONFIRMED guessed ⇒ zero
  credit) and is faithful to the fixture's documented intent. Recorded as D108-FIXTURE.

## Records

~~~yaml
decision:
  record_author: architect
  accountable_owner: architect
  id: D108-ORACLE
  subject_ref: UNDOC-03 (✎I-M1)
  statement: >
    The REST Confirmed-witness oracle is NEW runtime code plugged into the discovery loop (NOT the
    single-shot canary_echo, NOT confirm_reachable's status!=404). For each guessed openapi candidate
    the executor routes to `undoc_oracle_confirm`, which (a) fingerprints K_cal=3 known-absent control
    paths of the SAME structural shape off the candidate's base FIRST (miss-fingerprint = status set +
    word/line variance envelope + top-level JSON-key set; owned String only), then (b) probes the
    candidate K_TRIALS=3 times, all read-safe GETs on the reserved DiscoveryBudget via
    Harness::replay_as_metered. Verdicts:
      - OP (guessed path):   Confirmed iff >=CONFIRM_THRESHOLD(2) candidate trials each DIFFER from the
        miss-fingerprint (status not in the miss status-set, OR word/line count outside the miss
        variance envelope, OR a distinct JSON-key set) AND those differing trials share the SAME status
        (stable). Reflection alone / status!=404 alone is Tentative, NEVER an OP Confirmed.
      - PARAM (guessed query key): Confirmed iff reachability_verdict(token, param_echoes)==Confirmed
        (>=2-of-3 FULL-token reflection of a high-entropy TaintGen token) AND
        reachability_verdict(token, control_echoes)!=Confirmed (same token under a random-non-param
        key must NOT reflect >=2/3). Blanket-echo ⇒ both reflect ⇒ NOT confirmed.
      - METHOD (widening): Confirmed iff >=CONFIRM_THRESHOLD candidate GET trials return 405 AND 405 is
        NOT in the miss status-set (the path exists but rejects GET ⇒ an undocumented non-GET method).
    On Confirmed the P107 quarantine LIFTS for that candidate: the executor credits calibrated_ops AND
    pushes a RecoveredOperation{provenance:Guessed, evidence:[GUESSED_EVIDENCE_TAG,..], reachable:true,
    evidence_status:Confirmed} into recovered_ops_detail (folds as Guessed-tagged surface via
    fold_ops_into_surface). Unconfirmed ⇒ the exact P107 zero-credit path (continue).
  rationale: >
    This is the ffuf/Arjun/Clairvoyance auto-calibration discipline mapped onto the shipped lattice
    (v19-oracle §2, §4, §6.1). The soft-404/catch-all-200 ghost-op is the milestone's #1 hazard; a
    calibrated differential (candidate must EXCEED a benign miss baseline, stable across K=3) is the
    guard. Structural word/line/JSON-key diffs (not raw byte length) survive dynamic soft-404 bodies
    that echo the requested path (ffuf issue #387). All primitives are pure + net-free-unit-testable;
    the orchestrator's only I/O is K read-safe GETs on the reserved partition.
  author: architect
  status: accepted

decision:
  record_author: architect
  accountable_owner: architect
  id: D108-METHOD
  subject_ref: UNDOC-03 method-widening (✎RT-m2, ✎RT-m4)
  statement: >
    Method-widening candidates are MINTED in seed_undoc_op_genes (a GUESSED_METHOD_KEY-marked gene per
    known openapi op, targeting the KNOWN endpoint), co-located with their witness (✎RT-m2). The witness
    is the 405 STATUS differential (read-safe GET), NOT the Allow-header enumeration: the shipped
    ProtocolObservation carries only {status, body}, retain_headers (harness.rs:1907) EXCLUDES Allow,
    and the metered doors are GET-only. A GET returning 405 (method-not-allowed) on a path whose
    calibrated misses are 404 confirms the path exists behind an undocumented non-GET method. The
    per-method Allow enumeration is out-of-ceiling and honestly deferred (✎RT-m4: the REST ceiling is
    calibration-GUARDED, not FP-immune; extending the retain allowlist would touch the load-bearing
    AUTHVULN-02 header-retention behavior test).
  rationale: >
    Read-safe (only GET/safe methods leave; a destructive method is never sent — it would be
    PolicyBlocked at door gate 2). 405-vs-404 is observable on the shipped surface with zero door/
    observation-type change. Honest about the ceiling rather than fabricating an unobservable Allow
    witness.
  author: architect
  status: accepted

decision:
  record_author: architect
  accountable_owner: architect
  id: D108-FIXTURE
  subject_ref: UNDOC-03 in-phase discriminating controls (✎RT-M1)
  statement: >
    A fixture-server catch-all fallback (FixtureServer::register_fallback) is added so a test can serve
    a TRUE soft-404-everything / blanket-echo-everything (200+echo for EVERY path, including the
    oracle's random calibration-miss paths). The P107 discover_undoc_quarantine `register_blanket_echo`
    is upgraded to install this fallback so it stays a VALID UNCONFIRMED control under the P108 oracle
    (its candidate no longer differs from the miss baseline). The new P108 oracle test
    (tests/discover_undoc_oracle.rs) carries the PAIRED POSITIVE (a real distinct 200-vs-404 op + a
    single-key-reflecting param + a 405 method route the oracle DOES Confirm) AND the FIRING negatives
    (soft-404-everything, WAF/rate-limit-constant-200, blanket-echo → all Unconfirmed), plus a
    discrimination test proving an always-Unconfirmed oracle FAILS the positive fixture.
  rationale: >
    ✎RT-M1: the negative control must provably DISCRIMINATE — the positive + the negatives both land
    in-phase. The P107 fixture's stated intent ("blanket-echo / a target that 200s + echoes every
    guess") was only partially implemented (single /api/admin route); the fallback makes it genuinely
    the soft-404 it documents, preserving the P107 contract (unconfirmed guessed ⇒ zero credit).
  author: architect
  status: accepted
~~~

## Canonical refs

- `.planning/ROADMAP.md` (Phase 108) — success criteria 1-4 + the ✎I/✎RT Overview corrections.
- `.planning/REQUIREMENTS.md` — UNDOC-03 (:70) + locked invariants + Out-of-Scope (`status!=404`).
- `.planning/phases/107/{CONTEXT,PLAN,SUMMARY,VERIFICATION}.md` — the spine this extends.
- `.planning/research/v19-oracle.md` §2 (witness catalog R1-R6), §4 (FP table), §6.1 (REST ceiling +
  firing control), §7 (read-safe boundary). `v19-pitfalls.md` (soft-404, dynamic body variance).

## Code context (real symbols, file:line confirmed)

- **Executor quarantine seam:** `src/evo/default_executor.rs::realize_invokes` (:619); the P107 guard
  `if gene_is_guessed(gene) { continue; }` (:647-649) is REPLACED by the oracle branch. Credits
  `tally.calibrated_ops`/`tally.recovered_ops` (:677/:654) + pushes `recovered_ops_detail` (:663).
  `self.harness` (Arc), `self.discovery_budget` (reserved), `self.recovered_ops_detail` in scope.
- **Metered door (direct):** `Harness::replay_as_metered(identity, candidate, enum_budget)`
  (`harness.rs:1250`) → `HarnessResult{status, body, ..}`; GET-only; gate 4 = reserved partition.
  `DiscoveryBudget::as_enum_budget` (`discover.rs:956`), `Harness::owner` (`harness.rs:1167`).
  `Candidate`/`Locus` = `crate::detect::candidate::{Candidate, Locus}`.
- **Reused primitives:** `reachability_verdict`/`CONFIRM_THRESHOLD`(2)/`K_TRIALS`(3)
  (`discover.rs:1021/898/894`), `TaintGen` (`default_executor.rs`, imported `discover.rs:889`),
  `mint_discriminator_token` pattern (`discover.rs:1055`), `parse_op_ref`/`parse_bindings`
  (`discover.rs:245/257`).
- **Gene-source:** `seed_undoc_op_genes` (`discover.rs:1301`) — add the method-widening leg +
  `GUESSED_METHOD_KEY`. Marker strip in `realize_invoke`/`realize_invoke_metered` (`discover.rs:450/499`).
- **Surface fold:** `fold_ops_into_surface` (`discover.rs:1373`, `provenance = op.evidence`, :1405);
  coordinator wiring `run_esm` (`crawl.rs:715` discovered_ops ← recovered_operations) →
  `apply_esm_batch` (`crawl.rs:825`).
- **UNTOUCHED:** `OpenApiAdapter::confirm_reachable` (`openapi.rs:338`), `retain_headers`
  (`harness.rs:1907`), `ProtocolObservation` (`protocol/mod.rs:274`).
- **Gates:** `tests/discover_cfg_coverage.rs` (`DISCOVER_MARKERS` :17-59), `tests/sec_regression.rs`
  (evo/protocol send-monopoly), `tests/banned_dep_gate.rs`, `tests/discover_witness.rs` (no-regress),
  `tests/discover_undoc_quarantine.rs` (P107 still green), `tests/common/mod.rs` (FixtureServer).

## Disciplines (lenses)

~~~yaml
disciplines:
  - section: "inline"
    name: "calibrate-before-confirm"
    scope: ["src/evo/discover.rs undoc oracle", "src/evo/default_executor.rs::realize_invokes"]
    guidance: >
      NEVER confirm an OP on a single signal. Fingerprint K>=3 known-absent controls of the SAME
      structural shape FIRST; require the candidate to EXCEED the miss variance, STABLE across K=3.
      Prefer structural diffs (status, word/line count, JSON-key set) over raw byte length (dynamic
      soft-404 bodies echo the path ⇒ byte length always differs ⇒ FP). Reflection confirms a PARAM
      (with its non-param control), never an OP; status!=404 alone confirms NOTHING.
    rationale: >
      The soft-404/catch-all-200 ghost-op is the milestone's #1 hazard (v19-oracle §4). The whole point
      of P108 is the calibration guard that P107 quarantined against; without it a blanket-echo target
      false-confirms every guess.
    override_signals:
      - "P109 lifts the GraphQL leg on a type-error differential (a DIFFERENT witness); this REST oracle stays openapi-only."
  - section: "inline"
    name: "extend-the-quarantine-verdict"
    scope: ["src/evo/default_executor.rs::realize_invokes"]
    guidance: >
      Do NOT delete the gene_is_guessed guard. Condition crediting on the oracle verdict: Confirmed ⇒
      credit calibrated_ops + push a Guessed-tagged RecoveredOperation; anything else ⇒ the exact P107
      zero-credit path. An UNCONFIRMED guessed candidate must still contribute ZERO (the P107 quarantine
      test proves it).
    rationale: >
      The quarantine is the load-bearing isolation; P108 lifts it ONLY for a candidate the calibrated
      oracle actually Confirmed (P107 CONTEXT override_signal).
~~~
