---
phase: 67
plan_type: in-band
grounded: true
---

# Phase 67 — PLAN (grounded; sub-plans a–e)

**Goal:** replace the two reserved `numeric-bounds` + `non-negative` detectors with REAL differential
oracles consuming P66's `declared_invariants` carrier. Proves the probe engine + exact-decimal
comparator + 4-way acceptance differential + sentinel-asymmetry guard. All code `#[cfg(feature="bizlogic")]`.

## Verified facts at HEAD (re-derived)

- `inject` materializes a `Locus::QueryParam(name)` by substituting the URL value (`harness.rs:1068`);
  `Locus::JsonBody{base,path}` by `inject_json_at_path` stringifying the leaf (`harness.rs:1233`).
- `observe(url)` is GET-only, spends shared detect budget (`harness.rs:1028`); bizlogic rate-limits via
  `FamilyPartition.witness_budget().try_spend_one()` BEFORE calling observe.
- `EnumBudget::try_spend_one()` (`#[cfg(feature="inject")]`, `harness.rs:294`) ⇒ `Ok(())` or
  `Err(BudgetExhausted)`. `FamilyBudgets::probe_budget(name)`/`witness_budget(name)` ⇒ `Option<&EnumBudget>`.
- `inject/differential.rs`: `is_stable(a,b,θ)` + `normalized(s)` (re-exports `idor::normalize`).
- `Candidate { method, url, locus, endpoint_template }` is fixed ⇒ carry the probe spec via a
  detector-side `Mutex<HashMap<String, ProbeSpec>>` (mass-assignment's `seen`-set precedent).
- `reserved_detectors()` (`reserved.rs:114`) builds from `RESERVED_FAMILY_CWES` (4 entries); P67
  drops `numeric-bounds`+`non-negative`, keeps `enum-role`+`cross-field`.

## Sub-plan (a) — `dec` exact-decimal module (`src/detect/bizlogic/dec.rs`)

A self-contained decimal type: `Dec { neg: bool, digits: Vec<u8> (BE, no leading zeros), scale: u32 }`
representing `(-1)^neg × digits-as-integer × 10^(-scale)`. NEVER f64.

- `Dec::parse(s: &str) -> Option<Dec>` — parse `[-]?[0-9]+(\.[0-9]+)?`; reject empty/`abc`/`--1`;
  handle `-0`/`0.0`/`0` ⇒ zero (neg=false, digits=vec![0]); handle `.5` ⇒ `0.5`; strip trailing
  zeros after scaling; never panic.
- `Dec::zero()`, `Dec::from_i64(i64)`.
- `Dec::is_negative(&self) -> bool` — `neg && !is_zero`.
- `Dec::is_zero(&self) -> bool`.
- `Dec::cmp(&self, other: &Dec) -> Ordering` — align scales (pad the smaller-scale's digits with
  trailing zeros), compare sign, then digit-magnitude.
- `Dec::add(&self, other: &Dec) -> Dec` — align scales, grade-school add, renormalize.
- `Dec::to_canonical_string(&self) -> String` — for evidence/echo checks.
- Property suite (`#[cfg(test)] mod tests`): `0.1+0.2 == 0.3` (exact, unlike f64); `parse("0.1")+parse("0.2")`;
  i64-boundary strings (`9223372036854775807`, `-9223372036854775808`); scale mismatches; sign/zero;
  hostile input (`""`, `"abc"`, `"--1"`, `"1.2.3"`, `"-0"`) ⇒ `None`, never panics; comparison ordering
  (`-1 < 0 < 0.01 < 1`); negative detection (`-0.01`, `-1`, `-100`).

**Lines:** ~200 + ~80 test. NEVER constructs an f64.

## Sub-plan (b) — probe engine (`src/detect/bizlogic/probe.rs`)

Shared core the two oracles compose.

- `pub fn accepted(status: u16) -> bool` — `(200..300).contains(&status)`.
- `pub struct ProbeSpec { field, locus_kind: LocusKind, base_body, in_bounds: String, breach_a: String,
  breach_b: String, boundary_desc: String }` — the carried probe spec.
- `pub enum LocusKind { Query, Body }`.
- `pub fn build_candidate(method, url, spec) -> Candidate` — Query ⇒ `Locus::QueryParam(field)`;
  Body ⇒ `Locus::JsonBody{base:spec.base_body, path:[spec.field]}`.
- `pub enum MatrixOutcome { Silence, Violation }`.
- `pub async fn differential_probe(harness, candidate, spec, spend_probe, θ) -> Option<(HarnessResult, HarnessResult)>`:
  the 4-way + sentinel-asymmetry engine. Returns the (breach_a, breach_b) responses on a Violation,
  None on Silence. Steps:
  1. spend probe; baseline-A = `inject(candidate, in_bounds)`; if budget-exhausted/err-skip ⇒ None.
  2. spend probe; baseline-B = `inject(candidate, in_bounds)`; if `!is_stable(A.body,B.body,θ)` ⇒ None
     (C2 noise guard). if `!accepted(A.status)` ⇒ None (baseline can't succeed).
  3. spend probe; breach-A = `inject(candidate, breach_a)`; if `!accepted` ⇒ None (rejected-both/correct).
  4. spend probe; breach-B = `inject(candidate, breach_b)`; if `!accepted` ⇒ None (asymmetric/inconclusive).
  5. sentinel-asymmetry: if `normalized(breach_A.body) == normalized(breach_B.body)` ⇒ None (coerced/ignored
     — the accepted-both-without-effect FP guard). else ⇒ Some((breach_A, breach_B)) — Violation.
- `pub fn extract_query_or_body_field(inv: &DeclaredInvariant, op: &RestOperation) -> Option<LocusKind>`
  — if `op.params` has a param named `inv.field` (or `inv.field` minus a `body.`/`query.` prefix) with
  `location=="query"` ⇒ Query; else if `op.request_body_schema` (or `has_request_body`) ⇒ Body; else None.

**Lines:** ~140. Composes `inject/differential.rs::{is_stable, normalized}`.

## Sub-plan (c) — numeric-bounds oracle (`src/detect/bizlogic/numeric_bounds.rs`)

`pub struct NumericBoundsDetector { specs: Mutex<HashMap<String, ProbeSpec>>, budgets: FamilyBudgets,
obs: Mutex<Obs> }`.

- `candidates(surface)`: for each `inv` in `surface.declared_invariants` where `inv.kind==NumericBounds`:
  parse the constraint (`min`/`max`/`exclusiveMin`/`exclusiveMax` as i64/u64 exact via textual parse);
  find the matching `RestOperation` (method==inv.method uppercased, path matches inv.path); determine
  `LocusKind`; compute the exact-integer boundary corpus (in-bounds + breach_a=`max+1`/`min-1`,
  breach_b=`max+1000`/`min-1000`); build the `Candidate`; store `ProbeSpec` keyed by
  `(method|url|locus.key())`. Skip if no matching op / no parseable bound / no locus.
- `run(candidate)`: lookup ProbeSpec; if `!spend_probe()` ⇒ Obs.unassessed, return []; call
  `differential_probe`; on Violation ⇒ emit `Finding{kind:"numeric-bounds-violation", cwe:1284,
  severity:Medium, confidence:Tentative, …}` + Obs.fired. MethodDenied ⇒ Obs.policy_blocked. (No
  observe/Firm this phase.)
- `family_coverage()`: honest_status from Obs (`Unavailable` if no specs; `Supported` if fired;
  `PolicyBlocked` if only method-denied; `NotObserved` if probed but no violation; `Unassessed` if
  budget-exhausted before firing).

**Lines:** ~190. CWE-1284. Exact-integer boundary corpus (i64/u64 textual). Tentative only.

## Sub-plan (d) — non-negative oracle (`src/detect/bizlogic/non_negative.rs`)

`pub struct NonNegativeDetector { specs, budgets, obs }`.

- `candidates(surface)`: for each `inv` where `inv.kind==NonNegative`: find matching op; determine
  locus; **money-moving gate**: if `is_money_moving(inv.path) && inv.source==SpecDerived` ⇒ skip
  (PolicyBlocked — no consent; recorded via Obs.policy_blocked_money). compute dec-verified negative
  breach corpus (in-bounds=`0` or `1`; breach_a=`-1`, breach_b=`-0.01` — both `dec.parse(...).is_negative()`).
- `run(candidate)`: lookup ProbeSpec; method gate handled by inject (MethodDenied ⇒ PolicyBlocked for
  mutating ops); spend probe; `differential_probe`; on Violation ⇒ `Finding{kind:"non-negative-violation",
  cwe:1284, severity:Medium, confidence:Tentative}`. For POST/PUT (declared + --allow-destructive):
  spend witness_budget; `observe(readback_url)`; if breach echoed in readback ⇒ Degraded (effect, Firm
  deferred); else Tentative. Witness-budget exhausted ⇒ cap at Tentative (no readback), Obs.unassessed_witness.
- `family_coverage()`: honest_status; money-moving+SpecDerived ⇒ PolicyBlocked; otherwise as numeric.
- `fn is_money_moving(path) -> bool` — `/checkout`,`/payment`,`/transfer`,`/refund` substring (lowercased).

**Lines:** ~210. CWE-1284. Exact-decimal (`dec`) breach verification. Money-moving PolicyBlocked.

## Sub-plan (e) — pruning, registration, nm markers, tests

- `reserved.rs`: drop `numeric-bounds`+`non-negative` from `RESERVED_FAMILY_CWES` (now real); keep
  `enum-role`(20)+`cross-field`(20). Update `FAMILY_PHASE_NOTES` (drop the two). Update doc + tests.
- `mod.rs`: `pub mod dec; pub mod probe; pub mod numeric_bounds; pub mod non_negative;` + re-exports
  `NumericBoundsDetector`, `NonNegativeDetector`.
- `main.rs` (under `#[cfg(feature="bizlogic")]`): register `NumericBoundsDetector::new()` +
  `NonNegativeDetector::new()` BEFORE the reserved loop (so the two real oracles + the two still-
  reserved enum-role/cross-field = 4 families).
- `tests/bizlogic_cfg_coverage.rs`: extend `BIZLOGIC_MARKERS` with `["NumericBoundsDetector",
  "NonNegativeDetector", "ReservedBizlogicDetector", "FamilyPartition"]` — proves the new symbols are
  bizlogic-only (absent in default rlib, present in `--features bizlogic`).
- Tests (net-free, in-process `FixtureServer`):
  - `tests/bizlogic_dec.rs` — dec property suite mirror (integration-level if needed; unit tests in dec.rs suffice).
  - `tests/bizlogic_numeric_bounds.rs` — GET `/items?count=N` fixture: enforcing endpoint (rejects
    breach ⇒ silence, NotObserved), violating endpoint (accepts breach + sentinel-asymmetry ⇒ Tentative
    finding, Supported), coerced endpoint (accepts both but identical ⇒ silence), budget-exhaustion
    (many invariants ⇒ Unassessed cap), probe-count assertion (firing negative control).
  - `tests/bizlogic_non_negative.rs` — GET `/cart?amount=N` violating fixture (negative accepted ⇒
    Tentative), enforcing fixture (silence), money-moving POST `/payment` + SpecDerived ⇒ PolicyBlocked
    (no probe), money-moving POST `/payment` + Declared + --allow-destructive ⇒ probe fires (Degraded
    on readback), GET `/payment?amount=-1` (read-safe, fires regardless of money-moving), witness-budget
    exhaustion (Unassessed cap), probe-count assertion.

**Total delta:** ~540 lines source + ~600 lines test.

## Build sequence (dependency-ordered)

1. (a) `dec.rs` + property suite — compiles standalone, no deps beyond std.
2. (b) `probe.rs` — depends on (a) for nothing (probe uses strings; dec used by oracles). Uses differential.rs.
3. (c) `numeric_bounds.rs` — depends on (a)+(b).
4. (d) `non_negative.rs` — depends on (a)+(b).
5. (e) prune reserved + register + markers + tests — depends on (c)+(d).

## Verification (smoke, per acceptance)

- `cargo test --features bizlogic` — dec suite + numeric-bounds + non-negative integration green.
- `cargo test` (default) — 362 unchanged (all P67 code bizlogic-gated).
- nm cfg-coverage 2/2 (extended markers).
- cargo-tree sha256 `a7753795…` unchanged.
- clippy == HEAD.
- sec_regression tripwire fires (no new reqwest/.send in bizlogic/**).
