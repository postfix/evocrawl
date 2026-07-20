---
phase: 67
phase_type: implementation
milestone: v11.0
title: "Numeric oracles — bounds + non-negative (FP-first, proves the engine)"
requirements: [BIZLOGIC-04, BIZLOGIC-05]
hard_bar: true
security_relevant: true
design_fork: false
forks_pre_resolved: true
---

# Phase 67 — DISCUSS (Numeric oracles: bounds + non-negative)

**Goal (ROADMAP P67):** the lowest-FP family first — proves the probe engine, the
exact-decimal comparator, the 4-way acceptance differential, and the sentinel-asymmetry
guard end-to-end on the simplest oracle. Replaces the two reserved `numeric-bounds` and
`non-negative` detectors (P65 honest `Unavailable`) with REAL differential oracles.

**Requirements:** BIZLOGIC-04 (numeric-bounds differential oracle), BIZLOGIC-05 (non-negative
exact-decimal oracle + money-moving PolicyBlocked).

## What P65/P66 handed us (re-derived from disk)

- **P65 substrate (verified at HEAD):**
  - `bizlogic = ["inject","proto","proto-openapi","proto-soap"]` feature-COMPOSITION (no new crate).
  - `src/detect/bizlogic/{budget,coverage,invariants,reserved,mod}.rs` — each `#[cfg(feature="bizlogic")]`.
  - `budget.rs::FamilyBudgets` with per-family `FamilyPartition { probes, witnesses }` — the
    **[RT:observe-budget-free] option-2 reserved `witnesses` partition** (call-site rate-limiting
    through the EXISTING `Harness::observe`, no new door). `for_family(name)` accessor returns
    `Option<&FamilyPartition>`; `probe_budget()`/`witness_budget()` return `&EnumBudget`.
  - `reserved.rs::reserved_detectors()` returns all FOUR family reserved detectors (honest
    `Unavailable`); `RESERVED_FAMILY_CWES` documents the CWE bindings. P67 removes
    `numeric-bounds` + `non-negative` (real oracles land); keeps `enum-role` + `cross-field` reserved.
  - `capability.rs::honest_status(precondition_absent, destructive_gated_off, observational, fired_hit)`
    → the ONE shared 7-status decision (bizlogic does NOT pull authvuln).
  - `_bizlogic_bypass_direct_send` grandchild control + path-aware `sec_regression.rs` tripwire.
- **P66 sourcing (verified at HEAD):**
  - `surface.rs::DeclaredInvariant { method, path, field, kind: InvariantKind, source:
    InvariantSource, constraint: serde_json::Value }` — the carrier P67's oracles CONSUME.
    `InvariantSource ∈ {Declared, SpecDerived}` (NO inferred variant — the BIZLOGIC-08 type guard).
    `InvariantKind ∈ {NumericBounds, NonNegative, EnumOrRole, CrossField}`.
    - `NumericBounds` constraint payload: `{"min","max","exclusiveMin","exclusiveMax","multipleOf"}`
      — any subset; values are JSON **strings** (RT:dec-precision-bridge: declared exact to
      authoring text; spec-derived exact to f64 precision via `Number::to_string()`).
    - `NonNegative` constraint payload: `{}` (the kind itself is the constraint).
  - `parse_declarations` (BIZLOGIC-01) + OpenAPI/SOAP facet threading (BIZLOGIC-02/03) populate
    `AttackSurface.declared_invariants`. P67 READS this vector; P67 does NO new sourcing.
  - `RestOperation { method, path, server, params: Vec<RestParam>, mutating, has_request_body,
    request_body_media_types, request_body_schema: Option<BodyFieldSchema>, … }`.
    `RestParam { name, location: "query"|"path"|"header"|"cookie", required }`.
    `BodyFieldSchema { field_type, min, max, exclusive_min, exclusive_max, … }` (P66 carrier for P68).

## The seams P67 rides (verified at HEAD)

- **Probe doors (send-monopoly, NO new door):** probes are value substitutions through the EXISTING
  `Harness::inject` (a `Candidate` + `payload: &str` → gate chain → sole `send()`). The `inject` door
  materializes the payload per `Locus`:
  - `Locus::QueryParam(name)` → substitutes the query param value in the URL (`build_request:1068`).
    **Type-correct for numeric probes** (query params are always textual; the server parses them).
  - `Locus::JsonBody { base, path }` → `inject_json_at_path` sets the leaf to `Value::String(payload)`
    (`harness.rs:1233`). For a numeric body field this sends `{"field":"100"}` (string-typed), NOT
    `{"field":100}` (number). This is CONSISTENT across baseline + breach ⇒ the differential still
    holds; a strictly-typed server rejects BOTH (⇒ silence, honest); a coercing server accepts BOTH
    (⇒ differential fires). The query-param locus is the type-correct primary path; body-field is the
    secondary (consistent-encoding) path.
  - `Harness::observe(url)` → GET-only readback (spends the SHARED detect budget at `harness.rs:1028`;
    bizlogic rate-limits through the reserved `witnesses` partition BEFORE calling observe).
- **Differential helpers (`src/detect/inject/differential.rs`):** `is_stable(a, b, θ)` (two identical
  baselines self-similar ≥ θ) + `normalized(s)` (re-exports `detect::idor::normalize` — the UUID/epoch/
  csrf noise-stripper). P67 composes these for the stability-baseline + sentinel-asymmetry.
- **Witness ladder precedent (`src/detect/authvuln/mass_assignment.rs`):** acceptance → Degraded
  (reflection); persistence-readback → Firm (destructive-gated). P67 generalizes the acceptance→
  Tentative/Degraded form; Firm is deferred ([FLAG:read-only-firm-bar]).

## Gate resolutions (recorded as typed gate_results)

### [FLAG:read-only-firm-bar] — RESOLVED
**The GET-probe witness ladder.** The v9 mass-assignment acceptance→readback ladder is
mutating-op-shaped; read-only GET probes need a per-class Firm bar.

**Resolution (authoritative):**
- **GET query-param probes** (the read-safe default): a breach accepted (2xx) + sentinel-asymmetry
  (two distinct breaches produce distinct normalized responses — the field is effective, not coerced)
  ⇒ **Tentative** (acceptance-only). A returned-but-different-from-input field ⇒ acceptance-only
  **Tentative**. **Firm is deferred** (needs the destructive-gated persistence readback, v11.x).
- **POST/PUT body-field probes** (declared + `--allow-destructive` only): acceptance + an `observe`
  readback showing the breach persisted ⇒ **Degraded** this phase (effect witness present but Firm
  promotion explicitly deferred). Acceptance without readback ⇒ **Tentative**.
- **No Firm findings ship this phase.** Every numeric-bounds/non-negative finding is Tentative or
  Degraded. The witness_budget partition is spent on the POST readback path (rate-limited); the
  GET path spends only the probe partition (response-differential is the witness, no observe).

`gate_result{flag: "read-only-firm-bar", resolution: "Tentative(cap=acceptance-only, GET) / Degraded(effect-readback, POST); Firm=deferred(v11.x, destructive-gated-readback)"}`

### [FLAG:money-blocked-by-default] — RESOLVED
**Money-moving endpoints stay PolicyBlocked.**

**Resolution (authoritative):**
- **Money-moving paths** (`/checkout`, `/payment`, `/transfer`, `/refund` — case-insensitive
  substring match on the path segment) targeting a `NonNegative` invariant:
  - `source == SpecDerived` ⇒ **PolicyBlocked** (no user consent; a declaration IS the opt-in
    consent — REQUIREMENTS constraint 3). No probe fires even with `--allow-destructive`.
  - `source == Declared` ⇒ consent given ⇒ probe allowed (STILL subject to the method gate: a POST
    needs `--allow-destructive`; a GET fires read-safely).
- **Mutating-op targets** (POST/PUT/PATCH/DELETE): the method gate (gate 2) ⇒ **PolicyBlocked**
  without `--allow-destructive` (the v9 mass-assignment precedent, `mass_assignment.rs:177`). This is
  the harness's existing behavior; the detector catches `HarnessError::MethodDenied` ⇒ PolicyBlocked.
- **Read-safe default:** GET query-param probes (the primary path) fire WITHOUT `--allow-destructive`
  (GET is non-destructive) and WITHOUT the money-moving block (GET endpoints are read-only by
  definition — a `GET /payment?amount=-1` is a read, not a money-movement).

`gate_result{flag: "money-blocked-by-default", resolution: "PolicyBlocked(money-moving ∧ ¬Declared) ∨ PolicyBlocked(mutating ∧ ¬--allow-destructive); GET read-safe probes fire unconditionally"}`

## The 4-way acceptance matrix + sentinel-asymmetry (authoritative reading)

Re-derived from `research/ARCHITECTURE.md:152` + `research/PITFALLS.md:25` + `PROJECT.md:51`
(the inline ROADMAP wording "accepted-both/rejected-both/error-both ⇒ silence" is shorthand for the
FP-guard; the precise rule is below):

**Fire iff ALL hold:**
1. **Baseline behaves:** the in-bounds baseline is accepted (2xx) AND the endpoint is stable
   (`is_stable` on two identical baselines ≥ θ — the v7 C2 noise guard).
2. **Breach accepted:** an out-of-bounds breach value is accepted (2xx).
3. **Sentinel-asymmetry:** a SECOND distinct out-of-bounds breach value is ALSO accepted AND its
   normalized response DIFFERS from the first's (the field is effective — the server processed the two
   distinct values distinctly; if both echo identically ⇒ coerced/clamped/ignored ⇒ suppress).

**Silence (the 4-way matrix cells — the FP guard that kills bare-2xx-both detectors):**
- **rejected-both:** baseline rejected (4xx) OR breach rejected (4xx) ⇒ server validates / baseline
  can't even succeed ⇒ inconclusive ⇒ silence.
- **error-both:** baseline 5xx OR breach 5xx ⇒ server erroring ⇒ inconclusive ⇒ silence.
- **accepted-both-without-sentinel-asymmetry:** both breaches accepted BUT the two distinct breach
  responses are byte-identical after normalization ⇒ the server coerces (clamps to one value) or
  ignores the field entirely ⇒ NOT a real violation ⇒ silence. (This is the "accepted-both ⇒ silence"
  case — bare 2xx-on-both is exactly the classic business-logic FP the guard exists to kill.)

The exact-integer comparator (BIZLOGIC-04) computes the boundary corpus as i64/u64 (min-1, min, max,
max+1, max+1000) — textual, no f64. The exact-decimal `dec` module (BIZLOGIC-05) compares
money/quantity breach values (sign/digits/scale) — never f64.

## Boundary corpus (deterministic, seeded)

**NumericBounds** (exact-integer, i64/u64): given `{min, max, exclusiveMin, exclusiveMax}` (any subset):
- in-bounds baseline: the midpoint of [min,max] if both present, else `min` (inclusive) or `max-1`,
  else `0`/`1` (a plausible in-bounds default). Computed exactly as i64.
- breach-A: `max+1` (just over the inclusive max) — the canonical out-of-bounds sentinel.
- breach-B: `max+1000` (a DISTINCT out-of-bounds sentinel, for the asymmetry guard). If only a `min`
  is present, breach-A=`min-1`, breach-B=`min-1000`. All computed as i64/u64 (never f64).
- u64-only upper bounds (no min): breaches are `max+1`/`max+1000` as u64.

**NonNegative** (exact-decimal `dec`): the constraint is sign ≥ 0:
- in-bounds baseline: `0` (the zero-decimal-currency-honest boundary — zero IS non-negative) or `1`.
- breach-A: `-1` (a whole-unit negative). Verified negative via `dec` (sign < 0).
- breach-B: `-0.01` (a DISTINCT fractional negative — exercises the scale/digits path; zero-decimal
  currencies where `-0.01` is nonsensical still fire on `-1`/`-100`). Both verified negative via `dec`.

## Honesty: coverage rows + witness ladder

| Scenario | Status | Note |
|---|---|---|
| No sourced numeric-bounds/non-negative invariant | `Unavailable` | precondition absent (honest) |
| Money-moving path + SpecDerived non-negative | `PolicyBlocked` | no user consent |
| Mutating-op target + ¬`--allow-destructive` | `PolicyBlocked` | method gate (gate 2) |
| GET breach accepted + sentinel-asymmetry | `Supported` (Tentative finding) | acceptance-only; Firm deferred |
| POST breach accepted + observe-readback persisted | `Degraded` | effect witness; Firm deferred (v11.x) |
| Probe budget exhausted (many candidates) | `Unassessed` for remaining | partition cap, never silently dropped |
| Witness budget exhausted (many readbacks) | `Degraded`→`Unassessed` cap | partition cap, never silently dropped |
| Enforcing endpoint (breach rejected) | `NotObserved` | server validates correctly; no finding |

## Sub-plans (M→E, risk-peak split)

- **(a) `dec` exact-decimal module + property suite** — sign/digits/scale parse+compare+add,
  ~150-250 lines, NEVER f64. Property suite: `0.1+0.2==0.3` (exact), int64-boundary strings, scale
  mismatches, hostile input never panics, sign/zero handling.
- **(b) Probe engine + boundary corpus + 4-way matrix + sentinel-asymmetry guard** — shared core
  (`probe.rs`): stability-baselined acceptance differential composing `inject/differential.rs`, the
  4-way matrix classification, the sentinel-asymmetry response-differential, `accepted()`.
- **(c) Numeric-bounds oracle** (`numeric_bounds.rs`) — `NumericBoundsDetector`: candidates from
  `declared_invariants` (NumericBounds) × matching RestOperations; query-param primary locus;
  exact-integer boundary corpus; Tentative finding on fire.
- **(d) Non-negative oracle** (`non_negative.rs`) — `NonNegativeDetector`: candidates from
  `declared_invariants` (NonNegative); `dec`-compared negative breach corpus; money-moving
  PolicyBlocked gate (SpecDerived) + method gate (mutating); Tentative/Degraded.
- **(e) Witness-budget rate-limiting + reserved-detector pruning + registration** — the detectors
  spend their `probes` partition per inject + the `witnesses` partition per observe readback (POST
  path); `reserved.rs` drops numeric-bounds + non-negative; `main.rs` registers the real oracles;
  the `nm` cfg-coverage markers extend to the new bizlogic-only symbols (`NumericBoundsDetector`,
  `NonNegativeDetector`, `Dec`).

## Requirements traceability

| REQ | Sub-plan | Success criterion |
|---|---|---|
| BIZLOGIC-04 | (a)+(b)+(c)+(e) | numeric-bounds differential oracle: in-bounds baseline accepted + out-of-bounds breach accepted + sentinel-asymmetry ⇒ Tentative; 4-way matrix (rejected/error/coerced ⇒ silence); exact-integer (i64/u64) boundary corpus; net-free fixture fires on a real violation + firing negative control (asserts probe counts + matrix). |
| BIZLOGIC-05 | (a)+(b)+(d)+(e) | non-negative oracle: negative value accepted on a non-negative field, compared via `dec` (never f64); zero-decimal currencies honest; money-moving endpoints PolicyBlocked (SpecDerived) + mutating-op PolicyBlocked (¬--allow-destructive); Tentative/Degraded, no Firm. |

## Gates at close (every one exercised)

1. `cargo test` (default) green — ≥362 (default unchanged; all P67 code is bizlogic-gated).
2. `cargo test --features bizlogic` green — ≥532 + delta (dec property suite + numeric-bounds + non-negative integration tests).
3. `nm` cfg-coverage 2/2 (default clean; `--features bizlogic` non-vacuous — markers extended).
4. `cargo tree -e no-dev` before==after sha256 (`a7753795…` — P67 adds no crate).
5. clippy == HEAD baseline (zero new).
6. sec_regression path-aware tripwire fires under `test-bypass` (no new reqwest/.send token in `bizlogic/**`).

## Notes / risk

- **High** — the milestone's probe-engine + exact-decimal + witness-ladder risk peak. Mitigated by:
  FP-first ordering (numeric is the simplest oracle), the 4-way + sentinel-asymmetry FP guard
  (composes the shipped v7 stability discipline), and exact-integer/decimal comparison (no f64).
- **String-encoding caveat** (body-field probes): `inject_json` stringifies the payload; for numeric
  body fields this is consistent across baseline+breach (differential holds; strict servers reject both
  ⇒ honest silence). The query-param locus is type-correct and is the primary demonstrator.
- **No new crate, no new Harness door, no new reqwest/.send token, bizlogic must not pull authvuln** —
  all re-verified at close.
