+++
phase = 68
phase_type = "implementation"
hard_bar = true
in_band = true
gate_results = [
  { id = "cross-field-solver", verdict = "SHIP-FULL", note = "solver-free declaration-driven typed-AST eval; FP risk LOW (declaration + exact-eval + sentinel-asymmetry); demote-to-Degraded escape hatch documented for v11.x" },
  { id = "role-degraded", verdict = "CONFIRMED", note = "single-identity baseline ships Degraded; multi-identity (--idor-*) threads idor_second into EnumRoleDetector::new(others) for full differential via inject_as" },
]
+++

# Phase 68 — PLAN (in-band; grounded)

**Goal:** Replace `enum-role` + `cross-field` reserved detectors with REAL oracles.

**Sub-plans:** (a) enum oracle; (b) role-gated oracle (v5 differential); (c) cross-field
solver-free typed-AST eval; (d) coverage rows + firing negative controls.

## Files touched

| file | action | gate |
|------|--------|------|
| `src/detect/bizlogic/enum_role.rs` | NEW | `#[cfg(feature="bizlogic")]` (parent module) |
| `src/detect/bizlogic/cross_field.rs` | NEW | `#[cfg(feature="bizlogic")]` (parent module) |
| `src/detect/bizlogic/reserved.rs` | EDIT — drop enum-role + cross-field from reserved set; empty `reserved_detectors()` | bizlogic |
| `src/detect/bizlogic/mod.rs` | EDIT — add `pub mod enum_role` + `pub mod cross_field`; re-export detectors | bizlogic |
| `src/main.rs` | EDIT — register `EnumRoleDetector::new(others)` + `CrossFieldDetector::new()` BEFORE the (now-empty) reserved loop | `#[cfg(feature="bizlogic")]` |
| `tests/bizlogic_cfg_coverage.rs` | EDIT — add `EnumRoleDetector` + `CrossFieldDetector` to `BIZLOGIC_MARKERS` | default test |
| `tests/bizlogic_enum_role.rs` | NEW — firing controls for enum + role-gated | `#![cfg(feature="bizlogic")]` |
| `tests/bizlogic_cross_field.rs` | NEW — firing controls for cross-field + the relation parser unit tests | `#![cfg(feature="bizlogic")]` |

## Sub-plan (a) — enum oracle (`enum_role.rs`, the enum subclass)

**Mirror `numeric_bounds.rs`'s structure verbatim** (same `Obs`, same `specs` side-channel,
same `spend_probe`, same `family_coverage` shape). Differences:

1. `candidates()`: iterate `EnumOrRole` invariants; discriminate by constraint key:
   - `constraint.allowed` present (array) ⇒ **enum** subclass → build enum spec.
   - `constraint.roles` present (array) ⇒ **role-gated** subclass → build role spec.
2. `build_enum_spec(inv, ops)`:
   - Read `allowed` array from `constraint` (stringified values).
   - `in_bounds` = `allowed[0]` (an in-enum value; if `allowed` empty ⇒ drop).
   - `breach_a` = `"zzz-evocrawl-enum-A-{id:x}"`, `breach_b` = `"zzz-evocrawl-enum-B-{id:x}"`
     (`id` = `PROBE_COUNTER.fetch_add`). Both MUST be verified `∉ allowed` (exact compare;
     if either happens to be in `allowed` — impossible with the `zzz-` prefix but checked —
     ⇒ drop).
   - locus = `field_locus(inv, ops)` (same query/body resolution as numeric).
   - `base_body` = `{"<field>":"<in_bounds>"}` for Body; `""` for Query.
3. `run()`: identical to numeric_bounds — `differential_probe` → Tentative on Violation.
   `kind = "enum-or-role-violation"`, `cwe = 20`.

## Sub-plan (b) — role-gated oracle (`enum_role.rs`, the role-gated subclass)

The detector holds `others: Vec<Arc<Identity>>` (constructor: `new(others)`; `default()` =
empty — single-identity).

1. `build_role_spec(inv, ops)`:
   - Read `roles` array; `in_bounds` = `roles[0]` (an authorized role value).
   - The SAME `in_bounds` is the "breach" payload for role-gated (the value is authorized
     for the OWNER; the violation is WHO sets it). The breach sentinels for the value
     differential are two DISTINCT out-of-`roles` values (`"zzz-evocrawl-role-A-{id}"` /
     `"zzz-evocrawl-role-B-{id}"`) — this gives the 4-way matrix a value-safety baseline.
   - locus = query or body (same resolution).
2. `candidates()`: for role-gated invariants, record the spec + set `has_role_gated = true`.
3. `run()` role-gated arm (dispatched when the spec's `is_role_gated` flag is set):
   - **If `others.is_empty()`** (single-identity): do NOT probe the differential (no second
     identity). Spend ZERO probes. Record `degraded_role = true`. Emit no finding. The
     coverage row ⇒ Degraded. **Honest.**
   - **If `others.len() >= 1`** (multi-identity): run a role differential:
     - Owner baseline: `harness.inject(candidate, in_bounds)` → must be accepted (2xx).
       (The owner IS authorized — if even the owner is rejected, the endpoint needs
       auth/other fields ⇒ silence.)
     - Stability: a second identical owner inject → `is_stable`.
     - Breach A: `harness.inject_as(&others[0], candidate, in_bounds)` → if accepted (2xx),
       the unauthorized identity set the role-gated field.
     - Breach B: if `others.len() >= 2`, `harness.inject_as(&others[1], candidate,
       in_bounds)`; sentinel-asymmetry over A vs B. If only ONE other, breach B is the
       same identity with an out-of-roles value `"zzz-evocrawl-role-B-{id}"` via
       `inject_as` — a DISTINCT payload ⇒ distinct response if effective.
     - **Fire iff** baseline accepted+stable ∧ breach-A accepted ∧ breach-B accepted ∧
       sentinel-asymmetry. With ONE other ⇒ Degraded (acceptance-only, Tentative/Low).
       With TWO others + asymmetry ⇒ Supported (Tentative/Medium).
   - `kind = "enum-or-role-violation"`, `cwe = 20`.

   **Budget:** role-gated probes spend the `enum-role` probe partition (same `spend_probe`).
   **Door:** `inject` + `inject_as` — EXISTING, no new token.

## Sub-plan (c) — cross-field solver-free typed-AST eval (`cross_field.rs`)

### The relation parser (`parse_relation(s) -> Option<CrossFieldRelation>`)

```text
CrossFieldRelation ::
  Eq { lhs: Expr, out_field: String }         // <expr> == <field> | <field> == <expr>
  Cmp { op: CmpOp, lhs_field: String, rhs_field: String }  // <fieldA> <op> <fieldB>
Expr :: Term { factors: Vec<Term> }            // a * b [+ c * d …]  (sum of products)
Term :: { factors: Vec<Factor> }               // a * b * c
Factor :: Field(String) | Lit(i128)
CmpOp :: Ge | Le | Gt | Lt | Eq | Ne          // >= <= > < == !=
```

Hand-rolled recursive-descent (no `nom`/`pest` — banned-class-clean, zero new dep):
1. Split on `==` (top-level, not inside parens — but we support no parens). Two sides ⇒
   `Eq`; else try the comparison operators (`>=`,`<=`,`>`,`<`,`!=`) splitting into `Cmp`.
2. For `Eq`: one side must be a bare field name (the output); the other is an `Expr` (sum
   of products of fields + integer literals). If BOTH sides are bare fields, treat as
   `Cmp { Eq }`. If NEITHER is a bare field, ⇒ unparseable.
3. `Expr` parse: split on `+`/`-` into terms; each term split on `*` into factors; each
   factor is an integer literal or a field name. Reject `/`,`%`,parens,functions ⇒ None.

**`None` ⇒ unparseable ⇒ the candidate is dropped (family Unavailable if none resolve).**

### The boundary corpus (`build_crossfield_spec(inv, ops)`)

1. Parse `inv.constraint.relation` ⇒ `CrossFieldRelation`. `None` ⇒ drop candidate.
2. Find the REST op matching `(method, path)`. Get `request_body_schema` (may be None).
3. Identify the output field + input fields from the parsed relation.
4. Assign integer values to input fields (default 2, 10, …; or from the schema's
   `multiple_of`/`min` if present). For `Cmp` with date-typed fields (schema type
   `"string"` + field name matches `/date/i` or the relation is obviously a date compare),
   use ISO dates.
5. Compute the valid output (`out = eval(expr)` for Eq; the valid ordering for Cmp).
6. Construct `base_body` = JSON with all relation fields at valid values. `path = [out_field]`.
7. `in_bounds` = valid output (text). `breach_a` / `breach_b` = two DISTINCT invalid outputs
   (Eq: `valid + 979`, `valid + 878` — i128-verified `≠ eval(expr)`; Cmp: two values that
   violate the ordering).
8. **Verify** via i128/`dec` that breaches violate the relation (debug_assert — the
   construction guarantees it; the assert is the [FORK] safety net).
9. Return `ProbeSpec` with `locus_kind = Body`, the base body, path-encoded output field.

**`differential_probe` then runs UNCHANGED** — single-field substitution of the output
field. Baseline = valid relation; breach = violated relation. CWE-20. Tentative.

### `CrossFieldDetector` structure

Same shape as numeric_bounds: `specs: Mutex<HashMap>`, `budgets: FamilyBudgets`,
`obs: Mutex<Obs>`. `family_coverage()`:
- No CrossField invariant sourced ⇒ Unavailable.
- All relations unparseable / body-absent ⇒ Unavailable ("no parseable relation / no body
  skeleton — family Unavailable").
- Probed, no violation ⇒ NotObserved.
- Violation fired ⇒ Supported.

## Sub-plan (d) — coverage rows + firing negative controls

### reserved.rs edits

- `RESERVED_FAMILY_CWES` → `&[]` (empty — all four families now real).
- `reserved_detectors()` → `Vec::new()` (returns nothing).
- `FAMILY_PHASE_NOTES` → `&[]`.
- Keep `FAMILY_*` consts (real oracles reference them).
- Update the `two_reserved_detectors_after_p67` test → `zero_reserved_detectors_after_p68`.

### cfg-coverage

`BIZLOGIC_MARKERS` += `["EnumRoleDetector", "CrossFieldDetector"]` (6 markers total).

### Firing negative controls (per-family, net-free)

**`tests/bizlogic_enum_role.rs`** (mirror `bizlogic_numeric_bounds.rs`):
1. `enum_violating_endpoint_fires_tentative` — GET query param `status` with
   `allowed:["active","inactive"]`; violating endpoint accepts any value + echoes distinctly
   ⇒ Tentative finding, CWE-20. Assert probe count = 4 (2 baseline + 2 breach).
2. `enum_enforcing_endpoint_is_silence_notobserved` — enforcer rejects out-of-enum (400) ⇒
   silence, NotObserved, probes ≥ 3 sent.
3. `enum_coercing_endpoint_is_silence_fp_guard` — coercer clamps to "active" ⇒ identical
   responses ⇒ silence (FP guard).
4. `enum_no_invariant_is_unavailable` — empty surface ⇒ Unavailable.
5. `role_gated_single_identity_is_degraded` — role-gated invariant, no extra identities ⇒
   Degraded coverage, ZERO probes sent (the differential needs a second identity).
6. `role_gated_multi_identity_fires` — role-gated invariant + one extra identity (via
   `EnumRoleDetector::new(vec![other])`) ⇒ owner baseline accepted + lower-priv breach
   accepted ⇒ Degraded/Tentative finding (acceptance-only; sentinel-asymmetry needs two
   others). Assert probes sent (≥ 3).

**`tests/bizlogic_cross_field.rs`**:
1. Unit tests for `parse_relation`: `quantity * unitPrice == totalPrice` ⇒
   `Eq { lhs: [quantity, unitPrice] (product), out_field: totalPrice }`;
   `total == a + b`; `endDate >= startDate` ⇒ `Cmp { Ge }`; `a / b == c` ⇒ None
   (unparseable); `foo()` ⇒ None.
2. `crossfield_violating_endpoint_fires_tentative` — POST body
   `{"quantity":2,"unitPrice":10,"totalPrice":20}`; violating endpoint accepts totalPrice=999
   + echoes distinctly ⇒ Tentative, CWE-20. Assert probes = 4.
3. `crossfield_enforcing_endpoint_is_silence` — enforcer rejects totalPrice≠quantity*unitPrice
   (400) ⇒ silence, NotObserved.
4. `crossfield_unparseable_relation_is_unavailable` — relation `"a / b == c"` (division) ⇒
   family Unavailable (never a guess).
5. `crossfield_no_invariant_is_unavailable` — empty surface ⇒ Unavailable.

## Build sequence (iterate targeted; full gates at close)

1. Write `enum_role.rs` (enum + role-gated) + `cross_field.rs` (parser + oracle).
2. Edit `reserved.rs` (empty the reserved set) + `mod.rs` (re-export) + `main.rs`
   (register + thread `idor_second` clone into `EnumRoleDetector::new`).
3. Edit `bizlogic_cfg_coverage.rs` (markers).
4. Write the two fixture test files.
5. `cargo test --features bizlogic --test bizlogic_enum_role` green.
6. `cargo test --features bizlogic --test bizlogic_cross_field` green.
7. `cargo test --features bizlogic` green (≥ 558 + delta).
8. `cargo test` (default) green (≥ 362 UNCHANGED).
9. Gates: nm 2/2; cargo-tree sha == baseline; clippy == HEAD; sec_regression fires.
10. Write SUMMARY.md + VERIFICATION.md; commit each artifact.

## Risk

- **Cross-field parser scope:** the hand-rolled parser handles sum-of-products + 2-field
  comparisons only. Anything else ⇒ Unavailable (the safety valve). This covers the
  RESTest/EvoCrawl canonical cases (`a*b==c`, `a+b==c`, `endDate>=startDate`).
- **Role-gated multi-identity plumbing:** cloning `idor_second` (Arc) before `main.rs:751`
  consumes it — one line, no behavior change.
- **Body-locus string encoding:** cross-field probes stringify the output value into the
  body (same as numeric body probes — consistent encoding; strict servers reject both ⇒
  honest silence, documented in P67).
