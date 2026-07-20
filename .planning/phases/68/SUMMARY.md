# Phase 68 — SUMMARY (Enum/role-gated + cross-field oracles)

**Requirements:** BIZLOGIC-06, BIZLOGIC-07. **Verdict:** PASS — both oracles delivered with
REAL differential code + firing negative controls (probe counts + 4-way matrix asserted);
every gate green.

## What shipped

### A. `enum_role.rs` — `EnumRoleDetector` (BIZLOGIC-06, CWE-20)

ONE detector handles BOTH `EnumOrRole` subclasses, discriminated by the constraint key:

- **Enum-allowlist** (`constraint.allowed`): a value OUTSIDE the allowlist was ACCEPTED.
  Standard value differential through `differential_probe` (the P67 probe engine UNCHANGED —
  4-way acceptance matrix + sentinel-asymmetry guard). Baseline = an in-enum value (the first
  `allowed` member); breach A/B = two DISTINCT out-of-enum sentinels (`zzz-evocrawl-enum-
  A-{id}` / `zzz-evocrawl-enum-B-{id+1}` — SEC-13-hygienic, deterministic, verified ∉ allowed).
  Violation ⇒ **Tentative** (acceptance-only; Firm deferred — [FLAG:read-only-firm-bar]).

- **Role-gated** (`constraint.roles`): a field accepted for an UNAUTHORIZED role — the v5
  identity differential. The detector holds `others: Vec<Arc<Identity>>` (threaded from
  `--idor-*` in `main.rs` via an Arc clone before the IDOR detector consumes `idor_second`).
  **[FLAG:role-degraded] CONFIRMED:** single-identity (empty `others`) ⇒ **Degraded** (ZERO
  probes — the cross-role differential needs a second identity; mirrors v5 single-row honesty).
  Multi-identity (≥1 `other`): owner baseline accepted+stable + the lower-priv identity's
  field-setting accepted (via `inject_as` — the EXISTING v5 door) + sentinel-asymmetry (same
  identity, DISTINCT value) ⇒ **Tentative** violation. NO new send token.

  The `run()` arm dispatches on a side-channel `role_gated_keys: Mutex<HashSet<String>>` —
  no `ProbeSpec` widening, no changes to the numeric oracles.

### B. `cross_field.rs` — `CrossFieldDetector` (BIZLOGIC-07, CWE-20)

**[FORK:cross-field-solver] RESOLVED: SHIP-FULL** (solver-free declaration-driven typed-AST
eval). FP risk assessed as LOW (declaration = opt-in consent; exact i128/`dec`-verified
violations; 4-way matrix + sentinel-asymmetry kills coerced/clamped FPs). NOT Degraded.

- **The relation parser** (`parse_relation`): hand-rolled recursive-descent (zero new dep —
  no `nom`/`pest`). Parses two shapes:
  - **Equality** `<expr> == <field>`: `expr` is a sum-of-products of field refs + integer
    literals (`a * b`, `a + b`, `2 * a + b`). Evaluated with **i128** (exact).
  - **Comparison** `<fieldA> <op> <fieldB>`: `<op>` ∈ `{>=, <=, >, <, ==, !=}`. Numeric
    (i128) OR structural-date (ISO `YYYY-MM-DD`).
  - **Unparseable** (`/`, `%`, parens, functions, non-bare-field sides) ⇒ `None` ⇒ the
    candidate is dropped (family `Unavailable` — never a guess).

- **The boundary corpus** (`build_crossfield_spec`): consumes the P66 carrier
  (`RestOperation.request_body_schema`) to type fields (integer/number/string-date) + walk
  the body skeleton. Constructs a base body with ALL relation fields at valid values; varies
  ONLY the output field (the dependent variable) — reuses `differential_probe` UNCHANGED
  (single-field value substitution into `Locus::JsonBody`). Baseline = valid output
  (i128-evaluated); breach A/B = two DISTINCT invalid outputs (i128-verified ≠ valid).
  Body-absent ⇒ `None` ⇒ `Unavailable` (BIZLOGIC-07 SC3).

- **Violation ⇒ Tentative** (acceptance-only; Firm deferred).

### C. reserved.rs pruning + registration + nm markers

- `RESERVED_FAMILY_CWES` → `&[]`; `reserved_detectors()` → `Vec::new()` (all four families
  are now real oracles). `FAMILY_*` consts stay (the real oracles reference them). The
  `zero_reserved_detectors_after_p68` test replaces `two_reserved_detectors_after_p67`.
- `main.rs`: registers `EnumRoleDetector::new(bizlogic_others)` +
  `CrossFieldDetector::new()` BEFORE the (now-empty) reserved loop.
- `tests/bizlogic_cfg_coverage.rs`: `BIZLOGIC_MARKERS` extended to 6 markers (+
  `EnumRoleDetector` + `CrossFieldDetector`).

## Verification (every gate exercised — see VERIFICATION.md)

| # | Gate | Result |
|---|------|--------|
| 1 | `cargo test` (default) green @ 362 baseline | **PASS** — 362 (UNCHANGED; all P68 code is bizlogic-gated) |
| 2 | `cargo test --features bizlogic` green | **PASS** — 586 (558 P67 + 28 delta: 13 enum_role + 13 cross_field + 2 reserved-test delta) |
| 3 | nm cfg-coverage 2/2 (default clean; `--features bizlogic` non-vacuous) | **PASS** — 6 markers, default rlib clean, bizlogic rlib present |
| 4 | `cargo tree -e no-dev` before==after sha256 | **PASS** — `a7753795…` byte-identical to P67 HEAD |
| 5 | clippy == HEAD baseline (zero new) | **PASS** — lib 2 (== HEAD; both pre-existing: inject/budget.rs:56, sarif.rs:171); zero from P68 files |
| 6 | sec_regression path-aware tripwire | **PASS** — passes WITHOUT test-bypass (no direct reqwest in `bizlogic/**` outside the `_bizlogic_bypass_direct_send` control); FIRES under test-bypass (the control is detected) |

## Notes / residuals

- **No new crate, no new Harness door, no new reqwest/.send token** — all re-verified.
  Enum probes ride `harness.inject` (the probe engine); role-gated multi-identity probes ride
  `harness.inject_as` (the EXISTING v5 door); cross-field probes ride `harness.inject` via
  `Locus::JsonBody`. The sec_regression scan confirms.
- **Firm findings deferred to v11.x** — every enum/role-gated/cross-field finding is
  Tentative (acceptance-only). The witness_budget partition is available for the readback
  path but the acceptance-only ladder is the v11 default.
- **Role-gated single-identity Degraded** is the honest default — the coverage row explicitly
  says "role-gated differential needs a second identity (--idor-*); single-identity ⇒
  Degraded". Multi-identity requires `--idor-auth-bearer` (or equivalent), which `main.rs`
  clones into the EnumRoleDetector constructor.
- **Cross-field body-locus string encoding**: the output field value is stringified into the
  JSON body (same as numeric body probes — consistent encoding; strict servers reject both ⇒
  honest silence, documented in P67).
- **Cross-field parser scope**: sum-of-products equality + 2-field comparison only. Division,
  modulo, parens, functions ⇒ Unavailable (the [FORK] safety valve). Covers the canonical
  RESTest/EvoCrawl cases.
- `target/cfg-cov-*` dirs cleaned post-gate.
