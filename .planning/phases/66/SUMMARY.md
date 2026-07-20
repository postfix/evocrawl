# Phase 66 — SUMMARY (Invariant sourcing: declarations + spec-derived)

**Requirements:** BIZLOGIC-01, BIZLOGIC-02, BIZLOGIC-03, BIZLOGIC-08. **Verdict:** PASS — all four
requirements delivered with real parse code + net-free tests; every gate green.

## What shipped

### A. Carrier expansion (the P65 spine this phase populates)
- **`src/surface.rs`** — `DeclaredInvariant.constraint: serde_json::Value` (additive;
  `#[serde(default, skip_serializing_if="Value::is_null")]` ⇒ byte-stable). Family-specific
  payload: `NumericBounds` ⇒ `{"min","max","exclusiveMin","exclusiveMax","multipleOf"}`,
  `NonNegative` ⇒ `{}`, `EnumOrRole` ⇒ `{"allowed":[…]}` | `{"roles":[…]}`, `CrossField` ⇒
  `{"relation":"…"}`.
- **`src/surface.rs`** — new `BodyFieldSchema` type + additive
  `RestOperation.request_body_schema: Option<BodyFieldSchema>` (per [RT:cross-field-body-shape],
  unblocks P68 cross-field; skipped-when-None ⇒ byte-stable). 6 literal `RestOperation { … }`
  construction sites updated.

### B. BIZLOGIC-01 — `--invariants <path>` JSON declaration parser
- **`src/detect/bizlogic/invariants.rs`** (new, `bizlogic`-gated) — `parse_declarations(json) ->
  Result<Vec<DeclaredInvariant>, ParseError>`. Parses all 5 invariant kinds (numeric-bounds /
  non-negative / enum-allowlist / role-gated / cross-field); invalid declarations rejected with a
  clear `ParseError` (NEVER a silent drop); `source` is FORCED to `Declared` (the JSON IS the
  provenance — user-supplied `source` field ignored; BIZLOGIC-08 spine). Numeric values stringified
  into the constraint payload (RT:dec-precision-bridge — declared invariants preserve authoring
  text exactly). Deterministic (sorted).
- **`src/cli.rs`** — new `--invariants <path>` flag on `Command::Scan` (`bizlogic`-gated).
- **`src/main.rs`** — destructure + parse + `attack_surface.declared_invariants.extend(parsed)`
  (`bizlogic`-gated; fail-fast on invalid declarations).

### C. BIZLOGIC-02 — OpenAPI facet threading + body shape carrier
- **`src/protocol/openapi.rs::import_spec`** — populates `RestOperation.request_body_schema` from
  the body's `application/json` (or first content key) `ObjectSchema`, recursively walking
  `properties`/`items` via the new `extract_body_schema` helper (resolves `$ref` through
  `MediaType::schema(&spec)`). `None` for non-body ops / non-object bodies.
- **`src/protocol/openapi.rs::import_invariants(spec)`** (new sibling) — same `parsed.operations()`
  walk as `import_spec`; threads the oas3 Rust-named facets (`minimum`/`maximum`/
  `exclusive_minimum`/`exclusive_maximum`/`multiple_of`/`enum_values` — per [RT:enum-values-rename])
  into `DeclaredInvariant { source: SpecDerived }`. Per-parameter AND per-body-property facets.
  `minimum==0` ⇒ also NonNegative; `enum_values` non-empty ⇒ EnumOrRole; `pattern` + `required`
  discarded (out of v11 scope).
- **`src/protocol/openapi.rs::enrich_surface`** — wires `import_invariants` into
  `surface.declared_invariants` (silent recover-and-degrade on parse failure).

### D. BIZLOGIC-03 — SOAP XSD structural walk
- **`src/protocol/soap.rs::import_invariants(wsdl)`** (new sibling to `import_wsdl`) — its own
  event loop with nested cursor state (`XsdFrame` stack) + a 4-level operation→message→part→
  element JOIN for WSDL 1.1 AND a 3-level operation→input-element JOIN for WSDL 2.0. No XSD
  `ref=` resolution (single-level `type=` lookup only; `ref=` ⇒ field name recovered, type None —
  recover-and-degrade per [RT:wsdl-xsd-walk]). No `<types>` ⇒ ∅ invariants (BIZLOGIC-08 Unavailable
  path). Bounded by `MAX_WSDL_ELEMENTS` (100_000); XXE-safe (entities/DTDs never resolved).
- **`src/protocol/soap.rs::enrich_surface`** — reuses the already-fetched WSDL bodies (no new
  `observe` call, no new egress) to thread SOAP-derived invariants.

### E. BIZLOGIC-08 — type-level anti-inference guard + Unavailable coverage
- The guard IS the `crate::surface::InvariantSource` enum (NO `Inferred` variant — verified at HEAD
  by `provenance_label` exhaustive match; a future author adding a third variant would face a
  non-exhaustive-match compile error). Firing test in `tests/bizlogic_sourcing_honesty.rs`
  additionally runtime-checks every parsed/imported invariant's `source` ∈ {Declared, SpecDerived}.
- Unavailable coverage: P65 reserved detectors' `family_coverage()` row stays `Unavailable` when no
  source supplies an invariant (re-asserted; P66 does not regress).

## Verification (every gate exercised — see VERIFICATION.md)

| # | Gate | Result |
|---|------|--------|
| 1 | `cargo test` (default) green @ 362 baseline, delta documented | **PASS** — 362 (UNCHANGED; all P66 tests are bizlogic-gated ⇒ default count is identical to P65 HEAD) |
| 2 | `cargo test --features bizlogic` green | **PASS** — 532 (489 P65 baseline + 43 new: 8 openapi + 7 soap + 19 declarations + 6 sourcing_honesty + 3 invariants.rs unit) |
| 3 | nm cfg-coverage 2/2 (default clean; `--features bizlogic` non-vacuous) | **PASS** — bizlogic_cfg_coverage 2/2 |
| 4 | `cargo tree -e no-dev` before==after sha256 | **PASS** — `a7753795…` byte-identical to P65 HEAD |
| 5 | clippy == HEAD baseline (zero new) | **PASS** — default 19 (== HEAD); bizlogic 27 (< HEAD 28 — net negative: removed an unused inline test module) |
| 6 | sec_regression path-aware tripwire fires under test-bypass | **PASS** — `_bizlogic_bypass_direct_send` detected at `bizlogic/mod.rs:40` (P65 control; P66 untouched) |

## Notes / residuals
- **Zero new crates, zero new Harness door, zero new egress** — P66 is pure parse work. Probes
  (P67+) will use the EXISTING `inject`/`inject_json`/`inject_proto` doors.
- **`pattern` facet is NOT probed in v11** (regex oracle is out of scope; documented as future
  work). It IS carried on `BodyFieldSchema` for downstream consumers.
- **`required` is NOT a probe target** (presence is enforced by the scope gate, not the bizlogic
  family); discarded silently per spec.
- **Cross-field is user-declared only** in P66 (no OpenAPI/SOAP signal for inter-field relations);
  the body shape carrier (`request_body_schema`) is threaded now so P68 can walk it.
- `target/cfg-cov-*` dirs cleaned post-gate.
