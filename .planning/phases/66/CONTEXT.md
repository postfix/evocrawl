---
phase: 66
phase_type: implementation
hard_bar: true
security_relevant: true
design_fork: false
requirements: [BIZLOGIC-01, BIZLOGIC-02, BIZLOGIC-03, BIZLOGIC-08]
---

# Phase 66 — CONTEXT (Invariant sourcing: declarations + spec-derived)

**Goal (ROADMAP P66):** Pure parse work — no network, no oracle, no probe. Produces the typed
invariant MODEL + BOTH source paths (user `--invariants` declarations + spec-derived threading from
OpenAPI/SOAP) + the honest `Unavailable` paths. Every probe target downstream (P67/P68) depends on
sourced invariants; P66 is the source.

**Why no design fork:** every load-bearing decision is pre-resolved by the red-team fold
(`.planning/ROADMAP-REDTEAM-v11.md`) which is AUTHORITATIVE over inline wording:

- **[RT:enum-values-rename]** resolves the P66 research gap — exact Rust field names on
  `oas3::spec::ObjectSchema` are `minimum`/`maximum`/`pattern`/`required` verbatim, and
  `exclusive_minimum`/`exclusive_maximum`/`multiple_of`/`enum_values: Vec<serde_json::Value>` renamed
  via `#[serde(rename=…)]`. Verified against vendored
  `~/.cargo/registry/src/index.crates.io-1949cf8c6b5b557f/oas3-0.22.0/src/spec/schema.rs:247-419`.
  No further research.
- **[RT:wsdl-xsd-walk]** scopes BIZLOGIC-03 as a STRUCTURAL ~250-400-line extension with nested
  cursor state + a 4-level JOIN for BOTH WSDL 1.1 (`message/part` indirection) AND WSDL 2.0 (inline
  `interface/operation/input element`); explicitly NO XSD `ref=` resolution (single-level
  recover-and-degrade); no `<types>` ⇒ zero SOAP sourced invariants (BIZLOGIC-08 `Unavailable` path).
- **[RT:cross-field-body-shape]** expands BIZLOGIC-02 to thread the body `ObjectSchema` onto
  `RestOperation` as an additive proto-gated `request_body_schema: Option<…>` (skipped-when-None ⇒
  byte-stable) so P68 cross-field does not need a separate carrier add.
- **[RT:dec-precision-bridge]** documents the precision floor: DECLARED invariants are exact to
  authoring text; SPEC-DERIVED decimal bounds are exact to f64 precision (≤15-17 sig digits, the
  `oas3` `serde_json::Number::to_string()` ryu shortest-round-trip form). We carry all numeric bounds
  as `String` to preserve this floor without taking on `rust_decimal` (deferred) or
  `arbitrary_precision` (BANNED — global Number flip).

**The P65 spine this phase populates** (`.planning/phases/65/SUMMARY.md`):

- `crate::surface::DeclaredInvariant { method, path, field, kind, source }` + `InvariantSource
  { Declared, SpecDerived }` + `InvariantKind { NumericBounds, NonNegative, EnumOrRole, CrossField }`
  — the carrier + provenance spine. **NO trace-inferred variant** — `InvariantSource` IS the
  BIZLOGIC-08 type-level anti-inference guard (a hand-crafted inferred invariant is non-constructible
  because the variant does not exist).
- `crate::report::AttackSurface::declared_invariants: Vec<DeclaredInvariant>` — additive proto-gated
  field; empty in P65, populated by P66 (BIZLOGIC-01/02/03); `skip_serializing_if="Vec::is_empty"`.
- `crate::detect::bizlogic/{budget,coverage,reserved,mod}.rs` — the four-part module with the four
  reserved detectors (honest `Unavailable`). P66 adds `invariants.rs` (parse) without touching
  detector registration; P67/P68 replace the reserved detectors with real oracles that CONSUME
  `declared_invariants`.

## Standing invariants (verified EVERY phase)

1. **Single-static-musl default byte-unchanged.** ALL P66 code is `#[cfg]`-gated:
   - `--invariants` CLI flag + parse code → `#[cfg(feature="bizlogic")]` on the flag (and the parse
     module lives under `bizlogic`).
   - OpenAPI facet threading (BIZLOGIC-02) → the new `import_invariants` fn + `request_body_schema`
     field are `#[cfg(feature="proto")]`-gated (proto-openapi already on under bizlogic).
   - SOAP XSD walk (BIZLOGIC-03) → `#[cfg(feature="proto-soap")]` (on under bizlogic).
   - The new `constraint` field on `DeclaredInvariant` + `BodyFieldSchema`/`BodyField` types are
     `#[cfg(feature="proto")]`-gated with `#[serde(default, skip_serializing_if=…)]` so default output
     is byte-identical.
   - **Local proof:** the P65 `nm` cfg-coverage gate (default rlib has no bizlogic-only symbols) +
     the unchanged-default behavior test + `cargo tree -e no-dev` before==after sha256
     (`a7753795b130fcedf4d01ed4c55d0acccba70f739664c5faa04910406e0c6f34` at HEAD `96ec77c`).
2. **ONE gated send chokepoint — extended, never bypassed.** P66 is PURE PARSE WORK — no network, no
   probes, no new `reqwest`/`.send(`/`.execute(` token anywhere in P66 code. Probes are P67+. The
   shipped `review03` source-scan + the `_bizlogic_bypass_direct_send` control remain fireable
   (untouched by P66).
3. **Black-box only; read-safe by default.** No probes in P66.
4. **Sourcing honesty — Declared | SpecDerived ONLY (BIZLOGIC-08).** The type-level guard is the
   `InvariantSource` enum (NO inferred variant). The firing test asserts (a) every sourced
   invariant's `source` ∈ `{Declared, SpecDerived}` (exhaustive match — a third variant would fail to
   compile), and (b) a constructed-from-facets spec-derived invariant and a parsed user declaration
   both flow into the carrier. When neither source exists for an endpoint ⇒ family `Unavailable`
   (P65 reserved detectors already do this — verified unchanged by P66).
5. **Effect-witness honesty.** P66 emits no findings (parse-only). CWE bindings land in P67/P68.
6. **Money/quantity comparisons are exact-decimal.** All numeric bounds carried as `String`
   (RT:dec-precision-bridge — declared exact, spec-derived f64-floor).
7. **Determinism.** All P66 outputs are deterministic (sorted `BTreeMap`/`Vec`), no RNG.

## Contract — the carrier expansion this phase lands

P65 ships `DeclaredInvariant { method, path, field, kind, source }` as the identity-only carrier.
P66 POPULATES it — that requires the **constraint payload** per family. The expansion is ADDITIVE:

```rust
#[cfg(feature = "proto")]
pub struct DeclaredInvariant {
    pub method: String,
    pub path: String,
    pub field: String,
    pub kind: InvariantKind,
    pub source: InvariantSource,
    /// NEW (P66): the constraint payload — family-specific, JSON value (Eq-owned).
    /// NumericBounds: {"min","max","exclusiveMin","exclusiveMax","multipleOf"} (strings).
    /// NonNegative: {} (the kind itself is the constraint).
    /// EnumOrRole: {"allowed":[...]} | {"roles":[...]}.
    /// CrossField: {"relation":"..."}.
    /// Null when the carrier is identity-only (P65 shape; `#[serde(default,
    /// skip_serializing_if="Value::is_null")]` ⇒ byte-stable).
    #[serde(default, skip_serializing_if = "serde_json::Value::is_null")]
    pub constraint: serde_json::Value,
}
```

`serde_json::Value` is `Eq` (no `arbitrary_precision`), owned, deterministic under `to_string`, and
forward-compatible (P67/P68 parse what they need). The default-Null + skip-if-null keeps serialized
output byte-identical to the P65 carrier shape (no test constructs a `DeclaredInvariant` at HEAD, so
no literal sites need updating).

## Contract — the body shape carrier (BIZLOGIC-02, unblocks P68)

A new proto-gated `BodyFieldSchema` type captures a body property's type + facets + nested shape:

```rust
#[cfg(feature = "proto")]
pub struct BodyFieldSchema {
    pub field_type: String,         // "integer"|"number"|"string"|"boolean"|"object"|"array"|"" 
    pub required: bool,
    pub min: Option<String>,        // numeric bound (String ⇒ RT:dec-precision-bridge)
    pub max: Option<String>,
    pub exclusive_min: Option<String>,
    pub exclusive_max: Option<String>,
    pub multiple_of: Option<String>,
    pub pattern: Option<String>,
    pub enum_values: Vec<String>,   // stringified for Eq
    pub items: Option<Box<BodyFieldSchema>>,         // array items
    pub properties: BTreeMap<String, BodyFieldSchema>, // nested object props (deterministic)
}
```

`RestOperation` gains `request_body_schema: Option<BodyFieldSchema>` (additive, proto-gated,
`#[serde(default, skip_serializing_if="Option::is_none")]` ⇒ skipped-when-None ⇒ byte-stable; the
~7 literal `RestOperation { … }` construction sites are updated to `request_body_schema: None,`).

## Source paths P66 wires (the deliverables)

| Req | Path | Code site |
|-----|------|-----------|
| BIZLOGIC-01 | `--invariants <path>` JSON parse → `DeclaredInvariant { source: Declared }` | new `src/detect/bizlogic/invariants.rs::parse_declarations`; new `--invariants` flag in `cli.rs` + `main.rs` |
| BIZLOGIC-02 (facets) | OpenAPI facet threading → `DeclaredInvariant { source: SpecDerived }` | new `OpenApiAdapter::import_invariants(spec)` sibling to `import_spec` (same iteration; emits per-param + per-body-field facets) |
| BIZLOGIC-02 (body) | OpenAPI body ObjectSchema → `RestOperation.request_body_schema` | inside `import_spec` (the body carrier) |
| BIZLOGIC-03 | SOAP/WSDL XSD structural walk → `DeclaredInvariant { source: SpecDerived }` | new `SoapAdapter::import_invariants(wsdl)` sibling to `import_wsdl` (nested cursor + 4-level join for WSDL 1.1 + 2.0; no `ref=` resolution; no `<types>` ⇒ ∅) |
| BIZLOGIC-08 | Type-level anti-inference guard + firing test + Unavailable coverage | the `InvariantSource` enum IS the guard (no Inferred variant); firing test in `tests/bizlogic_sourcing_honesty.rs`; the P65 reserved detectors' `Unavailable` row IS the no-source coverage |

## Net-free, deterministic, byte-unchanged

- **Net-free:** every P66 test is pure parse — feeds a literal spec/WSDL/JSON string into the
  adapter/parse fn and asserts on the returned `Vec<DeclaredInvariant>` / `RestOperation`. No
  `FixtureServer`, no `Harness`, no network.
- **Deterministic:** all outputs sorted (`BTreeMap`/`Vec::sort_by`); no RNG anywhere in P66.
- **Byte-unchanged default:** every P66 edit to an always-compiled file (`cli.rs`, `main.rs`,
  `surface.rs`, `report.rs`, `openapi.rs`, `soap.rs`) is wholly `#[cfg]`-gated; the `nm` cfg-coverage
  gate stays 2/2; cargo-tree sha256 stays `a7753795…`.

## Acceptance (every criterion observable)

- BIZLOGIC-01: `--invariants <path>` parses 5 invariant types (numeric bounds, non-negative,
  enum-allowlist, role-gated, cross-field); invalid declarations rejected with a clear error;
  net-free parse tests.
- BIZLOGIC-02: `OpenApiAdapter::import_spec` populates `RestOperation.request_body_schema` for body
  ops; `OpenApiAdapter::import_invariants(spec)` emits per-param + per-body-field spec-derived
  invariants with the exact Rust field names; net-free parse tests.
- BIZLOGIC-03: `SoapAdapter::import_invariants(wsdl)` does the structural XSD walk (nested cursor +
  4-level join for BOTH WSDL 1.1 message/part indirection AND WSDL 2.0 inline input element); no
  `<types>` ⇒ ∅ invariants (BIZLOGIC-08 Unavailable path); no `ref=` resolution; net-free parse tests.
- BIZLOGIC-08: type-level guard firing test (every sourced invariant's `source` ∈
  `{Declared, SpecDerived}`; an inferred invariant is non-constructible — exhaustive match
  refutes a third variant at compile time); Unavailable coverage row renders when no source.
- default `cargo test` green (≥362 baseline; delta documented); `cargo test --features bizlogic`
  green; `nm` cfg-coverage 2/2; `cargo tree -e no-dev` before==after; clippy == HEAD baseline (19).
