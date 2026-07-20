# Phase 66 — PLAN (Invariant sourcing: declarations + spec-derived)

**Goal:** Pure parse work — populates the P65 carrier spine with sourced invariants from BOTH
source paths (user declarations + spec-derived) + threads the body shape + lands the BIZLOGIC-08
type-level guard. Grounded against HEAD code reality (every cited line verified pre-edit).

Splits cleanly into FOUR sub-plans executed in order; A is the carrier expansion (prereq for B/C/D),
B is OpenAPI, C is SOAP, D is the guard + CLI wiring. Each sub-plan is independently testable.

## Sub-plan A — carrier expansion (surface.rs) — PREREQ for B/C/D

### A1. `src/surface.rs` — expand `DeclaredInvariant` with the constraint payload

Add the additive `constraint: serde_json::Value` field (per CONTEXT contract). Verified at HEAD:
`DeclaredInvariant` is constructed in ZERO places (P65 ships the identity-only carrier; only the
struct decl at `surface.rs:326` exists). The default-Null + `skip_serializing_if="Value::is_null"`
keeps default output byte-identical. `serde_json::Value: Eq` holds (no `arbitrary_precision`).

### A2. `src/surface.rs` — add the body-shape carrier types + `RestOperation::request_body_schema`

Add `BodyFieldSchema` (per CONTEXT contract). Add `request_body_schema: Option<BodyFieldSchema>` to
`RestOperation` (`surface.rs:117-142`) — additive, proto-gated,
`#[serde(default, skip_serializing_if="Option::is_none")]`. Update the literal `RestOperation { … }`
construction sites (verified count = 6: `src/protocol/openapi.rs` ×3 at lines 101/152/181,
`tests/openapi_adapter.rs:86`, `tests/authvuln_massassign.rs:49`, `tests/protocol_output.rs:27`) —
each gains `request_body_schema: None,`. The proto-`recover_from_surface` site (line 152) and the
discovered-endpoint site (line 181) keep `None` (no body); the `import_spec` site (line 101) is
populated in B2.

## Sub-plan B — OpenAPI facet threading (BIZLOGIC-02)

### B1. `src/protocol/openapi.rs::import_spec` — populate `request_body_schema`

After the existing `(has_request_body, request_body_media_types)` block (`openapi.rs:83-91`), when
`has_request_body` and the body has an `application/json` (or first content key) media type with an
`Object` `Schema`, resolve it via `MediaType::schema(&parsed)` (which follows `$ref` — verified at
`media_type.rs:42-50`) and call a new pure helper `extract_body_schema(&ObjectSchema) -> BodyFieldSchema`
(recursively walks `properties`, `items`, facets — RT:dec-precision-bridge: numeric bounds as
`Number::to_string()`). Store on the `RestOperation`. Skipped-when-None ⇒ byte-stable.

### B2. `src/protocol/openapi.rs` — new `pub fn import_invariants(spec) -> Result<Vec<DeclaredInvariant>, String>`

Sibling to `import_spec` (same parse + iteration; SAME `parsed.operations()` walk). For each
operation's parameters (resolved via `op.parameters(&parsed)`) AND each body property (when the body
schema is an Object), emit a `DeclaredInvariant` per facet present:
- `minimum`/`maximum`/`exclusive_minimum`/`exclusive_maximum`/`multiple_of` ⇒ `kind: NumericBounds`,
  `constraint: {"min":…,"max":…,"exclusiveMin":…,"exclusiveMax":…,"multipleOf":…}` (strings; absent
  keys omitted; ALL absent ⇒ no invariant).
- `minimum == 0` (and no negative floor) ⇒ ALSO emit `kind: NonNegative` (a `0..∞` bound is the
  canonical non-negative spec signal; constraint `{}`).
- `enum_values` non-empty ⇒ `kind: EnumOrRole`, `constraint: {"allowed":[…]}` (stringified).
- `pattern` non-empty ⇒ no probe target (regex is not a typed invariant in v11 — out of scope;
  documented as future work). Discarded silently per spec.

`source: InvariantSource::SpecDerived`. `method` uppercased; `path` as-is; `field` = parameter name
or `body.<property>`. Deterministic (sorted by `(method, path, field, kind)`). Net-free.

### B3. `src/protocol/openapi.rs::enrich_surface` — wire the spec-derived invariants

After the existing `surface.rest_operations = ops;` line (`openapi.rs:366`), add:
```rust
if let Some(s) = spec {
    if let Ok(invs) = Self::import_invariants(s) {
        surface.declared_invariants.extend(invs);
    }
}
```
Dedup is not needed (P67 dedups by `(method, path, field, kind)` at probe time).

### B4. tests — `tests/openapi_invariants.rs` (gated `bizlogic`)

Net-free parse tests on a literal spec with all 8 facets on a body field + a query param + an enum
field: assert exactly the expected `Vec<DeclaredInvariant>` (sorted; spec-derived source), AND that
the recovered `RestOperation.request_body_schema` carries the nested shape. Also: a spec with NO
facets ⇒ ∅ invariants (BIZLOGIC-08 `Unavailable` path proof). ~6 tests.

## Sub-plan C — SOAP XSD structural walk (BIZLOGIC-03)

### C1. `src/protocol/soap.rs` — new `pub fn import_invariants(wsdl) -> Vec<DeclaredInvariant>`

A SIBLING to `import_wsdl` (its own event loop; shares `local_name`/`attr_value` helpers; bounded by
`MAX_WSDL_ELEMENTS`). Three-phase structural walk:

**Phase 1 — collect XSD definitions** (nested cursor state stack `Vec<XsdFrame>`):
```rust
enum XsdFrame { Schema, ComplexType(Option<String>), SimpleType(Option<String>),
                Element { name: String, ty: Option<String> }, Restriction { base: Option<String> },
                Sequence, Choice }
struct Facets { min: Option<String>, max: Option<String>, min_excl: Option<String>,
                max_excl: Option<String>, pattern: Option<String>, enumeration: Vec<String> }
```
Accumulate three maps as the walk descends + rises (push on `Start`, pop on `End`):
- `element_facets: BTreeMap<String /*element name*/, Facets>` — facets collected inside
  `<xs:element name="X">…<xs:simpleType><xs:restriction>…</xs:restriction></xs:simpleType></xs:element>`
  (inline restriction nested in the element).
- `type_facets: BTreeMap<String /*type name*/, Facets>` — facets collected inside a NAMED
  `<xs:simpleType name="Y"><xs:restriction>…</xs:restriction></xs:simpleType>` (single-level
  recoverable — we look this up by `element type="Y"`).
- `element_fields: BTreeMap<String /*element/complexType name*/, Vec<(String /*field*/, Option<String> /*type*/)>>`
  — fields of a `<xs:complexType><xs:sequence><xs:element name="f1" type="xs:int"/>…</xs:sequence>`
  OR a top-level `<xs:element name="X"><xs:complexType><xs:sequence>…`. **No `ref=` resolution** —
  if a child element has `ref="tns:Other"`, the field name is the local part of the ref but its type
  is `None` (recover-and-degrade; never a guess).

When the cursor is inside a `Restriction`, `Start` events with local name `minInclusive`/`maxInclusive`/
`minExclusive`/`maxExclusive`/`enumeration`/`pattern` attach their `value` attribute to the
in-progress `Facets` (cloned to the owning element/type map when the `Element`/`SimpleType` frame
pops).

**Phase 2 — collect the operation→element join tables** (same event loop, different cursor arms):
- WSDL 1.1: `wsdl:operation name="OpName"` then `wsdl:input message="tns:MsgQname"` → record
  `op_input_message["OpName"] = local_name(message)`. Separately `wsdl:message name="MsgName"` then
  `wsdl:part element="tns:EltQname"` → record `message_element["MsgName"] = local_name(element)`.
- WSDL 2.0: `<interface><operation name="OpName"><input element="tns:EltQname"/>` → record
  `op_input_element["OpName"] = local_name(element)` directly.

**Phase 3 — JOIN + emit invariants:**
- For each operation name with a resolvable element QName:
  - WSDL 1.1: `op_input_message[op] → message_element[msg] → element` (4-level).
  - WSDL 2.0: `op_input_element[op] → element` (3-level; message/part absent).
  - For the resolved element, walk its fields (from `element_fields`) and for each field, look up
    `type_facets[field.ty]` (single-level) AND `element_facets[field.name]` (inline) — merge, emit
    one `DeclaredInvariant` per non-empty facet set: `NumericBounds` from min/max/exclusive;
    `EnumOrRole` from enumeration; `NonNegative` if min=="0" and no exclusive-min. If the element
    itself has inline facets (a leaf element, not a complexType wrapper), emit one for the element.
- No `<types>` ⇒ all three maps empty ⇒ ∅ invariants (BIZLOGIC-08 Unavailable path).
- `source: InvariantSource::SpecDerived`. `method: "POST"` (SOAP is always POST). `path: <operation
  name>` (the SOAP operation name IS the routing key). `field: <element or field name>`.
  Deterministic (sorted).

**No XSD `ref=` resolution** (per [RT:wsdl-xsd-walk]): a `type="tns:Foo"` reference IS resolved
single-level (simpleType facet lookup); a `ref="tns:Other"` reference is NOT followed (field name
recovered, type left `None`). A `type="tns:Complex"` reference to a complexType is NOT walked (the
complexType's fields are not the element's facets; recover-and-degrade).

### C2. `src/protocol/soap.rs::enrich_surface` — wire the SOAP-derived invariants

After the existing `surface.soap_operations = ops;` line (`soap.rs:374`), the WSDL body has already
been fetched (in the `for url in &fetch_urls` loop); re-parse via `import_invariants`:
```rust
for url in &fetch_urls {
    if let Ok(res) = harness.observe(url).await {
        if looks_like_wsdl(&res.body) {
            invs.extend(Self::import_invariants(&res.body));
        }
    }
}
surface.declared_invariants.extend(invs);
```
(Reuse the already-fetched body — no extra `observe` call, no new egress.)

### C3. tests — `tests/soap_invariants.rs` (gated `bizlogic`)

Net-free parse tests:
- A WSDL 1.1 with `<types><xs:schema>` containing a `complexType` with a `sequence` of typed
  `element`s, some of which carry inline `simpleType/restriction` (minInclusive/maxInclusive/
  enumeration), and a named `simpleType` referenced via `type=`. Assert the expected
  `Vec<DeclaredInvariant>` (4-level join works; facets merged; deterministic order).
- A WSDL 2.0 with inline `<interface><operation><input element="…"/>` — assert the 3-level join works.
- A WSDL with NO `<types>` ⇒ ∅ invariants (BIZLOGIC-08 Unavailable path proof).
- A WSDL with a `ref="tns:Other"` child element ⇒ field name recovered, type `None`, NO crash, NO
  phantom facets (recover-and-degrade).
- A WSDL with a billion-laughs entity bomb ⇒ still XXE-safe, ∅ invariants (the existing XXE safety
  holds; the new walk inherits it). ~7 tests.

## Sub-plan D — BIZLOGIC-08 anti-inference guard + `--invariants` CLI wiring (BIZLOGIC-01/08)

### D1. `src/detect/bizlogic/invariants.rs` — the JSON declaration parser (BIZLOGIC-01)

New `bizlogic`-gated module. Pure parse, no I/O. Top-level fn:

```rust
pub fn parse_declarations(json: &str) -> Result<Vec<DeclaredInvariant>, ParseError>
```

JSON schema (user-authored):
```json
{ "invariants": [ { "method":"POST", "path":"/orders", "field":"quantity",
                     "kind":"numeric-bounds",
                     "min":0, "max":100, "exclusiveMax":100, "multipleOf":5 }, … ] }
```

Five `kind` values:
- `numeric-bounds` ⇒ `NumericBounds` + constraint `{"min","max","exclusiveMin","exclusiveMax",
  "multipleOf"}` (any subset; numeric values stringified; absent keys omitted).
- `non-negative` ⇒ `NonNegative` + constraint `{}`.
- `enum-allowlist` ⇒ `EnumOrRole` + constraint `{"allowed":[…]}` (stringified).
- `role-gated` ⇒ `EnumOrRole` + constraint `{"roles":[…]}`.
- `cross-field` ⇒ `CrossField` + constraint `{"relation":"…"}` (REQUIRED — a relation without an
  expression is meaningless).

Validation (invalid ⇒ `Err(ParseError)` with a clear message, NEVER a silent drop):
- Unknown `kind` ⇒ `Err`.
- `cross-field` without `relation` ⇒ `Err`.
- `numeric-bounds` with NO numeric facet at all ⇒ `Err` (no constraint).
- `enum-allowlist` with empty/missing `allowed` ⇒ `Err`.
- `role-gated` with empty/missing `roles` ⇒ `Err`.
- Missing `method`/`path`/`field` ⇒ `Err`.
- `source` is FORCED to `InvariantSource::Declared` (the user declaration IS the provenance — the
  JSON does not carry a `source` field; the parser stamps `Declared`).

`method` uppercased. Deterministic (sorted by `(method, path, field, kind)`).

### D2. `src/detect/bizlogic/mod.rs` — wire `invariants` submodule

Add `pub mod invariants;` + `pub use invariants::parse_declarations;`.

### D3. `src/cli.rs` — add the `--invariants <path>` flag

Gated `#[cfg(feature="bizlogic")]`, placed in `Command::Scan` near the existing proto flags (after
`soap_wsdl`, `cli.rs:355`):
```rust
/// Declare per-endpoint typed invariants (numeric bounds / non-negative / enum-allowlist / role-gated
/// / cross-field) from a JSON file (v11.0 BIZLOGIC-01, requires the `bizlogic` build). Probes are
/// issued ONLY against declared fields; trace-inferred constraints are NEVER auto-probed.
#[cfg(feature = "bizlogic")]
#[arg(long = "invariants")]
invariants: Option<PathBuf>,
```

### D4. `src/main.rs` — parse + extend `attack_surface.declared_invariants`

In the `Command::Scan` destructure pattern (`main.rs:231-340`), add `#[cfg(feature="bizlogic")]
invariants,`. After the proto-enrichment blocks (around `main.rs:465`, before the detector registry),
add:
```rust
#[cfg(feature = "bizlogic")]
if let Some(path) = invariants.as_deref() {
    let src = std::fs::read_to_string(path)?;
    let parsed = crate::detect::bizlogic::parse_declarations(&src)
        .map_err(|e| anyhow::anyhow!("--invariants {path:?}: {e}"))?;
    attack_surface.declared_invariants.extend(parsed);
}
```
Gated ⇒ default build neither compiles nor links the parse module path.

### D5. `tests/bizlogic_sourcing_honesty.rs` (gated `bizlogic`) — the BIZLOGIC-08 firing guard

The type-level anti-inference guard IS the `InvariantSource` enum (NO inferred variant). The firing
test asserts three things:
1. **Exhaustive match** — `fn provenance_label(s: &InvariantSource) -> &'static str { match s {
   InvariantSource::Declared => "declared", InvariantSource::SpecDerived => "spec-derived" } }`
   compiles; a future author adding `Inferred` would have to widen this match or face a compile
   error — the type boundary.
2. **Runtime source-set check** — for every `DeclaredInvariant` produced by `parse_declarations` AND
   every one produced by `OpenApiAdapter::import_invariants` AND every one produced by
   `SoapAdapter::import_invariants`, assert `provenance_label(&inv.source)` returns one of the two
   allowed labels (never panics, never a third value — there is no third value to construct).
3. **Constructibility** — a `DeclaredInvariant` is constructible from `Declared` (parse_declarations
   output) and from `SpecDerived` (import_invariants output); there is NO `Inferred` constructor to
   call. Documented in the test as a non-constructibility proof (the variant doesn't exist; this is
   not a runtime check, it is the type system).

Plus: an `Unavailable` coverage proof — when an endpoint has NO sourced invariant in the carrier, a
bizlogic family `family_coverage()` row resolves to `Unavailable` via
`crate::capability::honest_status(true, false, false, false)` (re-asserts the P65 row; proves P66
doesn't regress it). ~5 tests.

### D6. `tests/bizlogic_declarations.rs` (gated `bizlogic`) — BIZLOGIC-01 parse tests

Net-free parse tests on literal JSON:
- One declaration per kind (5 tests) — assert the carrier + constraint payload match expected.
- Each invalid shape (unknown kind, missing relation, empty enum, missing method/path/field, no
  facets) ⇒ `Err` with a clear message — 6 rejection tests.
- `source` is always `Declared` regardless of any user-supplied `source` field (the parser ignores
  it and stamps `Declared` — provenance honesty).
- Determinism: a multi-declaration file parses to a sorted `Vec`. ~13 tests.

## Verification gates (phase close)

1. `cargo test` (default) green @ 362 + documented delta (the new tests are all bizlogic-gated ⇒
   default count is unchanged; documented).
2. `cargo test --features bizlogic` green (all new bizlogic unit + integration tests pass; OpenAPI +
   SOAP + parse + guard).
3. nm cfg-coverage 2/2 (default rlib has no bizlogic-only symbol; `--features bizlogic` non-vacuous).
4. `cargo tree -e no-dev` before==after sha256 == `a7753795b130fcedf4d01ed4c55d0acccba70f739664c5faa04910406e0c6f34`.
5. clippy == HEAD baseline (19 warnings, all pre-existing; ZERO in P66-authored files).
6. (Carried) sec_regression PATH-AWARE tripwire still fires under `test-bypass`; honest_status
   golden-output byte-identical (P65 invariants untouched).

## Build sequence

A (carrier) → B (OpenAPI) → C (SOAP) → D (CLI + guard) → run all gates → SUMMARY + VERIFICATION →
commit per artifact.

## Net delta summary (what's added)

- `src/surface.rs`: +~70 lines (BodyFieldSchema + DeclaredInvariant.constraint + RestOperation field).
- `src/protocol/openapi.rs`: +~150 lines (extract_body_schema + import_invariants + enrich_surface
  wire).
- `src/protocol/soap.rs`: +~280 lines (XSD walk + import_invariants + enrich_surface wire).
- `src/detect/bizlogic/invariants.rs`: +~180 lines (JSON parser + ParseError).
- `src/detect/bizlogic/mod.rs`: +2 lines (pub mod + re-export).
- `src/cli.rs`: +7 lines (the `--invariants` flag).
- `src/main.rs`: +12 lines (destructure + parse + extend).
- 6 RestOperation literal sites: +6 lines (`request_body_schema: None,`).
- tests: +~4 files (`openapi_invariants.rs`, `soap_invariants.rs`, `bizlogic_sourcing_honesty.rs`,
  `bizlogic_declarations.rs`) ~600 lines total.

**Total: ~1300 lines code+tests, all gated; default graph byte-unchanged.**
