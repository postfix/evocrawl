# Phase 66 — VERIFICATION (goal-backward, code REALITY not SUMMARY)

**Goal (CONTEXT):** Pure parse work — populate the P65 carrier spine with sourced invariants from
BOTH source paths (user declarations + spec-derived) + thread the body shape + land the BIZLOGIC-08
type-level guard. **Verdict: PASS** — every observable success criterion met; every gate exercised
against code reality.

## Goal-backward check: did P66 establish what CONTEXT promised?

| CONTEXT promise | Code REALITY (verified at HEAD after P66) | Verdict |
|---|---|---|
| `--invariants <path>` JSON flag on `Command::Scan` parses 5 invariant types | `cli.rs:356-362` `#[cfg(feature="bizlogic")] #[arg(long="invariants")] invariants: Option<PathBuf>`; `src/detect/bizlogic/invariants.rs::parse_declarations` handles all 5 kinds (numeric-bounds/non-negative/enum-allowlist/role-gated/cross-field); `tests/bizlogic_declarations.rs::parses_all_five_kinds` asserts it | **PASS** |
| Invalid declarations rejected with a clear error, NEVER silent drop | `invariants.rs::ParseError`; 10 rejection tests in `bizlogic_declarations.rs` (unknown kind, missing relation, empty enum, missing method/path/field, no facets, malformed JSON, etc.) | **PASS** |
| OpenAPI facets threaded (`minimum`/`maximum`/`exclusive_minimum`/`exclusive_maximum`/`multiple_of`/`enum_values`/`required`/`pattern` — Rust names per [RT:enum-values-rename]) | `openapi.rs::import_invariants` reads `os.minimum`/`os.maximum`/`os.exclusive_minimum`/`os.exclusive_maximum`/`os.multiple_of`/`os.enum_values` directly (verified against vendored `oas3-0.22.0/src/spec/schema.rs:247-419`); `required` + `pattern` documented as NOT probe targets (out of v11 scope); 8 tests in `openapi_invariants.rs` | **PASS** |
| Body `ObjectSchema` threaded onto `RestOperation` as additive `request_body_schema: Option<…>` (per [RT:cross-field-body-shape]) | `surface.rs::BodyFieldSchema` + `RestOperation.request_body_schema` (`#[cfg(feature="proto")] #[serde(default, skip_serializing_if="Option::is_none")]`); `openapi.rs::import_spec` populates via `extract_body_schema`; `openapi_invariants.rs::import_spec_threads_body_schema_carrier_for_p68` walks the nested shape | **PASS** |
| SOAP XSD structural walk (~250-400 lines, nested cursor + 4-level join, both WSDL shapes, no `ref=` resolution, per [RT:wsdl-xsd-walk]) | `soap.rs::XsdWalker` (~430 lines incl. tests removed) with `XsdFrame` stack + phase-3 JOIN; WSDL 1.1 4-level (op→message→part→element) + WSDL 2.0 3-level (op→input-element) both tested; `ref_attribute_does_not_resolve_recover_and_degrade` proves no `ref=` following; 7 tests in `soap_invariants.rs` | **PASS** |
| No `<types>` ⇒ zero SOAP sourced invariants (BIZLOGIC-08 Unavailable path) | `XsdWalker::join_emit` early-returns `Vec::new()` when `!self.saw_types`; `no_types_section_yields_zero_invariants_unavailable_path` test | **PASS** |
| Type-level anti-inference guard: trace-inferred constraints NEVER become probe targets | `InvariantSource` enum has only `Declared` + `SpecDerived` (no `Inferred` variant — `surface.rs:295-300`); `bizlogic_sourcing_honesty.rs::invariant_source_has_exactly_two_variants_no_inferred` proves an exhaustive match compiles (a third variant would break it) | **PASS** |
| Firing test for the anti-inference guard | `bizlogic_sourcing_honesty.rs` (6 tests): exhaustive-match compiles + runtime source-set check on every parsed/imported invariant + sourced-invariant flips status away from Unavailable | **PASS** |
| Unavailable coverage when no source exists | `no_source_yields_unavailable_never_a_false_clean` re-asserts `honest_status(true, …) == Unavailable`; P65 reserved detectors emit this row unchanged by P66 | **PASS** |
| Net-free parse tests (no network) | All 43 new tests are pure parse — literal JSON/WSDL/spec strings into the parser/adapter, assert on the returned `Vec<DeclaredInvariant>` / `RestOperation`. No `FixtureServer`, no `Harness`, no `reqwest` token | **PASS** |
| Single-static-musl default byte-unchanged (all P66 code `#[cfg]`-gated; zero un-gated lines) | `--invariants` flag `bizlogic`-gated; `BodyFieldSchema` + `DeclaredInvariant.constraint` + `RestOperation.request_body_schema` `proto`-gated; `import_invariants` fns live inside `proto-openapi`/`proto-soap`-gated modules; `parse_declarations` lives inside `bizlogic`-gated module; main.rs wiring `bizlogic`-gated | **PASS** (nm gate proves it) |

## Gates exercised (every one run, not claimed)

1. **`cargo test` (default) = 362, 0 failed.** UNCHANGED from P65 HEAD baseline (P66 adds zero
   default-compiled tests — every new test is bizlogic-gated). Delta = 0 (documented).
2. **`cargo test --features bizlogic` = 532, 0 failed.** P65 baseline 489 + 43 new:
   - `tests/openapi_invariants.rs` — 8 tests (BIZLOGIC-02).
   - `tests/soap_invariants.rs` — 7 tests (BIZLOGIC-03).
   - `tests/bizlogic_declarations.rs` — 19 tests (BIZLOGIC-01).
   - `tests/bizlogic_sourcing_honesty.rs` — 6 tests (BIZLOGIC-08).
   - `src/detect/bizlogic/invariants.rs` unit — 3 tests (smoke).
   - (Removed P65's inline `xsd_walker_tests` module — net −1 vs. naive 533 count.)
3. **nm cfg-coverage 2/2:** `default_rlib_has_no_bizlogic_only_symbols` (default rlib has NONE of
   `ReservedBizlogicDetector`/`FamilyPartition`) + `negative_control_bizlogic_rlib_contains_bizlogic_
   symbols` (bizlogic rlib HAS both). Empirically confirmed.
4. **cargo-tree before==after:** `cargo tree -e no-dev | sha256sum` =
   `a7753795b130fcedf4d01ed4c55d0acccba70f739664c5faa04910406e0c6f34` — byte-identical to the P65
   HEAD baseline (P66 adds no crate).
5. **clippy == HEAD baseline:** default 19 (== HEAD 19, zero new); bizlogic 27 (< HEAD 28 — net
   negative: removed P65's unused inline `xsd_walker_tests` module). ZERO findings in P66-authored
   files (the original 12 new warnings were all fixed: doc-list-item rewordings, let-chain
   collapses, match→if-let conversion, inline test module removed).
6. **sec_regression fires under test-bypass:** `cargo test --features bizlogic,test-bypass --test
   sec_regression review03` → `FAILED` with `send-monopoly violated — …
   src/detect/bizlogic/mod.rs:40: let _client = reqwest::Client::new();` — the P65 grandchild
   control is detected (P66 touches ZERO send-monopoly code). On default (no test-bypass),
   `review03` passes (control is dead code).

## Standing invariants (verified)

- **Single-static-musl default byte-unchanged:** nm cfg-coverage (default rlib has no bizlogic-only
  symbol) + cargo-tree sha256 before==after + every always-compiled-file edit `#[cfg]`-gated (the
  `--invariants` flag in `cli.rs` + the parse wiring in `main.rs` are `bizlogic`-gated; the
  `BodyFieldSchema` + `DeclaredInvariant.constraint` + `RestOperation.request_body_schema` types
  are `proto`-gated). Zero un-gated lines.
- **Send-monopoly holds:** P66 is PURE PARSE — zero new `reqwest`/`.send(`/`.execute(`/`.upgrade(`/
  `into_websocket` tokens anywhere in P66 code (grep-verified). Probes are P67+; P66 emits no
  findings, sends no bytes. The `_bizlogic_bypass_direct_send` control remains fireable (untouched).
- **Black-box / read-safe / honest:** P66 emits no probes; sourcing paths emit `DeclaredInvariant`
  records only. No source ⇒ family `Unavailable` (the P65 row, unchanged).
- **Sourcing honesty — Declared | SpecDerived ONLY:** the `InvariantSource` enum IS the
  type-level guard. Verified by exhaustive-match compile + 6 firing tests.
- **Determinism:** every P66 output is sorted (`BTreeMap`/`Vec::sort_by`); no RNG anywhere.

## Residuals
- `pattern` facet NOT probed in v11 (regex oracle out of scope; future work). Carried on
  `BodyFieldSchema.pattern` for downstream consumers.
- `required` NOT a probe target (presence enforced by the scope gate, not bizlogic).
- Cross-field is user-declared only in P66 (no OpenAPI/SOAP signal for inter-field relations).
  The body shape carrier (`request_body_schema`) is threaded now so P68 can walk it.
- P67 will replace the reserved `numeric-bounds`/`non-negative` detectors with real oracles that
  CONSUME `declared_invariants`; P68 will replace `enum-role`/`cross-field`.
