# Roadmap Red-Team — v11.0 Typed-invariant business-logic detection

**Pass:** 2026-07-20 (independent `anvil-roadmap-red-team` gate, OMP `task` agent standing in —
anvil-cc spawn non-functional in this env).
**Roadmap under review:** `.planning/ROADMAP.md` (v11.0, phases 65–69, 12 reqs).
**Verdict:** **SHIP-WITH-CHANGES**
**Coverage:** 12/12 mapped (PASS) — every v11.0 req maps to exactly one authoritative phase
(BUILD-21 → P65 + re-verify P69 is a single-owner split, not a double-map; matches the v9
BUILD-17 / v10 BUILD-19 precedent). Traceability table clean. Two verifiabilities compromised
until folded: P67/P68 witness readbacks (B1) and BIZLOGIC-03 SOAP sourcing under
`--features bizlogic` alone (M2).

**Findings:** 1 BLOCKER · 5 MAJOR · 4 MINOR — ALL folded into `.planning/ROADMAP.md` as
AUTHORITATIVE amendments (the "Red-team fold" section overrides any diverging inline wording).

## Findings

### [RT:observe-budget-free] — BLOCKER · P65/P67/P68/P69

**`Harness::observe` is NOT budget-free — the load-bearing witness-readback seam assumption is
false.**

- **Claim reviewed:** ROADMAP.md Overview, Standing invariants, REQUIREMENTS.md constraint 2,
  SUMMARY.md:86 all state witness readbacks go through `Harness::observe` (GET-only, budget-free).
- **Evidence (HEAD):** `src/detect/harness.rs:1013-1057` — `Harness::observe` runs gates 1/3/4/5;
  gate 4 is `try_spend(&self.config.budget, self.config.budget_max)?` (line 1028): it DRAWS FROM
  THE SHARED DETECT BUDGET, not a reserved partition. There is NO `observe_metered`/`observe_as`
  variant (grep-verified). The v9 mass-assignment precedent uses the same shared-budget `observe`
  for its readback (`mass_assignment.rs:205`).
- **Impact:** Either (a) bizlogic witness readbacks starve the shared XSS/IDOR/injection/authvuln
  budget on any non-trivial target (silent `Unassessed`), OR (b) bizlogic needs a new
  `observe_metered` door — contradicting the ROADMAP's "NO new Harness door" claim.
- **Fold (folded into ROADMAP):** Correct every "budget-free" claim. Resolve at the **P65 plan**
  toward option (2): cap bizlogic witness-readback count inside `bizlogic::FamilyBudgets` via a
  second reserved `witness_budget` per family (call-site rate-limiting through the existing
  `Harness::observe`, **no new door**); alternative option (1): reserved-partition
  `observe_metered(&self, url, &EnumBudget)` mirroring `replay_as_metered` (`harness.rs:947-1004`)
  — explicit new door, recorded as a typed `gate_result`, nm cfg-coverage gate extended; if chosen,
  lands in **P65 substrate** (P67's witness ladder depends on it). Add a P67 fixture: many
  accepted-breach candidates exhaust the partition ⇒ bizlogic findings cap at `Unassessed`, never
  silently dropped.

### [RT:dec-precision-bridge] — MAJOR · P66/P67

**The "never f64" money/quantity invariant is unsound for SPEC-DERIVED decimal bounds — oas3
quantizes through f64 before the `dec` module ever sees the value.**

- **Evidence (HEAD):** `oas3 0.22` exposes every numeric facet as `Option<serde_json::Number>`
  (`oas3-0.22.0/src/spec/schema.rs:279/289/299/309/319`). serde_json 1.0.150 WITHOUT
  `arbitrary_precision` (confirmed absent from Cargo.lock) stores non-integers internally as
  `N::Float(f64)` (`serde_json-1.0.150/src/number.rs:26-34,703-712`); `as_str()` is
  `arbitrary_precision`-gated (UNAVAILABLE); `Display for Number` uses ryu (shortest
  round-trippable, NOT authoring text).
- **Impact:** For DECLARED invariants (BIZLOGIC-01 JSON) the `dec` module receives authoring text
  verbatim — invariant holds. For SPEC-DERIVED decimal bounds (BIZLOGIC-02) the bound is
  f64-quantized — invariant is honest-about-f64, not honest-about-decimal. Integer bounds are
  exact.
- **Fold:** At the P67 plan, document the precision bridge: DECLARED ⇒ exact to authoring text;
  SPEC-DERIVED decimal ⇒ exact to f64 precision (≤15-17 sig digits), >17 sig digits ⇒ honest
  `Degraded: f64-precision-bound`. Add a P67 fixture. Update PITFALLS.md:82.

### [RT:bizlogic-proto-soap-dep] — MAJOR · P65

**BIZLOGIC-03 (SOAP XSD facets) is unbuildable under `--features bizlogic` alone — soap.rs and
inject_proto are proto-soap/proto-grpcweb-gated, NOT proto-gated.**

- **Evidence (HEAD):** `src/protocol/mod.rs:37-42` — `#[cfg(feature="proto-openapi")] pub mod
  openapi;`, `#[cfg(feature="proto-soap")] pub mod soap;` (NOT proto-gated).
  `src/detect/harness.rs:547` — `#[cfg(any(feature="proto-soap",feature="proto-grpcweb"))] pub
  async fn inject_proto(...)`. `proto` is an empty umbrella (`Cargo.toml:157 proto = []`).
- **Impact:** BIZLOGIC-02, BIZLOGIC-03, and the SOAP/gRPC-Web/OpenAPI body-probe paths ALL require
  the user to enable proto-openapi/proto-soap IN ADDITION to bizlogic. The headline "bizlogic is
  the one feature you need" is false.
- **Fold (chosen):** Redefine **`bizlogic = ["inject", "proto", "proto-openapi", "proto-soap"]`**
  (feature-composition change, NOT a dep-graph change — oas3 + quick-xml already optional; no new
  crate; mirrors `authvuln` at `Cargo.toml:198`). nm cfg-coverage gate asserts no bizlogic-only
  symbol in the default rlib.

### [RT:wsdl-xsd-walk] — MAJOR · P66

**import_wsdl's event loop only recovers operation/binding structure — extracting xs:restriction
facets is a structural extension with nested cursor state + a 4-level join, not ~100 lines.**

- **Evidence (HEAD):** `src/protocol/soap.rs:63-156` — event loop recognizes only `operation`
  (line 92), `binding` (105), `address` (111), `endpoint` (118); the `<types>/<xs:schema>`
  subtree is walked past (`_ => {}` at line 125); cursor is one level (`cur_op: Option<String>`,
  line 79). Facet extraction needs nested cursor state (schema/complexType/element/restriction
  stack) + a 4-level JOIN (operation → `wsdl:input message` → `wsdl:message`/`part` → XSD element
  + facets) for BOTH WSDL 1.1 (message/part indirection) and WSDL 2.0 (inline
  `interface/operation/input element`).
- **Impact:** "~100 lines" under-states the work by ~3-4×.
- **Fold:** Scope BIZLOGIC-03 as a STRUCTURAL extension (~250-400 lines incl. tests); nested
  cursor + the join for both WSDL shapes; explicitly DO NOT resolve XSD `ref=` indirection
  (single-level recover-and-degrade). WSDL with no `<types>` ⇒ zero SOAP sourced invariants
  (BIZLOGIC-08 `Unavailable`). `MAX_WSDL_ELEMENTS` (`soap.rs:43`) still bounds total events.

### [RT:send-monopoly-coverage-tripwire] — MAJOR · P65

**sec_regression.rs required-file tripwire matches BASENAMES, not relative paths — extending to
src/detect/bizlogic/** doesn't fit the pattern.**

- **Evidence (HEAD):** `tests/sec_regression.rs:286-295` builds a `BTreeSet` of `p.file_name()`
  (basename); the recursive `collect_rs_files` (`:384-395`) DOES walk subdirs (so bizlogic/** IS
  scanned for tokens by construction), but adding `"bizlogic/mod.rs"` would match ANY `mod.rs`;
  `"bizlogic"` matches no file. The `_bypass_direct_send` control-fireability check
  (`:306-309`) is GLOBAL, not per-module.
- **Impact:** If bizlogic's `_bizlogic_bypass_direct_send` is silently deleted, the global
  control assertion still passes (other detect files carry `_bypass_direct_send`).
- **Fold:** Make the tripwire PATH-AWARE — check `p.strip_prefix(detect_dir)` relative paths; add
  a per-module assertion that the `_bizlogic_bypass_direct_send` token appears in the scanned
  bizlogic tree.

### [RT:honest-status-not-in-capability] — MAJOR · P65

**[FORK:honest-status-relocate] is mis-framed as a "relocate" — capability.rs has NO honest_status
today; it's a NEW function (an add + delegate, with a cfg-gate question).**

- **Evidence (HEAD):** `src/capability.rs` grep `honest_status|fn honest` ⇒ ZERO matches;
  capability.rs ships ONLY the 7-status enum + `AdapterCapability` + serde impls (`:1-146`).
  `honest_status` lives at `src/detect/authvuln/coverage.rs:25`. capability.rs is gated
  `#[cfg(any(feature="proto",feature="inject"))]` (`:5`). The "v7-relocation precedent"
  (`capability.rs:4-10` doc) was a true module MOVE (wire-encoding byte-identical); this is a
  logic extraction.
- **Fold:** Reframe as ADD + DELEGATE (renamed `[FORK:honest-status-shared]`): add
  `pub fn honest_status(...) -> CapabilityStatus` to capability.rs, refactor
  `authvuln::coverage::honest_status` to delegate (ONE impl); golden-output test asserts authvuln
  coverage rows byte-identical before/after. Drop the "v7-relocation precedent" framing.

### [RT:banned-dep-matrix-claim] — MINOR · P65

**banned-dep-gate.sh has NO "inject/proto-family matrix" — the roadmap's extension claim names a
matrix that doesn't exist.**

- **Evidence (HEAD):** `scripts/banned-dep-gate.sh:34` — `PROTO_FEATURES='proto-graphql
  proto-openapi proto-ws proto-soap proto-grpcweb proto-asyncapi'`. No `INJECT_FEATURES` /
  `AUTHVULN_FEATURES`. `authvuln` is NOT scanned by banned-dep-gate.sh — covered by the
  default-graph cargo-tree sha256 gate (load-bearing) + `synthetic_control` (`:48-67`).
- **Fold:** Drop "bizlogic added to the inject/proto-family matrix". The banned-dep-class
  invariant for bizlogic is enforced by the existing default-graph cargo-tree sha256
  before==after gate (bizlogic adds no new crate). No `PROTO_FEATURES` extension needed.

### [RT:attacksurface-literal-construction] — MINOR · P65

**Adding an additive declared_invariants field requires updating ~33 test files / ~64
construction sites that build AttackSurface literally.**

- **Evidence (HEAD):** `src/report.rs:265-319` — `AttackSurface` does NOT derive `Default`;
  constructed literally at ~64 sites across 33 test files. v10 precedent (`grpcweb_endpoints`,
  `asyncapi_channels`) paid the same cost. Serialized output IS byte-stable for an additive field
  with `#[serde(default, skip_serializing_if="…")]`.
- **Fold:** Allocate the literal-construction update as a named P65 sub-task (mirror v10
  discipline). Byte-stable claim is for SERIALIZED golden output (correct); source-compat is
  housekeeping. Deriving `Default` for `AttackSurface` is out of scope for v11.

### [RT:enum-values-rename] — MINOR · P66

**oas3 0.22 RENAMES JSON-Schema keywords to Rust-idiomatic field names — BIZLOGIC-02 enumerates
the JSON-Schema names.**

- **Evidence (HEAD):** `oas3-0.22.0/src/spec/schema.rs`: `minimum` (`:309`) ✓,
  `maximum` (`:289`) ✓, `pattern` (`:351`) ✓, `required` (`:419`) ✓ — BUT
  `exclusiveMinimum`→`exclusive_minimum` (`:318-319`), `exclusiveMaximum`→`exclusive_maximum`
  (`:298-299`), `multipleOf`→`multiple_of` (`:278-279`), `enum`→`enum_values: Vec<serde_json::Value>`
  (`:256-257`). All eight facets ARE exposed (seam claim accurate); four renamed.
- **Fold:** Cite the Rust field names at the P66 plan. Resolves SUMMARY.md:193 research gap — no
  further research needed.

### [RT:cross-field-body-shape] — MINOR · P66↔P68 (inter-phase dependency)

**P68 cross-field body-skeleton extraction depends on P66 ALSO threading the BODY schema — but
BIZLOGIC-02 lists only parameter-level facets, not the body shape.**

- **Evidence (HEAD):** `src/protocol/openapi.rs:49-117` — `import_spec` extracts
  `RestParam { name, location, required }` + `request_body_media_types: Vec<String>` (content-type
  list, NOT the body schema). The body's `application/json` `ObjectSchema` is dropped.
- **Fold:** At the P66 plan, expand BIZLOGIC-02 to thread the BODY `ObjectSchema` onto
  `RestOperation` as an additive proto-gated `request_body_schema: Option<…>` field
  (skipped-when-None ⇒ byte-stable). State the 66→68 dependency in traceability (BIZLOGIC-02
  establishes the carrier, BIZLOGIC-07 consumes).

## Verified sound at HEAD (14 seam claims)

- oas3 0.22 `ObjectSchema` exposes ALL eight facets (`schema.rs:257/279/289/299/309/319/351/419`)
  — seam claim accurate (four renamed, m3).
- `OpenApiAdapter::import_spec` drops every facet today (`openapi.rs:67-91`).
- `SoapAdapter::import_wsdl` uses XXE-safe `quick-xml` `Reader::from_str` + ignores
  `DocType`/`GeneralRef` (`soap.rs:73-74,133-135`); quick-xml 0.41 pinned past RUSTSEC-2026-0194.
- `RestOperation` has `has_request_body: bool` + `request_body_media_types: Vec<String>` only — NO
  body shape (`surface.rs:117-142`) — P68 premise correct.
- `Harness::observe` exists, GET-only, scope→destructive-URL→budget→rate (`harness.rs:1013-1057`)
  — but NOT budget-free (B1).
- `mass_assignment.rs:194-251` carries the acceptance→readback witness ladder — generalization
  precedent sound (inherits B1's shared-budget cost).
- `CapabilityStatus` ships 7 variants incl. `Unassessed` (`capability.rs:28-45`).
- SARIF derives generically from `Finding.kind`+`cwe` (`sarif.rs:64-102,166-233`) — "zero SARIF
  changes" correct; Coverage PropertyBag is inject-gated (`sarif.rs:217-223`), bizlogic→inject
  composes.
- `Detector::family_coverage` is inject-gated (`mod.rs:127-130`) — bizlogic→inject composes.
- Separate `bizlogic::FamilyBudgets` struct follows the `authvuln/budget.rs:13-58` precedent
  exactly — v7/v9 lists byte-unchanged by construction.
- `bizlogic = ["inject","proto"]` is dep-free; `arbitrary_precision` ABSENT — default-graph
  byte-unchanged invariant will hold (modulo M2).
- Cross-field solver-free design ([FORK:cross-field-solver]) sound; ~150-250 line budget
  feasible; "cannot parse ⇒ Unavailable" is the right safety valve. Resolvable at P68.
- [FORK:surface-carrier] additive field byte-stable for SERIALIZED output (report.rs:298-315
  precedent) — sound modulo m2 housekeeping.
- FP-first ordering (67 numeric → 68 enum/cross-field) correct; v9 P53→P58 four-part authvuln
  shape is the right precedent.

## Ordering risks

- **P66 → P68:** cross-field body-skeleton needs the body `ObjectSchema` threaded in P66 (m4) —
  currently implicit.
- **P65 → P67:** if B1 is resolved via `observe_metered` (option 1), the new door lands in P65
  substrate, not P67.
- **P66 → P69:** BIZLOGIC-08 anti-inference type-level guard established in P66; P69's SEC-13
  negative control depends on it.

## Could not verify at HEAD

- `rust_decimal` deferred-unless-earned call — out of scope for v11; deferred decision sound.

---
*Red-team completed 2026-07-20. All 10 findings folded into `.planning/ROADMAP.md` as AUTHORITATIVE amendments.*
