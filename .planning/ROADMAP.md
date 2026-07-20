# Roadmap: EvoCrawl (Rust) — v11.0 Typed-invariant business-logic detection

## Overview

Add the business-logic detection family — **typed invariants** — as black-box `Detector`s:
per-endpoint invariants (numeric bounds, non-negative money/quantity, enum/role-gated fields,
cross-field consistency) declared by the user (`--invariants`) or derived from recovered
OpenAPI/SOAP schemas, checked via differential probes over the shipped HTTP + v6/v10-recovered
protocol surface, reusing the v2 detect engine, the one gated `Harness`, and the v5 relational
identities. Read-safe approach resolved per family at phase-discuss (probe-only default; the
Firm readback witness is v11.x behind `--allow-destructive`). One dep-free OFF-by-default
feature — `bizlogic = ["inject","proto","proto-openapi","proto-soap"]` (feature-composition only, **zero new crates** — oas3/quick-xml already optional; per [RT:bizlogic-proto-soap-dep]); single-static-musl
default byte-unchanged; honest §9.3 coverage + per-family firing negative control.

**Co-driver scope LOCK:** v11.0 ships **typed invariants only**. Workflow bypass, source-to-sink
chains, and race/TOCTOU are explicitly OUT (rest of the business-logic cluster).

**Why this is tractable — the seams are already shipped.** Business-logic is the least-automatable
vulnerability class (CWE-840 mapping is PROHIBITED; OWASP WSTG-BUSL is manual), but typed
invariants are the one subclass with an app-independent oracle shape — "a value the API's own
contract forbids was accepted" (RestTestGen Error Tester, RESTest, QuickREST/Schemathesis).
EvoCrawl already has every seam this family needs:

- **A `Detector` registry** (`src/detect/mod.rs`) that the v7 injection suite + v9 authvuln suite
  plug into — bizlogic is the next suite on the same contract. The v9 `src/detect/authvuln/`
  four-part shape (budget/coverage/reserved/oracles) is the exact precedent; bizlogic mirrors it.
- **Sourced constraints with zero new parse code at the trait level.** `oas3 0.22` already exposes
  `minimum`/`maximum`/`exclusiveMinimum`/`exclusiveMaximum`/`multipleOf`/`enum`/`required`/
  `pattern` facets (verified against docs.rs); `OpenApiAdapter::import_spec` currently drops them
  — v11 threads them. The XXE-safe `quick-xml` SOAP reader (`soap.rs::import_wsdl`) needs ~100
  lines of `xs:restriction` facet extraction. No new crate; no new Locus; no new Harness door.
- **A probed-value send door already exists.** Probes are value substitutions through the EXISTING
  `inject`/`inject_json`/`inject_proto` doors; witness readbacks via `Harness::observe`
  (GET-only — **spends the SHARED detect budget, NOT budget-free**; see [RT:observe-budget-free]). Send-monopoly holds by construction (bizlogic/** inside the recursive
  `src/detect/**` source-scan).
- **An honesty contract to generalize.** The v9 mass-assignment detector
  (`mass_assignment.rs:11-15`) already proves the acceptance-vs-effect witness ladder; bizlogic
  reuses it verbatim — no Firm finding without an acceptance/effect witness.
- **Honest coverage + SARIF for free.** `capability.rs`'s 7-status lattice has the exact
  vocabulary (`Unavailable`/`DiscoveryOnly`/`Degraded`/`PolicyBlocked`/`NotObserved`/`Supported`/
  `Unassessed`); `ScanReport`'s capability field is already `#[cfg]`-threaded; SARIF derives
  generically from `Finding.kind`+`Finding.cwe` (zero changes).

**The FP-first ordering fixes the risk gradient (numeric → enum/role/cross-field):**
1. **Numeric bounds + non-negative** are lowest-FP (the contract is unambiguous: `min`/`max`/
   non-negative), and they prove the entire probe engine + exact-decimal comparator + acceptance
   differential + sentinel-asymmetry guard end-to-end on the simplest oracle.
2. **Enum/role-gated** adds the v5 `RelationAttrs`/`Identity` differential (single-identity ⇒
   `Degraded`) — proven machinery, new oracle class.
3. **Cross-field** lands last — it needs body-skeleton extraction (`RestOperation` has
   `has_request_body: bool` only today) and is the one genuine design fork (solver-free
   declaration-driven comparator FP risk → `anvil-design-options` at P68 if not pre-resolved).

> Grounded in `.planning/research/SUMMARY.md` (+ STACK / FEATURES / ARCHITECTURE / PITFALLS, all
> source-cited; every integration seam verified at HEAD against `detect/mod.rs` / `authvuln/` /
> `mass_assignment.rs` / `harness.rs` / `capability.rs` / `openapi.rs` / `soap.rs` /
> `sec_regression.rs` / `Cargo.toml` / `scripts/banned-dep-gate.sh`).
## Red-team fold — `.planning/ROADMAP-REDTEAM-v11.md` (independent pass, 2026-07-20)

> **Verdict: SHIP-WITH-CHANGES. Coverage PASS (12/12 mapped). 1 BLOCKER / 5 MAJOR / 4 MINOR — ALL
> folded here as AUTHORITATIVE amendments (they override any diverging inline wording below).** The
> architecture mirrors the v9 authvuln precedent cleanly; 14 seam claims verified sound at HEAD
> (cited inline below). The load-bearing correction: **`Harness::observe` is NOT budget-free**
> (B1) — it spends the shared detect budget at `harness.rs:1028`; every "budget-free" wording below
> is corrected by [RT:observe-budget-free].
>
> - **[RT:observe-budget-free] (BLOCKER · P65/P67/P68/P69) — `Harness::observe` is NOT budget-free.**
>   `harness.rs:1013-1057` runs gates 1/3/4/5; gate 4 (`try_spend(&self.config.budget, …)`,
>   `harness.rs:1028`) DRAWS FROM THE SHARED DETECT BUDGET, not a reserved partition. There is no
>   `observe_metered`/`observe_as` variant. bizlogic witness readbacks (every accepted-breach Firm
>   candidate) would otherwise starve the shipped XSS/IDOR/injection/authvuln budget ⇒ silent
>   `Unassessed`. **FOLD (preferred):** resolve at the **P65 plan** toward option (2) — cap
>   bizlogic witness-readback count inside `bizlogic::FamilyBudgets` via a second reserved
>   `witness_budget` per family, with bizlogic implementing call-site rate-limiting through the
>   existing `Harness::observe` (**no new door**, "no new Harness door" invariant preserved);
>   alternative option (1) is a reserved-partition `observe_metered(&self, url, &EnumBudget)` door
>   mirroring `replay_as_metered` (`harness.rs:947-1004`) — explicit new door, recorded as a typed
>   `gate_result`, nm cfg-coverage gate extended. **Either way drop the "budget-free" wording**
>   (Overview line ~33-34, Standing invariants, REQUIREMENTS.md constraint 2, SUMMARY.md:86). Add a
>   P67 fixture: many accepted-breach candidates exhaust the partition ⇒ bizlogic findings cap at
>   `Unassessed`, never silently dropped. **If option (1) is chosen, the new door lands in P65
>   substrate, not P67** (P67's witness ladder depends on it).
> - **[RT:dec-precision-bridge] (MAJOR · P66/P67) — "never f64" is unsound for SPEC-DERIVED decimal
>   bounds.** `oas3 0.22` exposes every numeric facet as `Option<serde_json::Number>`; serde_json
>   1.0.150 WITHOUT `arbitrary_precision` (confirmed absent) stores non-integers internally as
>   `f64` and discards the authoring text at parse time; `Number::to_string()` is ryu
>   shortest-round-trip, not the source literal. So spec-derived decimal bounds are f64-quantized
>   BEFORE the `dec` module sees them. **FOLD:** at the P67 plan, document the precision bridge:
>   DECLARED invariants (BIZLOGIC-01) are exact to authoring text; SPEC-DERIVED decimal bounds are
>   exact to f64 precision (≤15-17 sig digits), NOT to authoring text; spec-derived decimal bounds
>   >17 sig digits ⇒ honest `Degraded: f64-precision-bound`. Integer bounds (`as_i64`/`as_u64`) are
>   exact. Add a P67 fixture for the f64-precision floor. Update PITFALLS.md:82 to acknowledge the
>   spec-derived precision floor.
> - **[RT:bizlogic-proto-soap-dep] (MAJOR · P65) — `bizlogic = ["inject","proto"]` is INSUFFICIENT
>   for spec-derived sourcing.** Every protocol adapter is `proto-<family>`-gated, NOT `proto`-gated
>   (`mod.rs:37-42`: `#[cfg(feature="proto-openapi")] pub mod openapi;` / `#[cfg(feature="proto-soap")]
>   pub mod soap;`); `inject_proto` is `#[cfg(any(feature="proto-soap",feature="proto-grpcweb"))]`
>   (`harness.rs:547`); `proto` is an empty umbrella (`Cargo.toml:157 proto = []`). So BIZLOGIC-02/03
>   and the SOAP/gRPC-Web body-probe paths do NOT compile under `--features bizlogic` alone. **FOLD
>   (chosen):** redefine **`bizlogic = ["inject", "proto", "proto-openapi", "proto-soap"]`** so
>   BIZLOGIC-02/03 fire under the umbrella feature — this is a feature-COMPOSITION change, NOT a
>   dep-graph change (oas3 + quick-xml are already optional deps gated on proto-openapi/proto-soap;
>   no new crate; banned-dep-class invariant holds; mirrors the `authvuln` precedent at
>   `Cargo.toml:198` which pulls inject+proto+its dep crates directly). The nm cfg-coverage gate
>   asserts the chosen composition carries no bizlogic-only symbol into the default rlib.
> - **[RT:wsdl-xsd-walk] (MAJOR · P66) — SOAP XSD facet extraction is STRUCTURAL, ~250-400 lines, not
>   ~100.** `import_wsdl`'s event loop (`soap.rs:63-156`) recognizes only `operation`/`binding`/
>   `address`/`endpoint` today; the `<types>/<xs:schema>` subtree is walked past (`soap.rs:125`
>   catch-all); the cursor is one level (`cur_op: Option<String>`, `soap.rs:79`). Facet extraction
>   needs nested cursor state (schema/complexType/element/restriction stack) + a 4-level JOIN
>   (operation → `wsdl:input message` → `wsdl:message`/`part` → XSD element + facets) for BOTH
>   WSDL 1.1 (message/part indirection) and WSDL 2.0 (inline `interface/operation/input element`).
>   **FOLD:** at the P66 plan, scope BIZLOGIC-03 as a structural extension (~250-400 lines incl.
>   tests); add nested cursor state + the join for both WSDL shapes; explicitly DO NOT resolve XSD
>   `ref=` indirection (single-level recover-and-degrade, never schema-aware); a WSDL with no
>   `<types>` ⇒ zero SOAP sourced invariants (BIZLOGIC-08 `Unavailable` path). `MAX_WSDL_ELEMENTS`
>   (`soap.rs:43`, 100_000) still bounds total events.
> - **[RT:send-monopoly-coverage-tripwire] (MAJOR · P65) — `sec_regression.rs` matches BASENAMES,
>   not paths.** The coverage assertion (`sec_regression.rs:286-295`) builds a `BTreeSet` of
>   `p.file_name()` (basename); the recursive `collect_rs_files` (`sec_regression.rs:384-395`) DOES
>   walk subdirs (so bizlogic/** IS scanned for tokens by construction), but adding
>   `"bizlogic/mod.rs"` to the required list would match ANY `mod.rs`; `"bizlogic"` matches no file.
>   The `_bypass_direct_send` control-fireability check (`sec_regression.rs:306-309`) is GLOBAL, not
>   per-module. **FOLD:** at the P65 plan, make the tripwire PATH-AWARE — change the assertion to
>   check `p.strip_prefix(detect_dir)` relative paths (`src/detect/bizlogic/mod.rs`,
>   `src/detect/bizlogic/negative_control.rs`); AND add a per-module assertion that the
>   `_bizlogic_bypass_direct_send` token appears in the scanned bizlogic tree (per-module control
>   existence, not just global).
> - **[RT:honest-status-not-in-capability] (MAJOR · P65) — `[FORK:honest-status-relocate]` is an
>   ADD + DELEGATE, not a relocate.** `capability.rs` ships ONLY the 7-status enum +
>   `AdapterCapability` + serde impls (grep `honest_status` ⇒ zero matches); `honest_status` lives
>   at `authvuln/coverage.rs:25`. The "v7-relocation precedent" was a true module MOVE
>   (wire-encoding byte-identical); this is a logic extraction (capability.rs gains
>   detector-coverage logic). **FOLD:** reframe at the P65 plan as ADD + DELEGATE — add
>   `pub fn honest_status(...) -> CapabilityStatus` to `capability.rs` (gated
>   `#[cfg(any(feature="proto",feature="inject"))]` to match the module), refactor
>   `authvuln::coverage::honest_status` to delegate (ONE implementation); add a golden-output test
>   asserting authvuln's coverage rows are byte-identical before/after. Drop the "v7-relocation
>   precedent" framing.
> - **[RT:banned-dep-matrix-claim] (MINOR · P65) — there is NO "inject/proto-family matrix" in
>   `banned-dep-gate.sh`.** The gate (`banned-dep-gate.sh:34`) scans default + the six `proto-*`
>   features + their trio; `authvuln` is NOT scanned by it — it's covered by the default-graph
>   `cargo-tree` sha256 before==after gate (the load-bearing gate) + the `synthetic_control`
>   (`banned-dep-gate.sh:48-67`). **FOLD:** drop "bizlogic added to the inject/proto-family matrix"
>   from P65 SC4; replace with: "the banned-dep-class invariant for bizlogic is enforced by the
>   existing default-graph `cargo-tree` sha256 before==after gate (bizlogic adds no new crate; deps
>   already in Cargo.lock via inject/proto/proto-openapi/proto-soap, mirroring the authvuln
>   precedent). Optionally extend `synthetic_control` to feed a fabricated bizlogic-graph cargo-tree
>   line through the detector regex." No `PROTO_FEATURES` extension needed.
> - **[RT:attacksurface-literal-construction] (MINOR · P65) — the additive `declared_invariants`
>   field requires updating ~33 test files / ~64 literal `AttackSurface { }` construction sites.**
>   `AttackSurface` does NOT derive `Default`; it is constructed literally across the test tree.
>   **FOLD:** at the P65 plan, allocate the `AttackSurface`-literal-construction update as a named
>   sub-task (mirror the v10 `grpcweb_endpoints`/`asyncapi_channels` landing discipline). The
>   byte-stable claim is for SERIALIZED golden output (correct, via `#[serde(default,
>   skip_serializing_if="…")]`); source-compat is housekeeping. Deriving `Default` for
>   `AttackSurface` is out of scope for v11.
> - **[RT:enum-values-rename] (MINOR · P66) — oas3 RENAMES four JSON-Schema keywords.** Verified at
>   `oas3-0.22.0/src/spec/schema.rs`: `minimum`/`maximum`/`pattern`/`required` match verbatim;
>   `exclusiveMinimum`→`exclusive_minimum`, `exclusiveMaximum`→`exclusive_maximum`,
>   `multipleOf`→`multiple_of`, `enum`→`enum_values: Vec<serde_json::Value>` (all via
>   `#[serde(rename=…)]` mapping back to wire names at parse). **FOLD:** at the P66 plan, cite the
>   Rust field names (not the JSON-Schema names) or the implementation will not compile. Resolves
>   the SUMMARY.md:193 research gap — no further research needed.
> - **[RT:cross-field-body-shape] (MINOR · P66→P68 inter-phase dependency) — P68 cross-field needs
>   the BODY ObjectSchema threaded in P66, not just parameter-level facets.** `import_spec`
>   (`openapi.rs:49-117`) extracts `RestParam { name, location, required }` + the body CONTENT-TYPE
>   list (`request_body_media_types: Vec<String>`) only; the body's `application/json` ObjectSchema
>   (properties + nested facets) is dropped. **FOLD:** at the P66 plan, expand BIZLOGIC-02's
>   deliverable to thread the BODY ObjectSchema onto `RestOperation` as an additive proto-gated
>   `request_body_schema: Option<…>` field (skipped-when-None ⇒ byte-stable). This unblocks P68
>   cross-field body-skeleton extraction without a separate P68 carrier add. State the 66→68
>   dependency explicitly in traceability (BIZLOGIC-02 establishes the carrier, BIZLOGIC-07 consumes).

## Design forks & plan-time unknowns (resolve at the named phase plan)

- **[FORK:cross-field-solver] (P68) — solver-free vs CSP.** RESTest uses Choco CSP for inter-param
  dependencies; EvoCrawl bans new heavy crates. Resolve toward a **solver-free declaration-driven
  comparator** (parse the declared relation `quantity * unitPrice == totalPrice` into a small
  typed-AST eval over the request body; integer/decimal-exact only; relations it can't parse ⇒
  family `Unavailable`, never a guess). MEDIUM FP risk — if discuss finds the FP rate unacceptable,
  ship cross-field as `Degraded`/declaration-only in v11, full oracle in v11.x. Spawn
  `anvil-design-options` at the P68 discuss if not pre-resolved.
- **[FORK:surface-carrier] (P65) — additive field vs side table.** Carry spec/declared invariants
  on a proto-gated additive `declared_invariants` `AttackSurface` field (v6/v10 field-addition
  precedent, `report.rs:293-323`) vs a side table keyed by endpoint. Recommend additive field —
  keeps `RestOperation`/`SoapOperation` golden outputs byte-stable. Decide at the P65 plan.
- **[FORK:honest-status-shared] (P65) — ADD + DELEGATE `honest_status` to `capability.rs`** (NOT a relocate: `capability.rs` has no `honest_status` today; `authvuln/coverage.rs:25` does — per [RT:honest-status-not-in-capability]). Add `pub fn honest_status(...) -> CapabilityStatus` to `capability.rs` (gated `#[cfg(any(feature="proto",feature="inject"))]`), refactor `authvuln::coverage::honest_status` to delegate (ONE impl); golden-output test asserts authvuln coverage rows byte-identical before/after. bizlogic must NOT pull `authvuln`. Decide at the P65 plan.
- **[FLAG:read-only-firm-bar] (P67) — the GET-probe witness ladder.** The v9 mass-assignment
  acceptance→readback witness ladder is mutating-op-shaped; read-only GET probes need a per-class
  Firm bar (e.g. a returned-but-different-from-input body field ⇒ acceptance-only `Tentative`;
  Firm needs the destructive-gated readback — ships v11.x). Decide at the P67 plan.
- **[FLAG:role-degraded] (P68) — single-identity baseline.** Without multiple `--idor-*` identities,
  role-gated differential ships `Degraded` (mirrors v5 single-row honesty). Confirm the coverage
  row at the P68 plan.
- **[FLAG:money-blocked-by-default] (P67) — money-moving endpoints stay `PolicyBlocked`.**
  `/checkout`/`/payment`/`/transfer`/`/refund` and write-confirming probe classes stay
  `PolicyBlocked` unless the user **declares** the invariant (declaration = opt-in consent);
  blocked classes appear in the coverage rows (v8 method-gated XXE precedent).

## Standing invariants (verified EVERY phase)

- **Single static binary, banned dependency CLASSES, byte-unchanged default — with a LOCAL gate.**
  The default-feature `x86_64-unknown-linux-musl` build stays fully static; `bizlogic` is OFF by
  default and **adds no crate** (`inject`/`proto` already shipped, `serde_json`/`base64`/`figment`
  in-graph; `arbitrary_precision` ABSENT and must stay out — global Number flip = honesty violation).
  The whole new `src/detect/bizlogic/**` tree is `#[cfg(feature="bizlogic")]`-gated; nothing v11
  adds compiles into `default = ["jstier2"]`. Every v11 edit to an always-compiled file (a `Locus`
  arm, an `AttackSurface` additive field, a `capability.rs` relocation, a `scan` flag) is wholly
  `#[cfg]`-gated with zero un-gated lines. The local load-bearing proof is the **`nm` cfg-coverage
  gate** (default rlib has no `bizlogic`-only symbols) + an unchanged-default behavior test +
  `cargo tree -e no-dev` before==after; binary-hash / `ldd` / reproducible legs are CI-only
  (carried v4–v10 caveat).
- **Send-monopoly holds — ONE probe chokepoint, no bespoke client.** Every byte that leaves the
  process funnels through `src/detect/harness.rs` and the `scope → method → destructive → budget →
  rate` chain. `src/detect/bizlogic/**` introduces **zero** new `reqwest` / `.send(` / `.execute(`
  / `.upgrade(` / `into_websocket` tokens on a live line; probes are value substitutions through
  the EXISTING `inject`/`inject_json`/`inject_proto`/`ws_send` doors; witness readbacks via
  `Harness::observe`. The shipped recursive `src/detect/**` source-scan
  (`tests/sec_regression.rs`, `collect_rs_files`) covers the new module **by construction** — its
  required-file set is extended to `src/detect/bizlogic/**`; the module ships a
  `#[cfg(feature="test-bypass")] _bizlogic_bypass_direct_send` firing negative control.
- **Black-box only; read-safe by default; destructive is opt-in.** No target instrumentation.
  Probes use only externally observable signals (status, retained headers, response body).
  Mutating-op probes are method-gated ⇒ `PolicyBlocked` without `--allow-destructive`. Money-moving
  endpoints and write-confirming classes stay `PolicyBlocked` unless user-declared. The v11 default
  ships the **acceptance-only** witness form (Degraded/Tentative); Firm findings need the
  destructive-gated readback (v11.x).
- **Sourcing honesty — Declared | SpecDerived ONLY (anti-inference hard rule).** Probe targets come
  exclusively from `--invariants` or spec-derived constraints; trace-inferred/Daikon-style
  constraints **never** become probe targets — enforced by a type-level guard with a firing test
  (Waler FP evidence). When neither source exists ⇒ family `Unavailable`, never a false clean.
- **Effect-witness honesty — no High/Firm without a witness.** Sentinel-asymmetry guard (two
  distinct breach values echoing identically ⇒ coerced, suppress); acceptance-only ⇒
  Degraded/Tentative; readback persistence ⇒ Firm (destructive-gated). CWE-20/1284/681 bindings
  (**never CWE-840**). Each family ships a firing negative control asserting probe counts + the
  4-way acceptance matrix (accepted-both/rejected-both/error-both ⇒ silence).
- **Money/quantity comparisons are exact-decimal, never f64.** Hand-rolled `dec` module
  (sign/digits/scale compare+add, ~150–250 lines); `rust_decimal` deferred unless decimal
  multiplication is earned. Integer-boundary probes are textual (i64/u64 exact).
- **Determinism.** Seeded `ChaCha` for randomized probe labels + `AtomicUsize` counters; net-free
  tests via in-process fixture server; per-family `EnumBudget` partitions in a SEPARATE
  `bizlogic::FamilyBudgets` struct (v7/v9 budget lists byte-unchanged).

## Phases

| #  | Phase                                                      | Requirements                                              | Success criteria |
|----|------------------------------------------------------------|-----------------------------------------------------------|------------------|
| 65 | Foundation, honesty spine & module scaffold                | BUILD-21                                                  | 5                |
| 66 | Invariant sourcing — declarations + spec-derived           | BIZLOGIC-01, BIZLOGIC-02, BIZLOGIC-03, BIZLOGIC-08        | 5                |
| 67 | Numeric oracles — bounds + non-negative                    | BIZLOGIC-04, BIZLOGIC-05                                  | 5                |
| 68 | Enum/role-gated + cross-field oracles                      | BIZLOGIC-06, BIZLOGIC-07                                  | 5                |
| 69 | Honest output, safety, determinism & close                 | OUT-14, SEC-13, BUILD-22                                  | 5                |

### Phase 65 — Foundation, honesty spine & module scaffold

**Goal:** Land all shared v11 substrate so families 66–68 are additive oracle impls and the default
binary is provably (locally) byte-unchanged. No invariant sourcing or oracle logic yet (honest stub
detectors + the test scaffolding carry the phase). Mirrors v7 P40 / v8 P46 / v9 P53 / v10 P60.

**Requirements:** BUILD-21.

**Success criteria (observable):**
1. ONE OFF-by-default feature exists — `bizlogic = ["inject", "proto", "proto-openapi", "proto-soap"]` (feature-composition only, no new crate — oas3/quick-xml already optional, per [RT:bizlogic-proto-soap-dep]); default `cargo build` compiles/links none of the v11 code; `cargo build --features bizlogic` compiles AND enables BIZLOGIC-02/03 sourcing paths; the default `cargo tree -e no-dev` graph is identical to v10 HEAD (adds **no crate**). (BUILD-21)
2. A `src/detect/bizlogic/` module exists (mirroring `src/detect/authvuln/`'s four-part shape —
   `budget.rs`/`coverage.rs`/`reserved.rs`/`mod.rs`), each file `#[cfg(feature="bizlogic")]`-gated;
   four reserved detectors (`numeric-bounds`/`non-negative`/`enum-role`/`cross-field`) registered
   in the `DetectorRegistry` with honest all-`Unavailable` coverage; a SEPARATE
   `bizlogic::FamilyBudgets` struct adds four 64-probe `EnumBudget` partitions (the v7/v9 budget
   lists stay byte-unchanged). Resolves [FORK:honest-status-shared] by ADDING `honest_status` to `capability.rs` + delegating `authvuln::coverage::honest_status` to it (ONE impl; golden-output test asserts authvuln rows byte-identical; bizlogic must NOT pull `authvuln`). (BUILD-21)
3. The send-monopoly source-scan is extended PATH-AWARE (per [RT:send-monopoly-coverage-tripwire]): `tests/sec_regression.rs`'s coverage assertion checks `p.strip_prefix(detect_dir)` relative paths (not basenames) so `src/detect/bizlogic/mod.rs` is matched uniquely; a per-module assertion that the `_bizlogic_bypass_direct_send` token appears in the scanned bizlogic tree; the module ships a
   `#[cfg(feature="test-bypass")] _bizlogic_bypass_direct_send` firing negative control (a direct
   send there MUST fire under `--features test-bypass`).
4. BUILD-21 local gates: the **`nm` cfg-coverage gate** passes (default rlib has no
   `bizlogic`-only symbols; 2/2 form) + an unchanged-default behavior test;
   `scripts/banned-dep-gate.sh` — **no `PROTO_FEATURES` extension needed** (per [RT:banned-dep-matrix-claim]): the banned-dep-class invariant for bizlogic is enforced by the existing default-graph `cargo-tree` sha256 before==after gate (bizlogic adds no new crate; deps already in Cargo.lock via inject/proto/proto-openapi/proto-soap, mirroring authvuln); optionally extend `synthetic_control` to feed a fabricated bizlogic-graph cargo-tree line. PASSes with a firing negative control. The P65 plan also allocates the additive `declared_invariants` `AttackSurface` field's ~33 test files / ~64 literal-construction-site update as a named sub-task (per [RT:attacksurface-literal-construction], mirror v10 `grpcweb_endpoints`/`asyncapi_channels`).
5. [FORK:surface-carrier] resolved at the P65 plan (additive `declared_invariants`
   `AttackSurface` field recommended; recorded as a typed `gate_result`).

**Notes / risk:** medium — the milestone's risk peak is split across 65 (substrate + byte-unchanged
proof) and 67 (probe engine + exact-decimal). Resolve [FORK:surface-carrier] +
[FORK:honest-status-relocate] enough to scaffold.

### Phase 66 — Invariant sourcing: declarations + spec-derived

**Goal:** Every probe target downstream depends on sourced invariants; this phase is pure parse work
(no network, no oracle). Produces the invariant model + both source paths (user `--invariants` +
spec-derived threading) + the honest `Unavailable` paths.

**Requirements:** BIZLOGIC-01, BIZLOGIC-02, BIZLOGIC-03, BIZLOGIC-08.

**Success criteria (observable):**
1. **BIZLOGIC-01:** A `--invariants <path>` flag on `Command::Scan` parses a JSON file into a typed
   invariant model — numeric bounds (`min`/`max`/`exclusiveMin`/`exclusiveMax`/`multipleOf`),
   non-negative (money/quantity), enum-allowlist, role-gated field, cross-field consistency — keyed
   by endpoint. Invalid declarations are rejected with a clear error (no silent drop). Net-free
   parse tests.
2. **BIZLOGIC-02:** `OpenApiAdapter::import_spec` (openapi.rs) **threads** the `oas3` facets
   (`minimum`/`maximum`/`exclusiveMinimum`/`exclusiveMaximum`/`multipleOf`/`enum`/`required`/
   `pattern`) into the invariant model — currently extracted as zero constraints (verified at HEAD).
   Spec-derived invariants feed the detector without user action.
3. **BIZLOGIC-03:** `SoapAdapter::import_wsdl` (soap.rs) extracts `xs:restriction` facets
   (`minExclusive`/`maxExclusive`/`minInclusive`/`maxInclusive`/`enumeration`/`pattern`) via the
   XXE-safe `quick-xml` reader into the invariant model — a STRUCTURAL extension (nested cursor state + a 4-level operation→message→part→element join for WSDL 1.1 AND 2.0; ~250-400 lines incl. tests; no XSD `ref=` resolution — recover-and-degrade; per [RT:wsdl-xsd-walk]). P66 also threads the BODY `ObjectSchema` onto `RestOperation` as an additive `request_body_schema: Option<…>` (per [RT:cross-field-body-shape], unblocks P68 cross-field; Rust field names per [RT:enum-values-rename]: `minimum`/`maximum`/`pattern`/`required` verbatim, `exclusive_minimum`/`exclusive_maximum`/`multiple_of`/`enum_values` renamed).
4. **BIZLOGIC-08:** Sourcing honesty holds — only `Declared | SpecDerived` invariants enter the
   model; a type-level guard makes trace-inferred constraints non-constructible as probe targets,
   with a firing test (a hand-crafted inferred invariant MUST NOT drive a probe). When neither
   source exists for an endpoint, the family reports `Unavailable` (never a false clean); the
   coverage row renders it.
5. Carried on the P65 surface carrier (additive field); recovered enums from a stale/recovered-only
   schema cap at `Degraded` (spec-positive violations only).

**Notes / risk:** low-medium — pure parse work; the load-bearing item is the oas3 schema API
surface ([research gap]: verify exact field names for exclusive bounds / nullable / oneOf at plan
time against the vendored crate source, don't recall).

### Phase 67 — Numeric oracles: bounds + non-negative (FP-first, proves the engine)

**Goal:** The lowest-FP family first — proves the probe engine, the exact-decimal comparator, the
4-way acceptance differential, and the sentinel-asymmetry guard end-to-end on the simplest oracle.

**Requirements:** BIZLOGIC-04, BIZLOGIC-05.

**Success criteria (observable):**
1. **BIZLOGIC-04:** The numeric-bounds oracle detects an out-of-bounds value accepted while the
   in-bounds baseline is accepted — a differential probe through the EXISTING
   `inject`/`inject_json`/`inject_proto` doors; the 4-way acceptance matrix
   (accepted-both/rejected-both/error-both ⇒ silence); the sentinel-asymmetry guard (two distinct
   breach values echoing identically ⇒ coerced, suppress); an exact-integer comparator (i64/u64,
   textual boundary probes; no f64). Net-free in-process fixture fires on a real violation +
   holds the firing negative control.
2. **BIZLOGIC-05:** The non-negative (money/quantity) oracle detects a negative value accepted on a
   declared/spec-derived non-negative field, compared via the hand-rolled exact-decimal `dec`
   module (sign/digits/scale; never f64); zero-decimal currencies handled honestly (Stripe
   precedent). Mutating-op targets (POST endpoints touching money) are method-gated ⇒
   `PolicyBlocked` without `--allow-destructive` ([FLAG:money-blocked-by-default]).
3. The acceptance-vs-effect witness ladder is wired: acceptance-only findings ship
   `Tentative`/`Degraded` (no Firm without the destructive-gated readback — v11.x);
   [FLAG:read-only-firm-bar] resolved at the P67 plan and recorded as a typed `gate_result`.
4. Per-family firing negative controls assert probe counts + the 4-way matrix, not just silence.
5. The `dec` module ships with a net-free property suite (boundary values, scale mismatches,
   sign/digits/scale compare; never panics on hostile input).

**Notes / risk:** high — the milestone's probe-engine + exact-decimal + witness-ladder risk peak.
Resolve [FLAG:read-only-firm-bar] + [FLAG:money-blocked-by-default] at the P67 plan.

### Phase 68 — Enum/role-gated + cross-field oracles

**Goal:** Adds the v5 identity differential (role-gated) and the cross-field family (the one genuine
design fork). Lands last because cross-field needs body-skeleton extraction.

**Requirements:** BIZLOGIC-06, BIZLOGIC-07.

**Success criteria (observable):**
1. **BIZLOGIC-06:** The enum/role-gated oracle detects (a) an out-of-enum value accepted (enum
   allowlist) and (b) a field accepted for an unauthorized role (role-gated, via the v5
   `RelationAttrs`/`Identity` differential). A single-identity baseline ships `Degraded`
   ([FLAG:role-degraded]); multi-identity (`--idor-*`) ⇒ full differential. Firing negative
   controls for both subclasses.
2. **BIZLOGIC-07:** The cross-field consistency oracle detects a declared inter-field invariant
   violation (`quantity * unitPrice == totalPrice`, `endDate >= startDate`) via a **solver-free
   declaration-driven comparator** over the request-body skeleton. [FORK:cross-field-solver]
   resolved at the P68 plan: integer/decimal-exact only; relations it can't parse ⇒ family
   `Unavailable`, never a guess. If FP risk is unacceptable at discuss, ship cross-field as
   `Degraded`/declaration-only in v11 (full oracle v11.x) — record as a typed `gate_result`.
3. Body-skeleton extraction: REST `RestOperation` body shape extracted for this phase (currently
   `has_request_body: bool` only); SOAP body from the XSD; body-absent ⇒ family `Unavailable`.
   Golden `RestOperation`/`SoapOperation` outputs stay byte-stable (additive field).
4. Per-family firing negative controls + honest coverage rows for `Degraded`/`Unavailable`.
5. The four oracles together exercise the full `bizlogic::FamilyBudgets` partition (no starvation
   of the shipped XSS/IDOR/injection/authvuln oracles).

**Notes / risk:** high for cross-field — the genuine design fork; spawn `anvil-design-options` at
the P68 discuss if [FORK:cross-field-solver] is not pre-resolved. Enum/role-gated is medium
(proven v5 machinery, new oracle class).

### Phase 69 — Honest output, safety, determinism & close

**Goal:** The shipped close-phase shape (v7 P45 / v9 P59 / v10 P64). Findings, coverage, safety
gates, determinism, docs, security review, milestone audit.

**Requirements:** OUT-14, SEC-13, BUILD-22.

**Success criteria (observable):**
1. **OUT-14:** The four bizlogic finding kinds (`numeric-bounds-violation`/`non-negative-violation`/
   `enum-or-role-violation`/`cross-field-violation`) + per-family coverage table render across
   JSON/NDJSON/SARIF with CWE-20/1284/681 (never CWE-840); acceptance-only findings ship
   `Degraded`/`Tentative`; the coverage table renders every §9.3 status including `PolicyBlocked`
   for the money-moving/blocked classes + `Unassessed` (never silently omitted). SARIF derives
   generically from `Finding.kind`+`Finding.cwe` (zero SARIF changes).
2. **SEC-13:** Credential/value hygiene + state-pollution discipline — invariant probe values use
   deterministic self-identifying sentinels (v8 `MintedToken` markers); no captured token/secret/
   PII value leaks into findings/logs (SEC-02 precedent, dedicated hygiene tests); money-moving
   endpoints and write-confirming probe classes stay `PolicyBlocked` unless user-declared (blocked
   classes shown in coverage rows); the `src/detect/bizlogic/**` recursive send-monopoly scan +
   the `_bizlogic_bypass_direct_send` grandchild control fire under `test-bypass`.
3. **BUILD-22:** Determinism — net-free tests via in-process fixture server; seeded `ChaCha` +
   `AtomicUsize` over every randomized probe path; per-family `EnumBudget` partitions in the
   separate `bizlogic::FamilyBudgets` struct (v7/v9 budget lists byte-unchanged); default
   `cargo test` count delta vs v10 (360) documented and green; `--features bizlogic` full suite
   green; `cargo test --features bizlogic,inject,proto` regression green.
4. BUILD-21 re-verified at close: `nm` cfg-coverage 2/2 + `cargo tree -e no-dev` before==after +
   banned-dep matrix + clippy == HEAD baseline (zero new).
5. Docs (README + ARCHITECTURE) refreshed with the four families + scope/consent/RoE (money-moving
   endpoints, destructive-gate, declaration-as-consent); independent security review PASSED;
   MILESTONE-AUDIT = PASS (HIGH grounding, system re-read at HEAD).

**Notes / risk:** low — standard close shape; the security review is the load-bearing gate.

## Traceability

| Requirement   | Phase | Summary |
|---------------|-------|---------|
| BUILD-21      | 65 (+re-verify 69) | byte-unchanged default + bizlogic feature dep-free |
| BIZLOGIC-01   | 66 | user `--invariants` declarations |
| BIZLOGIC-02   | 66 | OpenAPI spec-derived invariants |
| BIZLOGIC-03   | 66 | SOAP/WSDL XSD facet-derived invariants |
| BIZLOGIC-08   | 66 | sourcing honesty (Declared\|SpecDerived only; anti-inference guard) |
| BIZLOGIC-04   | 67 | numeric-bounds oracle |
| BIZLOGIC-05   | 67 | non-negative (money/quantity) oracle, exact-decimal |
| BIZLOGIC-06   | 68 | enum/role-gated oracle (v5 identity differential) |
| BIZLOGIC-07   | 68 | cross-field consistency oracle (solver-free) |
| OUT-14        | 69 | honest output (4 kinds + coverage + CWE-20/1284/681) |
| SEC-13        | 69 | hygiene + state-pollution + send-monopoly grandchild control |
| BUILD-22      | 69 | determinism + byte-unchanged re-verify |

**Coverage: 12/12 requirements mapped to exactly one phase. ✓**

---
*Milestone v11.0 roadmap — DRAFTED 2026-07-20. Red-team gate pending (`anvil-roadmap-red-team`); folds land as AUTHORITATIVE amendments above.*
