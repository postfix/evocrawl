# Architecture Research — v11.0 Typed-Invariant Business-Logic Detection

**Domain:** brownfield feature integration — a new black-box `Detector` family (typed invariants)
into the shipped EvoCrawl detect engine
**Researched:** 2026-07-20
**Confidence:** HIGH for integration points (every file/symbol below was read in the repo, not
recalled); MEDIUM for the two flagged plan-time decisions (`honest_status` relocation, surface
carrier for extracted constraints).

> Scope reminder (PROJECT.md, co-driver 2026-07-20): v11.0 ships **typed invariants only** —
> per-endpoint numeric bounds, non-negative money/quantity, enum/role-gated fields, cross-field
> consistency — via differential black-box probes. Workflow bypass / source-to-sink / race-TOCTOU
> are OUT.

---

## 1. Verified Integration-Point Inventory

Every row was verified against the working tree. "Modified" = an existing file gains code;
"New" = a file that does not exist today.

| File / symbol | Status | Role for v11.0 |
|---|---|---|
| `src/detect/mod.rs` — `pub trait Detector` (`name`/`candidates`/`run`/`coverage`/`family_coverage`), `DetectorRegistry::{register, filter_by_names}`, `run_scan` | **Modified** (one `#[cfg(feature = "bizlogic")] pub mod bizlogic;` line) | The registry the new detectors plug into. `run_scan` already threads `family_coverage()` into `ScanReport.family_coverage` and NDJSON `kind:"family_coverage"` rows — free for v11 because that hook is `inject`-gated and the v11 feature will pull `inject`. |
| `src/detect/harness.rs` — `Harness::{inject, inject_as, inject_json, inject_json_read(_metered), inject_proto, observe, replay_as}`, `EnumBudget`, `ScanConfig`, `HarnessError::MethodDenied` | **Unchanged** | The one send chokepoint (gate order scope→method→destructive→budget→rate). All invariant probes ride existing doors. NO new harness door is needed (see §4). |
| `src/detect/candidate.rs` — `Locus::{QueryParam, PathSegment, FormField, JsonBody, Header, XmlBody, ProtoBody}`, `Candidate` | **Unchanged** | Invariant probes are *value substitutions* at existing loci. `Locus::JsonBody{base, path}` (proto) and `Locus::QueryParam` cover the whole v11 probe set; `Locus::ProtoBody` covers SOAP. No new `Locus` variant ⇒ no exhaustive-match widening ([RT:locus] precedent). |
| `src/detect/authvuln/` — the six-detector family layout | **Precedent (read-only)** | The closest shipped analog: `budget.rs` (`AUTHVULN_FAMILIES`, `DEFAULT_PER_FAMILY_PROBES = 64`, `FamilyBudgets`), `coverage.rs` (canonical `honest_status`), `reserved.rs` (`ReservedAuthvulnDetector`), `mod.rs` (re-exports + `_authvuln_bypass_direct_send` test-bypass negative control). v11 mirrors this 1:1. |
| `src/detect/authvuln/mass_assignment.rs` — `MassAssignmentDetector` | **Precedent (read-only)** | The acceptance/persistence witness pattern v11 generalizes (§5). |
| `src/detect/inject/coverage.rs` — `FamilyCoverage{family, status, note}` | **Reused unchanged** | The §9.3 per-family coverage row; authvuln re-exports it verbatim (`pub use`), v11 does the same. |
| `src/capability.rs` — `CapabilityStatus` 7-status lattice | **Reused unchanged** | Status vocabulary for the coverage rows. No `NotPresent` variant by design — honesty contract. |
| `src/detect/inject/differential.rs` — `is_stable`, `three_way_differential`, `normalized` (wrapping `idor::normalize`/`similarity`) | **Reused or mirrored** | The stability-baseline discipline the invariant differential oracle needs (§6). NOTE: this module is `inject`-gated; v11 pulls `inject` so it compiles. |
| `src/protocol/openapi.rs` — `OpenApiAdapter::import_spec` | **Modified** | Today extracts only `RestParam{name, location, required}` (verified `src/surface.rs:103`). min/max/enum/type constraints are **not extracted** — new pure extraction code lands here (oas3 is already the dep). |
| `src/protocol/soap.rs` — `SoapAdapter::import_wsdl` | **Modified** | Today `SoapOperation` carries name/action/endpoint/style/version/provenance/reachable only (verified `src/surface.rs:227`) — **no XSD facets**. New pure facet extraction (minInclusive/maxInclusive/enumeration/minOccurs) lands here. |
| `src/surface.rs` — `RestOperation`, `SoapOperation` | **Possibly modified** (plan-time decision, §3) | Carrier for extracted constraints. Owned-`String`-only discipline (RT:B1) keeps `AttackSurface: Eq`; any addition is `#[cfg(feature = "proto")]` + `#[serde(default, skip_serializing_if)]` so the default binary and golden outputs stay byte-identical. |
| `src/config.rs` — figment layering (defaults → TOML → `EVOCRAWL_*` env → CLI) | **Unchanged** (declarations arrive via a Scan-flag file path, §2) | Crawl-level config; scan inputs are clap flags on `Command::Scan` (precedent: `--openapi-spec`, `--soap-wsdl`, `--asyncapi-doc` in `src/main.rs:233-273`). |
| `src/main.rs` — `Command::Scan` flag struct + detector registration blocks (`:735-892`) + `--scan` filter (`:893-895`) | **Modified** | New `#[cfg(feature = "bizlogic")]` flag (`--invariants <path>`) + registration block mirroring the v9 authvuln block at `:854-892`. |
| `src/detect/findings.rs` — `Finding{kind, severity, confidence, cwe, endpoint, param, payload, evidence, request}`, `Severity`, `Confidence` | **Unchanged** | New finding kinds (e.g. `invariant-violation:numeric-bounds`) are plain strings; `cwe: Some(20)`. |
| `src/detect/sarif.rs` — `rule_for`/`result_for` | **Unchanged** | SARIF rules are derived generically from `Finding.kind` + `Finding.cwe` (verified `:64-93`) — new kinds + CWE-20 bindings need **zero SARIF code**. |
| `Cargo.toml` — `[features]` | **Modified** | New OFF-by-default umbrella feature, mirroring `authvuln = ["inject", "proto", …]` (`:197`). Proposed: `bizlogic = ["inject", "proto"]` — dep-free (serde_json is already in the default graph; value synthesis is hand-rolled). |
| `tests/sec_regression.rs` (send-monopoly source scan) | **Unchanged** | The recursive `collect_rs_files` scan covers `src/detect/**` by construction — `src/detect/bizlogic/**` is covered for free (v9 proved this with the grandchild negative control). |
| `src/detect/bizlogic/` — new module tree | **New** | `mod.rs`, `budget.rs`, `coverage.rs`, `invariant.rs`, `reserved.rs`, one file per family oracle. |

---

## 2. Where Invariant Declarations Live (Config Surface)

**Decision: a scan-time declaration FILE, not config keys.** The shipped precedent for per-scan,
feature-gated inputs is a clap flag on `Command::Scan` carrying a filesystem path —
`--openapi-spec`, `--soap-wsdl`, `--asyncapi-doc` (all `#[cfg(feature = …)]`-gated, read with
`std::fs::read_to_string` in `src/main.rs`). v11 follows it exactly:

```rust
// src/main.rs, Command::Scan — mirrors the proto-openapi flag arm
#[cfg(feature = "bizlogic")]
invariants: Option<String>,   // --invariants <path>  (JSON declaration file)
```

- **Format:** JSON parsed with in-graph `serde_json` into an owned invariant model
  (`src/detect/bizlogic/invariant.rs`). YAML is NOT available in the default graph
  (`serde_norway` is `proto-asyncapi`-only) — JSON keeps the zero-new-crate contract.
- **Declaration shape (sketch):** endpoint selector (`method` + path template, matched against
  `RestOperation`/`Endpoint` templates) × a list of typed invariants:
  `NumericBound{param, min, max}`, `NonNegative{param}`, `Enum{param, allowed: Vec<String>}`,
  `CrossField{fields, relation}`. All owned `String`/`Vec<String>` (RT:B1).
- **Env/TOML layering:** figment (`src/config.rs`) is crawl-level config; per-scan inputs are
  flags. If an env fallback is wanted, the `--deployment-id` pattern (flag wins, `EVOCRAWL_*`
  env fallback, `src/main.rs:185-188`) is the in-repo precedent. Keep it flag-only at v11.0
  unless a requirement says otherwise.
- **Honesty:** no declaration file AND no spec-derived invariants ⇒ the family reports
  `CapabilityStatus::Unavailable` — never a false clean (the §9.3 contract, PROJECT.md target
  feature 1).

## 3. How Spec-Derived Invariants Flow from Recovery into a Detector

```
openapi.yaml ──► OpenApiAdapter::import_spec (src/protocol/openapi.rs:49, PURE, no I/O)
                     │  today: RestParam{name,location,required} only
                     │  v11 adds: walk oas3 parameter + request-body schemas →
                     │    minimum/maximum/exclusive*/enum/required/type
                     ▼
            Vec<SpecInvariant>  (owned records; provenance "openapi-spec")
WSDL ───────► SoapAdapter::import_wsdl (src/protocol/soap.rs:63, PURE)
                     │  v11 adds: XSD facets → minInclusive/maxInclusive/enumeration/minOccurs
                     ▼
            Vec<SpecInvariant>  (provenance "wsdl")
                     │
                     ▼  folded onto the surface at scan-setup time (main.rs step 3b/3d precedent:
                     ▼  enrich_surface mutates AttackSurface pre-scan, surface stays frozen during scan)
            AttackSurface ──► BizlogicDetector::candidates(surface) ──► Candidate{locus,…}
```

Key facts that shape the design:

1. **Recovery is pure; enrichment happens pre-scan.** `enrich_surface(&mut attack_surface, …)` is
   called in `main.rs` BEFORE `run_scan` (steps 3b/3d, `src/main.rs:386-453`), so the invariant
   records ride the SAME frozen-surface path every existing detector consumes. The `Detector`
   trait signature needs no change — `candidates(&self, surface: &AttackSurface)` already sees
   everything.
2. **Constraint extraction is NEW code in `openapi.rs`/`soap.rs`.** Verified: neither adapter
   extracts schema constraints today. The oas3 crate (already the `proto-openapi` dep) parses the
   full schema objects — v11 adds a pure walk, no new crate, no I/O. SOAP uses the already-present
   `quick-xml` reader.
3. **Carrier — plan-time decision (MEDIUM confidence).** Two in-discipline options:
   - **(a) New surface field** `declared_invariants: Vec<SpecInvariant>` on `AttackSurface`,
     `#[cfg(feature = "proto")]` + `#[serde(default, skip_serializing_if = "Vec::is_empty")]` —
     exactly how v6/v10 added `rest_operations`/`soap_operations`/`grpcweb_endpoints`
     (`src/report.rs:293-323`). Keeps `RestOperation`/`SoapOperation` byte-stable. **Recommended.**
   - (b) Additive fields on `RestParam`/`SoapOperation` — smaller diff but mutates shipped records
     and their golden outputs. More churn for no capability gain.
4. **Declaration ∪ spec merge.** User-declared invariants and spec-derived ones merge into one
   `Vec<SpecInvariant>` with provenance tags (`"user-declared"` / `"openapi-spec"` / `"wsdl"`),
   mirroring the §9.1 evidence-fusion provenance discipline (`RestOperation::provenance`). A
   user declaration on an endpoint the spec also covers is corroborating evidence, never a
   conflict to resolve silently.
5. **GraphQL/gRPC-Web/AsyncAPI:** GraphQL args carry `type_name` + `required` already
   (`GraphQlArg`, `src/surface.rs`) — enum/bounds extraction from introspection is possible but
   NOT required by PROJECT.md; mark `Degraded`/`Unavailable` honestly per plane. gRPC-Web without
   a descriptor is `Degraded` by design (v10 fork) — invariant extraction there is out.

## 4. Which Locus Doors the Probes Use

No new `Locus`, no new `Harness` method. The existing doors partition the probe space:

| Probe target | Candidate locus | Harness door | Gate character |
|---|---|---|---|
| Query/path numeric & enum bounds on GET endpoints (spec or crawl surface) | `Locus::QueryParam(name)` / `Locus::PathSegment(idx)` | `Harness::inject` (generic arm) | Read-safe — GET passes gate 2; fires without `--allow-destructive` |
| JSON-body invariants on recovered mutating REST ops | `Locus::JsonBody{base, path}` | `Harness::inject` → `inject_json` path (build_request JsonBody arm) | **Method-gated**: POST/PUT/PATCH denied neutrally without `--allow-destructive` ⇒ family reports `PolicyBlocked`, never a false clean (mass-assignment precedent) |
| Read-classified JSON POSTs (if a recovered op is provably a read, e.g. GraphQL query plane) | `Locus::JsonBody` | `Harness::inject_json_read_metered` with the family's reserved `EnumBudget` partition | Gate-2 skipped by caller classification — the documented, security-reviewed exception; use ONLY where the adapter already classified the op non-mutating |
| SOAP envelope field probes | `Locus::ProtoBody{base, content_type, headers}` | `Harness::inject_proto` (header allowlist `SOAPAction`/`x-grpc-web` enforced at the door) | Method-gated (body-bearing POST) |
| Persistence witness readback | — (plain GET) | `Harness::observe(url)` | GET-only, budget-free by construction |

Cross-field consistency probes need a **baseline body**: `Locus::JsonBody{base, path}` already
carries the frozen `base` body (mass-assignment uses `base:"{}"`; v11's candidate synthesis
builds `base` from the spec-derived required-field skeleton). NOTE: `RestOperation` today has
only `has_request_body: bool` + media types — the body *shape* extraction (required fields,
defaults) is part of the new §3 extraction work, else cross-field and required-field probes have
no valid baseline body to perturb and must report `Degraded`.

**Send-monopoly:** `src/detect/bizlogic/**` sits inside the recursive `detect::` source-scan by
construction; add a `_bizlogic_bypass_direct_send` negative control compiled only under
`test-bypass`, mirroring `authvuln/mod.rs`'s `_authvuln_bypass_direct_send` (verified pattern).

## 5. Generalizing the Mass-Assignment Witness

The v9 `MassAssignmentDetector::run` (verified `src/detect/authvuln/mass_assignment.rs`) is the
template. Its structure maps onto invariant violations almost mechanically:

| Mass-assignment step (v9) | Typed-invariant analog (v11) |
|---|---|
| Unique canary per probe (`evomass{id:x}`, static `AtomicUsize`) | Unique probe value per probe (e.g. `bound+1`, `-1` for non-negative, a not-in-enum token with a canary suffix) — lets an *ignoring* endpoint never match (firing negative control) |
| Write through `harness.inject` (method-gated); `MethodDenied` ⇒ `obs.policy_blocked` | Same, per door in §4 |
| Rejected (`!accepted(status)`) ⇒ inconclusive, no finding | Baseline must succeed first; then the 4-way differential: **accepted-both / rejected-both / error-both ⇒ NO finding** (FP guard, PROJECT.md target 2). A violation = invariant-breaching value accepted (2xx + semantically-consistent-with-baseline) while the in-bounds baseline behaves |
| Reflection-only (canary echoed) ⇒ **Low/Tentative, "Degraded"** | Breaching value accepted but only *echoed* (no observable effect) ⇒ `Degraded` — no High on reflection alone (PROJECT.md target 3) |
| Persistence witness via `harness.observe` readback ⇒ **High/Firm** | Effect witness: the breaching value *changed observable state* — readback shows it persisted (PUT/PATCH same URL, POST `Location` join — reuse the readback-URL logic verbatim), or a differential response shows it was acted on (e.g. negative quantity priced, over-limit accepted into a collection visible on readback) ⇒ **Firm** |
| Endpoint ignores the field ⇒ no finding (negative control by construction) | Endpoint rejects the breaching value (400/422) ⇒ invariant enforced, no finding — and this IS the firing negative control: a probe against an enforcing endpoint must produce silence |
| `Obs` mutex struct (`has_surface/probed/policy_blocked/firm/degraded`) feeds `family_coverage()` | Identical per-family `Obs` struct; same five-way status decision |

One honest delta to state in the plan: for **read-only (GET/query) invariant probes** there is no
persistence to witness — the Firm witness is the *differential acceptance itself* (server
processed the breaching value identically to the in-bounds baseline, e.g. `quantity=-5` returns
the same 2xx shape as `quantity=5`). The plan must define per-probe-class what "effect" means and
cap confidence accordingly, exactly as v9 capped reflection-only at Low/Tentative.

## 6. Per-Family EnumBudget Partition + Coverage Table

Mirror the v7/v9 mechanism, not just its names:

```rust
// src/detect/bizlogic/budget.rs — mirrors authvuln/budget.rs (verified)
pub const BIZLOGIC_FAMILIES: &[&str] = &[
    "numeric-bounds",     // min/max from spec or declaration — CWE-20 (candidate CWE-1284)
    "non-negative",       // money/quantity ≥ 0 — CWE-20 (candidate CWE-1284)
    "enum-role",          // enum membership / role-gated field values — CWE-20 (candidate CWE-285)
    "cross-field",        // cross-field consistency (e.g. start ≤ end, total = Σ parts) — CWE-20
];
pub const DEFAULT_PER_FAMILY_PROBES: usize = 64;   // same sized default as v7/v9
pub struct FamilyBudgets { partitions: Vec<(&'static str, EnumBudget)> }  // separate struct, so
// the inject/authvuln partition lists stay byte-unchanged (AUTHVULN-01 discipline)
```

- One `EnumBudget` (an `Arc<AtomicUsize>` partition over `harness.rs`'s shared-but-isolated
  mechanism) per family; `try_spend_one` per probe; exhaustion ⇒ neutral stop, never decrements
  the shared detect budget or another family's partition. NOTE: `EnumBudget::try_spend_one` is
  `#[cfg(feature = "inject")]`-gated (verified `harness.rs:293`) — another reason the v11 feature
  must pull `inject`.
- Four `--scan`-selectable family names (one detector per invariant class) so each class has its
  own coverage row, budget partition, and firing negative control — the v9 six-family shape at
  smaller scale. (If requirements collapse to ONE detector with four probe classes, the budget
  partitions still exist per class; the coverage table then has one row with a probe-class note.
  Decide in requirements; the four-row shape is the closer mirror of precedent.)
- **Coverage rows:** reuse `inject::coverage::FamilyCoverage` + the canonical status decision
  verbatim. **Plan-time decision (MEDIUM):** `authvuln::coverage::honest_status` is
  `authvuln`-gated. v11 should NOT pull `authvuln` (drags JWT/CORS/etc. into the build). Follow
  the `src/capability.rs` v7 relocation precedent: move `honest_status` into a shared location
  (`inject::coverage` or `src/capability.rs`), re-export from `authvuln::coverage` so v9 paths
  keep resolving, and have `bizlogic::coverage` use it. Precedence for v11 rows:
  `no spec + no declaration ⇒ Unavailable` → `probe needs mutating send, gated off ⇒ PolicyBlocked`
  → `reflection-only / body-shape-unknown ⇒ Degraded` → `confirmed violation ⇒ Supported` →
  else `NotObserved` (fired, invariant held — never "not present").
- Reserved-detector phase pattern: `reserved.rs` reserves the four names (`NotObserved`,
  `--scan`-selectable) in the foundation phase; family phases replace them with real oracles —
  the exact v9 P53→P54-58 cadence.

## 7. Component Responsibilities (Target Layout)

```
src/detect/bizlogic/                 # NEW, all #[cfg(feature = "bizlogic")]
├── mod.rs          # NEW — pub mods + re-exports + _bizlogic_bypass_direct_send (test-bypass control)
├── budget.rs       # NEW — BIZLOGIC_FAMILIES + FamilyBudgets (mirrors authvuln/budget.rs)
├── coverage.rs     # NEW — FamilyCoverage re-export + status decision (uses relocated honest_status)
├── invariant.rs    # NEW — invariant model (SpecInvariant/InvariantKind), declaration-file parse
│                   #       (serde_json, pure), spec-merge with provenance tags, candidate synthesis
├── reserved.rs     # NEW — ReservedBizlogicDetector (honest NotObserved), RESERVED_FAMILY_CWES
├── numeric_bounds.rs   # NEW — family oracle 1
├── non_negative.rs     # NEW — family oracle 2
├── enum_role.rs        # NEW — family oracle 3
└── cross_field.rs      # NEW — family oracle 4

src/protocol/openapi.rs  # MODIFIED — pure schema-constraint extraction in import_spec (oas3 walk)
src/protocol/soap.rs     # MODIFIED — pure XSD-facet extraction in import_wsdl (quick-xml)
src/report.rs            # MODIFIED — additive proto-gated `declared_invariants` field (option (a), §3)
src/detect/mod.rs        # MODIFIED — one cfg-gated `pub mod bizlogic;`
src/main.rs              # MODIFIED — --invariants flag + registration block + spec/declaration merge
src/capability.rs or src/detect/inject/coverage.rs  # MODIFIED — honest_status relocated here
Cargo.toml               # MODIFIED — `bizlogic = ["inject", "proto"]` (dep-free)
tests/                   # MODIFIED — per-family firing negative controls, nm cfg-coverage gate leg,
                         #   send-monopoly control already covered by construction
```

**Untouched (load-bearing):** `src/detect/harness.rs`, `src/detect/candidate.rs`,
`src/detect/findings.rs`, `src/detect/sarif.rs`, `src/capability.rs` (lattice itself),
`src/detect/inject/differential.rs`, `tests/sec_regression.rs`.

## 8. Architectural Patterns

### Pattern 1: Family module = budget + coverage + reserved + oracles (v9 shape)

**What:** each detection milestone ships one subdirectory under `src/detect/` with the four-part
substrate, feature-gated off the default binary.
**When:** v11 is the third application (v7 `inject/`, v9 `authvuln/`). The convention is settled —
a second convention beside it is prohibited.
**Trade-offs:** some file-level duplication (budget/coverage are near-copies) is deliberate — the
v9 budget module exists *separately* so earlier partition lists stay byte-unchanged. Copy, don't
generalize.

### Pattern 2: Acceptance/persistence witness (no High on reflection)

**What:** every Firm finding requires an effect witness — a readback (`Harness::observe`) or a
differential behavioral change — while reflection-only ships `Degraded`.
**When:** all four invariant families.
**Trade-offs:** read-only probe classes (GET/query) have no persistence to observe; the plan must
define their Firm bar (differential acceptance) and cap confidence honestly, as v9 capped
reflection-only mass-assignment at Low/Tentative.

### Pattern 3: FP-guarded differential (4-way acceptance matrix)

**What:** fire baseline + in-bounds + out-of-bounds; a violation requires *breach accepted ∧
baseline behaved*; accepted-both/rejected-both/error-both ⇒ silence. Compose with the
stability discipline from `inject/differential.rs` (`is_stable` on double-baseline) so noisy
endpoints yield nothing (pitfall C2 from v7).
**Trade-offs:** costs ≥3 sends per invariant probe — bounded by the per-family `EnumBudget`
partition (§6), which is exactly what the partition is for.

### Pattern 4: Honest coverage as a first-class row

**What:** every family appears in the report's `family_coverage` table with a §9.3 status
(`Unavailable`/`PolicyBlocked`/`Degraded`/`Supported`/`NotObserved`), threaded free via
`Detector::family_coverage` → `run_scan` → `ScanReport` → NDJSON `kind:"family_coverage"`.
**Trade-offs:** none — the plumbing is shipped; v11 only supplies rows.

## 9. Data Flow (scan-time)

```
--invariants file ──┐
                    ├─► invariant::parse + spec extraction (pre-scan, main.rs) ─► merged
openapi spec ───────┤    Vec<SpecInvariant> (provenance-tagged) ─► surface.declared_invariants
WSDL ───────────────┘
                                        │  (frozen surface, ENGINE-04a)
                                        ▼
              BizlogicDetector::candidates()  → Candidate{Locus::QueryParam|JsonBody|ProtoBody}
                                        ▼
              run(): baseline (inject/observe) → in-bounds → out-of-bounds
                   all through Harness doors (gates 1-5; EnumBudget partition spend)
                                        ▼
              4-way matrix + witness (observe readback where applicable)
                                        ▼
              Finding{kind:"invariant-violation:*", cwe:20, Firm|Degraded}   +   FamilyCoverage row
                                        ▼
              ScanReport → JSON / NDJSON (kind:"finding", kind:"family_coverage") / SARIF (generic)
```

## 10. Anti-Patterns (each grounded in a shipped invariant)

1. **A new send path / parallel client.** Never. Every probe rides the §4 doors; the
   `src/detect/**` source-scan + a `test-bypass` negative control prove it (SEC gate precedent).
2. **A new `Locus` variant "for invariants".** Unnecessary — probes are value substitutions at
   `QueryParam`/`JsonBody`/`ProtoBody`. A new variant forces exhaustive-match widening across the
   codebase ([RT:locus]).
3. **A second coverage/status vocabulary.** Reuse `CapabilityStatus` + `FamilyCoverage` verbatim;
   relocate `honest_status` rather than duplicating it (capability.rs's v7 relocation precedent).
4. **Treating spec-recovery as truth.** Recovery is evidence, never reachability and never
   enforcement: a spec-declared `maximum` is a *claim to probe*, and the probe result is the only
   finding source (H3 honesty, §9.1).
5. **False-clean silence.** No spec + no declaration must render `Unavailable` in the table —
   never omit the family, never `NotObserved`-when-absent (OUT-10 discipline).
6. **Non-owned data in surface records.** New records keep the owned-`String`-only (RT:B1)
   discipline so `AttackSurface: Eq` and golden-output tests survive.
7. **Trusting acceptance alone.** "Server returned 200 to the breaching value" without baseline
   comparison or witness is the classic business-logic FP — the 4-way matrix + witness (§5/§6)
   exists precisely to kill it.

## 11. Dependency-Ordered Build Sequence

Numbered so each step only needs what precedes it (phase boundaries = plan-time call; this is the
dependency spine):

1. **Feature + substrate skeleton** — `bizlogic` feature in Cargo.toml; `src/detect/bizlogic/`
   with `budget.rs` (four partitions), `coverage.rs`, `reserved.rs` (four `NotObserved` names +
   CWEs), `mod.rs` with the test-bypass negative control; `detect/mod.rs` module line; `main.rs`
   registration block + `--scan` selectability. Depends on: nothing. *(Relocate `honest_status`
   here — it is shared infrastructure and blocks step 5's coverage rows.)*
2. **Invariant model + declaration surface** — `invariant.rs` (model, serde_json parse, merge with
   provenance); `--invariants` flag wired in `main.rs`. Depends on: 1 (module home). Pure; no
   detector logic yet.
3. **Spec-derived extraction** — `openapi.rs::import_spec` schema-constraint walk (oas3) +
   `soap.rs::import_wsdl` XSD-facet walk; surface carrier (option (a): additive
   `declared_invariants` field); `enrich_surface`-time fold in `main.rs`. Depends on: 2 (the
   record type it produces). Pure extraction; can parallel with 2 if the record type is agreed.
4. **Probe engine / differential oracle core** — candidate synthesis (invariant × surface →
   `Candidate`), the baseline→in-bounds→out-of-bounds send sequence over §4 doors, the 4-way
   acceptance matrix, the `observe`-based witness, per-probe unique values (firing negative
   control). Depends on: 1 (budget), 2+3 (invariants to probe).
5. **Family oracles ×4** — `numeric_bounds`, `non_negative`, `enum_role`, `cross_field`: real
   `candidates()`/`run()`/`family_coverage()` replacing the reserved slots, one phase (or
   wave) each in risk order — numeric-bounds + non-negative first (simplest, read-safe on the
   query plane), enum/role next, cross-field last (needs body-shape extraction from 3 and the
   most baseline-body machinery). Depends on: 4.
6. **Output + honesty + gates close** — finding kinds + CWE bindings verified across
   JSON/NDJSON/SARIF; per-family firing negative controls; `nm` cfg-coverage gate leg
   (default binary byte-unchanged); cargo-tree before==after (zero new crates); send-monopoly
   scan + grandchild negative control firing under `test-bypass`; independent security review.
   Depends on: 5.

## 12. Sources

All primary, all read in the working tree on 2026-07-20 (source quality: authoritative — the code
itself):

- `src/detect/mod.rs` — Detector trait (`:97-131`), registry, `ScanReport` family_coverage plumbing,
  `run_scan` (`:310-394`)
- `src/detect/harness.rs` — gate chain + doors: `inject_json` (`:455`), `inject_json_read` (`:486`),
  `inject_json_read_metered` (`:514`), `inject_proto` (`:547`), `ws_send` (`:587`), `observe`
  (`:1013`), `EnumBudget` (`:268-297`)
- `src/detect/candidate.rs` — full `Locus` enum incl. `ProtoBody` (`:15-93`)
- `src/detect/authvuln/{mod,budget,coverage,reserved,mass_assignment}.rs` — the v9 family pattern
  and the witness oracle
- `src/detect/inject/{budget,coverage,synth,differential}.rs` — v7 substrate: partitions,
  FamilyCoverage row, protocol-plane synthesis, stability/differential helper
- `src/capability.rs` — §9.3 lattice + v7 relocation precedent
- `src/protocol/{mod,openapi,soap}.rs` — adapter contract, `import_spec` (`openapi.rs:49`),
  `import_wsdl` (`soap.rs:63`), `enrich_surface` flow
- `src/surface.rs:95-263` — `RestParam`/`RestOperation`/`SoapOperation` shapes (constraint absence
  verified)
- `src/report.rs:265-324` — AttackSurface protocol-field gating/serde precedent
- `src/main.rs:233-273, 386-453, 735-895` — Scan flags, enrich pre-scan, registration blocks,
  `--scan` filter
- `src/config.rs:1-123` — figment layering
- `Cargo.toml:129-200` — feature flags (`inject`, `oast`, `authvuln = ["inject","proto",…]`)
- `.planning/PROJECT.md` (v11.0 goal/scope/held invariants), `.planning/STATE.md` (subsystem
  extension points)

**External claims:** none required — this is an integration design grounded entirely in the repo.
(oas3's schema API surface should be verified against docs.rs at plan time before writing the
extraction walk — flagged unknown, not recalled here.)

---
*Architecture research for: EvoCrawl v11.0 typed-invariant business-logic detection*
*Researched: 2026-07-20*
