# Requirements: EvoCrawl (Rust) — v11.0 Typed-invariant business-logic detection

Milestone type: **brownfield build** on the shipped v1.0–v10.0 foundation. Add the
business-logic detection family — **typed invariants** — as black-box `Detector`s: per-endpoint
invariants (numeric bounds, non-negative money/quantity, enum/role-gated fields, cross-field
consistency) declared by the user (`--invariants`) or derived from recovered OpenAPI/SOAP
schemas, checked via differential probes over the shipped HTTP + v6/v10-recovered protocol
surface, reusing the v2 detect engine, the one gated `Harness`, and the v5 relational
identities. **Read-safe approach resolved per family at phase-discuss** (probe-only vs opt-in
destructive tier, recorded in CONTEXT). Off-by-default `bizlogic = ["inject","proto","proto-openapi","proto-soap"]` feature (feature-composition only — per [RT:bizlogic-proto-soap-dep], so spec-derived sourcing compiles);
**zero new crates in any graph**; single-static-musl default byte-unchanged; honest §9.3 coverage
+ per-family firing negative control.

**Explicitly OUT of v11.0 (co-driver, LOCKED at kickoff):** workflow bypass (step
skip/replay/reorder), source-to-sink chains (cross-request taint beyond XSS), race / TOCTOU.
Only typed invariants ship this milestone.

Grounded in `.planning/research/` (SUMMARY + STACK + FEATURES + ARCHITECTURE + PITFALLS, all
source-cited, code-verified at HEAD).

## Locked constraints (verified EVERY phase)

1. **Single-static-musl default holds — byte-unchanged default binary.** All v11 code sits behind
   ONE NEW OFF-by-default cargo feature — **`bizlogic = ["inject", "proto", "proto-openapi", "proto-soap"]`** (feature-composition only — no new crate; `inject`/`proto` shipped, `oas3`/`quick-xml` already optional under proto-openapi/proto-soap, base64/serde_json/figment in-graph — per [RT:bizlogic-proto-soap-dep]). The whole new
   `src/detect/bizlogic/**` tree is `#[cfg(feature="bizlogic")]`-gated; nothing v11 adds compiles
   into `default = ["jstier2"]`. `cargo tree -e no-dev` default graph adds **no crate** and stays
   byte-unchanged; no C / OpenSSL / native-tls / `aws-lc*` / `*-sys` in any graph (TLS stays
   rustls+ring). Every v11 edit to an always-compiled file (a `Locus` arm, an `AttackSurface`
   additive field, a `capability.rs` relocation) is wholly `#[cfg]`-gated with zero un-gated
   lines. The **local** byte-unchanged proof is the `nm` cfg-coverage gate (default rlib has no
   `bizlogic`-only symbols) + an unchanged-default behavior test; binary-hash / `ldd` /
   reproducible-release legs are **CI-only** (carried v4–v10 caveat).
2. **Send-monopoly: ONE gated chokepoint — extended, never bypassed.** Every byte that leaves the
   process funnels through the harness `scope → method → destructive → budget → rate` chain. The
   new `src/detect/bizlogic/**` tree constructs **no** HTTP/WS client and introduces **no** new
   `reqwest`/`.send(`/`.execute(`/`.upgrade(`/`into_websocket` token on a live line — probes are
   value substitutions through the EXISTING `inject`/`inject_json`/`inject_proto`/`ws_send` doors;
   witness readbacks via `Harness::observe` (GET-only — **spends the SHARED detect budget, NOT budget-free**; bizlogic rate-limits witness readbacks through a reserved per-family `witness_budget` inside `bizlogic::FamilyBudgets` — no new Harness door; per [RT:observe-budget-free]). The shipped recursive
   `tests/sec_regression.rs` source-scan covers the new module by construction (tripwire made PATH-AWARE per [RT:send-monopoly-coverage-tripwire]; required-file set extended to `src/detect/bizlogic/**`); the module ships a
   `#[cfg(feature="test-bypass")] _bizlogic_bypass_direct_send` firing negative control.
3. **Black-box only; read-safe by default; destructive is opt-in.** No target instrumentation.
   Probes use only externally observable signals (status, retained headers, response body).
   Mutating-op probes are method-gated ⇒ `PolicyBlocked` without `--allow-destructive`, never a
   false clean (v9 mass-assignment precedent). Money-moving endpoints (`/checkout`/`/payment`/
   `/transfer`/`/refund`) and write-confirming classes stay `PolicyBlocked` unless the user
   **declares** the invariant (declaration = opt-in consent). The read-only witness form (acceptance
   only, no persistence readback) is the v11 default; the readback-destructive witness is v11.x.
4. **Sourcing honesty — Declared | SpecDerived ONLY.** Probe targets come exclusively from
   user-declared invariants (`--invariants`) or spec-derived constraints (OpenAPI min/max/exclusive/
   multipleOf/enum/required; SOAP/WSDL XSD facets). **Trace-inferred / Daikon-style invariants are
   an explicit anti-feature** and MUST NOT become probe targets — enforced by a type-level guard
   (Waler: naive inferred invariants are an "unacceptably large" FP source; a black-box crawler
   cannot gather normal-behavior traces). When neither a declaration nor a recoverable spec exists,
   the family reports honest `Unavailable`, never a false clean.
5. **Effect-witness honesty — no High/Firm without a witness.** Mirrors the v9 mass-assignment
   contract. A violation finding requires an acceptance/effect witness: sentinel-asymmetry guard
   (two distinct breach values echoing identically ⇒ coerced, suppress); an acceptance witness ⇒
   Tentative/Degraded (reflection-only); a readback persistence witness ⇒ Firm — and readback is
   destructive-gated, so the **v11 default ships the acceptance-only (Degraded/Tentative) form**;
   Firm findings need `--allow-destructive`. CWE bindings: CWE-20 (improper input validation),
   CWE-1284 (improper validation of specified quantity), CWE-681 (numeric conversion) — **never
   CWE-840** (mapping-prohibited for black-box). Each family ships a **firing negative control**
   that asserts probe counts and the 4-way acceptance matrix (accepted-both/rejected-both/
   error-both ⇒ silence), not just silence.
6. **Money / quantity comparisons are exact-decimal, never f64.** A hand-rolled `dec` module
   (sign/digits/scale compare+add, ~150–250 lines) compares money/quantity values; `serde_json`
   `arbitrary_precision` is ABSENT in-graph and must stay out (global Number flip = cross-module
   honesty violation). `rust_decimal` is verified pure-Rust banned-class-clean but DEFERRED unless
   decimal multiplication is earned. Integer-boundary probes are textual (i64/u64 exact).
7. **Determinism.** Seeded `ChaCha` for any randomized probe labels + `AtomicUsize` counters;
   **net-free** tests via in-process fixture server; per-family `EnumBudget` partitions in a
   SEPARATE `bizlogic::FamilyBudgets` struct so the v7/v9 budget lists stay byte-unchanged.

Every requirement is **testable** and behavior-centric.

REQ-ID format: `CATEGORY-NN`. **New** category: BIZLOGIC. **Extended** from v1–v10: OUT, SEC,
BUILD (numbering continues from OUT-13 / SEC-12 / BUILD-20).

> **v1.0 (27) + v2.0 (23) + v3.0 (16) + v4.0 (22) + v5.0 (19) + v6.0 (20) + v7.0 (17) + v8.0 (16) +
> v9.0 (15) + v10.0 (13) reqs — all VALIDATED and SHIPPED.** See `.planning/MILESTONES.md` /
> `MILESTONE-AUDIT.md`. Not re-listed here.

---

## Milestone v11.0 Requirements

### BIZLOGIC — typed-invariant detection (8)

- [ ] **BIZLOGIC-01**: User can declare per-endpoint typed invariants — numeric bounds
  (`min`/`max`/`exclusiveMin`/`exclusiveMax`/`multipleOf`), non-negative (money/quantity),
  enum-allowlist, role-gated field, and cross-field consistency — via a `--invariants <path>` JSON
  file on `Command::Scan`; invalid declarations are rejected with a clear error.
- [ ] **BIZLOGIC-02**: Invariants are derived automatically from recovered OpenAPI schemas
  (`OpenApiAdapter::import_spec` threads `oas3` `minimum`/`maximum`/`exclusiveMinimum`/
  `exclusiveMaximum`/`multipleOf`/`enum`/`required`/`pattern` facets, currently extracted as zero
  constraints) and feed the detector without user action.
- [ ] **BIZLOGIC-03**: Invariants are derived automatically from recovered SOAP/WSDL XSD facets
  (`xs:restriction` `minExclusive`/`maxExclusive`/`minInclusive`/`maxInclusive`/`enumeration`/
  `pattern` via the XXE-safe `quick-xml` reader in `soap.rs::import_wsdl`) and feed the detector.
- [ ] **BIZLOGIC-04**: The numeric-bounds oracle detects an out-of-bounds value accepted while the
  in-bounds baseline is accepted (differential probe through the existing `inject`/`inject_json`/
  `inject_proto` doors; 4-way acceptance matrix; sentinel-asymmetry guard; exact-integer comparator).
- [ ] **BIZLOGIC-05**: The non-negative (money/quantity) oracle detects a negative value accepted on
  a declared/spec-derived non-negative field, compared via the exact-decimal `dec` module (never f64);
  zero-decimal currencies handled honestly.
- [ ] **BIZLOGIC-06**: The enum/role-gated field oracle detects an out-of-enum value accepted (enum)
  and a field accepted for an unauthorized role (role-gated, via the v5 `RelationAttrs`/`Identity`
  differential; a single-identity baseline ships `Degraded`).
- [ ] **BIZLOGIC-07**: The cross-field consistency oracle detects a declared inter-field invariant
  violation (e.g. `quantity * unitPrice == totalPrice`, `endDate >= startDate`) using a solver-free
  declaration-driven comparator over the request-body skeleton (REST `RestOperation` body shape
  extracted for this phase; SOAP body from the XSD; body-absent ⇒ family `Unavailable`).
- [ ] **BIZLOGIC-08**: Sourcing honesty holds — only `Declared | SpecDerived` invariants are probed;
  trace-inferred constraints never become probe targets (type-level guard with a firing test); when
  neither source exists the family reports `Unavailable`, never a false clean.

### OUT — honest output (1)

- [ ] **OUT-14**: The four bizlogic finding kinds (`numeric-bounds-violation`,
  `non-negative-violation`, `enum-or-role-violation`, `cross-field-violation`) + a per-family coverage
  table render across JSON/NDJSON/SARIF with CWE-20/1284/681 (never CWE-840); acceptance-only findings
  ship `Degraded`/`Tentative` (no Firm without the destructive-gated readback witness); the coverage
  table renders every §9.3 status including `PolicyBlocked` for the money-moving/blocked classes.

### SEC — safety, hygiene, send-monopoly (1)

- [ ] **SEC-13**: Credential/value hygiene + state-pollution discipline — invariant probe values use
  deterministic self-identifying sentinels (v8 `MintedToken` markers); no captured token/secret/PII
  value leaks into findings/logs (SEC-02 precedent); money-moving endpoints and write-confirming probe
  classes stay `PolicyBlocked` unless user-declared (blocked classes shown in coverage rows); the
  `src/detect/bizlogic/**` recursive send-monopoly scan + the `_bizlogic_bypass_direct_send`
  grandchild control fire under `test-bypass`.

### BUILD — byte-unchanged, determinism, deps (2)

- [ ] **BUILD-21**: Single-static-musl default byte-unchanged — `bizlogic = ["inject","proto","proto-openapi","proto-soap"]` (feature-composition only) is
  dep-free + OFF the default graph; `nm` cfg-coverage gate asserts the default rlib has no
  `bizlogic`-only symbols (2/2 form); `cargo tree -e no-dev` default graph adds no crate
  (before==after sha256); banned-dep-class gate clean (no new crate, no `*-sys`/openssl/aws-lc);
  clippy == HEAD baseline (zero new).
- [ ] **BUILD-22**: Determinism — net-free tests via in-process fixture server; seeded `ChaCha` +
  `AtomicUsize` over every randomized probe path; per-family `EnumBudget` partitions in a separate
  `bizlogic::FamilyBudgets` struct (v7/v9 budget lists byte-unchanged); default `cargo test` count
  delta vs v10 (360) documented and green; `--features bizlogic` full suite green.

---

_v11.0 requirement count: 12 (BIZLOGIC 8, OUT 1, SEC 1, BUILD 2)._

## Future Requirements (deferred)

- **Workflow bypass** (step skip/replay/reorder, step-state confusion) — next business-logic
  increment; needs the v5 `ControlState`/`ActorOverlay` replay machinery.
- **Source-to-sink chains** (cross-request taint beyond XSS) — extends the v2 stored-XSS
  discipline to non-XSS contexts.
- **Race / TOCTOU** (concurrent-request double-spend, coupon reuse) — timing-sensitive,
  FP-prone; the hardest oracle in the cluster.
- **Readback Firm-witness tier** behind `--allow-destructive` + cleanup — promotes v11 acceptance
  findings to Firm (v11.x).
- **Money/quantity naming heuristics** (D4) — Tentative-only; must never masquerade as sourced
  coverage (separate coverage row).
- **Protocol-general invariants over gRPC-Web/AsyncAPI** bodies (D5) — protobuf-field invariants
  blocked by the no-descriptor honesty constraint (ships Degraded).
- **Inference-as-suggestions** (Daikon-style, user-reviewed, never auto-probed) — v12+.
- **Metamorphic relations** (e.g. "N items ordered ⇒ N items billed") — v12+.

## Out of Scope (explicit exclusions)

- **Workflow bypass / source-to-sink / race-TOCTOU** — the rest of the business-logic cluster;
  co-driver scoped v11.0 to typed invariants only.
- **Trace-inferred / Daikon-style invariants as probe targets** — explicit anti-feature for
  black-box (Waler FP evidence); deferred forever as auto-probed, may return as suggestions (v12+).
- **CWE-840 (business-logic) bindings** — CWE mapping is PROHIBITED for black-box; v11 binds
  CWE-20/1284/681 only.
- **A property-based-testing campaign** (unbounded QuickCheck/Schemathesis-style) — budget +
  determinism hostile; v11 ships a deterministic boundary corpus instead.
- **A 5XX-only "robustness" oracle** — RESTler-style robustness testing is not invariant detection.
- **Decimal-multiplication families** needing `rust_decimal` — deferred until a finding earns the crate.
- **Mutating/destructive Firm readback by default** — behind `--allow-destructive` + cleanup (v11.x).

## Traceability

Filled by the roadmapper. Phase → REQ mapping lands in `.planning/ROADMAP.md`.

---
*Milestone v11.0 requirements — STARTED 2026-07-20 (typed-invariant business-logic detection).*
