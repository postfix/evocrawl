# Project Research Summary — v11.0 Typed-invariant business-logic detection

**Project:** EvoCrawl (Rust DAST crawler)
**Domain:** Black-box web/API security scanning — business-logic detection subclass
**Researched:** 2026-07-20
**Confidence:** HIGH

## Executive Summary

Business-logic flaws are the least-automatable vulnerability class (CWE-840 mapping is
PROHIBITED; OWASP WSTG-BUSL is manual; PortSwigger calls them design-specific) — **but typed
invariants are the one subclass with an app-independent oracle shape**: "a value the API's own
contract forbids was accepted." That makes this the correct first business-logic family for a
black-box single-binary DAST, and it is exactly what the co-driver scoped v11.0 to.

The recommended approach: **declared-or-spec-derived invariants ONLY** (user `--invariants`
JSON + OpenAPI/SOAP constraint extraction), a deterministic boundary-corpus differential probe
engine through the existing gated Harness doors, and the v9 mass-assignment honesty contract
generalized — **no Firm finding without an acceptance/effect witness**. Zero new crates in any
graph (figment/serde_json/oas3/quick-xml already carry everything); one dep-free
off-by-default `bizlogic = ["inject","proto"]` feature ⇒ default binary byte-unchanged by
construction.

Key risks, all with designed mitigations: silent server-side clamping (acceptance ≠ effect ⇒
sentinel-asymmetry guard + read-back witness), FP-heavy inferred invariants (Daikon-style
inference is a documented ANTI-FEATURE for black-box — hard rule: probe targets come from
Declared|SpecDerived only), and state pollution (idempotent self-identifying probes + v8
MintedToken markers + PolicyBlocked write classes).

## Key Findings

### Recommended Stack

**Zero new crates needed in ANY graph** (default or gated). Verified against live sources:
figment 0.10.19 (== latest) is the config spine; oas3 0.22.0 (== latest) already parses every
constraint facet (minimum/maximum/exclusive_*/multiple_of/enum/required/pattern — only
threading is missing); quick-xml 0.41.0 covers XXE-safe XSD facet extraction (~100 lines
hand-rolled); serde_json 1.0.150 in lock — `arbitrary_precision` confirmed ABSENT and must
stay out (global Number behavior flip = cross-module honesty violation).

**Core technologies:**
- **figment + serde-derive** (in-graph): `--invariants <path>` JSON declaration file
- **oas3 schema facets** (in-graph): OpenAPI spec-derived constraints (thread, don't add)
- **quick-xml events** (in-graph): XSD `xs:restriction` facet extraction for SOAP
- **Hand-rolled exact-decimal `dec` module** (~150–250 lines, sign/digits/scale compare+add):
  money/quantity comparisons NEVER via f64; matches repo hand-roll discipline. `rust_decimal`
  verified pure-Rust banned-class-clean but DEFERRED unless decimal multiplication is earned
- **NOT to add:** any new crate, serde_json/arbitrary_precision, bigdecimal/num-bigint,
  jsonschema, XSD-validation crates, JSON-diff crates, *-sys/openssl/aws-lc

### Expected Features

Business logic = least-automatable class (PortSwigger, CWE-840, OWASP WSTG, Felmetsger
USENIX'10) — typed invariants are the automatable wedge. Black-box precedent: RestTestGen
Error Tester (2XX-accept=FAIL oracle), RESTest (OpenAPI+IDL inter-param deps), QuickREST/
Schemathesis (PBT boundary coverage, spec-as-oracle). RESTler's 5XX-only oracle is
robustness-testing, NOT invariant detection. Daikon-style inference is an anti-feature
black-box (Waler: naive inferred invariants = "unacceptably large" FP source needing
in-process traces a crawler can't gather).

**Must have (table stakes):**
- Spec-derived constraint extraction (OpenAPI min/max/enum/required — grep-verified ABSENT in
  openapi.rs today, new pure parse work) + user-declared invariants
- Deterministic boundary corpus + baseline/differential acceptance oracle
  (accepted-both/rejected-both/error-both ⇒ silence)
- Honest `Unavailable` when neither spec nor declaration exists; read-safe default
  (PolicyBlocked writes); CWE-20/1284/681 bindings (NEVER CWE-840); firing negative control

**Should have (differentiators — no competitor has the witness):**
- **D1 effect witness** (readback persistence ⇒ Firm; echo-only ⇒ Degraded — the shipped
  mass_assignment.rs pattern generalized)
- **D2 role-gated field differential** on the v5 RelationAttrs/Identity machinery
- D3 declaration-driven cross-field consistency (solver-free; MEDIUM FP fork for discuss)
- D5 protocol-general invariants over the v10 SOAP/gRPC-Web surface (Locus::ProtoBody)

**Defer (v11.x/v12+):** readback-witness destructive tier, money/quantity naming heuristics
(Tentative-only), metamorphic relations, inference-as-suggestions, workflow bypass.

### Architecture Approach

New `src/detect/bizlogic/` module mirroring the v9 `authvuln/` four-part shape
(budget/coverage/reserved/oracles), plugged into the shipped `Detector` trait +
`DetectorRegistry`. **NO new Locus, NO new Harness door** — probes are value substitutions
through the existing QueryParam/JsonBody/ProtoBody loci (inject/inject_json/inject_proto
doors); witness readbacks via `Harness::observe` (GET-only, budget-free). Send-monopoly free
by construction (bizlogic/** inside the recursive detect:: scan) + a
`_bizlogic_bypass_direct_send` test-bypass negative control.

**Major components:**
1. **Invariant model + sourcing** — declaration file (`--invariants`, JSON per zero-new-crate)
   + pure extraction threaded into `OpenApiAdapter::import_spec` (oas3 walk) and
   `SoapAdapter::import_wsdl` (XSD facets); carried on a proto-gated additive
   `declared_invariants` AttackSurface field (v6/v10 field-addition precedent)
2. **Probe engine** — deterministic boundary corpus + exact-decimal comparator + 4-way
   acceptance differential (reuses inject/differential.rs is_stable/three_way helpers)
3. **Family oracles** — numeric-bounds, non-negative (money/quantity), enum/role-gated,
   cross-field consistency; per-family 64-probe EnumBudget partitions in a SEPARATE
   FamilyBudgets struct (v7/v9 lists stay byte-unchanged)
4. **Witness + honesty layer** — acceptance→readback witness ladder; mutating-op probes
   method-gated ⇒ PolicyBlocked without --allow-destructive; coverage rows per family

### Critical Pitfalls

1. **Silent server-side clamping/coercion** (acceptance ≠ effect) — sentinel-asymmetry guard:
   two distinct breach values echoing identically ⇒ coerced, suppress; Firm needs the read-back
   witness (v9 contract).
2. **Inferred-invariant overfitting** — hard rule: probe targets from Declared|SpecDerived
   ONLY; trace-inferred constraints never become probe targets (type-level guard). Daikon/
   Waler cited.
3. **Money float traps** — exact decimal-string comparator (sign,digits,scale), never f64;
   textual int64-boundary probes; zero-decimal currency note (Stripe).
4. **Role-dependent validation** — invariants are (endpoint,field,role-set) triples;
   per-identity baseline; single-identity ⇒ Degraded via the v5 triad.
5. **State pollution / destructive drift** — idempotent self-identifying probes (v8
   MintedToken markers), one baseline object per endpoint, objects_created count in coverage;
   money-moving endpoints stay PolicyBlocked unless user-declared (v8 method-gated XXE
   precedent: blocked classes shown in coverage rows).

## Implications for Roadmap

Suggested phase structure (phases 65–69, continuing numbering):

### Phase 65: Foundation & honesty spine
**Rationale:** Risk-first = the honesty/determinism substrate before any oracle; mirrors v7-P40/v9-P53.
**Delivers:** `bizlogic` feature (dep-free), `src/detect/bizlogic/` skeleton, reserved
detectors + separate FamilyBudgets partitions, honest_status relocation to shared ground
(capability.rs v7-relocation precedent), nm cfg-coverage + send-monopoly negative-control gate
extensions.
**Avoids:** pitfall #2 (type-level sourcing guard lands here).

### Phase 66: Invariant sourcing (declarations + spec-derived)
**Rationale:** Every oracle downstream depends on sourced invariants; pure parse work, zero network.
**Delivers:** invariant model + `--invariants` flag; OpenAPI facet threading (openapi.rs);
SOAP XSD facet extraction (soap.rs); additive surface carrier; honest `Unavailable` paths.
**Uses:** figment/oas3/quick-xml (all in-graph).
**Avoids:** pitfall #2 optional-vs-required + stale-schema enum confusion (spec-positive
violations only; recovered-schema enums cap at Degraded).

### Phase 67: Numeric oracles (bounds + non-negative)
**Rationale:** Highest-yield, lowest-FP family first; proves the probe engine + acceptance
differential + exact-decimal comparator end-to-end.
**Delivers:** probe engine + boundary corpus + `dec` module; numeric-bounds and
non-negative/money oracles; firing negative controls.
**Avoids:** pitfalls #1 (sentinel-asymmetry), #3 (no f64).

### Phase 68: Enum/role-gated + cross-field oracles
**Rationale:** Depends on the probe engine (67) and, for cross-field, on body-shape extraction;
role-gated reuses the v5 identities. Cross-field last — needs body-skeleton extraction
(RestOperation has `has_request_body` bool only today).
**Delivers:** enum/role-gated field oracle (v5 RelationAttrs differential; single-identity ⇒
Degraded); declaration-driven cross-field consistency (solver-free).
**Avoids:** pitfall #4 (role triples); D3 FP fork resolved at this phase's discuss.

### Phase 69: Honest output, safety, determinism & close
**Rationale:** The shipped close-phase shape (v7-P45/v9-P59/v10-P64).
**Delivers:** finding kinds + CWE bindings across JSON/NDJSON/SARIF (SARIF needs ZERO changes —
generic from Finding.kind+cwe); coverage table; SEC gate (credential hygiene + send-monopoly
grandchild control); BUILD gates (cfg-coverage, cargo-tree, determinism); docs refresh;
security review + MILESTONE-AUDIT.

### Phase Ordering Rationale

- Sourcing (66) before oracles (67/68): every probe target is a sourced invariant — the
  anti-inference hard rule makes this a hard dependency, not a preference.
- Numeric before enum/cross-field: proves the differential + witness machinery on the
  lowest-FP family; cross-field needs body-shape work that 67 doesn't.
- Close phase carries output/safety/determinism gates exactly as v7/v9/v10.

### Research Flags

Phases likely needing deeper research during planning:
- **Phase 66:** oas3 schema API surface — verify at plan time against docs.rs, don't recall
  (flagged by ARCHITECTURE as a key unknown); RestOperation body-skeleton design.
- **Phase 68:** D3 cross-field solver-free FP risk — genuine design fork; spawn
  anvil-design-options at that phase's discuss if not pre-resolved.

Phases with standard patterns (skip research-phase):
- **Phase 65/67/69:** direct v7/v9/v10 precedent for every moving part.

## Confidence Assessment

| Area         | Confidence | Notes |
| ------------ | ---------- | ----- |
| Stack        | HIGH       | All versions verified live (crates.io/docs.rs/context7); zero-new-crate verdict grounded in cargo tree |
| Features     | HIGH       | Primary sources read this session (RestTestGen/RESTest/QuickREST/Daikon/Waler/OWASP/PortSwigger) |
| Architecture | HIGH       | Every integration point verified against the working tree (openapi.rs:49, soap.rs:63, mass_assignment.rs, harness doors) |
| Pitfalls     | HIGH       | 8 pitfalls each with warning sign + prevention + phase mapping; 2 items honestly marked [INFERENCE] |

**Overall confidence:** HIGH

### Gaps to Address

- **oas3 schema API exact shape** (field names for exclusive bounds / nullable / oneOf):
  verify at P66 plan time against the vendored crate source.
- **Read-only Firm bar for GET probes:** the witness ladder's read-only form needs a per-class
  definition at P67 plan time (D1 readback witness is the v11.x destructive-tier fork).
- **Surface carrier choice** (additive `declared_invariants` field vs side table): MEDIUM
  confidence recommendation — decide at P65 plan.

## Sources

### Primary (HIGH confidence)
- docs.rs / crates.io — figment 0.10.19, oas3 0.22.0, quick-xml 0.41.0, serde_json (arbitrary_precision absence via cargo tree), rust_decimal 1.42.1
- RestTestGen (Error Tester mutation operators + 2XX-accept oracle), RESTest (OpenAPI+IDL), QuickREST/Schemathesis (PBT boundary coverage), RESTler (InvalidValuesChecker 5XX-only)
- Daikon (SCP 2007) + Waler (inferred-invariant FP filtering) — inference anti-feature evidence
- OWASP WSTG-BUSL-01, PortSwigger business-logic vulnerabilities, CWE-20/1284/681/840, RFC 8259 §6, RFC 9110 §9.2.2, Goldberg 1991, Stripe zero-decimal currency docs

### Secondary (MEDIUM confidence)
- Invicti proof-based scanning (effect-witness analogue)
- nuclei workflow templates (workflow bypass = hand-authored YAML; confirms out-of-scope call)

### Tertiary (LOW confidence)
- 2 [INFERENCE] items in PITFALLS.md (flagged in-file)

---
*Research completed: 2026-07-20*
*Ready for roadmap: yes*
