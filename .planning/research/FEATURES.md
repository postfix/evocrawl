# v11.0 Research — FEATURES dimension: how typed-invariant business-logic detection works black-box

**Project:** EvoCrawl (Rust DAST security web crawler/scanner)
**Milestone:** v11.0 — typed-invariant business-logic detection (numeric bounds, non-negative money/quantity, enum/role-gated fields, cross-field consistency) via differential black-box probes
**Dimension:** FEATURES — how DAST/API-testing tools detect business-logic / invariant violations black-box; table stakes vs differentiators vs anti-features for a black-box single-binary DAST
**Researched:** 2026-07-20
**Confidence:** HIGH (tool oracles + internal seams verified against primary sources/shipped code this session) — with two named MEDIUM forks (role-gated differential severity, cross-field consistency without a solver)

---

## Executive Summary

**The industry consensus is that business-logic flaws are the least automatable vuln class — and the consensus is half right.** PortSwigger states logic flaws "often [require] human knowledge, such as an understanding of the business domain … [which] makes them difficult to detect using automated vulnerability scanners" (PortSwigger Web Security Academy, primary). MITRE CWE-840 says they "can be difficult to find automatically, since they typically involve legitimate use of the application's functionality" — and marks CWE-840 mapping **PROHIBITED** (it's a category, not a weakness). OWASP WSTG §4.10 is a *manual* methodology (10 hand-executed test areas). Felmetsger et al. (USENIX Sec 2010, "Waler") explain *why*: logic vulns lack "a concise and general specification … independent of the application logic" — unlike XSS/SQLi, whose source/sink/sanitizer shape is app-independent.

**The exception — and the v11.0 scope — is the typed-invariant subclass.** Felmetsger's own taxonomy splits vulns into (1) app-independent (XSS/SQLi-like, automatable) and (2) app-specific logic. Typed invariants (numeric bounds, enum membership, non-negative quantity, required fields) straddle the line: the *invariant values* are app-specific, but the *oracle shape* is app-independent — "a value the API's own contract forbids was accepted." That is exactly what the mature black-box REST-testing literature already operationalizes:

- **RestTestGen** (Corradini et al., ICSME 2022): an **Error Tester** mutates valid requests to violate spec constraints (MissingRequired, WrongInputType, ConstraintViolation) and its **Error Status Code Oracle** classifies *2XX acceptance of the mutated request as FAIL*, 4XX as PASS, 5XX as FAIL. This is the acceptance oracle in its purest shipped form.
- **RESTest** (Martin-Lopez et al., ISA group): constraint-based testing from OpenAPI + **IDL inter-parameter dependencies** (Choco CSP solver), generating *valid vs intentionally faulty* test cases and classifying nominal/faulty results; faulty-accepted is the signal.
- **QuickREST** (Karlsson et al., ICST 2020): property-based tests generated from OpenAPI where the spec is "a source of validation for results (i.e., as test oracles)"; finds "misalignment of specification and implementation."
- **Schemathesis**: 4-phase generation (Examples → **Coverage** → Fuzzing → Stateful); the Coverage phase "exhaustively cover[s] boundary values for every constraint" (`minLength: 2, maxLength: 10` ⇒ lengths 1,2,3,9,10,11); positive+negative modes both on by default.
- **RESTler** (Microsoft, ICSE 2019+): stateful fuzzing with producer-consumer inference; its (experimental) **InvalidValuesChecker** fuzzes per-type invalid values parameter-by-parameter — but its oracle is "all 5xx are bugs," i.e. robustness, not invariant violation.

**Daikon-style inference is NOT the black-box answer.** Daikon (Ernst et al., SCP 2007) infers "likely invariants … true over the observed executions" from in-process variable traces (C/C++/Java/Perl front-ends via instrumentation). Waler (the only work applying it to web-app logic) needed *code-level* filters (program-check "clues" + model checking) because naive acceptance of inferred invariants "leads to an unacceptably large number of false positives … limited variety of the input data frequently leads to … spurious invariants," and explicitly notes normal-behavior traces "cannot be gathered using automatic-crawling tools." A black-box DAST has neither in-process traces nor code clues → inferred-invariant violation-firing is an FP factory. **Anti-feature.**

**The acceptance-vs-reflection witness split is the correctness crux, and EvoCrawl already owns the pattern.** HTTP 2XX on a constraint-violating request is *necessary but not sufficient*: apps return 200-with-error-body, silently clamp values, or echo-but-ignore. RestTestGen's oracle treats 4XX as PASS and 5XX as FAIL but 2XX as the violation signal *only* — it cannot see silent acceptance. EvoCrawl's v9 mass-assignment honesty contract is the stronger pattern: echo/reflection alone ⇒ `Degraded`; a **readback showing the attacker-set value persisted** ⇒ `Firm` (`src/detect/authvuln/mass_assignment.rs:11-15`). The same ladder exists in v2/v5 IDOR (userC noise-subtraction + enforcement witness ⇒ High/Firm, else Medium/Tentative, `src/detect/idor.rs:620-622`) and in the honest-status function (observational ⇒ `Degraded`, never `Supported`, `src/detect/authvuln/coverage.rs:19-22,35-38`). v11.0's "no High on reflection alone" is therefore not new machinery — it's a third application of a shipped contract.

**Verdict for a black-box single-binary DAST:** table stakes = spec/declaration-sourced invariants + boundary corpus + differential acceptance oracle through the one gated Harness + honest `Unavailable`; differentiators = effect-witness (readback) promotion, role-gated field differential on the v5 identities, protocol-general invariants (SOAP/gRPC-Web/AsyncAPI); anti-features = Daikon-over-traffic inference, "5XX=bug" oracles, unbounded PBT campaigns, workflow bypass (explicitly out of v11 scope), CWE-840 bindings.

---

## Method

Every external claim is cited to a primary source read this session (papers: Daikon SCP 2007 abstract + Waler USENIX 2010 full text + RestTestGen ICSME 2022 full text + QuickREST arXiv abstract; docs: RESTler README+Checkers.md, Schemathesis data-generation doc, MITRE CWE-840/CWE-20/CWE-1284, PortSwigger logic-flaws, OWASP WSTG §4.10, nuclei docs). Internal seams are code-grounded (`file:line`, grepped this session). Confidence per row: HIGH = primary-source verified; MEDIUM = primary source + judgment; LOW = inference (marked).

Key internal facts verified this session:
- `src/protocol/openapi.rs` contains **no** `minimum`/`maximum`/`enum`/`minLength` extraction today (grep, zero matches) — spec-derived invariant extraction is genuinely NEW work, not reuse.
- The v9 effect-witness contract: `src/detect/authvuln/mass_assignment.rs:11-15` (echo ⇒ `Degraded`; readback persistence ⇒ `Firm`).
- The honest-status function: `src/detect/authvuln/coverage.rs:16-38` (`Unavailable`/`PolicyBlocked`/`Degraded`/`Supported` precedence).
- 7-status lattice: `src/capability.rs` (`Supported/DiscoveryOnly/Degraded/PolicyBlocked/Unavailable/NotObserved/Unassessed`).
- v5 relational identities: `src/relation.rs:46-49` (`RelationAttrs`), `src/detect/idor.rs:132-135` (`IdentityRelation`), triad witness `idor.rs:620-622`.
- Harness identities/doors: `src/detect/harness.rs:30-33` (`Identity`), v7 differential precedent `src/detect/nosqli.rs:220-221` ($eq preserve/break stability-baselined differential ⇒ Firm).

---

## Feature Landscape

### Table Stakes (the family is incomplete without these)

| # | Feature | Why expected (source) | Complexity | Dependencies on existing EvoCrawl subsystems |
|---|---|---|---|---|
| T1 | **Spec-derived invariant extraction** — OpenAPI `minimum`/`maximum`/`minLength`/`maxLength`/`enum`/`required`/`type` (+ pattern) parsed into per-endpoint, per-parameter invariant facts | Every spec-driven tool does this first (RESTest/RestTestGen/QuickREST/Schemathesis/RESTler all start from OpenAPI constraints) | MEDIUM | v6 `OpenApiAdapter` (`src/protocol/openapi.rs`) — **constraint extraction does not exist today** (grep-verified); extends `RecoveredOperation` (`src/protocol/mod.rs:142`) with constraint metadata. Also SOAP/WSDL schema constraints via v10 `proto-soap` (XSD min/max/enumeration). |
| T2 | **User-declared invariants** — config/CLI declarations (`param: price, invariant: >= 0, <= 10000`) per endpoint, for spec-free targets | PROJECT.md v11 goal ("user-declared per-endpoint invariants (config/CLI)"); RESTest's IDL shows the declaration-driven path works where specs are thin | LOW | CLI/config plumbing (`src/cli.rs` precedent: `--idor-userc-auth-bearer` style flags, `cli.rs:478-482`); no engine change. |
| T3 | **Deterministic boundary corpus** — per constraint: `min-1`, `min`, `max`, `max+1`, `0`, `-1`, empty, type-flip, enum-out-of-set | Schemathesis Coverage phase ("exhaustively cover boundary values for every constraint": lengths 1,2,3,9,10,11 for min2/max10); RestTestGen ConstraintViolation mutation operator | LOW | None new — pure value synthesis, deterministic (seeded-RNG determinism invariant). Bounded count per parameter (budget-friendly). |
| T4 | **Baseline + differential acceptance oracle** — in-bounds baseline first; violation probe second; finding iff *violation accepted while baseline behaves*; accepted-both / rejected-both / error-both ⇒ no finding | RestTestGen Error Status Code Oracle (2XX-on-mutated = FAIL; 4XX = PASS) + PROJECT.md's FP-guard clause; v7 nosqli preserve/break differential precedent (`nosqli.rs:220-221`) | MEDIUM | The one gated `Harness` (send chokepoint; extend-never-bypass); v2 detect engine's `Detector` contract; response-similarity diff machinery from `idor.rs` (SIMILARITY_THRESHOLD, `idor.rs:51-53`) to detect silent-clamp / 200-with-error-body. |
| T5 | **Honest `Unavailable` when no spec AND no declaration** — never a false clean | PROJECT.md ("honest `Unavailable` when neither a spec nor a declaration exists"); `capability.rs` absence-is-a-status contract; `authvuln/coverage.rs:32` (`precondition_absent ⇒ Unavailable`) | LOW | `src/capability.rs` lattice + per-family `FamilyCoverage` rows (shipped pattern in every v7–v10 family). |
| T6 | **Read-safe default: GET/query probes fire; state-mutating invariant probes (PUT/POST/DELETE writes) are `PolicyBlocked` behind the destructive gate** | PROJECT.md per-family read-safe decision; CSRF/mass-assignment precedent (`csrf.rs:18-19`, `authvuln/coverage.rs:17-18`: destructive confirm ⇒ `PolicyBlocked`) | LOW | Existing method+destructive gate in the Harness (gate 2); no new door. |
| T7 | **CWE bindings from the CWE-20 family — never CWE-840** — CWE-20 (Improper Input Validation) top binding; CWE-1284 (Improper Validation of Specified Quantity in Input) for money/quantity/bounds; CWE-1287 (type) for type-flip | MITRE marks CWE-840 mapping **PROHIBITED** ("Category, Frequent Misuse"); CWE-1284 exists and is referenced from the CWE-20 page (curl-verified) | LOW | `findings.rs` CWE field (shipped: `cwe: Some(915)` etc.); SARIF/NDJSON emitters. |
| T8 | **Per-family firing negative control + per-family coverage table** | Held invariant since v7 (every family ships a firing negative control); `authvuln/coverage.rs` is the pattern | LOW | Existing test harness + `FamilyCoverage`. |

### Differentiators (competitive advantage — where EvoCrawl beats the literature tools)

| # | Feature | Value proposition | Complexity | Dependencies |
|---|---|---|---|---|
| D1 | **Effect witness: readback/persistence promotion** — a Firm invariant finding requires proof the violating value took effect (readback GET after write; response-field differential after create), not just 2XX. Reflection/echo-only ⇒ `Degraded` | **No competitor does this.** RestTestGen's oracle stops at status code; Schemathesis/RESTler at status+schema. The 2XX-acceptance oracle's known blind spot is silent-accept (200 + error body, clamped value, echo-but-ignore). EvoCrawl's shipped mass-assignment readback contract (`mass_assignment.rs:11-15`) is exactly the fix, reused | MEDIUM-HIGH | Readback door + `Location` resolution (shipped in mass_assignment); response-similarity diff (`idor.rs:51-53`); the `Confidence::{Firm,Tentative}` enum (`findings.rs:18-21`). |
| D2 | **Role-gated field differential** — same field/value sent as role-A vs role-B identity; accepted-for-low-role but declared role-gated ⇒ finding. Targets enum/role-gated fields (e.g. `discount_tier: platinum` as a low-role user) | Combines typed invariants with the v5 relational identities — a cross no REST-testing tool attempts (they're single-principal). Directly extends the v5 relational-authz matrix concept into the invariant family | MEDIUM | v5 `RelationAttrs`/`RelationClass` (`relation.rs:46-49`), `Identity` (`harness.rs:30-33`), IDOR triad witness machinery (`idor.rs:104-111,620-622`), CLI identity flags (`cli.rs:478-482`). |
| D3 | **Cross-field consistency invariants (declaration-driven, no solver)** — user-declared relations (`total == price*qty`, `start < end`, `country IN ship_to_list`); probe mutates one field of the relation and checks acceptance | RESTest proves inter-parameter dependencies are the high-value seam (IDL + Choco CSP). But a CSP solver is a heavy dependency; declaration-driven probing (mutate-one-field, keep others valid) gets the FP-guarded 80% with zero solver. **Fork: MEDIUM confidence on FP rate without solver-based witness generation** | MEDIUM-HIGH | T2 declaration plumbing; T4 differential oracle; multi-parameter request synth (form/JSON loci through the one Harness). |
| D4 | **Money/quantity naming-heuristic invariants (Tentative-only)** — no spec, no declaration, but parameter named `price|amount|total|quantity|qty|count|balance` ⇒ probe `-1`/overflow as **Tentative** (never Firm without declaration) | Covers the common real-world class (negative-price, quantity-overflow) where specs are absent; Segura et al.'s metamorphic-testing work (TSE 2018) shows relation-shaped probes find real bugs without full specs. Honesty contract keeps it from being an FP hose | MEDIUM | T3 corpus; T4 oracle; confidence enum. Must respect T5 (absence ⇒ heuristic rows report as a *separate* heuristic coverage row, never `Supported`). |
| D5 | **Protocol-general invariants** — the same oracle over recovered SOAP params, gRPC-Web message fields (when descriptors exist), AsyncAPI HTTP/WS channel payloads | The v6/v10 adapter fleet makes invariants protocol-agnostic for free — RESTest/RestTestGen/Schemathesis are REST-only; no tool covers SOAP/gRPC-Web invariant probing | MEDIUM | v6 `ProtocolAdapter` contract (v10 FEATURES, `mod.rs:161-225`); v10 SOAP/gRPC-Web/AsyncAPI adapters; note gRPC-Web stays `Degraded` without descriptors (v10 honesty). |
| D6 | **Metamorphic-relation probes (Segura et al.)** — response-invariance MRs: an out-of-bounds optional filter must not change a successful result; a duplicated idempotent parameter must not change the response | Metamorphic relations are the academic answer to "no oracle" (Segura et al., TSE 44(11):1083-1099, 2018 — cited in RestTestGen's related work). High value, but relation definition per endpoint is research-grade machinery | HIGH | T4 differential core; defer to v11.x/v12. |

### Anti-Features (commonly requested, often problematic)

| Feature | Why requested | Why problematic | Alternative |
|---|---|---|---|
| **Daikon-style invariant inference over observed HTTP traffic** (learn "likely invariants" from crawled values, then fire on violations) | Removes the spec/declaration requirement; sounds like "AI finding logic bugs" | **FP factory, proven.** Waler: naive acceptance of inferred invariants "leads to an unacceptably large number of false positives"; spurious invariants arise from limited input variety; Waler needed *in-process traces + code-level check clues + model checking* to filter — none exist black-box. Waler also notes normal-behavior traces "cannot be gathered using automatic-crawling tools." Violating the honest-coverage invariant by construction | Honest `Unavailable` (T5) + user declarations (T2). Optionally: inference as **suggestions** printed for human confirmation — never auto-fired, never a finding. Defer even that past v11. |
| **"5XX = bug" as the invariant oracle** (RESTler's primary oracle) | Simple, finds crashes | Crash-oracle ≠ business-logic oracle; conflates robustness with invariant violation; EvoCrawl already covers error-disclosure via the SQLi error oracle (v7). Adds noise, not signal | T4 acceptance-differential; keep 5XX as *evidence enrichment* on a finding, never the trigger. |
| **Unbounded property-based fuzzing campaigns** (full Schemathesis/QuickREST-style random generation) | "Just fuzz everything, Hypothesis-style" | Send-budget hostile; destructive on write ops; non-deterministic (violates seeded-RNG determinism invariant); single-binary DAST is not a CI test runner | T3 deterministic bounded boundary corpus through the existing budget gate. |
| **Workflow bypass / step-skip / replay** (WSTG 4.10.6; nuclei workflow templates) | The other half of CWE-840 (CWE-841 Improper Enforcement of Behavioral Workflow) | Needs a state machine of the app — explicitly scoped OUT of v11.0 by co-driver call (PROJECT.md). Nuclei does it via *hand-authored per-app YAML workflows* — that's a template library, not detection | Defer to a future milestone; v11 ships typed invariants only. |
| **Auto-firing write-op invariant probes without the destructive gate** (RESTest error-testing POSTs) | Higher witness yield (D1 readback needs a write) | Violates the read-safe/non-destructive invariant; mass-assignment/CSRF precedent is `PolicyBlocked` (`csrf.rs:18-19`) | T6: probe-only default; opt-in destructive tier with cleanup, decided per family at phase-discuss (PROJECT.md). |
| **CWE-840 finding bindings** | It's literally named "Business Logic Errors" | MITRE: usage **PROHIBITED** ("Category, Frequent Misuse"); consumers' CWE tooling rejects category mappings | T7: CWE-20 / CWE-1284 / CWE-1287 / CWE-190 bindings. |

---

## Feature Dependencies

```
T4 differential acceptance oracle
    └──requires──> T1 spec-derived extraction (or) T2 user declarations
    │                  └──requires──> v6 OpenApiAdapter constraint parse (NEW — absent today)
    └──requires──> T3 boundary corpus
    └──requires──> one gated Harness doors (shipped)

D1 effect witness ──enhances──> T4 (promotes Degraded→Firm)
    └──requires──> write path (T6 destructive gate) + readback door (shipped in mass_assignment)

D2 role-gated differential ──requires──> v5 RelationAttrs/Identity + T4
D3 cross-field consistency ──requires──> T2 + T4
D4 naming heuristics ──requires──> T3 + T4; ──conflicts──> T5 unless reported as a separate heuristic row
D5 protocol-general ──requires──> v10 adapters + T1 (per-protocol constraint parse)

Daikon-inference ──conflicts──> honest-coverage invariant (capability.rs)
Unbounded PBT ──conflicts──> send budget + determinism invariants
```

### Dependency Notes

- **T4 requires T1-or-T2:** an oracle is meaningless without an invariant source; the "accepted invalid input" signal is defined relative to a declared/spec'd constraint. This is the entire lesson of the REST-testing literature (every tool is spec-first) and of PROJECT.md's `Unavailable` clause.
- **D1 enhances T4:** the acceptance oracle alone caps at `Degraded` (2XX ≠ effect); the witness promotes to `Firm`. Mirrors mass-assignment exactly.
- **D2 requires v5 identities:** role-gating is a *relational* property; without two identities it degenerates to T4 with extra sends.
- **D4 conflicts with T5 unless namespaced:** heuristic probing on spec-free endpoints must not masquerade as sourced coverage — separate coverage row or it breaks "never a false clean."

---

## MVP Definition

### Launch With (v11.0) — the typed-invariant core

- [ ] T1 spec-derived invariant extraction (OpenAPI ≥ v6 surface; SOAP XSD if cheap) — the primary source
- [ ] T2 user-declared invariants — the spec-free fallback
- [ ] T3 deterministic boundary corpus
- [ ] T4 baseline + differential acceptance oracle with FP guards (accepted-both/rejected-both/error-both ⇒ no finding; 200-with-error-body similarity check)
- [ ] T5 honest `Unavailable`; T6 read-safe default; T7 CWE-20-family bindings; T8 negative control
- [ ] D1 effect witness **in its read-only form**: response-field differential evidence on probe responses (no write) ⇒ Tentative→Firm promotion where observable without a write

### Add After Validation (v11.x)

- [ ] D1 full readback witness (write+GET) behind the destructive gate — trigger: T4 ships and the Degraded-ceiling rate on write endpoints justifies it
- [ ] D2 role-gated field differential — trigger: v5 identities present in real targets; MEDIUM confidence on severity calibration
- [ ] D4 money/quantity heuristics (Tentative-only) — trigger: measured FP rate on the spec-free corpus
- [ ] D5 protocol-general invariants — trigger: v10 adapters see real recovered surface with constraints

### Future Consideration (v12+)

- [ ] D6 metamorphic-relation probes — needs per-endpoint relation machinery
- [ ] Inferred-invariant *suggestions* (human-confirmed only) — never auto-fired
- [ ] Workflow bypass / behavioral-workflow (CWE-841) — needs app state machine; the rest of the business-logic cluster

## Feature Prioritization Matrix

| Feature | User value | Impl. cost | Priority |
|---|---|---|---|
| T1 spec-derived extraction | HIGH | MEDIUM | P1 |
| T2 user declarations | HIGH | LOW | P1 |
| T3 boundary corpus | HIGH | LOW | P1 |
| T4 differential acceptance oracle | HIGH | MEDIUM | P1 |
| T5/T6/T7/T8 honesty + safety + bindings + controls | HIGH | LOW | P1 |
| D1 effect witness | HIGH | MEDIUM-HIGH | P1 (read-only form) / P2 (readback) |
| D2 role-gated differential | MEDIUM-HIGH | MEDIUM | P2 |
| D3 cross-field consistency | MEDIUM | MEDIUM-HIGH | P2 |
| D4 naming heuristics | MEDIUM | MEDIUM | P3 |
| D5 protocol-general | MEDIUM | MEDIUM | P3 |
| D6 metamorphic relations | MEDIUM | HIGH | P3 |

## Competitor Feature Analysis

| Capability | RESTest | RestTestGen | QuickREST / Schemathesis | RESTler | Burp / ZAP / nuclei | **EvoCrawl v11 approach** |
|---|---|---|---|---|---|---|
| Invariant source | OpenAPI + IDL deps (CSP solver) | OpenAPI (+ tolerant parser) | OpenAPI | OpenAPI (+ producer-consumer inference) | none (manual / hand-authored templates) | recovered OpenAPI/SOAP specs + user declarations; honest `Unavailable` otherwise |
| Invalid-value generation | constraint-solver valid+faulty | mutation ops (MissingRequired, WrongType, ConstraintViolation) | boundary coverage + random (Hypothesis) | per-type invalid dictionary (experimental checker) | manual | deterministic bounded boundary corpus (T3) |
| Oracle | nominal-vs-faulty + 5XX | **2XX-accept = FAIL; 4XX = PASS; 5XX = FAIL** | spec-as-oracle (status + schema conformance) | 5XX = bug; checkers | manual eyeball / template matchers | **differential acceptance + baseline gate + effect witness (D1)** — strictly stronger than status-only |
| Effect/persistence witness | no | no | no | no (UseAfterFree is lifecycle, not invariant) | no | **yes (mass-assignment readback pattern reused)** |
| Role/identity dimension | no | no | no | namespace checker (authz, not invariants) | manual | v5 relational identities (D2) |
| Honesty when no spec | n/a (spec required) | n/a (spec required) | n/a (spec required) | n/a (spec required) | n/a | **`Unavailable`, never false clean (T5)** |
| Protocols | REST | REST | REST/GraphQL | REST | HTTP | REST + SOAP + gRPC-Web + AsyncAPI (D5, via v6/v10 adapters) |

## Key open forks (for discuss-phase)

1. **D3 without a solver:** declaration-driven cross-field probes are cheap but each probe is one mutation of a valid request — FP risk if the app accepts-and-clamps silently. MEDIUM confidence; the D1 witness is the mitigation. Decide whether D3 is v11.0 or v11.x.
2. **D4 heuristics vs T5:** naming-based probing on spec-free endpoints is the one place "never a false clean" and "don't be an FP hose" are in tension. Recommendation: Tentative-only + separate coverage row, or defer.
3. **D1 readback tier:** full persistence witness needs a write ⇒ destructive ⇒ `PolicyBlocked` default. v11.0 ships the read-only witness; the destructive tier is a per-family phase-discuss decision per PROJECT.md.

---

## Sources

### Primary (read in full/official form this session — HIGH confidence)

- **RestTestGen:** Corradini, Zampieri, Pasqua, Ceccato, "RestTestGen: An Extensible Framework for Automated Black-box Testing of RESTful APIs," ICSME 2022 (profs.scienze.univr.it/~ceccato/papers/2022/icsme2022.pdf) — Error Tester mutation operators (MissingRequired, WrongInputType, ConstraintViolation); Error Status Code Oracle (4XX PASS / 2XX FAIL / 5XX FAIL); ODG producer-consumer; Status Code + Schema Validation oracles. **Verified full text.**
- **Daikon:** Ernst et al., "The Daikon system for dynamic detection of likely invariants," SCP 69(1-3):35-45, 2007 (homes.cs.washington.edu/~mernst/pubs/daikon-tool-scp2007-abstract.html) — likely invariants from observed executions; C/C++/Java/Perl front-ends; "machine learning technique." **Verified abstract.**
- **Waler:** Felmetsger, Cavedon, Kruegel, Vigna, "Toward Automated Detection of Logic Vulnerabilities in Web Applications," USENIX Security 2010 (usenix.org/legacy/events/sec10/tech/full_papers/Felmetsger.pdf) — Daikon-over-servlet-traces + model checking; spurious-invariant FP explosion + code-clue filtering; crawlers can't gather normal behavior; Chicory/Tomcat instrumentation (grey-box). **Verified full text.**
- **QuickREST:** Karlsson, Causevic, Sundmark, ICST 2020, arXiv:1912.09686 — property-based test generation from OpenAPI; spec as test oracle; spec/implementation misalignment. **Verified abstract.**
- **RESTest:** github.com/isa-group/RESTest README + ICST 2021 paper abstract — model-based from OAS; IDL inter-parameter dependencies; Choco CSP solver; valid vs faulty test cases; 5XX + nominal/faulty oracles. **Verified README + abstract.**
- **RESTler:** github.com/microsoft/restler-fuzzer README + docs/user-guide/Checkers.md — "first stateful REST API fuzzing tool"; InvalidValuesChecker (experimental, per-type invalid values, "all 5xx errors are reported as bugs"); checker model. **Verified.**
- **Schemathesis:** schemathesis.readthedocs.io/en/stable/explanations/data-generation/ — 4 phases (Examples/Coverage/Fuzzing/Stateful); Coverage = boundary values per constraint; positive+negative default; Hypothesis shrinking. **Verified.**
- **MITRE CWE-840** (cwe.mitre.org/data/definitions/840.html) — Business Logic Errors category; "difficult to find automatically"; mapping PROHIBITED; members CWE-841/837/770/639. **Verified.**
- **MITRE CWE-20 / CWE-1284** (cwe.mitre.org/data/definitions/20.html, /1284.html) — Improper Input Validation; CWE-1284 Improper Validation of Specified Quantity in Input exists and is referenced from the CWE-20 page. **Verified.**
- **PortSwigger Web Security Academy** (portswigger.net/web-security/logic-flaws) — logic flaws need human/domain knowledge; "difficult to detect using automated vulnerability scanners." **Verified.**
- **OWASP WSTG §4.10** — business-logic testing is a 10-area *manual* methodology (data validation, forge requests, integrity checks, process timing, function-use limits, workflow circumvention, misuse defenses, upload abuses). **Verified.**
- **nuclei:** docs.projectdiscovery.io/templates/workflows/overview + templating guide — hand-authored YAML templates with extractors/cookie-reuse/request-condition chaining; no invariant detection. **Verified (search snippets + docs index).**

### Secondary (MEDIUM confidence)

- Segura et al., "Metamorphic testing of RESTful web APIs," IEEE TSE 44(11):1083-1099, 2018 — cited via RestTestGen's related work ([13]); metamorphic relations as oracle patterns. Not re-read in full this session.
- APIsec blog "Burp vs ZAP" — ZAP "lacks automation for business logic testing at scale" (vendor blog; corroborates the primary PortSwigger/MITRE/manual-template picture).

### Code-grounded seams (verified this session)

- `src/protocol/openapi.rs` — no min/max/enum/minLength extraction today (grep zero matches) ⇒ T1 is new parse work.
- `src/detect/authvuln/mass_assignment.rs:11-15` — echo ⇒ `Degraded`, readback persistence ⇒ `Firm` (the D1 pattern, shipped).
- `src/detect/authvuln/coverage.rs:16-38` — honest-status precedence (`Unavailable` > `PolicyBlocked` > `Degraded` > `Supported`/`NotObserved`).
- `src/detect/idor.rs:51-53,104-111,620-622` — similarity thresholds, userC triad, enforcement-witness honesty contract.
- `src/detect/nosqli.rs:220-221` — stability-baselined preserve/break differential ⇒ Firm (v7 differential precedent).
- `src/relation.rs:46-49`, `src/detect/harness.rs:30-33`, `src/cli.rs:478-482` — v5 relational identities, Harness `Identity`, CLI identity-flag precedent.
- `src/capability.rs` — 7-status lattice; `src/detect/findings.rs:18-21` — `Confidence::{Firm,Tentative}`.

---
*Research completed: 2026-07-20 — FEATURES dimension for v11.0*
