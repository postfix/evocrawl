---
author: architect
responsible: architect
kind: milestone-audit
milestone: v11.0 — Typed-invariant business-logic detection
verdict: PASS — v11.0 SHIPPED (phases 65-69; all 12 requirements met; independent security review PASSED, 0 findings; default binary byte-unchanged, driver-verified). Milestone-close gate presented to the co-driver.
date: 2026-07-20
grounding: HIGH — system re-read from HEAD (v11 commits d77d688..P69): the four bizlogic oracles src/detect/bizlogic/{numeric_bounds,non_negative,enum_role,cross_field}.rs, the probe engine probe.rs, the exact-decimal dec.rs, the sourcing invariants.rs, the FamilyBudgets budget.rs, the honest_status delegate capability.rs, the Cargo.toml feature graph (bizlogic = inject+proto+proto-openapi+proto-soap, feature-composition only), the output/scan gates — NOT the phase SUMMARYs. Driver-verified at HEAD: default cargo test == 363/0 (byte-unchanged by v11 — 360 at v10 close + 3 default-running gates: 2 P65 + 1 P69 bizlogic_send_monopoly); --features bizlogic == 590/0; combined bizlogic,inject,proto == 590/0; bizlogic_cfg_coverage 2/2; cargo tree -e no-dev default sha256 == a7753795… (byte-identical to P68/v10); clippy lib == HEAD (2 pre-existing, zero new); sec_regression review03 FIRES under test-bypass naming bizlogic/mod.rs:52.
---

# Milestone Audit — EvoCrawl (Rust) v11.0 "Typed-invariant business-logic detection"

## Milestone intent (from PROJECT.md / REQUIREMENTS.md / ROADMAP.md)

Add the business-logic detection family — **typed invariants** — as black-box `Detector`s:
per-endpoint invariants (numeric bounds, non-negative money/quantity, enum/role-gated fields,
cross-field consistency) declared by the user (`--invariants`) or derived from recovered
OpenAPI/SOAP schemas, checked via differential probes over the shipped HTTP + v6/v10-recovered
protocol surface, reusing the v2 detect engine, the one gated `Harness`, and the v5 relational
identities. Off-by-default `bizlogic` feature (feature-composition only — zero new crates);
single-static-musl default byte-unchanged; honest §9.3 coverage + per-family firing negative
control. Risk-first order: foundation (P65) → sourcing (P66) → numeric oracles (P67) →
enum/cross-field (P68) → close (P69). Workflow bypass / source-to-sink / race-TOCTOU explicitly
OUT (co-driver scope lock).

## Refinement check — does the concrete system satisfy the abstract intent?

**Yes.** Verified by a re-read of the shipped code from HEAD + driver-run suites + an independent
source-grounded security pass (not by trusting the phase SUMMARYs):

- **The foundation is real + byte-neutral (P65, BUILD-21).** `bizlogic = ["inject","proto",
  "proto-openapi","proto-soap"]` (feature-composition only — `oas3`/`quick-xml` already optional
  under proto-openapi/proto-soap; zero new crate). The whole `src/detect/bizlogic/**` tree is
  `#[cfg(feature="bizlogic")]`-gated; nothing v11 adds compiles into `default = ["jstier2"]`. The
  `nm` cfg-coverage gate (2/2) asserts the default rlib carries no bizlogic-only symbols;
  `cargo tree -e no-dev` default graph sha256 == `a7753795…` (byte-identical to v10). The
  `honest_status` ADD+DELEGATE to `capability.rs` gives ONE shared impl (bizlogic does NOT pull
  `authvuln`); a golden test asserts authvuln coverage rows are byte-identical before/after.

- **Sourcing is real + honest (P66, BIZLOGIC-01/02/03/08).** `--invariants <path>` JSON
  declarations parse into a typed invariant model (rejected on invalid facets). OpenAPI facets
  thread through `import_spec` (`minimum`/`maximum`/`exclusive_minimum`/`exclusive_maximum`/
  `multiple_of`/`enum_values`/`required`/`pattern`). SOAP/WSDL XSD `xs:restriction` facets extract
  via the XXE-safe `quick-xml` reader (nested cursor state + the 4-level operation→message→part→
  element join for WSDL 1.1 + 2.0). **Anti-inference type-level guard**: trace-inferred
  constraints are non-constructible as probe targets (firing test); neither source ⇒ `Unavailable`,
  never a false clean.

- **The probe engine is real + FP-guarded (P67, BIZLOGIC-04/05).** `differential_probe`: 2 stability
  baselines + 2 DISTINCT breach sentinels, classified by the 4-way acceptance matrix (accepted-both/
  rejected-both/error-both ⇒ silence) + the sentinel-asymmetry guard (two distinct breaches echoing
  identically ⇒ coerced, suppress). Composed over the EXISTING `Harness::inject` door — no new
  `Locus`, no new Harness door. The `dec` module (exact-decimal: sign/digits/scale; never f64)
  compares money/quantity; integer boundary probes are i128-exact (textual).

- **All four families are REAL oracles (P67/P68, BIZLOGIC-04/05/06/07).** Verified by re-reading the
  differential code: numeric-bounds (CWE-1284), non-negative (CWE-681 — the P69 sign-conversion
  re-bind), enum-role (CWE-20 — enum-allowlist + v5 identity differential; single-identity ⇒
  Degraded), cross-field (CWE-20 — solver-free declaration-driven typed-AST eval, i128-exact;
  unparseable ⇒ Unavailable). Each ships a firing negative control asserting probe counts + the
  4-way matrix.

- **Honest output (OUT-14).** The four finding kinds + per-family coverage render across
  JSON/NDJSON/SARIF; CWE-20/1284/681 (**never CWE-840** — verified by the `bizlogic_output` test
  asserting CWE-840 is absent from every format); acceptance-only ⇒ Tentative/Degraded (no Firm
  without the destructive-gated readback — v11.x). The coverage table renders every §9.3 status
  incl. `PolicyBlocked` (money-moving) + `Unassessed` (budget cap) + `DiscoveryOnly`, never silently
  omitted (test-enforced). SARIF derives generically from `Finding.kind`+`cwe` (shipped `rule_for`,
  zero SARIF edits — verified: no `sarif.rs` diff across P65-P69).

- **Safety + determinism (SEC-13, BUILD-22).** Deterministic self-identifying sentinels (fixed exact
  values + `AtomicUsize`; never RNG-derived, never captured secrets); the `sec13_server_secret_
  never_reaches_output` hygiene test proves no captured secret/PII leaks into any output. Money-
  moving endpoints stay `PolicyBlocked` unless user-declared. The path-aware `sec_regression`
  tripwire covers `bizlogic/**` by relative path + the per-module `_bizlogic_bypass_direct_send`
  control FIRES under `test-bypass` (dedicated `bizlogic_send_monopoly.rs` grandchild proof + the
  global `review03` fire naming `bizlogic/mod.rs:52`). `bizlogic::FamilyBudgets` is a SEPARATE
  struct (v7/v9 budget lists byte-unchanged); witness readbacks rate-limited. Net-free fixtures.

## Requirements (12/12)

BUILD-21 (P65, re-verified P69) · BIZLOGIC-01/02/03/08 (P66) · BIZLOGIC-04/05 (P67) ·
BIZLOGIC-06/07 (P68) · OUT-14/SEC-13/BUILD-22 (P69). All met with firing negative controls.

## Security review

`SECURITY-REVIEW-v11.md` — independent pass, **PASS** (0 Critical/High/Medium/Low/Info). The bizlogic
tree adds zero egress surface (no new send token, no new door, no new crate, no new `Locus`). The
only P69 code change is the CWE-681 re-bind (a 3-line output-honesty correction).

## Measurability

`debt query` = 0. `measure refusal-rate`: 40+ gates across 5 phases, 0 material findings, 0
refusals. Autonomous run (P65-P69, 0 escalations; the CWE-681 re-bind + the cross-field solver fork
were resolved in-band).

## Close decision

Presented to the co-driver at the milestone-close gate (autonomous run: P69 + close; security
review approved and run; 0 findings).

## Deferred beyond v11.0 (honest)

Firm-witness persistence readback behind `--allow-destructive` + cleanup (v11.x — promotes
acceptance findings to Firm); decimal-multiplication families needing `rust_decimal`; workflow
bypass / source-to-sink chains / race-TOCTOU (the rest of the business-logic cluster — co-driver
scoped v11.0 to typed invariants only); protocol-general invariants over gRPC-Web/AsyncAPI bodies
(protobuf-field blocked by the no-descriptor honesty constraint); inference-as-suggestions
(Daikon-style, user-reviewed, v12+).
