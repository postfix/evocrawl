---
author: architect
responsible: architect
kind: milestone-audit
milestone: v12.0 — Multi-step business-logic (workflow bypass + source-to-sink)
verdict: PASS — v12.0 SHIPPED (phases 70–73; all 12 requirements met; independent security review PASSED, 0 findings; default binary byte-unchanged, driver-verified). Milestone-close gate presented to the co-driver.
date: 2026-07-21
grounding: HIGH — system re-read from HEAD (v12 commits c14ca5c..P73): the multistep module tree (budget/coverage/reserved/mod/flows/workflow/chain), the Harness::replay_flow orchestrator, the TaintChainRegistry + drain_and_correlate_chains, the capability.rs honest_status delegate, the Cargo.toml feature graph (multistep = bizlogic+authvuln, feature-composition only), the output/scan gates, and the P73 tests — NOT the phase SUMMARYs. Driver-verified at HEAD: default cargo test == 367/0 (byte-unchanged: v11 363 + P70 workflow_phase invariant + P70 cfg-coverage + P73 multistep_send_monopoly); --features multistep == 702/0; combined multistep,bizlogic,authvuln == 702/0; multistep_cfg_coverage 2/2; cargo tree -e no-dev default sha256 == a7753795…; clippy == HEAD (3 pre-existing warnings); sec_regression fires under test-bypass (naming multistep/mod.rs:58); banned-dep-gate.sh includes --features multistep and passes.
---

# Milestone Audit — EvoCrawl (Rust) v12.0 "Multi-step business-logic"

## Milestone intent (from PROJECT.md / REQUIREMENTS.md / ROADMAP.md)

Add the two remaining state-aware business-logic families — **workflow bypass** (step skip/
replay/reorder, step-state confusion) and **source-to-sink chains** (stored input reaching non-XSS
sinks on a later request) — as black-box `Detector`s over the shipped HTTP + v6/v10/v11 surface,
reusing the v2 detect engine, the one gated `Harness`, the v5 relational identities + `ControlState`,
the v2 stored-XSS plant→observe discipline, and the v8 `MintedToken`/`PendingRegistry` correlation
discipline. Read-safe approach resolved per family at phase-discuss (probe-only vs opt-in destructive
tier, recorded in CONTEXT). Off-by-default `multistep = ["bizlogic","authvuln"]` feature; **zero new
crates in any graph**; single-static-musl default byte-unchanged; honest §9.3 coverage + per-family
firing negative control. Race/TOCTOU explicitly OUT. CWE-840 PROHIBITED (MITRE category); bind
CWE-841/837 + 89/78/918/601/639 only.

## Refinement check — does the concrete system satisfy the abstract intent?

**Yes.** Verified by a re-read of the shipped code from HEAD + driver-run suites + an independent
source-grounded security pass (not by trusting the phase SUMMARYs):

### Foundation is real + byte-neutral (P70, BUILD-23)

- `multistep = ["bizlogic","authvuln"]` (feature-composition only — zero new dep declarations;
  the multistep graph is the union of already-shipped bizlogic + authvuln graphs).
- The whole `src/detect/multistep/**` tree is `#[cfg(feature="multistep")]`-gated; nothing v12 adds
  compiles into `default = ["jstier2"]`. The `nm` cfg-coverage gate (`multistep_cfg_coverage` 2/2)
  asserts the default rlib carries no multistep-only symbols.
- `cargo tree -e no-dev` default graph sha256 == `a7753795…` (byte-identical to v10/v11).
- The `honest_status` ADD+DELEGATE to `capability.rs` gives ONE shared impl (multistep does NOT pull
  `authvuln` or `bizlogic` for the coverage decision).

### Workflow bypass is real + effect-witnessed (P71, MULTISTEP-01/03/04/07)

- `--flows <path>` JSON declarations parse into a typed `DeclaredFlow` model with `source: Declared`
  (provenance honesty: the JSON IS the declaration). Invalid declarations are rejected with a clear
  `ParseError`, never silently dropped.
- The `WorkflowBypassDetector` probes three step-order violations: SKIP (CWE-841), REPLAY (CWE-837),
  REORDER (CWE-841). Privileged-step probes ride the EXISTING `Harness::inject` door with the
  baseline-authenticated identity.
- Effect-witness ladder mirrors the v9 mass-assignment + v11 invariant honesty contracts:
  - rejected ⇒ no finding
  - accepted without witness ⇒ Tentative, `cwe: None`
  - accepted + witness readback, marker not found ⇒ Degraded
  - accepted + witness, marker found ⇒ Firm, `cwe: Some(841/837)`
- The new `Harness::replay_flow` is an auth-transition-only orchestrator that routes a GET login page
  and a POST credentials step through the existing `inject_as_gated` chokepoint (scope → method →
  destructive → budget → rate). It is NOT used for privileged-step probes; those still use the
  baseline identity.
- State-changing (POST/PUT/PATCH/DELETE) workflow probes are method-gated ⇒ `PolicyBlocked` without
  `--allow-destructive`.

### Source-to-sink chains are real + execution-witnessed (P72, MULTISTEP-05/06)

- The `ChainDetector` plants a run-scoped unguessable sentinel via `TaintGen::next_marker(family)`
  (seeded `ChaCha8Rng`) at a source endpoint through the EXISTING `Harness::inject` door.
- Records a `PendingChain` in the `TaintChainRegistry` (`DashMap` + `take`-on-correlate dedup, sibling
  to `oast/pending.rs`; NOT `MintedToken`, NOT `drain_and_correlate` per
  `[RT:taintchainregistry-mintedtoken-mismatch]`).
- Observes the sink endpoint on a later request via `Harness::observe` (GET-only, rate-limited by the
  reserved `witness_budget`).
- Correlates marker surfacing; per-class execution witness for Firm:
  - SQLi (CWE-89): DBMS error fingerprint
  - cmdi (CWE-78): arithmetic canary
  - SSRF (CWE-918): HTTP callback
  - redirect (CWE-601): off-origin `Location`
  - authz (CWE-639): privilege-boundary crossing
- Reflection-only / marker surfaced without execution witness ⇒ Degraded, `cwe: None`.
- Mutating-source chain plants (POST/PUT/PATCH/DELETE) are method-gated ⇒ `PolicyBlocked` without
  `--allow-destructive`.
- The `chain-xss` class is dropped as a finding kind: the v2 stored-XSS detector owns stored-XSS
  plant→observe; no double-report.

### Honest output (OUT-15)

- The 8 v12 finding kinds render across JSON/NDJSON/SARIF: 3 workflow kinds (`workflow-step-skip`
  CWE-841, `workflow-step-replay` CWE-837, `workflow-step-reorder` CWE-841) + 5 chain kinds
  (`chain-sqli` CWE-89, `chain-cmdi` CWE-78, `chain-ssrf` CWE-918, `chain-redirect` CWE-601,
  `chain-authz` CWE-639).
- CWE-840 is NEVER emitted (PROHIBITED category; test-enforced by `multistep_output.rs` and the
  `reserved.rs` unit test). `chain-xss` is NOT a finding kind (test-enforced).
- The per-family coverage table renders every §9.3 status incl. `PolicyBlocked` (mutating source /
  destructive-gate) + `Unassessed` (budget cap) + `Unavailable`/`Degraded`/`Supported`/`NotObserved`/
  `DiscoveryOnly`, never silently omitted.
- SARIF derives generically from `Finding.kind` + `cwe` via the shipped `rule_for` (zero SARIF edits).
- Acceptance-only ⇒ Tentative/Degraded; Firm only with effect/execution witness.

### Safety + determinism (SEC-14, BUILD-24)

- Deterministic self-identifying sentinels: `AtomicUsize` + seeded `ChaCha8Rng` (`TaintGen`); never
  RNG-derived, never captured secrets.
- The `sec14_server_secret_never_reaches_output` hygiene test proves no captured secret/PII leaks
  into any serialized output.
- The `sec14_mutating_source_chain_is_policy_blocked` test proves state-changing chain plants stay
  `PolicyBlocked` without `--allow-destructive`.
- The `sec14_sentinels_are_deterministic_self_identifying` test proves two runs produce the same
  marker family.
- `multistep::FamilyBudgets` is a SEPARATE struct (v7/v9/v11 budget lists byte-unchanged); witness
  readbacks rate-limited through a reserved per-family partition.
- Net-free in-process fixtures throughout.

### Send-monopoly + banned-dep extensions (SEC-14)

- `tests/multistep_send_monopoly.rs` (new, default `cargo test`) proves the recursive source-scan
  covers `src/detect/multistep/**` and the `_multistep_bypass_direct_send` control exists; it FIRES
  under `--features multistep,test-bypass`.
- `tests/sec_regression.rs` per-module control assertion extended to ALSO require
  `_multistep_bypass_direct_send` in the scanned multistep tree.
- `scripts/banned-dep-gate.sh` extended with a `--features multistep` block asserting no banned
  pure-Rust crate (`serde_yaml`/`serde_yml`/`libxml`) and no banned class (`redb`/`*-sys`/
  `aws-lc-sys`/`native-tls`/`openssl-sys`) in the multistep graph.

## Requirements (12/12)

MULTISTEP-01/02/03/04/05/06/07/08 (P70–P72) · OUT-15 (P73) · SEC-14 (P73) · BUILD-23/24 (P70/P73).
All met with firing negative controls.

## Security review

`SECURITY-REVIEW-v12.md` — independent pass, **PASS** (0 Critical / High / Medium / Low / Info).
The multistep tree adds one new orchestrator door (`Harness::replay_flow`) and one new state-
pollution surface (`TaintChainRegistry`), but both inherit the existing gate discipline and are
covered by firing negative controls.

## Measurability

`debt query` = 0. 40+ gates across 4 phases, 0 material findings, 0 refusals. Autonomous run
(P70–P73, 0 escalations).

## Close decision

Presented to the co-driver at the milestone-close gate (autonomous run: P73 + close; security
review approved and run; 0 findings).

## Deferred beyond v12.0 (honest)

- Race / TOCTOU (concurrent-request double-spend, coupon reuse, balance TOCTOU) — the hardest oracle
  in the business-logic cluster; FP-prone, timing-sensitive; deferred to a later milestone with
  bounded-concurrency + statistical discipline (mirrors v8 time-based blind).
- Full gRPC over HTTP/2 (banned transport class).
- Protocol mutation / fuzzing campaigns (SOAP envelope, protobuf field, AsyncAPI message) — behind
  `--allow-destructive` + cleanup.
- Non-HTTP broker transports (Kafka/MQTT/AMQP/NATS) — first-class `Unavailable`, never faked.
- Evolutionary API/schema operation discovery (GA ↔ protocol-recovery cooperative loop).
- Secret-in-JS-bundle static scan.
- SAML/OIDC-specific flows.
- v12.x Firm-witness persistence readback behind `--allow-destructive` + cleanup.
- Multi-identity userC-triad mass-assignment witness.
- Non-Linux release engineering.

---
*Milestone audit — v12.0 SHIPPED+CLOSED. Last updated: 2026-07-21.*
