---
author: security-engineer (independent pass — fresh reviewer lens over the v12 surface, not the build context)
responsible: architect
kind: security-review
milestone: v12.0 — Multi-step business-logic (workflow bypass + source-to-sink)
verdict: PASS — no Critical / High / Medium / Low / Info findings.
date: 2026-07-21
scope: src/detect/multistep/** (7 files: budget.rs, chain.rs, coverage.rs, flows.rs, mod.rs, reserved.rs, workflow.rs), the new Harness::replay_flow orchestrator door in src/detect/harness.rs, the honest_status ADD+DELEGATE in src/capability.rs, the parse_flows/--flows JSON parser, the TaintChainRegistry + drain_and_correlate_chains, the P73 tests (tests/multistep_output.rs, tests/multistep_send_monopoly.rs, tests/sec_regression.rs), scripts/banned-dep-gate.sh, and the Cargo.toml feature graph (multistep = ["bizlogic","authvuln"], feature-composition only). v12 commits c14ca5c..P73 HEAD re-read.
---

# Security Review — EvoCrawl (Rust) v12.0 "Multi-step business-logic"

**Reviewer role:** security-engineer (independent pass — fresh reviewer lens over the v12 surface, not the build context). **Date:** 2026-07-21.
**Scope:** `src/detect/multistep/**` (7 files: `budget.rs`/`chain.rs`/`coverage.rs`/`flows.rs`/`mod.rs`/`reserved.rs`/`workflow.rs`), the new `Harness::replay_flow` orchestrator door in `src/detect/harness.rs`, the `honest_status` ADD+DELEGATE in `src/capability.rs`, the `parse_flows`/`--flows` JSON parser, the `TaintChainRegistry` + `drain_and_correlate_chains`, the P73 tests (`tests/multistep_output.rs`, `tests/multistep_send_monopoly.rs`, `tests/sec_regression.rs`), `scripts/banned-dep-gate.sh`, and the `Cargo.toml` feature graph (`multistep = ["bizlogic","authvuln"]`, feature-composition only). v12 commits `c14ca5c`..P73 HEAD re-read.
**Verdict: PASS** — no Critical / High / Medium / Low / Info findings. The multistep tree adds one new orchestrator door (`replay_flow`) and one new state-pollution surface (`TaintChainRegistry`), but both inherit the existing gate discipline and are covered by firing negative controls.

## Method

Source re-read of all 7 `multistep/**` files end-to-end; milestone diff by commit (`c14ca5c` research → `d118be0` P70 → `e15b766` P71 → `b68a1be` P72 → P73 HEAD); grep-level taint over `src/detect/multistep/**` for egress tokens (`reqwest`/`.send(`/`.execute(`/`.upgrade(`/`into_websocket`/`hyper`/`h2`/`TcpStream`/`std::net`); targeted runs (`multistep_output` 6/6, `multistep_send_monopoly` 1/1 default + FIRES under `test-bypass`, `sec_regression review03` fires naming `multistep/mod.rs:58`, `multistep_cfg_coverage` 2/2); `banned-dep-gate.sh` with `--features multistep`; the `parse_flows` hostile-input property suite; the `multistep_output` hygiene tests (server secret + PolicyBlocked + deterministic sentinels).

## Explicit answers (the review targets)

### 1. Send-monopoly bypass — NONE real

`reqwest` tokens in `src/detect/multistep/**` exist ONLY inside the single `#[cfg(feature = "test-bypass")] _multistep_bypass_direct_send` control in `mod.rs:50-59`. The recursive `sec_regression.rs` source-scan (which recurses `src/detect/**` via `collect_rs_files`) covers the grandchild directory by construction, and the dedicated `tests/multistep_send_monopoly.rs` independently re-proves coverage.

Both gates fire under `--features multistep,test-bypass`: the per-module control is detected at `multistep/mod.rs:58: let _client = reqwest::Client::new();`.

Probes ride the EXISTING `Harness::inject`/`inject_json`/`inject_proto`/`observe` doors — zero new `reqwest`/`.send()` token on any live line. The new `Harness::replay_flow` is an *orchestrator* method (auth-transition-only) that routes a GET and a POST through the existing `inject_as_gated` chokepoint (scope → method → destructive → budget → rate). No new client is created; no new network egress path is opened.

Residual evasion class (a brand-new pure-Rust client crate) is compensated by the `nm` cfg-coverage + banned-dep-class + byte-unchanged gates, as in prior milestones.

### 2. New orchestrator door (`Harness::replay_flow`) — LOW, inherited gates

`replay_flow` is the only new Harness door in v12. It is auth-transition-only: it logs in (GET login page → parse form → POST credentials) to establish a fresh session before a privileged workflow step is probed. It does NOT replace the baseline-identity probe path; privileged-step probes still use the baseline identity (`harness.identity`) and the existing `inject_*` doors.

Gate analysis:
- **Scope:** the GET and POST URLs are derived from the user-supplied `FormLogin`/`--flows` login config, then joined against the scan scope via `inject_as_gated` (gate 1).
- **Method:** the POST-creds step is method-gated (`enforce_method_gate=true`) — without `--allow-destructive` it is denied neutrally (no request leaves).
- **Destructive:** implicit in method gate; POST credentials are a destructive-class action.
- **Budget:** both steps spend the supplied `witness_budget`, a reserved `EnumBudget` partition, so replay-flow cannot starve the shared detect budget.
- **Rate:** inherited from `inject_as_gated`.

Because the POST step is method-gated, `replay_flow` cannot be used to silently mutate target state without the operator opting into `--allow-destructive`. The method-gate is the same gate that protects mass-assignment (v9) and the bizlogic destructive probes (v11). No bypass was found.

### 3. State-pollution / stale-taint surface (`TaintChainRegistry`) — LOW, run-scoped + dedup

The `TaintChainRegistry` is a per-run `DashMap<String, PendingChain>` + `take`-on-correlate dedup. Sources:
- The planted marker is generated by `TaintGen::next_marker(family)` (seeded `ChaCha8Rng` keyed by a run-scoped seed + `AtomicUsize` counter). Markers are unguessable across runs and deterministic within a run.
- The registry is created fresh per run (owned by the `Scan`/`Detector` wiring), not persisted to disk or shared across runs.
- `take()` removes the pending probe on correlation, so a duplicate observation reports at most one finding.
- Stale prior-run markers have different values and therefore never match.

State-changing chain plant probes (POST/PUT/PATCH/DELETE at a mutating source) are method-gated: without `--allow-destructive` the family reports `PolicyBlocked` (never a false clean). GET/read-only source plants fire regardless. This is exactly the same destructive-gate discipline used for XXE (v8), mass-assignment (v9), and bizlogic destructive probes (v11).

No cross-run persistence, no global mutable state, no filesystem or network side effects from the registry itself.

### 4. Taint: target-supplied bytes → dangerous sink — NONE reachable

Sources (untrusted / target-supplied):
- `--flows` JSON (operator-supplied, not target-supplied — operator→tool trust boundary).
- `AttackSurface.declared_flows` (derived from `--flows` or spec recovery, but parsed by the `flows.rs` validator before any probe is built).
- Probe RESPONSE bodies (target-supplied, used only for the `accepted()` status check + the effect-witness marker search — never `eval`'d, never deserialized into executable form, never relayed to output).
- The `sink_class` / step `id` / `prerequisites` strings come from the operator or from validated spec-derived facets; they are not target-supplied.

The `parse_flows` function validates the JSON strictly: required fields, non-empty ids, numeric `order`, valid HTTP methods, existing prerequisite references, no duplicate flow/step ids, privileged steps must have prerequisites. Invalid declarations are rejected with a clear `ParseError`, never silently dropped. No method string is ever used to build a request outside the existing Harness; the method is only used to classify the candidate as destructive or not.

No `eval`, no `Command::new`, no file-write, no SQL compile, no SSRF fetch, no redirect-follow sink exists in the multistep tree. The only dangerous sinks are the *target* endpoints reached via the existing Harness, and those are gated as described above.

### 5. Credential / value hygiene — clean

Probe sentinels are deterministic self-identifying boundary markers:
- Workflow probes use `evoWF{id:X}` where `X` is from `AtomicUsize`.
- Chain probes use `TaintGen::next_marker(family)` (seeded `ChaCha8Rng`).
- These are ATTACKER-sent values (by design in the finding `evidence`/`payload` to prove the chain/source was effective) — NOT captured secrets.

The SEC-14 hygiene test (`sec14_server_secret_never_reaches_output`) proves a target-supplied secret echoed by the server NEVER reaches JSON/NDJSON/SARIF. The `ReproducibleRequest::build` redaction of auth headers is unchanged. No captured token/cookie/PII flows into any finding field.

### 6. Honesty — claims match code

- **Acceptance-only ⇒ Tentative/Degraded:** Workflow step accepted without witness = Tentative, `cwe: None`; chain marker surfaced without execution witness = Degraded, `cwe: None`. Reflection-only is never Firm.
- **Effect-witness ⇒ Firm:** Workflow step accepted + witness marker found = Firm, `cwe: Some(841/837)`; chain marker surfaced + per-class execution witness fired = Firm, `cwe: Some(class.cwe())`. CWE is emitted ONLY when the effect witness fires.
- **Mutating source / state-changing probe ⇒ PolicyBlocked** unless `--allow-destructive`.
- **No sourced flows ⇒ Unavailable** (honest, never clean).
- **CWE set:** exactly `{841, 837, 89, 78, 918, 601, 639}` — verified by `multistep_output.rs` asserting CWE-840 is absent from every format. `chain-xss` is NOT a finding kind (dropped per `[RT:storedxss-double-report-real]`).
- **Coverage table:** every §9.3 status renders across JSON/NDJSON/SARIF, including `PolicyBlocked` + `Unassessed` + `Unavailable`, never silently omitted.

### 7. Scope / out-of-scope fetch — NONE

Every probe applies gate-1 scope against `ScanConfig.scope` before any send (inherited from the Harness). Workflow targets come exclusively from user-declared `--flows` or recovered spec facets; chain targets come from the existing `AttackSurface` candidates. There is no target-URL discovery, no `$ref`/`schemaLocation` chasing, no inference. The `--flows` file is operator-local.

### 8. Determinism — holds

`PROBE_COUNTER: AtomicUsize` (monotonic, deterministic across runs); chain sentinels are seeded `ChaCha8Rng` (`TaintGen`); workflow markers are `evoWF{id:X}` from `AtomicUsize`. The `multistep_output.rs` test `sec14_sentinels_are_deterministic_self_identifying` asserts two runs over the same fixture produce the same family of markers. `multistep::FamilyBudgets` is a SEPARATE struct (v7/v9/v11 budget lists byte-unchanged); witness readbacks are rate-limited through a reserved per-family partition. All tests are net-free in-process fixtures.

## Findings

**0 findings.** No Critical / High / Medium / Low / Info.

The multistep tree is a clean detection increment: it adds one new orchestrator door (`replay_flow`) and one new state-pollution surface (`TaintChainRegistry`), but both are tightly constrained by the existing gate discipline and covered by firing negative controls. The only new code paths that touch the network do so through the existing `inject_as_gated` chokepoint; no parallel client, no new `Locus`, no new crate, no new capability bypass.

## Notes carried (accepted, not findings)

- The send-monopoly scan is a heuristic token-based source-scan; the `nm` cfg-coverage + banned-dep-class + byte-unchanged gates are the compensating controls for a sufficiently obfuscated direct client. This is the carried v4–v11 note, unchanged.
- The accepted v12 scope boundary (mutating-op source plants / workflow privileged steps = `PolicyBlocked` without `--allow-destructive`; Firm effect-witness readback deferred to v12.x) is coherent with the acceptance-only ladder.
- The `multistep = ["bizlogic","authvuln"]` feature graph is feature-composition only: the multistep build graph is the union of the already-shipped bizlogic + authvuln graphs. No new dependency declarations are introduced by `multistep` itself.
- The local `musl static-link / ldd / reproducible-release` legs remain CI-only (musl C toolchain absent locally), as in v5–v11. The `cargo tree` + `nm` cfg-coverage + banned-dep-gate gates are the load-bearing local verification.
