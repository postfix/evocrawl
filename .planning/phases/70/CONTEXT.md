---
phase: 70
phase_type: implementation
hard_bar: true
security_relevant: true
design_fork: true
milestone: v12.0
title: "Foundation, honesty spine, replay-flow door + registry"
requirements: [BUILD-23, MULTISTEP-02, MULTISTEP-08]
prev_phase: 69
next_phase: 71
---

# Phase 70 — Context (discuss)

**Goal:** Land ALL shared v12 substrate so families P71 (workflow-bypass) + P72 (source-to-sink)
are additive oracle impls and the default binary is provably (locally) byte-unchanged. No oracle
logic ships — honest stub detectors + the door + the registry carry the phase. Mirrors v11 P65.

## Requirements in scope

- **BUILD-23** — `multistep = ["bizlogic","authvuln"]` feature (composition-only, zero new dep);
  default byte-unchanged; nm cfg-coverage gate 2/2; cargo-tree before==after.
- **MULTISTEP-02** — `Harness::replay_flow` orchestrator method (destructive-gated, metered,
  AUTH-06 ReloginGuard DISCIPLINE); routes two existing-door calls through `inject_as_gated`;
  `login::parse_form`/`login_succeeded` pub(crate); auth-transition-only.
- **MULTISTEP-08 (substrate)** — `ControlState::workflow_phase` promotion (declared-only advisory,
  OUT of state_id); `TaintChainRegistry` + `drain_and_correlate_chains` (synchronous, sibling to
  `oast/pending.rs`); anti-inference type-level guard (Declared|SpecDerived only) + firing test.

## Forks resolved (all pre-resolved by the red-team fold — AUTHORITATIVE)

1. **[FORK:replay-flow-door] → orchestrator method.** `Harness::replay_flow` is a NEW orchestrator
   method routing two existing-door calls (GET-login-page via a read-locus `Candidate`, then
   POST-creds via `Locus::FormField`) through `inject_as_gated` (gate order inherited verbatim). It
   is NOT a new send-class, NOT a widening of `inject_json_read`, NOT a `session_fixation_probe`
   extension (that runs outside send-monopoly with its own client). Resolution recorded as a typed
   `ReplayFlowResult` carrying both steps' gate outcomes. ([RT:replay-flow-door-shape])

2. **[FORK:workflow-phase-collapse] → keep OUT of state_id.** `workflow_phase` is a declared-only
   read-side advisory for step-order, NOT a collapse key. `compute_state_id` (state.rs:163-179) takes
   only `(target_revision, route_class, structure_signature, client_class)` — `workflow_phase` is
   NOT a hash input. The v5 equality-collapse invariant is untouched. A firing test asserts: two
   states identical except `workflow_phase` collapse to the SAME `state_id`.

3. **[RT:replay-flow-helper-visibility] → parse_form/login_succeeded pub(crate).** Un-gated
   visibility edit (no default codegen change; nm green).

4. **[RT:replay-flow-not-generalizable-to-privileged-steps] → auth-transition-only.** `replay_flow`
   establishes pre-probe session state ONLY. P71 privileged-step probes use the EXISTING `inject_*`
   doors with the baseline-authenticated identity — NOT `replay_flow`.

5. **[RT:taintchainregistry-mintedtoken-mismatch] → NOT MintedToken.** `TaintChainRegistry` is a
   sibling to `oast/pending.rs` (`DashMap<String, PendingChain>` + `take`-on-correlate), with
   `ChainToken { marker: String }` (NO callback host). `drain_and_correlate_chains` is synchronous
   (observes via `Harness::observe`, no async poll, no `Collaborator`).

6. **[RT:storedxss-double-report-real] → chain-xss DROPPED.** v2 `xss.rs` owns stored-XSS. 6
   detectors, not 7: `workflow-bypass` + `chain-sqli`/`chain-cmdi`/`chain-ssrf`/`chain-redirect`/
   `chain-authz`.

7. **[RT:p71-p72-not-fully-disjoint] → pre-register ALL.** P70 pre-registers ALL 6 detectors +
   ALL `FamilyBudgets` partitions (honest Unavailable). P71/P72 then only replace each reserved
   detector with a real oracle (genuinely disjoint).

8. **[RT:workflow-phase-stale-v10-comment] → update to v12.** The `state.rs:63-64` doc says "until
   v10"; v10/v11 shipped without promoting it. Update to "until v12".

9. **[RT:relogin-guard-precedent-overload] → DISCIPLINE not type.** "bounded by the AUTH-06
   `ReloginGuard` DISCIPLINE (bounded attempts + exponential backoff)" — the pattern, not the
   `Arc<ReloginGuard>` crawl-lifetime type.

## Substrate inventory (what lands)

| Component | File | Gate | Notes |
|---|---|---|---|
| `multistep` feature | `Cargo.toml` | — | `["bizlogic","authvuln"]` composition-only |
| `DeclaredFlow` + `FlowSource` carrier | `src/surface.rs` | `multistep` | anti-inference: no `TraceInferred` variant |
| `declared_flows` AttackSurface field | `src/report.rs` + ~40 sites | `multistep` | additive, `skip_serializing_if` empty |
| `Harness::replay_flow` + `ReplayFlowResult` | `src/detect/harness.rs` | `multistep` | routes 2 calls through `inject_as_gated` |
| `login::parse_form`/`login_succeeded` pub(crate) | `src/login.rs` | — | visibility-only edit |
| `workflow_phase` doc promotion | `src/state.rs` | — | doc + invariant test (OUT of state_id) |
| `multistep/mod.rs` | new | `multistep` | module root + `_multistep_bypass_direct_send` |
| `multistep/budget.rs` | new | `multistep` | `FamilyBudgets` 6 partitions + witness |
| `multistep/coverage.rs` | new | `multistep` | `FamilyCoverage` re-export + `honest_status` |
| `multistep/reserved.rs` | new | `multistep` | 6 reserved detectors + `TaintChainRegistry` |
| `multistep` mod registration | `src/detect/mod.rs` | `multistep` | `pub mod multistep` |
| reserved detector registration | `src/main.rs` | `multistep` | `reserved_detectors()` loop |
| sec_regression required-files | `tests/sec_regression.rs` | — | extend to `multistep/{mod,budget,coverage,reserved}.rs` |
| nm cfg-coverage gate | `tests/multistep_cfg_coverage.rs` | — | 2/2, default-run |

## Send-monopoly proof

`replay_flow` introduces ZERO new `reqwest`/`.send(`/`.execute()` tokens. Both steps call
`self.inject_as_gated(..)` — the EXISTING private gate-chain implementation (harness.rs:372). No
new `Locus`, no new client. The module ships `_multistep_bypass_direct_send` (test-bypass-gated)
mirroring `bizlogic/mod.rs:50-55`; the shipped recursive `sec_regression.rs` scan covers
`src/detect/multistep/**` (required-files list extended PATH-AWARE).

## Read-safe posture

`replay_flow`'s POST step is method-gated (gate 2): a login POST without `--allow-destructive` is
denied neutrally (`MethodDenied`, no request leaves, budget intact). The GET step passes all gates
(GET is not destructive). P70 ships the door; the actual destructive-gated workflow probes land in
P71. The reserved detectors report honest `Unavailable` (no sourced flows — precondition absent).
