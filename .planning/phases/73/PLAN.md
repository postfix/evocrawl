---
author: architect
responsible: architect
phase: 73
plan_version: 1
hard_bar: true
---

# Phase 73 — PLAN (Honest output, safety, determinism & close — v12.0)

**Goal:** OUT-15 + SEC-14 + BUILD-24 delivered + docs + independent security review + MILESTONE-AUDIT
+ artifact rotation. The v12.0 milestone-close phase. **No forks** (resolved in CONTEXT); the
security review is the load-bearing gate.

## Sub-plans

### A. OUT-15 — finding-kind rendering + coverage table (`tests/multistep_output.rs`)

**A1. `tests/multistep_output.rs`** (new, `#![cfg(feature = "multistep")]`, mirrors
`bizlogic_output.rs`):
- `KIND_CWE` table: the 8 v12 finding kinds + their CWEs —
  `{("workflow-step-skip", 841), ("workflow-step-replay", 837), ("workflow-step-reorder", 841),
   ("chain-sqli", 89), ("chain-cmdi", 78), ("chain-ssrf", 918), ("chain-redirect", 601),
   ("chain-authz", 639)}`.
- `FAMILIES`: the 6 family names (`workflow-bypass` + 5 `chain-*`).
- `family_table()`: exercises the FULL honest lattice incl. `PolicyBlocked` (mutating-source
  chain plant) + `Unassessed` (budget cap) + `Unavailable`/`Degraded`/`Supported`/`NotObserved`/
  `DiscoveryOnly` — every §9.3 status present, none omitted.
- `multistep_kinds_and_coverage_render_in_every_format`: JSON + NDJSON + SARIF — every family +
  every status renders; never `not_present`/`clean`/CWE-840; every kind auto-derives a SARIF
  rule with the correct CWE helpUri (shipped `rule_for`, zero SARIF edits); acceptance-only ⇒
  Tentative/Degraded.
- `chain_xss_is_not_a_finding_kind`: asserts `chain-xss` does NOT appear as a kind in any
  serialized output (the v2 `xss` detector owns stored-XSS — [RT:storedxss-double-report-real]).

**Acceptance:** `cargo test --features multistep --test multistep_output` green; the CWE set is
exactly {841, 837, 89, 78, 918, 601, 639}; SARIF derives generically (no `sarif.rs` diff).

### B. SEC-14 — hygiene + send-monopoly grandchild control + sec_regression tripwire extension + banned-dep-gate extension

**B1. `tests/multistep_output.rs` (SEC-14 hygiene section):**
- `sec14_server_secret_never_reaches_output`: feed the real `ChainDetector::new(ChainClass::Sqli)`
  (or `WorkflowBypassDetector`) a fixture that ALSO echoes a distinctive server-side secret in
  its response body; assert the secret NEVER appears as a raw value in JSON/NDJSON/SARIF
  (sentinels ARE in evidence by design — they are self-identifying boundary markers, NOT captured
  secrets; the test asserts no CAPTURED credential/PII leaks, mirroring SEC-02 / SEC-13).
- `sec14_state_changing_probe_is_policy_blocked`: a `SpecDerived`-equivalent flow with a POST
  plant at a mutating source stays `PolicyBlocked` in the coverage row without
  `--allow-destructive` (state-changing blocked unless user-declared).

**B2. `tests/multistep_send_monopoly.rs`** (new, default `cargo test`, mirrors
`bizlogic_send_monopoly.rs`): reads SOURCE text of `src/detect/multistep/**`; asserts (1) every
required file is scanned (the 7-file set incl. `chain.rs`/`workflow.rs`/`flows.rs`); (2) the
`_multistep_bypass_direct_send` control exists; (3) zero real violations by default; (4) the
control counts as a violation under `--features test-bypass` (genuinely fireable grandchild proof).

**B3. `sec_regression.rs` per-module control assertion extension ([RT:sec-regression-tripwire-
not-extended]):** extend the per-module control existence assertion at `:325-344` (currently
bizlogic-only) to ALSO assert `_multistep_bypass_direct_send` exists in the scanned multistep
tree — mirrors the bizlogic assertion verbatim. Silent deletion of the multistep control would
then FAIL the per-module assertion (currently only the required-files + recursive scan catch it).

**B4. `banned-dep-gate.sh` `--features multistep` assertion ([RT:banned-dep-gate-not-extended]):**
add a v12 block mirroring the v10 block (`:143-154`): run `cargo tree -e no-dev --features
multistep` and assert it carries NO banned pure-Rust crate (`serde_yaml`/`serde_yml`/`libxml`)
AND NO banned class (`redb`/`*-sys`/`aws-lc-sys`/`native-tls`/`openssl-sys`). The invariant holds
at HEAD (multistep = composition of bizlogic + authvuln, both clean); the block closes the
future-drift gap.

**B5. Sentinel determinism** (in `multistep_output.rs`): the `PROBE_COUNTER` is an `AtomicUsize`
(deterministic); chain markers are `TaintGen::next_marker(family)` (seeded ChaCha); workflow
markers are `evoWF{id:x}` (id from AtomicUsize). A test asserts two runs over the same fixture
produce the same family of markers (deterministic).

**Acceptance:** `cargo test --test multistep_send_monopoly` green (default); FIRES under
`--features multistep,test-bypass`; hygiene tests green under `--features multistep`;
`sec_regression review03` still green default + FIRES test-bypass; `banned-dep-gate.sh` PASS.

### C. BUILD-24 — determinism + byte-unchanged re-verify

**C1. Determinism verification** (observational, no new code): all multistep tests are net-free
(in-process `FixtureServer`); `PROBE_COUNTER` is `AtomicUsize`; chain sentinels are seeded-ChaCha
`TaintGen` markers; workflow markers are `evoWF{id:x}` from AtomicUsize. Verify `cargo test
--features multistep` is green + deterministic (same count on re-run). Document the default count
delta vs v11 (363) — expected +3 (P70 + P70 + P73).

**C2. BUILD-23 re-verify at close:**
- `cargo test --features multistep --test multistep_cfg_coverage` → 2/2 (nm cfg-coverage; default
  rlib clean).
- `cargo tree -e no-dev` default graph sha256 == P72/v11/v10 HEAD (`a7753795…`).
- clippy (default + `--features multistep`) == HEAD baseline (3 pre-existing, zero new).
- `cargo test --features multistep,bizlogic,authvuln` regression green (redundant features —
  `multistep = ["bizlogic","authvuln"]`).
- `rm -rf target/cfg-cov-* target/inject-nm` after.

**Acceptance:** nm 2/2; cargo-tree byte-identical; clippy == HEAD; combined regression green.

### D. Docs — README + ARCHITECTURE

**D1. README.md:** new "Multi-step business-logic families (v12, `multistep`)" section — the two
families (workflow bypass + source-to-sink chains), `--flows` flag, the sourcing honesty
(Declared | SpecDerived only), the effect-witness ladder (acceptance-only Tentative/Degraded;
Firm on effect/sink-execution witness), CWE-841/837 + 89/78/918/601/639 (never CWE-840), the
mutating-source PolicyBlocked default (declaration-as-consent), scope/consent/RoE
(state-pollution, destructive-gate, marker hygiene). Feature block + prose (mirror the v11
section shape).

**D2. docs/ARCHITECTURE.md:** new "v12.0 — Multi-step business-logic families" section — the
four-part `src/detect/multistep/` module (budget/coverage/reserved/mod + flows + workflow +
chain), the `Harness::replay_flow` orchestrator door (extend-never-bypass), the
`TaintChainRegistry` + `drain_and_correlate_chains` (synchronous sibling to `oast/pending.rs`),
the `FamilyBudgets` separation, the `honest_status` ADD+DELEGATE (carried from v11), the
byte-unchanged proof. Feature table row.

### E. Independent security review → `.planning/SECURITY-REVIEW-v12.md`

Real review (in-band, security-engineer role): enumerate sources/sinks/sanitizers; taint paths
(probe values → findings/output; `--flows` JSON parse; `TaintGen` markers); send-monopoly
(`multistep/**` recursive scan + grandchild control + the new `replay_flow` orchestrator door);
honesty (claims match code — Tentative/Degraded/Firm/PolicyBlocked/Unavailable); credential
hygiene (no captured secret/PII in findings/logs; markers are deterministic self-identifying);
parse-safety (`--flows` JSON parse, `sink_class` validation, `Step::body` JSON base). The
multistep tree adds a NEW orchestrator door (`Harness::replay_flow`) + a state-pollution surface
(chain plant mutates target state) — both are the load-bearing review targets. Grade by
severity. **0 High/Critical expected** (the door routes two existing-door calls through
`inject_as_gated`; the state-pollution surface is method-gated ⇒ `PolicyBlocked` without
`--allow-destructive`).

### F. MILESTONE-AUDIT → `.planning/MILESTONE-AUDIT-v12.md`

Re-read the BUILT system at HEAD (not the SUMMARYs): does it satisfy the v12 intent + every req?
PASS, HIGH grounding. Mirror the v11 audit shape.

### G. Rotation (final close step)

- `MILESTONES.md`: add v12.0 entry (shipped phases 70–73, 12 reqs, evidence, close decision).
- `PROJECT.md`: v12.0 → Validated section + footer.
- `STATE.md`: v12.0 CLOSED.

## Execution order

A (output test) → B (hygiene + send-monopoly + sec_regression extension + banned-dep-gate
extension) → run targeted → C (gates) → D (docs) → E (security review) → F (audit) → G
(rotation) → SUMMARY + VERIFICATION → commit each artifact.

## Risk

Low — standard close shape. The sec_regression per-module extension + the banned-dep-gate
extension are 2 small additions with firing tests. The security review is the load-bearing gate
(0 High/Critical expected — the multistep tree routes through existing doors; the new
`replay_flow` orchestrator is auth-transition-only + gate-inherited; the state-pollution surface
is method-gated).
