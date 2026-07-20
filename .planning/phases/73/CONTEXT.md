---
author: architect
responsible: architect
phase: 73
phase_type: implementation
hard_bar: true
security_relevant: true
design_fork: false
parent_artifacts: [.planning/ROADMAP.md, .planning/REQUIREMENTS.md, .planning/phases/72/SUMMARY.md]
---

# Phase 73 — CONTEXT (Honest output, safety, determinism & close — v12.0)

**Requirements:** OUT-15, SEC-14, BUILD-24. **Role:** the milestone-close phase (the shipped
v7-P45 / v9-P59 / v10-P64 / v11-P69 shape). Findings, coverage, safety gates, determinism, docs,
independent security review, milestone audit + artifact rotation. The v12.0 close.

## System re-read at HEAD (grounding, NOT the SUMMARYs)

P70–P72 shipped + committed (`d118be0` → P70 → `e15b766` P71 → `b68a1be` P72 → `e3fbc86` P72
close). The two v12 families are REAL oracles with REAL differential code — verified by re-reading
the source, not the phase notes:

| Family | File | Finding kinds | CWE (HEAD) | Confidence ladder |
|--------|------|---------------|------------|-------------------|
| workflow-bypass | `multistep/workflow.rs` | `workflow-step-skip` / `workflow-step-replay` / `workflow-step-reorder` | 841 / 837 / 841 | reject⇒none; accept-only⇒Tentative; readback-without-effect⇒Tentative(Degraded); readback-with-effect⇒**Firm (CWE emitted)** |
| chain-sqli | `multistep/chain.rs` (`ChainClass::Sqli`) | `chain-sqli` | 89 | no-surface⇒none; reflection-only⇒Degraded; DBMS-error⇒**Firm** |
| chain-cmdi | `multistep/chain.rs` (`ChainClass::Cmdi`) | `chain-cmdi` | 78 | no-surface⇒none; reflection-only⇒Degraded; arithmetic-canary⇒**Firm** |
| chain-ssrf | `multistep/chain.rs` (`ChainClass::Ssrf`) | `chain-ssrf` | 918 | no-surface⇒none; reflection-only⇒Degraded; http-callback⇒**Firm** |
| chain-redirect | `multistep/chain.rs` (`ChainClass::Redirect`) | `chain-redirect` | 601 | no-surface⇒none; reflection-only⇒Degraded; off-origin-Location⇒**Firm** |
| chain-authz | `multistep/chain.rs` (`ChainClass::Authz`) | `chain-authz` | 639 | no-surface⇒none; reflection-only⇒Degraded; privilege-boundary⇒**Firm** |

**The `chain-xss` finding kind is DROPPED** per [RT:storedxss-double-report-real] — the v2
`xss.rs` detector owns stored-XSS (CWE-79). v12 ships **3 workflow kinds + 5 chain kinds** (8
total), never a 9th `chain-xss` kind.

**The plant→observe→correlate engine (`chain.rs`):** mints a run-scoped unguessable sentinel via
`TaintGen::next_marker(family)` (the shipped `evo::default_executor::TaintGen` — standing
invariant; NOT a captured secret — deterministic self-identifying marker), records it in the P70
`TaintChainRegistry` (`DashMap` + `take`-on-correlate dedup, sibling to `oast/pending.rs`; NOT
`MintedToken`, NOT `drain_and_correlate` per [RT:taintchainregistry-mintedtoken-mismatch]), plants
via the EXISTING `Harness::inject` (FormField/JsonBody → `inject_as_gated`), observes via
`Harness::observe` (GET, rate-limited by `witness_budget`), correlates via
`drain_and_correlate_chains` (synchronous, no async, no `Collaborator`). The plant at a mutating
source is method-gated (gate 2) ⇒ `PolicyBlocked` without `--allow-destructive`
([FORK:chain-plant-destructive]).

**The workflow-bypass engine (`workflow.rs`):** extracts one candidate per (flow × privileged
step × probe-kind) and probes each through `Harness::inject` + `Harness::observe`. SKIP
(CWE-841): privileged step accepted WITHOUT its prerequisite. REPLAY (CWE-837 Single Unique
Action): completed step re-submitted + accepted AGAIN. REORDER (CWE-841): step accepted
out-of-declared-order. Effect-witness honesty: acceptance-only ⇒ Tentative (cwe: None);
readback-without-effect ⇒ Tentative(Degraded); readback-with-effect ⇒ Firm (cwe: Some(841/837)).

**Output plumbing (OUT-15):** SARIF `rule_for` (`detect/sarif.rs:64`) auto-derives the rule from
`Finding.kind` + `Finding.cwe` (zero SARIF edits — verified at HEAD, all 8 kinds derive generically).
Each detector implements `family_coverage() -> Vec<FamilyCoverage>` (honest §9.3 statuses).
`ScanReport` serializes across JSON / NDJSON / SARIF. `honest_status` lives in ONE shared impl at
`capability.rs:169`.

**Safety (SEC-14):** the path-aware `sec_regression.rs` tripwire (P65) is ALREADY extended to
`multistep/**` (required-files list at `:298-318` includes `multistep/{mod,budget,coverage,
reserved,flows,workflow,chain}.rs`; the recursive scan IS path-aware). The grandchild control
`_multistep_bypass_direct_send` in `multistep/mod.rs:58` FIRES under `--features multistep,test-bypass`
naming `src/detect/multistep/mod.rs:59` (verified at HEAD: sec_regression `review03` FAILS under
test-bypass with the multistep grandchild line listed). **However** [RT:sec-regression-tripwire-
not-extended] fold calls for ALSO extending the per-module control *existence assertion*
(`:319-333`, currently bizlogic-only) to ALSO check for `_multistep_bypass_direct_send` — silent
deletion of the multistep control would currently NOT fail the per-module assertion (only the
required-files + recursive scan catch it). That is the remaining SEC-14 sub-task.
**[RT:banned-dep-gate-not-extended]** fold: `banned-dep-gate.sh` checks default + proto-* + v10
graphs but NOT `--features multistep`. The invariant holds at HEAD (multistep graph carries no
banned class — verified), but a future transitive change would slip through. Add a `--features
multistep` banned-class + `serde_yaml`/`serde_yml`/`libxml` assertion to `banned-dep-gate.sh`
mirroring the v10 block (`:143-154`).

**Determinism (BUILD-24):** `PROBE_COUNTER: AtomicUsize` (deterministic); chain sentinels via
seeded `ChaCha8Rng` + `TaintGen::next_marker`; workflow markers `evoWF{id:x}` (id from
`AtomicUsize`). Net-free in-process fixtures (`multistep_workflow.rs`, `multistep_chain.rs`).
`multistep::FamilyBudgets` is a SEPARATE struct (v7/v9/v11 budget lists byte-unchanged — verified
at HEAD: cargo-tree default sha256 `a7753795…` byte-identical to v11/v12 HEAD). Witness readbacks
rate-limited by reserved per-family `witness_budget`.

**Build gates at HEAD (verified):**
- default `cargo test` = **366/0** (== P72 baseline; byte-unchanged default).
- `cargo test --features multistep` = **696/0** (683 + 13 P72 chain delta).
- nm cfg-coverage 2/2 (`multistep_cfg_coverage`).
- cargo-tree default sha256 = `a7753795b130fcedf4d01ed4c55d0acccba70f739664c5faa04910406e0c6f34` (byte-identical).
- clippy `--features multistep` = 3 pre-existing (inject/budget.rs:56, sarif.rs:171,
  authvuln/csrf.rs:106); 0 new from v12.

## Design forks — resolved in-band (none escalated)

- **No forks.** The close shape is proven (v7/v9/v10/v11 precedent). OUT-15 is a pure
  output-honesty test addition; SEC-14 is the per-module control assertion extension +
  banned-dep-gate extension + dedicated hygiene tests; BUILD-24 is observational verification.
  The security review is the load-bearing gate.

## Scope (the P73 deliverables)

1. **OUT-15** — a comprehensive output test (`tests/multistep_output.rs`): the 8 finding kinds +
   their CWEs render across JSON/NDJSON/SARIF (auto-derived `rule_for`); every §9.3 status incl.
   `PolicyBlocked` (mutating-source chain plant) + `Unassessed` + `Unavailable`/`Degraded`/
   `Supported`/`NotObserved`/`DiscoveryOnly` renders (never silently omitted); never
   `not_present`/`clean`/CWE-840; acceptance-only ⇒ Degraded/Tentative; **`chain-xss` is NOT a
   finding kind** (asserted absent).
2. **SEC-14** — credential/state hygiene test (no sentinel/secret/PII leaks into any output —
   SEC-02 precedent; sentinels ARE self-identifying boundary markers in evidence by design);
   state-changing probe classes stay `PolicyBlocked` unless user-declared (shown in coverage
   rows); the `multistep_send_monopoly.rs` grandchild control proof (covers `multistep/**` +
   fires under test-bypass); the `sec_regression.rs` per-module control assertion extended to
   ALSO check for `_multistep_bypass_direct_send` ([RT:sec-regression-tripwire-not-extended]);
   `banned-dep-gate.sh` extended with a `--features multistep` banned-class + `serde_yaml`/
   `serde_yml`/`libxml` assertion ([RT:banned-dep-gate-not-extended]); sentinel determinism
   verification (seeded ChaCha + AtomicUsize).
3. **BUILD-24** — determinism verification (net-free fixtures; seeded ChaCha + AtomicUsize;
   per-family `FamilyBudgets` separate; witness_budget rate-limits observe); default cargo-test
   count delta vs v11 (363) documented (= +3: +1 P70 `multistep_cfg_coverage` default-running,
   +1 P70 `multistep_foundation` default lib-tests, +1 P73 `multistep_send_monopoly`
   default-running source-scan); `--features multistep` + `--features multistep,bizlogic,authvuln`
   regression green.
4. **Docs** — README + ARCHITECTURE refreshed with the two families + scope/consent/RoE
   (state-pollution, destructive-gate, declaration-as-consent, CWE-841/837 + 89/78/918/601/639).
5. **Security review** → `.planning/SECURITY-REVIEW-v12.md` (real review: the multistep tree
   adds a NEW orchestrator door (`Harness::replay_flow`) + a state-pollution surface — enumerate
   sources/sinks/sanitizers, taint, send-monopoly, honesty, credential hygiene, parse-safety;
   graded; 0 High/Critical expected).
6. **MILESTONE-AUDIT** → `.planning/MILESTONE-AUDIT-v12.md` (re-read the BUILT system at HEAD;
   PASS, HIGH grounding).

## Non-goals

- No new finding kind, no new CWE beyond {841, 837, 89, 78, 918, 601, 639}, no SARIF edits, no
  new Harness door, no new crate, no new `Locus`. The sec_regression per-module assertion
  extension + the banned-dep-gate extension are the ONLY code changes outside new test/doc
  files.
- Race/TOCTOU remains explicitly OUT (co-driver scope lock).
- SpecDerived workflow sourcing remains deferred (v12.x).
