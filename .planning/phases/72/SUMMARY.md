# Phase 72 — SUMMARY

**Phase:** Source-to-sink chain oracles (registry + sink classes)
**Requirements:** MULTISTEP-05, MULTISTEP-06
**Verdict:** ✅ PASSED — all gates green, real oracle code, no stubs.

## What landed

### MULTISTEP-05 — chain plant→observe→correlate oracle
- **`src/detect/multistep/chain.rs`** (new): `ChainDetector` — a REAL plant→observe→correlate
  oracle parameterized by `ChainClass` (5 sink classes). Replaces the 5 P70 reserved `chain-*`
  detectors.
- **Plant**: mints a run-scoped unguessable sentinel via `TaintGen::next_marker(family)` (the
  shipped `crate::evo::default_executor::TaintGen`, reused verbatim — standing invariant).
  High-entropy (32-hex splitmix64 tail). Different seeds → different markers → stale prior-run
  marker never matches (kills stale-taint FP).
- **Record**: records a `PendingChain` in the P70 `TaintChainRegistry` (`DashMap` + take-on-
  correlate dedup, sibling to `oast/pending.rs`; NOT `MintedToken`, NOT
  `drain_and_correlate` per [RT:taintchainregistry-mintedtoken-mismatch]).
- **Observe**: observes the sink endpoint on a LATER request via `Harness::observe` (GET-only,
  rate-limited by `witness_budget` — no new Harness door).
- **Correlate**: calls `drain_and_correlate_chains` (the P70 synchronous function) with an
  observe closure that checks for marker surfacing + the per-sink execution witness. The
  `take`-on-correlate discipline ensures one finding per marker (dedup).
- **Plant door**: the EXISTING `Harness::inject` (FormField/JsonBody locus → `inject_as_gated`).
  NOT `replay_flow` (auth-transition-only per [RT:replay-flow-not-generalizable]).
- **[FORK:chain-plant-destructive]**: planting at a mutating source (POST/PUT/PATCH/DELETE) is
  method-gated (gate 2) ⇒ `PolicyBlocked` without `--allow-destructive` (mass-assignment
  precedent). GET/read-only sources fire regardless. `gate_result: chain_plant_destructive_resolved`.

### MULTISTEP-06 — 5 sink-class oracles with per-sink execution witness
Each `ChainClass` variant has its OWN plant payload + execution witness (generalizes v8
`ConfidenceRule::ByProtocol`):

| Class | CWE | Plant payload | Execution witness (Firm) | Reflection-only |
|-------|-----|--------------|--------------------------|-----------------|
| `chain-sqli` | 89 | `marker'` (syntax break) | DBMS error regex (v7 `SQL_ERRORS` corpus) | Degraded |
| `chain-cmdi` | 78 | `marker;echo m{r1}$(({a}*{b}))m{r2}` (seeded canary) | `m{r1}{product}m{r2}` in body (shell computed product) | Degraded |
| `chain-ssrf` | 918 | `http://127.0.0.1:1/{marker}` (URL to fetch) | callback log shows marker (v8 OAST HTTP callback) | Degraded |
| `chain-redirect` | 601 | `evoredir{marker}.invalid` (off-origin canary) | `Location` header host == canary (v7 `retain_headers`) | Degraded |
| `chain-authz` | 639 | `marker` (comment/resource body) | marker in privileged/admin context (v5+v2 IDOR boundary) | Degraded |

### `chain-xss` DROPPED
Per [RT:storedxss-double-report-real]: the v2 `xss.rs` detector owns stored-XSS (CWE-79). The
chain registry's XSS-class correlation is an internal delegation, NOT a separate finding. P72
ships 5 chain detectors, not 6.

### Surface model extension
- **`src/surface.rs`**: `WitnessSpec` extended with `sink_class: Option<String>` (additive,
  `multistep`-gated). Values: `"sqli"` | `"cmdi"` | `"ssrf"` | `"redirect"` | `"authz"`. When
  present, the corresponding `chain-*` detector matches and checks its execution witness. When
  absent, no chain detector matches (only workflow-bypass uses the witness for step-readback).
- **`src/detect/multistep/flows.rs`**: `parse_witness` now parses `sinkClass` from the `--flows`
  JSON, validated against the 5 known classes (unknown ⇒ `ParseError`, never silent drop).

### Registration
- **`src/detect/multistep/reserved.rs`**: `RESERVED_FAMILY_CWES` → `&[]` (empty — all 6 families
  are now real oracles: `WorkflowBypassDetector` + 5 `ChainDetector`s). `reserved_detectors()`
  → `Vec::new()`. Family-name constants (`FAMILY_CHAIN_SQLI` etc.) stay — the real oracles
  reference them. Mirrors bizlogic P68's empty-reserved-set precedent.
- **`src/main.rs`**: registers 5 `ChainDetector::new(ChainClass::*)` under
  `#[cfg(feature="multistep")]`.

## Gate results

| Gate | Result |
|---|---|
| default `cargo build` | ✅ clean (0 warnings) |
| `cargo build --features multistep` | ✅ clean (1 pre-existing warning) |
| default `cargo test` | ✅ 366 green (== P71 baseline; byte-unchanged) |
| `cargo test --features multistep` | ✅ 696 green (683 + 13 delta) |
| nm cfg-coverage | ✅ 2/2 (default has no multistep-only symbols incl. `ChainDetector`/`ChainClass`; multistep has them) |
| cargo-tree default sha256 | ✅ `a7753795…` (byte-identical to v11/v12 HEAD) |
| clippy `--features multistep` | ✅ 3 pre-existing warnings (inject/budget, sarif, authvuln/csrf), 0 new from P72 code |
| sec_regression required-files | ✅ extended to `multistep/chain.rs` |
| sec_regression fires | ✅ under `--features multistep,test-bypass` (genuinely fireable) |
| `_multistep_bypass_direct_send` fires | ✅ (carries from P70) |

## Design forks resolved

- **[FORK:chain-plant-destructive]** → `PolicyBlocked` without `--allow-destructive` for mutating
  sources (mass-assignment precedent); GET/read-only sources fire regardless.
  `gate_result: chain_plant_destructive_resolved`.
- **[FORK:storedxss-dedup]** → resolved by [RT:storedxss-double-report-real]: `chain-xss`
  DROPPED entirely; v2 XSS detector owns stored-XSS.

## Probe mechanics (send-monopoly)

- **Plant probes**: `Harness::inject` (FormField/JsonBody locus → `inject_as_gated`, the EXISTING
  door) with the baseline-authenticated identity — NOT `replay_flow`.
- **Sink observations**: `Harness::observe` (GET readback), rate-limited by `witness_budget`
  (spent at the call site before observe — no new Harness door).
- **Registry correlation**: `drain_and_correlate_chains` (synchronous, NO async, NO
  `Collaborator` — a caller-supplied closure does the observe).
- **Budget**: one probe unit per candidate (`probe_budget`); one witness unit per readback
  (`witness_budget`). Both from the reserved per-family `FamilyBudgets` partition.
- **ZERO new `reqwest`/`.send`/`.execute` tokens** in the multistep tree.
