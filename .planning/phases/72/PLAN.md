# Phase 72 — Plan (Source-to-sink chain oracles)

**Goal:** Replace the 5 P70 reserved `chain-*` detectors with REAL plant→observe→correlate
oracles delivering MULTISTEP-05 + MULTISTEP-06.

## Requirements → tasks

| Req | Task |
|-----|------|
| MULTISTEP-05 | `ChainDetector` — plants a `TaintGen`-minted sentinel at a source via `Harness::inject`, records in `TaintChainRegistry`, observes sink via `Harness::observe`, correlates via `drain_and_correlate_chains`. Run-scoped unguessable token; reflection-only ⇒ Degraded. |
| MULTISTEP-06 | 5 sink-class oracles (SQLi CWE-89 / cmdi CWE-78 / SSRF CWE-918 / open-redirect CWE-601 / authz CWE-639), each with a per-sink execution witness for Firm. |

## Architecture

### `ChainClass` enum (5 variants)
Parameterizes ONE `ChainDetector` struct (mirrors `ProbeKind` in `WorkflowBypassDetector`):
- `Sqli` (89) / `Cmdi` (78) / `Ssrf` (918) / `Redirect` (601) / `Authz` (639)
- Each carries: `family()`, `cwe()`, `kind()`, `label()`, `default_seed()`.
- Each provides: `plant_payload(marker) -> String` (class-specific payload embedding the marker)
  + `check_witness(result, marker) -> WitnessVerdict` (class-specific execution witness).

### `ChainDetector` struct
```
ChainDetector {
    class: ChainClass,
    registry: Arc<TaintChainRegistry>,   // shared, like PendingRegistry
    flows: Mutex<Vec<DeclaredFlow>>,     // stored in candidates() for run() lookup
    seed: Mutex<String>,                 // surface seed for URL joining
    seen: Mutex<HashSet<String>>,        // dedup
    budgets: FamilyBudgets,              // probes + witness partitions
    obs: Mutex<ChainObs>,                // coverage state
    taint_seed: u64,                     // TaintGen seed (class-specific, deterministic)
}
```

### `run()` flow (per candidate)
1. Decode `endpoint_template` → `flow_id|step_id`.
2. Look up the `Step` (source URL, field, witness config).
3. Spend one probe unit; mint marker via `TaintGen::new(taint_seed).next_marker(family)`.
4. Build class-specific plant payload: `class.plant_payload(marker)`.
5. Record `PendingChain` in `TaintChainRegistry` (marker, family, kind, cwe, sink_url, note).
6. **Plant** at source via `Harness::inject(candidate, payload)` (the EXISTING door).
   - `MethodDenied` → `PolicyBlocked` ([FORK:chain-plant-destructive]); other gates → skip.
7. **Observe** sink via `Harness::observe(sink_url)` (rate-limited by `witness_budget`).
8. **Correlate**: check if marker surfaced in observe body.
   - Not surfaced → no finding (negative control: marker did not reach the sink).
   - Surfaced → check execution witness: `class.check_witness(result, marker)`.
     - `Firm` → Finding { confidence: Firm, cwe: Some(class.cwe()) } (execution witness fired).
     - `Degraded` → Finding { confidence: Tentative, cwe: None } (reflection-only).
9. **Registry take**: `registry.take(marker)` to consume the pending entry (dedup).

### Per-class execution witness

**SQLi (89)**: `marker'` planted. Witness: DBMS error regex from the v7 `SQL_ERRORS` corpus
(MySQL/Postgres/MSSQL/Oracle/SQLite) matches in the sink response. Generalizes v7 error fingerprint.

**cmdi (78)**: `;echo m{r1}$(({a}*{b}))m{r2}` planted (seeded ChaCha operands, v7+v8 canary).
Witness: `m{r1}{product}m{r2}` appears in sink response (shell computed the arithmetic product).

**SSRF (918)**: `http://127.0.0.1:{port}/{marker}` planted. Witness: the fixture's `/fetch` handler
records fetched URLs; observe `/ssrf-log` shows the marker (v8 OAST HTTP callback, net-free mock).
Generalizes v8 `ConfidenceRule::ByProtocol { http: Firm, dns: Tentative }`.

**open-redirect (601)**: `evoredir{marker}.invalid` planted (RFC 6761 off-origin canary host).
Witness: sink response `Location` header host == canary (v7 `retain_headers` — harness built
`redirect(none())` so 3xx keeps its `location` in `HarnessResult::headers`).

**authz (639)**: `marker` planted as a comment/resource body. Witness: marker surfaces in a
privileged/admin context (`/admin/comments`) — the planted value crossed a privilege boundary
(v5+v2 IDOR: the object is accessible in a context it should not be).

## Files

### New
- `src/detect/multistep/chain.rs` — `ChainClass` enum + `ChainDetector` oracle (5 sink classes).
- `tests/multistep_chain.rs` — net-free integration tests (per-class firing + negative controls).

### Modified (all `#[cfg(feature="multistep")]`-gated)
- `src/surface.rs` — extend `WitnessSpec` with `sink_class: Option<String>` (additive).
- `src/detect/multistep/flows.rs` — parse `sinkClass` field from `--flows` JSON.
- `src/detect/multistep/mod.rs` — add `pub mod chain`; re-export `ChainDetector` + `ChainClass`.
- `src/detect/multistep/reserved.rs` — drop all 5 `chain-*` from `RESERVED_FAMILY_CWES` (→ empty,
  since every family now has a real oracle). Keep the constants + `TaintChainRegistry` + drain.
- `src/main.rs` — register 5 real `ChainDetector`s instead of the reserved set.
- `tests/sec_regression.rs` — add `multistep/chain.rs` to required-files.
- `tests/multistep_cfg_coverage.rs` — add `ChainDetector`/`ChainClass` to nm markers.
- `tests/multistep_foundation.rs` — update 5→0 reserved detector assertions.

## Gate plan

| Gate | Target |
|------|--------|
| default `cargo build` | clean, 0 new warnings |
| `cargo build --features multistep` | clean (1 pre-existing warning) |
| default `cargo test` | green (== baseline, byte-unchanged) |
| `cargo test --features multistep` | green (683 + delta) |
| nm cfg-coverage | 2/2 (default has no multistep-only symbols incl. `ChainDetector`; multistep has them) |
| cargo-tree default sha256 | `a7753795…` (byte-identical) |
| clippy `--features multistep` | 3 pre-existing, 0 new |
| sec_regression required-files | extended to `multistep/chain.rs` |
| sec_regression fires | under `--features multistep,test-bypass` |
