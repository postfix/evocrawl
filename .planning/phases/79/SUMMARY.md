# Phase 79 — SUMMARY

**Phase:** Honest output (OUT-16) + safety/hygiene final (SEC-15) + determinism & byte-unchanged
re-verify (BUILD-26/BUILD-25) + feature docs — the v13.0 **build-side close**.
**Requirements:** OUT-16, SEC-15 (final), BUILD-26 (+ BUILD-25 re-verify).
**Verdict:** ✅ PASSED — all 5 build-side criteria green; default byte-unchanged (sha256
`a7753795…`, default 370, cfg-coverage 2/2); discover 528, persist×discover 539; sec_regression
8/8 green + 3 controls fire under `test-bypass` (incl. `src/evo/discover.rs:1215`); banned-dep
10/10 (grammar-generator block added); clippy 0 new; determinism byte-identical; docs shipped.

**Scope note:** this is the BUILD-side close only. The independent security review, the
MILESTONE-AUDIT, and the PROJECT/STATE/MILESTONES rotation are driver-orchestrated milestone-close
steps that run AFTER this phase — NOT done here.

## What landed (all output-rendering edits `#[cfg(feature="discover")]`-gated → default byte-identical)

### 1. OUT-16 — honest discovery output across JSON/NDJSON/SARIF

The two honesty axes already exist as separate typed fields on `RecoveredOperation`
(`provenance: DiscoveryProvenance` = SOURCING, `evidence_status: DiscoveryEvidence` =
EVIDENCE-STATUS; both closed enums with NO `TraceInferred` variant). P79 renders them:

- **`ScanReport` carriers** (`src/detect/mod.rs`) — three `#[cfg(feature="discover")]` +
  `#[serde(default, skip_serializing_if="Vec::is_empty")]` fields: `discovered_operations:
  Vec<RecoveredOperation>`, `discovery_links: Vec<EffectLink>`, `discovery_coverage:
  Vec<AdapterCapability>`. (On `ScanReport`, not `AttackSurface` — low blast radius; the ~45
  `AttackSurface` literal sites stay untouched.)
- **JSON** — via the derived `Serialize`: the two axes render as separate `provenance` +
  `evidence_status` keys; ghost-ops retained; `conflicted:true` rides inside the `inferred_schema`
  carrier.
- **NDJSON** (`ScanReport::write_ndjson`) — `kind`-tagged records `discovered_operation` /
  `discovery_link` / `discovery_coverage` (mirrors the `adapter_capabilities` / `family_coverage`
  loops).
- **SARIF** (`to_sarif`) — run-level property bags `evocrawl/discovered_operations` /
  `evocrawl/discovery_links` / `evocrawl/discovery_coverage` (added only when non-empty ⇒
  byte-identical SARIF when discovery is empty). Discovered ops are SURFACE facts, never SARIF
  results/findings.
- **`evo::discovery_coverage_table()`** (`src/evo/discover.rs`, re-exported via `evo/mod.rs`) — the
  static per-family §9.3 discovery-capability table, honest rows spanning **every** §9.3 status
  (Supported/DiscoveryOnly/Degraded/PolicyBlocked/Unavailable/NotObserved/Unassessed). Attached in
  `main.rs` after `run_scan` (mirrors the P38 `adapter_capabilities` attach) ⇒ real runtime
  presence.

### 2. SEC-15 (final) — re-confirmed + one latent bug fixed

- State-pollution isolation, reserved budget partition, run-scoped sentinels: the shipped P76 tests
  are green (`no_cross_sequence_contamination_fresh_budget_and_token`,
  `detect_budget_untouched_by_discovery_probing`, `discover_active_never_charges_detect_budget`,
  `correlate_stale_sentinel_no_false_edge`).
- **Credential hygiene** — new `no_captured_secret_or_token_reaches_output`: no server secret /
  transient discriminator token reaches JSON/NDJSON/SARIF (the token is minted→sent→checked→
  discarded, never stored on the op).
- **Destructive-gate** — non-idempotent ops render `PolicyBlocked` (op field + coverage row).
- **Send-monopoly** — `sec_regression.rs` covers `src/evo/**` (incl. `discover.rs`); under
  `--features discover,test-bypass` the `evo_send_monopoly` control FIRES on
  `src/evo/discover.rs:1215` (`_discover_bypass_direct_send`).
- **Latent bug fixed:** `_discover_bypass_direct_send` did not compile under `discover,test-bypass`
  (`reqwest::get(url).await` vs `anyhow::Result`); corrected to the sibling `Ok(client.get(url)
  .send().await?)` shape so the negative control is genuinely compilable + fireable in that combo.

### 3. BUILD-26 + BUILD-25 re-verify

- **Cross-feature serde** — `persist,discover` builds + tests green (539) ⇒ the serde-gated
  `SequenceOutcome` / `RecoveredOperation` fields tolerate a default reader (RT-03).
- **Determinism** — seeded ChaCha + `AtomicUsize` + order-preserving schema merge:
  `op_loop_determinism_fixed_seed_byte_identical`, `ablation_determinism_fixed_seed_byte_identical`,
  `coordinator_determinism_fixed_seed_byte_identical`, `sequence_outcome_default_byte_identical_to_v12`
  all pass.
- **banned-dep matrix (BUILD-25)** — extended `banned_hits` with the parser-GENERATOR block
  (`pest`/`pest_derive`/`pest_generator`/`lalrpop`/`lalrpop-util`/`peg`) + a new
  `build25_discover_graph_carries_no_banned_dependency_class` test (no banned class + no
  grammar-codegen + **zero-crate-delta over the proto composition**). NOTE: `nom` is a PRE-EXISTING
  legit transitive dep (`texting_robots`, robots.txt) in the unchanged default sha — NOT banned; the
  zero-delta check proves discover added no grammar crate.
- **nm cfg-coverage 2/2**, **cargo-tree sha256 == `a7753795…`**, **clippy 0 new** (1 pre-existing
  at `sarif.rs:171`).

### 4. Docs

- **README.md** — new "## Evolutionary API/schema operation discovery (v13, `discover`)" section
  (the loop + two-axis honesty + scope/consent/RoE: ghost-op prevention, destructive-gate,
  idempotency-FP, state-pollution, anti-inference) + `discover` (and `multistep`) feature-flag lines.
- **docs/ARCHITECTURE.md** — "## v13.0 — Evolutionary API/schema operation discovery" section
  (substrate → normalize/correlate → active-probe → loop closure → fitness → honest output +
  send-monopoly/determinism/byte-unchanged) + a feature-flags table row.
- `docs_guard.rs` green (no banned grey-box headline figures).

## Gate results (every claim a real cargo run at HEAD after the P79 edits)

| Gate | Command | Result |
|------|---------|--------|
| default build | `cargo build` | ✅ clean |
| discover build | `cargo build --features discover` | ✅ clean |
| persist,discover build (cross-feature serde) | `cargo build --features persist,discover` | ✅ clean |
| default `cargo test` | `cargo test` | ✅ **370** passed (v12 367 → +3: 2×discover_cfg_coverage + 1×build25 banned-dep; all dependency/cfg assertions, no discovery logic) |
| discover `cargo test` | `cargo test --features discover` | ✅ **528** (522 + 6 discover_output) |
| 4-proto regression | `cargo test --features discover,proto-openapi,proto-graphql,proto-ws` | ✅ **528** |
| persist,discover tests | `cargo test --features persist,discover` | ✅ **539** (533 + 6) |
| OUT-16 output tests | `cargo test --features discover --test discover_output` | ✅ 6/6 |
| nm cfg-coverage | `cargo test --features discover --test discover_cfg_coverage` | ✅ **2/2** |
| cargo-tree sha | `cargo tree -e no-dev \| sha256sum` | ✅ `a7753795b130fcedf4d01ed4c55d0acccba70f739664c5faa04910406e0c6f34` |
| sec_regression (green) | `cargo test --features discover --test sec_regression` | ✅ 8/8 |
| sec_regression FIRES | `cargo test --features discover,test-bypass --test sec_regression` | ✅ 3 FAILED (controls fire; `src/evo/discover.rs:1215` listed) |
| banned-dep matrix | `cargo test --test banned_dep_gate` | ✅ **10/10** (grammar-generator block + build25) |
| determinism | discover determinism corpus | ✅ byte-identical |
| docs guard | `cargo test --test docs_guard` | ✅ 2/2 |
| clippy default | `cargo clippy` | ✅ 1 pre-existing (sarif.rs:171), 0 new |
| clippy discover | `cargo clippy --features discover` | ✅ 1 pre-existing (sarif.rs:171), 0 new |
| real-binary smoke | `evocrawl scan … --format json/sarif` (discover build) | ✅ 16 discovery_coverage rows, all 7 §9.3 statuses; default binary omits it |

## No new design forks

OUT-16/SEC-15/BUILD-26 realized as designed. The coverage-table renders reuse the shipped
`AdapterCapability` + §9.3 lattice (no new status). The two honesty axes were already typed in
P74/P76; P79 is purely the rendering + gate re-verify + docs.

## Files

### Modified (source — all discovery edits `#[cfg(feature="discover")]`-gated)
- `src/detect/mod.rs` — 3 `ScanReport` discovery carriers + NDJSON records + `run_scan` literal init.
- `src/detect/sarif.rs` — 3 discovery property bags (non-empty-guarded).
- `src/evo/discover.rs` — `discovery_coverage_table()`; fixed `_discover_bypass_direct_send` return.
- `src/evo/mod.rs` — re-export `discovery_coverage_table`.
- `src/main.rs` — attach `discovery_coverage_table()` post-`run_scan` (cfg-gated).

### Modified (tests)
- `tests/protocol_output.rs`, `tests/sarif_export.rs` — cfg-gated discovery inits on `ScanReport`
  literals (compiled under `--features discover` via `proto`).
- `tests/banned_dep_gate.rs` — grammar-generator block + `build25_discover_graph…` test.

### New
- `tests/discover_output.rs` — 6 OUT-16 + SEC-15 tests (two-axis rendering, coverage-table every
  §9.3 status, ghost-op retention, honesty-lattice FIRING negative control, hygiene, destructive-gate).

### Docs
- `README.md`, `docs/ARCHITECTURE.md` — the v13 discovery loop + scope/consent/RoE + feature flags.
