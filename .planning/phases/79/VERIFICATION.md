# Phase 79 — VERIFICATION

Driver-re-verifiable. Every claim is grounded in a real command run at HEAD after the P79 edits.
The driver independently re-verifies: sha256 + default 370 + the discover suite + sec_regression
fires + an OUT-16 output spot-check.

## Per-criterion verdict (build-side)

### SC1 — OUT-16: honest discovery output, two axes separate — ✅ PASS

**Claim:** discovered operations + inferred schemas + `EffectLink`s render across JSON/NDJSON/SARIF
with SOURCING (`provenance`) and EVIDENCE-STATUS (`evidence_status`) rendered SEPARATELY; ghost-ops
retained `Unconfirmed`; `conflicted:true` present; a per-family discovery-coverage table renders
every §9.3 status; a firing negative control asserts the honesty lattice.

**Evidence:** `tests/discover_output.rs` (6/6 pass, `--features discover`):
- `discovery_inventory_renders_two_axes_in_every_format` — every op id + BOTH axis keys
  (`"provenance":"…"` and `"evidence_status":"…"` as separate keys) + every SOURCING label
  (Declared/SpecDerived/Observed/Inferred/Probed) + every EVIDENCE-STATUS label
  (Confirmed/Probed/Inferred/Unconfirmed/PolicyBlocked/Unavailable) + `conflicted`/`true` +
  EffectLink producer/consumer/identifier, in JSON, NDJSON, AND SARIF; no `not_present`/`"clean"`/
  `TraceInferred` leak.
- `discovery_coverage_table_renders_every_9_3_status_in_every_format` — all 7 §9.3 wire labels
  (supported/discovery_only/degraded/policy_blocked/unavailable/not_observed/unassessed) in JSON,
  NDJSON, SARIF; soap/grpcweb/asyncapi present as `unavailable` rows (never omitted).
- `ghost_op_is_retained_unconfirmed_never_dropped` — the `/ghost/{id}` op renders in all three
  formats as `Unconfirmed` + `reachable:false`.
- `honesty_lattice_negative_control_fires` — the shipped report satisfies "no Confirmed without a
  witness"; a synthetic Confirmed+`reachable=false` op is FLAGGED by the same invariant (the control
  is fireable, not vacuous).
- **Real-binary spot-check:** `evocrawl scan surf.json --format json` (discover build) emits
  `discovery_coverage` with **16 rows** spanning all **7** §9.3 statuses; `--format sarif` carries
  `runs[0].properties["evocrawl/discovery_coverage"]`; the DEFAULT binary emits it 0 times
  (byte-unchanged behavior).

```
test discovery_inventory_renders_two_axes_in_every_format ... ok
test discovery_coverage_table_renders_every_9_3_status_in_every_format ... ok
test ghost_op_is_retained_unconfirmed_never_dropped ... ok
test honesty_lattice_negative_control_fires ... ok
```

### SC2 — SEC-15 (final): isolation + hygiene + destructive-gate + send-monopoly — ✅ PASS

**Claim:** state-pollution isolation; run-scoped sentinels; no captured token/secret/PII; destructive
classes `PolicyBlocked`; the discovery send-monopoly scan + `_discover_bypass_direct_send` fire under
`test-bypass`.

**Evidence:**
- State-pollution / budget / sentinels (shipped P76, re-run green):
  `no_cross_sequence_contamination_fresh_budget_and_token`,
  `detect_budget_untouched_by_discovery_probing`, `discover_active_never_charges_detect_budget`,
  `correlate_post_then_get_with_sentinel_yields_effect_link`, `correlate_stale_sentinel_no_false_edge`.
- Hygiene (new): `no_captured_secret_or_token_reaches_output` — no server-secret / transient
  discriminator-token substring in JSON/NDJSON/SARIF.
- Destructive-gate (new): `destructive_class_renders_policy_blocked` — the POST op renders
  `PolicyBlocked` + the coverage table carries a `destructive-probe`→`policy_blocked` row.
- Send-monopoly: `cargo test --features discover --test sec_regression` → 8/8 green;
  `--features discover,test-bypass` → 3 FAILED (`evo_send_monopoly_no_direct_reqwest_in_evo` +
  protocol + detect controls fire), with `src/evo/discover.rs:1215
  _discover_bypass_direct_send` explicitly listed in the failure output. (Latent compile bug in
  that control under `discover,test-bypass` fixed to the sibling `Ok(client.get(url).send().await?)`
  shape.)

### SC3 — BUILD-26: determinism + cross-feature serde + counts — ✅ PASS

**Claim:** net-free fixtures; seeded ChaCha + AtomicUsize; order-preserving/deduped schema merge;
reserved `enum_budget`; cross-feature serde (persist × discover); default count delta vs v12 (367)
documented; `--features discover` full suite green; the 4-proto regression green.

**Evidence:**
- Determinism: `op_loop_determinism_fixed_seed_byte_identical`,
  `ablation_determinism_fixed_seed_byte_identical`,
  `coordinator_determinism_fixed_seed_byte_identical`,
  `sequence_outcome_default_byte_identical_to_v12` — all pass.
- Cross-feature serde: `cargo build --features persist,discover` clean; `cargo test --features
  persist,discover` → **539** passed (533 + 6 new), no failures.
- Counts: default `cargo test` = **370** (v12 = 367; delta **+3** = 2×`discover_cfg_coverage`
  byte-neutrality assertions + 1×`build25` banned-dep dependency-graph assertion — none compile
  discovery LOGIC). `--features discover` = **528** (522 + 6). `--features
  discover,proto-openapi,proto-graphql,proto-ws` = **528**.

### SC4 — BUILD-25 re-verify at close — ✅ PASS

**Claim:** nm cfg-coverage 2/2 + cargo-tree before==after (sha256 == `a7753795…`) + banned-dep
matrix (incl. the nom/pest/lalrpop block) + clippy == HEAD baseline (zero new).

**Evidence:**
- `cargo test --features discover --test discover_cfg_coverage` → **2/2** (the cfg-gated `Invoke`
  match arm compiles to nothing under default; default rlib has no `discover`-only symbol).
- `cargo tree -e no-dev | sha256sum` == `a7753795b130fcedf4d01ed4c55d0acccba70f739664c5faa04910406e0c6f34`.
- `cargo test --test banned_dep_gate` → **10/10**: the class detector now also bans
  parser-GENERATOR crates (pest/pest_derive/pest_generator/lalrpop/lalrpop-util/peg); the new
  `build25_discover_graph_carries_no_banned_dependency_class` asserts the `--features discover` graph
  is banned-class-clean AND adds **zero crate** over its proto composition. (`nom` is a PRE-EXISTING
  legit transitive dep via `texting_robots` — part of the unchanged sha, correctly NOT banned.)
- `cargo clippy` / `cargo clippy --features discover` → 1 pre-existing warning (`sarif.rs:171`), **0
  new**.

### SC5 — Docs (README + ARCHITECTURE) — ✅ PASS

**Claim:** README + ARCHITECTURE refreshed with the discovery loop + scope/consent/RoE
(state-pollution, destructive-gate, ghost-op prevention, idempotency-FP).

**Evidence:** `README.md` new "Evolutionary API/schema operation discovery (v13, `discover`)"
section (loop stages + two-axis honesty + a Scope/Consent/RoE block covering ghost-op prevention,
destructive-gate/idempotency-FP, state-pollution isolation, anti-inference, no-secret-leak) +
`discover`/`multistep` feature-flag lines; `docs/ARCHITECTURE.md` new "v13.0" section (substrate →
normalize/correlate → active-probe → loop closure → fitness → honest output +
send-monopoly/determinism/byte-unchanged) + a feature-flags table row. `cargo test --test
docs_guard` → 2/2 (no banned grey-box headline figures).

## Locked-constraint verification

| # | Constraint | Status | Evidence |
|---|-----------|--------|----------|
| 1 | Byte-unchanged default; `discover` composition-only; zero new crate | ✅ | sha256 `a7753795…`; cfg-coverage 2/2; default binary omits discovery_coverage; build25 zero-crate-delta |
| 2 | Send-monopoly (extended, never bypassed) | ✅ | sec_regression covers `src/evo/**`; `_discover_bypass_direct_send` fires under test-bypass |
| 3 | Black-box / read-safe; destructive opt-in | ✅ | non-idempotent ops `PolicyBlocked` (DISCOVER-07); destructive-probe coverage row |
| 4 | Discovery honesty (Confirmed needs witness + threshold) | ✅ | honesty-lattice negative control fires; ghost-op retained Unconfirmed |
| 5 | Two orthogonal axes (SOURCING vs EVIDENCE-STATUS) | ✅ | separate `provenance` + `evidence_status` keys in all 3 formats; no `TraceInferred` |
| 6 | State-pollution isolation + run-scoped sentinels | ✅ | fresh-jar + sentinel + no-contamination tests green |
| 7 | Determinism + reserved budget partition | ✅ | determinism corpus byte-identical; detect-budget-untouched tests |
| 8 | Cross-feature serde (persist × discover) | ✅ | persist,discover builds + 539 tests green |

## Scope boundary (explicit — NOT done here, driver's milestone-close steps)

- Independent security review — driver step AFTER this phase.
- MILESTONE-AUDIT — driver step.
- PROJECT/STATE/MILESTONES rotation — driver step.

## gate_result

```yaml
gate_result:
  phase: 79
  verdict: passed
  criteria:
    SC1_OUT_16_honest_output_two_axes: pass
    SC2_SEC_15_isolation_hygiene_destructive_sendmonopoly: pass
    SC3_BUILD_26_determinism_crossfeature_serde_counts: pass
    SC4_BUILD_25_reverify_cfgcov_sha_banneddep_clippy: pass
    SC5_docs_readme_architecture: pass
  locked_constraints:
    byte_unchanged_default: pass          # sha256 a7753795… + cfg-coverage 2/2 + default binary omits discovery
    send_monopoly: pass                   # sec_regression covers evo tree; discover bypass fires under test-bypass
    discovery_honesty_two_axes: pass      # separate provenance/evidence_status; ghost-op retained; no TraceInferred
    cross_feature_serde: pass             # persist,discover 539 green
  evidence:
    default_tests: 370                    # v12 367 + 3 (2 cfg-coverage + 1 build25 banned-dep; no discovery logic)
    discover_tests: 528                   # 522 + 6 discover_output
    four_proto_regression_tests: 528
    persist_discover_tests: 539           # 533 + 6
    cargo_tree_sha256: a7753795b130fcedf4d01ed4c55d0acccba70f739664c5faa04910406e0c6f34
    cfg_coverage: "2/2"
    sec_regression: "8/8 green"
    sec_regression_fires: "3 controls (incl src/evo/discover.rs:1215) under discover,test-bypass"
    banned_dep_gate: "10/10 (grammar-generator block + build25 zero-crate-delta)"
    clippy_new: 0                         # 1 pre-existing (sarif.rs:171)
    determinism: byte-identical
    docs_updated: true                    # README + docs/ARCHITECTURE + docs_guard 2/2
    real_binary_discovery_coverage_rows: 16   # all 7 §9.3 statuses; default omits
  block_triggered: false
  notes: >
    Build-side close only (OUT-16 + SEC-15 final + BUILD-26 + BUILD-25 re-verify + feature docs).
    Discovery carriers land on ScanReport (low blast radius); the two honesty axes were already
    typed in P74/P76 and now render separately across JSON/NDJSON/SARIF with a per-family §9.3
    coverage table and a FIRING honesty-lattice negative control. A latent compile bug in
    _discover_bypass_direct_send under discover,test-bypass was fixed so the send-monopoly control
    is genuinely fireable in that combo. The independent security review + MILESTONE-AUDIT +
    milestone rotation are driver-orchestrated steps that run AFTER this phase.
```
