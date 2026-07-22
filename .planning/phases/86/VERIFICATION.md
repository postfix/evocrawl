# Phase 86 — VERIFICATION

**Provenance:** the build agent authored the code (openapi op-id fallback + `tests/discover_witness.rs`)
and reported its tests passing, then errored (exit 1) before authoring artifacts/committing. The
**lead (architect) independently re-ran every gate below** at HEAD `302f015` (P85 close) with the P86
edits (committed `b544d37`). Output tails are pasted verbatim. This IS the independent verification for
this phase (the build agent's self-verification never landed); the milestone-close security review +
MILESTONE-AUDIT remain the separate P90 step.

## Gate runs (all lead-run)

| Gate | Command | Result |
|------|---------|--------|
| default build | `cargo build` | ✅ clean |
| default tests | `cargo test` | ✅ **375 / 0** (awk-summed; unchanged vs P84/P85 baseline) |
| discover build | `cargo build --features discover` | ✅ clean |
| discover tests | `cargo test --features discover` | ✅ **548 / 0** (+4 = the P86 witness tests) |
| witness suite | `cargo test --features discover --test discover_witness` | ✅ **4 / 0** |
| nm cfg-coverage | `cargo test --features discover --test discover_cfg_coverage` | ✅ **2 / 0** (default rlib has NO discover-only symbol) |
| cargo-tree default sha | `cargo tree -e no-dev \| sha256sum` | ✅ `a7753795b130fcedf4d01ed4c55d0acccba70f739664c5faa04910406e0c6f34` (MATCH) |
| Cargo.lock diff vs baseline | `git diff --stat 302f015..HEAD -- Cargo.lock` | ✅ **empty** → zero new crates |
| sec_regression (green) | `cargo test --features discover --test sec_regression` | ✅ **9 / 0** |
| sec_regression FIRES | `cargo test --features discover,test-bypass --test sec_regression` | ✅ **4 FAILED**: `evo_send_monopoly…` + `protocol_send_monopoly…` + `review03…` + `race_burst_body…` |
| clippy default | `cargo clippy` | ✅ **0 new** (1 pre-existing: `src/detect/sarif.rs:171`) |
| clippy discover | `cargo clippy --features discover` | ✅ **0 new** (same pre-existing) |

### witness suite tail (4/4)
```
test fit02_w_discover_ablation_delta_attributable_to_realized_discovery ... ok
test discover11_two_axis_reachability_honesty ... ok
test witness_openapi_confirmed_reachability_and_calibrated_ops ... ok
test witness_paired_non_reflecting_endpoint_stays_unconfirmed ... ok
test result: ok. 4 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out
```

## Per-criterion verdict

### SC1 — end-to-end trio witness (the acceptance proof) — ✅ PASS
`witness_openapi_confirmed_reachability_and_calibrated_ops` reaches `Confirmed` reachability via an
actually-executed ≥2-of-3 discriminator probe against a net-free loopback `FixtureServer` reflecting
`_disc`, using the **PRODUCTION `OpenApiAdapter`** over the real gated door
(`realize_invoke_metered` → `synthesize` → `execute_for_discovery` → `replay_as_metered`) — NOT a
stub (red-team m8) — and yields `calibrated_ops > 0`. The paired
`witness_paired_non_reflecting_endpoint_stays_unconfirmed` PROBES (K=3 real sends) but never echoes ⇒
stays `Unconfirmed`, `reachable=false` (no fixture short-circuit). openapi GET read-classified
(`classify_probe → Idempotent`) ⇒ net-free default gate. **Honest scoping (red-team m7):** only the
openapi leg reaches Confirmed; graphql (`_disc` embedded as field NAME, not value ⇒ no echo) and ws
(Mutating ⇒ PolicyBlocked) are DROPPED from the Confirmed-leg claim with stated reasons — openapi-alone
satisfies `calibrated_ops > 0`.

### SC2 — FIT-02 `w_discover` ablation delta > 0 attributable — ✅ PASS
`fit02_w_discover_ablation_delta_attributable_to_realized_discovery`: discovery-ON vs discovery-OFF over
the same net-free fixture, all other v3 proxies held identical, `w_discover=25`. Observed
`calibrated_ops on=1 off=0, delta=25` — delta == `calibrated_ops(ON) × w_discover`, attributable ONLY
to the realized discovery. Single-reading, seed-free (Invoke-only evaluate RNG-free). Closes v13's
moot-fitness gap (calibrated_ops was structurally 0 for the production adapter until the P86
`openapi_synthesize` op-id fallback).

### SC3 — DISCOVER-11 two-axis runtime honesty — ✅ PASS
`discover11_two_axis_reachability_honesty`: reachability reaches `Confirmed` ONLY via the executed
≥2-of-3 probe; an unprobed op renders `Unconfirmed` (never surface-inferred); SOURCING
(`DiscoveryProvenance`) renders SEPARATELY from EVIDENCE-STATUS (`DiscoveryEvidence`); both closed
enums carry NO `TraceInferred` variant.

## Requirement status

| REQ | Status | Basis |
|-----|--------|-------|
| DISCOVER-10 (witness) | ✅ pass | production OpenApiAdapter over the real door, net-free loopback; Confirmed via executed ≥2-of-3 + calibrated_ops>0; paired non-reflecting stays Unconfirmed. (Dispatch half was P85.) DISCOVER-10 now COMPLETE. |
| DISCOVER-11 | ✅ pass | Confirmed only via executed probe; unprobed→Unconfirmed; provenance ⟂ evidence-status; no TraceInferred |
| FIT-02 | ✅ pass | ablation delta=25 == calibrated_ops(1)×w_discover(25), attributable; moot-fitness gap closed |

## Locked-invariant verification

| Invariant | Status | Evidence |
|-----------|--------|----------|
| Default binary byte-unchanged; discover off-by-default; zero new crates | ✅ | cargo-tree sha `a7753795…`; Cargo.lock diff empty; nm 2/2; default 375/0; openapi fix + witness both discover-gated |
| ONE gated metered send chokepoint; realization never unmetered | ✅ | witness rides `realize_invoke_metered`→`execute_for_discovery`→`replay_as_metered`; send-monopoly green(discover)/FIRES(discover,test-bypass) |
| Black-box / net-free | ✅ | loopback raw-tokio FixtureServer; no live server |
| Honest — no fabricated/overclaimed reachability | ✅ | Confirmed only via executed echo; graphql/ws dropped with stated reason; production adapter, no stub |
| Determinism | ✅ | Invoke-only evaluate RNG-free; single-reading ablation; witness deterministic on the fixture |
| Scope discipline — no P87+ leakage | ✅ | diff = src/protocol/openapi.rs (one guarded fn) + tests/discover_witness.rs; no SOAP/gRPC-Web/AsyncAPI TRAIT surfaces, no serialization/release work |

## Records

```yaml
- kind: gate_result
  gate: default_build_test
  command: "cargo build && cargo test"
  result: "375/0 (unchanged)"
  verdict: pass
- kind: gate_result
  gate: discover_build_test
  command: "cargo build --features discover && cargo test --features discover"
  result: "548/0 (+4 P86 witness tests)"
  verdict: pass
- kind: gate_result
  gate: cargo_tree_sha
  command: "cargo tree -e no-dev | sha256sum"
  result: "a7753795b130fcedf4d01ed4c55d0acccba70f739664c5faa04910406e0c6f34 (MATCH)"
  verdict: pass
- kind: gate_result
  gate: nm_cfg_coverage
  command: "cargo test --features discover --test discover_cfg_coverage"
  result: "2/2"
  verdict: pass
- kind: gate_result
  gate: send_monopoly
  command: "cargo test --features discover --test sec_regression (green) / --features discover,test-bypass (fires)"
  result: "green 9/9; FIRES 4 FAILED under test-bypass"
  verdict: pass
- kind: gate_result
  gate: clippy
  command: "cargo clippy (default + --features discover)"
  result: "0 new (1 pre-existing src/detect/sarif.rs:171)"
  verdict: pass
- kind: gate_result
  gate: witness_fit02_discover11
  command: "cargo test --features discover --test discover_witness"
  result: "4/4 — witness Confirmed+calibrated, paired non-reflecting Unconfirmed, FIT-02 delta=25, DISCOVER-11 two-axis honesty"
  verdict: pass
- kind: finding
  severity: info
  summary: >
    Honest trio scoping (red-team m7): only the openapi leg reaches Confirmed+calibrated. GraphQL's
    synthesize embeds _disc as a selection-set field NAME (not the token value) so a reflecting fixture
    cannot echo the run-scoped token; WebSocket send classifies Mutating -> PolicyBlocked in the net-free
    default gate. Both are honestly DROPPED from the Confirmed-leg claim; openapi-alone satisfies the
    acceptance witness (calibrated_ops > 0). NOT a gap — the ROADMAP SC1 anticipates exactly this.
- kind: finding
  severity: info
  summary: >
    Process: the build agent's run errored (exit 1) after tests passed but before authoring artifacts
    or committing. The lead independently re-ran the full gate battery (all green) and authored these
    artifacts + the code commit b544d37. No fabricated results — every gate line is a lead-run command.
```
