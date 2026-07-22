# Phase 89 — VERIFICATION

**Provenance:** the phase-runner authored the code + tests and ran every gate below at baseline HEAD
`7d70160` (P88 close) with the P89 edits (artifacts `b32f7ce`, code `794dd15`, tests `fc7b866` +
this). Output tails are the runner's own gate runs. The milestone-close cross-format serialization,
release hardening, BUILD-29 membership gate, and independent security review remain the separate P90
step.

## Gate runs

| Gate | Command | Result |
|------|---------|--------|
| default build | `cargo build` | ✅ clean |
| default tests | `cargo test` | ✅ **375 / 0** (awk-summed; unchanged vs P88 baseline) |
| discover build | `cargo build --features discover` | ✅ clean |
| discover tests | `cargo test --features discover` | ✅ **609 / 0** (awk-summed; ≥590 required; +9 discover_grpcweb + newly-active grpcweb_integration) |
| gRPC-Web suite | `cargo test --features discover --test discover_grpcweb` | ✅ **9 / 0** |
| no-proto-body assertion | `cargo test --features discover --test discover_grpcweb grpcweb_no_proto_body_on_discovery_path` | ✅ **1 / 0** (no synthesize/execute override; no body-builder call on the trait surface or the discovery-path helpers) |
| nm cfg-coverage | `cargo test --features discover --test discover_cfg_coverage` | ✅ **2 / 0** (default rlib has NO discover-only symbol; grpcweb.rs is fully proto-grpcweb-gated) |
| cargo-tree default sha | `cargo tree -e no-dev \| sha256sum` | ✅ `a7753795b130fcedf4d01ed4c55d0acccba70f739664c5faa04910406e0c6f34` (MATCH) |
| Cargo.lock diff vs baseline | `git diff --stat Cargo.lock` | ✅ **empty** → zero new crate declarations |
| banned-dep gate (script) | `sh scripts/banned-dep-gate.sh` | ✅ PASS (incl. the `--features discover` graph block: no banned class, no serde_yaml/serde_yml/libxml, AND no protobuf class — GRPCWEB-04; synthetic + redb-via-persist controls fire) |
| banned-dep tests | `cargo test --features discover --test banned_dep_gate` | ✅ **10 / 0** (build25 composition baseline includes proto-grpcweb + a protobuf-class-absence assertion) |
| sec_regression (green) | `cargo test --features discover --test sec_regression` | ✅ **11 / 0** |
| sec_regression FIRES | `cargo test --features discover,test-bypass --test sec_regression` | ✅ **6 FAILED**: `protocol_send_monopoly…` (covers grpcweb.rs `_bypass_direct_send`) + `evo_send_monopoly…` + `review03…` + `inject_proto_metered_body…` + `ws_send_metered_body…` + `race_burst_body…` |
| clippy default | `cargo clippy` | ✅ **0 new** (1 pre-existing: `src/detect/sarif.rs:171`) |
| clippy discover | `cargo clippy --features discover` | ✅ **0 new** (same pre-existing, confirmed at `src/detect/sarif.rs:171:12`) |

### gRPC-Web suite tail (9/9)
```
test grpcweb_correlate_is_honestly_empty ... ok
test grpcweb_discovery_coverage_row_renders_degraded ... ok
test grpcweb_normalize_malformed_framing_is_panic_free ... ok
test grpcweb_firing_control_positive_fires_negative_does_not ... ok
test grpcweb_normalize_non_grpcweb_path_yields_no_op ... ok
test grpcweb_normalize_nonzero_status_yields_no_op ... ok
test grpcweb_no_proto_body_on_discovery_path ... ok
test grpcweb_normalize_status0_frame_is_observed ... ok
test grpcweb_synthesize_returns_none_observe_only_ceiling ... ok
test result: ok. 9 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out
```

## Per-criterion verdict

### SC1 — GRPCWEB-03 TRAIT `normalize` (grpc-status:0 ⇒ Observed, non-zero/malformed ⇒ none, panic-free) + `correlate` — ✅ PASS
`grpcweb_normalize_status0_frame_is_observed`: an observed `-text` body (opaque data frame + a
`grpc-status:0` trailer frame) at a `/pkg.Service/Method` endpoint folds into exactly one op —
`adapter=grpcweb`, `method=POST`, id carries `pkg.Greeter`/`SayHello`, `DiscoveryProvenance::Observed`,
`reachable=false`. `grpcweb_normalize_nonzero_status_yields_no_op`: a `grpc-status:5` trailer ⇒ empty.
`grpcweb_normalize_malformed_framing_is_panic_free`: a truncated frame (declared length past the
buffer), a non-base64 body, AND an empty body all yield the empty vec — no panic (the hand-rolled
`parse_frames`/`normalize_response` are bounds-checked). `grpcweb_normalize_non_grpcweb_path_yields_no_op`:
even a valid grpc-status:0 frame at a non-`/pkg.Service/Method` endpoint ⇒ empty.
`grpcweb_correlate_is_honestly_empty`: two observed frames (even byte-identical opaque bodies) yield
NO `EffectLink` — opaque protobuf bodies expose no id binding without a descriptor (never
field-guessing). All tested on the TRAIT methods (`GrpcWebAdapter` via `dyn ProtocolAdapter`), not the
inherent `normalize_response@131` (which takes HTTP headers — F3). Pure, deterministic, NO protobuf crate.

### SC2 — GRPCWEB-04 observe-only ceiling: NO synthesize override ⇒ op-loop None + Degraded row + source-scoped no-proto-body assertion — ✅ PASS
`grpcweb_synthesize_returns_none_observe_only_ceiling`: the DEFAULT trait `synthesize` (NOT
overridden) returns `None` for a recovered gRPC-Web op AND a bare op ⇒ the op-loop's
`adapter.synthesize(...)?` (`discover.rs:468/511`) short-circuits ⇒ `execute_for_discovery` is never
reached ⇒ no gRPC-Web body is built or sent. `grpcweb_no_proto_body_on_discovery_path` (SOURCE-SCOPED):
the `impl ProtocolAdapter for GrpcWebAdapter` block has NO `fn synthesize` / `fn execute` override,
and neither the trait surface nor the discovery-path helpers (`grpcweb_normalize`/`grpcweb_correlate`)
CALL `encode_text_frame(` / `.inject_proto(` / `.exercise(` (call-syntax, so the `report_capability`
description string "Harness::inject_proto" is not a false positive). The coverage `synthesize` +
`active-probe` rows render `Degraded` (below).

### SC3 — OUT-18 gRPC-Web Degraded coverage row + BUILD-30 firing control + byte-unchanged default — ✅ PASS
`grpcweb_discovery_coverage_row_renders_degraded`: the `discovery_coverage_table` grpcweb rows render
`normalize` `Supported`, `discover` `DiscoveryOnly`, `correlate` `Degraded`, `synthesize` `Degraded`,
`active-probe` `Degraded` — NO grpcweb `Unavailable` row remains, and synth/active-probe NEVER render
`Supported` (the observe-only negative control). `discovery_coverage_table_renders_every_9_3_status_in_
every_format` (in `discover_output.rs`) re-confirms all 7 §9.3 statuses render across JSON/NDJSON/SARIF
with gRPC-Web's observe-only rows + the no-Supported-synth control. `grpcweb_firing_control_positive_
fires_negative_does_not`: the positive path fires on a discoverable grpc-status:0 frame; the controls
(non-zero status / malformed framing / non-gRPC-Web path) do NOT, and synthesize is None either way.
Default byte-unchanged: cargo-tree sha `a7753795…` (MATCH), Cargo.lock diff empty (`discover` extended
with proto-grpcweb pulls only base64 — already in the DEFAULT graph ⇒ ZERO new crate in ANY graph),
nm 2/2.

## Requirement status

| REQ | Status | Basis |
|-----|--------|-------|
| GRPCWEB-03 | ✅ pass | TRAIT normalize folds grpc-status:0 → Observed (non-zero/malformed/non-base64/empty → none, panic-free); correlate honestly empty (opaque bodies); pure; NO protobuf crate; tested on the trait methods (F3) |
| GRPCWEB-04 | ✅ pass | NO trait synthesize override → op-loop gets None → no gRPC-Web message built/sent; coverage synthesize+active-probe Degraded (descriptor-absent); source-scoped no-proto-body assertion + runtime synthesize-None |
| OUT-18 (gRPC-Web row) | ✅ pass | discovery_coverage_table grpcweb rows (normalize Supported, discover DiscoveryOnly, correlate/synthesize/active-probe Degraded); renders across JSON/NDJSON/SARIF |
| BUILD-30 (gRPC-Web control) | ✅ pass | firing negative control discriminates a discoverable grpc-web frame from non-zero/malformed/non-grpcweb-path; synthesize None either way |

## Locked-invariant verification

| Invariant | Status | Evidence |
|-----------|--------|----------|
| Default binary byte-unchanged; discover off-by-default; ZERO new crate declaration | ✅ | cargo-tree sha `a7753795…`; Cargo.lock diff empty; nm 2/2; default 375/0; all src edits discover/proto-grpcweb-gated (grpcweb.rs is fully proto-grpcweb-gated). proto-grpcweb pulls only base64, ALREADY in the DEFAULT graph ⇒ ZERO new crate even into discover |
| NO protobuf crate, EVER | ✅ | banned-dep-gate.sh protobuf-class check + build25 protobuf-class assertion: no protobuf/prost/prost-build/protoc/tonic in the proto-grpcweb/discover graphs; frame codec hand-rolled (parse_frames/normalize_response), message bodies never decoded |
| ONE gated send chokepoint; observe-only builds/sends nothing | ✅ | NO new door (observe-only); NO synthesize/execute override → op-loop None → nothing sent; source-scoped no-proto-body assertion; send-monopoly green(discover)/FIRES(discover,test-bypass) incl. the src/protocol/** scan over grpcweb.rs _bypass_direct_send@343 |
| Black-box / net-free; no active probe | ✅ | base64 -text frame fixtures embedded as consts; no live server; no protobuf decode; gRPC-Web has NO active probe (synthesis Degraded) |
| Honest — Degraded ceiling, no false clean/Supported | ✅ | coverage synthesize/active-probe Degraded (NOT PolicyBlocked — gRPC-Web CANNOT synthesize; NOT Supported/Confirmed); normalize Supported only for an observed grpc-status:0 frame; firing control discriminates |
| Malformed-framing safety (panic-free) | ✅ | grpcweb_normalize_malformed_framing_is_panic_free: truncated + non-base64 + empty all yield the empty vec, no panic (bounds-checked hand-rolled codec) |
| Determinism | ✅ | pure normalize/correlate byte-identical under fixed observation vectors |
| Scope discipline — no P90 leakage | ✅ | discover extended to add ONLY proto-grpcweb; no cross-format serialization / release / BUILD-29-membership / security-review work |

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
  result: "609/0 (+9 discover_grpcweb + newly-active grpcweb_integration — proto-grpcweb now composed into discover)"
  verdict: pass
- kind: gate_result
  gate: cargo_tree_sha
  command: "cargo tree -e no-dev | sha256sum"
  result: "a7753795b130fcedf4d01ed4c55d0acccba70f739664c5faa04910406e0c6f34 (MATCH)"
  verdict: pass
- kind: gate_result
  gate: cargo_lock_diff
  command: "git diff --stat Cargo.lock"
  result: "empty (zero new crate declaration; proto-grpcweb pulls only base64, already in the DEFAULT graph)"
  verdict: pass
- kind: gate_result
  gate: nm_cfg_coverage
  command: "cargo test --features discover --test discover_cfg_coverage"
  result: "2/2 (no new marker — grpcweb.rs fully proto-grpcweb-gated, absent from the default rlib)"
  verdict: pass
- kind: gate_result
  gate: banned_dep_gate
  command: "sh scripts/banned-dep-gate.sh && cargo test --features discover --test banned_dep_gate"
  result: "script PASS incl. protobuf-class check on proto-grpcweb/discover graphs; tests 10/0"
  verdict: pass
- kind: gate_result
  gate: no_protobuf_crate
  command: "banned-dep-gate.sh PROTOBUF_BANNED + build25 protobuf-class assertion"
  result: "no protobuf/prost/prost-build/protoc/tonic in proto-grpcweb or discover graphs (GRPCWEB-04)"
  verdict: pass
- kind: gate_result
  gate: send_monopoly
  command: "cargo test --features discover --test sec_regression (green) / --features discover,test-bypass (fires)"
  result: "green 11/11; FIRES 6 FAILED under test-bypass (incl. protocol_send_monopoly covering grpcweb.rs _bypass_direct_send)"
  verdict: pass
- kind: gate_result
  gate: no_proto_body_source_scoped
  command: "cargo test --features discover --test discover_grpcweb grpcweb_no_proto_body_on_discovery_path"
  result: "1/0 — no synthesize/execute override in the trait impl; no encode_text_frame(/.inject_proto(/.exercise( on the trait surface or discovery-path helpers"
  verdict: pass
- kind: gate_result
  gate: degraded_row_renders
  command: "cargo test --features discover --test discover_grpcweb grpcweb_discovery_coverage_row_renders_degraded"
  result: "1/0 — normalize Supported, discover DiscoveryOnly, correlate/synthesize/active-probe Degraded; no Unavailable; synth/active-probe never Supported"
  verdict: pass
- kind: gate_result
  gate: clippy
  command: "cargo clippy (default + --features discover)"
  result: "0 new (1 pre-existing src/detect/sarif.rs:171:12)"
  verdict: pass
- kind: gate_result
  gate: grpcweb_suite
  command: "cargo test --features discover --test discover_grpcweb"
  result: "9/9 — normalize(status0 Observed / nonzero none / malformed panic-free / non-grpcweb none), correlate(honestly empty), synthesize(None ceiling), no-proto-body(source-scoped), coverage(Degraded), firing control"
  verdict: pass
- kind: finding
  severity: info
  summary: >
    THE OBSERVE-ONLY DEGRADED CEILING (FORK:grpcweb-ceiling): gRPC-Web has NO message descriptor and
    the protobuf crate class is BANNED, so no valid protobuf body is synthesizable. gRPC-Web does NOT
    override the trait synthesize -> the op-loop's adapter.synthesize(...)? short-circuits None -> no
    gRPC-Web message is EVER built or sent on the discovery path (a source-scoped assertion pins it).
    Discovery = normalize of incidentally-observed grpc-web-text frames (grpc-status:0 -> Observed) +
    a honestly-empty correlate (opaque bodies). Coverage synthesize/active-probe render Degraded — NOT
    PolicyBlocked (the honest distinction from SOAP/AsyncAPI-http, which CAN synthesize but are
    destructive-gated) and NEVER Supported/Confirmed. NOT a gap — the ROADMAP SC + REQUIREMENTS
    FORK:grpcweb-ceiling specify exactly this ceiling.
- kind: finding
  severity: info
  summary: >
    Honesty distinction (v15 constraint 1): discover EXTENDED to add proto-grpcweb. Because
    proto-grpcweb pulls only base64 — ALREADY in the DEFAULT graph via reqwest-multipart — it adds
    ZERO new crate to ANY graph (stronger than P87/P88, which pulled quick-xml/serde_norway into the
    discover graph). Default byte-unchanged sha a7753795… holds. The banned-dep gate is STRENGTHENED
    with a protobuf-class check (no protobuf/prost/protoc/tonic in the proto-grpcweb/discover graphs).
    Two existing tests evolved to reflect gRPC-Web parity (build25 composition baseline includes
    proto-grpcweb + a protobuf-class-absence assertion; discovery_coverage_table format test expects
    gRPC-Web observe-only rows + the no-Supported-synth control) — the gRPC-Web-parity consequence,
    strengthening the assertions, never a weakening.
- kind: finding
  severity: info
  summary: >
    Discover test count 590 -> 609 decomposed HONESTLY: +9 new discover_grpcweb.rs; +9 pre-existing
    grpcweb_integration.rs (#![cfg(feature = "proto-grpcweb")], dormant under discover until this phase
    composed proto-grpcweb, now active) + 1 proto-grpcweb-conditional assertion elsewhere. A coverage
    gain, not new/changed contracts. Default stays 375/0 (grpcweb.rs is entirely proto-grpcweb-gated,
    absent from the default rlib), so no always-compiled discover symbol exists to add as an nm marker
    (nm gate stays 2/2 with existing markers).
```
