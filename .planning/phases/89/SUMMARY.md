---
phase: 89
title: "gRPC-Web observe-only Degraded parity — GRPCWEB-03, GRPCWEB-04, OUT-18 (gRPC-Web row), BUILD-30 (gRPC-Web control)"
author: architect
responsible: architect
phase_type: implementation
hard_bar: true
security_relevant: true
design_fork: false
verdict: passed
---

# Phase 89 — SUMMARY

**Phase:** bring **gRPC-Web** to its HONEST ceiling on the now-real active-discovery loop (P84
realize → P85 dispatch → P86 trio witness → P87 SOAP → P88 AsyncAPI): TRAIT `normalize`/`correlate`
from OBSERVED frames, with synthesis/active-probe honestly `Degraded` (no message descriptor; the
protobuf crate class is BANNED — FORK:grpcweb-ceiling). **OBSERVE-ONLY: NO trait `synthesize`
override ⇒ the op-loop gets `None` ⇒ NO gRPC-Web message is ever built or sent on the discovery
path.**
**Requirements:** GRPCWEB-03, GRPCWEB-04, OUT-18 (gRPC-Web row), BUILD-30 (gRPC-Web control).
**Verdict:** ✅ PASSED — all 3 success criteria green. Default byte-unchanged (cargo-tree sha
`a7753795…`, Cargo.lock diff empty, nm cfg-coverage 2/2 — all new src edits `#[cfg(feature=
"discover")]`/`proto-grpcweb`-gated; the whole `grpcweb.rs` module is `proto-grpcweb`-gated ⇒ absent
from the default rlib); default `cargo test` **375/0**; `--features discover` **609/0** (+9 new
`discover_grpcweb` + the pre-existing 9-test `grpcweb_integration.rs`, dormant under `discover` until
`proto-grpcweb` was composed, now active — a coverage gain, not a regression); send-monopoly green
(`discover`) / FIRES (`discover,test-bypass`, incl. the `src/protocol/**` scan covering grpcweb.rs's
`_bypass_direct_send@343`); clippy **0 new** (1 pre-existing: `src/detect/sarif.rs:171`). Commits
`b32f7ce` (CONTEXT/PLAN) → `794dd15` (code) → `fc7b866` (tests) + this.

## The observe-only Degraded ceiling (FORK:grpcweb-ceiling — RESOLVED in REQUIREMENTS, NOT a fork)
gRPC-Web has NO message descriptor and the protobuf crate class (`protobuf`/`prost`/`prost-build`/
`protoc`/`tonic`) is BANNED (v10 lock). A valid protobuf message body therefore CANNOT be
synthesized ⇒ synthesis + active-probe reachability are honestly `Degraded`. Discovery =
service/method/path observation + `normalize` of INCIDENTALLY-observed grpc-web-text frames +
a HONESTLY-EMPTY `correlate` (opaque bodies). **This is structurally distinct from SOAP/AsyncAPI-http
(`PolicyBlocked`):** those CAN synthesize a message but are destructive-gated; gRPC-Web CANNOT
synthesize at all ⇒ `Degraded`, never `PolicyBlocked`, never a fake Supported/Confirmed.

## What landed

### 1. GRPCWEB-03 — TRAIT `normalize` + `correlate` (the op-loop calls the trait — F3)
- `src/protocol/grpcweb.rs`, `impl ProtocolAdapter for GrpcWebAdapter` (all `#[cfg(feature=
  "discover")]`):
  - **`normalize(&obs)` → `grpcweb_normalize`:** recover `(service, method)` from `obs.endpoint` via
    the inherent `grpcweb_path_parts` (None ⇒ not a gRPC-Web endpoint ⇒ empty vec); read `grpc-status`
    from the `-text` body TRAILER frame via the inherent bounds-checked
    `GrpcWebAdapter::normalize_response(&obs.body, &[])` (OBSERVE-ONLY: the trait seam
    `ProtocolObservation` carries NO HTTP headers). `grpc-status == Some(0)` ⇒ exactly ONE `Observed`
    op (`DiscoveryProvenance::Observed`, method `POST`, id `"grpcweb <service>/<method>"`,
    `evidence_status = Unconfirmed` — a single observation never confirms; gRPC-Web has NO active
    probe). Any other outcome (non-zero / absent status, degraded non-base64 body, truncated/malformed
    framing) ⇒ the empty vec — PANIC-FREE (`parse_frames`/`normalize_response` are bounds-checked).
    Protobuf message fields are NEVER decoded.
  - **`correlate(&obs)` → `grpcweb_correlate`:** HONESTLY EMPTY. A gRPC-Web message body is
    protobuf-opaque; with NO descriptor NO field/id binding is decodable ⇒ NO producer-consumer
    `EffectLink` is observable. This explicit TRAIT override PINS the ceiling (never field-guessing —
    the FP factory the design bans). Pure.
  - **NO `synthesize`/`execute`/`execute_for_discovery` override** — the observe-only ceiling. The
    default trait `synthesize` returns `None`, so the op-loop (`realize_invoke`/`realize_invoke_metered`,
    the `adapter.synthesize(...)?` short-circuit at `discover.rs:468/511`) builds/sends NOTHING for
    gRPC-Web on the discovery path.

### 2. GRPCWEB-04 — honest Degraded synthesis/active-probe + the no-proto-body assertion
- The §9.3 `discovery_coverage_table` gRPC-Web `synthesize` + `active-probe` rows report `Degraded`
  (descriptor-absent reason), never Supported/Confirmed, never PolicyBlocked.
- A SOURCE-SCOPED assertion (`grpcweb_no_proto_body_on_discovery_path`): the `impl ProtocolAdapter
  for GrpcWebAdapter` block has NO `fn synthesize` / `fn execute` override, and neither the trait
  surface nor the discovery-path helpers (`grpcweb_normalize`/`grpcweb_correlate`) CALL a body
  builder/sender (`encode_text_frame(`/`.inject_proto(`/`.exercise(`). Runtime companion
  (`grpcweb_synthesize_returns_none_observe_only_ceiling`): the default trait `synthesize` returns
  `None` for any recovered gRPC-Web op.

### 3. OUT-18 (gRPC-Web row) + BUILD-30 (control) + byte-unchanged default
- **`src/evo/discover.rs` `discovery_coverage_table`:** replaced the single grpcweb `discover →
  Unavailable` row with the observe-only rows — `normalize` `Supported`, `correlate` `Degraded`,
  `discover` `DiscoveryOnly`, `synthesize` `Degraded`, `active-probe` `Degraded`. All families now
  render (SOAP/AsyncAPI unchanged).
- **`Cargo.toml`:** `discover = [..., "proto-grpcweb"]`. `proto-grpcweb = ["proto", "dep:base64"]`
  and `base64` is ALREADY in the DEFAULT graph (via reqwest-multipart) ⇒ composing `proto-grpcweb`
  adds ZERO new crate to ANY graph (even stronger than P87/P88). NO protobuf crate.
- **`scripts/banned-dep-gate.sh`:** discover-graph block comment updated (proto-grpcweb now composed)
  + a NEW protobuf-class check (`PROTOBUF_BANNED`) asserting the `proto-grpcweb`/`discover` graphs
  carry NO `protobuf`/`prost`/`protoc`/`tonic` crate (GRPCWEB-04 — the codec is hand-rolled).

## Key decisions (all derivable — NO co-driver fork)
- **The observe-only Degraded ceiling is RESOLVED in REQUIREMENTS (FORK:grpcweb-ceiling), not a
  fork.** No descriptor + protobuf banned ⇒ no synthesizable body ⇒ no active probe.
- **`correlate` is honestly EMPTY** — opaque protobuf bodies expose no id binding; the explicit
  override documents the ceiling (F3) without field-guessing.
- **Coverage `synthesize`/`active-probe` = `Degraded`, NOT `PolicyBlocked`** — the honest distinction
  from SOAP/AsyncAPI-http (which CAN synthesize but are destructive-gated). gRPC-Web CANNOT synthesize.
- **`normalize` grpc-status ONLY from the body trailer frame** — the trait `ProtocolObservation` seam
  has no HTTP headers, so a trailers-only-header error is not observable here (honestly no op).

## Deviations / notes
- **Default test count held at 375/0** — the whole `grpcweb.rs` module is `proto-grpcweb`-gated
  (absent from the default rlib), so there is NO always-compiled discover symbol to add as an nm
  cfg-coverage marker (unlike P87/P88's harness doors `inject_proto_metered`/`ws_send_metered`). nm
  gate stays 2/2 with the existing markers; no marker was added (adding a private free-fn marker that
  could be inlined would risk a false 2/2 break).
- **Discover count 590 → 609** — decomposed HONESTLY: +9 new `discover_grpcweb.rs`; +9 pre-existing
  `grpcweb_integration.rs` (`#![cfg(feature = "proto-grpcweb")]`, previously dormant under `discover`
  because `discover` did not compose `proto-grpcweb` until this phase — now active) + 1
  `proto-grpcweb`-conditional assertion elsewhere. A coverage gain, not new/changed contracts.
- **Two existing tests evolved (contract EVOLUTION, never a weakening — the gRPC-Web-parity
  consequence):**
  1. `tests/discover_output.rs::discovery_coverage_table_…` — grpcweb now renders its observe-only
     parity rows (`Supported` normalize + `Degraded` synthesize + `Degraded` active-probe) instead of
     a single `unavailable` row; a NEW assertion enforces the observe-only negative control
     (synth/active-probe NEVER Supported/Confirmed). SOAP/AsyncAPI assertions unchanged.
  2. `tests/banned_dep_gate.rs::build25_…` — the discover-composition baseline gains `proto-grpcweb`
     (still ZERO crate delta — base64 already in the union); a NEW assertion proves the whole
     protobuf class is ABSENT from the discover graph (GRPCWEB-04). The banned-class checks are
     STRENGTHENED, never weakened.
- **Nothing from P90 touched:** no cross-format serialization / release hardening / full BUILD-29
  membership gate / independent security review. `discover` extended to add ONLY `proto-grpcweb`.

## Files
### Modified (`#[cfg(feature="discover")]`/`proto-grpcweb`-gated where in always-compiled files)
- `Cargo.toml` — `discover` extended with `proto-grpcweb`; comment updated.
- `src/protocol/grpcweb.rs` — TRAIT `normalize`/`correlate` overrides (NO `synthesize`) + pure helpers
  `grpcweb_normalize`/`grpcweb_correlate` + the `#[cfg(feature="discover")] use super::EffectLink`.
- `src/evo/discover.rs` — `discovery_coverage_table` gRPC-Web observe-only rows + doc comment.
- `scripts/banned-dep-gate.sh` — discover-graph block comment + protobuf-class check.
- `tests/discover_output.rs` — coverage-format test expects gRPC-Web observe-only parity rows + control.
- `tests/banned_dep_gate.rs` — build25 composition baseline includes proto-grpcweb + protobuf-class assertion.
### New
- `tests/discover_grpcweb.rs` — 9 tests (net-free).
- `.planning/phases/89/{CONTEXT,PLAN,SUMMARY,VERIFICATION}.md`.

## gate_result

```yaml
gate_result:
  phase: 89
  verdict: passed
  criteria:
    SC1_GRPCWEB03_trait_normalize_status0_observed_nonzero_not_malformed_panicfree_correlate: pass
    SC2_GRPCWEB04_no_synthesize_override_optloop_None_degraded_row_no_proto_body_source_scoped: pass
    SC3_OUT18_grpcweb_degraded_coverage_row_firing_control_byte_unchanged: pass
  requirements_status:
    GRPCWEB-03: pass   # TRAIT normalize folds grpc-status:0 -> Observed (non-zero/malformed -> none, panic-free); correlate honestly empty (opaque bodies); pure; no protobuf crate; tested on the trait methods (F3)
    GRPCWEB-04: pass   # NO trait synthesize override -> op-loop gets None -> no gRPC-Web body built/sent; coverage synthesize+active-probe Degraded; source-scoped no-proto-body assertion
    OUT-18-grpcweb-row: pass   # discovery_coverage_table grpcweb rows render (normalize Supported, discover DiscoveryOnly, correlate/synthesize/active-probe Degraded)
    BUILD-30-grpcweb-control: pass  # firing negative control: positive fires on a discoverable grpc-web frame; non-zero/malformed/non-grpcweb-path control does not; synthesize None either way
  locked_constraints:
    byte_unchanged_default: pass          # cargo-tree sha a7753795…, Cargo.lock empty, nm 2/2, default 375/0; ZERO new crate declaration (proto-grpcweb pulls only base64, already in the DEFAULT graph -> zero crate in ANY graph)
    no_protobuf_crate_ever: pass          # banned-dep-gate.sh protobuf-class check + build25 protobuf-class assertion: no protobuf/prost/protoc/tonic in proto-grpcweb/discover graphs; frame codec hand-rolled, message bodies never decoded
    send_monopoly_one_chokepoint: pass    # NO new door (observe-only); send-monopoly green(discover)/FIRES(discover,test-bypass) incl. the src/protocol/** scan over grpcweb.rs _bypass_direct_send
    black_box_net_free: pass              # base64 -text frame fixtures embedded as consts; no live server; no protobuf decode
    observe_only_no_synthesis_no_active_probe: pass  # no synthesize override -> op-loop None -> nothing built/sent; source-scoped assertion; synthesize returns None at runtime
    honest_degraded_ceiling_no_overclaim: pass  # coverage synthesize/active-probe Degraded (NOT PolicyBlocked, NOT Supported/Confirmed); normalize Supported only for observed grpc-status:0 frames
    determinism: pass                     # pure normalize/correlate byte-identical under fixed observation vectors
  evidence:
    default_tests: "375/0"
    discover_tests: "609/0"       # +9 discover_grpcweb + newly-active grpcweb_integration (proto-grpcweb now composed into discover)
    discover_grpcweb_tests: "9/9"
    grpcweb_integration_tests: "9/9 (pre-existing, now active under discover)"
    discover_cfg_coverage: "2/2 (no new marker — grpcweb.rs is fully proto-grpcweb-gated, absent from the default rlib)"
    cargo_tree_sha256: a7753795b130fcedf4d01ed4c55d0acccba70f739664c5faa04910406e0c6f34
    cargo_lock_diff_vs_head: empty
    sec_regression_green: "11/11 (--features discover)"
    sec_regression_fires: "6 FAILED under discover,test-bypass (ws_send_metered_body + inject_proto_metered_body + race_burst_body + protocol_send_monopoly + evo_send_monopoly + review03)"
    banned_dep_gate: "script PASS (incl. protobuf-class check on proto-grpcweb/discover graphs); test 10/0"
    clippy_new: 0                 # 1 pre-existing (src/detect/sarif.rs:171 — not a P89 file)
    new_tests:
      - "grpcweb_normalize_status0_frame_is_observed: pass"
      - "grpcweb_normalize_nonzero_status_yields_no_op: pass"
      - "grpcweb_normalize_malformed_framing_is_panic_free: pass (truncated + non-base64 + empty)"
      - "grpcweb_normalize_non_grpcweb_path_yields_no_op: pass"
      - "grpcweb_correlate_is_honestly_empty: pass"
      - "grpcweb_synthesize_returns_none_observe_only_ceiling: pass"
      - "grpcweb_no_proto_body_on_discovery_path: pass (SOURCE-SCOPED — no synthesize/execute override, no body-builder call)"
      - "grpcweb_discovery_coverage_row_renders_degraded: pass"
      - "grpcweb_firing_control_positive_fires_negative_does_not: pass"
  block_triggered: false
  commits: [b32f7ce, 794dd15, fc7b866]
  notes: >
    gRPC-Web reaches its HONEST observe-only Degraded ceiling (FORK:grpcweb-ceiling). TRAIT
    normalize folds an incidentally-observed grpc-web-text frame (grpc-status:0 -> Observed; non-zero/
    malformed/non-base64 -> none, panic-free via the bounds-checked hand-rolled codec); TRAIT correlate
    is honestly empty (opaque protobuf bodies expose no id binding without a descriptor). NO trait
    synthesize override -> the op-loop's adapter.synthesize(...)? short-circuits None -> NO gRPC-Web
    message is ever built or sent on the discovery path (a source-scoped assertion pins it). The §9.3
    coverage synthesize/active-probe rows render Degraded (NOT PolicyBlocked — gRPC-Web CANNOT
    synthesize; NOT Supported/Confirmed). NO protobuf crate anywhere (frame codec hand-rolled; the
    banned-dep gate now asserts the protobuf class is absent from proto-grpcweb/discover). discover
    extended to add proto-grpcweb (pulls only base64, already in the DEFAULT graph -> ZERO new crate in
    ANY graph; default byte-unchanged sha a7753795…). All families now render in the coverage table;
    P90 owns cross-format serialization + release hardening + the BUILD-29 membership gate + the
    independent security review.
```
