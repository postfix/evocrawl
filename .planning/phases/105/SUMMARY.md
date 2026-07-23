---
author: architect
phase: 105
verdict: passed
requirements: [H2GRPC-02, H2GRPC-03, H2GRPC-04]
branch: VIABLE
---

# Phase 105 — Summary (Leg 1: native-h2 transport build — VIABLE branch)

**The walled native-h2 gRPC server-reflection transport, its gated door, and the honest runtime reach
lift are SHIPPED and machine-enforced.** The P104-proven tonic-free `h2 0.4` recipe is now production
code in `src/transport/h2grpc.rs` (OUTSIDE `src/detect/**`), reached ONLY through the anonymous,
read-only `Harness::inject_h2_reflect` door, which returns a **NON-transport type** (a decoded
`ServerReflectionResponse`). Native-h2 reflection lifts a per-endpoint `schema_coverage`
`degraded`→`supported` ONLY for origins that answer native `application/grpc` AND reflect — proven on a
**net-free 127.0.0.1 loopback native-h2 fixture** (NEVER a live Envoy) — OR-merged with the v17
grpc-web-text lift and recording WHICH transport won (second-socket auditability). The default
single-static-musl binary is byte-unchanged (`cargo tree -e no-dev` sha `a7753795…` held; Cargo.lock
default diff empty; `h2`/`bytes`/`tokio-rustls` are the disclosed proto-h2-reflect-graph delta, zero in
the default graph).

## What was built

- **`src/transport/h2grpc.rs` (H2GRPC-02):** the production client — `reflect(authority, service)`
  (TLS from `fetch::rustls_config()` + ALPN `h2`) and `reflect_with_config(authority, service, cfg)`
  (the net-free seam). `reflect_once` performs ONE single-request-then-half-close
  `ServerReflectionInfo` round-trip (TCP → rustls(ring) ALPN-`h2` → `h2::client::handshake` →
  `send_request(end=false)` → one `send_data(frame, end=true)` → drain DATA → read trailers
  `grpc-status`), with v1→v1alpha fallback, decoding via the v17 codec reused byte-for-byte. FIXED
  reflection `:path`; no request body beyond the one frame; no second RPC. nm marker
  `h2_reflect_transport_marker`; the `_h2grpc_abuse_control` `test-bypass` control is KEPT.
- **`Harness::inject_h2_reflect` (H2GRPC-03):** gate chain scope→skip-method→destructive-URL→budget→
  rate, then delegates to `transport::h2grpc::reflect`. Anonymous (no identity threaded to the raw
  socket). Returns `Result<grpcweb_reflect::ServerReflectionResponse, HarnessError>` — a NON-transport
  type; `harness.rs` holds only the gate chain + the call (no raw-h2 token).
- **H2GRPC-04 runtime reach lift:** new `GrpcWebEndpoint.reflect_transport` field;
  `GrpcWebAdapter::{enrich_surface_reflect_h2, reflect_service_h2, lift_native_h2, merged_with}`; the
  v17 `enrich_surface_reflect` now tags its lift `"grpc-web-text"`. Wired in `main.rs` after the
  grpc-web-text pass (OR-merge; native-h2 pools merged for `normalize`/the oracle).

## Files touched

Modified: `Cargo.toml`, `src/transport/h2grpc.rs` (reserved stub → production client),
`src/detect/harness.rs`, `src/surface.rs`, `src/protocol/grpcweb.rs`, `src/main.rs`,
`tests/v18_cfg_coverage.rs` (H2_REFLECT_MARKERS → `h2_reflect_transport_marker`),
`tests/grpcweb_reflect_output.rs`, `tests/protocol_output.rs` (new field on the two literals).
New: `tests/h2grpc_transport.rs` (net-free transport + door + lift proof).

## Key decisions

- **Door returns `ServerReflectionResponse` (NON-transport).** Chosen over any `h2` handle so the
  caller-scope `h2grpc` ban holds; `grpcweb.rs` reaches the transport ONLY via the door and never
  names the walled module.
- **Net-free testability via a config seam, not a webpki bypass in production.** `reflect_with_config`
  lets the loopback fixture inject an accept-any-cert config; production `reflect` uses real webpki
  roots. The door test confirms production cert verification is intact (webpki rejects the self-signed
  loopback ⇒ honest `Err`, never a fabricated success).
- **STATIC §9.3 row UNTOUCHED — runtime-axis lift ONLY (typed decision below).** H2GRPC-04 lifts the
  per-endpoint runtime `schema_coverage`; `report_capability` and the golden never-Supported control
  are unchanged. No deliberate golden-rewrite is warranted (reflection is recon, mirroring the v17
  grpc-web-text precedent).
- **`bytes`/`tokio-rustls` added as optional deps.** Both already resolve in the DEFAULT `-e no-dev`
  graph, so this is a declaration-only change: default sha held, Cargo.lock unchanged, 9-crate delta
  intact.
- **Honest boundary:** the net-free fixture proves the LIFT MECHANISM (protocol + wiring), NOT that a
  real Envoy grpc_web front passes native `application/grpc` through — that stays the runtime
  per-target observation H2GRPC-01 deferred (UNSETTLED-BY-SPIKE). The second physical egress socket is
  DISCLOSED (module doc, door doc, `reflect_transport` evidence), not hidden.

## Gate results

- default_sha_held: **y** (`a7753795b130fcedf4d01ed4c55d0acccba70f739664c5faa04910406e0c6f34`);
  cargo_lock_default_empty: **y**.
- default `cargo build` + `--no-default-features --features proto-h2-reflect` + all-legs combined:
  **all green**; full default `cargo test`: **green** (125 test binaries ok, 0 failed).
- net-free `tests/h2grpc_transport.rs`: **10/10** (transport round-trip + v1→v1alpha; reflecting lift
  + native-h2 tag; reflection-off / reflection-behind-auth / unreachable stay degraded; OR-merge
  preserves grpc-web-text; 4 door-gate tests).
- banned_dep_gate: **15/15** (proto-h2-reflect = the exact 9-crate reflect+h2 union; delta re-derived).
- v18_cfg_coverage: **6/6** (default rlib carries no v18 symbol; `h2_reflect_transport_marker` present
  in the proto-h2-reflect rlib; source-diff green).
- sec_regression: **12/12** (transport send-monopoly + caller-scope `h2grpc` ban) — and all three
  `#[cfg(test-bypass)]` firing controls FIRE (`transport_send_monopoly_*`, `h2grpc_caller_scope_*`,
  `no_abuse_primitive_in_h2grpc_transport`).
- h2desync_no_smuggle: **2/2** (companion clause green; no banned token in `src/detect/**`).
- reflect/h2probe/race/v18 cfg-coverage source-diff guards: **all green** (harness.rs + main.rs edits
  fully inside strippable `proto-h2-reflect` regions).
- v17 grpcweb suite (recon/output/transport/correlate/oracle/discover/protocol_output/import/mutate):
  **all green**.
- clippy 0 new on proto-h2-reflect: **y** (the 2 remaining lib warnings — `sarif.rs:171`,
  `grpcweb.rs:786` — are PRE-EXISTING, line-shifted by this phase's additions, not introduced).

Full observed output in VERIFICATION.md.

## Records

```yaml
gate_result:
  id: H2GRPC-02-03-04-build
  phase: 105
  requirements: [H2GRPC-02, H2GRPC-03, H2GRPC-04]
  branch: VIABLE
  evaluator: "cargo build/test over the proto-h2-reflect graph + the P101 gate suite (net-free)"
  transport_walled: true          # src/transport/h2grpc.rs OUTSIDE src/detect/**; reached only via
                                  # Harness::inject_h2_reflect; caller-scope bans bare `h2grpc` elsewhere.
  door_returns_non_transport: true # ServerReflectionResponse (decoded Vec<u8>/names/error), no h2 handle.
  default_byte_unchanged: true     # sha a7753795… held; Cargo.lock default diff empty.
  nine_crate_union_pin: true       # proto-h2-reflect delta == {either,fnv,h2,itertools,prost,
                                  # prost-derive,prost-reflect,prost-types,tokio-util}; bytes/tokio-rustls
                                  # already in DEFAULT ⇒ not in the delta.
  no_smuggle_green: true           # no h2::client/SendStream token in src/detect/**; companion clause green.
  runtime_lift_verified_netfree: true  # loopback native-h2 fixture: reflecting origin lifts
                                  # schema_coverage degraded->supported (reflect_transport="native-h2");
                                  # reflection-off/behind-auth/unreachable stay degraded (firing controls).
  or_merge_transport_recorded: true    # OR-merged with grpc-web-text; achieving transport recorded.
  firing_controls_fire: true       # all 3 #[cfg(test-bypass)] controls FAIL-as-expected under test-bypass.
  reachability: UNSETTLED-BY-SPIKE # net-free fixture proves the LIFT MECHANISM, NOT real-Envoy reach.
  verdict: pass
```

```yaml
decision:
  id: H2GRPC-04-static-row
  phase: 105
  fork: "STATIC §9.3 report_capability row rewrite vs runtime-axis lift only"
  choice: "runtime-axis lift ONLY — the STATIC §9.3 row is UNTOUCHED (no golden rewrite)"
  evaluator: architect
  rationale: >
    H2GRPC-04 is a RUNTIME per-target observation (native-h2 lifts the per-endpoint schema_coverage on
    the v17 GRPCWEB-12 axis). report_capability is STATELESS and the golden discover_grpcweb.rs
    never-Supported control asserts the static rows unchanged; reflection is recon, not a static
    capability claim — exactly the v17 grpc-web-text precedent (enrich_surface_reflect lifts runtime,
    never the static row). No deliberate state-threaded, golden-rewritten change is warranted, so the
    static row stays its honest ceiling and the runtime axis (schema_coverage + reflect_transport)
    carries the truth. The grpcweb_report_capability_static_rows_unchanged golden stays green.
  verdict: resolved
```

## Handoff to P106 (output, safety, determinism, release & close)

- OUT-20: render the native-h2 runtime reflection axis + `reflect_transport` across JSON/NDJSON/SARIF
  (the field already serializes, skip-if-empty; second-socket auditability is present in the surface).
- SEC-19 final: re-assert the door + companion + send-monopoly + caller-scope + firing controls; add
  the net-free deterministic suite over the reflection-recon path (net-free fixture already exists).
- BUILD-34: musl static-PIE release build for `proto-h2-reflect`; README/ARCHITECTURE refresh with the
  native-h2 second-socket disclosure + scope/consent/RoE.
- The native-h2 reach remains a RUNTIME per-target observation; never claim real-Envoy reachability.
