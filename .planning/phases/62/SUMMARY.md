---
author: architect
responsible: architect
phase: 62
status: complete
verdict: passed
parent_artifacts: [.planning/ROADMAP.md]
---

# Phase 62 SUMMARY — gRPC-Web

## Design fork resolved (co-driver)

```yaml
gate_result:
  id: p62-grpcweb-crate
  phase: 62
  decision: "Hand-roll the frame codec, NO protobuf crate. Descriptor import/reflection report honest Degraded (no field decode; matches 'no guessed decode'). proto-grpcweb = [proto, dep:base64] (no new crate). Milestone stays at 2 new crates total (quick-xml, serde_norway)."
  evaluator: co-driver
  status: pass
```

## What shipped

- **gRPC-Web adapter (`src/protocol/grpcweb.rs`).** `GrpcWebAdapter`:
  - `discover_from_surface` — schema-free `/pkg.Service/Method` endpoint recovery (dotted-service +
    leading-upper method heuristic); honest `schema_coverage = degraded` (fields never decoded). (GRPCWEB-01)
  - Hand-rolled frame codec: `encode_text_frame` (5-byte prefix + base64 `-text`), `parse_frames`
    (**bounds-checked, panic-free** — oversized/truncated length bails, never slices past end),
    `grpc_status_from_trailer`, `normalize_response` — base64-decode → Degraded on binary body
    ([RT:grpcweb-binary]); grpc-status from the trailer frame OR the retained HTTP header for
    trailers-only errors ([RT:grpcweb-status]). (GRPCWEB-02)
  - `exercise` via `Harness::inject_proto` (`application/grpc-web-text` + `x-grpc-web`, destructive-gated).
  - `report_capability`: discover Supported, **import Degraded** (no descriptor decode), execute
    Supported (gated), mutate PolicyBlocked.
- **retain_headers additive ([RT:grpcweb-status]).** The whole-const RETAINED pair refactored into 4
  cfg-materialized combos so `authvuln × proto-grpcweb` composes; default + authvuln builds stay
  byte-identical; `proto-grpcweb` adds `grpc-status`/`grpc-message`. Behavior test extended to all 4 combos.
- **Surface + output.** `GrpcWebEndpoint` + `AsyncApiChannel` surface types + `grpcweb_endpoints` /
  `asyncapi_channels` `AttackSurface` fields + NDJSON records (both added now; AsyncApi populated in P63).
  ~30 construction sites swept (mechanical, delegated to a sonic worker, compile-verified).
- **Scan wiring.** `#[cfg(proto-grpcweb)]` enrich block in `src/main.rs` (pure discovery, no CLI flag).
- **Tests (`tests/grpcweb_integration.rs`, net-free, 9).** discovery, frame round-trip, **panic-free
  on oversized/truncated frames**, binary-body→Degraded, trailers-only-header status, gated execute
  round-trip, honest-coverage (import Degraded) firing control.

## Evidence (gates green)

- `tests/grpcweb_integration` **9/9**; `--features proto-grpcweb` full **382/0**; default **360/0**
  (byte-unchanged; nm cfg-coverage clean).
- `retained_set_is_exact_for_this_build` passes under default / authvuln / proto-grpcweb /
  authvuln+proto-grpcweb (4-combo composition, [RT:grpcweb-status]).
- Send-monopoly clean; `grpcweb.rs` `_bypass_direct_send` fires under `test-bypass`.
- banned-dep gate PASS (proto-grpcweb graph adds NO crate — base64 already resolved; no `*-sys`).
- clippy == pre-existing `src/detect/sarif.rs:171` baseline (zero new).
