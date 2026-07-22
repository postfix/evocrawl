---
phase: 89
title: "gRPC-Web observe-only Degraded parity — GRPCWEB-03, GRPCWEB-04, OUT-18 (gRPC-Web row), BUILD-30 (gRPC-Web control)"
author: architect
responsible: architect
phase_type: implementation
hard_bar: true
security_relevant: true
design_fork: false
---

# Phase 89 — PLAN

Mirror the P87/P88 family-parity shape MINUS the active leg: TRAIT `normalize`/`correlate` overrides
(observe-only), NO `synthesize` override, coverage rows rendering `Degraded`, a firing control, and
a source-scoped no-proto-body assertion. No new door, no new crate.

## Step 1 — `Cargo.toml`: extend `discover` with `proto-grpcweb`
- Line 237: `discover = [..., "proto-asyncapi", "proto-grpcweb"]`.
- `proto-grpcweb = ["proto", "dep:base64"]`; `base64` already in the default graph (reqwest-multipart)
  ⇒ ZERO new crate in ANY graph (even stronger than SOAP/AsyncAPI). Comment updated.

## Step 2 — `src/protocol/grpcweb.rs`: TRAIT overrides (all `#[cfg(feature = "discover")]`)
Add to `impl ProtocolAdapter for GrpcWebAdapter` (mirroring soap.rs; NO `synthesize`/`execute`/
`execute_for_discovery` overrides — the observe-only ceiling):
- `normalize(&self, obs) -> Vec<RecoveredOperation>` → `grpcweb_normalize(obs)`.
- `correlate(&self, obs: &[ProtocolObservation]) -> Vec<EffectLink>` → `grpcweb_correlate(obs)`.
Free helpers (`#[cfg(feature = "discover")]`):
- `grpcweb_normalize(obs)`: parse `(service, method)` from `obs.endpoint` via `grpcweb_path_parts`
  (None ⇒ not a grpc-web endpoint ⇒ empty vec). Normalize the body via
  `GrpcWebAdapter::normalize_response(&obs.body, &[])` (observe-only: NO headers on the trait seam).
  `grpc_status == Some(0)` ⇒ exactly ONE `RecoveredOperation` (adapter `grpcweb`, method `POST`, id
  `"grpcweb <service>/<method>"`, endpoint `obs.endpoint`, evidence `["observed"]`, provenance
  `Observed`, evidence_status `Unconfirmed` — a single observation never confirms; reachable false).
  Any other outcome (non-zero status / `None` / degraded / malformed framing) ⇒ empty vec (panic-free
  — `parse_frames`/`normalize_response` are bounds-checked).
- `grpcweb_correlate(_obs)`: HONESTLY EMPTY — a gRPC-Web message body is protobuf-opaque; with NO
  descriptor NO id binding is decodable (never field-guess). Explicit override (F3) documenting the
  ceiling; pure/bounds-checked. Returns `Vec::new()`.
- Imports under `#[cfg(feature = "discover")]`: `EffectLink`, `DiscoveryEvidence`, `DiscoveryProvenance`.

## Step 3 — `src/protocol/grpcweb.rs` `report_capability`: honest Degraded (already partly there)
The §9.3 adapter report already reports `import` Degraded. Leave as-is (untouched) — the
discovery-coverage table (Step 4) is the OUT-18 row that this phase owns. (report_capability is the
static §9.3 registry; the discovery_coverage_table is the discovery §9.3 view — the SC targets the
latter, matching P87/P88.)

## Step 4 — `src/evo/discover.rs` `discovery_coverage_table`: replace grpcweb `Unavailable` with parity rows
Replace the single grpcweb `discover → Unavailable` row (1416-1421) with the observe-only rows:
- `grpcweb normalize` → `Supported` ("observed grpc-web-text frame with grpc-status:0 folded into op
  facts; opaque protobuf bodies never field-decoded — GRPCWEB-03").
- `grpcweb correlate` → `Degraded` ("no id binding observable in an opaque protobuf body without a
  descriptor ⇒ no EffectLink — GRPCWEB-03").
- `grpcweb discover` → `DiscoveryOnly` ("schema-free /pkg.Service/Method endpoints recovered; Firm
  reachability needs an active probe — GRPCWEB-03").
- `grpcweb synthesize` → `Degraded` ("no protobuf descriptor + protobuf crate banned ⇒ no valid
  message body synthesizable; NO trait synthesize override ⇒ op-loop gets None — GRPCWEB-04,
  FORK:grpcweb-ceiling").
- `grpcweb active-probe` → `Degraded` ("synthesis Degraded ⇒ no message to send ⇒ reachability
  derives ONLY from incidentally observed frames, never an active probe — GRPCWEB-04").
Comment: gRPC-Web reaches its HONEST ceiling (observe-only Degraded); all families now render.

## Step 5 — `tests/discover_cfg_coverage.rs`: no NEW marker needed
No new discover-gated harness symbol (observe-only — no metered door). The trait-override helpers
`grpcweb_normalize`/`grpcweb_correlate` are free fns; add `grpcweb_normalize` as a marker to prove
the discover-gated gRPC-Web override is absent from the default rlib / present under discover.

## Step 6 — `tests/discover_output.rs`: evolve the grpcweb assertion (contract EVOLUTION, documented)
The `unavailable`-grpcweb assertion (292-300) is now false. Replace with: grpcweb renders `Supported`
normalize + `Degraded` synthesize + `Degraded` active-probe rows; NO `unavailable` grpcweb row; and a
NEGATIVE control that grpcweb synthesize/active-probe NEVER render `supported`/`confirmed` (the
observe-only ceiling — mirrors the AsyncAPI F2 control). Never weakens a security assertion.

## Step 7 — `tests/banned_dep_gate.rs`: evolve build25 baseline (contract EVOLUTION, documented)
`build25`'s proto-composition baseline (371) gains `proto-grpcweb`. The zero-crate-delta STILL holds
(base64 already in the union). The banned-class check (incl. protobuf-class absence) is unchanged.
Add an explicit assertion that the `--features proto-grpcweb` / `discover` graphs carry NO
protobuf-class crate (`protobuf`/`prost`/`prost-build`/`protoc`).

## Step 8 — NEW `tests/discover_grpcweb.rs` (`#![cfg(feature = "discover")]`, net-free)
Base64 `-text` frame fixtures embedded as consts (decoded layout documented; computed offline):
- `GRPCWEB_OK` = data frame `[0x08 0x01]` + trailer `grpc-status:0` → normalize ⇒ 1 Observed op.
- `GRPCWEB_ERR` = trailer `grpc-status:5` → normalize ⇒ empty (non-zero not observed).
- `GRPCWEB_MALFORMED` = a frame declaring a length past the buffer (truncated) → empty, panic-free.
- non-base64 body → empty (Degraded binary body, panic-free).
Tests (mirror discover_soap.rs):
1. `grpcweb_normalize_status0_frame_is_observed` — OK ⇒ 1 op, provenance Observed, method POST, id
   carries service/method, not reachable.
2. `grpcweb_normalize_nonzero_status_yields_no_op` — ERR ⇒ empty.
3. `grpcweb_normalize_malformed_framing_is_panic_free` — malformed + non-base64 ⇒ empty, no panic.
4. `grpcweb_normalize_non_grpcweb_path_yields_no_op` — a non-`/pkg.Service/Method` endpoint ⇒ empty.
5. `grpcweb_correlate_is_honestly_empty` — opaque bodies ⇒ no EffectLink even on shared bytes.
6. `grpcweb_synthesize_returns_none_observe_only_ceiling` — the TRAIT `synthesize` (default, not
   overridden) returns None for any recovered gRPC-Web op ⇒ op-loop gets None ⇒ no body built.
7. `grpcweb_no_proto_body_on_discovery_path` — SOURCE-SCOPED assertion: the discovery-path source
   (`src/evo/discover.rs` + the `impl ProtocolAdapter for GrpcWebAdapter` block) contains NO gRPC-Web
   message-body builder call (`encode_text_frame`/`inject_proto`/`exercise`) and NO `fn synthesize`
   override in the trait impl — pinned to the observe-only ceiling (GRPCWEB-04).
8. `grpcweb_discovery_coverage_row_renders_degraded` — coverage table: normalize Supported,
   synthesize + active-probe Degraded; no grpcweb Unavailable row.
9. `grpcweb_firing_control_positive_fires_negative_does_not` — positive: OK frame ⇒ 1 op; negative:
   ERR/malformed/non-grpcweb-path ⇒ none; synthesize None either way.

## Step 9 — `scripts/banned-dep-gate.sh`: comment note (proto-grpcweb now composed into discover)
The script already re-checks the resolved `--features discover` graph for banned classes; add the
discover-graph block comment noting proto-grpcweb is now composed (base64 already present ⇒ no new
crate; NO protobuf class). No logic change.

## Verification (Step 10 — capture ALL)
`cargo build`/`test` (375/0); `cargo build --features discover` + `cargo test --features discover`
(green, ≥590); `cargo tree -e no-dev | sha256sum` (== a7753795…); `git diff Cargo.lock` (empty);
`cargo clippy` default + discover (0 new; only sarif.rs:171); `discover_cfg_coverage` 2/2;
`scripts/banned-dep-gate.sh` + `cargo test --features discover --test banned_dep_gate` (clean, no
protobuf class); send-monopoly pass (`discover`) + FIRES (`discover,test-bypass`); the 9 new tests.

## Commit sequence
1. CONTEXT + PLAN (this commit).
2. Code (Cargo.toml + grpcweb.rs + discover.rs + banned-dep-gate.sh).
3. Tests (new discover_grpcweb.rs + evolved discover_output.rs/banned_dep_gate.rs/discover_cfg_coverage.rs).
4. SUMMARY + VERIFICATION (final).
