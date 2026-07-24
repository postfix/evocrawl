---
gsd_state_version: 1.0
status: completed
stopped_at: "v18.0 SHIPPED+CLOSED (phases 101-106; security review gaps_found→both resolved; MILESTONE-AUDIT PASS). NEXT: `/anvil-new-milestone` for v19.0."
last_updated: "2026-07-23T18:40:00.000Z"
progress:
  total_phases: 106
  completed_phases: 106
  total_plans: 6
  completed_plans: 6
  percent: 100
---

# Project State

## Project Reference

See: .planning/PROJECT.md (updated 2026-07-23)

**Core value:** Reach the surface other crawlers can't — authenticated + JS-derived — as one fast static Rust binary.
**Current focus:** v18.0 gRPC completion — the three v17-backlog legs: (1) native-h2 gRPC server-reflection to reach spec-compliant grpc-web; (2) `.proto`/FileDescriptorSet local-file import; (3) destructive-gated protobuf-body mutation/fuzzing. Single-static-musl default byte-unchanged; ONE gated send authority; honest §9.3 statuses.
**Status:** v18.0 SHIPPED+CLOSED (2026-07-23). All 3 gRPC legs shipped at honest ceilings; security review gaps_found→both resolved; MILESTONE-AUDIT-v18 = PASS. NEXT: `/anvil-new-milestone` for v19.0.

## Current Position

Phase: **v18.0 COMPLETE — all 6 phases (101-106) shipped, verified, committed (3f99649→7b3cee9).** P101 foundation+spine; P102 import (runtime lift); P103 mutation family; P104 spike (protocol_viable=true); P105 native-h2 transport (VIABLE); P106 output/safety/release/docs.
Plan: — (milestone closed).
Milestone: **v18.0 gRPC completion — SHIPPED+CLOSED.** 17/17 requirements at honest ceilings. Static §9.3 import=Degraded, mutate=PolicyBlocked (lifts ride runtime axes); native-h2 second socket disclosed+machine-enforced; reachability UNSETTLED-BY-SPIKE.
Status: **v18.0 SHIPPED+CLOSED. NEXT: `/anvil-new-milestone` for v19.0.**

Total Phases: v1.0=8 (1-8), v2.0=5 (9-13), v3.0=7 (14-20), v4.0=6 (21-26), v5.0=6 (27-32), v6.0=7 (33-39), v7.0=6 (40-45), v8.0=7 (46-52), v9.0=7 (53-59), v10.0=5 (60-64), v11.0=5 (65-69), v12.0=4 (70-73), v13.0=6 (74-79), v14.0=4 (80-83), v15.0=7 (84-90), v16.0=5 (91-95), v17.0=5 (96-100), v18.0=6 (101-106).
Completed Phases (all milestones): 1-106. **v17.0 + v18.0 SHIPPED+CLOSED.**

Progress (v18.0): [██████████] 100% — 6/6 phases. Default byte-unchanged (sha a7753795); full default `cargo test` 126 binaries ok; security review resolved (no open findings ≥ medium); musl static-PIE ldd-clean.

## Accumulated Context

### Decisions

Full log in PROJECT.md. v1.0–v17.0 as before. **v18.0 (kickoff, 2026-07-23):**

- **Scope [FORK 0, co-driver]:** gRPC completion — all three v17-backlog legs (native-h2 reflection + FDS/`.proto` import + protobuf mutation). Native-h2 (Leg 1) is **feasibility-spike-gated with an honest-Degraded Branch-B fallback** (v16-P91 discipline) — chosen over "commit to revising no_smuggle now" and "drop native-h2, import+mutation only."
- **Intake research (4-agent, HIGH/source-verified, `.planning/research/v18-*.md`):** native-h2 reflection FEASIBLE-BUT-COSTLY (single-request-half-close, not bidi; reach PARTIAL/runtime-contingent; 2nd physical socket cost); FDS import zero-crate (reuse `prost-reflect DescriptorPool::decode`); `.proto`-text clean via `protox` (+4 pure-Rust crates, fork); DynamicMessage mutation zero-crate.
- **Requirements-interrogation (GO-WITH-FOLDS; 1 BLOCKER + 4 MAJOR + 6 MINOR, all folded):** BLOCKER-1 = the 2nd socket must be machine-enforced (send-monopoly coverage extended to `src/transport/**` + caller-scope control), not code-review discipline; H2GRPC-01 verdict split protocol_viable vs reachability; H2GRPC-02/03/04 depend-on spike; "zero-new-crate in ANY graph" corrected to DEFAULT-graph only.
- **Roadmap-red-team (RESHAPE-NEEDED, narrow; 1 BLOCKER + 4 MAJOR + 4 MINOR, all folded):** BLOCKER-A = the §9.3 STATIC table is built from a STATELESS `GrpcWebAdapter::new()` with a golden control banning `import != Supported` ⇒ the honest lift is the RUNTIME per-endpoint/per-family axis (v17 GRPCWEB-12 pattern), not a static-row flip; MAJOR-B `proto-h2-reflect` pin = the 9-crate reflect+h2 union (NOT the `{fnv,h2,tokio-util}` h2-increment); MAJOR-C `proto-grpcweb-mutate` composes reflect+discover (not reflect-only); MAJOR-D extend the whole source-diff cfg-coverage guard suite; MAJOR-E caller mechanism (bare-`h2grpc` scan + non-transport door return type) finalized in P105.

### Subsystem extension points (what v18 touches — from `.planning/research/v18-subsystem-map.md`)

- **New `src/transport/h2grpc.rs`** (Leg 1, OUTSIDE `src/detect/**`) — the tonic-free native-h2 reflection client; reached ONLY via a new gated harness door `Harness::inject_h2_reflect` (mirrors `inject_proto_read` gate chain, returns a NON-transport type).
- **`src/protocol/grpcweb.rs`** — `report_capability` §9.3 rows (:575-605, import Degraded/mutate PolicyBlocked STATIC — stay honest; runtime axis lifts); `with_reflect_pools` (:298, import carrier); `proto_body_set_field` (:483, raw-wire mutate); `synthesize_frame` (:551).
- **`src/protocol/grpcweb_reflect.rs`** — `descriptor_pool_from_files` (:326, Leg-2 FDS reuse point); reflection wire codec (reused byte-for-byte by native-h2).
- **`src/detect/harness.rs`** — `inject_proto` (:636, Leg-3 destructive door); the 5-gate chain `inject_as_gated` (:456); PROTO_ALLOWED_HEADERS.
- **New mutation engine** beside `src/detect/grpcweb_oracle.rs` (Leg 3); reuses v17 OracleStatus/redaction + v2 sqli/ssti corpora.
- **Gates to extend (never bypass):** `tests/sec_regression.rs` (send-monopoly → add `src/transport/**` + caller-scope control); `tests/h2desync_no_smuggle.rs` (negative companion clause for the transport module); `tests/banned_dep_gate.rs` (per-graph membership pins); `tests/grpcweb_reflect_cfg_coverage.rs` (NON_DEFAULT_CFGS + ALWAYS_COMPILED_EDITED + per-feature nm marker sets); golden `tests/discover_grpcweb.rs:289-309` (rewrite conditionally IF static row state-threaded).

### Pending Todos

None blocking. v18.0 requirements + roadmap LOCKED; both independence gates folded. NEXT: `/anvil-discuss-phase 101`.

### Blockers/Concerns

- **Native-h2 (Leg 1) is the only high-uncertainty leg — spike-gated.** P104 records a typed `gate_result` (protocol_viable vs reachability); on infeasible, P105 is proven-Degraded Branch-B and legs 2/3 (already shipped by then) are unaffected. Reachability is NEVER asserted by the net-free spike — it is a runtime per-target observation.
- **Second physical egress socket (Leg 1)** is a disclosed locked-constraint honesty delta; machine-enforced via extended send-monopoly coverage + caller-scope control (NOT code-review discipline).
- **STATIC §9.3 row lift is architecturally gated** — `report_capability` is stateless + a golden control bans `import != Supported`; import/mutate lift the RUNTIME axis (v17 GRPCWEB-12), the static row only via a deliberate golden-rewritten state-threaded change.
- Substrate note: SMTC LSP may be cold — cap cert tiers at Structural, cargo authoritative for Rust. OMP `agents_installed:false` ⇒ machine-typed `gate_result` records partial (VERIFICATION.md verdicts on disk).
- Untracked SMTC memory notes (`.smtc/memories/architect-*`) from prior closes remain untracked (do not sweep).

## Session Continuity

Last session: 2026-07-23 (v18.0 kickoff — 4-agent intake research + requirements-interrogation + roadmap-red-team authored + folded into PROJECT/REQUIREMENTS/ROADMAP).
Stopped at: v18.0 KICKOFF COMPLETE. NEXT: `/anvil-discuss-phase 101`.

---
*Project state — v18.0 gRPC completion KICKOFF COMPLETE (2026-07-23). 17 requirements across 6 phases (101-106); intake research + both independence gates folded. P104 feasibility spike gates the native-h2 leg (Branch-B fallback). Last updated: 2026-07-23.*
