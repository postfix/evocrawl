---
gsd_state_version: 1.0
status: "v17.0 BUILD SPAN COMPLETE. All 5 phases (96-100) done + qa-verified (P100 commit a563bc9). Honest gRPC-Web Supported via schema-aware BOLA/IDOR oracle; default byte-unchanged; musl release static. ENTERING CLOSE: security review + archaeologist docs + MILESTONE-AUDIT."
stopped_at: "P100 closed (qa passed). Build span complete. Milestone-close gate: awaiting co-driver go on security review, then docs refresh + MILESTONE-AUDIT. NOTE: ledger witness records partially absent (OMP task-subagent verification; VERIFICATION.md on disk, typed gate_result not emitted — agents_installed:false)."
last_updated: "2026-07-23T08:51:28.031Z"
last_activity: 2026-07-23 - P100 executed + verified (passed); v17 build span complete; entering close.
progress:
  total_phases: 0
  completed_phases: 0
  total_plans: 0
  completed_plans: 0
  percent: 0
---

# Project State

## Project Reference

See: .planning/PROJECT.md (updated 2026-07-23)

**Core value:** Reach the surface other crawlers can't — authenticated + JS-derived — as one fast static Rust binary.
**Current focus:** v17.0 gRPC-Web descriptor lift — recover the protobuf message SCHEMA via gRPC server-reflection (read-safe, grpc-web-text through the ONE gated door) + a pure-Rust `prost-reflect` runtime decode (NO protoc/prost-build/tonic) + a schema-aware detection oracle to an honest `Supported`. Reflection-off/undecodable stay `Degraded`.
**Status:** v17.0 IN PROGRESS. P96 done + FORK 1 RATIFIED (Option A: grpc-web-text Degraded ceiling, no_smuggle intact). Driving P97 (grpc-go-only reflection recon).

## Current Position

Phase: **P96 COMPLETE + verified (commit `1092aa3`).** SC1 dep-neutrality PASS (default sha `a7753795…` unchanged, Cargo.lock pure-additions, prost only in reflect graph, nm cfg-coverage 4/4, MSRV unaffected). SC2 codec+decode PASS (hand-rolled ServerReflectionResponse decode → prost-reflect DescriptorPool → DynamicMessage field read). SC3 transport matrix: grpc-go=viable(conditional/net-controlled); Envoy + grpcwebproxy=infeasible (bidi ServerReflectionInfo not invocable over spec-compliant grpc-web). qa verdict: **passed**. **Verdict: design_fork → PAUSED for co-driver FORK 1.**
Plan: .planning/phases/96/PLAN.md (executed).
Milestone: **v17.0 gRPC-Web descriptor lift.** 12 reqs (GRPCWEB-05..12, SEC-18, OUT-19, BUILD-31/32) across 5 phases: P96 ✅ feasibility spike (design_fork); P97 reflection client + schema recovery (read-safe, gated on FORK 1 ruling); P98 schema-aware exercise + BOLA/IDOR oracle (destructive-gated; GRPCWEB-04 rewrite; decoded-PII redaction); P99 correlate + discovery-loop + honesty matrix; P100 output + gates + release + docs.
Status: **P96 closed; FORK 1 = Option A (co-driver ratified). Driving P97.**
Last activity: 2026-07-23 - v17.0 kickoff authored + folded.

Total Phases: v1.0=8 (1-8), v2.0=5 (9-13), v3.0=7 (14-20), v4.0=6 (21-26), v5.0=6 (27-32), v6.0=7 (33-39), v7.0=6 (40-45), v8.0=7 (46-52), v9.0=7 (53-59), v10.0=5 (60-64), v11.0=5 (65-69), v12.0=4 (70-73), v13.0=6 (74-79), v14.0=4 (80-83), v15.0=7 (84-90), v16.0=5 (91-95), v17.0=5 (96-100).
Completed Phases (all milestones): 1-100. **v16.0 SHIPPED+CLOSED; v17.0 BUILD SPAN COMPLETE (96-100 all done + qa-verified); entering close.**

Progress (v17.0): [██████████] 100% build — 5/5 phases done + qa-verified. Milestone close pending (security review + docs + audit).

## Performance Metrics

- v1.0-v12.0: see prior STATE.md entries / MILESTONES.md.
- v13.0 close: 12/12 reqs; default 370/0 (byte-unchanged, sha `a7753795…`); `--features discover` 528–529/0; security review PASSED (0 High/Critical/Medium, 2 Info); MILESTONE-AUDIT-v13 = PASS (HIGH grounding). HEAD `3b688b9`.
- v14.0 close: 10/10 reqs; default 375/0 (byte-unchanged, sha `a7753795…`, Cargo.lock diff empty — zero new crates); `--features race` 520/0; `--features race,proto` 539/0; send-monopoly fires under `race,test-bypass`; clippy 0 new; musl static-PIE release default+race. Security review PASSED (0 High/Critical/Medium, 2 Info accepted); MILESTONE-AUDIT-v14 = PASS (HIGH grounding). HEAD `fff4bf7`.
- v15.0 close: 15/15 reqs; default 375/0 (byte-unchanged, sha `a7753795…`, Cargo.lock diff empty across ALL of v15 — zero new crate declarations); `--features discover` 615/0; nm cfg-coverage 2/2; both metered doors + send-monopoly fire under `discover,test-bypass`; positive discover-graph membership (exactly 6 proto-*); per-family firing controls + F2 ws-publish-never-Confirmed; clippy 0 new; musl static-PIE release default+discover ldd-clean. Security review PASSED (0 Critical/High/Medium/Low, 3 Info accepted); MILESTONE-AUDIT-v15 = PASS (HIGH grounding). HEAD `944406d`.
- v16.0 close: 11/11 reqs; default byte-unchanged (sha `a7753795…`); `--features h2probe` suite green (lib 236/0; security-review reproduced default 382/0, h2probe 516/0); h2probe graph adds exactly {fnv,h2,tokio-util}; nm cfg-coverage 2/2; send-monopoly + burst controls fire under `h2probe,test-bypass`; musl static-PIE ldd-clean; clippy 0 new. P91 spike infeasible [FORK 1] → tunnelling Branch B. Security review PASSED (0 Crit/High/Med/Low, 3 Info); MILESTONE-AUDIT-v16 = PASS (HIGH). HEAD `85c40aa` (+ close `e26779e`).

## Accumulated Context

### Decisions

Full log in PROJECT.md. v1.0–v16.0 as before. **v17.0 (kickoff, 2026-07-23):**

- **Scope [FORK 0]:** gRPC-Web descriptor lift — chosen by co-driver from the backlog (now unblocked by v16's HTTP/2 transport). Co-driver ruling on the reshaping fork: **"Push for detection/Supported"** (add a destructive-gated exercise path + a real oracle + firing control, revise GRPCWEB-04) — chosen over "recon-only lift", "import-only", and "defer".
- **Intake interrogator F1 (BLOCKER, code-verified):** the naive "decode ⇒ Supported" premise is FALSE — gRPC-Web is deliberately observe-only (`tests/discover_grpcweb.rs` GRPCWEB-04 text-asserts no adapter `synthesize`/`execute`/`.inject_proto(`; no `synthesize` ⇒ op-loop short-circuits at `evo/discover.rs:468`; grpc-web POST destructive-gated) ⇒ a descriptor decode changes nothing observable by default. §9.3 `Supported` = a fired oracle, not passive parsing.
- **[FORK:transport] → grpc-web-text-through-existing-gated-door (architect call, conservative):** native-h2 raw client is BANNED (`tests/h2desync_no_smuggle.rs` bans `SendStream`/`send_data`/`h2::client` from `src/detect/**`); reflection rides grpc-web-text through a new READ-classified door `inject_proto_read` (mirrors `inject_json_read`). **Red-team MAJOR: this is LIKELY INFEASIBLE** — `ServerReflectionInfo` is bidi-streaming, gRPC-Web can't do bidi ⇒ works ONLY against grpc-go's permissive wrapper. **FORK 1 (ratify a native-h2 client, revising `no_smuggle`) is the PROBABLE path, forced at P96-close.**
- **Decoder proven-feasible (intake, HIGH):** `prost-reflect 0.16.5` + `prost 0.14.4` — pure-Rust, no protoc/prost-build, zero banned-class hits, runtime `DescriptorPool::decode` → `DynamicMessage`, no codegen. Adds {prost-reflect, prost, prost-types, prost-derive, itertools} ONLY to a new `proto-grpcweb-reflect` graph.
- **Red-team folds (GO-WITH-FOLDS, 7 MAJOR + 5 MINOR):** transport broadened to ≥3 server surfaces + FORK-1-at-P96-close; default `Cargo.lock`-diff-empty made an explicit P96 gate (banned-class-clean ≠ graph-neutral); GRPCWEB-04 is a REWRITE delegating direct-client prohibition to the `sec_regression.rs` scan (not a carve-out); GRPCWEB-10 reframed as a NEW synthesize-driven oracle (v2 IDOR is GET-URL-only, `ProtoBody => None`); decoded field-VALUE redaction + firing PII control (SEC-18); `discover,proto-grpcweb-reflect` combo activation named; static-vs-runtime status axis split; recon firing control + determinism leg + MSRV check + P96-codec-as-seed added.

### Subsystem extension points (what v17 touches)

- **Adapter (`src/protocol/grpcweb.rs`):** add `reflect_service` (between `exercise:206` + `enrich_surface:235`); `synthesize`/`execute` overrides (GRPCWEB-09); lift `import`/`schema_coverage` runtime-guarded (report_capability ~248, discover_from_surface ~194); populate `normalize` inferred_schema (~377); non-empty `grpcweb_correlate` (~412). `_bypass_direct_send` control at grpcweb.rs:371.
- **Harness (`src/detect/harness.rs`):** new read-classified `inject_proto_read` (from `inject_proto:636`, gate 2 skipped — mirror `inject_json_read`); `PROTO_ALLOWED_HEADERS`/`retain_headers` need NO change (x-grpc-web allowlisted, grpc-status/grpc-message retained; content-type passes through).
- **Gates:** new `proto-grpcweb-reflect = ["proto-grpcweb","dep:prost","dep:prost-reflect"]` (Cargo.toml); NOT in `discover`/`proto-grpcweb` graphs; new `tests/proto_grpcweb_reflect_cfg_coverage.rs` (nm, pinned sha `a7753795…`); `tests/banned_dep_gate.rs` + `scripts/banned-dep-gate.sh` new section (positive prost membership in reflect + `discover,proto-grpcweb-reflect`; `PROTOBUF_BANNED` on proto-grpcweb/discover still passes); default `Cargo.lock` diff-empty leg.
- **Tests to rewrite:** `tests/discover_grpcweb.rs` GRPCWEB-04 observe-only source-scan (REWRITE, delegate to `sec_regression.rs` send-monopoly scan); golden coverage-row test (static Degraded + runtime axis).
- **Oracle:** reuse v2 detect engine + v5 identities (methodology only); `ProtoBody` must become an ID-bearing/injectable locus (idor.rs `locus_value:1367` / `rebuild_sibling_url:1391` return `None` for `ProtoBody` today) OR route entirely through `synthesize`.

### Pending Todos

None blocking. v17.0 requirements + roadmap locked (5 phases 96–100; intake interrogation + roadmap-red-team both folded). NEXT: `/anvil-discuss-phase 96`.

### Blockers/Concerns

- **FORK 1 is probable (red-team MAJOR).** The grpc-web-text reflection transport is likely infeasible against compliant grpc-web (bidi-streaming spec limit); P96 tests ≥3 server surfaces and, at close, routes the native-h2-invariant-revision ruling to the co-driver if it fails. Co-driver pre-briefed at kickoff.
- Substrate note: SMTC LSP may be cold — cap cert tiers at Structural, cargo authoritative for Rust.
- Two untracked SMTC memory notes (`.smtc/memories/architect-*`) from the v16 close remain untracked (do not sweep).

## Session Continuity

Last session: 2026-07-23 (v17.0 kickoff — 4-agent intake + roadmap-red-team authored + folded into PROJECT/REQUIREMENTS/ROADMAP).
Stopped at: v17.0 KICKOFF complete. NEXT: `/anvil-discuss-phase 96`.

---
*Project state — v17.0 gRPC-Web descriptor lift KICKOFF (2026-07-23). 12 reqs across 5 phases (96–100); intake + red-team folded; P96 feasibility spike gates the milestone (FORK 1 probable). Last updated: 2026-07-23.*
