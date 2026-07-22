---
gsd_state_version: 1.0
status: "v15.0 IN PROGRESS. Phases 84-89 COMPLETE + lead-verified (2026-07-21). P89 = gRPC-Web observe-only Degraded parity: TRAIT normalize (grpc-status:0→Observed) / correlate (honestly empty), NO synthesize override ⇒ op-loop gets None ⇒ no protobuf body built/sent (source-scoped assertion), §9.3 row Degraded, malformed-framing panic-free, positive protobuf-class-absence gate (GRPCWEB-03/04). All 3 v10 families now at honest parity. Default 375/0 byte-unchanged (sha a7753795…, Cargo.lock empty — proto-grpcweb pulls only already-present base64); discover 609/0; cfg-coverage 2/2; banned-dep clean; send-monopoly fires; clippy 0 new. NEXT: /anvil-discuss-phase 90 (honest output, safety, determinism, release & close)."
stopped_at: "v15.0 phases 84-89 complete + independently verified. 6/7 done — loop proven + all 3 families (SOAP/AsyncAPI/gRPC-Web) at honest parity. NEXT: phase 90 — honest output (OUT-18 cross-format serialization), SEC-17 final, BUILD-29 positive discover-graph membership, BUILD-30 aggregate + determinism + musl release; THEN milestone close (independent security review + docs + MILESTONE-AUDIT)."
last_updated: "2026-07-21T19:30:00.000Z"
last_activity: 2026-07-21 - Phase 89 built + lead-verified: gRPC-Web observe-only Degraded (GRPCWEB-03/04); protobuf-class-absence gate; all invariants held.
progress:
  total_phases: 7
  completed_phases: 6
  total_plans: 6
  completed_plans: 6
  percent: 86
---

# Project State

## Project Reference

See: .planning/PROJECT.md (updated 2026-07-21)

**Core value:** Reach the surface other crawlers can't — authenticated + JS-derived — as one fast static Rust binary.
**Current focus:** v15.0 KICKOFF — make v13's DORMANT evolutionary active-discovery loop actually run at runtime (proven on the openapi/graphql/ws trio), then bring SOAP/gRPC-Web/AsyncAPI to discovery parity at honest ceilings.
**Status:** v15.0 IN PROGRESS — phases 84-89/90 complete + verified (loop proven + all 3 families at honest parity). v14.0 SHIPPED+CLOSED. debt=0.

## Current Position

Phase: **89 COMPLETE + lead-verified** — gRPC-Web observe-only Degraded (GRPCWEB-03/04; NO synthesize, no-proto-body, protobuf-class gate). NEXT: phase 90 — honest output, safety, determinism, release & close. `/anvil-discuss-phase 90`.
Plan: -
Milestone: **v15.0 Evolutionary discovery: runtime loop closure + protocol-family parity.** Primary goal: wire v13's dormant runtime discovery loop (realize `Action::Invoke` + feed `observed_op_reveal` + coordinator dispatch), proven end-to-end on the trio (`calibrated_ops>0` in a real scan), THEN SOAP/gRPC-Web/AsyncAPI parity. Interrogator RESHAPED at intake (BLOCKER F1, co-driver FORK 0).
Status: **Phases 84-89 complete + verified; building phase 90 (output/safety/release) next, then milestone close.**
Last activity: 2026-07-21 - Phase 89 built + verified (GRPCWEB-03/04 observe-only Degraded).

Total Phases: v1.0=8 (1-8), v2.0=5 (9-13), v3.0=7 (14-20), v4.0=6 (21-26), v5.0=6 (27-32), v6.0=7 (33-39), v7.0=6 (40-45), v8.0=7 (46-52), v9.0=7 (53-59), v10.0=5 (60-64), v11.0=5 (65-69), v12.0=4 (70-73), v13.0=6 (74-79), v14.0=4 (80-83). **v15.0 = 7 (84-90).**
Completed Phases (all milestones): 1-89. NEXT: v15.0 phase 90 → `/anvil-discuss-phase 90`.

Progress (v15.0): [████████░] 86% — phases 84-89/90 complete + verified (loop proven; SOAP+AsyncAPI+gRPC-Web parity); 1 phase remains (90 = output/safety/release) + close.

## Performance Metrics

- v1.0-v12.0: see prior STATE.md entries / MILESTONES.md.
- v13.0 close: 12/12 reqs; default 370/0 (byte-unchanged, sha `a7753795…`); `--features discover` 528–529/0; security review PASSED (0 High/Critical/Medium, 2 Info); MILESTONE-AUDIT-v13 = PASS (HIGH grounding). HEAD `3b688b9`.
- v14.0 close: 10/10 reqs; default 375/0 (byte-unchanged, sha `a7753795…`, Cargo.lock diff empty — zero new crates); `--features race` 520/0; `--features race,proto` 539/0; send-monopoly fires under `race,test-bypass`; clippy 0 new; musl static-PIE release default+race. Security review PASSED (0 High/Critical/Medium, 2 Info accepted); MILESTONE-AUDIT-v14 = PASS (HIGH grounding). HEAD `fff4bf7`.

## Accumulated Context

### Decisions

Full log in PROJECT.md. v1.0–v14.0 as before. **v15.0 (kickoff):**
- **Scope:** evolutionary discovery — runtime loop closure + protocol-family parity — chosen by co-driver from the deferred list ("soap/grpcweb/asyncapi discovery normalize/correlate").
- **[FORK:milestone-shape] → wire-runtime-loop-closure-then-family-parity (all six):** the requirements-interrogator (code-verified) found v13's evolutionary active-discovery loop is DORMANT at runtime for ALL families — `default_executor.rs:594 Action::Invoke => {}`, `observed_op_reveal` never overridden in src (`execute.rs:139` default None), `calibrated_ops` hardcoded 0 in every runtime executor ⇒ `w_discover` (`fitness.rs:113`) contributes 0, `crawl.rs` has no discovery dispatch. v13 shipped the MACHINERY + static recovery (`enrich_surface`) + the `Engine::run` op-pass scaffold + unit tests, but the active loop was never wired into a scan. "Parity" can't extend a loop that doesn't run ⇒ v15 FIRST makes it real (proven on the trio: `calibrated_ops>0`), THEN rides it for the three families. Rejected: library-parity-only (dormant baseline); re-scope to a different theme.
- **[FORK:discovery-depth] → full-loop-where-achievable-else-honest-degraded** (co-driver).
- **[FORK:grpcweb-ceiling] → honest-degraded-observe-only:** no descriptor + protobuf crate banned ⇒ no synthesis/active-probe; observe-only Degraded. Rejected: descriptor-optional (FileDescriptorSet is protobuf wire format ⇒ hand-rolled decode under the banned constraint).
- **[FORK:metered-discovery-door] → metered-variant-through-existing-gated-chain:** new `inject_proto_metered` + `ws_send_metered` thread the reserved DiscoveryBudget into gate 4 via the SAME gated chain / SAME client (NO new egress). Interrogator F6: not a pure one-arg swap — `inject_proto` uses `inject_as` (not `_gated`), `ws_send` hand-rolls its gate chain; door-body-scoped no-new-egress test required.
- **Interrogator findings folded:** F2 (AsyncAPI ws-publish fire-and-forget ⇒ ≥2-of-3 unconfirmable ⇒ never Confirmed; http-channel leg IS echo-observable) → ASYNCAPI-04 leg split; F3 (adapters' inherent normalize/synthesize have WRONG signatures for the trait the op-loop calls) → SOAP/GRPCWEB/ASYNCAPI reqs specify TRAIT overrides; F4 (`discovery_coverage_table`/`classify_probe` trio-hardcoded) → OUT-18/ASYNCAPI-04 name edit sites; F5 (parity overclaim) → resolved by FORK 0; F7 (`DiscoveryProvenance` = 5 variants {Declared,SpecDerived,Observed,Inferred,Probed}, NO TraceInferred) → corrected; F8 (byte-unchanged gate) → BUILD-29 full-hash hard-fail.

### Subsystem extension points (what v15 touches)

- **Runtime loop (`src/evo/`):** `default_executor.rs:594` (Action::Invoke no-op → realize); `execute.rs:139` (observed_op_reveal default None → override); `fitness.rs:113` (w_discover term; calibrated_ops → real); `mod.rs:380-432` (op-pass, already fed-if-supplied); `discover.rs` (realize_invoke:441 / probe_with_token:1015 / discover_active:1051 — adapter-agnostic, currently test-only callers; classify_probe:932 needs a `"http"` arm; discovery_coverage_table:1147 hardcodes the trio).
- **Coordinator (`src/crawl.rs` / `src/main.rs`):** no discovery dispatch today — the wiring site for DISCOVER-10.
- **Adapters (`src/protocol/{soap,grpcweb,asyncapi}.rs`):** each overrides only `discover` + `import`; add TRAIT `normalize`/`correlate`/`synthesize` (SOAP/AsyncAPI) or normalize/correlate observe-only (gRPC-Web). `_bypass_direct_send` controls at soap.rs:1038 / grpcweb.rs:343 / asyncapi.rs:467.
- **Harness (`src/detect/harness.rs`):** `inject_json_read_metered:560` + `replay_as_metered:992` precedent; add `inject_proto_metered` (from `inject_proto:593`) + `ws_send_metered` (from `ws_send:633`), both destructive-gated.
- **Feature/gates:** `discover` (Cargo.toml:232) extended to add `proto-soap`/`proto-grpcweb`/`proto-asyncapi` (pulls already-shipped quick-xml/base64/serde_norway into the discover graph — no new crate declaration); `discover_cfg_coverage` nm gate; `scripts/banned-dep-gate.sh` extended-discover block; `tests/sec_regression.rs` path-aware + door-body-scoped no-new-egress for the two metered doors.

### Pending Todos

None blocking. v15.0 requirements + roadmap locked (7 phases 84–90; both independence gates folded). NEXT: `/anvil-discuss-phase 84`.

### Blockers/Concerns

None blocking. Substrate note: SMTC LSP may be cold — cap cert tiers at Structural, cargo authoritative for Rust. **Latent-debt note carried from v13:** the discovery loop was dormant at runtime and v13's MILESTONE-AUDIT claimed "loop-closure integration re-read at HEAD" — v15 closes this gap for real (a factual finding, not relitigated).

## Session Continuity

Last session: 2026-07-21 (v15.0 kickoff — scope, requirements-interrogator reshape, REQUIREMENTS.md).
Stopped at: v15.0 requirements + roadmap locked + committed; ready to build. NEXT: `/anvil-discuss-phase 84`.

---
*Project state — v15.0 KICKOFF (runtime discovery loop closure + protocol-family parity). Requirements defined + interrogated. Last updated: 2026-07-21.*
