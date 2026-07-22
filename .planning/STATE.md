---
gsd_state_version: 1.0
status: "v16.0 SHIPPED+CLOSED — Honest HTTP/2 transport + safe h2 detection. 11/11 reqs; 5 phases (91–95) complete. Default byte-unchanged (sha a7753795…); h2probe suite green; independent security review PASSED (0 Crit/High/Med/Low, 3 Info); MILESTONE-AUDIT-v16 = PASS (HIGH). debt=0. HEAD 85c40aa (+ close artifacts). NEXT: /anvil-new-milestone (v17.0)."
stopped_at: "v16.0 SHIPPED+CLOSED — build (P91–95) + independent security review + MILESTONE-AUDIT all PASS; close artifacts committed. Awaiting co-driver: next milestone or ship."
last_updated: "2026-07-21T23:59:00.000Z"
last_activity: "2026-07-21 - v16.0 autonomous build+close complete — phases 91–95 shipped (fresh per-phase runner + driver re-verification), security review PASSED, MILESTONE-AUDIT-v16 PASS."
progress:
  total_phases: 5
  completed_phases: 5
  total_plans: 5
  completed_plans: 5
  percent: 100
---

# Project State

## Project Reference

See: .planning/PROJECT.md (updated 2026-07-21)

**Core value:** Reach the surface other crawlers can't — authenticated + JS-derived — as one fast static Rust binary.
**Current focus:** v16.0 SHIPPED+CLOSED. HTTP/2 transport (off-by-default `h2probe`; pure-Rust `h2 0.4`, NO aws-lc; cfg-gated ALPN) + hidden-h2 discovery (`DiscoveryOnly`) + downgrade fingerprint (`DiscoveryOnly`/`Degraded`) + rapid-reset resilience (`Degraded`) + honest `Unavailable` for the tunnelling + malformed suites (P91 feasibility spike = infeasible [FORK 1] → Branch B). Reshaped by 4-dim research [FORK 0].
**Status:** v16.0 SHIPPED+CLOSED — 11/11 reqs; independent security review PASSED; MILESTONE-AUDIT-v16 = PASS; default byte-unchanged (sha a7753795…). debt=0. HEAD 85c40aa (+ close artifacts). NEXT: `/anvil-new-milestone` (v17.0).

## Current Position

Phase: **v16.0 SHIPPED+CLOSED.** Phases 91–95 built + verified via autonomous driver-loop (fresh isolated per-phase runner → independent driver gate re-verification → driver commit); independent security review PASSED; MILESTONE-AUDIT-v16 = PASS; STATE reconciled. NEXT: `/anvil-new-milestone` (v17.0).
Plan: -
Milestone: **v16.0 Honest HTTP/2 transport + safe h2 detection — COMPLETE.** 11/11 reqs across 5 phases: P91 transport enablement + feasibility verdict (infeasible [FORK 1]); P92 hidden-h2 discovery + downgrade fingerprint (DiscoveryOnly); P93 tunnelling Unavailable (Branch B); P94 rapid-reset resilience (Degraded) + malformed suite Unavailable + wall proof; P95 OUT-19 serialization + final gates + release + docs.
Status: **SHIPPED+CLOSED.**
Last activity: 2026-07-21 - v16.0 autonomous build+close complete — phases 91–95 shipped, security review PASSED, MILESTONE-AUDIT-v16 PASS.

Total Phases: v1.0=8 (1-8), v2.0=5 (9-13), v3.0=7 (14-20), v4.0=6 (21-26), v5.0=6 (27-32), v6.0=7 (33-39), v7.0=6 (40-45), v8.0=7 (46-52), v9.0=7 (53-59), v10.0=5 (60-64), v11.0=5 (65-69), v12.0=4 (70-73), v13.0=6 (74-79), v14.0=4 (80-83), v15.0=7 (84-90), v16.0=5 (91-95).
Completed Phases (all milestones): 1-95. **v16.0 SHIPPED+CLOSED.**

Progress (v16.0): [██████████] 100% — 5/5 phases; independent security review PASSED; MILESTONE-AUDIT-v16 PASS.

## Performance Metrics

- v1.0-v12.0: see prior STATE.md entries / MILESTONES.md.
- v13.0 close: 12/12 reqs; default 370/0 (byte-unchanged, sha `a7753795…`); `--features discover` 528–529/0; security review PASSED (0 High/Critical/Medium, 2 Info); MILESTONE-AUDIT-v13 = PASS (HIGH grounding). HEAD `3b688b9`.
- v14.0 close: 10/10 reqs; default 375/0 (byte-unchanged, sha `a7753795…`, Cargo.lock diff empty — zero new crates); `--features race` 520/0; `--features race,proto` 539/0; send-monopoly fires under `race,test-bypass`; clippy 0 new; musl static-PIE release default+race. Security review PASSED (0 High/Critical/Medium, 2 Info accepted); MILESTONE-AUDIT-v14 = PASS (HIGH grounding). HEAD `fff4bf7`.
- v15.0 close: 15/15 reqs; default 375/0 (byte-unchanged, sha `a7753795…`, Cargo.lock diff empty across ALL of v15 — zero new crate declarations); `--features discover` 615/0; nm cfg-coverage 2/2; both metered doors (`inject_proto_metered`/`ws_send_metered`) + send-monopoly fire under `discover,test-bypass`; positive discover-graph membership (exactly 6 proto-*); per-family firing controls + F2 ws-publish-never-Confirmed; clippy 0 new; musl static-PIE release default+discover ldd-clean. Security review PASSED (0 Critical/High/Medium/Low, 3 Info accepted); MILESTONE-AUDIT-v15 = PASS (HIGH grounding). HEAD `944406d`.
- v16.0 close: 11/11 reqs; default byte-unchanged (sha `a7753795…`) across all 5 phases; `--features h2probe` suite green (lib 236/0 + every integration suite 0-failed; security-review reproduced default 382/0, h2probe 516/0); h2probe graph adds exactly {fnv,h2,tokio-util} (banned-dep gate + inverse firing control PASS; aws-lc/`*-sys` empty); nm cfg-coverage 2/2; `_h2_bypass`/`_h2desync_bypass` + burst controls fire under `h2probe,test-bypass`; per-family firing controls discriminate; musl static-PIE release default+h2probe ldd-clean (repro-hash leg CI-only); clippy 0 new. P91 feasibility spike = infeasible [FORK 1] → tunnelling Branch B (Unavailable). Security review PASSED (0 Critical/High/Medium/Low, 3 Info accepted); MILESTONE-AUDIT-v16 = PASS (HIGH grounding). HEAD `85c40aa`.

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

Last session: 2026-07-21 (v16.0 autonomous build+close — phases 91–95 via fresh per-phase runners + driver gate re-verification; independent security review PASSED; MILESTONE-AUDIT-v16 PASS).
Stopped at: v16.0 SHIPPED+CLOSED — all close artifacts committed. NEXT: `/anvil-new-milestone` (v17.0), or ship.

---
*Project state — v16.0 SHIPPED+CLOSED (Honest HTTP/2 transport + safe h2 detection). 11/11 reqs; default byte-unchanged; security review PASSED; MILESTONE-AUDIT-v16 PASS. Last updated: 2026-07-21.*
