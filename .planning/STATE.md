---
gsd_state_version: 1.0
status: milestone_active
stopped_at: "v8.0 (OAST & blind/out-of-band injection) KICKOFF COMPLETE. Goal + collaborator model + full family scope confirmed; PROJECT.md updated; research (4 parallel scouts + SUMMARY) done; REQUIREMENTS.md (16 reqs) approved; ROADMAP.md (7 phases 46-52) approved with the independent red-team (SHIP-WITH-CHANGES, coverage PASS, 1B/7M/6m) folded. NEXT ACTION: /anvil-discuss-phase 46."
last_updated: "2026-07-18T00:00:00.000Z"
last_activity: 2026-07-18 - v8.0 milestone started (anvil-new-milestone)
progress:
  total_phases: 7
  completed_phases: 0
  total_plans: 0
  completed_plans: 0
  percent: 0
---

# Project State

## Project Reference

See: .planning/PROJECT.md (updated 2026-07-18)

**Core value:** Reach the surface other crawlers can't — authenticated + JS-derived — as one fast static Rust binary.
**Current focus:** v8.0 OAST & blind/out-of-band injection — extend the shipped v7 injection suite with the blind/OOB variants it deferred by name (time-based blind SQLi/cmdi, OOB-callback blind SQLi/cmdi, SSRF, OOB XXE, RFI), via an opt-in OAST collaborator (external interactsh/Burp-compatible client default + feature-gated built-in listener). Over the v6-recovered protocol surface, through the v2 detect engine + the one gated `Harness`. Single-static-musl default byte-unchanged; each family ships only with a real oracle + honest coverage status + a firing negative control; read-safe/non-destructive payloads only.

## Current Position
Phase: Not started — **v8.0 kickoff COMPLETE**, roadmap approved. v7.0 SHIPPED+CLOSED (phases 40-45). NEXT ACTION: `/anvil-discuss-phase 46` (Phase 46 — OAST foundation & deferred-confirmation spine).
Plan: v8.0 roadmap = phases 46-52 (OAST foundation → time-based blind → collaborator clients → OOB SQLi/cmdi → SSRF → OOB XXE+RFI → honest output/close). Artifacts: REQUIREMENTS.md (16 reqs), ROADMAP.md (7 phases, red-team folded), ROADMAP-REDTEAM-v8.md, research/v8/.
Status: Kickoff complete — requirements + roadmap approved + committed. Ready to build.
Last activity: 2026-07-18 - v8.0 requirements + roadmap approved; red-team folded.

Total Phases: v1.0 = 8 (1-8), v2.0 = 5 (9-13), v3.0 = 7 (14-20), v4.0 = 6 (21-26), v5.0 = 6 (27-32), v6.0 = 7 (33-39), v7.0 = 6 (40-45) — all SHIPPED. v8.0 = 7 (46-52) planned.
Completed Phases (all milestones): 1-45. NEXT: v8.0 phase 46.

Progress (v8.0): [----------] 0% (0/7 phases; roadmap approved, build not started)

## Performance Metrics

- v1.0: 8/8 first-time-pass. v2.0: 5/5 shipped (MILESTONE-AUDIT PASS). v3.0: 7/7 shipped (MILESTONE-AUDIT PASS; security review DONE, no High/Critical).
- v3.0 close: 221 (default) / 233 (jstier4_qjs) tests green; static musl binary ~5.75 MB (ldd-clean); debt=0.
- v4.0 close: 22/22 reqs; 276 (default) / 283 (persist) tests green; default+persist static-PIE musl release binaries ldd-clean; sidecar built; isolation-gate PASS + banned-dep-class gate + firing negative controls; security review PASSED (2 Info closed); MILESTONE-AUDIT PASS. debt=0.
- v5.0 close: 19/19 reqs; 341 (default) / 352 (persist) tests green; no new crate (Cargo.lock byte-unchanged); send-monopoly + banned-dep-class gates held with firing negative controls; independent security review PASSED (no High/Critical; 3 Info tracked); MILESTONE-AUDIT PASS; debt=0. Autonomous run (6 phases, 0 escalations). CI-only: musl static-link/ldd/reproducible-artifact legs.
- v6.0 close: 12 reqs (ADAPTER/OPENAPI/GRAPHQL/WS/SEND-03/DEPS-01/OUT-09/SEC-07/BUILD-11/12); 342 (default) / 360 (proto-ws) / 386 (full proto) tests green; no new crate in default graph (cargo-tree sha256 == v5 baseline); adapter deps feature-gated + banned-dep-class-clean; security review PASSED (no High/Critical); MILESTONE-AUDIT PASS. debt=0.
- v7.0 close: 17/17 reqs; 346 (default) / 424 (inject) / 437 (inject,proto) tests green; zero new crates; default binary byte-unchanged (local `nm` cfg-coverage gate + cargo-tree before==after); send-monopoly held (fires under `test-bypass`); honest §9.3 coverage (cmdi + header/host Degraded); security review PASSED (0 High/Critical; 1 Medium found+fixed at close 9ea96ed; 1 Info inherited); MILESTONE-AUDIT PASS. debt=0. Autonomous run.

## Accumulated Context

### Decisions

Full log in PROJECT.md. v1.0–v3.0 as before. **v4.0:** redb resumable frontier (opt-in) + cross-object IDOR/BOLA + file-upload/multipart + full live-DOM XSS taint (sidecar). **v5.0:** the one new primitive (actor-independent control-state vs per-actor actor-overlay) + target-revision pinning + widened relational-authz matrix (cross-tenant/role/lifecycle) under a generalized honesty contract; no new crate. **v6.0:** protocol reconstruction — a uniform `ProtocolAdapter` contract (§9.2) + OpenAPI/REST recovery (§9.4) + GraphQL recovery (§9.5) + WebSocket adapter + honest capability registry (§9.3); typed dependency edges grown finding-gated; adapters feature-gated so the single-static-musl default is byte-unchanged.

**v7.0:** injection oracle suite — per-class in-band black-box oracles (SSTI / open-redirect / path-traversal-LFI / SQLi error+boolean / NoSQLi / header-host / reflected-cmdi) over the v6 protocol surface; blind/OOB deferred to v8; each family ships only with a real oracle + honest coverage status; reuses the v2 detect engine + send-monopoly harness; single-static-musl default byte-unchanged. `inject` off-by-default feature; local `nm` cfg-coverage gate.

**v8.0 (this milestone):** OAST & blind/out-of-band injection — extend v7 with blind/OOB variants (time-based blind SQLi/cmdi, OOB-callback blind SQLi/cmdi, SSRF, OOB XXE, RFI). Collaborator model = external interactsh/Burp-compatible client (outbound polling, default; static binary needs only URL+token) + an opt-in feature-gated built-in DNS/HTTP listener; both off the default binary. Every OOB send still executes through the one harness chokepoint; each family ships only with a real oracle + honest §9.3 coverage + a firing negative control; read-safe/non-destructive payloads only; deterministic token correlation under seeded-RNG test discipline.

### Subsystem extension points (v7 shipped; v8 reuse — ground fully at phase-discuss time)

- **Send harness (`src/detect/harness.rs`):** the one send chokepoint (gate order scope→method→destructive→budget→rate). v8's OOB probes MUST execute through this — no parallel OOB client; the collaborator interaction is initiated by the TARGET (out of band), but the crawler's probe-carrying request still goes through the harness.
- **Detectors (`src/detect/`):** the v8 build site — new blind/OOB oracles register into the existing pluggable detect engine (mirror the v7 SSTI/cmdi/SQLi/NoSQLi oracle pattern). Time-based families reuse the differential/stability helpers; OOB families add token minting + collaborator poll/correlate. Extend SARIF output with new rule IDs + honest per-family coverage status.
- **Injection scaffolding (`inject` feature + `Locus`, `CapabilityStatus` in `src/capability.rs`, `FamilyCoverage`, per-family `EnumBudget`, three-way differential helper):** the v7 spine to reuse; v8 adds an OAST client module (feature-gated) + an opt-in listener component (feature-gated, off default binary).
- **Protocol surface (`src/protocol/**`):** OOB probes fire over the same v6-recovered HTTP/REST/GraphQL/WS surface; reuse extraction/output plumbing.
- **Sidecar/persist pattern:** the OAST built-in listener follows the opt-in-out-of-process precedent — the default build stays single-static, the listener is never required.
- (SMTC/archaeologist grounding pass at phase-discuss time; codebase MAP.md refreshed 2026-07-17 — refresh at v8 close.)

### Pending Todos

v8.0 kickoff COMPLETE (requirements + roadmap approved + committed; red-team folded). NEXT: `/anvil-discuss-phase 46`. Per-phase build todos land at execute time. Carried into P48 planning: the DESIGN-FORK (confirm interactsh AES-CTR against a live server + pinned vector; apply the `rsa`/RUSTSEC-2023-0071 allowlist decision).

### Blockers/Concerns

- **SMTC LSP: RESOLVED (v4 close).** `rustup component add rust-analyzer` + daemon restart → LSP warm. Re-probe at phase-execution start; the `.smtc` send-monopoly spec's `find_sinks` still yields 0 (an smtc Rust-sink-detection limit, NOT LSP coldness) — cargo source-scan tests remain the load-bearing send-monopoly gate.
- Permanent fidelity tension from v3: default (no-browser) path is black-box-approximate; full fidelity only in the opt-in sidecar. v6 protocol adapters + v7 injection + v8 OAST are feature-gated the same way — the default binary stays single-static.
- **New for v8 (OAST):** (1) the collaborator is the FIRST component that reaches outside the target scope — it must be strictly opt-in, feature-gated, and never on the default binary (deployability guarantee); the external-client path is outbound-polling only (no inbound server). (2) **time-based oracles are FP-prone** (network jitter, load) — they need statistical calibration + a firing negative control and honest coverage; risk-first ordering lands them first, collaborator-independent. (3) OOB correlation MUST be deterministic under the seeded-RNG test discipline (token minting seeded; poll/match net-free in tests via injectable collaborator client). (4) payloads stay read-safe/non-destructive (method+destructive gate); (5) SSRF/XXE/RFI must not become an SSRF *vector* from the scanner itself — the built-in listener + client must be origin/scope-disciplined.

## Session Continuity

Last session: 2026-07-18 (v8.0 kickoff — anvil-new-milestone; requirements + roadmap approved).
Stopped at: v8.0 kickoff COMPLETE — PROJECT.md updated, research done, REQUIREMENTS.md (16 reqs) + ROADMAP.md (7 phases 46-52, red-team folded) approved + committed. NEXT: /anvil-discuss-phase 46. (RESUME-v6.md obsolete; v6 + v7 closed.)
