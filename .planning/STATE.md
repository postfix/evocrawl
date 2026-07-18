---
gsd_state_version: 1.0
status: milestone_complete
stopped_at: "v8.0 (OAST & blind/out-of-band injection) SHIPPED + CLOSED. All 7 phases (46-52) complete; 16/16 reqs; independent-pass security review PASSED (no High/Critical/Medium); MILESTONE-AUDIT = PASS. Resumed autonomously from a mid-P51 user-requested pause. NEXT ACTION: v9.0 kickoff (/anvil-new-milestone) when the co-driver is ready."
last_updated: "2026-07-18T15:00:00.000Z"
last_activity: 2026-07-18 - v8.0 SHIPPED (autonomous resume from mid-P51 pause; P51+P52 completed, milestone closed)
progress:
  total_phases: 7
  completed_phases: 7
  total_plans: 7
  completed_plans: 7
  percent: 100
---

# Project State

## Project Reference

See: .planning/PROJECT.md (updated 2026-07-18)

**Core value:** Reach the surface other crawlers can't — authenticated + JS-derived — as one fast static Rust binary.
**Current focus:** v8.0 OAST & blind/out-of-band injection — extend the shipped v7 injection suite with the blind/OOB variants it deferred by name (time-based blind SQLi/cmdi, OOB-callback blind SQLi/cmdi, SSRF, OOB XXE, RFI), via an opt-in OAST collaborator (external interactsh/Burp-compatible client default + feature-gated built-in listener). Over the v6-recovered protocol surface, through the v2 detect engine + the one gated `Harness`. Single-static-musl default byte-unchanged; each family ships only with a real oracle + honest coverage status + a firing negative control; read-safe/non-destructive payloads only.

## Current Position
Phase: **v8.0 SHIPPED + CLOSED** (2026-07-18). All 7 phases 46-52 complete + committed
(9ef0ec2/5adef37/5919de2/3b1fd33/aeeb661/6ffe5db/96281d0/e1fe160). Resumed autonomously from the
mid-P51 user-requested pause: the inherited P51 WIP was completed (OOB XXE+RFI), then P52 closed the
milestone.
Plan: v8.0 roadmap = phases 46-52, all done. NEXT: v9.0 kickoff (auth & session depth) when the
co-driver is ready.
Status: v8.0 closed. Security review PASSED; MILESTONE-AUDIT PASS. debt=0.
Last activity: 2026-07-18 - v8.0 milestone closed (autonomous run).

Total Phases: v1.0 = 8 (1-8), v2.0 = 5 (9-13), v3.0 = 7 (14-20), v4.0 = 6 (21-26), v5.0 = 6 (27-32), v6.0 = 7 (33-39), v7.0 = 6 (40-45), v8.0 = 7 (46-52) — ALL SHIPPED.
Completed Phases (all milestones): 1-52. NEXT: v9.0 (phase 53+).

Progress (v8.0): [==========] 100% (7/7 phases SHIPPED + closed)

## Performance Metrics

- v1.0: 8/8 first-time-pass. v2.0: 5/5 shipped (MILESTONE-AUDIT PASS). v3.0: 7/7 shipped (MILESTONE-AUDIT PASS; security review DONE, no High/Critical).
- v3.0 close: 221 (default) / 233 (jstier4_qjs) tests green; static musl binary ~5.75 MB (ldd-clean); debt=0.
- v4.0 close: 22/22 reqs; 276 (default) / 283 (persist) tests green; default+persist static-PIE musl release binaries ldd-clean; sidecar built; isolation-gate PASS + banned-dep-class gate + firing negative controls; security review PASSED (2 Info closed); MILESTONE-AUDIT PASS. debt=0.
- v5.0 close: 19/19 reqs; 341 (default) / 352 (persist) tests green; no new crate (Cargo.lock byte-unchanged); send-monopoly + banned-dep-class gates held with firing negative controls; independent security review PASSED (no High/Critical; 3 Info tracked); MILESTONE-AUDIT PASS; debt=0. Autonomous run (6 phases, 0 escalations). CI-only: musl static-link/ldd/reproducible-artifact legs.
- v6.0 close: 12 reqs (ADAPTER/OPENAPI/GRAPHQL/WS/SEND-03/DEPS-01/OUT-09/SEC-07/BUILD-11/12); 342 (default) / 360 (proto-ws) / 386 (full proto) tests green; no new crate in default graph (cargo-tree sha256 == v5 baseline); adapter deps feature-gated + banned-dep-class-clean; security review PASSED (no High/Critical); MILESTONE-AUDIT PASS. debt=0.
- v7.0 close: 17/17 reqs; 346 (default) / 424 (inject) / 437 (inject,proto) tests green; zero new crates; default binary byte-unchanged (local `nm` cfg-coverage gate + cargo-tree before==after); send-monopoly held (fires under `test-bypass`); honest §9.3 coverage (cmdi + header/host Degraded); security review PASSED (0 High/Critical; 1 Medium found+fixed at close 9ea96ed; 1 Info inherited); MILESTONE-AUDIT PASS. debt=0. Autonomous run.
- v8.0 close: 16/16 reqs (OAST-01..05 / SQLI-02,03 / CMDI-02,03 / SSRF-01 / XXE-01 / RFI-01 / OUT-11 / SEC-09 / BUILD-15,16); 352 (default) / 475 (oast) / 483 (oast-interactsh,oast-listener) / 430 (inject regression) tests green; zero new crates in default graph (Cargo.lock unchanged); default byte-unchanged (oast_cfg_coverage 2/2); send-monopoly probe scan (sec_regression 8/8) + src/oast/ carve-out (oast_send_monopoly 2/2) both fire under test-bypass; origin-locked collaborator + capture-only listener; banned-dep matrix clean ×3; honest coverage (PolicyBlocked for method-gated XXE); security review PASSED (0 High/Critical/Medium; 1 close-finding fixed, 1 Info carried); MILESTONE-AUDIT PASS. debt=0. Autonomous run (resumed from mid-P51 pause; 0 escalations). CI-only: musl static-link/ldd/reproducible legs.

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

v8.0 CLOSED. NEXT milestone: v9.0 (auth & session depth — JWT alg/none, OAuth-flow abuse, session fixation, CSRF, CORS, mass-assignment, secret-in-JS) via `/anvil-new-milestone` when the co-driver is ready. `RESUME-v8-P51.md` removed (obsolete — P51+P52 shipped). Refresh the codebase MAP.md at v9 kickoff (v8 added src/oast/ + blind_time/blind_oob detectors + Locus::XmlBody).

### Blockers/Concerns

- **SMTC LSP: RESOLVED (v4 close).** `rustup component add rust-analyzer` + daemon restart → LSP warm. Re-probe at phase-execution start; the `.smtc` send-monopoly spec's `find_sinks` still yields 0 (an smtc Rust-sink-detection limit, NOT LSP coldness) — cargo source-scan tests remain the load-bearing send-monopoly gate.
- Permanent fidelity tension from v3: default (no-browser) path is black-box-approximate; full fidelity only in the opt-in sidecar. v6 protocol adapters + v7 injection + v8 OAST are feature-gated the same way — the default binary stays single-static.
- **New for v8 (OAST):** (1) the collaborator is the FIRST component that reaches outside the target scope — it must be strictly opt-in, feature-gated, and never on the default binary (deployability guarantee); the external-client path is outbound-polling only (no inbound server). (2) **time-based oracles are FP-prone** (network jitter, load) — they need statistical calibration + a firing negative control and honest coverage; risk-first ordering lands them first, collaborator-independent. (3) OOB correlation MUST be deterministic under the seeded-RNG test discipline (token minting seeded; poll/match net-free in tests via injectable collaborator client). (4) payloads stay read-safe/non-destructive (method+destructive gate); (5) SSRF/XXE/RFI must not become an SSRF *vector* from the scanner itself — the built-in listener + client must be origin/scope-disciplined.

## Session Continuity

Last session: 2026-07-18 (v8.0 autonomous resume — finished P51 OOB XXE+RFI, ran P52 close: honest PolicyBlocked fix, docs, security review, MILESTONE-AUDIT).
Stopped at: v8.0 SHIPPED + CLOSED (all 7 phases; 16/16 reqs; security review PASSED; MILESTONE-AUDIT PASS). NEXT: v9.0 kickoff. (RESUME-v8-P51.md removed; v6/v7/v8 closed.)
