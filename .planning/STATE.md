---
gsd_state_version: 1.0
status: milestone_shipped
stopped_at: "v7.0 Injection oracle suite SHIPPED+CLOSED 2026-07-17 (phases 40-45). All 17 reqs met; 7 in-band injection oracles (SSTI/cmdi/open-redirect/path-traversal/SQLi/NoSQLi/header-host). Zero new crates; default binary byte-unchanged. Independent security review PASSED (0 High/Critical; 1 Medium found+fixed at close 9ea96ed; 1 Info inherited); MILESTONE-AUDIT PASS (HIGH grounding). default 346/0, inject 424/0, inject,proto 437/0. NEXT: v8.0 kickoff (OAST + blind/OOB) — or the planned evolutionary-protocol-reconstruction milestone."
last_updated: "2026-07-17T19:30:00.000Z"
last_activity: 2026-07-17 - v7.0 SHIPPED+CLOSED (autonomous run; security review + audit complete)
progress:
  total_phases: 6
  completed_phases: 6
  total_plans: 6
  completed_plans: 6
  percent: 100
---

# Project State

## Project Reference

See: .planning/PROJECT.md (updated 2026-07-17)

**Core value:** Reach the surface other crawlers can't — authenticated + JS-derived — as one fast static Rust binary.
**Current focus:** v7.0 Injection oracle suite — per-class black-box injection oracles (SSTI / open-redirect / path-traversal-LFI / SQLi error+boolean / NoSQLi / header-host / reflected-cmdi) over the v6-recovered protocol surface, through the v2 detect engine + the one gated `Harness` send chokepoint. Blind/OOB deferred to v8; single-static-musl default byte-unchanged; each family ships only with a real in-band oracle + honest coverage status.

## Current Position
Phase: 45 COMPLETE — **v7.0 SHIPPED+CLOSED**. P40-45 all shipped + verified; independent security review PASSED (0 High/Critical, 1 Medium fixed at close); MILESTONE-AUDIT PASS. NEXT ACTION: v8.0 kickoff (`anvil-new-milestone`) — v8 = OAST collaborator unlocking blind/OOB (time-based SQLi/cmdi, SSRF, OOB XXE, RFI); OR the planned evolutionary-protocol-reconstruction milestone (co-driver audit).
Plan: v7.0 complete. Close artifacts: MILESTONE-AUDIT.md (v7 PASS), MILESTONES.md (v7 entry), SECURITY-REVIEW-v7.md (PASSED), phases/{40..45}/{CONTEXT,PLAN,SUMMARY,VERIFICATION}.md.
Status: v7.0 SHIPPED (6/6). 7 in-band injection oracle families over the shipped + v6-protocol surface, reusing the v2 detect engine + one gated harness; zero new crates; default binary byte-unchanged; honest §9.3 coverage (cmdi + header/host Degraded). A char-boundary panic-on-hostile-body Medium was found by the security review + fixed at close (regression-tested).
Last activity: 2026-07-17 - v7.0 milestone closed via the autonomous run.

Total Phases: v1.0 = 8 (1-8), v2.0 = 5 (9-13), v3.0 = 7 (14-20), v4.0 = 6 (21-26), v5.0 = 6 (27-32), v6.0 = 7 (33-39), v7.0 = 6 (40-45) — all SHIPPED.
Completed Phases (all milestones): 1-45. NEXT: v8.0 (phase 46+).

Progress (v7.0): [##########] 100% (6/6 phases shipped + milestone CLOSED)

## Performance Metrics

- v1.0: 8/8 first-time-pass. v2.0: 5/5 shipped (MILESTONE-AUDIT PASS). v3.0: 7/7 shipped (MILESTONE-AUDIT PASS; security review DONE, no High/Critical).
- v3.0 close: 221 (default) / 233 (jstier4_qjs) tests green; static musl binary ~5.75 MB (ldd-clean); debt=0.
- v4.0 close: 22/22 reqs; 276 (default) / 283 (persist) tests green; default+persist static-PIE musl release binaries ldd-clean; sidecar built; isolation-gate PASS + banned-dep-class gate + firing negative controls; security review PASSED (2 Info closed); MILESTONE-AUDIT PASS. debt=0.
- v5.0 close: 19/19 reqs; 341 (default) / 352 (persist) tests green; no new crate (Cargo.lock byte-unchanged); send-monopoly + banned-dep-class gates held with firing negative controls; independent security review PASSED (no High/Critical; 3 Info tracked); MILESTONE-AUDIT PASS; debt=0. Autonomous run (6 phases, 0 design-fork/blocker escalations). CI-only: musl static-link/ldd/reproducible-artifact legs.

## Accumulated Context

### Decisions

Full log in PROJECT.md. v1.0–v3.0 as before. **v4.0:** redb resumable frontier (opt-in) + cross-object IDOR/BOLA + file-upload/multipart + full live-DOM XSS taint (sidecar). **v5.0:** the one new primitive (actor-independent control-state vs per-actor actor-overlay) + target-revision pinning + widened relational-authz matrix (cross-tenant/role/lifecycle) under a generalized honesty contract; no new crate. **v6.0:** protocol reconstruction — a uniform `ProtocolAdapter` contract (§9.2) + OpenAPI/REST recovery (§9.4) + GraphQL recovery (§9.5) + WebSocket adapter + honest capability registry (§9.3); typed dependency edges grown finding-gated. Every send stays behind the one harness chokepoint; adapters feature-gated so the single-static-musl default is byte-unchanged; black-box + no-new-vuln-family-without-oracle held.

**v7.0:** injection oracle suite — per-class in-band black-box oracles (SSTI / open-redirect / path-traversal-LFI / SQLi error+boolean / NoSQLi / header-host / reflected-cmdi) over the v6 protocol surface; blind/OOB deferred to v8; each family ships only with a real oracle + honest coverage status; reuses the v2 detect engine + send-monopoly harness; single-static-musl default byte-unchanged.

### Subsystem extension points (v6 shipped; v7 detection reuse — ground fully at phase-discuss time)

- **Send harness (`src/detect/harness.rs`):** the one send chokepoint (gate order scope→method→destructive→budget→rate). §9.2's "no adapter may bypass the universal execution service" MUST fold into this — GraphQL/REST/WS synthesized messages execute through the harness, not a parallel client.
- **Crawl surface / frontier + extraction:** recovered operations (OpenAPI/GraphQL/WS) fold into the existing frontier + attack-surface inventory; reuse the extraction/output plumbing.
- **Detectors (`src/detect/`):** the v7 build site — new per-family injection oracles register into the existing pluggable detect engine (mirror the XSS/IDOR/BOLA `Detector` pattern); every probe executes through `harness.rs`, no parallel client. Extend SARIF output with new rule IDs + honest per-family coverage status.
- **Evo deps (`src/evo/deps.rs`):** current untyped reveal-map (`RevealMap`/`ObservedRevealMap`); v6 grows typed §6.8 edges only where a recovered operation needs an ordering the untyped map can't express.
- (SMTC/archaeologist grounding pass at phase-discuss time; codebase MAP.md refreshed 2026-07-17.)

### Pending Todos

v7.0 kickoff in progress: research decision → REQUIREMENTS.md → roadmap (defines phases 40+). Then /anvil-discuss-phase 40. Per-phase build todos land at execute time.

### Blockers/Concerns

- **SMTC LSP: RESOLVED (v4 close).** `rustup component add rust-analyzer` + daemon restart → LSP warm (references/type `lsp_verified`, Decision-tier available). Re-probe at phase-execution start. The `.smtc` send-monopoly spec's `find_sinks` still yields 0 (an smtc Rust-sink-detection limit, NOT LSP coldness) — cargo source-scan tests remain the load-bearing send-monopoly gate.
- Permanent fidelity tension from v3: default (no-browser) path is black-box-approximate; full fidelity only in the opt-in sidecar. v6 protocol adapters are feature-gated the same way — the default binary stays single-static.
- **New for v7:** (1) injection **payloads must never be destructive** — synthesis stays read-safe (GET/idempotent); anything that writes/deletes target state is blocked by the send-monopoly method+destructive gate (deferred, needs `allow_destructive`+cleanup). (2) heavy/noisy probe machinery (large payload corpora, statistical calibration) must be feature-gated so the single-static-musl default graph + binary stay unchanged; banned-dep-class gate stays green. (3) each oracle must carry a **firing negative control** (a known-safe target where it must NOT fire) to keep FP honest.

## Session Continuity

Last session: 2026-07-17 (v7.0 kickoff — anvil-new-milestone).
Stopped at: milestone goal + 7 oracle families confirmed; PROJECT.md scaffolded; STATE.md reset. In-progress: research decision → REQUIREMENTS.md → roadmap. (RESUME-v6.md is obsolete — v6 closed.)
