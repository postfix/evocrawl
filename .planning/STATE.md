---
gsd_state_version: 1.0
status: v10.0 milestone STARTED (defining requirements). debt=0. v9.0 closed (security review PASS; MILESTONE-AUDIT PASS).
stopped_at: v10.0 kickoff — 4-dimension research complete (.planning/research/v10/SUMMARY.md); defining REQUIREMENTS → ROADMAP (red-team) → discuss-phase 60.
last_updated: "2026-07-18T20:30:00.000Z"
last_activity: 2026-07-18 - v10.0 (New protocol families) started; parallel research (STACK/FEATURES/ARCHITECTURE/PITFALLS) synthesized.
progress:
  total_phases: 5
  completed_phases: 0
  total_plans: 0
  completed_plans: 0
  percent: 0
---

# Project State

## Project Reference

See: .planning/PROJECT.md (updated 2026-07-18)

**Core value:** Reach the surface other crawlers can't — authenticated + JS-derived — as one fast static Rust binary.
**Current focus:** v9.0 Auth & session-integrity vulnerability families — black-box oracles for JWT abuse, OAuth2-flow abuse, session fixation, CSRF, CORS misconfiguration, and mass-assignment over the shipped HTTP + v6-recovered protocol surface, through the one gated `Harness`, reusing the v2 detect engine + the v5 relational identity model. Each family ships only with a real black-box oracle + honest coverage status + a firing negative control; single-static-musl default byte-unchanged (feature-gated, zero new default-graph crates); read-safe/non-destructive payloads only.

## Current Position

Phase: **v10.0 defining requirements** (milestone started 2026-07-18). v9.0 SHIPPED+CLOSED.
Milestone: **v10.0 New protocol families** — SOAP/WSDL + gRPC-Web + AsyncAPI as feature-gated `ProtocolAdapter`s over the v6 §9.2 contract, through the one gated Harness, feeding the v2 detect engine; single-static-musl default byte-unchanged (each family off-by-default `proto-*`, ≤1 new optional banned-class-clean crate each).
Plan: v10.0 roadmap = phases 60–64 (planned: Foundation → SOAP → gRPC-Web → AsyncAPI → close). REQUIREMENTS + ROADMAP being authored this session.
Status: Defining requirements. debt=0. Baseline (v9 close): default 357/0, `authvuln` 490/0 green.
Last activity: 2026-07-18 - v10.0 kickoff; research complete (`.planning/research/v10/`).

Total Phases: v1.0=8 (1-8), v2.0=5 (9-13), v3.0=7 (14-20), v4.0=6 (21-26), v5.0=6 (27-32), v6.0=7 (33-39), v7.0=6 (40-45), v8.0=7 (46-52), v9.0=7 (53-59), v10.0=5 planned (60-64).
Completed Phases (all milestones): 1-59. NEXT: v10.0 REQUIREMENTS → ROADMAP → discuss-phase 60.

Progress (v10.0): [----------] 0% (0/5 phases; requirements)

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

**v9.0 (this milestone):** auth & session-integrity vulnerability families — black-box oracles for JWT abuse (alg:none / key-confusion / weak-secret / kid-jku / claim-tamper), OAuth2-flow abuse (redirect_uri / state-PKCE / token-leak), session fixation (pre/post-auth cookie differential), CSRF (missing/weak/unbound token + SameSite), CORS misconfig (reflected/null/wildcard-Origin + creds), mass-assignment (effective extra-field, v5 userC-triad honesty). Over the v6 protocol surface, through the v2 detect engine + one gated Harness; new detection code feature-gated (zero new default-graph crates); read-safe/non-destructive; per-family firing negative control + honest coverage.

### Subsystem extension points (v8 shipped; v9 reuse — ground fully at phase-discuss time)

- **Send harness (`src/detect/harness.rs`):** the one send chokepoint (gate order scope→method→destructive→budget→rate). Every v9 probe (forged-JWT replay, OAuth redirect probe, mass-assignment body-inject, CSRF/CORS request) MUST go through it — no parallel client. State-changing probes stay read-safe (method+destructive gate); CSRF / session-fixation must NOT execute the state change.
- **Detectors (`src/detect/`):** the v9 build site — new oracles register into the pluggable `Detector` registry (mirror v7 in-band + v8 OOB patterns). Reuse the differential/stability helpers; add per-family coverage + a firing negative control + SARIF rule IDs.
- **Relational identity model (`src/detect/relation.rs`: `Identity`/`RelationAttrs`/`RelationClass::derive`):** the v5 multi-identity differential — mass-assignment reuses it for the privilege-effect witness (no High without an enforcement witness; userC-triad honesty). Session-fixation reuses the shipped auth login flows (pre/post-auth cookie diff).
- **Capability/coverage (`src/capability.rs`: `CapabilityStatus`/`FamilyCoverage`/`EnumBudget`):** honest per-family coverage; config-dependent oracles (need an auth flow / baseline token) report `Unavailable`/`PolicyBlocked`, never a false clean.
- **Protocol surface (`src/protocol/**`):** oracles fire over the same HTTP + v6-recovered REST/GraphQL/WS surface; reuse extraction/output plumbing.
- **Feature-gating precedent (`inject`/`oast`):** v9 detection ships behind an off-by-default feature (name TBD at plan time) so the default binary stays byte-unchanged; local `nm` cfg-coverage gate + cargo-tree before==after.
- (SMTC/archaeologist grounding pass at phase-discuss time; refresh the codebase MAP.md — v8 added src/oast/ + blind_time/blind_oob detectors + Locus::XmlBody.)

### Pending Todos

v9.0 kickoff COMPLETE (research + requirements + roadmap + red-team fold, all committed). NEXT: `/anvil-discuss-phase 53` (Foundation & honesty spine). Red-team folds in `.planning/ROADMAP-REDTEAM-v9.md` (authoritative in ROADMAP.md via [RT:...] tags) — P53 must land the corrected `authvuln` feature def (`["inject","proto","dep:base64","dep:cookie","dep:sha2"]` + a `cookie` optional edge), the `retain_headers` whole-const additive, and the JWT baseline-token accessor seam. Refresh codebase MAP.md early in v9 (still pending from v8 close; v8 added src/oast/ + blind detectors + Locus::XmlBody).

### Blockers/Concerns

- **SMTC LSP: RESOLVED (v4 close).** `rustup component add rust-analyzer` + daemon restart → LSP warm. Re-probe at phase-execution start; the `.smtc` send-monopoly spec's `find_sinks` still yields 0 (an smtc Rust-sink-detection limit, NOT LSP coldness) — cargo source-scan tests remain the load-bearing send-monopoly gate.
- Permanent fidelity tension from v3: default (no-browser) path is black-box-approximate; full fidelity only in the opt-in sidecar. v6 protocol adapters + v7 injection + v8 OAST are feature-gated the same way — the default binary stays single-static.
- **New for v8 (OAST):** (1) the collaborator is the FIRST component that reaches outside the target scope — it must be strictly opt-in, feature-gated, and never on the default binary (deployability guarantee); the external-client path is outbound-polling only (no inbound server). (2) **time-based oracles are FP-prone** (network jitter, load) — they need statistical calibration + a firing negative control and honest coverage; risk-first ordering lands them first, collaborator-independent. (3) OOB correlation MUST be deterministic under the seeded-RNG test discipline (token minting seeded; poll/match net-free in tests via injectable collaborator client). (4) payloads stay read-safe/non-destructive (method+destructive gate); (5) SSRF/XXE/RFI must not become an SSRF *vector* from the scanner itself — the built-in listener + client must be origin/scope-disciplined.
- **New for v9 (auth/session families):** (1) **FP honesty** — JWT `alg:none` / unverified-sig can false-positive on public endpoints; must distinguish forged-accepted from no-auth-required. (2) **Effectiveness proof** — mass-assignment needs proof the extra field was *effective* (v5 userC-triad enforcement witness), not merely accepted; CORS reflected-Origin WITHOUT credentials is low/no risk (don't over-rate). (3) **Read-safe** — CSRF / session-fixation / OAuth probes must NOT execute the state change or complete a grant (method+destructive gate). (4) **Credential hygiene** — never leak captured/forged tokens or session cookies into findings/logs (SEC-02). (5) **Config-dependent coverage** — oracles needing an auth flow or baseline token report honest status when absent. (6) single-static-musl default byte-unchanged — zero new crates in the default graph (JWT forging: prefer hand-rolled base64url+serde_json per the v8 no-new-dep precedent, or a gated feature).

## Session Continuity

Last session: 2026-07-18 (v10.0 kickoff — v9.0 rotated to Validated in PROJECT.md; 4 parallel domain researchers → `.planning/research/v10/` synthesized into SUMMARY.md).
Stopped at: v10.0 defining requirements. Research done; REQUIREMENTS → ROADMAP (red-team fold) → discuss-phase 60 next. v9.0 SHIPPED+CLOSED.
