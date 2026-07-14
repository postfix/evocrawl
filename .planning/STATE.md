# Project State

## Project Reference

See: .planning/PROJECT.md (updated 2026-07-14)

**Core value:** Reach the surface other crawlers can't — authenticated + JS-derived — as one fast static Rust binary.
**Current focus:** Phase 1 — Foundation & static-binary proof

## Current Position

Phase: 1 of 8 (Foundation & static-binary proof)
Plan: 0 of TBD
Status: Roadmap drafted + independently red-teamed (SHIP-WITH-CHANGES, folded) — awaiting user approval before planning Phase 1
Last activity: 2026-07-14 - re-scoped POC assessment → greenfield Rust product; PROJECT/REQUIREMENTS/ROADMAP + STACK authored; roadmap red-teamed

Total Phases: 8
Completed Phases: 0

Progress: [░░░░░░░░░░] 0%

## Accumulated Context

### Decisions

Full log in PROJECT.md Key Decisions. Recent:
- Greenfield Rust product; the JS/Python EvoCrawl is reference-for-ideas only (`.planning/reference/evocrawl-poc/`).
- Rendering is a cost-graduated ladder (HTML → static-JS(oxc) → deterministic handlers → bounded QuickJS(rquickjs)); Servo/WebKit Tier-5 + taint deferred to v2.
- Single static musl binary (rustls/ring + webpki-roots) is a standing per-phase invariant.
- Auth split into stateless (Phase 4) + stateful (Phase 5) per red-team.
- v1 = foundation crawler + auth + attack-surface output; evolutionary search + active vuln detection are v2.

### Pending Todos

None.

### Blockers/Concerns

- reqwest 0.13 default TLS (aws-lc-rs) may snag on musl → validate the ring/webpki-roots path in Phase 1 (spike).
- rquickjs `set_memory_limit` NO-OPs if `rust-alloc`/`allocator` enabled → keep off; Phase 1 spike proves bounding functionally.
- oxc MSRV 1.95 (toolchain gate); redb MSRV 1.89 (persist is v2-optional).
- oauth2 5.0 pins reqwest 0.12 → use closure over the reqwest-0.13 client (no second TLS stack).
- Full red-team + dispositions: `.planning/ROADMAP-REDTEAM.md`.

## Session Continuity

Last session: 2026-07-14
Stopped at: Roadmap ratified pending approval; next is `/anvil-discuss-phase 1` (or `/anvil-plan-phase 1`) once approved.
Resume file: None
