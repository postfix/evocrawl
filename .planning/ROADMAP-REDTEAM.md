---
author: architect
responsible: architect
kind: gate-result
evaluator: RoadmapRedTeam (code-architect, independent)
gate: roadmap-red-team
verdict: SHIP-WITH-CHANGES
date: 2026-07-14
---

# Roadmap Red-Team — v1.0 (independent pre-mortem)

**Verdict: SHIP-WITH-CHANGES**

Artifacts read: .planning/PROJECT.md, .planning/REQUIREMENTS.md, .planning/ROADMAP.md, .planning/research/STACK.md, .planning/research/STACK-core.md, .planning/research/STACK-auth-browser-build.md, .planning/research/STACK-jstier.md, .planning/reference/evocrawl-poc/LANDMINES.md

## Findings (folded into ROADMAP.md / REQUIREMENTS.md unless noted)

1. STACK-jstier.md has landed (oxc_parser 0.140 for Tier2, rquickjs 0.12.1 for Tier4) but STACK.md's synthesis header/body still says 'PENDING' — stale docs will mislead Phase 5/6 planning.

2. rquickjs 0.12.1's set_memory_limit silently NO-OPs if the 'rust-alloc'/'allocator' feature is enabled — a documented footgun Phase 6's success criteria don't guard against.

3. Phase 1's C-dep risk spike only proves compile+link, not functional enforcement — the real existential risk (does bounded QuickJS actually bound a hostile script) is deferred to Phase 6, 5 phases later.

4. No requirement anywhere scope-checks redirects or prevents auth-header/cookie leakage to a redirect-injected off-scope host — an SSRF/credential-leak hole in a security tool.

5. The `persist` feature flag is required to build in Phase 7 SC2 but no phase implements resumable-frontier functionality — a dangling feature with no owning requirement.

6. No default protection against following destructive links/forms (logout/delete) during crawling, despite CRAWL-03 citing the POC's own heavy_pages/logout_keywords blocklist as inspiration.

7. AUTH-06 re-login has no retry bound/backoff specified — mirrors the POC's LANDMINES category D (silent-failure / unbounded-retry orchestration).

8. Phase 4 bundles 6 heterogeneous auth mechanisms (including a from-scratch local mock OAuth2 IdP and RFC-7616 Digest test server) in one verifiable pass — too big; recommend splitting into 4a (stateless credential injection) and 4b (stateful session lifecycle: form login, OAuth2, re-login).

9. The single-binary invariant is only checked at Phase 1 and Phase 7 bookends — a regression (e.g. oauth2 pulling its default reqwest 0.12 stack) could sneak in for 5 phases undetected.

## Disposition (architect)
- **F1 (STACK PENDING stale):** RESOLVED — STACK.md JS-tier section finalized (oxc 0.140, rquickjs 0.12.1) before this record.
- **F2 (rquickjs set_memory_limit NO-OP under custom allocator):** folded → Phase 7(QuickJS) success criteria + STACK risk #4.
- **F3 (bounded-execution risk deferred 5 phases):** folded → Phase 1 risk-spike now includes a *functional* QuickJS bound smoke (interrupt kills an infinite loop), not just compile+link.
- **F4 (SSRF / cred+cookie leak to off-scope redirect):** folded → new **SEC** requirements (redirect scope-check + no cross-origin credential/cookie leakage) + Phase 2/4/5 criteria.
- **F5 (dangling `persist` flag):** folded → `persist`/redb demoted to explicit v2-optional; removed from the v1 required feature matrix.
- **F6 (destructive-link/form protection):** folded → new **CRAWL-06** (default-deny logout/delete/state-changing actions).
- **F7 (AUTH-06 unbounded re-login):** folded → AUTH-06 gains bounded retries + backoff.
- **F8 (Phase 4 too big):** folded → split into Phase 4 (stateless credential injection) + Phase 5 (stateful session lifecycle).
- **F9 (single-binary invariant only checked at bookends):** folded → standing invariant verified EVERY phase.
