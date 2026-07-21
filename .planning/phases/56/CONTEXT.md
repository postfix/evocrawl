---
author: architect
responsible: architect
phase: 56
milestone: v9.0
phase_type: implementation
hard_bar: true
security_relevant: true
design_fork: false
parent_artifacts:
  - .planning/ROADMAP.md
  - .planning/phases/55/SUMMARY.md
---

# Phase 56 — CONTEXT (OAuth2-flow abuse)

## Phase contract
Authorize-endpoint request/response analysis (no crypto, redirects off, no grant completion). Replace the
`oauth` reserved detector. (OAUTH-01, OAUTH-02)

## Locked SCs (ROADMAP P56)
1. OAUTH-01 `redirect_uri` (`kind:"oauth-redirect"`, CWE-601): probe a crawled authorize endpoint with an
   off-origin `redirect_uri` (`QueryParam`), observe `Location` under `redirect::Policy::none()`; final
   redirect authority off-origin ⇒ Firm (High only on off-origin final authority; an intended registered
   variant MUST NOT fire). Grant NEVER completed.
2. OAUTH-02 flow-integrity (`kind:"oauth-flow"`, CWE-1275, ⇒ Degraded): implicit-flow token exposure
   (`response_type=token`), missing/replayable `state`, absent PKCE `code_challenge` — config-observational.
   Never completes a grant; never leaks a token (SEC-02).
3. Honest coverage: `Unavailable` when no authorize endpoint discovered; firing negative control (strict
   `redirect_uri` endpoint MUST NOT fire). Net-free in-process authorize fixture.
4. [RT:plan] confirm the state/PKCE observational signal is black-box observable; else ship Degraded/
   Unavailable honestly. [RT:MINOR-3] `oauth2` is a non-optional default dep ⇒ no dep change.

## Design (derived from HEAD)
- **Authorize recognition:** `redirect_uri` present AND (`client_id` or `response_type`) — standard OAuth
  params via `url::Url` query parsing (no dep change; `oauth2` already linked, [RT:MINOR-3]).
- **redirect_uri oracle** models `open_redirect.rs`: `candidates()` synthesizes `Locus::QueryParam(
  "redirect_uri")` per authorize page; `run()` injects `https://evooauth<id>.invalid/cb` (random canary),
  reads retained `Location` (redirects off), resolves the host; host==canary && off-origin ⇒ Firm/High.
  FP guard = random canary (a validating endpoint redirects to error/registered ⇒ no match). One request,
  no grant completion.
- **flow-integrity oracle** reads the crawled authorize URL query (no send): implicit / missing state /
  absent PKCE ⇒ one Degraded `oauth-flow` finding. SEC-02: no token captured/leaked.
- **Coverage** (family `oauth`): Firm ⇒ Supported; Degraded weakness ⇒ Degraded; probed-no-hit ⇒
  NotObserved; no authorize endpoint ⇒ Unavailable.

## Records
```yaml
gate_result:
  record_author: architect
  accountable_owner: architect
  id: G56-context
  kind: design_gate
  gates_subject: phase-56
  evaluator: architect
  verdict: pass
  status: accepted
  method:
    - "CONTEXT locked. redirect_uri off-origin oracle (open_redirect model, random canary, redirects off, Firm/High/601, no grant completion) + flow-integrity observational Degraded (implicit/state/PKCE, oauth-flow/1275, SEC-02 no token). Authorize recognition via url query params (no dep change, [RT:MINOR-3]). Strict-endpoint negative control. No design fork."
```
