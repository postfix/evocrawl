---
author: architect
responsible: architect
phase: 56
milestone: v9.0
status: complete
parent_artifacts:
  - .planning/phases/56/CONTEXT.md
---

# Phase 56 — PLAN (OAuth2-flow abuse)

## Steps
1. `src/detect/authvuln/oauth.rs` (`OAuthDetector`): `is_authorize_endpoint` (redirect_uri + client_id/
   response_type); `candidates()` → `Locus::QueryParam("redirect_uri")` per authorize page; `run()` =
   flow-integrity analysis (implicit/state/PKCE ⇒ Degraded oauth-flow/1275) + redirect_uri off-origin
   probe (random canary via harness.inject, Location host==canary ⇒ Firm oauth-redirect/601); honest
   coverage; `location_host` helper (resolve relative).
2. Wire mod.rs; drop `oauth` from reserved (jwt/mass-assignment remain); register OAuthDetector in main.rs.
3. `tests/authvuln_oauth.rs` net-free authorize fixture: off-origin redirect_uri Firm; strict endpoint
   negative control (no fire); flow-integrity Degraded (implicit/state/PKCE); Unavailable (no authorize).
4. Gates: default 357/0 byte-unchanged; authvuln suite green; send-monopoly green + fires under
   test-bypass; nm cfg-coverage.

## Acceptance (observable)
- oauth real detector `--scan oauth`-selectable; off-origin redirect_uri Firm/High/601 (grant not
  completed); strict endpoint no-fire; flow-integrity Degraded/1275 (SEC-02 no token); Unavailable without
  an authorize endpoint; net-free; default byte-unchanged; all gates green.
