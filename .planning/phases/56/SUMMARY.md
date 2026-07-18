---
author: architect
responsible: architect
phase: 56
milestone: v9.0
status: complete
parent_artifacts:
  - .planning/phases/56/CONTEXT.md
  - .planning/phases/56/PLAN.md
---

# Phase 56 — SUMMARY (OAuth2-flow abuse)

## What shipped
Real OAuth2-flow oracle replacing the `oauth` reserved detector (OAUTH-01/02).

- **`src/detect/authvuln/oauth.rs` (`OAuthDetector`):** authorize endpoints recognized via `url::Url`
  query params (`redirect_uri` + `client_id`/`response_type`) — no dep change ([RT:MINOR-3]; `oauth2`
  already linked).
  - **redirect_uri oracle** (`kind:"oauth-redirect"`, CWE-601, models `open_redirect.rs`): `candidates()`
    synthesizes `Locus::QueryParam("redirect_uri")` per authorize page; `run()` injects a random off-origin
    `https://evooauth<id>.invalid/cb` via `harness.inject`, reads the retained `Location` (redirects off),
    resolves its host; host == canary && off-origin ⇒ **Firm/High**. One request, grant NEVER completed.
    FP guard = random canary (a validating endpoint redirects to error/registered ⇒ no match).
  - **flow-integrity oracle** (`kind:"oauth-flow"`, CWE-1275, ⇒ **Degraded**): reads the crawled authorize
    URL query — implicit flow (`response_type=token`), missing `state`, absent PKCE `code_challenge` — as
    config-observational weaknesses. No grant, no token captured/leaked (SEC-02).
- **Wiring:** `oauth` removed from `reserved` (jwt/mass-assignment remain); registered in main.rs.

## Gates (all green; control fires)
- **FP negative control:** a strict authorize endpoint (validates redirect_uri → same-origin `/error`)
  MUST NOT fire oauth-redirect ✓ (NotObserved).
- **SEC-02:** no token/secret in the finding (test asserts no `bearer` in evidence; grant never completed).
- **Send-monopoly:** oauth.rs has zero direct HTTP tokens (harness.inject only); `review03` green + fires
  under `--features test-bypass`.
- **Byte-unchanged default:** authvuln-gated; default 357/0; nm cfg-coverage 2/2.

## Test evidence
- `tests/authvuln_oauth.rs` (net-free authorize fixture): 4/4 — off-origin redirect_uri Firm/High/601,
  strict-endpoint no-fire, flow-integrity Degraded/1275 (SEC-02), no-authorize Unavailable.
- `--features authvuln` suite: **477 passed / 0 failed**. Default `cargo test`: **357/0** (byte-unchanged).

## Deferred
`kid`/`jku` OOB sub-families are JWT (P57); `state`/PKCE remain observational Degraded (not end-to-end
harness-confirmable black-box, [RT:plan] honored). Coverage aggregation across formats = P59.
