---
author: architect
responsible: architect
phase: 55
milestone: v9.0
status: complete
parent_artifacts:
  - .planning/phases/55/CONTEXT.md
---

# Phase 55 — SUMMARY (Session fixation)

## What shipped
Real session-fixation oracle replacing the `session-fixation` reserved detector (SESSFIX-01, CWE-384).

- **The seam ([RT:sessfix], `src/login.rs`):** cfg(authvuln) `session_fixation_probe(&FormLogin) ->
  SessionCookieDiff{pre_auth, post_auth, authenticated}` — performs ONE real, non-destructive login on a
  FRESH isolated jar (reusing `parse_form`/`login_succeeded` + the shipped GET-page→POST flow, injecting
  nothing) and snapshots the jar cookies after the pre-auth GET and after the login POST. No new
  login-replay door ([RT:plan] confirmed). TLS via `crate::fetch::rustls_config()` (rustls-no-provider
  needs a preconfigured provider). Lives in login.rs (auth infra, outside detect send-monopoly scope).
- **`src/detect/authvuln/session_fixation.rs` (`SessionFixationDetector`):** `new(Option<FormLogin>)`;
  `candidates()` emits one marker iff login configured (else Unavailable); `run()` delegates to the seam,
  diffs session-identifier cookies (name contains sess/sid/auth); a session cookie whose value is
  IDENTICAL pre- and post-auth ⇒ **Firm/High** session fixation. **SEC-02:** the finding cites the
  cookie NAME + behavior, NEVER the value (asserted by test). The detector issues no HTTP request itself
  (no reqwest/.send token — delegates to login).
- **Wiring:** cfg(authvuln) `--form-login-url`/`--form-user-field`/`--form-pass-field`/`--form-username`/
  `--form-password` flags on the `Scan` command; main.rs builds the `FormLogin` and registers the
  detector (or `None` ⇒ Unavailable). `session-fixation` removed from `reserved` (jwt/oauth/
  mass-assignment remain reserved).

## Gates (all green; control fires)
- **FP negative control:** a rotating app (new session id post-auth) MUST NOT fire ✓ (NotObserved).
- **SEC-02:** the session value never reaches the finding (test asserts absence).
- **Send-monopoly:** session_fixation.rs has zero direct HTTP tokens (delegates to login.rs, which is
  auth infra outside the scan scope); `review03` green + fires under `--features test-bypass`.
- **Byte-unchanged default:** all v9 code + CLI flags cfg(authvuln)-gated; default 357/0 unchanged; nm
  cfg-coverage 2/2; banned-dep 8/8.

## Test evidence
- `tests/authvuln_session.rs` (net-free login fixture): 3/3 — id-not-rotated=Firm/High/384 (SEC-02
  value-absent), id-rotated=no-fire (NotObserved), no-login=Unavailable.
- `--features authvuln` suite: **473 passed / 0 failed**. Default `cargo test`: **357/0** (byte-unchanged).

## Deferred
Privilege-elevation + attacker-set-id variants (need a login-replay door) ⇒ Degraded follow-up (documented
in coverage). Not required for the SESSFIX-01 table-stakes bar.
