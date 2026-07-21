---
author: architect
responsible: architect
phase: 55
milestone: v9.0
phase_type: implementation
hard_bar: true
security_relevant: true
design_fork: false
parent_artifacts:
  - .planning/ROADMAP.md
  - .planning/phases/54/SUMMARY.md
---

# Phase 55 — CONTEXT (Session fixation)

## Phase contract
A non-destructive pre/post-auth session-cookie rotation differential reusing the shipped form-login.
Replace the `session-fixation` reserved detector with a real oracle. (SESSFIX-01, CWE-384)

## Locked SCs (ROADMAP P55)
1. Reuse `src/login.rs` pre-auth + post-auth Set-Cookie capture; session id NOT rotated across auth ⇒
   Firm (`kind:"session-fixation"`, CWE-384).
2. Requires a configured auth flow ⇒ `Unavailable` (never clean) when none; privilege-elevation +
   attacker-set-id variants ⇒ `Degraded` (deferred; need a login-replay door).
3. Non-destructive (reuse existing login, inject nothing); firing negative control (a rotating app MUST
   NOT fire); net-free in-process login fixture.
4. [RT:plan] Ground that login.rs pre/post capture is reusable WITHOUT a new login-replay door.

## Design (derived — the [RT:sessfix] seam resolution)
- **The gap:** `login::submit` returns only `bool` + merges Set-Cookie into a shared jar — exposing
  neither pre- nor post-auth session-cookie value.
- **The seam (no new login-replay door):** a cfg(authvuln) `login::session_fixation_probe(&FormLogin)`
  performs ONE real, non-destructive login on a FRESH isolated jar (reusing `parse_form`/`login_succeeded`
  + the shipped GET-page→POST flow, injecting nothing) and snapshots the jar's cookies after the pre-auth
  GET and after the login POST → `SessionCookieDiff{pre_auth, post_auth, authenticated}`. Lives in
  login.rs (auth infra, OUTSIDE the detect send-monopoly scope); the detector issues NO request itself.
- **Detector** `SessionFixationDetector::new(Option<FormLogin>)`: `candidates()` emits one marker iff a
  login is configured (else Unavailable); `run()` calls the seam, identifies session-identifier cookies
  (name contains sess/sid/auth), and fires Firm/High when a session cookie's value is IDENTICAL pre- and
  post-auth. **SEC-02:** the finding cites the cookie NAME + behavior, NEVER the value.
- **Wiring:** cfg(authvuln) `--form-login-url`/`--form-user-field`/`--form-pass-field`/`--form-username`/
  `--form-password` on the `Scan` command; main.rs builds the `FormLogin` and passes it (or `None`).

## Records
```yaml
gate_result:
  record_author: architect
  accountable_owner: architect
  id: G55-context
  kind: design_gate
  gates_subject: phase-55
  evaluator: architect
  verdict: pass
  status: accepted
  method:
    - "CONTEXT locked. Seam = cfg(authvuln) login::session_fixation_probe (fresh jar, reuse shipped login GET+POST, snapshot pre/post cookies) — no new login-replay door ([RT:plan] confirmed). Detector delegates (no reqwest in detect). Firm on non-rotated session id; SEC-02 no value in output; Unavailable without login config. New authvuln Scan CLI flags. No design fork."
```
