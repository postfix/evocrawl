---
author: architect
responsible: architect
phase: 55
milestone: v9.0
status: complete
parent_artifacts:
  - .planning/phases/55/CONTEXT.md
---

# Phase 55 — PLAN (Session fixation)

## Steps
1. `src/login.rs`: cfg(authvuln) `SessionCookieDiff` + `session_fixation_probe(&FormLogin)` (fresh jar +
   rustls client, GET login page → snapshot pre, parse+POST → snapshot post) + `snapshot_jar`.
2. `src/detect/authvuln/session_fixation.rs`: `SessionFixationDetector::new(Option<FormLogin>)`;
   candidates (marker iff configured); run (delegate to seam, diff session cookies, Firm on non-rotated;
   SEC-02 no value); honest coverage (Unavailable/Supported/Degraded/NotObserved).
3. Wire mod.rs; drop `session-fixation` from reserved; register in main.rs with a `FormLogin` built from
   new cfg(authvuln) `Scan` CLI flags.
4. `tests/authvuln_session.rs` net-free login fixture: Firm (non-rotated) + SEC-02 value-absent, rotating
   negative control (no fire), no-login Unavailable.
5. Gates: default 357/0 byte-unchanged; authvuln suite green; nm cfg-coverage; banned-dep; send-monopoly
   green + fires under test-bypass.

## Acceptance (observable)
- session-fixation real detector registered + `--scan session-fixation`-selectable; Firm/High on a
  non-rotated session id; rotating app no-fire; Unavailable without login; SEC-02 no value in output;
  net-free; default byte-unchanged; all gates green.
