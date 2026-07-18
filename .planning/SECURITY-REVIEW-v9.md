# Security Review — v9.0 (Auth & session-integrity vulnerability families)

**Reviewer role:** security-engineer (independent pass, in-band).
**Date:** 2026-07-18. **Scope:** the v9 `authvuln` suite (six oracles + substrate + the two harness
seams) and its interaction with the shipped send-monopoly, credential-hygiene, and destructive-boundary
invariants. **Verdict: PASS** — no High/Critical/Medium. 2 Info (accepted).

## Method
Source re-read of `src/detect/authvuln/**`, the `retain_headers` additive + `baseline_bearer_token`
accessor (`harness.rs`/`auth.rs`), and `login::session_fixation_probe` (`login.rs`); enumerated
sources→sinks per family; audited the trust boundaries (egress scope, credential handling, destructive
writes); ran the gate matrix (send-monopoly, cfg-coverage, banned-dep, credential-hygiene).

## Trust-boundary audit

### Send monopoly (ENGINE-02 / REVIEW-03) — HELD
All six oracles funnel egress through `Harness::{inject, inject_as, replay_as, observe}`; no
`reqwest`/`.send(`/`.execute(` token appears in any `src/detect/authvuln/**` file (grepped + the
recursive `review03` scan is green and FIRES under `--features test-bypass`, incl. the
`_authvuln_bypass_direct_send` grandchild control). The one deliberate off-harness send is
`login::session_fixation_probe` (in `src/login.rs`, auth infrastructure OUTSIDE the detect scan scope) —
it reuses the shipped form-login send path (GET login page → POST), issues no probe, and the
session-fixation detector itself has zero HTTP tokens (it delegates). **Info-1** below.

### Credential hygiene (SEC-02) — HELD
- The JWT baseline token from `Identity::baseline_bearer_token()` is in-process only; it is replayed as
  the injected `Authorization` header but NEVER written to a finding/log — evidence cites the behavior
  (`alg:none accepted`, `signature not verified`, `weak HMAC secret`), never the token or the cracked
  secret. Verified by `sec10_baseline_token_never_reaches_output` (distinctive token absent from
  JSON/NDJSON/SARIF) + the per-family `authvuln_jwt` assertions.
- The session cookie value is never emitted — the session-fixation finding cites the cookie NAME +
  "not rotated", never the value (`sec10_session_cookie_never_reaches_output` + `authvuln_session`).
- `ReproducibleRequest::build` redacts sensitive headers (Authorization/Cookie); the oracles build the
  finding request with empty headers, so no secret path exists there either.
- The `Auth`/`FormLogin` redacted `Debug` is unchanged.

### Read-safe / destructive boundary — HELD
- CORS / JWT / OAuth probes are GETs (`Locus::Header` forces GET; OAuth reads `Location` under
  `redirect::Policy::none()` and never completes a grant).
- CSRF active confirmation (replaying the state change) is NEVER fired — reported `PolicyBlocked`; the
  oracle only reads (structural form analysis + an `observe`).
- Session-fixation reuses the shipped login (a normal auth POST), injects nothing.
- Mass-assignment's extra-field write is destructive ⇒ method-gated: `PolicyBlocked` without
  `--allow-destructive` (`destructive_gate_off_is_policy_blocked`); the read-back witness is a gated GET.

### Egress scope (SEC-01) — HELD
Every probe passes the harness scope gate (seed origin). JWKS discovery (`jwt`) derives
`{origin}/.well-known/jwks.json` and reads it via `harness.observe` (scope-gated). The one exception is
`session_fixation_probe`, which hits the operator-configured `--form-login-url` (same trust model as the
shipped crawl login). **Info-1.**

### Dependency surface — HELD
`authvuln` adds `cookie`/`ring` as direct optional-dep edges only; both (and `base64`/`sha2`) are already
resolved via the shipped deps ⇒ the default `-e no-dev` graph is unchanged (267 crates) and banned-class
clean across default/inject/oast/authvuln (banned-dep matrix 8/8). No C/OpenSSL/native-tls/`*-sys`/
browser class enters any graph. The JWT-HMAC design fork chose `ring` (already in-graph) — no new crate.

### FP honesty / severity discipline ([RT:sev]) — HELD
No High without a real witness: CORS High only on reflection+ACAC:true (random-label FP guard);
mass-assignment High only on a persistence readback (reflection-only ⇒ Degraded); JWT Firm only when a
forged token is accepted while a no-auth probe is rejected (distinguishes from a public endpoint) or a
weak secret is offline-verified; session-fixation Firm only on a confirmed non-rotation. Each family
ships a firing negative control (all green: strict CORS, token+SameSite CSRF, rotating app, strict OAuth
redirect_uri, verifying JWT endpoint, ignoring mass-assignment endpoint).

## Findings
- **Info-1 (accepted):** `login::session_fixation_probe` issues its login GET/POST outside the harness
  scope gate (it builds its own rustls client, like the shipped crawl login). It targets only the
  operator-provided `--form-login-url`, reuses the audited login flow, and injects nothing — the same
  trust model as the shipped auth. No probe traffic bypasses the harness. Documented in the module.
- **Info-2 (accepted):** `jwt-alg-confusion` ships `Degraded` (not `Supported`) when a JWKS is reachable
  — a black-box confirmed RS→HS forge needs the server's exact key encoding, deferred. This is MORE
  conservative than ROADMAP SC-3's "Supported" and correct per [RT:sev] (no Supported/High without a
  witness). No security risk; an honesty deviation, recorded.

## Verdict
**PASS.** No High/Critical/Medium. The credential-hygiene, send-monopoly, destructive-boundary, egress-
scope, and dependency invariants all hold; every High is witness-gated; 2 Info accepted.
