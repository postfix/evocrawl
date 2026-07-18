---
author: architect
responsible: architect
phase: 54
milestone: v9.0
status: complete
parent_artifacts:
  - .planning/phases/54/CONTEXT.md
  - .planning/phases/54/PLAN.md
---

# Phase 54 — SUMMARY (CORS + CSRF oracles)

## What shipped
Two real black-box oracles replacing the `cors`/`csrf` reserved detectors — the lowest-FP families,
validating the honesty + firing-negative-control contract.

- **`src/detect/authvuln/cors.rs` (`CorsDetector`, CORS-01, `kind:"cors"`, CWE-942):** modeled on
  `open_redirect.rs`. `candidates()` synthesizes one `Locus::Header{origin}` per crawled page URL. `run()`
  spends the `cors` budget partition and injects three Origins through `harness.inject` — random
  unguessable (`https://evocors<id>.invalid`), `null`, trusted-variant (`https://<host>.evocors<id>.invalid`)
  — reading retained `ACAO`/`ACAC` (P53 additive). **ACAO reflects injected Origin (or null) + ACAC:true ⇒
  Firm/High**; reflected-no-creds ⇒ report-only **Low**; wildcard+creds ⇒ report-only **Low**. FP guard:
  the random label means a static/echoing ACAO can never match (dynamic-reflection proof by construction).
- **`src/detect/authvuln/csrf.rs` (`CsrfDetector`, CSRF-01, `kind:"csrf"`, CWE-352):** passive +
  non-destructive. `candidates()` scans the shipped `surface.forms[]` for state-changing (method∉
  GET/HEAD/OPTIONS) forms + records anti-CSRF-token presence per page URL. `run()` spends the `csrf`
  partition, `harness.observe(url)` reads Set-Cookie, parsed via the `cookie` crate for SameSite/Secure.
  **Missing token + undefended (no SameSite Lax/Strict) session cookie ⇒ Firm/Medium**; SameSite-defended
  or no session cookie observed ⇒ **Degraded** ceiling; weak-cookie-only ⇒ report-only Low. **Active
  replay confirmation ⇒ PolicyBlocked** (never fired; documented in coverage).
- **Registration:** `authvuln::reserved::RESERVED_FAMILY_CWES` drops `cors`+`csrf` (keeps jwt/oauth/
  session-fixation/mass-assignment reserved); `main.rs` `#[cfg(authvuln)]` registers `CorsDetector` +
  `CsrfDetector` + the 4 remaining reserved. All 6 families appear exactly once in coverage. Budget
  partitions stay all 6.

## Gates (all green; controls fire)
- **FP negative controls hold:** strict fixed-origin CORS (never reflecting) MUST NOT fire ✓;
  token-protected SameSite=Strict form MUST NOT fire ✓.
- **Send-monopoly:** cors.rs/csrf.rs contain zero `reqwest`/`.send(`/`.execute(` tokens (all egress via
  `harness.inject`/`observe`); `review03` green default AND fires under `--features test-bypass`.
- **Byte-unchanged default:** cors/csrf are `authvuln`-gated; default suite 357/0 unchanged; nm
  cfg-coverage 2/2 (default rlib has no authvuln symbols).
- **Honest coverage:** `Unavailable` (no pages / no state-changing forms), `Supported` (fired), `Degraded`
  (report-only / defended), `NotObserved` (probed no hit) — all exercised.

## Test evidence
- `tests/authvuln_families.rs` (net-free FixtureServer, `--features authvuln`): 8/8 — CORS firm-High /
  low-no-creds / strict-no-fire / unavailable; CSRF firm-Medium / degraded-SameSite / token-no-fire /
  unavailable.
- Full `--features authvuln` suite: **470 passed / 0 failed** (incl. updated reserved + scaffold tests).
- Default `cargo test`: **357 passed / 0 failed** (byte-unchanged).

## Deferred to later phases
Token-not-bound-to-session ACTIVE confirmation (destructive ⇒ PolicyBlocked, documented — not fired);
remaining families (P55–P58). Per-family coverage aggregation across formats + SEC-10 grandchild
re-verify = P59.
