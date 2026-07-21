---
author: architect
responsible: architect
phase: 54
milestone: v9.0
phase_type: implementation
hard_bar: true
security_relevant: true
design_fork: false
parent_artifacts:
  - .planning/ROADMAP.md
  - .planning/REQUIREMENTS.md
  - .planning/phases/53/SUMMARY.md
---

# Phase 54 — CONTEXT (CORS + CSRF header/cookie oracles)

## Phase contract
The two lowest-FP, non-destructive oracles over the P53 substrate — validate the honest-coverage +
firing-negative-control contract on the cheapest families first. Replace the `cors` + `csrf` reserved
detectors with real `Detector` impls. (CORS-01, CSRF-01)

## Locked SCs (ROADMAP P54)
1. **CORS** (`kind:"cors"`, CWE-942): active reflection probe — random-label / `null` / trusted-variant
   `Origin` via `Locus::Header{name:"origin"}` (through `harness.inject`); read retained `ACAO`/`ACAC`
   (P53 additive). ACAO reflects the injected Origin (or `null`) **AND** `ACAC:true` ⇒ **Firm** (High,
   credential-exposing); reflected-without-credentials ⇒ report-only **LOW**; wildcard(`*`)-with-creds ⇒
   report-only **LOW** (browser-rejected). FP guard: a random unguessable label — a static/echo header
   can't equal it — so reflection is proven dynamic (baseline diff by construction).
2. **CSRF** (`kind:"csrf"`, CWE-352): passive, non-destructive — a state-changing form lacking an
   anti-CSRF token (structural over the shipped `surface.forms[]`, no new scrape), or a session cookie
   without `SameSite`(Lax/Strict) / `Secure` (parsed from an observed Set-Cookie via the `cookie` crate).
3. **Active CSRF confirm** (replay the state change without the token) is destructive ⇒ `PolicyBlocked`
   by default / behind `--allow-destructive`, NEVER fired implicitly; a SameSite(Lax/Strict)-defended or
   custom-header-guarded request ceilings at **Degraded** (not Firm).
4. Honest coverage (`Unavailable` when no state-changing surface / no CORS-reflecting endpoint) +
   per-family **firing negative control** (strict same-origin CORS + token-protected SameSite=Strict
   form MUST NOT fire). Net-free determinism via in-process fixture servers.

## Design (derived from HEAD)
- **Model = `open_redirect.rs`** (header-injected probe, read retained response header, FP-guarded
  finding, honest `family_coverage`). CORS mirrors it directly.
- **CORS candidates()**: mirror `header_injection.rs` — synthesize one `Locus::Header{name:"origin"}`
  candidate per distinct `surface.pages[]` URL (deduped). run(): spend own `authvuln` `cors` partition,
  `harness.inject(cand, origin_value)` for three probes (random-`https://evocors<id>.invalid`, `null`,
  trusted-variant `https://<host>.evocors<id>.invalid`), read retained `access-control-allow-origin`/
  `-allow-credentials`. Severity per SC-1. Dedup per (url).
- **CSRF**: structural + observe. candidates() scans `surface.forms[]`, records state-changing
  (method∉{GET,HEAD,OPTIONS}) forms whose inputs lack a CSRF-token name (`csrf`/`xsrf`/
  `authenticity_token`/`_token`/`__requestverificationtoken`/`_csrf`) into `self` (Mutex), and emits one
  candidate per distinct form-page URL. run(): `harness.observe(url)`, parse Set-Cookie via `cookie`
  crate → SameSite/Secure of the app's cookie(s). Verdict:
  - missing-token form + a session cookie NOT SameSite(Lax/Strict)-defended ⇒ **Firm** CSRF (Medium).
  - missing-token form + SameSite(Lax/Strict) defense (or no session cookie observed to confirm
    exploitability) ⇒ **Degraded** (honest ceiling).
  - session cookie missing `SameSite` or (on https) `Secure` ⇒ a report-only cookie-weakness signal.
  - active token-binding/replay confirmation ⇒ `PolicyBlocked` (never fired; needs `--allow-destructive`).
- **Send-monopoly**: both live under `src/detect/authvuln/` → covered by the recursive `review03` scan;
  no `reqwest`/`.send(`/`.execute(` token in either file (all egress via `harness.inject`/`observe`).
- **Registration**: replace the `cors`+`csrf` entries in `authvuln::reserved::reserved_detectors()` /
  `main.rs` with the real detectors (mirror how P41–P44 replaced inject reserved slots). The remaining
  four families stay reserved.

## Records
```yaml
gate_result:
  record_author: architect
  accountable_owner: architect
  id: G54-context
  kind: design_gate
  gates_subject: phase-54
  evaluator: architect
  verdict: pass
  status: accepted
  method:
    - "CONTEXT locked. CORS = header-injected Origin reflection oracle (random/null/trusted-variant; ACAC-gated severity; FP guard = random-label match) modeled on open_redirect.rs. CSRF = structural missing-token over surface.forms[] + observed-cookie SameSite/Secure via the cookie crate; SameSite-defended ceilings at Degraded; active replay PolicyBlocked. Firing negative control (strict same-origin CORS + token+SameSite=Strict form). No design fork."
```
