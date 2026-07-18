---
author: architect
responsible: architect
phase: 54
milestone: v9.0
status: ready
parent_artifacts:
  - .planning/phases/54/CONTEXT.md
---

# Phase 54 — PLAN (CORS + CSRF oracles)

## Steps
1. **`src/detect/authvuln/cors.rs`** (`CorsDetector`, model = `open_redirect.rs`): `obs`/`seen`/budget
   Mutex fields; `candidates()` synthesize `Locus::Header{name:"origin"}` per `surface.pages[]` URL
   (deduped, mirror `header_injection`); `run()` spend `cors` partition, three `harness.inject` probes
   (random / `null` / trusted-variant Origin), read retained `access-control-allow-origin` +
   `-allow-credentials`; emit per SC-1 (Firm High reflected+creds / LOW reflected-no-creds / LOW
   wildcard+creds); `family_coverage` honest (Supported if fired, NotObserved if probed-no-hit,
   Unavailable if no pages).
2. **`src/detect/authvuln/csrf.rs`** (`CsrfDetector`): `state_changing_untokened: Mutex<Vec<(url,
   form_action)>>` + obs/seen/budget; `candidates()` scan `surface.forms[]` (method∉GET/HEAD/OPTIONS,
   no token-named input) → store + emit one candidate per page URL; `run()` spend `csrf` partition,
   `harness.observe(url)`, parse Set-Cookie via `cookie::Cookie::parse` → SameSite/Secure; emit Firm
   (missing-token + no SameSite defense) / Degraded (SameSite-defended or no cookie observed) / report a
   cookie-weakness signal; active replay = PolicyBlocked (never fired); `family_coverage` honest.
3. **Register**: `authvuln::reserved::reserved_detectors()` drops `cors`+`csrf` (keeps the other 4);
   `main.rs` `#[cfg(authvuln)]` block registers `CorsDetector::new()` + `CsrfDetector::new()` then the
   remaining reserved. Update `reserved.rs` doc + its `reserved_families_match_budget_partitions` test
   expectation (the reserved set is now the 4 unfilled families; budget partitions stay all 6).
4. **Tests** `tests/authvuln_families.rs` (`#![cfg(feature="authvuln")]`, net-free FixtureServer):
   - CORS Firm: fixture reflects Origin + `ACAC:true` ⇒ Firm High, `kind:"cors"`.
   - CORS LOW: reflects Origin, no ACAC ⇒ Low; wildcard+creds ⇒ Low.
   - CORS negative control: strict same-origin (echoes a fixed trusted origin only) ⇒ NO fire (random
     label never matches).
   - CSRF Firm: POST form, no token, cookie without SameSite ⇒ Firm.
   - CSRF Degraded: POST form no token but cookie SameSite=Strict ⇒ Degraded ceiling (no Firm).
   - CSRF negative control: token-protected form + SameSite=Strict ⇒ NO fire.
   - Determinism/coverage: honest `Unavailable`/`NotObserved`; bounded probes.
5. Re-run gates: default `cargo test`; `--features authvuln` (families green); `--features test-bypass`
   send-monopoly still fires; nm cfg-coverage + banned-dep unchanged.

## Acceptance (observable)
- CORS + CSRF real detectors registered + `--scan cors,csrf`-selectable; the 4 other families still
  reserved (`NotObserved`); FP guards proven by the negative controls (both MUST NOT fire); SameSite
  ceiling = Degraded; active confirm PolicyBlocked; net-free; default byte-unchanged (nm gate green);
  send-monopoly green + fires under test-bypass. `--features authvuln` + default suites green.
