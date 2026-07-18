---
author: architect
responsible: architect
kind: milestone-audit
milestone: v9.0 — Auth & session-integrity vulnerability families
verdict: PASS — v9.0 SHIPPED (phases 53-59; all 15 requirements met; independent security review PASSED, no High/Critical/Medium, 2 Info accepted; default binary byte-unchanged, driver-verified). Milestone-close gate presented to the co-driver.
date: 2026-07-18
grounding: HIGH — system re-read from HEAD (v9 commits 9eeb9d7..9cfa65d): the six oracle files under src/detect/authvuln/{cors,csrf,session_fixation,oauth,jwt,mass_assignment}.rs, the shared substrate (budget/coverage/reserved/mod), the retain_headers additive + baseline_bearer_token accessor + login::session_fixation_probe seam, and all main.rs registrations — NOT the phase SUMMARYs. Driver-verified at HEAD: default `cargo test` == 357/0 (byte-unchanged by v9, was 352 pre-v9 + 5 new default-running gates); `--features authvuln` == 490/0. Byte-unchanged default: authvuln_cfg_coverage 2/2 (default rlib has no authvuln-only symbols) + default `-e no-dev` graph == 267 (unchanged) + Cargo.lock gains only cookie/ring direct-edge lines (zero new package). Send-monopoly: review03 green + FIRES under --features test-bypass incl. the authvuln/ grandchild control. Banned-dep matrix 8/8 (incl. BUILD-17 authvuln graph adds no crate). Design fork resolved to ring::hmac (no new crate).
---

# Milestone Audit — EvoCrawl (Rust) v9.0 "Auth & session-integrity vulnerability families"

## Milestone intent (from PROJECT.md / REQUIREMENTS.md / ROADMAP.md)
Add the authentication / session-integrity vulnerability family v8 deferred by name — **JWT abuse**,
**OAuth2-flow abuse**, **session fixation**, **CSRF**, **CORS misconfiguration**, and
**mass-assignment** — as black-box `Detector`s over the shipped HTTP + v6-recovered protocol surface,
reusing the v2 detect engine, the one gated send `Harness`, the v5 relational identity model, the shipped
login flows, and the `capability.rs` honesty lattice. Under the locked constraints (single-static-musl
default byte-unchanged; ONE gated send chokepoint extended-never-bypassed; black-box; read-safe;
honest coverage; credential-clean). Risk-first order: foundation + honesty spine (P53) → CORS+CSRF (P54)
→ session fixation (P55) → OAuth (P56) → JWT + the HMAC design fork (P57) → mass-assignment (P58) →
honest output + safety + determinism + close (P59).

## Refinement check — does the concrete system satisfy the abstract intent?
**Yes.** Verified by a re-read of the shipped code from HEAD + driver-run suites + an independent
source-grounded security pass (not by trusting the phase SUMMARYs):

- **The foundation is real + byte-neutral (P53).** `authvuln = ["inject","proto","dep:base64",
  "dep:cookie","dep:sha2","dep:ring"]` (all optional crates already resolved ⇒ zero new crate in any
  graph); `src/detect/authvuln/` mirrors `inject/` (per-family `EnumBudget` partitions, the canonical
  `honest_status` mapping over the reused `FamilyCoverage`, the reserved pattern). The one plumbing change
  — the `retain_headers` WHOLE-const cfg swap ([RT:hdr]) — keeps the default retained set byte-unchanged
  (behavior-tested both ways) and adds the CORS headers only under `authvuln`. The cfg-gated
  `baseline_bearer_token()` accessor is in-process only. No cfg widening was needed ([RT:locus]:
  `authvuln` pulls `proto`).
- **All six oracles are real, FP-guarded, honest.** CORS (reflected-Origin, ACAC-gated severity,
  random-label guard); CSRF (structural missing-token + observed-cookie SameSite/Secure, active replay
  PolicyBlocked); session-fixation (pre/post-auth cookie rotation diff via the `login` seam — no new
  replay door); OAuth (off-origin redirect_uri Firm without completing a grant + observational
  flow-integrity Degraded); JWT (zero-crypto alg:none/unverified-sig differential FP-guarded by a no-auth
  probe + `ring::hmac` offline weak-secret crack + Degraded alg-confusion); mass-assignment (method-gated
  extra-field write + persistence-readback effect witness — reflection-only is Degraded, the FP-killer).
  Each family ships a firing negative control (all green).
- **The send monopoly holds, extended never bypassed.** All egress rides the harness; `review03`
  recursively covers `authvuln/**` (zero scan edits, [RT:sec-verified]) and FIRES under `test-bypass`
  including the `_authvuln_bypass_direct_send` grandchild control. The one off-harness send
  (`login::session_fixation_probe`) is auth infrastructure reusing the shipped login, not probe egress
  (security Info-1, accepted).
- **Credential-clean (SEC-02).** No baseline/forged token, session cookie, or cracked secret reaches any
  finding/NDJSON/SARIF/log — verified by dedicated hygiene tests (distinctive secrets absent from all
  three formats) + the redacted `ReproducibleRequest`.
- **Honest output (OUT-12).** The eight v9 kinds serialize with auto-derived SARIF rules (shipped
  `rule_for`, no edits); the per-family coverage table renders in JSON/NDJSON/SARIF with the full lattice
  (Unavailable/Degraded/PolicyBlocked/NotObserved/Supported), never omitted, never "clean".
- **Design fork resolved (P57).** `ring::hmac` (zero new crate — already in-graph via rustls); no
  `authvuln-jwt` sub-feature needed. Recorded as a typed gate_result.

## Coverage of requirements
15/15 v9 requirements met: AUTHVULN-01/02/03 (P53), CORS-01/CSRF-01 (P54), SESSFIX-01 (P55),
OAUTH-01/02 (P56), JWT-01/02 (P57), MASSASGN-01 (P58), OUT-12/SEC-10/BUILD-18 (P59); BUILD-17
established P53 + re-verified P59.

## Honest deviations (recorded, not defects)
1. **Cargo.lock is not byte-identical** — adding the `cookie`/`ring` direct optional-dep edges records
   one line each in evocrawl's dependency list. Zero new packages; the load-bearing invariant (default
   `-e no-dev` graph unchanged at 267, banned-class-clean, byte-unchanged default BINARY via the nm
   cfg-coverage gate) holds. The ROADMAP prose "Cargo.lock byte-unchanged" is imprecise for a direct
   optional dep.
2. **jwt-alg-confusion ships Degraded (not Supported)** when a JWKS is reachable — a confirmed RS→HS
   forge needs the server's exact key encoding (deferred). More conservative than ROADMAP SC-3, correct
   per [RT:sev]. Security Info-2, accepted.
3. **mass-assignment / session-fixation privilege-effect** ships the single-identity persistence /
   rotation witness; the stronger v5 userC-triad multi-identity privilege-effect witness is available and
   deferred. Satisfies [RT:sev] (no High without an enforcement witness).

## Verdict
**PASS — v9.0 SHIPPED.** The concrete system refines the milestone intent; all 15 requirements met; the
single-static-musl default is byte-unchanged; the one gated send chokepoint is extended never bypassed;
coverage is honest; credentials are clean; the independent security review PASSED (no High/Critical/
Medium; 2 Info accepted). CI-only legs (binary-hash / ldd / reproducible-release / musl static-link)
remain the carried v4-v8 caveat.
