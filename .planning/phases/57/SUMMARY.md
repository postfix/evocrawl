---
author: architect
responsible: architect
phase: 57
milestone: v9.0
status: complete
parent_artifacts:
  - .planning/phases/57/CONTEXT.md
  - .planning/phases/57/PLAN.md
---

# Phase 57 — SUMMARY (JWT abuse)

## What shipped
Real JWT abuse oracle replacing the `jwt` reserved detector (JWT-01/02, CWE-347). The crypto-bearing
family — design fork resolved to **`ring::hmac`**.

- **Design fork → `ring::hmac`:** `ring = {optional=true}` + `dep:ring` in `authvuln`. Verified: `ring
  0.17.14` is ALREADY in the default `-e no-dev` graph (via rustls) ⇒ authvuln graph stays 267 crates
  (adds nothing), Cargo.lock +1 edge line only. No `authvuln-jwt` sub-feature needed (ring always
  available under authvuln; SC-5 satisfied — alg:none/unverified is zero-crypto, weak-secret uses ring).
- **`src/detect/authvuln/jwt.rs` (`JwtDetector`):**
  - **3-way differential (JWT-01, zero crypto, `kind:"jwt"`):** replays tokens via an auth-suppressed
    `Identity::anonymous()` (`inject_as` on `Locus::Header{authorization}` — exactly one Authorization,
    [RT:jwt-inject]; no-auth via `replay_as`). no-auth FP guard (public ⇒ NotObserved) → baseline (must
    be accepted) → **alg:none forge accepted ⇒ Firm/High** → **garbage-sig forge accepted ⇒ Firm/High**
    (signature not verified). Distinguishes forged-accepted from a public endpoint via the no-auth probe.
  - **weak-HMAC-secret (JWT-02, `ring::hmac::verify`, offline):** cracks the HS256 baseline against a
    bounded dictionary; hit ⇒ Firm/High, HS256 miss ⇒ Degraded. No send; the secret is NEVER emitted.
  - **alg-confusion (`kind:"jwt-alg-confusion"`):** RS* baseline + reachable JWKS (`/.well-known/
    jwks.json` via `observe`) ⇒ Degraded (surface present; a confirmed forge needs the server's exact key
    encoding — deferred, [RT:sev]). Else NotObserved. jku/jwk/x5u OOB ⇒ needs oast (Unavailable here).
  - **SEC-02:** the baseline token from `Identity::baseline_bearer_token()` (P53 accessor) is in-process
    only; no token/signature/secret appears in any finding (tests assert absence).
- **Wiring:** `jwt` removed from reserved (only `mass-assignment` remains); registered in main.rs with
  `identity.baseline_bearer_token()` + an anon identity.

## Honest deviation
SC-3 says alg-confusion ⇒ "Supported when JWKS reachable"; I ship **Degraded** (surface observed,
confirmation deferred) because a black-box RS→HS confirmation needs the server's exact public-key
encoding — [RT:sev] (no High/Supported without a real witness) is authoritative and takes precedence.

## Gates (all green; control fires)
- **FP negative control:** a properly-verifying endpoint (accepts only the exact baseline) MUST NOT fire
  a Firm jwt finding ✓ (NotObserved).
- **SEC-02:** no token/secret in any finding (tests assert the token string is absent).
- **Send-monopoly:** jwt.rs has zero direct HTTP tokens (harness inject_as/replay_as/observe only);
  `review03` green + fires under `--features test-bypass`.
- **BUILD-17:** authvuln graph adds no crate (ring already present); banned-dep 8/8; nm cfg-coverage 2/2;
  default 357/0 byte-unchanged.

## Test evidence
- `tests/authvuln_jwt.rs` (net-free JWT fixture, deterministic tokens): 4/4 — alg:none+unverified Firm
  (SEC-02), verifying-endpoint no-fire, weak-secret offline Firm (SEC-02), no-baseline Unavailable.
- `--features authvuln` suite: **481 passed / 0 failed**. Default `cargo test`: **357/0** (byte-unchanged).
