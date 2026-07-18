---
author: architect
responsible: architect
phase: 57
milestone: v9.0
status: complete
parent_artifacts:
  - .planning/phases/57/CONTEXT.md
---

# Phase 57 — PLAN (JWT abuse)

## Steps
1. Cargo.toml: `ring = {version="0.17.14", optional=true}` + `dep:ring` in `authvuln` (zero new crate;
   ring already in default graph via rustls). Design fork ⇒ ring::hmac (no authvuln-jwt sub-feature).
2. `src/detect/authvuln/jwt.rs` (`JwtDetector::new(Option<String> baseline, Arc<Identity> anon)`):
   base64url helpers, `split_jwt`/`jwt_alg`, `forge_alg_none`/`forge_garbage_sig` (zero crypto),
   `crack_weak_hmac` (ring::hmac offline). candidates = protected GET pages (fallback seed); run =
   offline weak-secret crack (once) + per-url no-auth→baseline→alg:none→garbage differential (auth-
   suppressed anon inject_as) + once JWKS-discovery alg-confusion Degraded. SEC-02: no token in output.
3. Wire mod.rs; drop `jwt` from reserved (only mass-assignment remains); register JwtDetector in main.rs
   with `identity.baseline_bearer_token()` + `Arc::new(Identity::anonymous()?)`.
4. `tests/authvuln_jwt.rs` net-free JWT fixture (hardcoded deterministic tokens): alg:none/unverified
   Firm + SEC-02; verifying-endpoint negative control (no fire); weak-secret offline Firm; no-baseline
   Unavailable.
5. Gates: default 357/0 byte-unchanged; authvuln suite green; send-monopoly green + fires; nm
   cfg-coverage; banned-dep BUILD-17 (ring adds no crate).

## Acceptance (observable)
- jwt real detector `--scan jwt`-selectable; alg:none + unverified-sig Firm/High/347 (FP-guarded by the
  no-auth probe); weak-secret offline crack Firm; verifying-endpoint negative control no-fire; SEC-02 no
  token in output; alg-confusion honest Degraded/NotObserved; Unavailable without baseline; ring fork
  keeps default byte-unchanged; all gates green.
