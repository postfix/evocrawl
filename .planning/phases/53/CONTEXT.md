---
author: architect
responsible: architect
phase: 53
milestone: v9.0
phase_type: implementation
hard_bar: true
security_relevant: true
design_fork: false
parent_artifacts:
  - .planning/ROADMAP.md
  - .planning/REQUIREMENTS.md
  - .planning/ROADMAP-REDTEAM-v9.md
  - .planning/phases/52/SUMMARY.md
---

# Phase 53 — CONTEXT (Foundation & honesty spine)

## Phase contract
Land all shared `authvuln` substrate + the ONE harness plumbing change so families 54–58 are additive
`Detector` impls and the default single-static-musl binary is provably (locally) byte-unchanged. No family
oracle logic yet — skeleton (reserved) detectors + the test scaffolding carry the phase.

`{P}`: v8 HEAD (inject+proto+oast substrate shipped; 352 default tests green; default `-e no-dev` graph = 364).
`{Q}`: `authvuln` feature + `src/detect/authvuln/` (6 reserved detectors, `--scan`-selectable) + `retain_headers`
CORS additive + JWT baseline-token accessor + per-family budget partitions + canonical honest-coverage mapping
+ three local gates (nm cfg-coverage, banned-dep BUILD-17, send-monopoly grandchild control) all green, controls
firing; default rlib byte-neutral; Cargo.lock byte-unchanged.

## Locked constraints / SCs (ROADMAP + red-team folds — folds are AUTHORITATIVE)
1. AUTHVULN-01: OFF-by-default `authvuln = ["inject","proto","dep:base64","dep:cookie","dep:sha2"]`
   ([RT:dep-graph]); add `cookie = {version="0.18.1", optional=true}` to Cargo.toml. base64/cookie/sha2/ring
   all already in Cargo.lock ⇒ **no NEW crate in any graph**, Cargo.lock byte-unchanged. `default=["jstier2"]`
   untouched. `src/detect/authvuln/` mirrors `src/detect/inject/`; six reserved detectors registered always
   (under the `authvuln` cfg block in main.rs), `--scan`-selectable by `name()`; per-family `EnumBudget`
   partitions added ONLY under `authvuln` (inject/oast partitions byte-unchanged); net-free budget test asserts
   deterministic bounded probe counts, no cross-family starvation.
2. AUTHVULN-02: `retain_headers` feature-gated additive ([RT:hdr]) — gate the WHOLE `RETAINED` const
   (`#[cfg(not(feature="authvuln"))]` 4-name vs `#[cfg(feature="authvuln")]` 7-name), NEVER element-cfg (the
   fn-local const is invisible to `nm`, so the behavior test is load-bearing). Default keeps EXACTLY
   {location,set-cookie,content-type,content-length}; authvuln additionally keeps EXACTLY
   {access-control-allow-origin,access-control-allow-credentials,vary}. Both directions test-asserted.
3. AUTHVULN-03: single canonical honest-coverage mapping via the shipped `FamilyCoverage` hook (reused
   verbatim, no new enum): precondition-absent ⇒ `Unavailable`; observational ⇒ `Degraded`;
   destructive-gated-off ⇒ `PolicyBlocked`; fired-no-hit ⇒ `NotObserved` (≠ NotPresent); never omitted/clean.
   String discipline test-enforced.
4. BUILD-17: local `nm` cfg-coverage gate (default rlib has NO `authvuln`-only symbol) + unchanged-default
   behavior test; banned-dep-class gate extended (openssl/aws-lc*/native-tls/*-sys absent in the `authvuln`
   graph) + firing control; send-monopoly `detect` source-scan already covers `authvuln/**` by construction
   ([RT:sec-verified], recursive `collect_rs_files`) — a firing negative control in an `authvuln/` file proves
   grandchild coverage.

## Design (derived — grounded at HEAD)
- **No cfg widening ([RT:locus], overrides ROADMAP SC-3 inline wording).** `authvuln` PULLS `proto`, so the
  `#[cfg(feature="proto")]` arms (`Locus::JsonBody`, `inject_json`, `param_name`/`key` match arms) are already
  active under `authvuln` — the ~9-arm exhaustive-match churn that broke v8's P51 is AVOIDED. Verified: no
  `Locus` match needs an `any(proto,authvuln)` edit. `Locus::Header` (inject-gated) is active too (`authvuln`
  pulls `inject`).
- **`authvuln/` module** mirrors `inject/`: `mod.rs` (module root + the `_authvuln_bypass_direct_send`
  grandchild control), `budget.rs` (`AUTHVULN_FAMILIES` + `FamilyBudgets` reusing `EnumBudget`), `coverage.rs`
  (canonical status mapping helper over the reused `FamilyCoverage`), `reserved.rs` (6 reserved detectors).
  Parent `#[cfg(feature="authvuln")] pub mod authvuln;` in `detect/mod.rs`.
- **Six families** (fixed order = ROADMAP SC-2): `jwt`(347) `oauth`(601) `session-fixation`(384) `csrf`(352)
  `cors`(942) `mass-assignment`(915). Reserved detectors report `NotObserved` honestly until their family phase.
- **JWT baseline-token accessor ([RT:jwt-token]).** cfg(`authvuln`) `AuthContext::baseline_bearer_token() ->
  Option<String>` reading the private `auth`(`Auth::Bearer`)/`oauth_token` cell, + an `Identity` passthrough.
  In-process to the oracle ONLY; NEVER into any finding/NDJSON/SARIF/log (SEC-02); redacted `Debug` unchanged.
  `Locus::Header` forces a GET ⇒ POST-only protected endpoint yields honest Unavailable/NotObserved (P57 uses).
- **retain_headers** whole-const cfg swap (above). Set-Cookie already retained ⇒ SameSite/session-fixation
  needs no harness change.
- **Send-monopoly zero scan edits** ([RT:sec-verified]): `review03_send_monopoly` recurses `src/detect` via
  `collect_rs_files`, covering `authvuln/**`. Grandchild control MUST use the EXACT attribute line
  `#[cfg(feature = "test-bypass")]` (the scanner exact-matches it, sec_regression.rs:228) so it's recognized as
  a control (not a real violation) on the default `cargo test`.

## Records
```yaml
gate_result:
  record_author: architect
  accountable_owner: architect
  id: G53-context
  kind: design_gate
  gates_subject: phase-53
  evaluator: architect
  verdict: pass
  status: accepted
  method:
    - "CONTEXT locked at HEAD. authvuln=[inject,proto,dep:base64,dep:cookie,dep:sha2] (+cookie optional dep; zero new crate); no cfg widening (authvuln pulls proto); src/detect/authvuln/ mirrors inject/ (6 reserved detectors jwt/oauth/session-fixation/csrf/cors/mass-assignment); retain_headers whole-const cfg swap (behavior test load-bearing); cfg(authvuln) JWT baseline-token accessor (SEC-02, output-free); per-family EnumBudget partitions; canonical FamilyCoverage mapping; three local gates (nm cfg-coverage, banned-dep BUILD-17, send-monopoly grandchild control) with firing controls. No design fork (JWT-HMAC fork is P57)."
```
