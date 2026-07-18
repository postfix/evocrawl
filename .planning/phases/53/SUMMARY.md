---
author: architect
responsible: architect
phase: 53
milestone: v9.0
status: complete
parent_artifacts:
  - .planning/phases/53/CONTEXT.md
  - .planning/phases/53/PLAN.md
---

# Phase 53 — SUMMARY (Foundation & honesty spine)

## What shipped
The full `authvuln` substrate so families 54–58 are additive `Detector` impls; default binary provably
(locally) byte-unchanged.

- **Cargo.toml (AUTHVULN-01, [RT:dep-graph]):** `cookie = {version="0.18.1", optional=true}` added;
  feature `authvuln = ["inject","proto","dep:base64","dep:cookie","dep:sha2"]`. Verified: `authvuln`
  `-e no-dev --target musl` graph is **identical** to default (267 crates, adds/removes nothing — base64/
  cookie/sha2 already transitively present). `default=["jstier2"]` untouched.
  **Honest deviation from ROADMAP prose:** Cargo.lock is NOT byte-identical — adding a direct optional
  dep records one edge line (`+ "cookie"` in evocrawl's dep list). Zero new packages; the load-bearing
  invariant (no new crate in `-e no-dev` graph, banned-class-clean, byte-unchanged default binary) holds.
- **`src/detect/authvuln/` (mirrors `inject/`, `#[cfg(feature="authvuln")]`):** `budget.rs`
  (`AUTHVULN_FAMILIES` = jwt/oauth/session-fixation/csrf/cors/mass-assignment + `FamilyBudgets` reusing
  `EnumBudget`), `coverage.rs` (re-exports `FamilyCoverage` + the canonical `honest_status()` mapping),
  `reserved.rs` (six `ReservedAuthvulnDetector`s, honest `NotObserved`), `mod.rs` (+ the
  `_authvuln_bypass_direct_send` grandchild control). Wired `pub mod authvuln` in `detect/mod.rs` and
  registered in `main.rs` under `#[cfg(feature="authvuln")]`.
- **No cfg widening ([RT:locus]):** `authvuln` pulls `proto`+`inject`, so `Locus::JsonBody`/`inject_json`/
  `Locus::Header` arms are already active — zero exhaustive-match churn (the v8-P51 failure avoided).
- **retain_headers additive (AUTHVULN-02, [RT:hdr]):** whole-const cfg swap (`not(authvuln)` 4-name vs
  `authvuln` 7-name); the three CORS headers survive only under `authvuln`. Behavior test asserts BOTH
  sets EXACTLY (the fn-local const is invisible to `nm`, so this test is the load-bearing byte proof).
- **JWT baseline-token accessor ([RT:jwt-token]):** `#[cfg(authvuln)] AuthContext::baseline_bearer_token()`
  (Bearer/OAuth2 cell) + `Identity` passthrough; in-process only, never in any output (SEC-02); redacted
  `Debug` unchanged.

## Gates (all green; controls fire)
- **nm cfg-coverage (BUILD-17, [RT:B1]):** default rlib has NO authvuln-only symbol; negative control —
  `--features authvuln` rlib HAS them (`ReservedAuthvulnDetector`/`baseline_bearer_token`/`honest_status`).
- **banned-dep BUILD-17:** `--features authvuln` graph banned-class-clean AND adds zero crate vs default.
- **send-monopoly ([RT:sec-verified]):** shipped recursive `review03` covers `authvuln/**` by construction
  (zero scan edits); `authvuln_send_monopoly.rs` proves the grandchild is walked. Both `review03` and the
  grandchild control **FIRE** (FAIL) under `--features test-bypass` (bypass detected at authvuln/mod.rs:37).
- **AUTHVULN-03 honest-coverage:** canonical `honest_status()` precedence test + string discipline
  (`not_observed` ≠ any "not present"); reserved families honest `NotObserved`.
- **budget isolation (AUTHVULN-01, [RT:M1]):** net-free scaffold — authvuln partitions physically
  independent from inject/oast (exhausting authvuln `jwt` starves neither inject families nor other
  authvuln families); bounded + deterministic.

## Test evidence
- Default `cargo test`: **357 passed / 0 failed** (baseline 352 + 5 new default-running tests).
- `cargo test --features authvuln`: **all pass** (208 lib + integration; 9 new authvuln module unit tests
  + 3 scaffold).
- `cargo build` / `--features authvuln` / `--features authvuln,test-bypass`: link clean.
- Only warning: pre-existing `inject/budget.rs:56` `unused_mut` (v7/v8, surfaces in inject-without-oast
  builds; NOT v9 code, NOT the default binary). P53 code is warning-clean.

## Deferred to family phases
Family oracle logic (P54 CORS+CSRF, P55 session-fixation, P56 OAuth, P57 JWT, P58 mass-assignment); the
JWT-HMAC design fork (P57); the P59 close-time SEC-10 grandchild + banned-dep matrix re-verify.
MAP.md refresh (pending from v8) folded to milestone close.
