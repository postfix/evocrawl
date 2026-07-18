---
author: Phase42Runner
responsible: Phase42Runner
phase: 42
milestone: v7.0
phase_type: implementation
hard_bar: true
security_relevant: true
design_fork: false
status: complete
verdict: passed
parent_artifacts:
  - .planning/phases/42/CONTEXT.md
  - .planning/phases/42/PLAN.md
---

# Phase 42 — SUMMARY (Open redirect + path traversal)

## What shipped

The two strongest-signal v7.0 family oracles — open-redirect (reflection-in-position) and
path-traversal (signature + differential). Both wholly `#[cfg(feature="inject")]`-gated; the default
single-static-musl binary is provably (locally) byte-unchanged. `[RT:m2]`: the two share no machinery
and are verified independently.

### New inject-gated modules
- `src/detect/open_redirect.rs` — `OpenRedirectDetector` (REDIR-01, CWE-601, `kind:"open-redirect"`,
  `Severity::Medium`). Per probe: a unique off-origin canary host `evoredir{id:x}.invalid` (RFC 6761
  reserved TLD ⇒ off-origin by construction) injected via a 5-entry const payload table
  (`https://%CANARY%/`, `//%CANARY%/`, `https:/%CANARY%`, `/\%CANARY%`, userinfo). Confirms **Firm**
  ONLY by parsing the redirect-target HOST — the `Location` header (retained via `redirect(none())`,
  resolved absolute-or-joined) or the `<meta http-equiv=refresh>` `url=` host — equal to the canary and
  ≠ the request host. Same-origin/relative → no finding. JS-navigation reflection (`location=…`) →
  recorded `DiscoveryOnly` (needs the opt-in browser), **no fabricated finding**. `family_coverage()`:
  `Supported` (fired) / `DiscoveryOnly` (js-nav only) / `NotObserved`.
- `src/detect/path_traversal.rs` — `PathTraversalDetector` (TRAV-01, CWE-22, `kind:"path-traversal"`,
  `Severity::High`). `../`+encoded (`..%2f`/`%2e%2e%2f`/`....//`/`..\`) depth-ladder (1..=8) + absolute
  payloads targeting `etc/passwd`/`windows/win.ini`/`proc/self/environ`. Fires **Firm** only when a
  line-anchored structured signature (`(?m)^root:.*:0:0:`, `(?mi)^\[(fonts|extensions)\]`,
  `([A-Z_][A-Z0-9_]*=[^\x00]*\x00){2,}`) matches the trial AND is absent from a same-locus benign
  baseline (differential). Bounded by the reserved `path-traversal` `FamilyBudgets` partition (64);
  early-return on first fire. `family_coverage()`: `Supported` (fired) / `NotObserved`.

### Detector-local candidate widening `[RT:B2]`
`PathTraversalDetector::candidates` reuses `CandidateExtractor::extract` then WIDENS by parsing every
`surface.pages[].url` and adding a `PathSegment(idx)` for EVERY path segment (dedup by
`(method,url,locus.key())`), with a detector-local `template_for_page`. `CandidateExtractor::{extract,
is_id_like}` and all of `candidate.rs` stay byte-frozen; the shipped XSS/IDOR candidate sets are
unchanged by construction.

### Edits to existing files (all inject-gated, zero un-gated lines)
- `src/detect/mod.rs` — `#[cfg(feature="inject")] pub mod {open_redirect,path_traversal};`.
- `src/main.rs` — inside the existing `#[cfg(feature="inject")]` block, REPLACED the reserved
  `open-redirect`/`path-traversal` slots (register the two real detectors; the reserved filter widened to
  exclude all four replaced names). Order stays `budget::INJECT_FAMILIES`. `reserved.rs` untouched.
- `tests/common/mod.rs` (test-only, not in the shipped binary) — additive `register_raw`/`RawHandler`
  (full response-header control) so a fixture can emit a real `Location:` on a 3xx; existing `Handler`
  handlers unchanged.

### Tests
- `tests/inject_traversal_redirect.rs` (inject, net-free) — 11 integration tests over `FixtureServer`:
  open-redirect off-origin Location fire / meta-refresh fire / same-origin-relative no-fire /
  same-origin-absolute no-fire / JS-nav DiscoveryOnly; traversal passwd fire / win.ini fire /
  error-page-quoting-path no-fire / reflect-only no-fire / baseline-has-signature no-fire (differential);
  the `[RT:B2]` widening behavior test.
- 10 unit tests (5 per detector): Location host resolution (relative→same-origin, absolute→off-origin),
  meta-refresh host parse, JS-nav detection; passwd/win.ini/environ signature precision, deterministic
  bounded payload ladder; fresh-detector `NotObserved` for both.

## Decisions locked (typed records)

```yaml
decision:
  record_author: engineer
  accountable_owner: engineer
  id: D42-1
  subject_ref: src/detect/path_traversal.rs
  statement: traversal path-segment widening lives ONLY in the detector's own candidates()
  author: engineer
  chosen: reuse CandidateExtractor::extract, then add a PathSegment for every segment parsed from surface.pages (detector-local template_for_page); shared extractor byte-frozen
  why: widening the shared extractor would silently change the shipped XSS/IDOR candidate sets AND the default binary ([RT:B2]); the wide enumeration is traversal-specific
  status: locked
  dependency_scope: local_only
  rejected_alternatives:
    - alternative: widen CandidateExtractor::extract / is_id_like to emit all path segments
      reason: violates [RT:B2] — mutates the shipped candidate sets and the default codegen
```

```yaml
decision:
  record_author: engineer
  accountable_owner: engineer
  id: D42-2
  subject_ref: src/detect/open_redirect.rs
  statement: JS-navigation open-redirect confirmation ships DiscoveryOnly, never a fabricated finding
  author: engineer
  chosen: Location header + <meta refresh> host-parse ship FIRM; a canary seen only in a JS location=… assignment sets coverage DiscoveryOnly and emits NO finding
  why: a JS navigation cannot be confirmed in-band without executing JS (opt-in Tier-5 browser → v8); reporting it Firm would fabricate a redirect
  status: locked
  dependency_scope: local_only
  rejected_alternatives:
    - alternative: emit a Tentative finding on a JS-nav reflection
      reason: reflection of the canary into script text is not confirmation of navigation — over-claims
```

```yaml
decision:
  record_author: engineer
  accountable_owner: engineer
  id: D42-3
  subject_ref: src/detect/path_traversal.rs
  statement: traversal confirmation is a line-anchored structured signature absent from a benign baseline
  author: engineer
  chosen: per-locus benign baseline fetch; fire only when sig matches the trial AND not the baseline (line-anchored regex, not contains)
  why: kills the three FP classes — path-quoting error page, reflect-only param, and a docs page that legitimately shows /etc/passwd
  status: locked
  dependency_scope: local_only
```

## Test results
- default: **346 passed / 0 failed** (unchanged from HEAD `e37eee0`).
- `--features inject`: **396 passed / 0 failed** (+21: 11 integration + 10 unit).
- send-monopoly `review03` green (default + inject); cfg-coverage gate green (2/2); clippy clean on new
  code (only the pre-existing `sarif.rs:171` warning remains).

## Byte-unchanged-default proof (local)
- In-env default `cargo tree -e no-dev` md5 `b10746852d4a4d78f6d0b3c129c0757c` (692 lines) — identical
  before/after. The absolute hash is toolchain-dependent (the P40/P41 author's env reports `473da4e3…`/694);
  the load-bearing invariant is **in-env before == in-env after** + the cfg-coverage gate.
- `--features inject` adds ZERO crates (602 == 602 unique).
- cfg-coverage gate green: default rlib has no inject-only symbols; negative control fires.
- `git diff --stat src/detect/candidate.rs` empty (shared extractor byte-frozen).
- CI-only (carried caveat): musl binary-hash / `ldd` / reproducible-release.

## Handoff to 43–45
- Pattern reconfirmed on non-canary oracles: open-redirect (host-parse, not substring) and traversal
  (line-anchored signature + benign-baseline differential). Traversal's detector-local `candidates()`
  widening is the template for any family needing wider loci than the shared extractor.
- P43 (SQLi + NoSQLi): compose `differential::three_way_differential` (P40) for the boolean oracle;
  the benign-baseline diff shape here is a simpler cousin. The `FamilyBudgets` per-family partitions and
  `param_name` helper are reused verbatim.
- P45 (OUT-10): the new `open-redirect` (Supported/DiscoveryOnly/NotObserved) and `path-traversal`
  (Supported/NotObserved) `FamilyCoverage` rows already flow through `run_scan`→`family_coverage`; P45
  renders them across JSON/NDJSON/SARIF. `sarif.rs::rule_for` auto-derives both rules from `kind`+`cwe`
  (601/22) — no sarif edit was needed.
- Test-fixture note: `tests/common::register_raw` (custom response headers) is now available for any
  family needing to assert on response headers (e.g. P44 `Set-Cookie` header/host injection).
