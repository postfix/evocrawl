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
---

# Phase 42 — CONTEXT (Open redirect + path traversal)

## Frame

Phase 40 shipped the whole injection substrate (`inject` feature, `Locus::Header`, relocated
`CapabilityStatus`, `FamilyBudgets`, the `FamilyCoverage` row + `Detector::family_coverage()` hook,
`synth::synthesize_protocol_candidates`, the 7 `ReservedInjectDetector` slots). Phase 41 proved the
additive-`Detector` + canary pattern on the reflection families (SSTI, cmdi) and replaced their two
reserved slots in `main.rs`. Families 42–44 are pure additive `Detector` impls: implement a real
`candidates()`/`run()`/`family_coverage()` and REPLACE that family's reserved slot in `main.rs`.

Phase 42 adds the two **strongest-signal** families: **open-redirect** (reflection-in-position —
off-origin target in `Location`/meta-refresh, server-side via `redirect(none())` raw 3xx + `url`
origin compare) and **path-traversal** (signature + differential — line-anchored known-file signature
absent from a benign baseline). `[RT:m2]`: the two oracles share no machinery and are verified
independently.

## The {P}{Q} contract

**{P} (preconditions, all true at HEAD `e37eee0`):** the P40+P41 foundation is on disk and green.
`Harness::inject` is the sole gated send door; `HarnessResult` exposes `status`, `body`, `headers`
(lowercased retained: `location`/`set-cookie`/`content-type`/`content-length`), and `final_url`; the
client is built with `redirect(none())`, so a 3xx keeps its `location` header. `Locus::{QueryParam,
PathSegment,FormField}` + (`proto`) `JsonBody` + (`inject`) `Header` exist; `build_request` substitutes
at every locus through the SAME `send()`. `CandidateExtractor::extract` yields `QueryParam` for every
query param and `PathSegment` **only** for `is_id_like` segments. `regex`/`url`/`serde_json`/`scraper`/
`rand`/`rand_chacha` are in-tree. Default `cargo tree -e no-dev` md5 (this environment) =
`b10746852d4a4d78f6d0b3c129c0757c` (692 lines); `--features inject` adds ZERO crates (602 == 602). The
absolute hash is toolchain-dependent (the P41 author's env reports `473da4e3…`/694); the load-bearing
invariant is **in-env before == in-env after** + the cfg-coverage gate.

**{Q} (postconditions):** two new `#[cfg(feature="inject")]`-gated `Detector` impls
(`src/detect/open_redirect.rs`, `src/detect/path_traversal.rs`); open-redirect confirms an off-origin
`Location`/meta-refresh target (FIRM, `kind:"open-redirect"`, CWE-601, Medium), never on same-origin/
relative, JS-nav reported `DiscoveryOnly` and NEVER fabricated; path-traversal injects `../`+encoded+
depth-ladder payloads at `QueryParam`/`PathSegment` and fires on a line-anchored known-file signature
that is absent from the benign baseline (FIRM, `kind:"path-traversal"`, CWE-22, High); the path-segment
widening lives ONLY in the traversal detector's own `candidates()` (`CandidateExtractor::{extract,
is_id_like}` byte-frozen); both registered by replacing their reserved `main.rs` slots (inject-gated);
each with paired firing negative controls; default binary byte-unchanged (in-env tree md5 + cfg-coverage
gate); `--features inject` builds/tests green; send-monopoly source-scan green (zero new send tokens
outside `harness.rs`); zero new crates.

## Constraints (verify EVERY one)

- **Default byte-unchanged:** in-env default `cargo tree -e no-dev` md5 unchanged before/after; ZERO new
  crates; local cfg-coverage gate green (default rlib has no `inject` symbols). All new code
  `#[cfg(feature="inject")]`-gated; register by REPLACING the `open-redirect`/`path-traversal`
  `ReservedInjectDetector` slots in `main.rs`; `reserved.rs` untouched.
- **No shared extractor edits `[RT:B2]`:** `CandidateExtractor::{extract,is_id_like}` NOT edited; the
  traversal path-segment widening rolls its OWN `inject`-gated `candidates()`. Criterion: shipped
  XSS/IDOR candidate sets unchanged (behavior test) + `candidate.rs` shared logic untouched.
- **Send-monopoly:** every probe funnels through `Harness::inject`; ZERO `reqwest`/`.send(`/`.execute(`
  tokens in the new files; `review03_send_monopoly` green. Reuse existing loci/doors only — no new
  `Locus` beyond P40's `Header`, no new send tokens.
- **Bounded/non-starving `[RT:M1]`:** reuse `FamilyBudgets` reserved per-family partitions.
- **FP discipline:** open-redirect parses the redirect-target HOST (never a body substring); path-
  traversal uses line-anchored structured signatures + benign-baseline differential (never a naive
  `contains`); each family ships a firing negative control.
- **Black-box / read-safe / honest:** no destructive payloads; JS-nav redirect → `DiscoveryOnly` (opt-in
  browser), never fabricated. Every family reports an honest `CapabilityStatus`; `NotObserved` ≠ clean.
- **Zero new crates**; corpora as inline `const &[&str]`; `cargo build`/`test`/`clippy` authoritative.

## The 6 success criteria as verifiable checks

1. **Open-redirect FIRM off-origin.** Fixture emits a 3xx `Location` to `//<canary>.invalid` (and a
   `<meta refresh>` variant) → detector fires `kind:"open-redirect"`/CWE-601/Medium/Firm. A same-origin
   `Location` and a relative `Location` MUST NOT fire. A JS-nav-only reflection is reported
   `DiscoveryOnly` in coverage and emits NO finding. *Check:* integration tests over `FixtureServer`.
2. **Path-traversal line-anchored + differential.** Fixture returns `/etc/passwd` content on a `../`
   payload → fires on `^root:.*:0:0:` (also `win.ini` `[fonts]/[extensions]`, `/proc/self/environ`);
   signature absent from the benign baseline. `kind:"path-traversal"`/CWE-22/High/Firm. *Check:*
   integration tests.
3. **`[RT:B2]` detector-local widening.** Traversal `candidates()` widens to all path segments; a unit/
   behavior test asserts `CandidateExtractor::extract` output for a shipped-style surface is unchanged
   and `candidate.rs` is byte-untouched (git diff empty for that file). *Check:* behavior test +
   `git diff --stat src/detect/candidate.rs` empty.
4. **Firing negative controls.** An error page quoting the traversal path (no file content) MUST NOT
   fire; a same-origin redirect MUST NOT fire. *Check:* negative-control tests.
5. **Reused loci/doors, send-monopoly.** No new `Locus`, no new send tokens; `review03_send_monopoly`
   green (default + inject). *Check:* the recursive source scan.
6. **Byte-unchanged default + net-free determinism.** In-env default tree md5 unchanged; cfg-coverage
   gate green; both builds + tests green; family tests net-free (in-process `FixtureServer`) +
   deterministic. *Check:* tree md5 diff + `inject_cfg_coverage` + `cargo test` (default + inject).
