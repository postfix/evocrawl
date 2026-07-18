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

# Phase 42 — PLAN (Open redirect + path traversal)

## Grounded centerpiece symbols (read at HEAD `e37eee0`)

- `Harness::inject(&Candidate, &str) -> Result<HarnessResult, HarnessError>` (`harness.rs:326`) — the
  sole gated send door. `HarnessResult { status, body, headers: Vec<(String,String)>, final_url }`
  (`harness.rs:204-217`); client `redirect(none())` (`harness.rs:55`); `retain_headers` keeps lowercased
  `location`/`set-cookie`/`content-type`/`content-length` (`harness.rs:1231-1251`). → open-redirect reads
  `headers` for `location`; both families read `body`.
- `Candidate { method, url, locus, endpoint_template }` + `Locus::{QueryParam,PathSegment(usize),
  FormField,…}` (`candidate.rs:14-70`). `CandidateExtractor::extract` (`candidate.rs:83-169`):
  `QueryParam` for every query pair; `PathSegment(idx)` ONLY when `is_id_like(seg)` (`candidate.rs:179`).
- Pattern to mirror: `ssti.rs`/`cmdi.rs` (P41) — `PROBE_COUNTER` grep-unique markers, `FamilyBudgets::
  with_defaults()` + `spend()`, `Mutex<HashSet> seen` dedup, `param_name(candidate)`, `family_coverage()`
  fired-or-honest, `Detector` boxed-future `run`. Differential discipline (baseline-vs-trial) from
  `idor.rs`; here a simpler same-locus benign-baseline diff suffices (no `normalize`/`similarity` needed —
  the signature is exact and line-anchored).
- Registration: replace the reserved `open-redirect`/`path-traversal` slots in `main.rs:683-694` (the P41
  filter `!matches!(det.name(), "ssti"|"cmdi")` widens to also exclude the two new names). `reserved.rs`
  untouched. `detect/mod.rs` adds `#[cfg(feature="inject")] pub mod {open_redirect,path_traversal};`.
- Output: `Finding.kind` IS the SARIF `ruleId`; `cwe` → `helpUri` (`sarif.rs:64-77`) — no `sarif.rs`
  edit needed (auto-derives). `Severity::{Medium,High}`, `Confidence::Firm` (`findings.rs`).

## Detector 1 — `src/detect/open_redirect.rs` (`OpenRedirectDetector`, REDIR-01)

- **candidates():** `CandidateExtractor::extract(surface)` + (`proto`) `synth::synthesize_protocol_
  candidates` — reflection loci (`QueryParam`/`FormField`/`JsonBody`), same as the reflection families.
  No path-segment widening (open-redirect targets params).
- **Canary:** off-origin host `evoredir{id:x}.invalid` (RFC 6761 reserved TLD ⇒ off-origin from any real
  target by construction; unique per probe via `PROBE_COUNTER`). Const payload table `%CANARY%`-templated:
  `https://%CANARY%/`, `//%CANARY%/`, `https:/%CANARY%`, `/\%CANARY%`, `https://target.example@%CANARY%/`.
- **run() oracle (FIRM):** for each payload inject via `Harness::inject`. Read the `location` header; if
  present, resolve it (absolute `Url::parse`, else `request_url.join(location)`) and take `host_str()`.
  Also scan `body` for `<meta http-equiv="refresh" content="…url=…">` and extract the target host.
  **CONFIRMED (Firm)** iff a resolved redirect-target HOST equals the canary host — proves the server put
  our off-origin canary into the redirect target position. Same-origin/relative `Location` (host ≠ canary,
  or a host that is the request host) → NOT a finding.
- **JS-nav → DiscoveryOnly (never fabricated):** if the canary appears ONLY inside a JS navigation
  assignment in the body (`location=`/`location.href=`/`window.location…=`) and NOT in a `Location` header
  or meta-refresh, record a `DiscoveryOnly` observation and emit NO finding (needs the opt-in browser).
- **family_coverage():** fired → `Supported`; js-nav-only observed → `DiscoveryOnly`; probed/nothing →
  `NotObserved`. `kind:"open-redirect"`, CWE-601, `Severity::Medium`.
- **Negative controls (tests):** (a) a same-origin `Location: /dashboard` (relative) → no fire; (b) a
  same-origin absolute `Location: http://<target>/next` → no fire; (c) a JS-nav reflection → DiscoveryOnly,
  no finding.

## Detector 2 — `src/detect/path_traversal.rs` (`PathTraversalDetector`, TRAV-01)

- **candidates() `[RT:B2]` (detector-local widening):** start from `CandidateExtractor::extract(surface)`
  (query params, id-like path segments, form fields, `proto` JSON), then **widen** by parsing every
  `surface.pages[].url` and adding `Locus::PathSegment(idx)` for EVERY path segment not already present
  (dedup by `(method,url,locus.key())`). This rolls the wider path-segment enumeration ENTIRELY inside the
  detector; `CandidateExtractor::{extract,is_id_like}` and all of `candidate.rs` stay byte-frozen.
- **Payload corpus (inline const tables):** encodings `["../","..%2f","%2e%2e%2f","....//","..\\"]`;
  depth ladder `1..=8`; known-file targets with a line-anchored signature each:
  - `etc/passwd` → `(?m)^root:.*:0:0:`
  - `windows/win.ini` → `(?mi)^\[(fonts|extensions)\]`
  - `proc/self/environ` → `([A-Z_][A-Z0-9_]*=[^\x00]*\x00){2,}` (≥2 NUL-separated env assignments)
  Payload = `prefix.repeat(depth) + target` (+ a plain absolute `/target`). Probe count bounded by the
  reserved `path-traversal` `FamilyBudgets` partition (64); early-return on first fire.
- **run() oracle (FIRM, differential):** first fetch a **benign baseline** for the locus (inject an
  innocuous non-traversing token, e.g. `evobenign{id}`), capture its body. For each traversal payload,
  inject and test every signature: **CONFIRMED (Firm)** iff `sig.is_match(trial.body) &&
  !sig.is_match(baseline.body)` — the structured signature is server FILE content, present in the trial,
  absent from the benign baseline. Line-anchoring + differential together kill: (i) an error page that
  merely quotes the path (no `root:…:0:0:` structure), (ii) a param that reflects its value, (iii) a docs
  page that legitimately shows `/etc/passwd` (present in baseline too → skipped).
- **family_coverage():** fired → `Supported`; probed/nothing → `NotObserved`. `kind:"path-traversal"`,
  CWE-22, `Severity::High`.
- **Negative controls (tests):** (a) error page quoting the path (`File ../../etc/passwd not found`) → no
  fire (no structured signature); (b) a reflect-only param → no fire; (c) baseline already containing the
  signature → that signature suppressed (differential).

## Test plan (net-free, `tests/inject_traversal_redirect.rs`, `#![cfg(feature="inject")]`)

Reuse `tests/common::FixtureServer`. Add an **additive** `register_raw(path, RawHandler)` (returns
`(status, Vec<(name,value)> headers, body)`) so a handler can emit a real `Location` header on a 3xx —
existing `Handler` handlers keep working unchanged. Tests:
- open-redirect: off-origin `Location` fires (Firm, kind/cwe); off-origin `<meta refresh>` fires;
  same-origin relative `Location` no-fire; same-origin absolute `Location` no-fire; JS-nav → DiscoveryOnly
  coverage + no finding.
- path-traversal: passwd signature fires (Firm, kind/cwe); win.ini fires; error-page-quoting-path no-fire;
  reflect-only no-fire; baseline-already-has-signature no-fire (differential).
- `[RT:B2]` behavior test: a shipped-style surface (pages with query + id-like/non-id path segments)
  → `CandidateExtractor::extract` set is the expected shipped set (unchanged), while
  `PathTraversalDetector::candidates` is a strict superset that adds the non-id path segments.
- unit tests: signature regexes match structured content but NOT an echoed path / bare word (SC4);
  canary-host uniqueness; fresh detector `NotObserved`.

## Build/verify sequence

`cargo build` (default) → `cargo build --features inject` → `cargo test` (default) →
`cargo test --features inject` → `cargo clippy --features inject` (changed code) → `review03` monopoly
(in the inject test run) → in-env default `cargo tree -e no-dev` md5 unchanged + `inject_cfg_coverage`
gate green → `git diff --stat src/detect/candidate.rs` empty. Fix to green, then VERIFICATION → SUMMARY →
commit `feat(42): open-redirect + path-traversal oracles`.

## Records to emit (SUMMARY/VERIFICATION)

- `decision` D42-1: traversal candidate widening lives in the detector's own `candidates()` (parse
  `pages[].url`, add all `PathSegment`s), shared extractor byte-frozen `[RT:B2]`.
- `decision` D42-2: open-redirect JS-navigation confirmation ships `DiscoveryOnly` (no fabricated finding;
  needs opt-in browser), `Location`/meta ship FIRM.
- `gate_result`: default byte-unchanged (tree md5 + cfg-coverage), send-monopoly, both builds/tests.
