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
---

# Phase 42 — VERIFICATION (Open redirect + path traversal)

Goal-backward: each of the 6 ROADMAP success criteria checked against code REALITY (tests exercised,
not the summary). Commands are authoritative (`cargo build`/`test`/`clippy`).

## SC1 — Open-redirect FIRM off-origin; same-origin/relative no-fire; JS-nav DiscoveryOnly — PASS

`OpenRedirectDetector` (`src/detect/open_redirect.rs`) parses the redirect-target HOST (never a body
substring): the `Location` header (retained via `redirect(none())`) resolved absolute-or-joined, and the
`<meta http-equiv=refresh>` `url=` target. Fires FIRM (`kind:"open-redirect"`, CWE-601, `Severity::Medium`,
`Confidence::Firm`) only when the resolved host equals the per-probe off-origin canary
`evoredir<id>.invalid` (RFC 6761 reserved TLD ⇒ off-origin by construction) and ≠ the request host.

Integration tests (`tests/inject_traversal_redirect.rs`, net-free via `FixtureServer`):
- `open_redirect_fires_on_offorigin_location_header` — 3xx `Location: //canary` → 1 finding, kind/CWE ok,
  coverage `Supported`. **PASS**
- `open_redirect_fires_on_meta_refresh` — off-origin `<meta refresh>` → fires. **PASS**
- `open_redirect_same_origin_relative_does_not_fire` — `Location: /dashboard` → 0 findings, `NotObserved`. **PASS**
- `open_redirect_same_origin_absolute_does_not_fire` — `Location: http://<target>/next` → 0 findings. **PASS**
- `open_redirect_js_navigation_is_discovery_only` — `<script>location='canary'</script>` → 0 findings,
  coverage `DiscoveryOnly` (never fabricated). **PASS**

## SC2 — Path-traversal line-anchored signature + benign-baseline differential — PASS

`PathTraversalDetector` (`src/detect/path_traversal.rs`): `../`+encoded (`..%2f`/`%2e%2e%2f`/`....//`/`..\`)
depth-ladder (1..=8) + absolute payloads at `QueryParam`/`PathSegment`; line-anchored signatures
`(?m)^root:.*:0:0:`, `(?mi)^\[(fonts|extensions)\]`, `([A-Z_][A-Z0-9_]*=[^\x00]*\x00){2,}`; fires FIRM
(`kind:"path-traversal"`, CWE-22, `Severity::High`) only when the signature matches the trial AND is
absent from the same-locus benign baseline.

- `traversal_fires_on_passwd_signature` — `../etc/passwd` → passwd content → 1 finding, kind/CWE ok,
  evidence attests the differential, coverage `Supported`. **PASS**
- `traversal_fires_on_winini_signature` — win.ini `[fonts]/[extensions]` → fires. **PASS**
- Unit: `passwd_signature_is_structured_not_reflection`, `winini_signature_matches_section_header`,
  `environ_signature_matches_nul_separated_env` — signatures match real content, reject the bare word
  "root" / an echoed path / a normal HTML body. **PASS**

## SC3 — [RT:B2] detector-local widening; shared extractor untouched — PASS

`PathTraversalDetector::candidates` reuses `CandidateExtractor::extract` then widens by parsing every
`surface.pages[].url` and adding a `PathSegment(idx)` for EVERY segment (dedup by `(method,url,locus.key())`).
`CandidateExtractor::{extract,is_id_like}` NOT edited.
- `traversal_widens_path_segments_without_touching_shared_extractor` — asserts `extract` still yields ONLY
  the id-like path segment `p:1` (+ query `q:view`), while `candidates()` is a strict superset adding
  `p:0`/`p:1`/`p:2` non-id segments. **PASS**
- `git diff --stat src/detect/candidate.rs` → **empty** (byte-frozen). **PASS**
- Shipped XSS/IDOR candidate sets unchanged by construction (both call the unedited `extract`); the
  full default suite (346, incl. `detect_integration`/`xss_integration`/`idor_integration`/`bola_integration`
  candidate assertions) is unchanged.

## SC4 — Firing negative controls — PASS

- `traversal_error_page_quoting_path_does_not_fire` — 404 quoting `../../etc/passwd`, no file content →
  0 findings (line-anchored signature not present). **PASS**
- `traversal_reflect_only_does_not_fire` — echoes the value → 0 findings. **PASS**
- `traversal_baseline_containing_signature_does_not_fire` — endpoint always serves the passwd example →
  baseline carries the signature → suppressed (differential). **PASS**
- `open_redirect_same_origin_{relative,absolute}_does_not_fire` — same-origin redirect → 0 findings. **PASS**

## SC5 — Reused loci/doors; send-monopoly green — PASS

No new `Locus` (only P40's `Header` pre-exists; open-redirect uses `QueryParam`/`FormField`/`JsonBody`,
traversal adds `PathSegment` candidates via the EXISTING `build_request` arm). Every probe rides
`Harness::inject`. `grep` confirms the only `reqwest`/`.send(`/`.execute(` mentions in both new files are in
doc comments (skipped by the scanner). `review03_send_monopoly_no_direct_reqwest_in_detect` → **1 passed**
(default); also green under `--features inject`.

## SC6 — Byte-unchanged default + net-free determinism — PASS

- In-env default `cargo tree -e no-dev` md5 **`b10746852d4a4d78f6d0b3c129c0757c`** — identical before/after
  (`/tmp/tree_before.txt`). (Absolute hash is toolchain-dependent; the P41 author's env reports
  `473da4e3…`/694 — the invariant is in-env before==after.)
- `--features inject` adds **ZERO** crates (602 unique == 602 unique).
- Local cfg-coverage gate `tests/inject_cfg_coverage.rs` → **2 passed** (default rlib has no inject-only
  symbols; non-vacuous negative control).
- All new code `#[cfg(feature="inject")]`-gated; `main.rs` registers by REPLACING the `open-redirect`/
  `path-traversal` reserved slots (filter widened); `reserved.rs` untouched.
- Family tests net-free (in-process `FixtureServer`) + deterministic (fixed payload ladder; unit test
  `payload_ladder_is_deterministic_and_bounded` asserts stable order + bound `ENCODINGS×MAX_DEPTH+1`).

## Build / test / lint results

- `cargo build` (default): clean. `cargo build --features inject`: clean.
- `cargo test` (default): **346 passed / 0 failed** (unchanged from HEAD `e37eee0`).
- `cargo test --features inject`: **396 passed / 0 failed** (+21: 11 integration + 10 unit).
- `cargo clippy --features inject`: clean on new code (only the pre-existing `sarif.rs:171` warning remains).
- CI-only (carried caveat): musl binary-hash / `ldd` / reproducible-release.

## gate_result records

```yaml
gate_result:
  record_author: qa
  accountable_owner: qa
  id: G42-byte-unchanged
  gate: default-binary-byte-unchanged
  verdict: pass
  evidence: "in-env cargo tree md5 b10746852… identical before/after; inject adds 0 crates (602==602); cfg-coverage 2/2; candidate.rs git-diff empty"
  status: locked
```

```yaml
gate_result:
  record_author: qa
  accountable_owner: qa
  id: G42-suites
  gate: build-test-clippy-monopoly
  verdict: pass
  evidence: "default 346/0; inject 396/0; clippy clean (pre-existing sarif.rs:171 only); review03 send-monopoly 1/1"
  status: locked
```
