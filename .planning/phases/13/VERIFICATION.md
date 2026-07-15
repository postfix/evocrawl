---
author: architect
responsible: architect
phase: 13
phase_type: implementation
status: complete
parent_artifacts: .planning/phases/13/SUMMARY.md
hard_bar: true
security_relevant: true
design_fork: false
---

# Phase 13 Verification

## Criterion OUT-05 — SARIF 2.1.0 export ✓

- `cargo test --test sarif_export` → `test result: ok. 6 passed; 0 failed`.
  - `sarif_valid_structure` — `$schema`, `version=="2.1.0"`, driver name/informationUri/version,
    `results.len()==findings.len()`, rules deduped by kind (2 kinds → 2 rules), location uri.
  - `sarif_level_mapping` — High→`error`, Informational→`note`, Medium→`warning`, Low→`note`,
    Critical→`error`.
  - `sarif_security_severity` — High → `"7.0"`, verified STRING type; rule carries it too.
  - `sarif_cwe_present` — xss(79) → `properties.cwe=="CWE-79"`, rule `helpUri` = CWE URL; a
    finding without a CWE omits the property.
  - `sarif_fingerprint_stable` — same finding twice → equal `partialFingerprints["evocrawl/v1"]`;
    a different endpoint → different fingerprint.
  - `sarif_cli_smoke` — real binary `scan <surface.json> --format sarif` → stdout parses as SARIF
    2.1.0 (version, $schema, driver.name, results array).
- Real-binary smoke (stdout, logs on stderr):
  ```
  $ ./target/debug/evocrawl scan surface.json --format sarif | head -3
  {
    "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
    "runs": [
  ```
- `scan --help` shows: `Output format: json, ndjson, or sarif (SARIF 2.1.0) [default: json]`.

## Criterion BUILD-04 — single static musl binary ✓ (ldd-clean, ran for real)

The sandbox has **no `musl-gcc`** (ring's build needs a musl C toolchain), but it **does** have
`cargo-zigbuild` + `zig` (the repo's documented reproducible-build path — README "Install / build").
So the musl build was completed for real:

```
$ rustup target list --installed | grep musl
x86_64-unknown-linux-musl
$ cargo zigbuild --release --target x86_64-unknown-linux-musl
    Finished `release` profile [optimized] target(s) in 28.48s
$ ldd  target/x86_64-unknown-linux-musl/release/evocrawl
    not a dynamic executable
$ file target/x86_64-unknown-linux-musl/release/evocrawl
    ELF 64-bit LSB executable, x86-64, version 1 (SYSV), statically linked, stripped
$ ls -lh …/release/evocrawl   →  5.4M
$ ./…/release/evocrawl scan surface.json --format sarif   →  valid SARIF 2.1.0
```

**`ldd` = "not a dynamic executable"** and **`file` = "statically linked, stripped"** — the static
single-binary invariant is verified directly, not merely audited.

### Dependency-tree audit (no new C/TLS/browser dep)

```
$ cargo tree | grep -iE 'native-tls|openssl-sys|aws-lc'      → (none)
$ cargo tree -i openssl-sys                                  → error: did not match any packages
$ cargo tree | grep -i openssl                               → openssl-probe v0.2.1  (only)
$ cargo tree -i openssl-probe
  openssl-probe v0.2.1 └ rustls-native-certs └ rustls-platform-verifier └ reqwest └ evocrawl
$ cargo tree -i ring                                         → ring v0.17.14 (via rustls)
```

- **No** `native-tls`, `openssl-sys`, or `aws-lc` anywhere in the graph.
- Only `openssl-probe v0.2.1` — a **pure-Rust** cert-directory prober (transitive via
  rustls-native-certs), **not** real OpenSSL and **pre-existing** (not added this phase).
- Sole C/asm dependency = `ring` (via `rustls`), which links **statically** through `cc` on musl —
  confirmed by the ldd-clean binary above. TLS stack = rustls + ring only; no second TLS, no browser.
- **No new dependencies added in Phase 13.** `git diff Cargo.toml` shows only pre-existing Phase
  10-12 changes (reqwest `form` feature → pure-Rust `serde_urlencoded`; the `test-bypass`
  negative-control feature). Phase 13 touched only `src/*.rs`, `tests/*.rs`, `README.md`, `.planning/`.

## Criterion BUILD-05 — deterministic network-free suite ✓

```
$ cargo test                          → 135 tests, 0 failed  (129 baseline + 6 SARIF)
$ cargo test --features jstier4_qjs   → 146 tests, 0 failed
```

- Zero regressions vs the 129-test baseline (+6 = 135).
- All integration tests use the in-process `FixtureServer` (XSS/IDOR vuln endpoints); no external
  network. `sarif_cli_smoke` runs the binary against a temp-file surface — no network.

## Criterion REVIEW-03 carry-forward — Phase-9 specs vs final scanner code ✓

```
$ smtc spec run --spec-file .smtc/analyzers/send-monopoly.yaml --format pretty
    spec `send-monopoly`: 0 finding(s)
$ smtc spec run --spec-file .smtc/analyzers/sec02-credential-origin.yaml --format pretty
    spec `sec02-credential-origin`: 0 finding(s)
$ cargo test --test sec_regression
    test result: ok. 4 passed; 0 failed
```

- Both whole-crate specs re-run against the final scanner code (now including `src/detect/sarif.rs`)
  → **0 findings** each.
- `sarif.rs` sends no requests and imports no `reqwest` → send-monopoly stays green (review03 safe).
- `sec_regression` (incl. `review03_send_monopoly_no_direct_reqwest_in_detect`) all pass.

## Criterion 5 — docs updated ✓

- `README.md`: v1.0→v2.0 framing; "Active detection" + SARIF bullets; `scan` in the CLI overview;
  a full `## Scanning` section (crawl→scan flow, `--scan`/`--allow-destructive`/`--injection-budget`/
  `--format`/`-o`, owner + `--idor-*` identity flags accurate to Phase 12, IDOR second-identity
  semantics, SARIF field description); Testing note. `docs/` full refresh deferred to milestone
  close (per brief; README suffices for this phase).

## Build

```
$ cargo build   → Finished `dev` profile (exit 0)
```

## Overall verdict: **passed** — every criterion met with direct evidence.

## Post-close hardening (architect/driver, at v2.0 close verification)

A real-CLI SARIF smoke against an unreachable candidate host revealed that a single per-candidate
request failure (connection refused / timeout) aborted the ENTIRE scan (`run_scan` propagated
`HarnessError::Request` via `?`, exit 1). Fixed centrally in `src/detect/mod.rs::run_scan`:
per-candidate detector errors are now logged (`tracing::warn!`) and skipped, so the scan completes
and partial findings are flushed (ENGINE-03 spirit). Regression test added:
`tests/detect_integration.rs::run_scan_tolerates_unreachable_candidate` — a surface with one
unreachable (`127.0.0.1:1`) candidate + one live `/echo` candidate; asserts `run_scan` returns Ok
and the reachable candidate still yields its finding. Full suite: **136 passed, 0 failed**
(was 135, +1). send-monopoly spec still 0 findings; review03 green. Re-verified the SARIF CLI smoke:
`evocrawl scan surface.json --format sarif` against a down host now emits valid SARIF 2.1.0 and
exits 0.
