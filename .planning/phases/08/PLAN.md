# Phase 8 — Plan: Release engineering & hardening

Ordered, verifiable steps. No new crawler/auth/ladder capability; only close the declared-but-unbuilt
`jstier2_ts` flag, pin the toolchain, produce/measure the release matrix, run the suite, write docs.

## Step 1 — Toolchain pin (reproducibility, SC1)
- `rust-toolchain.toml`: `channel = "stable"` → `channel = "1.96.0"` (installed; concrete = reproducible).
- Keep components (rustfmt, clippy) + musl target.

## Step 2 — Land `jstier2_ts` (declared-in-plan Tier-2 fallback; SC2)
- `Cargo.toml`: add optional `tree-sitter = "0.26"`, `tree-sitter-javascript = "0.25"` (static C via cc);
  feature `jstier2_ts = ["jstier2", "dep:tree-sitter", "dep:tree-sitter-javascript"]` (implies jstier2).
- `src/jsanalyze.rs`: route the degraded (`panicked`/partial-parse) path through a `degraded_scan`
  helper. Non-ts build → existing `regex_fallback`. `jstier2_ts` build → additionally an
  **error-tolerant tree-sitter CST scan** (`treesitter_fallback`): walk the CST, method-precise
  request-call URLs (`fetch`/`axios.<m>`/`xhr.open`) via callee last-identifier (mirrors the oxc
  `UrlVisitor`), plus bare URL-shaped string/template literals as GET, de-duped by arg byte-range so a
  POST-only URL is not double-recorded as GET. Provenance `jstier2:treesitter`.
- Add a `#[cfg(feature = "jstier2_ts")]` unit test proving the CST path recovers a method-precise
  endpoint from a bundle whose surrounding syntax is broken (where oxc panics).

## Step 3 — Feature matrix build (SC1 + SC2), release + musl, via cargo-zigbuild
Command form: `cargo zigbuild --release --target x86_64-unknown-linux-musl [--features …]`.
For each: record PASS, byte size, `file`, `ldd`.
- default (jstier2)
- `--features jstier2_ts`
- `--features jstier4_qjs`
- `--features perf-alloc`
- `--features jstier4_qjs,perf-alloc,jstier2_ts` (all-on)
Assert every combo → `statically linked, stripped` / `not a dynamic executable`.
Also confirm plain `cargo build --target …-musl` fails for the documented reason (no musl-gcc) → zigbuild
is THE documented path.

## Step 4 — Test suite (SC3), host target (deterministic, network-free)
- `cargo test` (default) — expect 94.
- `cargo test --features jstier4_qjs` — expect 105 + Phase-1 bound tests.
- `cargo test --features jstier2_ts` — 94 + new CST test(s).
- `cargo test --features jstier4_qjs,jstier2_ts,perf-alloc` (all-on) sanity.
Record totals; all green.

## Step 5 — Invariants (grep + inspect)
- `Cargo.lock`: no openssl-sys/native-tls/aws-lc*/boring*; reqwest count 1 = 0.13.4.
- default & `jstier4_qjs` musl binaries static (from Step 3).

## Step 6 — Docs (SC4)
- REPLACE root `README.md` with the Rust product README: what it is; reproducible static-musl build
  (zigbuild); **concrete authenticated-crawl quickstart** (HTTP Basic via env var → attack-surface
  JSON); CLI/flags overview; feature flags; tiered-ladder model; note POC is reference-only.
- Create `docs/ARCHITECTURE.md` (module map, ladder Tiers 1–4, auth subsystem, data flow, feature
  flags) and `docs/BUILD.md` (toolchain, reproducible static-musl build, feature matrix, test).

## Step 7 — Hardening scan
- grep `src/` for `unwrap()/expect()/panic!/todo!/unimplemented!/dbg!/TODO/FIXME` and any credential
  logging; fix cheap external-input cases; record residual as v2 debt in SUMMARY.

## Step 8 — Artifacts + commit
- Write SUMMARY.md + VERIFICATION.md (SC→command→result→PASS/FAIL, pasted evidence).
- `anvil-cc commit`.
