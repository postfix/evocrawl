# Phase 8 — Context: Release engineering & hardening (v1.0 final)

**Role:** final build phase. Turn the working crawler (Phases 1–7) into a shippable, reproducible,
documented v1.0 static-musl release. **No new crawler/auth/ladder features.**

## Inherited state (from prior SUMMARYs, verified on disk)

- Cargo **lib+bin** crate `evocrawl`, edition 2024, at repo root. POC JS/Python at root untouched
  (reference only, mapped under `.planning/reference/evocrawl-poc/`).
- Modules (`src/`): scaffold (`cli`,`config`,`error`,`fetch`,`main`,`lib`), crawl engine
  (`crawl`,`frontier`,`scope`,`normalize`,`robots`,`ratelimit`,`destructive`), extraction/output
  (`extract`,`surface`,`report`), auth (`auth`,`session`,`login`,`oauth`), ladder
  (`ladder`,`jsanalyze` [Tier2/oxc, `cfg jstier2`], `handlers` [Tier3], `qjs` [Tier4, `cfg jstier4_qjs`]).
- Release profile already present & correct: `opt-level="z"`, `lto="fat"`, `codegen-units=1`,
  `panic="abort"`, `strip="symbols"`.
- `rust-toolchain.toml` pins channel `stable` + musl target + rustfmt/clippy. `Cargo.lock` committed.
- Standing invariants held every phase: default musl build fully static; `--features jstier4_qjs`
  static; rustls+ring+webpki-roots only (no openssl/native-tls/aws-lc/boring in lock); single
  reqwest 0.13.4. Tests deterministic + network-free (**94** default / **105** with `jstier4_qjs`).
- Host has **no musl-gcc**; the reproducible static-musl build uses **cargo-zigbuild** (zig cc as the
  C cross-toolchain) — established in Phase 1, unchanged since.

## Environment (verified this phase)

- `rustc`/`cargo` 1.96.0; `cargo-zigbuild` present (`cargo zigbuild`); `zig` 0.16.0-dev; musl target
  installed for both `stable` and a freshly-installed concrete `1.96.0` toolchain.
- Baseline `cargo test` (default) = 94 passed, 0 failed (matches Phase 7).

## Gap the roadmap requires closing this phase

- **`jstier2_ts` is a *declared-in-plan but not-yet-implemented* feature** (STACK §Feature-flag
  layout: tree-sitter error-tolerant CST fallback for Tier-2; Phase 6 explicitly deferred it "to
  Phase 6/8"). ROADMAP Phase-8 SC2 lists it among the flags that MUST build. So Phase 8 must *land*
  `jstier2_ts` as a real, building, tested feature — it is a deferred plan item, not a new feature.
- **`rust-toolchain.toml`** pins the floating `stable` channel; the reproducibility SC wants a
  concrete pin → pin to `1.96.0` (installed).
- **README.md** at root is the OLD POC paper artifact — must be REPLACED with the Rust product README.
- **`docs/`** does not exist — must create contributor docs (ARCHITECTURE + BUILD).

## Success criteria (ROADMAP Phase 8)

1. Documented, reproducible **stripped static-musl release** built (cargo-zigbuild); `Cargo.lock` +
   `rust-toolchain.toml` pinned. Evidence: `file`/`ldd` + size + the exact command.
2. Every declared flag (`jstier2` default, `jstier2_ts`, `jstier4_qjs`, `perf-alloc`) builds cleanly
   in each valid combination; default stays fully static. (`persist`/`render` remain absent — v2.)
3. Deterministic, network-free test suite (unit + integration) passes end-to-end.
4. README + `docs/` let a new user go clone → running authenticated crawl.

Plus standing invariants: static (default & `jstier4_qjs`), rustls-only, single reqwest 0.13.
