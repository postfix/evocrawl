# Phase 8 — Summary: Release engineering & hardening (v1.0 final)

**Verdict: PASSED.** All four Phase-8 ROADMAP success criteria hold with real command evidence (see
`VERIFICATION.md`). EvoCrawl is now a shippable v1.0: a documented, reproducible, size-optimized
**stripped static-musl release**; a clean **feature-flag matrix** where every declared flag builds
static in each valid combination; the full **deterministic, network-free test suite** green; and
**user + contributor docs** that take a new user from clone → running authenticated crawl. No new
crawler/auth/ladder features were added — this phase closed the release, hardened, and documented.

## What shipped

- **Toolchain pin** — `rust-toolchain.toml` `channel` `stable` → **`1.96.0`** (concrete = reproducible;
  1.96.0 installed with the musl target). `Cargo.lock` already committed + fully pinned.
- **`jstier2_ts` landed** (the one declared-in-plan-but-unbuilt flag; STACK §Feature-flag layout,
  deferred by Phase 6 "to Phase 6/8"). It is now a real, building, tested **error-tolerant tree-sitter
  CST fallback** for the Tier-2 degraded path:
  - `Cargo.toml`: optional `tree-sitter = "0.26"` + `tree-sitter-javascript = "0.25"` (static C via
    cc); `jstier2_ts = ["jstier2", "dep:tree-sitter", "dep:tree-sitter-javascript"]` (implies jstier2).
  - `src/jsanalyze.rs`: the degraded (oxc `panicked`/partial-parse) path routes through `degraded_scan`
    — default build → the existing regex URL sweep; `jstier2_ts` build → a tree-sitter CST walk
    (`treesitter_fallback`) that recovers method-precise request calls (`fetch`/`axios.<m>`/`xhr.open`,
    via the callee's last identifier, mirroring the oxc `UrlVisitor`) plus bare URL literals as GET,
    de-duped by argument byte-range so a POST-only URL is never recorded as a spurious GET link.
    Provenance `jstier2:treesitter`. The regex path is cfg-gated to non-ts builds (tree-sitter
    supersedes it) — zero dead code / warnings.
  - `+1` feature-gated unit test (`treesitter_recovers_method_from_broken_js`) proving the CST path
    recovers a POST endpoint from a bundle whose surrounding syntax is broken (where oxc panics).
- **Docs** (accurate to the code, grounded):
  - Root **`README.md` REPLACED** (was the POC paper artifact) with the Rust product README: what it
    is; reproducible static-musl build (zigbuild); a concrete authenticated-crawl quickstart (HTTP
    Basic via env var → attack-surface JSON) + Bearer/API-key/cookie/form variants; CLI/flags table;
    feature flags; the tiered-ladder model; POC-is-reference note; testing.
  - **`docs/ARCHITECTURE.md`** — full `src/` module map, the ladder + Tiers 1–4, the auth subsystem,
    a mermaid data/control-flow diagram, feature flags, invariants.
  - **`docs/BUILD.md`** — pinned toolchain, why cargo-zigbuild, the reproducible build, the measured
    feature matrix, tests, invariant checks.
- **Hardening pass** — fixed the two clippy findings I could touch cheaply (a collapsible if-let →
  let-chain in the new tree-sitter code; an unnecessary `to_string` in `main.rs`); `cargo fmt` applied.

## Release evidence (final, post-edit)

Default: `statically linked, stripped` / `not a dynamic executable`, **5,455,840 B (~5.46 MB)**.
Feature matrix (all static, stripped, `not a dynamic executable`):

| Build | Size (B) |
|---|---|
| default (`jstier2`) | 5,455,840 |
| `jstier2_ts` | 5,929,184 |
| `jstier4_qjs` | 6,260,808 |
| `perf-alloc` | 5,567,448 |
| all-on (`jstier4_qjs,perf-alloc,jstier2_ts`) | 6,845,336 |

Documented build command: `cargo zigbuild --release --target x86_64-unknown-linux-musl [--features …]`
(plain `cargo build --target …-musl` fails on this host — no `musl-gcc` — confirmed).

## Tests

Deterministic, network-free (in-process HTTP fixtures):
- `cargo test` → **94** passed / 0 failed.
- `cargo test --features jstier2_ts` → **95** / 0 (+ the new CST test).
- `cargo test --features jstier4_qjs` → **105** / 0.
- `cargo test --features jstier4_qjs,jstier2_ts,perf-alloc` → **106** / 0.

## Actual resolved crate versions (new this phase, from `Cargo.lock`)

| crate | resolved | notes |
|---|---|---|
| tree-sitter | 0.26.11 | `jstier2_ts` CST fallback; static C via cc, musl-clean. |
| tree-sitter-javascript | 0.25.0 | JS grammar for the above (pulls `tree-sitter-language`). |

No TLS/HTTP change: reqwest stays **0.13.4** (count 1); no openssl-sys/native-tls/aws-lc*/boring* in
the lock; rustls + ring + webpki-roots unchanged.

## Standing invariants — status this phase

- Default musl build fully static: **PASS** (`not a dynamic executable`, 5.46 MB).
- `jstier4_qjs` musl build static: **PASS** (6.26 MB).
- rustls only, single reqwest 0.13: **PASS** (lock grep clean; reqwest count 1 / 0.13.4).
- No rquickjs `rust-alloc`/`allocator`: **PASS** (features `loader,futures,parallel`).
- Deterministic, network-free tests: **PASS**.

## Debt / not done (correctly out of scope, recorded)

- One pre-existing clippy style lint remains: `large size difference between variants` on the clap
  `Command` enum (the `Crawl` variant carries many `Option` fields). Boxing a derive subcommand
  variant is awkward and low-value — **v2 tidy**, not a correctness issue.
- v2 (unchanged): `persist`/redb resumable frontier, `render`/Tier-5 (Servo/WebKit + taint),
  evolutionary state-exploration search, active vuln detection (XSS/IDOR). All intentionally absent —
  the foundation is complete.

**v1.0 is release-ready.**
