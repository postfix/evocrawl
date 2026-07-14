# Phase 8 — Verification: Release engineering & hardening

Each ROADMAP Phase-8 success criterion → command(s) → result → PASS/FAIL. All commands run this
phase; evidence pasted verbatim. Host: rustc/cargo **1.96.0**, `cargo-zigbuild` (zig 0.16.0-dev),
target `x86_64-unknown-linux-musl`.

---

## SC1 — Documented, reproducible stripped static-musl release; `Cargo.lock` + `rust-toolchain.toml` pinned

**Documented command** (README + docs/BUILD.md):
`cargo zigbuild --release --target x86_64-unknown-linux-musl`

```
$ file target/x86_64-unknown-linux-musl/release/evocrawl
target/x86_64-unknown-linux-musl/release/evocrawl: ELF 64-bit LSB executable, x86-64, version 1 (SYSV), statically linked, stripped
$ ldd  target/x86_64-unknown-linux-musl/release/evocrawl
	not a dynamic executable
size: 5455840 bytes (~5.46 MB)
```

- `[profile.release]`: `opt-level="z"`, `lto="fat"`, `codegen-units=1`, `panic="abort"`,
  `strip="symbols"` — present in `Cargo.toml`.
- `rust-toolchain.toml` pins `channel = "1.96.0"` (was floating `stable`) + rustfmt/clippy + musl target.
- `Cargo.lock` committed; all deps pinned.
- Reproducible-build rationale (no `musl-gcc` on host → `cargo-zigbuild`) documented; the plain
  `cargo build --target …-musl` failure (`failed to find tool "x86_64-linux-musl-gcc"`) confirmed.

**PASS.**

---

## SC2 — Every declared feature flag builds cleanly in each valid combination; default stays fully static

Command form: `cargo zigbuild --release --target x86_64-unknown-linux-musl [--features …]`
(all keep default features on). `file`/`ldd`/size after each:

| Combination | Features | `file` | `ldd` | Size (bytes) | Result |
|---|---|---|---|---|---|
| default | *(jstier2)* | statically linked, stripped | not a dynamic executable | 5,455,840 | **PASS** |
| jstier2_ts | `jstier2_ts` | statically linked, stripped | not a dynamic executable | 5,929,184 | **PASS** |
| jstier4_qjs | `jstier4_qjs` | statically linked, stripped | not a dynamic executable | 6,260,808 | **PASS** |
| perf-alloc | `perf-alloc` | statically linked, stripped | not a dynamic executable | 5,567,448 | **PASS** |
| all-on | `jstier4_qjs,perf-alloc,jstier2_ts` | statically linked, stripped | not a dynamic executable | 6,845,336 | **PASS** |

`jstier2_ts` was a declared-in-plan-but-unbuilt flag (STACK §Feature-flag layout; Phase 6 deferred it
"to Phase 6/8"); this phase landed it as a real, building, tested tree-sitter CST fallback. `persist`
(redb) and `render` (Tier-5) remain absent — v2. Default fully static (SC1).

**PASS.**

---

## SC3 — Deterministic, network-free test suite passes end to end

```
$ cargo test                         → 94 passed; 0 failed   (lib 58, auth 11, crawl 11, ladder 5, smoke 5, surface 4)
$ cargo test --features jstier2_ts   → 95 passed; 0 failed   (+ treesitter_recovers_method_from_broken_js)
$ cargo test --features jstier4_qjs  → 105 passed; 0 failed  (+ qjs_bound 2, qjs_tier4 9)
$ cargo test --features jstier4_qjs,jstier2_ts,perf-alloc → 106 passed; 0 failed
```

All integration tests use an in-process HTTP fixture server — no external network. Deterministic
(re-runs identical). `cargo clippy` (default + all-on) clean except one pre-existing style lint
(`large size difference between variants` on the clap `Command` enum — trivial v2 debt, boxing a
derive subcommand variant is not worth the churn); `cargo fmt --check` clean.

**PASS.**

---

## SC4 — README + docs let a new user go clone → running authenticated crawl

Root `README.md` REPLACED (was the POC paper artifact) with the Rust product README: what it is;
reproducible static-musl build; a **concrete authenticated-crawl quickstart** (HTTP Basic via
`EVOCRAWL_AUTH_BASIC` → attack-surface JSON) plus Bearer/API-key/cookie/form variants; CLI/flags
table; feature flags; the tiered-ladder model; POC-is-reference note. `docs/ARCHITECTURE.md` (module
map, ladder Tiers 1–4, auth subsystem, data-flow diagram, feature flags) + `docs/BUILD.md` (toolchain,
reproducible build, feature matrix, tests) created.

**Quickstart executed end-to-end** against a local Basic-auth server (validating the README command
shape). Unauthenticated vs authenticated surface delta:

```
# unauthenticated (no creds): 401 on protected pages → reaches only "/"
$ evocrawl crawl http://127.0.0.1:8099/ --max-pages 10 -o noauth.json
  notable endpoints: http://127.0.0.1:8099/            (dashboard NOT reached)

# authenticated (README quickstart): reaches / AND /dashboard, captures both forms + endpoints
$ EVOCRAWL_AUTH_BASIC="admin:s3cret" evocrawl crawl http://127.0.0.1:8099/ --max-pages 10 -o auth.json
  pages: [ /  (auth_state basic),  /dashboard (auth_state basic) ]
  forms: [ GET /search {q},  POST /api/update {id:hidden, val:text} ]
  endpoints: /, /api/update, /dashboard, /search
```

**PASS.**

---

## Standing invariants

| Invariant | Command | Result | Status |
|---|---|---|---|
| Default musl build fully static | `ldd …/release/evocrawl` | not a dynamic executable | PASS |
| `jstier4_qjs` musl build static | matrix row above | not a dynamic executable (6.26 MB) | PASS |
| rustls only (no OpenSSL/native-tls/aws-lc/boring) | `grep -Ei 'name = "(openssl-sys\|native-tls\|aws-lc-rs\|aws-lc-sys\|boring\|boring-sys)"' Cargo.lock` | (no output) | PASS |
| Single reqwest 0.13 | `grep -c 'name = "reqwest"' Cargo.lock` → 1; version 0.13.4 | 1 / 0.13.4 | PASS |
| Deterministic, network-free tests | SC3 | in-process fixtures only | PASS |
| No rquickjs `rust-alloc`/`allocator` | `Cargo.toml` rquickjs features = `loader,futures,parallel` | confirmed | PASS |

## Hardening scan

- No `TODO`/`FIXME`/`dbg!`/`todo!`/`unimplemented!`/`panic!` in `src/`.
- No `unwrap`/`expect` on external/network input in hot paths: only a guarded frontier-invariant
  `pop().expect` (guarded by `!frontier.is_empty()`), static-CSS-selector `expect`s, and test-module
  unwraps.
- No credentials logged: only `info!("oauth2 token obtained")` (no value); `Secret` Debug-redacts.

**All 4 SCs PASS; all standing invariants hold.**
