# Phase 1 — Summary: Foundation & static-binary proof

**Verdict: PASSED.** All four Phase-1 success criteria hold with real command evidence
(see `VERIFICATION.md`). The existential build risk is retired: a single statically-linked
`x86_64-unknown-linux-musl` rustls binary fetches a URL, and the three risky C-dependency
crates (ring, mimalloc, QuickJS) link statically on musl — **and** QuickJS's interrupt +
stack limits functionally bound a hostile script.

## What shipped

Greenfield Cargo **lib + bin** crate `evocrawl` at the repo root (POC JS/Python files untouched):

- `Cargo.toml` — deps + STACK release profile (`opt-level="z"`, `lto="fat"`, `codegen-units=1`,
  `panic="abort"`, `strip="symbols"`) + feature layout (`default=["jstier2"]`; spike deps
  optional & OFF by default).
- `rust-toolchain.toml` — pins `stable` + rustfmt/clippy + the musl target. `Cargo.lock` committed.
- `src/lib.rs` — public surface for tests + later phases.
- `src/error.rs` — `thiserror` `EvoError` + a defaulted `Result<T, E = anyhow::Error>` alias.
- `src/cli.rs` — `clap` derive: global `--config/-c`, `--log-level`, subcommand `fetch <URL>`.
- `src/config.rs` — `figment` layered config: defaults → TOML file → `EVOCRAWL_*` env → CLI overrides.
- `src/fetch.rs` — the ONLY real functionality: a rustls (ring + webpki-roots) HTTPS GET that
  reports status + final URL after redirects.
- `src/qjs.rs` (feature `jstier4_qjs`) — the QuickJS-bounding spike (seed of Tier 4): bounded
  eval under `set_interrupt_handler` and `set_max_stack_size`.
- `src/main.rs` — installs the ring crypto provider, wires CLI→config→logging→fetch; optional
  mimalloc `#[global_allocator]` behind `perf-alloc`.
- `tests/smoke.rs` — 5 deterministic, network-free tests (CLI parse, config precedence, typed errors).
- `tests/qjs_bound.rs` (feature `jstier4_qjs`) — 2 functional bound tests, watchdog-guarded so a
  regression fails as a timeout, never a hang.

## Actual resolved crate versions (from `Cargo.lock`)

| crate | resolved | notes |
|---|---|---|
| reqwest | 0.13.4 | `default-features=false`, feature `rustls-no-provider` |
| rustls | 0.23.42 | `default-features=false`, features `ring,std,tls12,logging` |
| ring | 0.17.14 | crypto provider (C via cc, static) |
| webpki-roots | 1.0.8 | bundled CA store (self-contained) |
| tokio | 1.52.3 | `rt-multi-thread,macros,net,time,signal` |
| clap | 4.6.1 | derive |
| figment | 0.10.19 | `toml,env` (+ `test` dev-dep for `Jail`) |
| serde | 1.0.228 | derive |
| thiserror | 2.0.18 | |
| anyhow | 1.0.103 | |
| tracing / tracing-subscriber | 0.1.44 / 0.3.23 | `env-filter` |
| url | 2.5.8 | |
| mimalloc / libmimalloc-sys | 0.1.52 / 0.1.49 | optional, `perf-alloc` (C via cc, static) |
| rquickjs / rquickjs-sys | 0.12.1 / 0.12.1 | optional, `jstier4_qjs`, features `loader,futures,parallel` — **no `rust-alloc`/`allocator`** |

All matched STACK.md's stated versions; `cargo add` resolved current published versions with no pin conflicts.

## Static-binary proof (pasted evidence)

Default build:
```
$ file target/x86_64-unknown-linux-musl/release/evocrawl
target/x86_64-unknown-linux-musl/release/evocrawl: ELF 64-bit LSB executable, x86-64, version 1 (SYSV), statically linked, stripped
$ ldd target/x86_64-unknown-linux-musl/release/evocrawl
	not a dynamic executable
```
Spike build (`--features perf-alloc,jstier4_qjs`): identical — `statically linked, stripped` /
`not a dynamic executable` (3.0M vs 2.9M default).

## QuickJS-bound result

`cargo test --features jstier4_qjs --test qjs_bound` → **2 passed in 0.05s**:
- `interrupt_handler_kills_infinite_loop` — `while(true){}` under a 50ms interrupt budget returns
  an engine error (`BoundedOutcome::Bounded`), does not hang.
- `stack_limit_bounds_deep_recursion` — unbounded recursion under a 256 KiB JS stack cap returns
  an error, not a segfault/hang.

## Deviations from plan (all recorded, none faked)

1. **Build tool = cargo-zigbuild, not plain `cargo build`.** ring's C crypto is compiled by
   `cc`, which needs a musl C toolchain. This host has **no `musl-gcc`/`x86_64-linux-musl-gcc`**,
   so plain `cargo build --target …-musl` failed with `error occurred in cc-rs: failed to find
   tool "x86_64-linux-musl-gcc"`. Installed `cargo-zigbuild 0.23.0` (STACK-sanctioned) which uses
   the present `zig cc` as the C cross-toolchain. `cargo zigbuild --release --target …-musl`
   succeeds and the binary is fully static. (This is a *host toolchain* choice; the ring/webpki-roots
   TLS path is unchanged and the binary remains a single static musl artifact.)
2. **TLS path = lean ring/webpki-roots from the start** (not aws-lc-rs) — the STACK-preferred path,
   avoiding aws-lc-rs/cmake friction. reqwest still transitively compiles `rustls-platform-verifier`
   + pure-Rust `openssl-probe` (a CA *path finder*, **not** OpenSSL — no `openssl-sys`/`native-tls`
   linkage; the static binary confirms no `.so`). Runtime TLS uses only our preconfigured rustls
   (ring) client via `use_preconfigured_tls`.
3. **`jstier2` is a declared-but-empty placeholder** this phase (oxc wiring is Phase 6); this keeps
   the default build minimal while establishing the STACK feature-flag names. `jstier2_ts` (tree-sitter)
   and `persist` (redb) are deferred to Phase 6/8 — not part of the Phase-1 spike, so not declared yet.
4. **lib+bin split** (not bin-only) so integration tests can exercise the public API deterministically.

## Standing invariants — status this phase

- Single static musl binary (default): ✅ `ldd` → not a dynamic executable.
- rustls only, no OpenSSL/native-tls: ✅ no `openssl-sys`/`native-tls`/`aws-lc` in the tree.
- Deterministic, network-free tests: ✅ (the live `fetch` runs are manual SC2 evidence, not tests).
