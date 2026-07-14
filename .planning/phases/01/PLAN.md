# Phase 1 — Plan: Foundation & static-binary proof

> The concrete, ordered build plan executed this phase. Steps map to the four success
> criteria (SC1–SC4) in CONTEXT.md. Crate versions follow `.planning/research/STACK.md`
> as guidance; `cargo add` resolves the actual published versions, which are recorded in
> SUMMARY.md.

## Step 0 — Prerequisites
- `rustup target add x86_64-unknown-linux-musl` (was missing).
- Confirm `cc`, `file`, `ldd` available. ring uses `cc`; no `musl-gcc` needed for native musl.

## Step 1 — Cargo scaffold (SC3, BUILD-02/03)
- `cargo init --bin --name evocrawl` at repo root (Cargo.toml + src/ + tests/ only; POC files untouched).
- `Cargo.toml`:
  - `[profile.release]`: `opt-level="z"`, `lto="fat"`, `codegen-units=1`, `panic="abort"`, `strip="symbols"` (STACK release profile).
  - Feature layout: `default=["jstier2"]`; `jstier2` = placeholder (oxc wiring deferred to Phase 6, keeps default build minimal); spike deps **optional + OFF by default**: `perf-alloc=["dep:mimalloc"]`, `jstier4_qjs=["dep:rquickjs"]`. (`jstier2_ts`/`persist` deferred to Phase 6/8 — not needed for the Phase-1 spike.)
- `rust-toolchain.toml` pinning `stable`, target musl.
- Add `/target` to `.gitignore`; commit `Cargo.lock`.

## Step 2 — Lean rustls (ring + webpki-roots) TLS path (SC2, BUILD-01)
- Prefer STACK's lean path to dodge aws-lc-rs/cmake friction on musl:
  - `reqwest` (default-features off) with the rustls-no-provider feature so it uses the process crypto provider.
  - `rustls` (default-features off) with the **ring** provider.
  - `webpki-roots` for a bundled CA store (self-contained; no system trust store).
  - Install `rustls::crypto::ring` as the process default provider at startup; build the reqwest client with webpki roots.
- Fallback recorded if needed: default aws-lc-rs path.

## Step 3 — Scaffold modules (SC3)
- `src/error.rs` — `thiserror`-derived `EvoError` + `anyhow` for application-level context.
- `src/cli.rs` — `clap` derive: global `--log-level`, optional `--config`, subcommand `fetch <URL>`.
- `src/config.rs` — `figment` layered: built-in defaults → optional TOML file → `EVOCRAWL_*` env → CLI overrides.
- `src/logging` (in main) — `tracing` + `tracing-subscriber` with `RUST_LOG` / `--log-level`.
- `src/fetch.rs` — the only real functionality: rustls HTTPS GET via reqwest, prints status + final URL.
- `src/main.rs` — wires it all; `#[tokio::main]`.

## Step 4 — Static musl proof (SC1)
- `cargo build --release --target x86_64-unknown-linux-musl` (default features).
- `file target/…/evocrawl` → expect "statically linked"; `ldd` → expect "not a dynamic executable".
- Confirm no OpenSSL/native-tls in tree (`cargo tree` grep).

## Step 5 — Functional fetch (SC2)
- Run the built binary: `evocrawl fetch https://…` against a stable HTTPS endpoint that also
  redirects, to prove rustls handshake + final-URL reporting. (Manual/dev run only — NOT a test;
  tests stay network-free.)

## Step 6 — Risk spike, link half (SC4a)
- Add `mimalloc` (optional, `perf-alloc`) and `rquickjs` 0.12.x (optional, `jstier4_qjs`,
  NO `rust-alloc`/`allocator` feature) as optional deps.
- `cargo build --release --target x86_64-unknown-linux-musl --features perf-alloc,jstier4_qjs`.
- Re-run `file`/`ldd` on the feature-on binary → still fully static (ring + mimalloc + QuickJS C all link statically via cc).

## Step 7 — Risk spike, functional half (SC4b)
- `tests/qjs_bound.rs` (behind `jstier4_qjs`): a real rquickjs harness proving
  (a) `set_interrupt_handler` returning true KILLS `while(true){}` (returns Err, does not hang),
  (b) `set_max_stack_size` bounds unbounded recursion (returns Err — stack overflow — not a crash/hang),
  each wrapped in a wall-clock watchdog so a regression fails as a timeout, never an infinite hang.

## Step 8 — Tests (SC3, BUILD-03)
- `tests/smoke.rs` (default features): CLI parse, layered config precedence, typed-error mapping — deterministic, no network.
- `cargo test` (default) and `cargo test --features jstier4_qjs`.

## Step 9 — Artifacts + commit
- Write SUMMARY.md (built + evidence + actual versions) and VERIFICATION.md (each SC → command → result → PASS/FAIL).
- Commit code + planning via `anvil-cc commit`.
