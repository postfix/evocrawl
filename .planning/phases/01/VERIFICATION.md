# Phase 1 — Verification

Each ROADMAP Phase-1 success criterion mapped to the exact command run and the observed
result. All evidence is from real command execution on 2026-07-14 (host: x86_64 Linux,
rustc/cargo 1.96.0, zig 0.16.0-dev, cargo-zigbuild 0.23.0). No pass is asserted without output.

Build tool note: ring's C crypto needs a musl C toolchain; this host has no `musl-gcc`, so
the musl builds use `cargo zigbuild` (zig cc as the C cross-compiler). The artifact is still a
single, fully static musl binary.

---

## SC1 — Static musl binary (`ldd` → "not a dynamic executable")  → **PASS**

```
$ cargo zigbuild --release --target x86_64-unknown-linux-musl
    Finished `release` profile [optimized] target(s) in 24.91s

$ file target/x86_64-unknown-linux-musl/release/evocrawl
target/x86_64-unknown-linux-musl/release/evocrawl: ELF 64-bit LSB executable, x86-64, version 1 (SYSV), statically linked, stripped

$ ldd target/x86_64-unknown-linux-musl/release/evocrawl
	not a dynamic executable
```
Both `file` ("statically linked") and `ldd` ("not a dynamic executable") confirm full static
linkage. rustls-only invariant: `cargo tree -e no-dev | grep -iE 'openssl|native-tls|aws-lc'`
returns only `openssl-probe` (pure-Rust CA-path finder, not OpenSSL) — no `openssl-sys`,
`native-tls`, or `aws-lc` C linkage. **PASS**

## SC2 — `fetch <url>` performs a rustls HTTPS GET and prints status + final URL  → **PASS**

```
$ target/x86_64-unknown-linux-musl/release/evocrawl fetch https://example.com/
2026-07-14T18:54:35Z  INFO evocrawl: fetching url=https://example.com/
status: 200 OK
final_url: https://example.com/

$ target/x86_64-unknown-linux-musl/release/evocrawl --log-level warn fetch https://google.com
status: 200 OK
final_url: https://www.google.com/
```
The second run demonstrates the **final URL after redirect** (`google.com` → `www.google.com/`)
and TLS over the ring/webpki-roots rustls path (a TLS failure would error, not print `200 OK`).
**PASS**

## SC3 — CLI (clap) + layered config (figment) + tracing + typed errors, wired + smoke-tested → **PASS**

```
$ cargo test
running 5 tests
test config_defaults_are_sane ... ok
test typed_error_display_and_source ... ok
test cli_parses_fetch_and_global_flags ... ok
test cli_requires_a_subcommand ... ok
test config_layering_precedence ... ok
test result: ok. 5 passed; 0 failed; ...
```
- clap: `cli_parses_fetch_and_global_flags`, `cli_requires_a_subcommand`.
- figment precedence (defaults → file → env → CLI): `config_layering_precedence` (figment `Jail`
  isolates env/cwd — deterministic, network-free).
- typed errors + defaulted `Result` alias: `typed_error_display_and_source`.
- tracing: exercised live in SC2 (INFO line printed; suppressed under `--log-level warn`, proving
  the CLI override + `RUST_LOG`/EnvFilter wiring).

**PASS**

## SC4 — Risk spike  → **PASS**

### SC4a — ring, mimalloc, rquickjs compile + link statically on musl (feature-gated)

```
$ cargo zigbuild --release --target x86_64-unknown-linux-musl --features perf-alloc,jstier4_qjs
    Finished `release` profile [optimized] target(s) in 23.80s

$ file target/x86_64-unknown-linux-musl/release/evocrawl
...: ELF 64-bit LSB executable, x86-64, ..., statically linked, stripped

$ ldd target/x86_64-unknown-linux-musl/release/evocrawl
	not a dynamic executable
```
With `perf-alloc` (mimalloc) + `jstier4_qjs` (rquickjs) on, all three C deps — ring's crypto,
mimalloc, and the QuickJS engine — compile via `cc` and link statically; the binary stays
"not a dynamic executable" (3.0M). **PASS**

### SC4b — functional rquickjs bound (interrupt kills infinite loop; stack limit bounds recursion)

```
$ cargo test --features jstier4_qjs --test qjs_bound
running 2 tests
test stack_limit_bounds_deep_recursion ... ok
test interrupt_handler_kills_infinite_loop ... ok
test result: ok. 2 passed; 0 failed; ... finished in 0.05s
```
- `interrupt_handler_kills_infinite_loop`: `while(true){}` with a 50 ms `set_interrupt_handler`
  budget returns an engine error and terminates — asserted as `Bounded`, watchdog-guarded (a hang
  would fail the test as a timeout, not spin forever).
- `stack_limit_bounds_deep_recursion`: unbounded recursion under a 256 KiB `set_max_stack_size`
  cap returns an error, not a segfault/hang.
- Config guarantee: rquickjs is built WITHOUT `rust-alloc`/`allocator` (would silently NO-OP
  `set_memory_limit`) — verified in `Cargo.toml` (features = `loader,futures,parallel` only).

Both terminate in 0.05s total — the QuickJS-bounding premise is validated in Phase 1, not deferred
to Phase 7. **PASS**

---

## Summary

| SC | Criterion | Result |
|---|---|---|
| 1 | static musl binary (`ldd`/`file`) | **PASS** |
| 2 | rustls `fetch` prints status + final URL | **PASS** |
| 3 | CLI + config + logging + typed errors wired + smoke-tested | **PASS** |
| 4a | ring/mimalloc/rquickjs link statically on musl | **PASS** |
| 4b | rquickjs interrupt + stack limits bound a hostile script | **PASS** |

Standing invariants (single static binary / rustls-only / deterministic tests): all hold.
