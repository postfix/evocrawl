# EvoCrawl — Building & Testing

The v2.0 deliverable is a **single statically-linked `x86_64-unknown-linux-musl` binary** — rustls,
no OpenSSL, no runtime `.so` — carrying both the v1 crawler and the v2 active scanner. This document
covers the pinned toolchain, the reproducible static-musl build, the feature matrix, and the test suite.

## Toolchain

Pinned by [`rust-toolchain.toml`](../rust-toolchain.toml):

```toml
[toolchain]
channel    = "1.96.0"
components = ["rustfmt", "clippy"]
targets    = ["x86_64-unknown-linux-musl"]
```

`Cargo.lock` is committed and every dependency version is pinned, so builds are reproducible. The
concrete `1.96.0` channel avoids the drift of a floating `stable`.

### Why `cargo-zigbuild`

A few dependencies compile C via `cc` and link it **statically** (no runtime `.so`): ring's crypto
(always), and — when their features are on — QuickJS (`rquickjs`), mimalloc, and tree-sitter. Building
for musl therefore needs a musl C toolchain. On a host **without `musl-gcc`**, a plain
`cargo build --target x86_64-unknown-linux-musl` fails at ring's build script:

```
error: failed to run custom build command for `ring v0.17.14`
  … failed to find tool "x86_64-linux-musl-gcc": No such file or directory
```

[`cargo-zigbuild`](https://github.com/rust-cross/cargo-zigbuild) supplies the C cross-toolchain via
`zig cc`, so no `musl-gcc` install is required. (On a host that *does* have a musl C toolchain, plain
`cargo build --target x86_64-unknown-linux-musl --release` also works — the TLS path is unchanged.)

```sh
rustup target add x86_64-unknown-linux-musl
cargo install --locked cargo-zigbuild     # needs `zig` on PATH
```

## Reproducible release build

```sh
cargo zigbuild --release --target x86_64-unknown-linux-musl
```

`[profile.release]` (in `Cargo.toml`) is size-optimized and stripped:

```toml
opt-level     = "z"     # optimize for size
lto           = "fat"   # cross-crate LTO
codegen-units = 1       # max optimization, deterministic
panic         = "abort" # no unwinder in the binary
strip         = "symbols"
```

Result:

```
$ file target/x86_64-unknown-linux-musl/release/evocrawl
… ELF 64-bit LSB executable, x86-64, …, statically linked, stripped
$ ldd  target/x86_64-unknown-linux-musl/release/evocrawl
	not a dynamic executable
```

For bit-for-bit reproducibility across machines also pass `--remap-path-prefix` and set
`SOURCE_DATE_EPOCH`.

## Feature matrix

Every declared flag builds cleanly as a static musl release, in each valid combination. Measured on
this host (release, `x86_64-unknown-linux-musl`, stripped):

| Build | Command (append to `cargo zigbuild --release --target x86_64-unknown-linux-musl`) | Size | Static |
|---|---|---|---|
| default (`jstier2`) | *(none)* | ~5.46 MB | ✅ |
| `jstier2_ts` | `--features jstier2_ts` | ~5.94 MB | ✅ |
| `jstier4_qjs` | `--features jstier4_qjs` | ~6.27 MB | ✅ |
| `perf-alloc` | `--features perf-alloc` | ~5.57 MB | ✅ |
| all-on | `--features jstier4_qjs,perf-alloc,jstier2_ts` | ~6.85 MB | ✅ |

Every combination reports `statically linked, stripped` / `not a dynamic executable`. The size deltas
are the statically-linked C from each feature (QuickJS ≈ +0.8 MB, tree-sitter ≈ +0.5 MB, mimalloc
≈ +0.1 MB). The **default build already carries the v2 active scanner** (`src/detect/`) — it is
pure Rust (no feature flag, no new C/TLS dep) so the default static-musl binary is unaffected.

`test-bypass` is a **non-shipping negative-control** flag (see below), not part of the release
matrix; it adds only `harness.rs::_bypass_direct_send`, no dependency and negligible size.

`persist` (redb) and `render` (Tier-5) are **v2+** and not part of the matrix; the latter would break
the single-binary invariant.

## Tests

The suite is **deterministic and network-free** — integration tests stand up an in-process HTTP/1.1
fixture server; there are no external network calls. Tests run against the host target (fast); they do
not require the musl toolchain.

```sh
cargo test                          # default feature set          (135 tests)
cargo test --features jstier4_qjs   # + Tier-4 QuickJS bound tests (146 tests)
cargo test --features jstier2_ts    # + tree-sitter CST fallback
```

The default suite (135) includes the v2 scanner integration tests: `detect_integration`,
`xss_integration`, `idor_integration`, `idor_cli`, and `sarif_export` (the last two drive the real
binary via `env!("CARGO_BIN_EXE_evocrawl")`).

Lint / format:

```sh
cargo clippy --all-targets --features jstier4_qjs,jstier2_ts,perf-alloc
cargo fmt --check
```

### External validation targets (out-of-band, not in `cargo test`)

The `cargo test` suite is intentionally offline. Two external targets validate real end-to-end
behavior and are run manually / in CI, never in the deterministic gate:

- **Crawler coverage** — [google/security-crawl-maze](https://github.com/google/security-crawl-maze):
  the canonical crawl-completeness maze. Validates that the frontier / extraction / analysis ladder
  discovers every planted URL/endpoint.
- **Scanner functional tests** — locally-running vulnerable apps in **podman** (e.g. **OWASP Juice
  Shop**), already provisioned as containers. Drive the v2 detectors against real vulnerable
  endpoints: `evocrawl crawl <app> -o surface.json` then `evocrawl scan surface.json --scan xss,idor`.

> Python helper scripts around these targets use **`uv` / `uvx`** with a virtualenv (`uv run` /
> `uvx`), never a bare system `pip`/`python`.

## Invariant checks (run at release)

```sh
# single reqwest, no forbidden TLS stacks
grep -c 'name = "reqwest"' Cargo.lock                                   # → 1
grep -Ei 'name = "(openssl-sys|native-tls|aws-lc-rs|boring)"' Cargo.lock # → (no output)

# static default + jstier4_qjs binaries
ldd target/x86_64-unknown-linux-musl/release/evocrawl                    # → not a dynamic executable

# send-monopoly (v2): no direct reqwest outside detect/harness.rs
cargo test --test sec_regression                                        # review03 green
smtc spec run --spec-file .smtc/analyzers/send-monopoly.yaml            # → 0 finding(s)
```

### Send-monopoly negative control (`test-bypass`)

`test-bypass` compiles `harness.rs::_bypass_direct_send`, a deliberate direct-`reqwest` path, only
under `--features test-bypass`. It exists to prove the `send-monopoly` spec can *catch* a bypass; it
is never enabled in production or the normal test suite.

```sh
cargo check --features test-bypass    # compiles the negative control (do not ship)
```

Moving such a direct-send call into any `src/detect/` file other than `harness.rs` immediately fails
the `review03_send_monopoly_no_direct_reqwest_in_detect` static-scan test.

## The `scan` subcommand (v2.0)

The active scanner runs as a second pass over a report `crawl` wrote:

```sh
evocrawl crawl https://target.test -o surface.json          # v1: produce the surface
evocrawl scan surface.json --format sarif -o findings.sarif # v2: inject + confirm
```

Key flags (see `evocrawl scan --help`): `--scan xss,idor` (select detectors; default all),
`--allow-destructive` (permit POST/PUT/PATCH/DELETE injection; default-deny), `--injection-budget N`
(max injections, default 500, 0 = unlimited), `--format json|ndjson|sarif` (default `json`),
`-o/--output`. Owner-identity auth: `--auth-basic`/`--auth-digest`/`--auth-bearer`/`--api-key`/
`--cookies`/`--cookies-json`/`--headers-file`. IDOR needs a **second** identity via the parallel
`--idor-*` flags (`--idor-auth-bearer`, `--idor-auth-basic`, `--idor-api-key`, `--idor-cookies`,
`--idor-cookies-json`, `--idor-headers-file`); without one, IDOR is a logged no-op. Diagnostics go to
**stderr** and machine output to **stdout**, so `scan --format sarif | jq` stays clean.
