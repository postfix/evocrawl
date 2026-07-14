# EvoCrawl — Building & Testing

The v1.0 deliverable is a **single statically-linked `x86_64-unknown-linux-musl` binary** — rustls,
no OpenSSL, no runtime `.so`. This document covers the pinned toolchain, the reproducible static-musl
build, the feature matrix, and the test suite.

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
≈ +0.1 MB).

`persist` (redb) and `render` (Tier-5) are **v2** and not part of the matrix; the latter would break
the single-binary invariant.

## Tests

The suite is **deterministic and network-free** — integration tests stand up an in-process HTTP/1.1
fixture server; there are no external network calls. Tests run against the host target (fast); they do
not require the musl toolchain.

```sh
cargo test                          # default feature set          (94 tests)
cargo test --features jstier4_qjs   # + Tier-4 QuickJS bound tests (105 tests)
cargo test --features jstier2_ts    # + tree-sitter CST fallback   (95 tests)
```

Lint / format:

```sh
cargo clippy --all-targets --features jstier4_qjs,jstier2_ts,perf-alloc
cargo fmt --check
```

## Invariant checks (run at release)

```sh
# single reqwest, no forbidden TLS stacks
grep -c 'name = "reqwest"' Cargo.lock                                   # → 1
grep -Ei 'name = "(openssl-sys|native-tls|aws-lc-rs|boring)"' Cargo.lock # → (no output)

# static default + jstier4_qjs binaries
ldd target/x86_64-unknown-linux-musl/release/evocrawl                    # → not a dynamic executable
```
