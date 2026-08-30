# EvoCrawl — Building & Testing

The default deliverable is a **single statically-linked `x86_64-unknown-linux-musl` binary** — rustls,
no OpenSSL, no runtime `.so` — carrying the v1 crawler, the v2 active scanner, and the v3
evolutionary crawl engine. The v3 Tier-5 **browser sidecar** is a physically-separate opt-in artifact
that never touches this static-musl invariant. This document covers the pinned toolchain, the
reproducible static-musl build (+ the separate sidecar), the feature matrix, and the test suite.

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

The shipped default artifact is the **core `evocrawl` musl binary**. Scope the build to `-p evocrawl`
so the workspace's opt-in Tier-5 sidecar (which pulls a browser) is never dragged into the musl graph:

```sh
cargo zigbuild -p evocrawl --release --target x86_64-unknown-linux-musl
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

**Reproducibility.** The pinned `1.96.0` toolchain + committed `Cargo.lock` + the deterministic
release profile (`codegen-units = 1`, fat LTO) make the artifact stable across rebuilds on the same
toolchain. For bit-for-bit reproducibility across machines also pass `--remap-path-prefix` and set
`SOURCE_DATE_EPOCH` (the residual non-determinism source is absolute build paths embedded by rustc).

### Tier-5 browser sidecar (separate artifact)

The opt-in sidecar is a **separate workspace member** built on the host **GNU** target (it carries a
real browser via `chromiumoxide`, so it is deliberately NOT part of the static-musl core):

```sh
cargo build -p evocrawl-sidecar --release      # → target/release/evocrawl-sidecar (gnu, dynamic)
```

The two graphs are physically disjoint: `cargo tree -p evocrawl` lists no browser/OpenSSL/`*-sys`
crate, and `scripts/isolation-gate.sh` enforces it (`cargo tree` forbidden-crate scan + `ldd`), with
a `--negative-control` mode proving the gate fires when a browser dep is grafted onto the core.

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
| `persist` (v4) | `--features persist` | ~+0.3 MB | ✅ (redb is pure-Rust) |
| `inject` (v7) | `--features inject` | ~+0.1 MB | ✅ (dep-free; zero new crates) |
| `proto-grpcweb-reflect` (v17) | `--features proto-grpcweb-reflect` | ~+0.45 MB | ✅ (prost/prost-reflect are pure-Rust; reflect graph only) |

Every combination reports `statically linked, stripped` / `not a dynamic executable`. The size deltas
are the statically-linked C from each feature (QuickJS ≈ +0.8 MB, tree-sitter ≈ +0.5 MB, mimalloc
≈ +0.1 MB). The **default build already carries the v2 active scanner** (`src/detect/`) — it is
pure Rust (no feature flag, no new C/TLS dep) so the default static-musl binary is unaffected.

`test-bypass` is a **non-shipping negative-control** flag (see below), not part of the release
matrix; it adds only `harness.rs::_bypass_direct_send`, no dependency and negligible size.

`persist` (redb resumable frontier) is a **shipped v4** feature, but **off by default**: it is pulled
ONLY via `dep:redb` under `--features persist`, so the default single-static-musl graph gains **no**
new dependency class (redb is pure-Rust — no C/OpenSSL/`*-sys`). See the banned-dep-**class** gate
below. The **Tier-5 browser sidecar** is NOT a feature flag of the core — it is a **separate
workspace member** (`evocrawl-sidecar`, built on gnu), so it can carry a real browser without
touching the single-static-musl invariant of the default `evocrawl` binary.

`proto-grpcweb-reflect` (v17) is **off by default** and the **only feature that adds new crates** —
the pure-Rust `prost`/`prost-reflect` family — which land in **that graph only** (never the default,
never `proto-grpcweb`, never `discover`; a dedicated reflect banned-dep clause permits bare `prost`
while `prost-build`/`protoc`/`tonic` stay banned, and `PROTOBUF_BANNED` keeps `prost` out of the plain
`discover` graph). It recovers gRPC-Web method-I/O schema (field **names + types only**, never
values) via read-safe server reflection for **grpc-go-class** targets; reflection-off, non-grpc-go,
and Envoy/grpcwebproxy/traefik-fronted endpoints stay **`Degraded`** by construction (FORK 1 =
Option A — no native-HTTP/2 client). It lifts only the **runtime** per-endpoint `schema_coverage`
axis; the **static** capability ceiling stays `Degraded`. The default single-static-musl graph is
byte-unchanged (nm cfg-coverage gate + pinned default `-e no-dev` sha).

## Tests

The default suite is **deterministic and network-free** — integration tests stand up an in-process
HTTP/1.1 fixture server; there are no external network calls. Tests run against the host target
(fast); they do not require the musl toolchain.

```sh
cargo test -p evocrawl                        # default feature set              (341 tests)
cargo test -p evocrawl --features persist     # + redb resumable-frontier tests  (352 tests)
cargo test -p evocrawl --features jstier4_qjs # + Tier-4 QuickJS bound tests
cargo test -p evocrawl --features jstier2_ts  # + tree-sitter CST fallback
```

The default suite includes the v2 scanner integration tests (`detect_integration`, `xss_integration`,
`idor_integration`, `idor_cli`, `sarif_export`) and the v3 evolutionary + isolation tests:
`evo_value_gate` (the value gate, the coordinator-determinism regression, the **full EvoCrawl-nodt
ablation** as a release metric, and the deterministic **`xss: execution`** end-to-end proof via the
stub sidecar), `evo_egress` (the **high-throughput gate** test — scope/method/destructive/budget/rate
hold under concurrent evo egress), `sidecar_ipc` (the JSON-over-stdio protocol against a stub sidecar),
and `sec_regression` (the hardened send-monopoly source-scan over all of `src/evo/**` + the BUILD-06
browser-isolation source guards). **v4** adds the honest-output tests in `sarif_export` (cross-object
BOLA → `idor`/CWE-639 with the reader/owner-evidence/leaked-id triple; the distinct `xss: taint`
rule/result, CWE-79) and the **banned-dep-class gate** in `banned_dep_gate` (asserts the default
graph carries no banned class + a negative control proving the gate FIRES on redb via
`--features persist`). The `--features persist` suite adds the redb checkpoint/resume + fail-open
tests (`tests/persist.rs`). The **real-Chrome** sidecar acceptance (`sidecar_exec_xss`) is
`#[ignore]` + `--features sidecar` and runs **out-of-band**, never in the deterministic gate.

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

## Invariant checks (run automatically on every change)

These no longer depend on someone remembering them. `.github/workflows/ci.yml` runs three groups in
parallel on every push and pull request against `AE`, each one a script you can run yourself:

```sh
scripts/ci-correctness.sh      # both clippy configurations + the deterministic suite
scripts/ci-invariants.sh       # isolation gate, banned-dep class gate + its negative control,
                               # send monopoly, banned-dep gate test, v18 cfg coverage
scripts/ci-release-shape.sh    # musl release build, ldd static-linkage assertion, sidecar build
```

Every guarantee reports exactly one of three outcomes — `PASS`, `FAIL`, or `SKIPPED` with a reason —
and a group exits non-zero only if something genuinely failed. A `SKIPPED` guarantee is always
printed, so a promise nobody is checking stays visible instead of quietly absent.

**Two guarantees are currently SKIPPED, by design and out loud:**

- `rustfmt` — `cargo fmt --check` fails with roughly 1394 diffs across ~170 files. Reformatting
  rewrites 3 of the 6 files `tests/v18_cfg_coverage.rs` diffs against `HEAD`, so it is blocked behind
  that guard's repair. See `docs/plans/README.md` (F-1).
- `clippy::manual_contains` — one known instance at `src/detect/sarif.rs:171`. That file is on the
  guard's always-compiled list, so *any* edit to it fails the guard, including adding an `#[allow]`.
  The lint is allowed at the invocation and the exception is printed on every run.

The real-Chrome sidecar acceptance tests stay out of CI by design; run them with
`scripts/real-chrome-tests.sh`.

## Invariant checks (the underlying commands)

```sh
# single reqwest, no forbidden TLS stacks (the sidecar reuses the same reqwest — deduped, count stays 1)
grep -c 'name = "reqwest"' Cargo.lock                                   # → 1
grep -Ei 'name = "(openssl-sys|native-tls|aws-lc-rs|boring)"' Cargo.lock # → (no output)

# static default + jstier4_qjs binaries
ldd target/x86_64-unknown-linux-musl/release/evocrawl                    # → not a dynamic executable

# browser isolation (v3): the DEFAULT graph is browser/OpenSSL/*-sys-free + static (the load-bearing
# invariant — the workspace Cargo.lock DOES include the sidecar's chromiumoxide, which is expected)
cargo tree -p evocrawl --target x86_64-unknown-linux-musl -e no-dev \
  | grep -iE 'chromiumoxide|native-tls|openssl-sys|[a-z0-9_]+-sys'       # → (only pure-Rust openssl-probe)
scripts/isolation-gate.sh                                               # → PASS (exit 0)

# banned-dep-CLASS gate (v4, BUILD-07): the DEFAULT graph carries NO banned CLASS — redb + browser +
# OpenSSL/native-tls + any *-sys — with mime/mime_guess/base64 on an explicit allowlist (not a count).
scripts/banned-dep-gate.sh                                              # → PASS (exit 0)
scripts/banned-dep-gate.sh --negative-control                          # → PASS: gate FIRES on redb (via --features persist)
cargo test -p evocrawl --test banned_dep_gate                          # exercises the gate + negative control from `cargo test`
# NOTE: the cargo tree above resolves from Cargo.lock (the musl --target only selects the triple —
# it does NOT need the musl toolchain). The musl static-LINK + `ldd` + reproducible-artifact leg is
# CI-ONLY (run where the x86_64-linux-musl toolchain is present); do NOT `ldd` a stale target/ binary.

# send-monopoly (v2 + v3): no direct reqwest outside detect/harness.rs, nor anywhere under src/evo/**
cargo test -p evocrawl --test sec_regression                            # review03 + evo_send_monopoly green
cargo test -p evocrawl --features test-bypass --test sec_regression evo_send_monopoly # → FAILS (control fires)
smtc spec run --spec-file "$(pwd)/.smtc/analyzers/send-monopoly.yaml"   # structural spec (see note)
```

> **SMTC note (this build):** the `send-monopoly` spec runs but its sink resolver may report
> `find_sinks matched=0` while the SMTC LSP/indexer is degraded — i.e. it does not resolve the Rust
> `send`/`execute` call-sites. When that happens the **fireable source-scan tests**
> (`review03_send_monopoly_no_direct_reqwest_in_detect`, `evo_send_monopoly_no_direct_reqwest_in_evo`)
> are the load-bearing enforcement; both PASS on a clean tree and FAIL under `--features test-bypass`.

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

## Evolutionary crawl + Tier-5 sidecar (v3.0)

`crawl --evo` runs the seeded evolutionary search module (fill→submit→reveal) during the crawl; its
egress is a distinct sub-budget through the same shared gate chain as detect (send-monopoly holds):

```sh
# Default no-browser evo path (deterministic via --evo-seed; fidelity floor is xss: structural).
evocrawl crawl https://target.test --evo --evo-submit-forms --evo-seed 42 \
  --evo-generations 8 --evo-seq-len 6 --evo-max-requests 200 -o surface.json

# Opt-in Tier-5 sidecar (real Chrome, out-of-process): faithful DOM genes, MutationObserver deps,
# and EXECUTION-confirmed XSS → surface labels `xss: execution`. Build the sidecar first.
cargo build -p evocrawl-sidecar --release
evocrawl crawl https://target.test --evo --evo-submit-forms --sidecar \
  --sidecar-bin target/release/evocrawl-sidecar -o surface.json
```

Evo flags (see `evocrawl crawl --help`): `--evo` (enable; off ⇒ byte-identical to a plain crawl),
`--evo-seed <n>` (RNG seed — the sole source of reproducibility), `--evo-generations <n>`,
`--evo-seq-len <n>`, `--evo-submit-forms` (permit POST/form submission — **default-deny**),
`--evo-max-requests <n>` (evo egress sub-ceiling, distinct from the crawl page budget so evo cannot
starve detect; `0` = unlimited). Sidecar flags: `--sidecar` (route genes through the browser worker;
requires `--evo`, falls back to the no-browser executor on spawn failure) and `--sidecar-bin <path>`
(else `EVOCRAWL_SIDECAR_BIN`, else `evocrawl-sidecar` on `PATH`). All evo/finding output
**self-labels its fidelity** (honest black-box labelling): `submission: inferred`, `state`/`surface:
observed`, `xss: structural` on the default path, promoted to `xss: execution` only when the sidecar
confirms real JS execution.

## v4 surface (deeper findings, honest labels, resumable runs)

**Cross-object IDOR/BOLA (`scan`).** Beyond same-object cross-identity replay, the IDOR detector
enumerates a bounded, deterministic sibling window around each observed id — `--idor-enum-window <k>`
(`W(base)=base±k ∪ {1,2}`, default 5), `--idor-enum-max <n>` (per-locus read cap, default 10) — and
reports when the reader reads another owner's **different private** object. It emits an **`idor`
finding (CWE-639)** whose evidence names the **reader / owner-evidence / leaked-id** triple. A third
identity `userC` (`--idor-userc-*`) is the noise-subtraction control that unlocks **High/Firm**
cross-object findings; without it, cross-object caps at **Medium/Tentative**. All reads are GET-only
through the harness's reserved budget partition (send-monopoly holds).

**Multipart file uploads (`crawl --evo`).** File-input forms drive pure-Rust multipart uploads
(filename-derived MIME via `mime_guess`) as an attack action — behind `--evo-submit-forms`
(default-deny). No browser/C dependency: reqwest's `multipart` feature pulls only the allowlisted
pure-Rust `mime`/`mime_guess`/`base64` (banned-dep-class gate above).

**`xss: taint` (Tier-5 sidecar).** DOM-taint flows (a core-minted marker reaching a hooked sink in
**our** browser) surface as a **distinct** finding label — `kind: "xss: taint"` in JSON/NDJSON, an
`xss: taint` rule/result (CWE-79, `warning`) in SARIF. Tiered **Firm** (flow+execution) / **Tentative**
(flow-alone). Fidelity ceiling: **marker/substring** taint, not byte-precise engine taint — always
labelled black-box, **never** presented as server-truth execution (OUT-06/OUT-07 honesty guard).

**Resumable frontier (`--persist`/`--resume`).** Built with `--features persist` (redb, off by
default). `--persist <file>` checkpoints frontier + dedup + evo snapshot to redb as the crawl
proceeds; `--resume <file>` continues from the last checkpoint (already-crawled surface is not
re-fetched) and **fails open** — a corrupt or config-mismatched db yields a fresh crawl + a warning,
never a panic. redb is pure-Rust, so the default graph gains no dependency class.

## v5 surface (state-aware relational authorization)

v5 widens the authorization model (§13.3 relation rows) on top of the shipped v4 product. It adds
**no new crate** — the state model + widened matrix are pure-Rust code on the existing crates — so the
default single-static-musl graph is byte-identical (`cargo tree -p evocrawl -e no-dev` gains no crate;
`--features persist` still adds only `redb`). The banned-dep-class gate + its firing negative control
enforce this on any host.

**Target-revision pinning (`crawl`).** `--deployment-id <id>` (or `EVOCRAWL_DEPLOYMENT_ID`) pins the
target to a `TargetRevision`, stamped on the surface/report. When present it is the **dominant** digest
input (deterministic regardless of auto signals). On `--resume`, a drifted revision re-investigates
from the seed via the shipped fail-open path (the `persist` `SCHEMA_VERSION` is bumped **1 → 2** for
the control-state index; a v1 checkpoint fails open, never mis-resumes).

**Relation attributes + widened matrix (`scan`).** Identities carry optional relation attrs and the
IDOR/BOLA detector widens to three §13.3 rows — **cross-tenant isolation**, **read-only lower-privilege
BFLA**, and **operator-gated lifecycle/revoked** — under a generalized honesty contract (no High/Firm
without a matched control + enforcement witness; absent a satisfied boundary the verdict is
`suspicious_access_differential`, never a fabricated policy violation). New `scan` flags (see
`evocrawl scan --help`):

| Area | Flags |
|---|---|
| Owner relation frame | `--role`, `--tenant`, `--lifecycle` (`active`\|`revoked`) |
| 2nd/3rd identity attrs | `--idor-role/-tenant/-lifecycle`, `--idor-userc-role/-tenant/-lifecycle` |
| Cross-tenant (AUTHZ-01) | `--idor-trialb-*` (trial tenant-B), `--idor-ctrlb2-*` (tenant-noise control) |
| Read-only BFLA (AUTHZ-02) | `--idor-triallow-*` (lower-role trial), `--idor-ctrllow2-*` (role-general control) |
| Lifecycle/revoked (AUTHZ-03) | `--revoked-*` (lifecycle forced `Revoked`; off by default) |

Each `*` family carries `-auth-bearer`/`-auth-basic`/`-api-key`/`-cookies`/`-cookies-json`/
`-headers-file` plus `-role`/`-tenant`/`-lifecycle`. The reserved `EnumBudget` partition defaults to
2× the injection budget when relations are configured; with no relation flags the scan is
byte-identical to v4.

**Honest coverage table (OUT-08).** Every `scan` that runs the IDOR detector emits the complete §13.3
**8-row coverage table** in JSON (nested `coverage` array), NDJSON (`kind:"coverage"` per row), and
SARIF (`runs[0].properties["evocrawl/coverage"]`): `Privileged`+`Delegated` = `v5_not_assessed`; a
non-exercised applicable relation = `capability_unavailable` (reported, never omitted). Coverage is
serde-default/skip-if-empty, so xss-only / no-relation output stays byte-identical.

> **CI-only legs (v5, unchanged from v4).** The musl static-**link** + `ldd`-clean + reproducible-
> artifact checks run in **CI** where the `x86_64-linux-musl` toolchain is present; on a host without
> it, the `cargo tree` graph selection + banned-dep-class gate + negative control are the runnable
> release-verification legs. Do NOT `ldd` a stale `target/` binary and claim a static-link pass.


## v6 surface (protocol reconstruction)

All v6 code is behind opt-in, OFF-by-default features; the default build is byte-unchanged.

| Feature | Pulls | Enables |
|---------|-------|---------|
| `proto` | internal umbrella (nothing directly) | the `protocol` module tree + gated JSON/WS harness doors + surface fields |
| `proto-graphql` | no new crate | GraphQL introspection + §9.5 fallback ladder |
| `proto-openapi` | `oas3` (pure-Rust, `yaml-spec`) | OpenAPI 3.x spec import + REST recovery |
| `proto-ws` | `reqwest-websocket` (upgrades the existing reqwest client; ring TLS, no 2nd provider) | WebSocket discovery + the gated one-shot `ws_send` door |

`tokio-tungstenite` is a **dev-dependency** only (the in-process fixture WS echo server) — never in
the release graph. Each `proto-*` graph is banned-dep-class-clean; `scripts/banned-dep-gate.sh`
checks default + all three, and its `--negative-control` grafts redb/aws-lc-sys/`*-sys` and MUST fire.

Run the v6 tests:

```sh
cargo test --features proto-graphql,proto-openapi,proto-ws
```

New v6 test files: `protocol_capability` (§9.3 lattice + per-adapter honest report), `openapi_adapter`
/ `openapi_integration`, `graphql_adapter` / `graphql_integration`, `ws_integration` (fixture WS echo
server — discovery + gated send round-trip + SEC-07 origin-scoping firing control), and
`protocol_output` (capability table + recovered surface across JSON/NDJSON/SARIF, honesty string
discipline, determinism). The `sec_regression` send-monopoly scan is extended to `src/protocol/**` +
the WS-client tokens; run it fireable with `--features proto-ws,test-bypass` (it MUST fail on the
adapter `_bypass_direct_send` controls).

**Byte-unchanged default (RT:B2).** `cargo tree -e no-dev | sha256sum` on the default build equals the
v5 baseline (`a7753795b130fcedf4d01ed4c55d0acccba70f739664c5faa04910406e0c6f34`); default
`cargo test` == 342/0; default JSON/NDJSON/SARIF output byte-identical (every v6 field is
serde-default/skip-if-empty + `#[cfg(feature="proto")]`-gated).

> **CI-only legs (v6, unchanged from v5).** musl static-**link** + `ldd`-clean + reproducible-artifact
> byte-hash run in CI; locally the `cargo tree` graph selection + banned-dep-class gate + negative
> control are the runnable release-verification legs.

## v7 surface (injection oracle suite)

All v7 code is behind ONE opt-in, OFF-by-default feature, `inject` (dep-free — reuses in-tree
`regex`/`serde_json`/`url`/`scraper`/`reqwest`-via-`Harness`), so the default single-static-musl graph
and binary are **byte-unchanged** (`cargo tree -e no-dev` gains no crate; every `inject`-gated edit to
an always-compiled file carries zero un-gated lines).

Seven in-band, black-box injection oracles register `--scan`-selectable detectors, each emitting a
finding `kind` + CWE (the SARIF rule is auto-derived from `kind` + CWE):

| `--scan` name | `kind` | CWE | Notes |
|---|---|---|---|
| `ssti` | `ssti` | CWE-1336 | arithmetic materialization; logicless engine → `unavailable` |
| `cmdi` | `cmdi` | CWE-78 | reflected command output; ships `degraded` (blind → v8) |
| `open-redirect` | `open-redirect` | CWE-601 | off-origin `Location`/meta-refresh; JS-nav → `discovery_only` |
| `path-traversal` | `path-traversal` | CWE-22 | line-anchored known-file signature |
| `sqli` | `sqli` | CWE-89 | differential error-fingerprint or boolean differential; time-based → v8 |
| `nosqli` | `nosqli` | CWE-943 | operator-injection differential (JSON body under `proto`; bracket-key query string) |
| `host-injection` | `host-injection` / `header-injection` | CWE-644 / CWE-113 | host reflection / CRLF split; ships `degraded` |

**Honest per-family coverage (OUT-10).** Each applicable family renders a §9.3 `CapabilityStatus` row
in a per-family table across JSON (`family_coverage`), NDJSON (`kind:"family_coverage"`), and SARIF
(`runs[0].properties["evocrawl/family_coverage"]`); a never-fired-but-applicable family is
`not_observed` (never omitted). Without `proto`, the JSON-body/REST/GraphQL/WS injection planes render
`unavailable` (feature absent), never `not_observed`, never dropped ([RT:M5]).

Build + test the v7 feature graphs (both build+test green; feature unification differs):

```sh
cargo test --features inject                                    # 7 oracles over HTTP query/form/path loci
cargo test --features inject,proto                              # + the v6-recovered protocol planes reachable
cargo test -p evocrawl --test banned_dep_gate build13          # *-sys/native-tls/aws-lc-sys absent in BOTH inject graphs
cargo test --features inject,test-bypass --test sec_regression review03_send_monopoly  # → FAILS (SEC-08 control fires)
```

New v7 test files: `inject_scaffold` (foundation + gated `Locus::Header` send door), `inject_cfg_coverage`
(the LOCAL byte-unchanged cfg-coverage gate — default rlib has no `inject`-only symbols, runs on the
default build), `inject_reflection` (SSTI/cmdi), `inject_traversal_redirect`, `inject_differential`
(SQLi/NoSQLi), `inject_header_host`, and `inject_output` (OUT-10 — the per-family coverage table +
finding kinds/CWEs across JSON/NDJSON/SARIF, incl. the no-`proto` `unavailable` planes). The
`banned_dep_gate` gate is extended to assert both `--features inject` and `--features inject,proto`
graphs carry no banned dependency class (BUILD-13/BUILD-14).

**Byte-unchanged default (local, [RT:B1]).** `cargo tree -e no-dev -p evocrawl` is identical
before/after v7 (in-env before == after) and `--features inject` adds **0** crates; the cfg-coverage
gate proves the default rlib links no `inject`-only symbol; default `cargo test` == 346/0, output
byte-identical (every v7 field is serde-default/skip-if-empty + `#[cfg(feature="inject")]`-gated). The
musl static-**link** + `ldd` + reproducible-artifact byte-hash legs remain **CI-only** (carried
v4/v6 caveat).