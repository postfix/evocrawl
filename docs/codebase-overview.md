# Codebase overview

Orientation briefing for a fresh engineer. It is deliberately short and points at the deep
documents rather than restating them: [`docs/ARCHITECTURE.md`](ARCHITECTURE.md) (module map,
1250 lines), [`docs/BUILD.md`](BUILD.md) (toolchain, features, tests, invariant checks, 438 lines),
[`.planning/codebase/MAP.md`](../.planning/codebase/MAP.md) (per-milestone detect/evo map, 1221
lines), and [`.planning/STATE.md`](../.planning/STATE.md) (live milestone position).

## Purpose

EvoCrawl is a security-testing web crawler and active scanner shipped as a **single statically
linked `x86_64-unknown-linux-musl` binary** (rustls, no OpenSSL, no runtime `.so`). It
authenticates against a target, crawls it in scope under a bounded async worker pool, emits a
structured attack-surface inventory, and then runs a **second, offline detection pass** over that
frozen surface (XSS, IDOR/BOLA, and a large set of off-by-default detector families). Instead of
bundling a browser it uses a cost-graduated analysis ladder (Tiers 1–4), with a real Chrome
**Tier-5 sidecar** as a physically separate opt-in artifact. *(manual — `README.md:1-30`)*

## Start here

Production entry points, in reading order:

- `src/main.rs` — installs the rustls ring provider, wires CLI → config → logging → command.
- `src/cli.rs` — `clap` derive; subcommands `fetch`, `crawl`, `scan` and every flag.
- `src/lib.rs` — the public module surface and, in its doc comments, the exact feature gate on
  each optional subsystem (`persist`, `proto`, `inject`, `oast`, `proto-h2-reflect`, `capability`).
- `src/crawl.rs` — the crawl orchestrator (worker pool, ladder per response, evo `JoinSet`).
- `src/detect/harness.rs` — the single gated send chokepoint; read this before touching egress.

*(manual — `src/lib.rs:1-83`; architecture table in `docs/ARCHITECTURE.md`.)*
`smtc orient` additionally offered `src/evo/gene.rs`, `src/surface.rs`, `src/evo/discover.rs`,
`src/evo/default_executor.rs`, `src/evo/deps.rs` as **reading candidates** (structural) — useful for
the evolutionary subsystem, but not entry points.

## Shape

Cargo **workspace root** (`Cargo.toml`) with the `evocrawl` lib+bin package plus members `proto`
and `sidecar`:

- `evocrawl` (root package, edition 2024, `rust-version = "1.90"`) — crawler, auth, ladder,
  `src/detect/` scanner, `src/evo/` evolutionary search. musl-clean.
- `proto/` (`evocrawl-sidecar-proto`) — dep-free serde-only JSON-over-stdio wire types; the core
  may depend on it (re-exported as `evocrawl::sidecar_proto`).
- `sidecar/` (`evocrawl-sidecar`) — opt-in Tier-5 Chrome/CDP worker (`chromiumoxide`), built on the
  **gnu** target. `evocrawl` **never** depends on it; the two dependency graphs are physically
  disjoint (BUILD-06).

*(manual — `Cargo.toml:1-30`.)* Module health (structural, `smtc orient --with-health`): 759
modules; the highest hotspot scores are `evocrawl` (0.74, fan-in 79 / fan-out 342),
`evocrawl::state` (0.57), `crawl/pqueue` (0.51), `evocrawl::evo::gene` (0.50),
`evocrawl::evo::deps` (0.47) — all reported `in_cycle: true`.

## Build and test

Commands below are taken from the pinned manifest and `docs/BUILD.md`, not from convention.
Toolchain is pinned by `rust-toolchain.toml`: channel `1.96.0`, components `rustfmt`/`clippy`,
target `x86_64-unknown-linux-musl` *(manual — `rust-toolchain.toml:1-4`)*.

```sh
# release artifact (scope to -p evocrawl so the sidecar is never dragged into the musl graph)
cargo zigbuild -p evocrawl --release --target x86_64-unknown-linux-musl
cargo build -p evocrawl-sidecar --release        # separate gnu artifact, opt-in

# deterministic, network-free test gate
cargo test -p evocrawl
cargo test -p evocrawl --features persist
cargo test -p evocrawl --features jstier4_qjs
cargo test -p evocrawl --features jstier2_ts

# lint / format
cargo clippy --all-targets --features jstier4_qjs,jstier2_ts,perf-alloc
cargo fmt --check

# release invariant gates (no CI runs these — see Landmines)
scripts/isolation-gate.sh
scripts/banned-dep-gate.sh
scripts/banned-dep-gate.sh --negative-control
cargo test -p evocrawl --test sec_regression
```

`cargo-zigbuild` is required only on hosts without a musl C toolchain (ring links C statically).
Tests run on the host target and do **not** need the musl toolchain. *(manual — `docs/BUILD.md`.)*

**Verified 2026-08-29 (decision tier):** `cargo test -p evocrawl --no-fail-fast` = **414 passed,
0 failed**, matching the v20 milestone record. It requires `SMTC_CLIENT_TIMEOUT_MS=0` on a machine
whose SMTC index is cold — one test shells out to the SMTC `send-monopoly` spec and otherwise fails
on a client-read timeout after ~600 s (see F-2 in `docs/plans/README.md`). `docs/BUILD.md`'s stated
counts (341/352) are stale. Both clippy gates run clean apart from one documented exception below.

## Conventions

- **Feature-gate everything new OFF the default graph.** Every optional subsystem is `optional =
  true` + a named feature, with the rationale written inline in `Cargo.toml`. `default =
  ["jstier2"]` only.
- **Off-by-default means byte-unchanged**: new work must leave the default `-e no-dev` dep-graph
  sha (`a7753795…`) and the `nm` cfg-coverage gate unchanged.
- **Detectors plug in, they do not send.** Implement `Detector` (`name`/`candidates`/`run`),
  register it in `main.rs`'s `Command::Scan` arm, and reach the network only through `Harness`.
- **Honest labelling.** Findings and coverage self-label fidelity (`submission: inferred`,
  `state`/`surface: observed`, `xss: structural | taint | execution`); the capability lattice in
  `src/capability.rs` has no `NotPresent` — unobserved is `NotObserved`. `tests/docs_guard.rs`
  fires if shipped prose over-claims.
- **Every invariant carries a firing negative control** (e.g. the `test-bypass` feature compiles
  `harness.rs::_bypass_direct_send` so the send-monopoly scan can be proven to fire).
- Python tooling around the repo runs via `uv` / `uvx`, never bare `pip`/`python`
  *(`CLAUDE.md`)*.

## Invariants

These are load-bearing across every milestone; breaking one is a release blocker.

1. **Single static musl default binary** — no OpenSSL/native-tls/browser/`*-sys` class in the
   default graph; enforced by `scripts/isolation-gate.sh`, `scripts/banned-dep-gate.sh`, and
   `tests/banned_dep_gate.rs` (with a negative control that fires on redb via `--features persist`).
2. **Send monopoly** — `src/detect/harness.rs` is the only file permitted to import `reqwest` or
   call `.send()`/`.execute()`; `src/evo/**` and `src/transport/**` are covered by the same scan.
   The one audited carve-out is the OAST collaborator's own outbound (`src/oast/interactsh.rs`),
   gated by a dedicated source scan.
3. **Gate order before every send** — scope → method → destructive → budget → rate. Non-idempotent
   methods and destructive URLs are default-deny; replay is GET-only.
4. **Identity isolation** — each `Identity` owns its client, `OriginScopedJar`, and `AuthContext`
   under an `AuthScope`; `anonymous()` provably sends no cookie or auth header.
5. **SEC-02 (hard)** — no captured secret or PII value ever reaches a finding, log, or output;
   evidence cites our-side facts plus a redacted fingerprint (`src/detect/race/redact.rs`).
6. **Black-box only, deterministic tests** — the `cargo test` gate is offline and seeded; real
   Chrome / network validation is `#[ignore]`d and run out of band.
7. **Two-pass seam** — `scan` consumes a *frozen* `AttackSurface` and never re-crawls; surface
   additions are serde-additive so evo-off output stays byte-identical.

*(manual — `docs/ARCHITECTURE.md`, `docs/BUILD.md`, `.planning/STATE.md`.)*

## Hotspots and landmines

- **The working tree is not the git history.** The last *code* commit is `194f277 feat(106): v18
  …`; every commit after it is docs-only. Milestones **v19 (phases 107–111) and v20 (phases
  112–118) are implemented on disk but entirely uncommitted** — 29 modified tracked files
  (+4217/−271) plus ~40 untracked test/fixture files (`tests/dom_xss_*.rs`,
  `tests/discover_*.rs`, `tests/fixtures/dom_*`) and untracked `.planning/phases/107…118/`. Do not
  reason about current behavior from `git log`; read the working tree. *(git state)*
- **`.planning/STATE.md` says v19/v20 are "SHIPPED+CLOSED"** while that work is uncommitted — treat
  "shipped" as "phase-complete on disk", not "in history".
- **No CI.** There is no `.github/` directory, so the release invariant gates
  (`isolation-gate.sh`, `banned-dep-gate.sh`, `ldd`, the musl static-link leg) run only when a human
  runs them. The musl link + `ldd` leg is documented as CI-only and currently has no CI.
- **SMTC analysis index is `not_built`** for this repo (`disk_cache_present: false`,
  `file_count: 0`, `dirty_build: true`). The `send-monopoly.yaml` spec can report
  `find_sinks matched=0` when the LSP is degraded; when that happens the **source-scan tests**
  (`review03_send_monopoly_no_direct_reqwest_in_detect`,
  `evo_send_monopoly_no_direct_reqwest_in_evo`) are the load-bearing enforcement.
- **`src/detect/sarif.rs` and the other always-compiled files cannot be edited in a working tree.**
  `v18_cfg_coverage::no_always_compiled_source_diff_under_v18_cfg` diffs them against `git show
  HEAD:<file>`, so *any* uncommitted change fails it — including adding an `#[allow]`. This is why a
  known `manual_contains` clippy warning at `sarif.rs:171` is left unfixed. The guard's baseline
  expired when v18 was committed; see F-1 in `docs/plans/README.md`.
- **The default test gate is not self-contained.** It shells out to a live SMTC daemon and is
  unbounded in time on a cold index; a daemon timeout is indistinguishable from a real
  security-invariant failure at the exit code.
- **Never enable `rquickjs`'s `rust-alloc`/`allocator` features** — they silently NO-OP
  `set_memory_limit`, removing the Tier-4 memory bound. *(`Cargo.toml`, features section.)*
- Real-Chrome sidecar tests need a clean `/tmp/chromiumoxide-runner` and `--test-threads=1`
  (SingletonLock), and fixtures must be served over loopback HTTP — `file://` is denied by the
  egress gate. *(`.smtc/memories/architect-v20-close.md`.)*
- `evocrawl`, `evocrawl::state`, and the evo modules are the structural hotspots and sit in
  dependency cycles; run `impact` before changing shared symbols there.
- The JavaScript/Python files at the repository root are a research **POC, reference only** — not
  built by Cargo.

## Unknowns

- No release build or `ldd` command has been executed here — the musl static-link and
  reproducible-artifact legs remain document-verified only.
- `src/lib.rs`'s crate doc comment still describes "Phase 1 … scaffold", which is stale prose
  relative to the shipped surface.
- README's headline banner tops out at v5.0 while later sections describe v7/v9 families; the
  README has not been re-headlined for v19/v20.
- Whether `regex` is already in the default `-e no-dev` graph (an open v21 design question
  recorded in `.planning/STATE.md`) was not resolved here.
- Module-health numbers come from an in-memory SMTC snapshot taken while the persisted analysis
  index reported `not_built` and `dirty_build: true`; treat them as indicative, not certified.

## Evidence freshness

Gathered 2026-08-29 at commit `1fea091` with a dirty working tree (79 changed/untracked paths).
Structural evidence: one `smtc orient --with-repo-map --with-health` run (0 fallbacks, health and
repo-map returned, `analysis_freshness: not_built`). Manual evidence: `README.md`,
`docs/ARCHITECTURE.md`, `docs/BUILD.md`, `.planning/codebase/MAP.md`, `.planning/STATE.md`,
`Cargo.toml`, `rust-toolchain.toml`, `src/lib.rs`, plus `git log`/`git status` as control-plane
input. Refresh this file when v19/v20 work is committed or when the v21 secret-scan family lands.
