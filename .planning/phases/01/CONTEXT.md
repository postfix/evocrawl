# Phase 1 — Context: Foundation & static-binary proof

> The phase contract. Preconditions, postconditions, and the four success criteria
> restated verbatim from `.planning/ROADMAP.md` Phase 1 plus the Standing invariants.

## Purpose (risk-first)

Phase 1 exists to **retire the existential build risk before any feature work**: can EvoCrawl
actually ship as a single statically-linked `x86_64-unknown-linux-musl` rustls binary, and do
the three C-dependency crates in the plan (ring, mimalloc, QuickJS) link statically on musl —
*and* does QuickJS's interrupt/stack bounding actually stop a hostile script (not just link)?
Everything else in Phase 1 is the minimal scaffold (CLI/config/logging/errors + one real
`fetch`) that all later phases build on.

**Non-goal (deferred to Phases 2–8):** crawl engine, frontier, scope, robots/politeness,
extraction, auth, the analysis ladder logic. No crawler behaviour is built here — only the
scaffold, a one-URL fetch, and the feature-gated risk spike.

## Preconditions (what is true at phase start)

- Greenfield: no Rust/Cargo project at the repo root (the JS/Python files under `crawl/`,
  `experiments/`, `replay/`, `utils-evo/`, etc. are the **reference POC** — untouched, not shipped).
- Toolchain (probed 2026-07-14): `rustc`/`cargo` 1.96.0 stable; `cc` (gcc) and `zig` present;
  the `x86_64-unknown-linux-musl` target was **not** installed; no `musl-gcc`; `cargo-zigbuild`
  not installed. ring compiles its crypto with `cc`, so native musl build is viable without musl-gcc.
- Ground truth read: `.planning/ROADMAP.md` (Phase 1 + Standing invariants), `PROJECT.md`,
  `REQUIREMENTS.md` (BUILD-01/02/03), `.planning/research/STACK*.md`.

## Postconditions (what must be TRUE at phase end)

The four Phase-1 success criteria, verbatim from ROADMAP.md:

1. `cargo build --target x86_64-unknown-linux-musl --release` yields a binary where `ldd`
   reports **"not a dynamic executable"**.
2. Running it against a URL performs a **rustls HTTPS GET** (via the ring/webpki-roots path)
   and prints **status + final URL**.
3. **CLI (clap) + layered config (figment) + tracing logging + typed errors** are wired and
   smoke-tested.
4. **Risk spike (retires the two deepest risks up front):**
   (a) ring, mimalloc, and rquickjs each **compile+link statically on musl** (feature-gated, unused);
   (b) a **functional** rquickjs smoke proves `set_interrupt_handler` kills an infinite-loop
   script and `set_max_stack_size` bounds deep recursion — so the QuickJS-bounding premise is
   validated in Phase 1, not discovered in Phase 7.

## Standing invariants (must hold this phase and every later phase)

- **Single static binary:** default-feature musl build stays fully static — verified with
  `ldd` → "not a dynamic executable".
- **rustls only:** no `native-tls`/OpenSSL anywhere in the dependency tree.
- **Deterministic tests:** no network-dependent or flaky test is introduced.

## Requirements covered

- **BUILD-01** (proof): single statically-linked musl binary, rustls, no OpenSSL/C-lib runtime deps.
- **BUILD-02** (scaffold): CLI + optional layered config file.
- **BUILD-03** (scaffold): deterministic, network-free test suite a maintainer can run.

## Success = definition of done

All four criteria PASS with **real command output** captured in `VERIFICATION.md` (no asserted
passes). If any criterion cannot pass (e.g. musl static truly impossible on this host), the
phase STOPS and reports `blocked` with the specific blocker — a faked pass is prohibited.
