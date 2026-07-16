---
phase: 23
phase_type: implementation
hard_bar: true
security_relevant: false
design_fork: resolved (interval=gen-boundary+~50URLs+graceful-stop; codec=serde_json; one-file-per-run; evo re-observes ObservedRevealMap)
---

# Phase 23 — redb resumable frontier

## What this phase delivers
Durability infrastructure: a crawl / `crawl --evo` run **survives interruption and resumes where it
left off**, without touching the default single-static-musl binary. Everything is behind an
**off-by-default `persist` Cargo feature**.

- New `persist`-gated module `src/persist.rs`: the `FrontierStore` seam (no-op `NoopStore` +
  redb-backed `RedbStore`), the `Checkpoint`/`FrontierSnapshot`/`EvoSnapshot` schema, a `config_hash`
  crawl-identity guard, and a `CheckpointDriver` that threads checkpoint/resume through the loop.
- `--persist <path>` checkpoints the frontier (`QueueItem`s + `next_seq` + `scored`), `visited`,
  `evo_seen`, and (under `--evo`) `EngineConfig` + generation + `Population` + the ChaCha
  `(stream, word_pos)` — a **single Immediate redb commit** (atomic / crash-safe).
- `--resume <path>` restores that state; already-crawled surface is not re-fetched.
- `Engine` gains a `persist`-gated segment API (`seed_population`/`evolve_generations`/`finalize`) +
  ChaCha position accessors (`get/set_stream`, `get/set_word_pos`) so a checkpointed evo run continues
  the **byte-identical GA decision stream**. `Engine::run` itself is UNCHANGED (byte-identical default).
- The frontier URL is checkpointed as a **String** (`QueueItemWire`), so persistence needs neither a
  serde derive on `QueueItem` nor a `url/serde` edge (RT:MAJOR-4).

## The verifiable bar (Q this phase establishes)
- Absent `--persist`/`--resume` (or the feature), behavior is byte-identical to today; the **default
  dependency graph gains NO redb and NO new crate** (`cargo tree`).
- `--resume` continues from the last checkpoint: kill-mid-run → resume → completes-remaining-work,
  no re-fetch (visited/dedup survive), re-dispatched work idempotently deduped.
- A checkpoint-mid-run vs run-to-completion evo run yields a **byte-identical decision log** on canned
  responses (ChaCha position restore); live-network non-reproducibility documented.
- Corrupt / `schema_version`-incompatible (incl. pre-`Action::Upload`) / `config_hash`-mismatched db
  **fails open** (fresh crawl + warning), never crashes, never mis-resumes.
- Standing invariants hold (send-monopoly, deterministic tests, two-pass seam, black-box).

## P this phase assumes (from prior work, unchanged)
- P22's `Action::Upload` is final, so the persisted `Population` gene enum is stable; `SCHEMA_VERSION`
  covers it and rejects an older (pre-Upload) checkpoint (RT:MAJOR-5).
- The v3 evo engine (single seeded `ChaCha8Rng`, `EngineConfig`, `Population`) and the crawl loop
  (`Frontier`, `visited`, `evo_seen`, per-page ESM tasks) exist and are green (258 default tests).
- Substrate note: SMTC LSP is COLD; `cargo build/test/clippy` is the authoritative gating bar. The
  ldd/musl-static check is UNAVAILABLE here (`x86_64-linux-musl-gcc` missing) — the banned-dep-CLASS
  invariant is verified via `cargo tree -p evocrawl -e no-dev` instead.
