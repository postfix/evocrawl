---
author: architect
responsible: architect
phase: 17
phase_type: implementation
status: planned
parent_artifacts: .planning/phases/17/CONTEXT.md
hard_bar: true
security_relevant: false
design_fork: false
---

# Phase 17 Plan — Crawl integration: scored frontier, enriched surface & value gate

The most integration-heavy phase — wires the ESM into the live async coordinator. cargo is ground
truth (SMTC LSP down). Determinism (byte-identical frontier order AND enriched surface under a fixed
seed + canned responses) is a HARD gate. When evo is OFF, EVERYTHING must be byte-identical to
pre-P17 behavior (v1/v2 regression).

## Step 1 — Frontier augment (src/frontier.rs)
Add an OPTIONAL scored ordering; default = insertion-order FIFO (unchanged behavior when evo off).
- Add `push_scored(n, depth, score: f64)` (or a `score` field on `QueueItem` + a scored-mode flag).
  Default enqueue path assigns a monotonically-*decreasing* insertion score so scored-pop == FIFO
  when no real scores are set (or keep the `VecDeque` for the default path and a separate scored
  buffer engaged only under evo). Deterministic tie-break by insertion order.
- `pop` returns highest-score item under scored mode, else FIFO. Dedup/visited-set unchanged.
- Acceptance: existing frontier tests pass unchanged; a new test shows scored-mode pops by score
  with a stable insertion tie-break, and default-mode is byte-identical FIFO.

## Step 2 — Evo config in CrawlOptions (src/crawl.rs, src/cli.rs, src/config.rs)
- Add `evo: Option<EvoRunConfig>` to `CrawlOptions` (None = evo off = current behavior). `EvoRunConfig`
  carries seed, generations, population/sequence bounds, `submit_forms`, `max_requests` (reuse the
  P15 `EvoEgressConfig` + P14 `EngineConfig`/`Weights`).
- `--evo` (bool) on the `crawl` command engages it; seed/generations/seq-len/`--evo-submit-forms`/
  `--evo-max-requests` flow in (mirror the existing direct-flag convention — NOT figment, per P15).
  Full CLI surface for these is finalized in P18; P17 wires what the value gate needs.
- Acceptance: `crawl` without `--evo` builds `evo: None`; with `--evo`, a populated `EvoRunConfig`.

## Step 3 — ESM in the coordinator (src/crawl.rs)
Run the per-page ESM as a **second async `JoinSet`**, rate-gated, feeding the frontier + surface.
- When `opts.evo` is Some AND a fetched page yields forms (from `WorkerOutput`), spawn an ESM task:
  build a `DefaultExecutor` (evo `Harness` from the shared scope + destructive_blocklist + the shared
  per-host `HostRateLimiter` + evo `ScanConfig` with `budget_max = max_requests`, `allow_destructive
  = submit_forms`) over that page's forms; run `Engine` for `generations`, looping the
  `ObservedRevealMap` across generations (wire the P16 follow-up), and run `eliminate_navigating_genes`
  to collect `discovered_urls`.
- ESM egress goes ONLY through `Harness::submit_form_multi` (send-monopoly). Shared rate limiter ⇒
  BFS + ESM together respect per-host limits; evo `max_requests` sub-ceiling ⇒ evo can't starve detect.
- **Determinism barrier (RT:MAJOR-6):** buffer each generation's ESM-discovered URLs + enriched
  surface; sort by a stable canonical key; THEN feed back. ESM tasks must not enqueue directly from
  concurrent tasks — the coordinator drains ESM `JoinSet` results, sorts, then calls
  `enqueue_candidate` (content-deduped via `idor::normalize` before enqueue, RT:MINOR-3).
- Acceptance: with evo off, the coordinator path is byte-identical to pre-P17 (regression). With evo
  on + canned responses + fixed seed, two runs produce byte-identical frontier order + surface.

## Step 4 — Content-deduped frontier feedback (src/crawl.rs)
- ESM-discovered URLs feed back via `enqueue_candidate`, but **content-deduped via `idor::normalize`**
  before enqueue so nonce/token-only-differing URLs don't re-enqueue (RT:MINOR-3). Respect scope /
  destructive / depth / hop filters (reuse `enqueue_candidate`'s existing gates).
- Known-token-in-URL apps may yield some invalid seeds — document the limitation (RT:MINOR-2).

## Step 5 — Enriched AttackSurface (src/report.rs, additive + serde-back-compat)
- `AttackSurface` (report.rs:32) + `CrawlReport` gain ADDITIVE evo-provenance carrying the
  evo-discovered forms/endpoints/reveal edges. Use `#[serde(default)]` new fields (e.g. an `evo`
  sub-struct or a provenance tag on entries) so OLD surface JSON deserializes unchanged and
  `detect::run_scan` + `CandidateExtractor` consume the surface **byte-for-byte unchanged** (the
  enrichment is additive metadata, not a shape change to existing fields).
- The surface stays FROZEN before detect (ENGINE-04a two-pass seam): evo enriches during crawl; the
  emitted `AttackSurface` is what detect reads, unmodified.
- Acceptance: a round-trip test (serialize → deserialize) preserves everything incl. old JSON without
  the new fields; a test proves `CandidateExtractor::extract` yields the SAME candidates from a
  surface with vs without the evo provenance metadata (detect consumes unchanged).

## Step 6 — Value gate + mini nodt ablation (tests/evo_value_gate.rs, fixture)
The make-or-break, quantified. Deterministic in-process fixture (canned responses).
- Build a **dependency-gated / multi-step-form fixture**: deeper server-side state (an endpoint /
  revealed form) reachable ONLY by an evolved fill→submit→reveal sequence, NOT by BFS link-following.
- **Value gate:** run `crawl` (BFS) and `crawl --evo --evo-submit-forms` against the fixture; diff
  the surfaces. PASS iff the evo-only reached set is non-empty AND includes the dependency-gated
  state. Assert it.
- **Mini nodt ablation:** run evo with dependency-tracking ON vs OFF; report the reached-state delta.
  Emit the numbers. If ON≈OFF, that is an honest signal (route UP: the default reveal-map earns
  little; sidecar P19 is where fidelity is recovered) — the test still records it; it does not
  silently pass.
- Given P16's R_submit fallback, this gate is the load-bearing proof the DEFAULT path reaches deep
  state via R_surface+R_state + dependency tracking. Report the outcome honestly in SUMMARY.

## Step 7 — Standing invariants
- `cargo test` green (189 baseline + new, zero regressions); **evo-off regression byte-identical**.
- evo send-monopoly source-scan + spec pass; bypass fires under `--features test-bypass`.
- Determinism: fixed seed + canned ⇒ byte-identical frontier order + enriched surface (regression test).
- Builds default + jstier4_qjs clean; clippy zero-new-warnings; static musl `ldd`-clean; zero new
  deps; Cargo.toml/lock unchanged.

## Verification (phase gate)
All of Step 7 + every ROADMAP Phase-17 criterion (scored frontier default-FIFO; ESM in coordinator;
content-deduped feedback; coordinator determinism; **value gate reached evo-only state**; nodt
ablation numbers; frozen enriched surface consumed unchanged by run_scan). Report REAL output +
the value-gate surface diff + the nodt ablation deltas.

## Non-goals (reaffirmed)
No evo-only XSS+IDOR finding proof / CLI `--evo` full surface / fidelity output (P18); no sidecar
(P19); no full determinism suite / release nodt ablation / hardened spec / reproducible release (P20).
This is a *mini* ablation as the value gate, not the P20 suite.
