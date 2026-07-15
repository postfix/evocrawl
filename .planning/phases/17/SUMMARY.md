---
author: Phase17Runner
responsible: architect
phase: 17
phase_type: implementation
status: complete
hard_bar: true
security_relevant: false
design_fork: false
parent_artifacts: .planning/phases/17/PLAN.md, .planning/phases/17/CONTEXT.md
---

# Phase 17 Summary — Crawl integration: scored frontier, enriched surface & value gate

## Verdict: **passed**

The ESM is wired into the live async crawl coordinator (the paper's PM↔ESM loop), the make-or-break
**value gate PASSES** (`crawl --evo` reaches a dependency-gated deep state that plain BFS does not),
the coordinator is deterministic under a fixed seed, and evo emits a frozen, additively-enriched
`AttackSurface` that `detect` consumes byte-for-byte unchanged. Evo-off is byte-identical to pre-P17
(v1/v2 tests unchanged). The mini nodt ablation ran and honestly reports **ON≈OFF (delta 0)** on the
single-step dependency — an expected signal routed UP (default reveal-map fidelity is a P19 concern).

## Per-criterion status (ROADMAP Phase-17 success criteria)

| # | Criterion | Status | Evidence |
|---|-----------|--------|----------|
| 1 | Scored frontier (default = insertion FIFO) + per-page ESM in coordinator (2nd `JoinSet`, rate-gated) + ESM URLs fed back via `enqueue_candidate`, content-deduped via `idor::normalize` | **PASS** | `frontier.rs` scored mode (off by default); `crawl.rs` second `esm_set: JoinSet<EsmOutput>`; `apply_esm_batch` content-dedups via `idor::normalize` then enqueues scored seeds |
| 2 | Coordinator determinism: fixed seed + canned ⇒ enriched surface AND frontier order byte-identical (sorted-generation barrier extended to the coordinator) | **PASS** | `coordinator_determinism_fixed_seed_byte_identical` — two runs, byte-identical fetch order + surface JSON; ESM outputs buffered → sorted by stable `page_url` → enqueued |
| 3 | Value gate (quantified): `crawl --evo` reaches state BFS does not (surface diff) + mini dep-tracking on/off ablation | **PASS** | `value_gate_evo_reaches_dependency_gated_state_bfs_does_not`; `nodt_ablation_reports_on_vs_off_delta` |
| 4 | Frozen additively-enriched `AttackSurface` (serde back-compat) that round-trips + `detect::run_scan`/`CandidateExtractor` consume unchanged | **PASS** | `report.rs` `EvoProvenance` (`#[serde(default, skip_serializing_if)]`); round-trip + old-JSON + candidate-invariance tests |
| 5 | Known-token-in-URL limitation documented; standing invariants hold | **PASS** | documented on `apply_esm_batch` (RT:MINOR-2); invariants table below |

## What shipped, by file

- **`src/frontier.rs`** — `QueueItem` gains `score: f64` + `seq: u64`; `Frontier` gains `scored: bool`
  (default off) + `next_seq`. `enable_scored()`, `push_scored()`, shared `push_inner`. `pop` is FIFO
  (`pop_front`) under default mode, else highest-score with a lowest-`seq` (insertion-order) tie-break.
  Byte-identical to pre-P17 when scored mode is off. +2 tests.
- **`src/crawl.rs`** — `EvoRunConfig { engine: EngineConfig, egress: EvoEgressConfig }`;
  `CrawlOptions.evo: Option<EvoRunConfig>` (`None` = off; `from_config` sets `None`);
  `CrawlReport.evo: EvoProvenance` (serde-default/skip-empty). Coordinator: builds ONE shared evo
  `Harness` (shared budget sub-ceiling), enables scored frontier, runs a **second `JoinSet`** —
  a fetched page with forms spawns `run_esm`; the `None`/deadline/max-pages branches DRAIN the ESM
  set at a **determinism barrier** (buffer → sort by `page_url` → enqueue). `run_esm` evolves
  fill→submit→reveal via `Engine::run` (looping `ObservedRevealMap` across generations), runs
  `eliminate_navigating_genes`, and distils discovered URLs + provenance. `apply_esm_batch`
  content-dedups via `idor::normalize` and enqueues scored seeds; `enqueue_candidate` gains a `score`
  param (evo seeds scored, BFS/redirect links `0.0` → unchanged FIFO).
- **`src/evo/mod.rs`** — `Engine::run` now prefers `executor.observed_reveal()` (per generation) over
  the passed reveal map — the PM↔ESM loop (P16 follow-up) — generically, with NO signature change.
- **`src/evo/execute.rs`** — `Executor::observed_reveal() -> Option<ObservedRevealMap>` (default `None`).
- **`src/evo/default_executor.rs`** — accumulates + exposes `discovered_urls()`, `discovered_forms()`,
  `nav_observations()`; overrides `observed_reveal()` (returns its accumulated map). `observe_surface`
  now retains surfaced URLs/forms; `evaluate` records a per-submit `NavObservation`.
- **`src/evo/deps.rs`** — `ObservedRevealMap::edges()` (sorted-by-trigger, deterministic);
  `RevealMap: Sync`.
- **`src/evo/fitness.rs`** — `Fitness: Sync` (so `&dyn Fitness` is held across an await inside a
  `Send` ESM task).
- **`src/report.rs`** — `EvoProvenance { discovered_forms, discovered_endpoints, reveal_edges }` +
  `RevealEdge`; `AttackSurface.evo` (`#[serde(default, skip_serializing_if = "EvoProvenance::is_empty")]`);
  `from_report` copies provenance. +3 tests.
- **`src/cli.rs`** — `crawl` gains `--evo`, `--evo-seed`, `--evo-generations`, `--evo-seq-len`,
  `--evo-submit-forms`, `--evo-max-requests` (direct-flag convention, NOT figment).
- **`src/main.rs`** — the `Crawl` arm reads the direct evo flags → builds `EvoRunConfig` → sets
  `opts.evo`; logs both ceilings via `log_run_ceilings`.
- **`tests/evo_value_gate.rs`** (new) — value gate + determinism + nodt ablation + candidate invariance.
- Test-literal fixups: added `evo: None` / `evo: Default::default()` to `CrawlOptions`/`AttackSurface`
  struct literals across 11 test/source helpers (additive; behavior unchanged).

## Value-gate surface diff (REAL output)

Fixture: `/` (BFS link to `/about` + `POST /submit` form) → `/submit` reveals `/deep` **only when the
filled `item` field is submitted** (a fill→submit→reveal dependency) → `/deep` deep state.

```
VALUE GATE evo-only pages: ["http://127.0.0.1:37111/deep"]
```

- BFS (`crawl`): reaches `{ /, /about }` — never `/deep` (asserted absent).
- Evo (`crawl --evo --evo-submit-forms`): reaches `{ /, /about, /deep }`.
- **evo-only reached set = `{ /deep }` — non-empty AND includes the dependency-gated state ⇒ GATE PASSES.**
- The enriched surface additionally records `/deep` in `evo.discovered_endpoints` (source `evo:reveal`).

## Mini nodt (dependency-tracking) ablation (REAL output)

```
NODT ABLATION: dep-tracking ON reached-deep=1, OFF reached-deep=1, delta=0
```

- ON = `DefaultExecutor` (its accumulated `ObservedRevealMap` feeds each generation's mutation).
- OFF = a `DepBlind` wrapper whose `observed_reveal()` returns `None` (engine falls back to `NoReveal`).
- **Delta = 0 (ON ≈ OFF).** HONEST, EXPECTED result: on a *single-step* reveal the deep link is
  surfaced by the first filled submit regardless of the reveal-map loop, so dependency tracking earns
  nothing on the default path here. Routed UP per RT:MAJOR-10 — this is exactly the signal that
  redirects reveal-map *fidelity* to the P19 Tier-5 sidecar; the value gate still passes because
  R_surface+R_state exploration (not R_submit calibration, which fell to fallback in P16) reaches the
  deep state. The test records the numbers and does not silently pass.

## Verification commands + REAL results

| Command | Result |
|---------|--------|
| `cargo build` | clean |
| `cargo build --features jstier4_qjs` | `Finished` clean |
| `cargo clippy --lib --tests` | **zero NEW warnings in touched files** (`src/frontier`, `src/crawl`, `src/evo`, `src/report`, `src/main`, `tests/evo_value_gate`). Remaining warnings are pre-existing in untouched code: `cli.rs:28` large-variant (the `Command` enum predates P17), `config.rs:457`, `sarif.rs:108`, and 4 test files |
| `cargo test` (default) | **198 passed; 0 failed** (189 baseline + 9 new) |
| `cargo test --test crawl` (v1/v2 evo-off regression) | 11 passed — unchanged |
| `cargo test --test auth` (v2 regression) | 11 passed — unchanged |
| `cargo test --lib` | 106 passed |
| Value gate | evo-only = `["…/deep"]` — PASS |
| nodt ablation | ON=1, OFF=1, delta=0 |
| Determinism | `coordinator_determinism_…` — byte-identical fetch order + surface JSON across 2 seeded runs |
| Negative control `cargo test --features test-bypass --test sec_regression evo_send_monopoly` | **FAILED (fires)** ✓ |
| Send-monopoly normal `cargo test --test sec_regression evo_send_monopoly` | ok (passes) ✓ |
| `cargo zigbuild --release --target x86_64-unknown-linux-musl` | `Finished` |
| `ldd target/x86_64-unknown-linux-musl/release/evocrawl` | `not a dynamic executable` ✓ |
| `git status --short Cargo.toml Cargo.lock` | empty (unchanged) ✓ |

New tests (9): `frontier::default_mode_is_insertion_order_fifo`,
`frontier::scored_mode_pops_by_score_then_insertion_tiebreak`,
`report::old_surface_json_without_evo_field_still_deserializes`,
`report::empty_evo_is_omitted_from_json`, `report::populated_evo_round_trips`,
`evo_value_gate::value_gate_evo_reaches_dependency_gated_state_bfs_does_not`,
`evo_value_gate::coordinator_determinism_fixed_seed_byte_identical`,
`evo_value_gate::nodt_ablation_reports_on_vs_off_delta`,
`evo_value_gate::candidate_extractor_ignores_evo_provenance`.

## Key decisions

- **Frontier = augment, not replace.** Scored mode is OFF by default; `pop` stays `pop_front` FIFO so
  evo-off is byte-identical. Under `--evo`, evo seeds get score `1.0` (BFS/redirect `0.0`), so
  deep-state seeds lead the backlog; ties break by insertion order (deterministic).
- **PM↔ESM loop wired generically.** Added `Executor::observed_reveal()` (default `None`); `Engine::run`
  prefers it per generation — NO `run` signature change, existing stub/echo tests unaffected. Required
  `Fitness: Sync` + `RevealMap: Sync` so the ESM future is `Send` for `JoinSet::spawn`.
- **Two-pass seam preserved (ENGINE-04a).** Evo provenance is a distinct `#[serde(default,
  skip_serializing_if)]` sub-struct — old JSON deserializes, evo-off JSON omits it entirely
  (byte-identical), and `CandidateExtractor` reads only the pre-P17 fields (invariance test proves it).
  The deep state reaches `detect` through the NORMAL pipeline (it is crawled → a page/endpoint), not
  via the provenance sidecar.
- **One shared evo `Harness` across all ESM tasks** ⇒ its `budget_max` sub-ceiling bounds TOTAL evo
  egress (RT:MAJOR-12, can't starve detect); all egress flows through `submit_form_multi` (send monopoly).
- **Determinism barrier in the coordinator.** ESM tasks NEVER enqueue directly; the coordinator drains
  the ESM `JoinSet`, buffers, sorts by the stable `page_url` key, then enqueues. Reveal edges sorted by
  trigger. Determinism test uses `concurrency: 1` so BFS completion order is also deterministic.
- **Rate limiter (honest nuance).** `ScanConfig.rate_limiter` is by-value (not `Arc`), so the evo
  harness builds its OWN `HostRateLimiter` at the crawl's `rate_per_sec`: BFS + ESM honor the same rate
  *policy*, but GCRA state is not literally one instance. Making it truly shared means changing
  `ScanConfig` (blast radius across detect + tests); deferred to keep P17 confined per the settled
  decision. Moot at the tested rate 0.
- **Evo identity is anonymous in P17** (the value-gate fixture is unauthenticated). Authenticated evo
  egress (sharing the crawl session) is P18.

## Standing invariants

| Invariant | Status | Evidence |
|-----------|--------|----------|
| Single static musl, `ldd`-clean | ✅ | `not a dynamic executable` |
| rustls-only, zero new default deps | ✅ | Cargo.toml/lock unchanged (git status empty) |
| Send-monopoly source scan + spec pass | ✅ | normal test ok |
| Send-monopoly bypass fires under `test-bypass` | ✅ | negative control FAILED (fires) |
| Seeded determinism (frontier order + enriched surface) | ✅ | determinism test byte-identical |
| Two-pass seam preserved (detect consumes surface unchanged) | ✅ | candidate-invariance + round-trip tests |
| Evo-off byte-identical (v1/v2 regression) | ✅ | crawl(11)/auth(11) unchanged; empty evo omitted from JSON |
| Builds default + jstier4_qjs; clippy zero-new-warnings | ✅ | both `Finished`; no warnings in touched files |

## Known limitations (documented)

- **Token-in-URL (RT:MINOR-2):** `idor::normalize` strips URL tokens (UUID/epoch/csrf-nonce) for
  content-dedup, so an app carrying a REQUIRED capability token IN the URL may have a valid deep seed
  collapsed with a prior key and skipped. Documented on `apply_esm_batch`.

## P18 follow-ups

- Authenticated evo egress: build the evo `Harness` identity from the crawl's session (currently
  anonymous), so evo can submit forms behind a login.
- Detector wiring proof: run `detect` over the evo-enriched surface to demonstrate an evo-only
  XSS+IDOR finding (the P18 goal); the surface + `enqueue`d deep pages are already detector-ready.
- Full `--evo` CLI surface + fidelity output; consider a truly-shared `Arc<HostRateLimiter>` in
  `ScanConfig` if strict single-instance per-host limiting across BFS+ESM is required.
- Reveal-map fidelity (P19 sidecar): the nodt ablation shows the default reveal-map earns nothing on
  single-step reveals — a multi-step dependency fixture is where dependency tracking should pay off.

## Nodt ablation (multi-step) — gap-closure

ROADMAP Phase-17 criterion 3 asks for a "dependency-gated / MULTI-STEP-form fixture." The original
mini nodt ablation ran on a SINGLE-STEP fill→submit→reveal fixture and reported delta=0 —
structurally inconclusive, because a single-step reveal surfaces the deep link on the first filled
submit regardless of the reveal-map loop. This closes the gap with a genuine multi-step-dependency
fixture where dependency-ordered mutation is the ONLY path to the deep state.

**Fixture (`multistep_fixture`, additive).** A two-step dependency over ONE endpoint (`POST
/wizard`): the first `item`-only submit reveals a NEW `token` field that did not exist on the page
before (a genuine reveal edge `submit → token`); only a submit carrying BOTH the original `item`
AND the revealed `token` reveals `/deep2`. `/deep2` is unreachable by BFS (BFS never submits forms)
AND unreachable by a blind submit (the `token` field is not on the initial page, so it never enters
the gene pool without dependency tracking) — it requires the reveal-ordered chain.

**Why this is expressible on the default gene model.** `dependency_ordered` (paper §III-B-2) injects
a `TypeText` gene for each revealed element immediately after its trigger. The revealed `token`
field is co-submitted to the SAME `/wizard` endpoint (an existing `submit_target`), so no new submit
endpoint is needed. (A revealed *new endpoint* would NOT be expressible at the ESM level — submit
targets are fixed at `gene_pool` time — but a revealed *field* on the same endpoint is exactly the
multi-step-FORM shape criterion 3 calls for.)

**Ablation (`nodt_multistep_ablation_reports_on_vs_off_delta`, REAL output).** Equal budget both
arms (fixed seed 42, 5 generations):

```
NODT MULTISTEP: ON reached-deep=1 OFF reached-deep=0 delta=1
```

- ON = `DefaultExecutor` (its accumulated `ObservedRevealMap` feeds each generation's mutation):
  gen-0's `item`-only submit reveals the `token` field → the map records `submit#0 → [item, token]`
  → gen-1+ dependency-ordered mutation injects the `token` gene after its trigger → a submit carries
  both fields → `/deep2` is revealed. **reached-deep = 1.**
- OFF = the `DepBlind` wrapper (`observed_reveal() → None` → engine falls back to `NoReveal`): the
  `token` field never enters any sequence (it is not in the pool and no reveal edge is surfaced), so
  the second-step submit is never formed. **reached-deep = 0.**
- **Delta = 1 (ON > OFF).** HONEST, MEANINGFUL result: on a genuine multi-step form dependency
  tracking is the mechanism that reaches the deep state — **dependency tracking earns its keep on the
  default path.** This validates the P16 reveal-map mechanism as decision-relevant for the DEFAULT
  path (R_surface+R_state + dependency tracking), where P16's R_submit calibration fell to fallback.
  Contrast the single-step ablation (`NODT ABLATION: … delta=0`), which correctly measured *nothing*
  because the single-step reveal needs no ordering.

**Interpretation (routed UP).** delta > 0 ⇒ dependency tracking is validated on the default path for
multi-step forms; it is NOT merely a P19 sidecar concern. The earlier "reveal-map fidelity is a P19
concern" signal was an artifact of the single-step fixture's inability to exercise ordering, not a
property of the reveal-map mechanism. The P19 sidecar remains the path for reveals that need real DOM
events (a revealed *new endpoint* / event-only interaction the default HTTP gene model cannot form),
but multi-step FIELD reveals on an existing endpoint already pay off on the default path today.

**Verification (REAL results).**

| Command | Result |
|---------|--------|
| `cargo test --test evo_value_gate -- --nocapture` | **5 passed; 0 failed** — `NODT MULTISTEP: ON reached-deep=1 OFF reached-deep=0 delta=1` printed; single-step `NODT ABLATION … delta=0` unchanged; value gate + determinism unchanged |
| `cargo test` (default) | **199 passed; 0 failed** (198 baseline + 1 new multi-step test) — zero regressions |
| `cargo clippy --lib --tests` | zero warnings attributed to `tests/evo_value_gate.rs` (remaining warnings are pre-existing in untouched `sec_regression`/`smoke`/`detect_integration`/`idor_integration`) |
| Determinism | two runs of the multi-step ablation yield identical ON=1/OFF=0 (fixed seed 42, canned responses) |

All existing P17 behavior is unchanged (additive: one new fixture + one new test; the single-step
value gate, determinism, and single-step nodt tests are untouched).
