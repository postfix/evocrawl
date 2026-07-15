---
author: architect
responsible: architect
phase: 17
phase_type: implementation
status: planned
hard_bar: true
security_relevant: false
design_fork: false
parent_artifacts: .planning/ROADMAP.md, .planning/phases/16/SUMMARY.md
---

# Phase 17 Context — Crawl integration: scored frontier, enriched surface & value gate

## Requirements
EVO-07 (scored frontier + ESM in the coordinator, barriered for determinism, content-deduped URL
feedback; the make-or-break quantified value gate + mini nodt ablation), EVO-08a (frozen,
additively-enriched `AttackSurface` that `detect::run_scan` consumes byte-for-byte unchanged).

## What this phase delivers
Wire the ESM into the **live crawl** (the paper's PM↔ESM interplay), prove it reaches deeper server
state than plain BFS **as a quantified gate**, and emit the detector-ready enriched surface. This is
the milestone's make-or-break value question, answered here (not deferred to release).

## The verifiable bar (ROADMAP Phase 17 success criteria)
1. The frontier gains **scored ordering** (default = insertion order, so v1/v2 behavior +
   determinism are UNCHANGED when evo is off); the per-page ESM runs in the coordinator (a second
   async `JoinSet`, rate-gated); ESM-discovered URLs feed back via `crawl::enqueue_candidate`,
   **content-deduped via `idor::normalize`** before enqueue (EVO-07, RT:MINOR-3).
2. **Coordinator determinism:** fixed seed + canned responses ⇒ the enriched surface AND frontier
   order are byte-identical — each generation's ESM outputs are buffered, sorted by a stable key,
   then enqueued (the sorted-generation barrier extends to the coordinator, not just the in-page GA)
   (EVO-07, RT:MAJOR-6).
3. **Value gate (make-or-break, quantified):** a `crawl --evo` run against a **dependency-gated /
   multi-step-form fixture (built here)** reaches server-side state that plain BFS does NOT —
   demonstrated by a surface diff — AND a **mini dependency-tracking-on/off ablation** runs here so a
   "default-path evo ≈ BFS" result redirects effort NOW, not at release (EVO-07, RT:MAJOR-1/MAJOR-10).
4. Evo emits a **frozen, additively-enriched `AttackSurface`** (evo provenance; serde
   back-compatible) that round-trips and that `detect::run_scan` consumes byte-for-byte unchanged
   (EVO-08a).
5. Known-token-in-URL apps may yield some invalid seeds — documented limitation (RT:MINOR-2);
   standing invariants hold.

## Settled decisions (architect — do not relitigate)
- **Frontier = AUGMENT, not replace.** The frontier gains an OPTIONAL scored-ordering mode that is
  OFF by default (insertion-order FIFO preserved, so v1/v2 behavior + determinism are unchanged when
  evo is off). ESM pushes scored seeds; scored pop is engaged only under `--evo`. Blast radius
  confined to `crawl.rs`/`frontier.rs` (criterion 1 mandates this; unconditional scored-priority-pop
  would change the default and is rejected).
- **Two-pass seam preserved (ENGINE-04a):** evo is live *exploration* only; it emits a **frozen**
  additively-enriched `AttackSurface`. `detect::run_scan` + `CandidateExtractor` consume it
  byte-for-byte unchanged — NO detector-engine changes this phase (that wiring proof is P18).
- **Enrichment is ADDITIVE + serde-back-compatible:** new fields carry evo provenance via
  `#[serde(default)]`; old surface JSON still deserializes; a round-trip test proves it.
- **Coordinator barrier:** each generation's ESM outputs buffered → sorted by a stable canonical key
  → enqueued, so scheduling nondeterminism cannot leak into frontier order or the emitted surface.
- **Budget arbitration (RT:MAJOR-12):** the evo `--evo-max-requests` sub-ceiling (P15) governs ESM
  egress in the coordinator so evo cannot starve the detect budget; the shared per-host rate limiter
  is respected across BFS + ESM.

## Value-gate methodology (make-or-break)
- Deterministic in-process fixture with a **dependency-gated / multi-step form** whose deeper state
  is unreachable by BFS link-following alone (requires an evolved fill→submit→reveal sequence).
- Metric: surface diff — the set of endpoints/state `crawl --evo` reaches that `crawl` (BFS) does
  not. Gate PASSES if the evo-only set is non-empty AND includes the dependency-gated state.
- **Mini nodt ablation:** run evo with dependency-tracking ON vs OFF on the fixture; report the
  delta. If ON≈OFF (dependency tracking earns nothing on the default path), that is an honest signal
  routed UP to the lead — it redirects effort to the sidecar (P19) NOW, per the red-team's intent.
- External corroboration (out-of-band, NOT the cargo gate): **security-crawl-maze** for crawler
  coverage sanity; run any Python helper via `uv`/`uvx` (see `architect-testing-infra` KB note).

## Locked standing invariants (verified every phase)
Single static musl (`ldd` clean); rustls-only; zero new default C/OpenSSL/native-tls/`*-sys`/browser
deps; evo send-monopoly source-scan + spec re-run + pass (bypass fireable); seeded determinism
(byte-identical decision log AND frontier order AND enriched surface); the two-pass seam preserved.

## Baseline (entering Phase 17)
Reconcile against `.planning/phases/16/SUMMARY.md` at plan time — P16 lands the five-proxy fitness,
the R_submit calibration outcome (bar vs fallback), the `ObservedRevealMap` + gene-elimination
(whose discovered-URL sink becomes THIS phase's live frontier feed). SMTC LSP likely still down —
cargo authoritative.

## Non-goals (later phases)
Detector wiring proof (evo-only XSS+IDOR findings) + CLI `--evo` surface + fidelity output (P18);
Tier-5 sidecar (P19); full determinism suite + release nodt ablation + hardened spec + reproducible
release (P20). This phase runs a *mini* ablation as the value gate, not the full P20 suite.
