---
author: architect
responsible: architect
phase: 15
phase_type: implementation
status: planned
hard_bar: true
security_relevant: true
design_fork: false
parent_artifacts: .planning/ROADMAP.md, .planning/phases/14/SUMMARY.md
---

# Phase 15 Context — Default executor, guarded multi-field egress & harness extensions

## Requirements
EVO-04 (no-browser `DefaultExecutor`: genes from forms/Tier-4 captures + value heuristics),
EVO-09 (every evo request through the shared gate chain; POST default-deny; gate-denied = NEUTRAL;
`--evo-max-requests` sub-ceiling; evo send-monopoly SMTC spec + negative control).

## What this phase delivers
The no-browser executor and the **safe egress path** it needs — multi-field form-fill/submit
through the send monopoly, with harness signal-retention and the automated safety spec every
later evo phase relies on. **No fitness yet** (Phase 16); the executor produces raw
`SequenceOutcome` signals only.

## The verifiable bar (ROADMAP Phase 15 success criteria)
1. A `DefaultExecutor` builds genes from `surface::Form`/`Input` + Tier-4 `qjs` captured requests
   and generates input values via the paper's `value`/`placeholder`/URL/email heuristics with
   **unique per-input tags** (EVO-04).
2. **Harness extensions (both here):** a NEW shared `Harness` method for **multi-field form-fill +
   submit** (the single-locus `inject` cannot express it), and `HarnessResult` extended to retain
   response **headers** (`Location`/`Set-Cookie`/`Content-Type`/`Content-Length`) + **final/redirect
   URL** — unit-tested (RT:BLOCKER-1/BLOCKER-2).
3. **Every** evo request funnels through the shared gate chain (`scope → method → destructive →
   budget → rate`); POST/form-submission is **default-deny** behind `--evo-submit-forms`;
   destructive-URL blocklist always on — tested with a scope refusal, a destructive-URL denial,
   and a default POST denial (EVO-09).
4. **Gate-denied submission = NEUTRAL fitness outcome:** negative-control test — a destructive form
   ⇒ **no request sent AND outcome carries no submission/reveal signal** (nothing to reward/penalize,
   never enters the dependency map) (EVO-09, RT:BLOCKER-3).
5. Evo has a **distinct `--evo-max-requests` sub-ceiling** (separate from detect budget) so it cannot
   starve detection; both ceilings logged in the run header (EVO-09, RT:MAJOR-12).
6. The **send-monopoly whole-crate SMTC spec is extended to `evo::` egress in THIS phase** and
   passes, and is shown to **fail on a deliberate bypass** (negative control) (RT:BLOCKER-2/MAJOR-2).
7. Standing invariants incl. seeded determinism hold.

## Settled contracts (architect decisions — NOT to relitigate)
- **`Executor` becomes async via boxed-future return**, matching the existing `detect::Detector`
  convention verbatim (`fn evaluate<'a>(&'a mut self, seq: &'a Sequence) -> Pin<Box<dyn Future<
  Output = SequenceOutcome> + Send + 'a>>`). Rationale: `DefaultExecutor` issues real async HTTP,
  and the P17 crawl coordinator + P19 sidecar IPC are async — a sync executor that `block_on`s
  would panic inside the async coordinator. NO `async-trait` dep (Detector avoids it deliberately).
  `Engine::run`/`Engine::evaluate` become async, awaiting each `evaluate` **sequentially** (the
  `&mut self` borrow + the sorted-generation barrier keep determinism). P14 determinism tests
  migrate to `#[tokio::test]`.
- **Share-vs-dup gate = SHARE the gate module, NEW API surface.** Add a new method on `Harness`
  (same file, IDENTICAL gate order `scope → method → destructive → budget → rate`) for multi-field
  form submit. "Reuse" means the same gate chain + same send-monopoly, NOT the single-locus
  `Candidate`/`Locus` API. Send-monopoly holds: all sends still originate in `harness.rs`.
- **`HarnessResult` gains additive fields** `headers` (retained subset, lowercased names) +
  `final_url`. All 3 construction sites live in `harness.rs`; detect callers read only
  `status`/`body`/`request`, so the change is additive. The existing `Identity` client already uses
  `redirect(Policy::none())`, so `3xx` + `Location` survive and `response.url()` is meaningful —
  no new client needed.

## Locked standing invariants (verified every phase)
- Single static musl binary (`ldd` clean); rustls-only; **zero** new default C/OpenSSL/native-tls/
  `*-sys`/browser deps. Evo egress must not add a dep.
- Send-monopoly extends to evo: every evo request through the shared gate chain; gate-denied
  submission is NEUTRAL (never rewarded/penalized, never in the dependency map).
- Seeded determinism: fixed seed + canned/stub responses ⇒ byte-identical decision log.
- Two-pass seam preserved: evo still emits nothing into `detect` this phase (that is P17).

## Baseline (entering Phase 15)
- Phase 14 complete (`d239785`): `src/evo/` (gene/execute/fitness/deps/mod), 160 tests, ldd-clean.
- v2 scanner committed (`62d817a`); git tree clean.
- **SMTC LSP semantic layer DOWN this session** (`lsp_init_failed: service stopped`). SMTC-derived
  claims capped at **Structural tier**; `cargo build/test/clippy` + real `ldd` are authoritative.
  The send-monopoly `taint_query` spec is structural — run it; if the taint engine also degrades,
  the **negative-control test is the load-bearing proof** that the monopoly is enforced.

## Non-goals (later phases)
Fitness proxies + calibration (P16); dependency-tracking build-up + gene elimination (P16); crawl
coordinator wiring + scored frontier (P17); enriched `AttackSurface` into detect (P17); Tier-5
browser sidecar (P19); file-upload/multipart (deferred v4).
