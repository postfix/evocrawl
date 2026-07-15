# Roadmap: EvoCrawl (Rust) — v3.0 Evolutionary Crawl (paper-grounded)

## Overview

Bring the NDSS 2025 **EvoCrawl** paper's core contribution — **evolutionary/genetic search over
sequences of web interactions, guided by a fitness function** — into the shipped v1/v2 product,
under the locked **hybrid substrate** (single-static default + opt-in Tier-5 browser sidecar) and
**black-box fitness** decisions.

**Risk-first ordering.** Phase 14 builds the stochastic core in isolation (against a stub executor)
so determinism is nailed before it touches the live crawl. Phase 15 lands the no-browser executor +
the two required harness extensions (multi-field submit; retained headers/final-URL) behind the
reused send-monopoly gates, and stands up the evo send-monopoly SMTC spec the *moment* egress exists.
Phase 16 adds the highest-risk piece — the black-box fitness proxies (esp. the *inferred* submission
reward) — as a real calibration **gate** with canary-echo and a fallback. Phase 17 wires the engine
into the crawl coordinator and answers the make-or-break value question (deeper-than-BFS, quantified,
with a mini nodt ablation). Phase 18 harvests the payoff — evo surface into the shipped v2 XSS/IDOR
detectors, honest fidelity labelling. Phase 19 is the differentiator (opt-in Tier-5 sidecar),
structurally isolated so it can slip without blocking the default milestone. Phase 20 ships it.

> Grounded in `.planning/research/v3-SUMMARY.md` (+ `v3-METHOD/ARCH/STACK/PITFALLS.md`) and the paper
> `.planning/reference/paper/2025-366-paper.pdf` (§III–IV).
>
> **Incorporates the independent roadmap red-team** (`.planning/ROADMAP-REDTEAM.md`, verdict
> SHIP-WITH-CHANGES). Folded: `HarnessResult` header/final-URL extension scheduled explicitly
> (BLOCKER-1); a NEW multi-field-submit harness method + evo send-monopoly spec in the egress phase,
> not at release (BLOCKER-2 / MAJOR-2); gate-denied-submission = NEUTRAL fitness contract (BLOCKER-3);
> Phase 15 split into egress (15) and fitness/calibration (16) (MAJOR-8); fixtures moved to the phases
> that need them (MAJOR-1); determinism scoped to canned responses + coordinator barrier (MAJOR-6) +
> fixture-state reset (MAJOR-7); canary-echo + a real calibration pass-bar/fallback (MAJOR-4);
> down-weighted default `R_submit` (MAJOR-5); sidecar as a separate crate + concrete CI gate +
> negative control (MAJOR-9); Phase-19 depends-on corrected (MAJOR-3); value gate + mini nodt ablation
> pulled into Phase 17 (MAJOR-10); uploads scoped out (MAJOR-11); evo/detect budget arbitration
> (MAJOR-12); EVO-08 split 08a/08b (MINOR-1); content-dedup + token-in-URL note (MINOR-2/3);
> extended fidelity-label vocabulary + docs guard (MINOR-4).

## Standing invariants (verified EVERY phase)

- **Single static binary:** the default-feature `x86_64-unknown-linux-musl` build stays fully static
  (`ldd` → "not a dynamic executable"); no new C/OpenSSL/native-tls/`*-sys`/browser dep enters the
  **default** tree. The Tier-5 sidecar is a **separate `evocrawl-sidecar` crate** (Phase 19).
- **rustls only** in the default tree. Landmine: `fantoccini` default features pull OpenSSL — sidecar
  crates must be `default-features=false` + rustls and quarantined.
- **Deterministic tests + seeded search:** no phase adds a network-dependent/flaky test; from Phase 14
  on, a fixed seed **+ canned responses** → an identical evo decision log (live runs are best-effort
  replayable via the logged seed, not bit-reproducible).
- **Send-monopoly extends to evo (from Phase 15 onward):** every evo request funnels through the shared
  `scope → method → destructive → budget → rate` gate chain; a gate-denied submission is a NEUTRAL
  fitness outcome (never rewarded/penalized, never in the dependency map). The whole-crate SMTC spec
  covering `evo::` egress + its negative control lands in **Phase 15** and is re-run every phase.
- **Two-pass seam (ENGINE-04a) preserved:** evo is live *exploration*; it emits a **frozen, additively
  enriched `AttackSurface`** that `detect::run_scan` consumes byte-for-byte unchanged.

## Phases

- [x] **Phase 14: Evo foundation & GA core** - gene/sequence/population model + faithful GA operators over an abstract `Executor`, seeded ChaCha RNG; runs against a stub executor, deterministic + network-free. Isolates the stochastic core. **(Complete `d239785`: src/evo/, 23 new tests, ldd-clean, zero dep growth.)**
- [x] **Phase 15: Default executor, guarded multi-field egress & harness extensions** - no-browser `DefaultExecutor` (genes from forms + Tier-4 captures; value heuristics); NEW shared `Harness` multi-field form-submit method + `HarnessResult` header/final-URL retention; POST default-deny + `--evo-submit-forms`; gate-denied=NEUTRAL; `--evo-max-requests` sub-ceiling; evo send-monopoly SMTC spec + negative control. **(Complete `6713f4c`: async Executor, submit_form_multi, DefaultExecutor, 176 tests, ldd-clean, zero dep growth.)**
- [x] **Phase 16: Black-box fitness, R_submit calibration gate & dependency tracking** - five proxy rewards (canary-echo primary for `R_submit`); down-weighted defaults; quantitative calibration gate + fallback on ≥2 fixture apps; dependency tracking + gene elimination. **(Complete `b132115`: precision 0.750<0.80 → fallback engaged; ObservedRevealMap + gene-elim; 189 tests, ldd-clean.)**
- [x] **Phase 17: Crawl integration — scored frontier, enriched surface & value gate** - scored frontier (default insertion order) + ESM in the coordinator (barriered for determinism) + content-deduped URL feedback; `crawl --evo` reaches deeper state than BFS (quantified value gate + mini nodt ablation); frozen enriched `AttackSurface` → `run_scan` unchanged. **(Complete `7dc51eb`: value gate reaches evo-only /deep; nodt multi-step delta=1 validates dep-tracking; 199 tests, ldd-clean, evo-off byte-identical.)**
- [x] **Phase 18: Detector wiring, CLI & honest output** - evo surface finds XSS+IDOR on evo-only-reachable forms via the shipped v2 detectors (no detector changes); CLI/config; fidelity self-labelling (all proxies) + docs guard. **(Complete `6df3a47`: evo-only XSS /report CWE-79 + IDOR /record/{id} CWE-639 via unchanged detectors; report-layer fidelity; docs guard fireable; 206 tests. Juice Shop out-of-band 0 findings — SPA needs the P19 sidecar.)**
- [x] **Phase 19: Opt-in Tier-5 browser sidecar** - separate-crate out-of-process `SidecarExecutor` (faithful DOM genes + MutationObserver deps + execution XSS); hard CI gate keeps the default musl build browser/OpenSSL-free (with negative control). **(Complete `9438025`: chromiumoxide sidecar crate; execution-XSS REAL via Chrome; isolation gate + negative control fire; default graph clean; 215 tests.)**
- [x] **Phase 20: Release, determinism suite & hardening** - full deterministic network-free suite incl. nodt ablation + fixture-state reset/canned responses; send-monopoly spec hardened; reproducible static musl release; docs. **(Complete `5779795`: hardened send-monopoly + high-throughput gate; full nodt ablation; reproducible static musl release + separate sidecar artifact; 221/233 tests. Milestone CLOSE: security review PASS, MILESTONE-AUDIT PASS.)**

## Phase Details

### Phase 14: Evo foundation & GA core
**Goal**: The stochastic engine + its shared contract, built and proven in isolation before it
touches the live crawl — the paper's genetic representation + operators, deterministic under a seed.
**Depends on**: Nothing (first v3 phase) — establishes the `Executor`/`Gene`/fitness contract every
later phase builds against; this is the non-delegable foundation contract.
**Requirements**: EVO-01, EVO-02, EVO-03
**Success Criteria**:
  1. `evo::Gene {element, action, value}`, `Sequence` (submit genes last), `Population` model exist; the GA runs over an **abstract `Executor` trait** (a stub/echo executor mirrors `detect::test_detector::EchoDetector`) — no backend yet (EVO-01)
  2. Crossover (concat high-fitness parents), mutation (dependency-ordered), random combination per paper §III-B, unit-tested for the documented shapes (EVO-02)
  3. **Determinism (scoped):** with a fixed seed **and canned/stub responses**, the sequence/decision log is byte-identical across runs — a regression test asserts it; RNG is seeded `ChaCha` (portable, not `StdRng`) threaded through config, with a sorted-generation barrier. The requirement documents that **live runs are replayable-via-seed best-effort, not bit-reproducible** (EVO-03, RT:MAJOR-6)
  4. Standing invariants hold
**Plans**: TBD

### Phase 15: Default executor, guarded multi-field egress & harness extensions
**Goal**: The no-browser executor and the safe egress path it needs — multi-field form-fill/submit
through the send monopoly, with the harness signal-retention and the automated safety spec that
every later evo phase relies on. (No fitness yet — that is Phase 16.)
**Depends on**: Phase 14 (the `Executor` contract).
**Requirements**: EVO-04, EVO-09
**Success Criteria**:
  1. A `DefaultExecutor` builds genes from `surface::Form`/`Input` + Tier-4 `qjs` captured requests and generates input values via the paper's `value`/`placeholder`/URL/email heuristics with unique per-input tags (EVO-04)
  2. **Harness extensions (both required, both here):** a NEW shared `Harness` method for **multi-field form-fill + submit** (the existing single-locus `inject` cannot express it), and `HarnessResult` extended to retain response **headers** (`Location`/`Set-Cookie`/`Content-Type`/`Content-Length`) + **final/redirect URL** — verified by unit tests (EVO-04, RT:BLOCKER-1/BLOCKER-2)
  3. **Every** evo request funnels through the shared gate chain (`scope → method → destructive → budget → rate`); POST/form-submission is **default-deny** behind `--evo-submit-forms`; destructive-URL blocklist always on — tested with a scope refusal, a destructive-URL denial, and a default POST denial (EVO-09)
  4. **Gate-denied submission = NEUTRAL fitness outcome:** a negative-control test offers a destructive form → **no request is sent AND fitness is unchanged/neutral**, and the denial never feeds the dependency map (EVO-09, RT:BLOCKER-3)
  5. Evo has a **distinct `--evo-max-requests` sub-ceiling** (separate from the detect budget) so it cannot starve the detection pass; both ceilings logged in the run header (EVO-09, RT:MAJOR-12)
  6. The **send-monopoly whole-crate SMTC spec is extended to `evo::` egress in THIS phase** and passes, and is shown to **fail on a deliberate bypass** (negative control); re-run every subsequent phase (EVO-09, RT:BLOCKER-2/MAJOR-2)
  7. Standing invariants incl. seeded determinism hold
**Plan note (decision to settle)**: share vs duplicate the `detect::harness` gate module for evo egress
— "reuse" = same gate module + same gate order, NOT the same single-locus API surface.
**Plans**: TBD

### Phase 16: Black-box fitness, R_submit calibration gate & dependency tracking
**Goal**: The milestone's highest-risk piece, isolated — honest black-box fitness with a real
calibration gate, plus the paper's #1 coverage lever (dependency tracking + gene elimination).
**Depends on**: Phase 15 (a working guarded executor + retained response signals).
**Requirements**: EVO-05, EVO-06
**Success Criteria**:
  1. Fitness computes five black-box proxies: `R_submit` (**primary signal = canary-echo** — a high-entropy per-input marker reflected post-submit, matched as a **full token** not a substring; plus POST→3xx / success-indicator / created-surface), `R_fill` (filled inputs; **uploads out of scope**, RT:MAJOR-11), `R_surface`, `R_state` (novelty deduped via `idor::normalize`), `P_invalid` (EVO-05)
  2. **Default weights down-weight `R_submit`** relative to `R_surface`/`R_state` — they do NOT blindly mirror the paper's w1=40 (our submission proxy is the noisiest signal); documented decision, seeded config (EVO-05, RT:MAJOR-5)
  3. **`R_submit` calibration is a GATE, not a measurement:** run on **≥2 fixture apps** (built here) against manually-observed ground truth, with a **quantitative pass bar (precision ≥ target)** and an explicit **fallback** — if the bar isn't met, `R_submit` is down-weighted/gated and `R_surface`+`R_state` carry the search; FP/FN modes documented; results labelled *inferred* (EVO-05, RT:MAJOR-4)
  4. Dependency tracking builds a reveal-map driving dependency-ordered mutation; **gene elimination** removes navigating genes (recording the URL to the frontier) — unit-verified (EVO-06)
  5. Standing invariants incl. evo send-monopoly spec + seeded determinism hold
**Plans**: TBD

### Phase 17: Crawl integration — scored frontier, enriched surface & value gate
**Goal**: Wire the ESM into the live crawl (the paper's PM↔ESM interplay), prove it reaches deeper
state than BFS **as a quantified gate**, and emit the detector-ready enriched surface.
**Depends on**: Phase 16 (a working, calibrated fitness).
**Requirements**: EVO-07, EVO-08a
**Success Criteria**:
  1. The frontier gains scored ordering (default = insertion order, so v1/v2 behavior + determinism are unchanged when evo is off); the per-page ESM runs in the coordinator (a second `JoinSet`, async, rate-gated); ESM-discovered URLs feed back via `crawl::enqueue_candidate`, **content-deduped via `idor::normalize`** before enqueue (EVO-07, RT:MINOR-3)
  2. **Coordinator determinism:** with a fixed seed + canned responses, the enriched surface AND frontier order are byte-identical — each generation's ESM outputs are buffered, sorted by a stable key, then enqueued (the barrier extends to the coordinator, not just the in-page GA) (EVO-07, RT:MAJOR-6)
  3. **Value gate (make-or-break, quantified):** a `crawl --evo` run against a **dependency-gated / multi-step-form fixture (built here)** reaches server-side state that plain BFS does NOT — demonstrated by a surface diff — AND a **mini dependency-tracking-on/off ablation** runs here so a "default-path evo ≈ BFS" result redirects effort to the sidecar now, not at release (EVO-07, RT:MAJOR-1/MAJOR-10)
  4. Evo emits a **frozen, additively-enriched `AttackSurface`** (evo provenance; serde back-compatible) that round-trips and that `detect::run_scan` consumes byte-for-byte unchanged (EVO-08a)
  5. Known-token-in-URL apps may yield some invalid seeds — documented limitation (RT:MINOR-2); standing invariants hold
**Plan note (decision to settle)**: frontier *augment* (ESM pushes seeds into FIFO) vs *replace*
(scored priority pop) — blast radius confined to `crawl.rs`/`frontier.rs`.
**Plans**: TBD

### Phase 18: Detector wiring, CLI & honest output
**Goal**: Harvest the payoff — the v2 XSS/IDOR detectors find bugs on evo-only-reachable surface —
plus the operator CLI and honest fidelity labelling.
**Depends on**: Phase 17 (enriched surface emitted).
**Requirements**: EVO-08b, EVO-11, OUT-06
**Success Criteria**:
  1. An end-to-end run (`crawl --evo` → `scan`) reports an XSS **and** an IDOR finding on a form/endpoint **only reachable via an evolved interaction sequence** — proving the wiring via the existing `CandidateExtractor` with **no detector-engine changes** (EVO-08b)
  2. The CLI/config exposes `--evo`, seed, generations, sequence length, `--evo-submit-forms`, `--evo-max-requests`; documented (EVO-11)
  3. Every evo run + evo-derived finding **self-labels fidelity** in JSON + summary, with the vocabulary marking **all** proxy-derived signals as observed/inferred (`submission: inferred`, `xss: structural|execution`, `state/surface: observed`) — test-asserted; plus a **docs guard** so prose never restates the paper's grey-box headline numbers (OUT-06, RT:MINOR-4)
  4. Standing invariants hold
**Plans**: TBD

### Phase 19: Opt-in Tier-5 browser sidecar
**Goal**: The differentiator and the faithful path to the paper — a real browser, out-of-process,
opt-in, that unlocks DOM-interaction genes + execution-confirmed XSS without touching the default binary.
**Depends on**: **Phase 14 for the `Executor` trait** (plumbing parallelizable after 14); **Phase 15
for the executor pattern and Phase 17 for the labelled end-to-end demo** (acceptance) (RT:MAJOR-3).
May slip without blocking the default milestone; must land before Phase 20 if it ships this milestone.
**Requirements**: EVO-10, BUILD-06
**Success Criteria**:
  1. A `SidecarExecutor` (IPC to a **separate `evocrawl-sidecar` crate** browser worker, RT:MAJOR-9) implements the same `Executor` trait; with `--sidecar`, evo drives faithful DOM-interaction genes (click/typeText/JS events), real MutationObserver-based dependency tracking, and **execution-confirmed XSS** on a JS-heavy fixture the default path can only mark `structural` (EVO-10)
  2. **Isolation invariant (hard CI gate):** the default `x86_64-unknown-linux-musl` build with default features is `ldd`-clean ("not a dynamic executable") AND `cargo tree` shows **zero** browser/OpenSSL/native-tls/`*-sys` in the default graph; the sidecar crate is a physically-disjoint dependency graph the default binary never lists; a **negative control** (temporarily add a browser dep to the default graph) makes CI fail (BUILD-06, RT:MAJOR-9)
  3. Sidecar egress respects scope/rate/destructive policy (client-side instrumentation is ours, not the target's)
  4. Standing invariants hold for the default build
**Plan note**: sidecar engine choice (WPE-WebKit/JSC vs Servo vs CDP-driven Chromium via
`chromiumoxide`/`thirtyfour`) is a design fork to resolve at plan time (`v3-STACK.md`).
**Plans**: TBD

### Phase 20: Release, determinism suite & hardening
**Goal**: Ship it — the full deterministic suite, the hardened evo send-monopoly spec, a reproducible
static release, and docs.
**Depends on**: Phase 18 (+ 19 if the sidecar ships this milestone).
**Requirements**: SEC-05, BUILD-07
**Success Criteria**:
  1. The **send-monopoly** whole-crate SMTC spec (introduced Phase 15) is hardened and re-run against final code — fails if any `evo::` symbol reaches request-send outside the shared gate module, proven fireable by a negative control; a test shows scope/rate/destructive/budget hold under **high-throughput evo** (SEC-05)
  2. A deterministic, network-free suite passes end to end — seeded GA unit tests + integration against the bundled server extended with dependency-gated/multi-step fixtures — **including a full EvoCrawl-nodt ablation**; because evo mutates state, integration **resets fixture state per run OR drives evo off canned/recorded responses** (BUILD-07, RT:MAJOR-7)
  3. The release build produces a stripped **single static musl binary** (`ldd` clean, `Cargo.lock` audited, no new default C/TLS/browser dep); the optional Tier-5 sidecar builds as a separate artifact (BUILD-06/07)
  4. User + contributor docs updated for evolutionary crawling (`--evo`, seed/generations, `--evo-submit-forms`, `--evo-max-requests`, `--sidecar`, honest-fidelity notes)
**Plans**: TBD

## Progress

**Execution Order:** 14 → 15 → 16 → 17 → 18 → 20, with **19 (sidecar) parallelizable after 14** for
plumbing (acceptance needs 15/17), landing before 20 if it ships. Critical path: 14 → 15 → 16 → 17 →
18 → 20.

| Phase | Plans Complete | Status | Completed |
|-------|----------------|--------|-----------|
| 14. Evo foundation & GA core | 1/1 | Complete | 2026-07-15 |
| 15. Default executor, guarded egress & harness extensions | 1/1 | Complete | 2026-07-15 |
| 16. Black-box fitness, calibration gate & dependency tracking | 1/1 | Complete | 2026-07-15 |
| 17. Crawl integration — scored frontier, enriched surface & value gate | 1/1 | Complete | 2026-07-15 |
| 18. Detector wiring, CLI & honest output | 1/1 | Complete | 2026-07-15 |
| 19. Opt-in Tier-5 browser sidecar | 1/1 | Complete | 2026-07-15 |
| 20. Release, determinism suite & hardening | 1/1 | Complete | 2026-07-15 |

## Requirement → Phase traceability

| Phase | Requirements |
|---|---|
| 14 | EVO-01, EVO-02, EVO-03 |
| 15 | EVO-04, EVO-09 |
| 16 | EVO-05, EVO-06 |
| 17 | EVO-07, EVO-08a |
| 18 | EVO-08b, EVO-11, OUT-06 |
| 19 | EVO-10, BUILD-06 |
| 20 | SEC-05, BUILD-07 |

_All 16 v3.0 requirements mapped (EVO 12, OUT 1, SEC 1, BUILD 2). Coverage: 100%._

## Records

```yaml
decision:
  id: decision/v3-hybrid-substrate
  subject_ref: .planning/ROADMAP.md
  statement: "v3.0 evolutionary-crawl substrate + fitness strategy."
  author: architect
  chosen: "Hybrid substrate: single-static-musl default (evo over HTTP + Tier-4 QuickJS interaction sequences) + opt-in out-of-process Tier-5 browser sidecar (separate crate) for faithful DOM search + execution XSS; black-box fitness proxies only (no target instrumentation)."
  why: "The NDSS 2025 EvoCrawl paper is intrinsically browser-driven (TestCafe/rrweb) + grey-box (DB-binlog submission reward, Xdebug/Coverband coverage); the hybrid preserves the locked single-static-binary deployability by default while making the faithful DOM search + execution XSS available via the opt-in sidecar; black-box fitness keeps it a general-purpose scanner."
  status: locked
  dependency_scope: cross_role
  rejected_alternatives:
    - {alternative: "Faithful browser adoption; relax the single-binary invariant", reason: "Breaks the locked deployability guarantee for every user"}
    - {alternative: "Ideas-only, no browser ever", reason: "Least faithful; drops the DOM/JS-event core the paper's contribution rests on"}
  record_author: architect
  accountable_owner: architect
```

```yaml
gate_result:
  kind: design_gate
  id: gate/v3-roadmap-redteam
  gates_subject: .planning/ROADMAP.md
  evaluator: V3RoadmapRedTeam
  verdict: pass_with_debt
  status: accepted
  method: [independent-adversarial-premortem]
  remediation_owner: architect
  pass_with_debt_details:
    acceptance_basis: "All red-team findings folded into ROADMAP.md (phases 14-20) + REQUIREMENTS.md before planning; see .planning/ROADMAP-REDTEAM.md and the [RT:*] tags."
    accepted_debt:
      - "3 blockers folded: HarnessResult header/final-URL retention; new multi-field-submit method + evo send-monopoly spec in P15; gate-denied=neutral fitness contract"
      - "12 majors folded: fixtures pulled into P16/P17; R_submit calibration gate + canary-echo; determinism scoped to canned responses + coordinator barrier + fixture reset; sidecar as separate crate + CI negative control; value gate + nodt ablation in P17; evo/detect budget arbitration"
      - "4 minors folded: EVO-08 split 08a/08b; content-dedup; token-in-URL note; extended fidelity-label vocab + docs guard"
  record_author: architect
  accountable_owner: architect
```
