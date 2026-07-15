# Requirements: EvoCrawl (Rust) — v3.0 Evolutionary Crawl (paper-grounded)

Milestone type: **brownfield build** on the shipped v1.0 + v2.0 foundation. Bring the NDSS 2025
**EvoCrawl** paper's core contribution — **evolutionary/genetic search over sequences of web
interactions, guided by a fitness function** — into the product, under two locked co-driver
decisions:

1. **Hybrid substrate.** The DEFAULT build stays ONE static `x86_64-unknown-linux-musl` binary
   (evo over HTTP-form + Tier-4 bounded-QuickJS interaction sequences, no browser). An **opt-in
   Tier-5 browser sidecar** (out-of-process, isolated crate, never linked into the default binary)
   unlocks the paper's faithful DOM-interaction search + execution-confirmed XSS.
2. **Black-box fitness only.** NEVER instrument the target. The paper's grey-box signals
   (DB-binlog form-submission reward, Xdebug/Coverband coverage) are OUT OF SCOPE; we use
   observable black-box proxies and label results honestly.

Every requirement is **testable** and behavior-centric. Design is grounded in
`.planning/research/v3-SUMMARY.md` (+ per-dimension files) and the paper
`.planning/reference/paper/2025-366-paper.pdf` (§III–IV). **The independent red-team
(`.planning/ROADMAP-REDTEAM.md`, verdict SHIP-WITH-CHANGES) is folded in** — see the `[RT:…]` tags.

REQ-ID format: `CATEGORY-NN`. **New** category: EVO. **Extended** from v1/v2: OUT, SEC, BUILD.

> **v1.0 (27 reqs) + v2.0 (23 reqs) — all VALIDATED and SHIPPED.** See `.planning/MILESTONE-AUDIT.md`
> and `MILESTONES.md`. Not re-listed here.

## v3.0 Requirements

### EVO — Evolutionary search engine (paper §III)

- [ ] **EVO-01**: The engine models the paper's genetic representation — **gene = (element, action)
  pair**, **chromosome = ordered gene sequence** (submit genes last), **population = {sequence,
  fitness}** — over an abstract `Executor` trait so the same GA drives both the default and sidecar
  backends.
- [ ] **EVO-02**: Sequence generation implements the paper's operators faithfully — **crossover**
  (concat high-fitness parents), **mutation** (dependency-ordered), **random combination** — and is
  unit-tested for the documented shapes. The GA algorithm is FAITHFUL to the paper in both paths.
- [ ] **EVO-03**: The stochastic search is **deterministic under a fixed seed AND fixed/canned
  responses** — a given seed + canned responses yields a byte-identical sequence/decision log — so
  v1/v2's network-free deterministic suite extends to the engine. Live runs are **replayable-after-
  the-fact via the logged seed (best-effort), not bit-reproducible**, and this limit is documented.
  Seeded `ChaCha` RNG (portable) threaded through config; sorted-generation barrier neutralizes
  scheduling nondeterminism. `[RT:MAJOR-6 — scope to canned responses; document live-run limit]`
- [ ] **EVO-04**: A no-browser **DefaultExecutor** builds genes from the v1/v2 surface (HTML
  `Form`/`Input` + Tier-4 `qjs` captured requests), generates input values via the paper's heuristics
  (`value`/`placeholder`, URL/email keyword inference, else a unique-tagged `esm{i}` default), and
  evaluates a sequence by issuing real HTTP requests. **This requires two harness extensions inside
  the send monopoly, both scheduled in this phase:** (a) a NEW shared `Harness` method for
  **multi-field form-fill + submit** (existing `inject` is single-locus only) `[RT:BLOCKER-2]`; and
  (b) extend `HarnessResult` to retain response **headers** (typed subset: `Location`, `Set-Cookie`,
  `Content-Type`, `Content-Length`) + **final/redirect URL** — the signals `R_submit`/`R_state` need,
  which the current struct discards `[RT:BLOCKER-1]`.
- [ ] **EVO-09**: **Every** evo-driven request funnels through the shared **send-monopoly gate chain**
  (`scope → method → destructive → budget → rate`) in the harness. Form submission (POST) is
  **default-deny** behind an explicit `--evo-submit-forms`; the destructive-URL blocklist is always
  enforced; evo never auto-submits destructive forms (SEC-04 holds). A **gate-denied submission**
  (destructive / out-of-scope / budget-exhausted) is a **distinct NEUTRAL fitness outcome — never
  rewarded, never penalized as mis-ordering, and never fed into the dependency map** (proven by a
  negative-control test: a destructive form is offered → no request sent AND fitness unchanged)
  `[RT:BLOCKER-3]`. Evo gets a **distinct `--evo-max-requests` sub-ceiling** so it cannot starve the
  detection pass `[RT:MAJOR-12]`. The **send-monopoly SMTC spec is extended to `evo::` egress in this
  phase** (the moment the new egress method lands), with a negative control `[RT:BLOCKER-2/MAJOR-2]`.
- [ ] **EVO-05**: Fitness uses **black-box proxy rewards only** (no target instrumentation):
  `R_submit` (**inferred** submission — **primary signal = canary-echo**, a high-entropy per-input
  marker reflected in the post-submit response with a **full-token** match, POC LANDMINE #34;
  plus POST→3xx / success-indicator / created-surface) `[RT:MAJOR-4]`; `R_fill` (filled inputs;
  **file uploads are OUT OF SCOPE for v3** — no multipart send path, deferred `[RT:MAJOR-11]`);
  `R_surface` (new URLs/endpoints/params/forms); `R_state` (response-novelty vs baseline, deduped via
  `idor::normalize`); `P_invalid` (interacting with an unreachable element). Weights are **seeded
  config whose DEFAULTS down-weight the noisy `R_submit` relative to `R_surface`/`R_state`** until
  calibration justifies otherwise — defaults do NOT blindly mirror the paper's w1=40 `[RT:MAJOR-5]`.
  **`R_submit` is calibrated on ≥2 fixture apps against manually-observed ground truth with a
  quantitative pass bar (precision ≥ target) AND an explicit fallback**: if the bar isn't met,
  `R_submit` is down-weighted/gated and `R_surface`+`R_state` carry the search. Results are always
  labelled *inferred* `[RT:MAJOR-4]`.
- [ ] **EVO-06**: The engine performs **dependency tracking + gene elimination** — it builds a
  reveal-map (which genes expose new elements) that drives dependency-ordered mutation, and a gene
  that navigates away is recorded to the frontier and **eliminated** from the current page's gene pool.
- [ ] **EVO-07**: The **Page-Collection ↔ ESM** interplay is wired into the crawl loop — a scored
  frontier (default = insertion order so v1/v2 behavior/determinism is unchanged when evo is off) +
  a per-page ESM in the coordinator, with ESM-discovered URLs fed back to the frontier and
  **content-deduped via `idor::normalize`** before enqueue (evo amplifies near-duplicate URLs)
  `[RT:MINOR-3]`. Determinism holds under fixed seed + canned responses — **the generation-sorted
  barrier extends to the coordinator's ESM `JoinSet`** (buffer each generation, sort by stable key,
  then enqueue) `[RT:MAJOR-6]`. Known-session-token-in-URL apps may yield some invalid seeds (paper
  §IV: "slows down, does not break") — documented `[RT:MINOR-2]`. **A `crawl --evo` run reaches
  deeper server-side state than plain BFS on a dependency-gated fixture — QUANTIFIED as a value gate,
  with a mini dependency-tracking-on/off ablation run HERE** so a "default-path evo ≈ BFS" outcome
  redirects effort to the sidecar early, not at release `[RT:MAJOR-10]`.
- [ ] **EVO-08a**: Evo emits a **frozen, additively-enriched `AttackSurface`** (new
  `pages[]`/`forms[]`/`discovered_endpoints[]` with evo provenance; serde back-compatible) that
  round-trips and that `detect::run_scan` consumes **byte-for-byte unchanged** (ENGINE-04a preserved).
- [ ] **EVO-08b**: An end-to-end run (`crawl --evo` → `scan`) reports an XSS **and** an IDOR finding
  on a form/endpoint **only reachable via an evolved interaction sequence** — proving the wiring via
  the existing `CandidateExtractor` with **no detector-engine changes** (v3 adds wiring, not detectors).
- [ ] **EVO-10**: An **opt-in Tier-5 browser sidecar** (out-of-process `Executor`) unlocks the paper's
  faithful behavior when present — DOM-interaction genes (click/typeText/JS events), real
  MutationObserver dependency tracking, and **execution-confirmed XSS** (the paper's XVD) — and is
  **never linked into or required by the default binary**.
- [ ] **EVO-11**: The CLI/config exposes evo controls mirroring the v1/v2 idiom: `--evo`, seed,
  generations, sequence length, `--evo-submit-forms`, `--evo-max-requests`, and `--sidecar`.

### OUT — Honest findings output (extends v1/v2 OUT)

- [ ] **OUT-06**: Every evo run + evo-derived finding **self-labels its fidelity** in JSON + summary.
  The label vocabulary marks **ALL proxy-derived signals as observed/inferred**, not only submission
  and XSS (e.g. `submission: inferred`, `xss: structural|execution`, `state/surface: observed`) so a
  reader never mistakes a proxy for server-truth `[RT:MINOR-4]`. A **docs guard** ensures prose/README
  never restate the paper's grey-box headline numbers (59% coverage / 5× form submission).

### SEC — Scanner safety under evolutionary exploration (extends v1/v2 SEC)

- [ ] **SEC-05**: The **send-monopoly whole-crate SMTC spec** (introduced for `evo::` egress in
  Phase 15, EVO-09) is **hardened and re-run**: it fails if any `evo::` symbol reaches request-send
  outside the shared gate module, is proven fireable by a negative control, and a test demonstrates
  scope/rate/destructive/budget guards hold under **high-throughput evo** (many sequences/requests).

### BUILD — Packaging & quality (extends v1/v2 BUILD)

- [ ] **BUILD-06**: The default `x86_64-unknown-linux-musl` build remains a **single static binary
  with ZERO browser / OpenSSL / native-tls / `*-sys` linkage**. The Tier-5 sidecar ships as a
  **separate `evocrawl-sidecar` crate** (workspace member) the default binary **never lists** — the
  physically-disjoint dependency graph, not a feature-gated `[[bin]]` in the core crate `[RT:MAJOR-9]`.
  A concrete CI gate enforces it: `ldd` = "not a dynamic executable" on the musl release **with
  default features**, plus `cargo tree` asserting zero browser/OpenSSL/native-tls/`*-sys` in the
  default graph, **with a negative control** (adding a browser dep to the default graph makes CI fail).
- [ ] **BUILD-07**: v3 has a **deterministic, network-free test suite** — seeded GA unit tests +
  integration against the bundled server extended with **dependency-gated / multi-step-form** fixtures
  — including a **full EvoCrawl-nodt ablation** (dependency tracking on/off) proving the mechanism
  earns its keep. Because evo **mutates server state**, the integration suite either **resets fixture
  state per run OR drives evo off canned/recorded responses** so runs are reproducible independent of
  the seed `[RT:MAJOR-7]`. The static musl release is reproducible. **Fixtures are built in the phases
  that first need them** (calibration apps in Phase 16, dependency-gated/multi-step in Phase 17); this
  phase only *extends* the suite `[RT:MAJOR-1]`.

## v4.0+ (Deferred — the product vision beyond this milestone)
- **Grey-box / instrumented lab-mode fitness** — the paper's true DB-binlog submission reward +
  Xdebug/Coverband coverage fitness + coverage-benchmark parity (requires instrumenting the target).
- **File-upload interaction / multipart submission** (the paper's w3 reward) — no send path in v3.
- **Cross-object IDOR** (object-enumeration BOLA; a genuine third same-privilege identity / userC).
- **Full live-DOM XSS taint** beyond the sidecar's execution oracle; blind XSS (out-of-band collaborator).
- **redb/persist resumable frontier** (durable seed queue; the POC used Kafka — dropped by single-binary).
- WAF-evasion / sanitizer-bypass payload evolution (the paper scopes this out); non-Linux targets;
  distributed/multi-node crawling.

## Out of Scope (v3.0, with reasoning)
- **Reading the target DB/binlog or requiring coverage instrumentation** — grey-box; banned. `R_submit`
  is *inferred* (canary-echo primary), honestly labelled. Lab-mode grey-box is v4.
- **A browser in the default build** — breaks single-static-musl; the sidecar is out-of-process + opt-in.
- **File uploads / multipart** — no send path; dropped from `R_fill`, deferred to v4 `[RT:MAJOR-11]`.
- **Kafka / external durable queue; redb resumable frontier** — single-binary constraint; deferred.
- **New XSS/IDOR detector engines** — v3 *wires* evo surface into the shipped v2 detectors;
  execution-XSS rides the opt-in sidecar. Cross-object IDOR deferred.
- **Promising the paper's headline coverage/submission numbers** — grey-box-measured; dishonest for black-box.

## Traceability

| REQ-ID | Phase |
|---|---|
| EVO-01, EVO-02, EVO-03 | 14 |
| EVO-04, EVO-09 | 15 |
| EVO-05, EVO-06 | 16 |
| EVO-07, EVO-08a | 17 |
| EVO-08b, EVO-11, OUT-06 | 18 |
| EVO-10, BUILD-06 | 19 |
| SEC-05, BUILD-07 | 20 |

_All 16 v3.0 requirements mapped (EVO 12 incl. the EVO-08a/08b split, OUT 1, SEC 1, BUILD 2). Coverage: 100%._
