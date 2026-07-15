---
author: architect
responsible: architect
kind: research-synthesis
milestone: v3.0 — Evolutionary Crawl (paper-grounded, coverage-feedback exploration)
grounding: HIGH (synthesized in-band from four cited research candidates; source claims graded in each)
parent_artifacts:
  - .planning/research/v3-STACK.md
  - .planning/research/v3-METHOD.md
  - .planning/research/v3-ARCH.md
  - .planning/research/v3-PITFALLS.md
  - .planning/reference/paper/2025-366-paper.pdf
---

# v3.0 Research — SUMMARY (synthesis of STACK / METHOD / ARCH / PITFALLS)

## Headline

v3.0 brings the NDSS 2025 **EvoCrawl** paper's core contribution — an **evolutionary/genetic
search over sequences of web interactions**, guided by a fitness function, to reach deeper
server-side state — into the Rust product under the locked **hybrid substrate** + **black-box
fitness** decisions. The research verdict: **this is buildable with ZERO new crates in the
default single-static-musl build**, the GA algorithm is **fully faithful** to the paper even
without a browser, and the biggest honest gap is the paper's **grey-box form-submission reward**,
which we replace with an inferred black-box proxy. Full paper fidelity (real DOM genes,
execution-confirmed XSS) lives in the **opt-in Tier-5 sidecar**, isolated so it never touches
the default binary.

## Stack (v3-STACK) — near-zero new dependency surface

- **GA loop:** hand-rolled over `rand 0.9` + `rand_chacha 0.9` — **both already in `Cargo.lock`**.
  Reject `genevo`/`oxigen` (stale) and `radiate` (paradigm mismatch): the paper's ESM explores
  *many* solutions with concat-crossover + dependency-ordered mutation + gene-elimination, not a
  single-optimum GA.
- **Determinism:** seed `rand_chacha::ChaCha8Rng` directly (`StdRng` is documented non-portable).
  Derive per-task sub-seeds from the root RNG for order-independent parallel eval.
- **Black-box fitness:** no new HTTP client. Only change is to **retain response headers + final
  URL** in the harness result (currently status+body only).
- **Sidecar (opt-in only):** `chromiumoxide 0.9` (CDP) or `thirtyfour 0.37` (rustls) in a
  **separate `[[bin]]`/feature-gated crate** the core never depends on. **Landmine:** `fantoccini`
  default features pull OpenSSL. CI gate: fail if any browser/openssl/native-tls/`*-sys` crate
  appears in the default+musl tree.

## Method fidelity (v3-METHOD) — honest FAITHFUL vs APPROXIMATED ledger

**FAITHFUL in the default path** (write as "implements the paper's X"): the GA data model
(gene = element+action, chromosome, population), crossover, mutation, random combination;
dependency **enforcement** and **gene elimination** (navigation-pruning); input-value heuristics
(`value`/`placeholder`/URL/email) with unique per-input tags; the `R_fill` reward (filled inputs +
uploads = client-side counts); the IDOR cross-identity differential-replay decision procedure;
PM↔ESM URL exchange.

**APPROXIMATED in the default path** (write as "black-box proxy for the paper's X"):
- **`R_submit`** — inferred form submission (POST→3xx / success-indicator / created-surface),
  **not** the paper's DB-binlog confirmation. **The single biggest fidelity gap** and the paper's
  dominant reward (w1=40).
- Triggered-JS-events (w4) & invisible-element penalty (w5) — QuickJS/reachability proxies.
- Dependency-tracking *input* (reveal-map from QuickJS side-effects, not a real DOM mutation stream).
- Coverage/state signal — `R_surface` + `R_state` (response-novelty) proxies for the banned line-coverage.
- XSS oracle — structural re-parse (injectability, **not** execution).

**FAITHFUL only with the opt-in sidecar:** real DOM events, true visibility, real MutationObserver
dependency tracking, **execution-confirmed XSS** (the paper's XVD).

**Black-box proxy rewards to implement (5):** `R_submit` (inferred submission, dominant),
`R_fill` (filled inputs + uploads, exact), `R_surface` (new URLs/endpoints/params/forms),
`R_state` (response-novelty vs baseline; dedup via `idor::normalize` UUID/epoch/CSRF stripping +
shingling), `P_invalid` (interacting with an unreachable element → penalty). Only **BlackWidow**
and **Enemy of the State** among related tools are black-box; both derive signal from observable
response/graph deltas — validating these proxies. webfuzz/BackREST/Witcher are grey-box → OOS.

**Detectors = WIRING, not new engines.** Evo-discovered surface feeds the shipped **v2 XSS + IDOR
detectors unchanged** (`CandidateExtractor` already mines `pages[]`/`forms[]`). Execution-XSS and a
true third IDOR identity ride the sidecar / are deferred.

**Weight vector:** paper Table I (40/20/20/15/−2) disagrees with POC code (form=80/insert=20); the
paper calls weights tunable → treat as **seeded config**, cite the ratio not the literals.

## Architecture (v3-ARCH) — two seams onto shipped code

- **PM (macro) → the `crawl::crawl` + `frontier::Frontier` loop.** Frontier is today pure BFS FIFO
  (`frontier.rs:60`, `QueueItem` has no EVENT field). Hook: scored/priority pop (default score =
  insertion order so v1/v2 determinism holds when evo is off); callers confined to `crawl.rs`.
- **ESM (micro) → entirely new `src/evo/`** per-page inner search, run as a second `JoinSet` in the
  coordinator (async; it *sends*). No analogue today.
- **Genes' raw material (default):** `extract::extract_forms` → `surface::Form`/`Input` (primary) +
  Tier-4 `qjs::CapturedRequest`/`CapturedRoute` (replayable HTTP genes). **Critical gap:** Tier-4
  stubs the DOM (`qjs.rs:288`) — no real click/typeText/MutationObserver → faithful DOM genes need
  the sidecar.
- **Detector seam (ENGINE-04a preserved):** evo is **live exploration** (the paper's crawler), not
  a detector; it emits a **frozen enriched `AttackSurface`** (additive serde) that `detect::run_scan`
  consumes **byte-for-byte unchanged**. Evo forms auto-become XSS/IDOR candidates for free.
- **Evo egress must inherit the send-monopoly gate chain** (`scope→method→destructive→budget→rate`)
  — the paper's headline is POSTing forms 5× more, i.e. state-mutating egress that did not exist in
  v1 crawl. Lift/share `detect::harness` gates; POST default-deny with an `--evo-submit-forms`
  opt-in; destructive-URL blocklist always on.
- **Sidecar = an `Executor` trait impl** (peer of the in-process `DefaultExecutor`), out-of-process,
  feature-gated `[[bin]]`, never linked into the default binary.

**Build order (dependency-ordered):** A (contract: gene model + `Executor` trait + fitness skeleton
+ seeded-RNG plumbing) → B1 GA loop / B2 DefaultExecutor+gates / B3 fitness / B4 deps+elimination
(∥) → C frontier + coordinator wiring → D sidecar (∥ with C) → E integration/CLI/detector-wiring +
determinism tests. Critical path A→B1→C→E; sidecar (D) is off-critical-path.

## Pitfalls (v3-PITFALLS) — the landmines

1. **Determinism vs stochastic search (P0):** seed threaded everywhere + sorted-generation barrier
   to beat tokio scheduling nondeterminism; fixed seed → identical decision log (testable).
2. **Search-space explosion:** dependency tracking + gene elimination + the v2 injection budget bound it.
3. **Black-box fitness noise / false submission signals:** `R_submit` is error-prone (FP: 200 that
   discarded input; FN: XHR-only submit) — mitigate with canary-echo + redirect/status heuristics +
   response-diff baselines (reuse v2 IDOR similarity). **Calibrate on ≥2 apps early.**
4. **Sidecar breaking the single-binary invariant:** feature-gated separate bin + CI `ldd`/dep-tree gate.
5. **Safety under high-throughput evo:** every evo request through the send-monopoly gates; never
   auto-submit destructive forms (SEC-04). The evo tool amplifies volume → gates are MORE load-bearing.
6. **Paper-specific traps:** seed/URL redundancy, false dependency inference, token-in-URL sessions,
   fitness-weight brittleness (→ seeded config).

Most safety/determinism/single-binary properties are **inherited** from the shipped v2 harness +
`idor.rs` similarity/normalize — not re-derived.

## Honest-claims guardrail

**Do NOT promise the paper's headline 59% coverage / 5× form submission** — those are grey-box,
measured on instrumented targets over 24h. v3's honest claim: *"paper-grounded evolutionary
sequence search with black-box proxy fitness; faithful DOM search + execution XSS via the opt-in
sidecar."* Every run/finding must **self-label fidelity** (`submission: inferred`, `xss: structural`).

## Key open questions carried into planning

- `R_submit` proxy precision — needs an empirical calibration (phase 15) against manually-observed
  ground truth (can't read the DB).
- Default-path benefit ceiling without a renderer — settle with an **EvoCrawl-nodt-style ablation**
  (paper §V-D) as a verification tool.
- Frontier augment-vs-replace; share-vs-duplicate the harness gate chain; evo-submit default —
  design decisions for the plan phase.
