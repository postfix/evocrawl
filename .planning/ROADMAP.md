# Roadmap: EvoCrawl (Rust) — v4.0 Durability & Deep Detection

## Overview

Burn down the v4 backlog on the shipped v1/v2/v3 product: make the crawler **durable** (redb
resumable frontier), the detection **deeper** (cross-object IDOR/BOLA + full live-DOM XSS taint),
and the interaction surface **wider** (file-upload/multipart) — under the three locked constraints
(single-static-musl default, send-monopoly, black-box fitness).

**North-star (adopted 2026-07-16).** v4.0 is the **first increment toward a unified evolutionary DAST
platform** — the vision in `docs/ideal_modern_dast_architecture_unified_evolutionary_v3.md`, adopted
as *directional north-star* (not as-written conformance contract) per the independent review
`docs/ideal_modern_dast_architecture_REVIEW.md` (3 converging red-team passes). IDOR/BOLA is not the
product's center; it is the **first campaign family** of a relational-authorization engine (§13) that
grows, alongside a widening set of per-class vulnerability oracles, over the post-v4 milestones charted
below. The eight adoption guardrails (browser/OAST/persistence stay opt-in; send-monopoly stays a
single chokepoint; every vuln family ships only with a real black-box oracle + honest coverage status;
the unified model is adopted one primitive at a time, never a big-bang rewrite; over-engineering
deferred until a finding earns it) govern every milestone after v4. v4.0's scope is unchanged by this
adoption — it already advances the spec (relational authz, wider interaction surface, durability).

**Risk-first ordering.** Phase 21 tackles the **highest correctness risk first** — cross-object BOLA,
whose public-resource false-positive mode is the EvoCrawl paper's own dominant failure (§V-C: phpBB
374/385 FPs) — as a detection-only extension reusing the gated `inject_as` primitive, so the FP-guard
design is proven before anything else. Phase 22 lands the **multipart send path** + restores the
paper's w3 upload reward. Phase 23 adds the orthogonal **durability infrastructure** (redb behind an
off-by-default feature + a `FrontierStore` seam). Phase 24 is the **differentiator** — full live-DOM
XSS taint in the opt-in Tier-5 sidecar — structurally isolated so it can slip without blocking the
default milestone. Phase 25 hardens (send-monopoly spec + determinism suite); Phase 26 surfaces the
findings honestly, cuts a reproducible release, and closes the milestone.

> Grounded in `.planning/research/v4/SUMMARY.md` (+ redb-frontier / bola-enum / multipart-upload /
> dom-taint) and the paper `.planning/reference/paper/2025-366-paper.pdf` (§III–V).
>
> **Incorporates the independent roadmap red-team** (`.planning/ROADMAP-REDTEAM.md`, verdict
> SHIP-WITH-CHANGES). Folded: banned-dep-**class** invariant wording so multipart's pure-Rust crates
> are compliant + testable (BLOCKER-1); userC noise-subtraction made structural — Firm/High only with
> userC, else Tentative (BLOCKER-2); BOLA enumeration gets a **reserved budget partition**, not a
> word (MAJOR-1); request-side taint marker channel on `SidecarRequest` (MAJOR-2); multipart-aware
> semantic `build_repr_request` (MAJOR-3); `persist`-gated serde derives so the default binary is
> unchanged (MAJOR-4); P22→P23 gene-enum coupling made explicit + `schema_version` auto-bump (MAJOR-5);
> fixture-state reset for the new upload write path (MAJOR-6); Phase 25 split into 25 (mechanical gates)
> + 26 (output/release/close) (MAJOR-7); MSRV de-risked (MINOR-1); SEC-05 reframed module-scoped +
> run-from-P22 (MINOR-2); taint coverage scope stated (MINOR-3); full-entropy marker-match FP rule
> (MINOR-4); numeric-suffix id scope settled (MINOR-5).

## Standing invariants (verified EVERY phase)

- **Single static binary, banned dependency CLASSES:** the default-feature `x86_64-unknown-linux-musl`
  build stays fully static (`ldd` → "not a dynamic executable") and gains **no C / OpenSSL / native-tls
  / `*-sys` / browser dependency**. `[RT:BLOCKER-1]` The invariant is a *class* ban, NOT a raw
  crate-count diff: the only permitted **new pure-Rust default additions** in v4 are reqwest-multipart's
  `mime` / `mime_guess` / `base64` (P22, enumerated + allowlisted). redb is an **off-by-default
  `persist` feature**; the sidecar (incl. DOM taint) is the **separate `evocrawl-sidecar` crate**.
  `cargo tree` asserts redb + browser/OpenSSL/native-tls/`*-sys` **absent** from the default graph.
- **Send-monopoly holds:** every new send path funnels through the shared `scope → method → destructive
  → budget → rate` gate chain. Multipart upload uses a new gated harness method **kept inside
  `harness.rs`** so the module-scoped send-monopoly SMTC spec auto-covers it `[RT:MINOR-2]`; BOLA
  enumeration reuses the gated `inject_as` (GET-only). No bypass; a gate-denied send is neutral.
- **Black-box only:** no target instrumentation. Page-JS taint hooks run in *our* browser (our
  client), never the target's server; BOLA reads only; uploads count a client-side action (w3).
- **Deterministic tests + seeded search:** no phase adds a network-dependent/flaky test; a fixed seed
  (+ canned responses for evo; + **fixture-state reset for write egress**, `[RT:MAJOR-6]`) yields an
  identical decision log. New stochastic paths (enumeration order, upload payloads + semantic repr,
  taint markers, resumed RNG) are all seed-reproducible.
- **Two-pass seam (ENGINE-04a) preserved:** evo emits a **frozen, additively-enriched
  `AttackSurface`** that `detect::run_scan` consumes byte-for-byte unchanged.

## Phases

- [x] **Phase 21: Cross-object IDOR / object-enumeration BOLA** - extend the v2 IDOR detector with a bounded, deterministic sibling-id enumeration pass over the gated `inject_as` primitive; per-enumerated-id FP guards + userC-gated High/Firm; reserved enumeration budget partition; detect A-reads-B's-private-object (CWE-639). **[DONE — 241 tests green; RT:BLOCKER-2 honesty contract verified.]**
- [x] **Phase 22: File-upload / multipart interaction & w3 reward** - new gated `submit_form_multipart` (+ multipart-aware semantic repr); extractor captures `enctype`; `Action::Upload` gene + seed-deterministic `UploadGen`; restore paper w3 folded into `R_fill`; benign bounded payloads; digest+multipart handled; send-monopoly spec re-run here. **[DONE — 258 tests green; only mime/mime_guess added (pure-Rust); send-monopoly holds.]**
- [x] **Phase 23: redb resumable frontier** - off-by-default `persist` feature + `FrontierStore` seam (`RedbStore`); `persist`-gated serde derives (default binary unchanged); `--persist`/`--resume`; atomic crash-safe checkpoints incl. ChaCha RNG position; deterministic evo resume; `schema_version` covers P22's `Action::Upload`; fail-open on corruption. **[DONE — default 258 / persist 264 tests green; default graph has NO redb (+224 B binary from a behavior-preserving crawl refactor, not persist code — satisfies PERSIST-05 OR-clause).]**
- [x] **Phase 24: Full live-DOM XSS taint (opt-in Tier-5 sidecar)** - extend the sidecar `INIT_SCRIPT` with marker-taint (core-minted seed markers via a new request-side wire field + sink hooks); `WireTaintFlow` in proto; absorb in `SidecarExecutor`; honest `xss: taint` tier (full-entropy match; flow-alone=Tentative); deterministic poll read-back; isolation invariant unchanged. **[DONE — 263 default tests green; proto serde-only; default graph unchanged; Firm/Tentative honesty tiering + full-marker-match verified.]**
- [x] **Phase 25: Safety spec & determinism suite (mechanical gates)** - send-monopoly SMTC spec re-run + negative control + high-throughput multipart/BOLA test; deterministic network-free suite covering all new stochastic paths (BOLA order, `UploadGen` + semantic repr, taint markers, resumed-RNG) with fixture-state reset for the upload write path. **[DONE — 269 default / 275 persist tests green; negative control FIRES; SMTC spec vacuous under cold LSP (text-scan is authoritative).]**
- [x] **Phase 26: Honest output, reproducible release & milestone close** - new findings in JSON/NDJSON/SARIF with honest labels; reproducible default + `persist` + sidecar artifacts; CI banned-dep-class gate; docs; independent security review + MILESTONE-AUDIT + archaeologist docs refresh. **[DONE — 276 default / 283 persist tests green; honest v4 output + banned-dep-class gate + firing negative control; security review PASSED (2 Info closed); MILESTONE-AUDIT PASS. ldd/reproducible-musl-release deferred to CI (musl toolchain absent locally).]**

## Phase Details

### Phase 21: Cross-object IDOR / object-enumeration BOLA
**Goal**: The milestone's highest correctness risk, isolated first — extend the shipped same-object
IDOR detector to enumerate sibling objects and detect cross-identity private-object reads, with the
false-positive guards the paper's own eval proves are load-bearing.
**Depends on**: Nothing new (v2 `IdorDetector` + `Harness::inject_as` + `normalize`/`similarity` exist).
**Requirements**: BOLA-01, BOLA-02, BOLA-03, BOLA-04
**Success Criteria**:
  1. `IdorDetector` gains a cross-object pass: it parses the observed id at a `PathSegment`/id-like
     `QueryParam` locus and enumerates over a **pure-function delta window** `W(base)=base±k ∪ {1,2}`
     (sorted, RNG-free, seed-reproducible). **Enumerable id shapes: pure Numeric AND numeric-suffixed
     composites (`order-1042`, `1042.json`) — parse the numeric component; UUID/opaque/hashid recorded
     non-enumerable + skipped** `[RT:MINOR-5]`. Reports A-reads-B's-different-private-object High/CWE-639
     (BOLA-01)
  2. Every enumerated read goes through `Harness::inject_as` (GET-only) and **all five send-monopoly
     gates**; a test asserts no non-GET / no new send path is used; enumeration never writes (BOLA-02)
  3. **Per-enumerated-id FP guards** fire: active per-id anonymous read (PUBLIC), per-identity soft-404
     template (ABSENT), generic-template/object-distinctness guard, enforcement-exists precondition; a
     finding requires the reader's fingerprint to match the owner-evidence identity's PRIVATE object
     (reuse `normalize`/`similarity`/thresholds). **`[RT:BLOCKER-2]` A finding is Firm/High ONLY when the
     userC noise-subtraction (the paper's triad oracle) was applied AND an enforcement witness fired;
     WITHOUT userC, cap at Tentative** (never ship the paper's dominant-FP path as High). SC:
     **a personalized-but-not-leaked fixture** (same object shell, different username/email) yields **no
     High finding** without userC (BOLA-03)
  4. **Bounded, non-starving — mechanism, not a word `[RT:MAJOR-1]`:** enumeration draws from a
     **reserved budget partition separate from the shared detect budget** (mirroring
     `EvoEgressConfig::budget_max`) so BOLA reads never deduct from the pool XSS/same-object-IDOR use;
     `--idor-enum-window`/`--idor-enum-max` cap per-locus reads; deterministic order under seed. SC: a
     **negative control** (properly-authorized endpoint) yields no finding, AND **XSS still runs to
     completion when BOLA enumeration hits its cap** (BOLA-04)
  5. New findings self-label honestly and reuse the `seen` dedup (endpoint × identity-pair, leaked ids
     in evidence); standing invariants hold
**Plan note (decisions to settle)**: whether userC is a first-class CLI identity (recommended, since
BLOCKER-2 makes High depend on it) or High is simply unavailable without it; built-in access-denied
keyword set complementing 401/403. Do NOT harvest sibling ids from index endpoints in v4 (deferred).
Blast radius: `src/detect/idor.rs`, `src/detect/candidate.rs`, `src/detect/harness.rs` (budget
partition), `src/cli.rs`/`src/main.rs` (flags + userC identity).
**Plans**: TBD

### Phase 22: File-upload / multipart interaction & w3 reward
**Goal**: Widen the interaction surface — a guarded multipart send path so upload forms are
exercisable, restoring the paper's w3 reward (closes red-team MAJOR-11 carried from v3).
**Depends on**: Nothing new (v2 send harness + v3 evo executor exist); independent of Phase 21.
**Requirements**: UPLOAD-01, UPLOAD-02, UPLOAD-03, UPLOAD-04, UPLOAD-05
**Success Criteria**:
  1. `Harness::submit_form_multipart` (mirroring `submit_form_multi`, **inside `harness.rs`**) posts
     `multipart/form-data` (text parts + in-memory `Part::bytes` file parts) through the **identical**
     gate chain via `identity.auth_ctx.send`; reqwest `multipart` feature only (not `stream`) — the
     three pure-Rust crates (`mime`/`mime_guess`/`base64`) enter the default graph and are asserted
     ldd-clean per the banned-dep-**class** invariant `[RT:BLOCKER-1]`. **A multipart-aware semantic
     `build_repr_request` `[RT:MAJOR-3]`** records `Content-Type: multipart/form-data`, the text fields,
     and each file as `file:<name> (<len> bytes, <mime>)` — never the random boundary/wire bytes
     (UPLOAD-01)
  2. Extractor captures `Form.enctype`; a form is multipart when `enctype ≈ multipart/form-data` OR any
     `input.kind=="file"`; file inputs are driven by a new `Action::Upload` gene (not mis-filled as
     urlencoded text); urlencoded path unchanged & still tested (UPLOAD-02)
  3. Paper **w3** restored — `uploaded` count folded into `R_fill` (reuses `w_fill`; paper w2≈w3=20),
     `SequenceOutcome.uploaded` reported, `execute.rs` "uploads out of scope" debt removed (UPLOAD-03)
  4. `UploadGen` synthesizes **benign, non-executable, size-bounded (request cap), non-traversing,
     seed-deterministic** payloads (`esm_upload{n}` filename/content = a reveal canary, full-token
     matched) — unit-verified; the **semantic repr is byte-identical across runs for a fixed seed**
     (no boundary token appears) `[RT:MAJOR-3]` (UPLOAD-04)
  5. Uploads stay behind `--evo-submit-forms`/`allow_destructive` (no upload without it; destructive-URL
     blocklist applies; gate-denied = neutral, budget untouched); **Digest×multipart** documented
     unsupported (Bearer/API-key/cookie/Basic work) — tested (UPLOAD-05)
  6. **`[RT:MINOR-2]` The existing module-scoped send-monopoly SMTC spec + its negative control are
     re-run HERE** (the moment the new egress method lands), not deferred to P25; standing invariants
     incl. seeded determinism + fixture-state reset for the upload write path hold
**Plan note (decisions to settle)**: honor `accept`-hint MIME vs fixed text+PNG pair; separate
`--evo-uploads` opt-out vs reuse `--evo-submit-forms`; multi-file (`multiple`) = single part per field
in v4. Blast radius: `harness.rs`, `extract.rs`, `surface.rs`, `evo/{gene,default_executor,execute,
fitness}.rs`, `Cargo.toml`.
**Plans**: TBD

### Phase 23: redb resumable frontier
**Goal**: Durability — a crawl/evo run survives interruption and resumes where it left off, without
touching the default single-static binary.
**Depends on**: Nothing new for the store itself, **but P22's `Action::Upload` must be final before
P23 pins its `Population` serde codec** (the persisted `Population = Vec<Scored<Sequence>>` shape
includes the gene enum) `[RT:MAJOR-5]` — sequence P22 before P23, or auto-bump `schema_version` from a
persisted-type hash.
**Requirements**: PERSIST-01, PERSIST-02, PERSIST-03, PERSIST-04, PERSIST-05
**Success Criteria**:
  1. `--persist <path>` checkpoints frontier (`QueueItem`s + `next_seq` + `scored`), `visited`,
     `evo_seen`, and (under `--evo`) `EngineConfig`+generation+`Population` to a redb file via a batched
     `Immediate` commit; absent the flag, behavior is byte-identical to today (PERSIST-01)
  2. `--resume <path>` continues from the last checkpoint — already-crawled surface is NOT re-fetched,
     frontier resumes remaining work, evo population/generation resume; a **kill-mid-run → resume →
     completes** integration test passes (PERSIST-02)
  3. A resumed **evo** run continues the **same GA decision stream** by restoring the ChaCha
     `(seed,stream,word_pos)`; a checkpoint-mid-run vs run-to-completion **byte-identical decision-log**
     test on canned responses passes; live-network non-reproducibility documented (PERSIST-03, RT:MAJOR-6)
  4. Checkpoints are **atomic/crash-safe** (mid-checkpoint crash → prior valid checkpoint; re-dispatched
     work idempotently deduped); a corrupt / `schema_version`-incompatible / `config_hash`-mismatched db
     **fails open** (fresh crawl + warning), never crashes — corrupt-db + mismatch tests pass; **a
     pre-`Action::Upload` checkpoint fails open cleanly, never mis-resumes** `[RT:MAJOR-5]` (PERSIST-04)
  5. Persistence is behind an **off-by-default `persist` Cargo feature** + a `FrontierStore` seam
     (no-op in-memory default + `RedbStore`). **`[RT:MAJOR-4]` The serde derives on default-build types
     (`QueueItem`, etc.) are `#[cfg_attr(feature="persist", derive(Serialize,Deserialize))]` and
     `url/serde` is pulled ONLY under `persist`** — SC: a default `cargo build` is byte-identical with vs
     without the persist plumbing (or `persist`-off `cargo tree` shows no `url/serde` edge & no redb).
     Per-host rate state NOT persisted. **`[RT:MINOR-1]` redb MSRV 1.90 is already met by the pinned
     1.96.0 toolchain — a one-line `rustc ≥ 1.90` assertion under `persist`, not an open risk** (PERSIST-05)
  6. Standing invariants hold
**Plan note (decisions to settle)**: checkpoint interval default (generation boundary + ~N URLs +
graceful-stop); serde codec (serde_json vs bincode); one-file-per-run vs run-id-keyed; whether resumed
evo re-observes the sidecar `ObservedRevealMap` (likely re-observe). Blast radius: `Cargo.toml`,
`frontier.rs`, `crawl.rs`, `evo/mod.rs`, `cli.rs`, new `persist`-gated module.
**Plans**: TBD

### Phase 24: Full live-DOM XSS taint (opt-in Tier-5 sidecar)
**Goal**: Deepen detection fidelity in the opt-in sidecar — from "a payload executed" to "which
client-side source, through which sink" — the increment beyond the paper's XVD execution oracle.
**Depends on**: Phase 19 (v3 `SidecarExecutor` + `INIT_SCRIPT` + proto). Independent of 21/22/23; may
slip without blocking the default milestone (sidecar-only). Must land before Phase 25 if it ships.
**Requirements**: TAINT-01, TAINT-02, TAINT-03, TAINT-04
**Success Criteria**:
  1. The sidecar `INIT_SCRIPT` gains marker-taint: canonical sources (location/URL, referrer,
     postMessage, storage, window.name) tagged with **core-minted, seed-derived high-entropy markers**
     and canonical sinks (eval/Function, innerHTML/outerHTML/insertAdjacentHTML/document.write,
     setAttribute, script.src, string setTimeout/setInterval, location) hooked; a source-marker
     reaching a sink is recorded as a source→sink flow. **`[RT:MINOR-4]` A flow requires a FULL
     high-entropy marker match (not a short/low-entropy substring)** (TAINT-01)
  2. A confirmed flow surfaces as a **distinct `xss: taint` finding** (separate from
     execution/structural); **flow+execution = Firm, flow-alone = Tentative** `[RT:MINOR-4]`; the
     **marker-taint fidelity ceiling** (misses transformed/encoded flows; not byte-precise) is
     documented; OUT-06 honesty/docs guard not violated (TAINT-02)
  3. **Sidecar-only, no banned deps:** new wire types keep `proto` browser-free — **a request-side
     channel `taint_seed`/`taint_markers` on `SidecarRequest` (core-minted) `[RT:MAJOR-2]`** AND the
     response-side `WireTaintFlow` + `taint_flows` on `SidecarResponse` (mirror `WireRevealEdge`);
     default build unchanged; `scripts/isolation-gate.sh` + `tests/sec_regression.rs` pass unmodified
     (TAINT-03)
  4. **Deterministic + black-box:** markers expand deterministically from the run seed (reuse `ValueGen`
     discipline) via the request-side channel; single post-`settle()` poll read-back (no event-push
     nondeterminism); page-JS runs in *our* Chrome, never the target's server. **`[RT:MINOR-3]` The
     source→sink flow itself is proven by a real-Chrome `#[ignore]` acceptance (fixture
     `location.hash → innerHTML`); the network-free suite covers marker minting + proto `absorb` only**;
     same-origin/top-frame scope documented (TAINT-04)
  5. Standing invariants hold for the default build
**Plan note (decisions to settle)**: does a confirmed flow feed evo fitness or detection-only; which
sources are in-scope for v4 (URL easy; referrer/name/storage/postMessage need deliberate seeding);
replace the fixed 120ms `settle()` with a bounded quiet-period wait as sink coverage grows
(determinism-hardening). Blast radius: `sidecar/src/main.rs`, `proto/src/lib.rs`,
`src/evo/sidecar_executor.rs`, `evo/mod.rs`, `tests/`.
**Plans**: TBD

### Phase 25: Safety spec & determinism suite (mechanical gates)
**Goal**: The objective, testable safety + determinism gates for the new v4 egress and stochastic
paths — split from output/release so each is verifiable in one pass `[RT:MAJOR-7]`.
**Depends on**: Phases 21–24 (the egress + stochastic paths to gate).
**Requirements**: SEC-05, BUILD-08
**Success Criteria**:
  1. The **module-scoped send-monopoly** SMTC spec is **re-run against final code** and covers the new
     v4 egress — `submit_form_multipart` (inside `harness.rs`, auto-covered) + BOLA enumeration (reuses
     the already-covered `inject_as`); fails if any `evo::`/`detect::` symbol reaches request-send
     outside the shared gate module, proven fireable by a **negative control**; a test shows guards hold
     under **high-throughput multipart upload + BOLA enumeration** (SEC-05, RT:MINOR-2)
  2. Deterministic, network-free suite extension covers **all** new stochastic paths: BOLA enumeration
     order, `UploadGen` payloads + the **semantic multipart repr** (`[RT:MAJOR-3]` byte-identical
     across runs, no boundary token), taint marker minting + `absorb`, and the resumed-RNG decision
     stream (BUILD-08)
  3. **`[RT:MAJOR-6]` Fixture-state reset for the new write egress:** upload/mutation integration tests
     either reset fixture state per run or drive off canned/recorded responses; multipart determinism is
     exercised via `UploadGen` + the semantic repr, not a live stateful POST; redb-backed tests
     reset/scope their db per run (BUILD-08)
  4. Standing invariants hold
**Plans**: TBD

### Phase 26: Honest output, reproducible release & milestone close
**Goal**: Surface the new findings honestly, cut a reproducible release, and close the milestone.
**Depends on**: Phase 25 (its gates protect this phase's release).
**Requirements**: OUT-07, BUILD-07
**Success Criteria**:
  1. New v4 findings appear in **JSON/NDJSON/SARIF 2.1.0** with correct kind/CWE/confidence + honest
     fidelity labels (cross-object BOLA = IDOR/CWE-639 with reader/owner-evidence/leaked-id triple; DOM
     taint = `xss: taint`); schema-checked output test passes; no proxy shown as server-truth (OUT-07)
  2. Reproducible release: default static musl binary (`ldd`-clean) + a separately-built
     `persist`-feature binary + the separate `evocrawl-sidecar` artifact, each reproducible. **The CI
     gate asserts banned dependency CLASSES `[RT:BLOCKER-1]`** — redb + browser/OpenSSL/native-tls/`*-sys`
     absent from the default graph, with the multipart pure-Rust crates allowlisted, and a **negative
     control** (adding redb/a browser dep to the default graph fails CI) (BUILD-07)
  3. User + contributor docs updated (`--persist`/`--resume`, `--idor-enum-*` + userC, uploads,
     `xss: taint`, honest-fidelity notes); standing invariants hold
  4. **Milestone close:** independent security review + MILESTONE-AUDIT + archaeologist docs refresh
**Plans**: TBD

## Progress

**Execution Order:** 21 → 22 → 23 → 25 → 26, with **24 (DOM-taint sidecar) parallelizable after 19**
(sidecar-only), landing before 25 if it ships. Phases 21 and 22 are independent (different subsystems)
and MAY be built concurrently; **P23 must follow P22** (its persisted `Population` codec includes P22's
`Action::Upload`, RT:MAJOR-5). Phase 25 (gates) integrates 21–24; Phase 26 (output/release/close)
follows 25. Critical path: 22 → 23 → 25 → 26.

| Phase | Plans Complete | Status | Completed |
|-------|----------------|--------|-----------|
| 21. Cross-object IDOR / BOLA | 1/1 | ✅ Complete | 2026-07-16 |
| 22. File-upload / multipart & w3 reward | 1/1 | ✅ Complete | 2026-07-16 |
| 23. redb resumable frontier | 1/1 | ✅ Complete | 2026-07-16 |
| 24. Full live-DOM XSS taint (sidecar) | 1/1 | ✅ Complete | 2026-07-16 |
| 25. Safety spec & determinism suite | 1/1 | ✅ Complete | 2026-07-16 |
| 26. Honest output, release & milestone close | 1/1 | ✅ Complete | 2026-07-16 |

## Requirement → Phase traceability

| Phase | Requirements |
|---|---|
| 21 | BOLA-01, BOLA-02, BOLA-03, BOLA-04 |
| 22 | UPLOAD-01, UPLOAD-02, UPLOAD-03, UPLOAD-04, UPLOAD-05 |
| 23 | PERSIST-01, PERSIST-02, PERSIST-03, PERSIST-04, PERSIST-05 |
| 24 | TAINT-01, TAINT-02, TAINT-03, TAINT-04 |
| 25 | SEC-05, BUILD-08 |
| 26 | OUT-07, BUILD-07 |

_All 22 v4.0 requirements mapped (BOLA 4, UPLOAD 5, PERSIST 5, TAINT 4, SEC 1, BUILD 2, OUT 1).
Coverage: 100%._

## Post-v4 trajectory toward the DAST platform (north-star)

Honestly-scoped, non-committal sketch of how the shipped product grows into
`docs/ideal_modern_dast_architecture_unified_evolutionary_v3.md`, governed by the eight adoption
guardrails (see `docs/ideal_modern_dast_architecture_REVIEW.md`). Each milestone is **one grounded
increment**; scope/phases are set at that milestone's kickoff (not pre-committed here). Ordering is
capability-dependency, not a promise of dates.

| Milestone | Theme | Adds (north-star capability) | Grounded on | Stays opt-in |
|---|---|---|---|---|
| **v4.0** (in flight) | Durability & deep detection | Cross-object BOLA (§13 first family), multipart/w3, redb frontier, DOM taint | v1–v3 | browser, redb |
| **v5.0** | State-aware model | The **one new primitive**: control-state vs actor-overlay separation (§3.2/§6.3) + target-revision pinning (§6.1); relational-authz matrix widened (§13.3: cross-tenant, roles, lifecycle) | v4 authz + surface | — |
| **v6.0** | Protocol reconstruction | GraphQL + OpenAPI import & recovery (§9), WebSocket adapter; typed dependency edges grown from the shipped edge-list (`evo/deps.rs`) toward §6.8 **only as findings demand** | v3 evo + v5 model | GraphQL/WS adapters (feature-gated for musl) |
| **v7.0** | Injection oracle suite | Per-class black-box oracles, each shipped only when real: reflected/stored/DOM XSS (have), SQLi/NoSQLi/cmd/SSTI (differential + error + boolean oracles), path traversal/LFI, open redirect, header/host injection | v2 detect engine | destructive families |
| **v8.0** | Out-of-band + opt-in collaborator | An **OAST collaborator as an opt-in out-of-process capability** (like the Tier-5 sidecar) unlocking SSRF, blind SQLi/cmd, OOB XXE, RFI — reported "requires OAST / not assessed" when absent | v7 oracles | OAST (always opt-in) |
| **v9.0** | Auth & session depth | JWT (alg/none) + OAuth-flow abuse, session fixation, CSRF (sound oracle: drop anti-CSRF token + confirm), CORS, mass-assignment write-oracle, secret-in-JS + info-disclosure | v1 auth + v5 actors | — |
| **v10.0** | Business logic & workflow | Typed invariants + stateful scenarios (§14, incrementally — not the full IR engine up front), workflow/state-machine bypass, source-to-sink chains (§16); races/smuggling remain explicit opt-in | v5 model + v6 protocol | dangerous families |

**Cross-cutting, every milestone (the guardrails, restated as gates):**
- Single-static-musl **default** binary held (`ldd`-clean, no C/OpenSSL/`*-sys`/browser); browser, OAST,
  redb, and any `*-sys` protocol adapter are **opt-in / separate artifact**, never in the default graph.
- **One** gated send chokepoint — every new executor/OAST/adapter extends the harness gate chain + the
  SMTC send-monopoly spec; no parallel unpoliced send plane.
- **No vuln family ships without a real black-box oracle** + a normative per-family capability
  declaration + an honest vuln-class → coverage-status entry (§22). "Not assessed" is never "clean".
- The unified semantic model grows **one primitive at a time, each justified by a finding it unlocks**
  — never the 21-crate / big-bang rewrite. The over-engineering cluster (invariant IR engine, dependency
  hypergraph, belief states, resource lineage, Pareto/QD archive) stays **deferred** until earned.
- Product-conformance gates (semantic, per-milestone) are kept **separate** from the research-scale
  benchmark (§25), which is optional/paper-track, not a product gate.

**Explicitly NOT adopted from the doc as-written:** browser/OAST/persistence as *required* (§26
"inseparable" + line 2376); the "covers all DAST vulns" claim as a headline (earned per-class instead);
the §25.10 "MVP" (it is a post-MVP target set); the 21-crate refactor; the research-scale benchmark as
a product gate. See the review's eight guardrails for the full rationale.

## Records

```yaml
decision:
  id: decision/v4-backlog-burndown
  subject_ref: .planning/ROADMAP.md
  statement: "v4.0 scope + risk-first ordering."
  author: architect
  chosen: "Four deferred-backlog features (redb resumable frontier, cross-object IDOR/BOLA, file-upload/multipart, full live-DOM XSS taint), each extending an existing v3 subsystem at its documented limitation and reusing an existing seam; risk-first order = BOLA (correctness/FP risk) first, then multipart, then redb (after multipart's gene enum), then taint (sidecar-only, slip-safe), then mechanical gates (25) + output/release/close (26)."
  why: "All four ride existing substrate (inject_as for BOLA, submit_form_multi pattern for multipart, Frontier/Engine for redb, INIT_SCRIPT/poll/absorb for taint), so each holds the three locked constraints by construction. BOLA carries the highest correctness risk (the paper's own dominant FP mode) → confront first; the sidecar taint is isolated so it can slip without blocking the default milestone."
  status: locked
  dependency_scope: cross_role
  rejected_alternatives:
    - {alternative: "Include grey-box lab fitness in v4", reason: "Requires instrumenting the target; violates the black-box constraint; deferred to v5"}
    - {alternative: "Multipart/BOLA before addressing FP risk", reason: "Deprioritizes the highest correctness risk; risk-first puts BOLA's FP-guard design first"}
  record_author: architect
  accountable_owner: architect
```

```yaml
gate_result:
  kind: design_gate
  id: gate/v4-roadmap-redteam
  gates_subject: .planning/ROADMAP.md
  evaluator: RoadmapRedTeam
  verdict: pass_with_debt
  status: accepted
  method: [independent-adversarial-premortem]
  remediation_owner: architect
  pass_with_debt_details:
    acceptance_basis: "All red-team findings folded into ROADMAP.md (phases 21-26) + REQUIREMENTS.md before planning; see .planning/ROADMAP-REDTEAM.md and the [RT:*] tags. Verdict SHIP-WITH-CHANGES; substrate claims independently verified TRUE (inject_as gating, HarnessResult headers/final_url, sequential run_scan, proto serde-only, redb MSRV met by 1.96.0 pin)."
    accepted_debt:
      - "2 blockers folded: banned-dep-CLASS invariant wording so multipart's pure-Rust crates are compliant + testable (BLOCKER-1); userC noise-subtraction made structural — Firm/High only with userC, else Tentative (BLOCKER-2)"
      - "7 majors folded: reserved BOLA budget partition (MAJOR-1); request-side taint marker channel on SidecarRequest (MAJOR-2); multipart-aware semantic build_repr_request (MAJOR-3); persist-gated serde derives keep default binary unchanged (MAJOR-4); P22→P23 gene-enum coupling + schema_version auto-bump (MAJOR-5); fixture-state reset for upload write egress (MAJOR-6); Phase 25 split into 25 gates + 26 output/release/close (MAJOR-7)"
      - "5 minors folded: MSRV de-risked to one-line assertion (MINOR-1); SEC-05 reframed module-scoped + run-from-P22 (MINOR-2); taint coverage scope stated (MINOR-3); full-entropy marker-match FP rule (MINOR-4); numeric-suffix id scope settled in-scope (MINOR-5)"
  record_author: architect
  accountable_owner: architect
```

```yaml
decision:
  id: decision/dast-architecture-northstar
  subject_ref: docs/ideal_modern_dast_architecture_unified_evolutionary_v3.md
  statement: "Adopt the unified evolutionary DAST architecture as directional north-star (not as-written conformance contract)."
  author: architect
  chosen: "Adopt the reconstruction + evidence + relational-authz + family-oracle SPINE (most already shipped in v1-v3) as the multi-milestone north-star; grow vuln coverage per-class one grounded increment at a time; v4.0 is the first increment (BOLA = first §13 campaign family). Governed by eight guardrails."
  why: "Three independent red-team passes (coverage, constraint-fit, consistency) converge: the direction is right and mostly already shipped, but the doc as-written silently requires the browser (breaks single-static-musl), leaves 'all DAST vulns' unearned (non-normative §17, no per-class oracles, unspecified OAST), and specifies a data-plane rewrite (21 crates, unified model, over-engineering cluster) whose MVP is 80-90% of the platform while §26 forbids incremental adoption."
  status: locked
  dependency_scope: cross_role
  rejected_alternatives:
    - {alternative: "Adopt the doc as-written as the conformance contract", reason: "Breaks the locked single-static-musl default (browser promoted to required), over-claims coverage, and mandates a big-bang data-plane rewrite"}
    - {alternative: "Reject the architecture; keep the flat AttackSurface model", reason: "The evolutionary-reconstruction + relational-authz + coverage-honesty direction is sound and mostly already shipped; the right move is incremental adoption, not rejection"}
  record_author: architect
  accountable_owner: architect
```

```yaml
gate_result:
  kind: design_gate
  id: gate/dast-architecture-review
  gates_subject: docs/ideal_modern_dast_architecture_unified_evolutionary_v3.md
  evaluator: "CoverageRedTeam + ConstraintFitRedTeam + ConsistencyRedTeam (3 independent passes)"
  verdict: pass_with_debt
  status: accepted
  method: [independent-adversarial-review, code-grounded]
  remediation_owner: architect
  pass_with_debt_details:
    acceptance_basis: "Adopted as directional north-star with eight guardrails; see docs/ideal_modern_dast_architecture_REVIEW.md and .planning/architecture-review/{coverage,constraint-fit,consistency}-redteam.md. Three passes converge: adopt the spine, reject as-written conformance."
    accepted_debt:
      - "Browser/OAST/persistence kept opt-in via capability-registry + coverage-status (the doc's own §9.3/§22.2 escape it never invokes in §26/MVP) — resolves ConstraintFit BLOCKER-1"
      - "'All DAST vulns' earned per-class: every family needs a real black-box oracle + normative capability decl + coverage-status entry before it ships; OAST is an opt-in out-of-process collaborator — resolves Coverage BLOCKER-1/2/3"
      - "Unified model adopted one primitive at a time (start: control-state/actor-overlay, v5), not the 21-crate big-bang; over-engineering cluster deferred until a finding earns it — resolves ConstraintFit MAJOR-1, Consistency MAJOR-2"
      - "§25.10 read as post-MVP target set; product-conformance gates split from research-scale benchmark — resolves Consistency BLOCKER-1/2, MAJOR-3"
      - "Send-monopoly kept a single chokepoint; every new executor/OAST extends the gate chain + SMTC spec — resolves ConstraintFit MAJOR-2"
  record_author: architect
  accountable_owner: architect
```
