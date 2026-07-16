---
author: RoadmapRedTeam (task subagent)
responsible: architect
kind: adversarial-review (independent pre-mortem)
milestone: v4.0 — Durability & Deep Detection (phases 21–25)
reviewed_artifacts:
  - .planning/ROADMAP.md (v4.0, phases 21–25)
  - .planning/REQUIREMENTS.md (v4.0 — 22 reqs: BOLA/UPLOAD/PERSIST/TAINT + OUT/SEC/BUILD)
  - .planning/research/v4/{SUMMARY,redb-frontier,bola-enum,multipart-upload,dom-taint}.md
grounding: every finding cited to artifact:line and src file:symbol I read this pass. Code read:
  src/detect/harness.rs (inject_as / gate chain / HarnessResult / build_repr_request / retain_headers),
  src/detect/idor.rs (IdorDetector::{new,run} / normalize / similarity / seen),
  src/detect/mod.rs (run_scan scheduling), src/surface.rs (Form/Input), src/frontier.rs (QueueItem),
  src/evo/default_executor.rs (gene_pool / ValueGen / evaluate), src/auth.rs (Digest send),
  src/main.rs (identity wiring), proto/src/lib.rs (SidecarRequest/Response), sidecar/src/main.rs
  (INIT_SCRIPT / settle), Cargo.toml, rust-toolchain.toml, .smtc/analyzers/send-monopoly.yaml.
note: this file supersedes the v3.0 pre-mortem for v4 planning. The v3 tags the v4 docs still cite
  (RT:BLOCKER-3, RT:MAJOR-6/11/12) are preserved verbatim in the "Carried v3.0 tags" appendix below.
---

# v4.0 Roadmap — Adversarial Pre-Mortem (Red-Team)

## VERDICT: **SHIP-WITH-CHANGES**

The plan is unusually well-grounded: I independently verified its load-bearing substrate claims against
the real code and **most are TRUE** — `HarnessResult` already carries `headers`+`final_url` (the v3
BLOCKER-1 fix, `harness.rs:187-192`); `inject_as` really does substitute at the locus and issue a fully
gated GET so BOLA needs no new send path (`harness.rs:247-311`, BOLA-02 holds); `run_scan` is fully
sequential so BOLA enumeration order is deterministic (`mod.rs:181-199`); `proto` is serde-only so a
`WireTaintFlow` addition keeps it browser-free (`proto/src/lib.rs:1-17`, TAINT-03 holds); redb is
pure-Rust and its MSRV 1.90 is already met by the pinned 1.96.0 toolchain (`rust-toolchain.toml:2`); the
file-input mis-fill, the digest×multipart incompatibility, and the missing `Form.enctype` are all real
and correctly identified.

It is **not** ready to plan as-is. Two BLOCKERs are *specification contradictions/omissions* that make a
phase's own acceptance unverifiable or force it to ship a known-bad result; seven MAJORs are load-bearing
mechanisms the research surfaced but the roadmap left unspecified or mis-scheduled — and several repeat
the exact systemic pattern the v3 red-team flagged (a safety/determinism contract named in prose but
absent from any testable SC). None require redesign; all are pre-plan corrections. Fix the BLOCKERs and
MAJORs before writing phase plans.

---

## BLOCKERS (a phase cannot meet its own stated acceptance, or ships something unacceptable)

### BLOCKER-1 — The multipart send path (P22) provably adds new crates to the **default** graph, directly contradicting the standing invariant "no new default dependency enters the default graph" (verified EVERY phase).
- **Affected:** Phase 22 UPLOAD-01; Phase 25 BUILD-07; Standing invariant #1 (ROADMAP lines 30-34;
  REQUIREMENTS line 8-10, 150-154).
- **Problem:** The invariant states two clauses: (1) *"no new default dependency enters the default
  graph"* (absolute, re-checked every phase) and (2) the concrete `cargo tree` assertion — *"redb +
  browser/OpenSSL/native-tls/`*-sys` absent from the default graph."* UPLOAD-01 turns on reqwest's
  `multipart` feature in the **default** build (SUMMARY line 15: *"pulled by default build"*), which
  adds `mime`, `mime_guess`, and `base64` to the default dependency graph. Clause (2) still passes
  (those aren't redb/browser/OpenSSL/`*-sys`), but clause (1) is **literally false** — P22 adds three
  new default crates. A CI gate implemented to clause (1) (raw `cargo tree` diff = "zero new default
  deps") fails on the very feature P22 ships; a reader reconciling the contradiction the other way would
  wrongly feature-gate uploads out of the default crawler, defeating the "widen the default interaction
  surface" goal. As written, P22's compliance with the locked constraint is **unverifiable** (two
  clauses give opposite verdicts).
- **Evidence:** `Cargo.toml:43` — `reqwest = { ..., features = ["rustls-no-provider","cookies","form"] }`
  (no `multipart` today); multipart-upload.md §1 lines 48-51 + line 170-171 (`multipart` pulls
  `mime_guess/mime/base64`, added to the default feature list, not a Cargo feature gate); ROADMAP line
  31; BUILD-07 line 150-154.
- **Fix (fold into the Standing invariant + BUILD-07):** Reword the invariant to the constraint that is
  actually load-bearing and actually tested: *"the default musl build stays fully static (ldd-clean) and
  gains **no new C/OpenSSL/native-tls/`*-sys` dependency**; the sole permitted pure-Rust default
  additions in v4 are reqwest-multipart's `mime`/`mime_guess`/`base64`, enumerated and asserted
  ldd-clean."* Make the BUILD-07 CI gate assert **banned dependency classes** (redb absent + no
  browser/OpenSSL/native-tls/`*-sys`), never a raw crate-count diff, and add the enumerated multipart
  crates to an allowlist so the gate is deterministic.

### BLOCKER-2 — P21 as written ships the EvoCrawl paper's own **dominant false positive** as High/CWE-639 findings: the load-bearing userC noise-subtraction guard is *optional*, and its absence falls back to a path the paper proves is 97% FP.
- **Affected:** Phase 21 BOLA-01, BOLA-03 (ROADMAP lines 64-72; REQUIREMENTS lines 57-75).
- **Problem:** BOLA-01 emits cross-object reads as **severity High, CWE-639**. BOLA-03's strongest FP
  guard — the paper's triad **userC** noise-subtraction, which the research names as the decisive
  defense against public-resource misclassification — is specified as *optional*: *"When a co-equal
  third identity (userC) is supplied … absent it, the detector falls back to `normalize()` at reduced
  confidence."* But `normalize()` (`idor.rs:267-277`) strips only UUID/epoch/CSRF — **not** per-user
  content (usernames/emails/avatars), which is precisely the noise userC exists to subtract
  (bola-enum.md F2 lines 56-65, F3 lines 67-75). The paper's own eval shows the non-triad path yields
  the **dominant FP**: phpBB 374/385, HotCRP 35/39 (§V-C, quoted bola-enum.md F3). So a v4 build without
  userC configured emits the paper's proven-noisy result as **High** findings at merely "reduced
  confidence" — the exact failure mode the "risk-first, confront BOLA first" ordering was created to
  prevent. The current identity wiring builds **only one** "other" identity (`main.rs:235-245`,
  `idor_second`); userC is net-new and, per the plan note, a *"decision to settle"* — i.e. it may not
  ship at all.
- **Evidence:** `idor.rs:73` (`IdorDetector::new(others, anonymous)` — no userC); `main.rs:229-245`
  (exactly one `idor_second` other identity built); `idor.rs:267-277` (`normalize` strips only
  UUID/epoch/CSRF); bola-enum.md F3 (phpBB 374/385); ROADMAP line 78 plan-note (userC = unsettled).
- **Fix (fold into BOLA-03 + BOLA-01):** Make the honesty contract structural, not confidence-only: a
  cross-object finding **may only be Firm/High when userC noise-subtraction was applied** AND an
  enforcement-exists witness fired in the window; **absent userC, cap at Tentative** and require the
  generic-template + enforcement-exists guards to be *decisive* (or suppress). Add a testable SC: a
  fixture with a personalized-but-not-leaked page (same object shell, different username/email) yields
  **no High finding** without userC. This also fixes the guard's untestability (below): the load-bearing
  guard currently has no fixture because the identity it needs doesn't exist.

---

## MAJOR (will derail execution, undermine a locked constraint, or defeat a phase's value if unfixed)

### MAJOR-1 — BOLA's "dedicated enumeration sub-budget" does **not** reserve budget for other detectors, because every enumerated read still decrements the single shared detect budget via `inject_as`.
- **Affected:** Phase 21 BOLA-04 (ROADMAP lines 73-75; REQUIREMENTS lines 76-80).
- **Problem:** BOLA-04 says a *"dedicated enumeration sub-budget ceiling[s] total reads"* so enumeration
  *"cannot starve other detectors."* But enumeration reuses `inject_as`, whose **gate 4 decrements the
  one shared `ScanConfig.budget: AtomicUsize`** (`harness.rs:275-285`) that XSS and same-object IDOR
  also draw from. `run_scan` runs detectors **sequentially in registry order** — XSS is registered
  *before* IDOR today (`main.rs:265-270`), but a sub-budget internal to `IdorDetector` only *caps
  BOLA's own count*; it does not *reserve* a slice of the shared pool for whatever runs after it. With
  |identities|×|W| = up to ~30 gated GETs per candidate (bola-enum.md line 202-203), a modest surface
  drains the shared budget, and any detector ordered after IDOR silently degrades with no error. The v3
  fix that actually prevented starvation (RT:MAJOR-12) gave **evo its own separate `budget_max`**
  (`default_executor.rs:49-60`, `--evo-max-requests`); that mechanism does **not** transfer, because
  BOLA runs *inside* the shared detect `Harness`.
- **Evidence:** `harness.rs:275-285` (single shared `budget.fetch_update`); `mod.rs:181-199` (sequential
  detector loop, shared harness); `default_executor.rs:49-60` (evo's *separate* budget — the pattern
  BOLA can't reuse); bola-enum.md pitfall lines 241-242.
- **Fix (fold into BOLA-04):** Specify the mechanism, not just the word "sub-budget": give enumeration a
  **separate budget pool** (mirroring EvoEgressConfig's own `budget_max`) so BOLA reads do not deduct
  from the detector budget, OR make the shared budget a **reserved partition** (`detect_budget =
  base_reserve + enum_reserve`, enumeration checks `enum_reserve` first and never spends `base_reserve`).
  Add an SC asserting XSS still runs to completion when BOLA enumeration hits its cap.

### MAJOR-2 — Deterministic seed-derived taint markers (TAINT-04, a LOCKED constraint) are unachievable for non-URL sources: `SidecarRequest` has no seed/marker field, and TAINT-03 enumerates only *response*-side wire additions.
- **Affected:** Phase 24 TAINT-01, TAINT-03, TAINT-04 (ROADMAP lines 148-162; REQUIREMENTS lines 110-130).
- **Problem:** TAINT-01 requires tagging `referrer`, `postMessage`, `localStorage`/`sessionStorage`,
  `window.name` (not just the URL) with **high-entropy seed-derived markers**, and TAINT-04 makes
  determinism a locked invariant. Those non-URL sources are seeded by JS the sidecar injects — but the
  marker string must originate from the **core's seeded RNG** (dom-taint.md line 155: *"Determinism
  comes from the core's seeded RNG minting markers"*), and the wire has **no channel to carry it**:
  `SidecarRequest` is `{ url, genes, policy }` only (`proto/src/lib.rs:57-66`). TAINT-03's enumerated
  additions are all **response-side** (`WireTaintFlow` + `taint_flows` on `SidecarResponse`). If the
  sidecar mints markers in-page (`Math.random`/`Date.now`), determinism breaks — violating the locked
  constraint; if it can't mint them, only the URL source works and TAINT-01's source list is unmet.
- **Evidence:** `proto/src/lib.rs:57-66` (SidecarRequest: no seed/markers); dom-taint.md line 155
  (markers must be core-minted) + Recommended-approach step 1 (referrer/name/postMessage seeding is *new
  JS in the sidecar*); TAINT-03 lists only `WireTaintFlow`/`taint_flows` (response).
- **Fix (fold into TAINT-03/TAINT-01):** Add a **request-side** wire field — `taint_markers: Vec<(String
  /*source*/, String /*marker*/)>` (or a single `taint_seed: u64` the sidecar expands deterministically
  via the same ValueGen discipline) — to `SidecarRequest`, minted core-side from the run seed. State it
  explicitly in TAINT-03 alongside the response additions; keep the crate serde-only (still browser-free).

### MAJOR-3 — A multipart submit's recorded `ReproducibleRequest` is *wrong and nondeterministic*: `build_repr_request` hardcodes `Content-Type: application/x-www-form-urlencoded`, and reqwest's random boundary defeats any wire-byte repr. No requirement mandates a semantic multipart repr.
- **Affected:** Phase 22 UPLOAD-01/UPLOAD-04; Phase 25 BUILD-08, OUT-07 (ROADMAP lines 90-102, 184-186).
- **Problem:** Every send records a `ReproducibleRequest` via `build_repr_request`, which **hardcodes**
  `Content-Type: application/x-www-form-urlencoded` whenever a body exists (`harness.rs:635-640`) and
  stores a urlencoded `k=v` body string. A `submit_form_multipart` reusing this path would emit a
  **false** reproduction — wrong Content-Type, no file parts — an honesty defect (OUT-07: *"honest
  fidelity labels … no proxy shown as server-truth"*). Separately, reqwest generates a **random
  multipart boundary** exposed only as a getter (multipart-upload.md line 130-134), so any test or
  artifact that hashes the wire request is nondeterministic — colliding with the locked determinism
  invariant and BUILD-08. BUILD-08 enumerates determinism coverage for `UploadGen` payloads but is
  silent on the request repr.
- **Evidence:** `harness.rs:623-643` (`build_repr_request` hardcodes urlencoded CT + records `k=v`
  body); `findings.rs:23-34` (`ReproducibleRequest.body`/`headers`/`curl`); multipart-upload.md lines
  130-134 (random boundary → getter only), lines 162-164 (needs a multipart `build_repr_request`).
- **Fix (fold into UPLOAD-01 + BUILD-08):** Require a **multipart-aware, semantic** `build_repr_request`
  that records `Content-Type: multipart/form-data`, the text fields, and each file as
  `file:<name> (<len> bytes, <mime>)` — never the boundary/wire bytes. Add a BUILD-08 SC asserting the
  **semantic repr** is byte-identical across runs for a fixed seed (the random boundary must not appear
  in it). Example acceptance: *"a fixed-seed multipart submit produces an identical `ReproducibleRequest`
  string across two runs; the recorded Content-Type is `multipart/form-data`; no reqwest boundary token
  appears in the repr."*

### MAJOR-4 — Persisting the frontier requires `Serialize` on `QueueItem` (and `url`'s serde feature), which — if added unconditionally — changes the **default** binary and breaks PERSIST-05/BUILD-07's "default binary unchanged / does not change size" claim.
- **Affected:** Phase 23 PERSIST-01, PERSIST-05; Phase 25 BUILD-07 (ROADMAP lines 118-133, 187-189).
- **Problem:** PERSIST-01 checkpoints `QueueItem`s, but `QueueItem` derives only `Debug, Clone`
  (`frontier.rs:18-31`) and its `url: Url` field needs `url`'s `serde` feature to serialize — `url =
  "2.5.8"` in `Cargo.toml:63` has **no features** enabled. `QueueItem`/`Frontier` are **default-build
  types** (not behind `persist`). Adding `#[derive(Serialize, Deserialize)]` unconditionally, plus
  enabling `url/serde`, links serde-impl code and the `Url` Serialize impl into the **default** binary —
  so the default binary is no longer byte-identical and *does* change size, contradicting PERSIST-05
  (*"neither links redb nor changes size"*) and BUILD-07.
- **Evidence:** `frontier.rs:18-31` (`QueueItem` derives `Debug, Clone` only); `Cargo.toml:63` (`url`
  with no serde feature); redb-frontier.md line 237 (*"Add Serialize for QueueItem (currently only
  Debug, Clone)"*); PERSIST-05 line 132, BUILD-07 line 150-154.
- **Fix (fold into PERSIST-05):** Gate the serde derives behind the feature —
  `#[cfg_attr(feature = "persist", derive(Serialize, Deserialize))]` on `QueueItem` (and any other
  persisted default-build type), and pull `url/serde` **only** under `persist`
  (`persist = ["dep:redb", "url/serde", ...]`). Add an SC: `cargo build` (default) with vs without the
  QueueItem change produces a byte-identical binary (or assert `persist`-off `cargo tree` shows no
  `url/serde` edge).

### MAJOR-5 — P22 and P23 are declared "mutually independent," but P23's persisted `Population` serde schema is coupled to P22's `Gene::Upload` addition; the concurrent build order and `schema_version` must account for it.
- **Affected:** Phase 22 UPLOAD-02; Phase 23 PERSIST-01/PERSIST-04; Progress note (ROADMAP lines 87, 115,
  197-200).
- **Problem:** The roadmap says P22 and P23 are independent and MAY be built concurrently. But PERSIST-01
  checkpoints the evo `Population` = `Vec<Scored<Sequence>>`, and `Sequence` is built from `Gene`
  (`gene.rs::Action`). P22 **adds a new `Action::Upload` variant** (UPLOAD-02; gene.rs). So the serialized
  layout P23 must persist/restore **changes shape** the moment P22 lands. If P23 freezes its serde codec
  + `schema_version` before P22's gene-enum change merges, a checkpoint written by a post-P22 binary
  fails to deserialize on the wrong `schema_version` (handled by fail-open, PERSIST-04 — but silently
  discards the resume). This is real inter-phase coupling the "independent" claim hides.
- **Evidence:** `default_executor.rs:280-291,300` (genes built from `Action`); multipart-upload.md line
  175 (`Action::Upload` added in P22); redb-frontier.md lines 100-103, 198-200 (Population = `Scored<
  Sequence>` persisted; `Sequence`/`Scored` derive serde); PERSIST-04 line 129 (`schema_version`).
- **Fix (fold into PERSIST-01 + Progress):** Restate P22⟂P23 as *"independent except the persisted
  `Population` serde schema, which must include P22's `Action::Upload`."* Either (a) land P22's `Action`
  enum before P23 pins its codec, or (b) derive `schema_version` from a hash of the persisted type set
  (so a gene-enum change auto-bumps it and fails open cleanly). Add an SC: a checkpoint written after
  `Action::Upload` exists round-trips; a pre-`Upload` checkpoint fails open with a warning, never
  mis-resumes.

### MAJOR-6 — The v4 determinism suite (BUILD-08) omits **fixture-state reset** for the new *write* egress (multipart upload POSTs), so upload tests are non-reproducible across runs regardless of seed — the v3 RT:MAJOR-7 hazard, reintroduced by P22.
- **Affected:** Phase 25 BUILD-08; Phase 22 UPLOAD-01/UPLOAD-05 (ROADMAP lines 184-186, 90-104).
- **Problem:** BOLA enumeration is read-only, so it is fixture-safe. But **multipart uploads are POST**
  (mutate server state). BUILD-08 requires *"redb-backed tests reset/scope their db per run"* but says
  **nothing** about resetting the bundled HTTP fixture's state for upload tests. A test that POSTs an
  upload to a stateful fixture sees a different app on run N+1 than run N → non-reproducible outcome,
  independent of the seed. The v3 red-team flagged exactly this for evo submissions (RT:MAJOR-7); v4
  adds a *new* write path and the requirement did not carry the guard forward.
- **Evidence:** `harness.rs:340` (POST ∈ DESTRUCTIVE_METHODS → uploads mutate); v3 RT:MAJOR-7 (appendix
  below); BUILD-08 line 155-159 (db reset only, no fixture reset).
- **Fix (fold into BUILD-08):** Add an acceptance clause: *"upload/mutation integration tests either
  reset fixture state per run or drive off canned/recorded responses; the deterministic network-free
  suite exercises multipart determinism via `UploadGen` + the semantic repr (MAJOR-3), not a live
  stateful POST."*

### MAJOR-7 — Phase 25 is overloaded: it bundles two safety mechanisms, a two-schema output extension, a four-path determinism suite, three reproducible-release artifacts, docs, *and* the milestone close into one phase — impossible to verify in a single pass, and it sits on the sole critical path.
- **Affected:** Phase 25 (all of OUT-07, SEC-05, BUILD-07, BUILD-08 + security review + audit + docs;
  ROADMAP lines 171-193).
- **Problem:** P25 carries SEC-05 (SMTC spec re-run + negative control + high-throughput test), OUT-07
  (JSON/NDJSON/SARIF mapping for **two** new finding shapes), BUILD-08 (determinism suite covering
  **four** new stochastic paths: BOLA order, UploadGen, taint markers, resumed-RNG), BUILD-07 (three
  reproducible artifacts + CI gate), docs, **and** the milestone close (independent security review +
  MILESTONE-AUDIT + archaeologist refresh). A single slip in any one stalls the entire critical path
  (Progress: "any of 21/22/23 → 25"). This mirrors v3 RT:MAJOR-8 (Phase-15 overload).
- **Evidence:** ROADMAP lines 176-192 (six SCs spanning 4 reqs + close); Progress lines 197-200
  (critical path funnels through 25).
- **Fix (fold into the Phase list):** Split into **25a — mechanical safety + determinism gates**
  (SEC-05 spec/negative-control/high-throughput + BUILD-08 determinism suite; the objective, testable
  gates) and **25b — output/release/close** (OUT-07 SARIF mapping + BUILD-07 reproducible artifacts +
  docs + security review + MILESTONE-AUDIT). 25a's gates then protect 25b, and each is verifiable in one
  pass.

---

## MINOR (correctness/clarity; fix opportunistically)

### MINOR-1 — PERSIST-05 frames "redb MSRV 1.90 verified against the pinned toolchain" as a build-blocker risk; it is already satisfied (pin = 1.96.0), so the SC is trivially true.
- `rust-toolchain.toml:2` pins `channel = "1.96.0"` ≥ redb 4.1's MSRV 1.90 (edition 2024, also met).
  De-risk the wording: keep a one-line CI assertion (`rustc --version ≥ 1.90` under `persist`), but stop
  treating it as an open risk — it cannot block. (redb-frontier.md lines 26-29, 246-248.)

### MINOR-2 — SEC-05's "extend the SMTC spec to cover `submit_form_multipart`" is imprecise: the spec is **module-scoped**, so a harness-resident method is already covered, and the build caps at 2 sources.
- `send-monopoly.yaml` sources are the module scopes `detect` + `evo` (lines 6-8), with `detect::harness`
  the sanctioned egress; a new method **inside** `harness.rs` is auto-covered the moment it is written,
  and the description notes the taint-query endpoint cap is **2 entries** — you cannot add a third source.
  Reframe SEC-05 as *"keep multipart egress inside `harness.rs`; re-run the existing spec + negative
  control; add the high-throughput multi-send test"* — and run it **from P22 onward**, not only at P25
  (the v3 RT:MAJOR-2 lesson). BOLA needs no spec change at all (reuses `inject_as`, already covered).

### MINOR-3 — Taint end-to-end is verifiable only via the `#[ignore]` real-Chrome acceptance (a fixed 120ms `settle()`); BUILD-08's "determinism suite covers taint markers" tests marker generation/absorb, not source→sink detection. State the scope.
- `sidecar/src/main.rs:445-447` (`settle()` = fixed 120ms sleep — a readiness smell as async sinks
  grow); read-back is a single post-settle poll (`main.rs:399-420`). The network-free suite can only
  cover marker minting + the proto `absorb`, exactly as EVO-10 does for execution-XSS. Make TAINT-04/
  BUILD-08 explicit that the flow itself is proven by the ignored real-Chrome test, and note the
  plan-note quiet-period replacement (ROADMAP line 166) is a determinism-hardening item.

### MINOR-4 — Coincidental-substring taint FPs are acknowledged but not pinned to a testable rule.
- dom-taint.md pitfall lines 203-206 recommends high-entropy markers + a "dangerous-position" match (or
  pairing with execution for Firm). TAINT-01/TAINT-02 mention high-entropy markers but leave the
  match rule soft. Fold a clause into TAINT-01: *"a flow requires a full high-entropy marker match (not
  a short/low-entropy substring); flow-alone is Tentative, flow+execution is Firm"* — mirrors the
  existing canary full-token discipline (`default_executor.rs:514-539`).

### MINOR-5 — BOLA-01's "enumerate only Numeric ids" leaves numeric-suffix/composite ids (`order-1042`, `1042.json`) as a plan-note "decision to settle" — clarify v4 scope.
- bola-enum.md open-Q5 lines 266-267 flags `order-1042` as a common shape with scope-creep risk. BOLA-01
  SC says "Numeric ids" only; decide explicitly whether numeric-suffixed ids are in-scope for v4 (recall
  win) or deferred (keeps the parser tight), so the SC is unambiguous.

---

## What's already right — do NOT change these (independently verified this pass)

1. **`inject_as` reuse for BOLA is sound (BOLA-02).** `harness.rs:247-311` substitutes the payload at the
   `PathSegment`/`QueryParam` locus and issues a GET through all five gates; a POST candidate is denied
   by gate 2 (`:264`). No new send path, read-only by construction. The claim holds against the code.
2. **`HarnessResult` already carries `headers` + `final_url`** (`harness.rs:187-192`, `retain_headers`
   `:651-665`) — the v3 BLOCKER-1 is fixed; BOLA's classifier and the upload redirect signal have their
   inputs.
3. **`run_scan` is fully sequential** (`mod.rs:181-199`) — BOLA enumeration order is deterministic given
   the pure-function window; no concurrent-budget race (BOLA-04's determinism half is achievable).
4. **`proto` is serde-only** (`proto/src/lib.rs:1-17`) — a `WireTaintFlow` addition keeps it browser-free
   (TAINT-03's isolation half holds); the response-side mirror of `WireRevealEdge` is the right shape.
5. **redb is pure-Rust and off-by-default is the correct shape** (redb-frontier.md §2; the reserved
   `persist` feature comment at `Cargo.toml:86`) — the FrontierStore seam keeps redb out of the default
   graph and the hot path. Sound.
6. **The three real landmines are correctly identified:** file-input mis-fill (`gene_pool` gives every
   named input a `TypeText`/`Select` gene, no `file` branch — `default_executor.rs:280-291`, sent as
   urlencoded in `evaluate:392-393`); missing `Form.enctype` (`surface.rs:37-44` — only `method/action/
   inputs`); digest×multipart (`auth.rs:285-290` `send_digest_auth` retries the 401 challenge and cannot
   replay a consumed multipart body). All three fixes as specified are correct.
7. **Gate-denied = neutral holds for the new egress** — `evaluate` returns `SequenceOutcome::default()`
   on any harness `Err` (`default_executor.rs:494-496`), and the budget decrement stays at gate 4
   (`harness.rs:351-361`), so a denied multipart submit sends nothing and leaves the budget untouched
   (the RT:BLOCKER-3 neutral guarantee extends to uploads for free).
8. **Evo's own `--evo-max-requests` sub-budget** (`default_executor.rs:49-60`) already resolved the v3
   RT:MAJOR-12 starvation for evo — the pattern is real (it just doesn't transfer to BOLA, MAJOR-1).

---

## Summary table (v4.0)

| # | Grade | Phase/Req | One-line |
|---|---|---|---|
| B1 | BLOCKER | P22/P25 · UPLOAD-01/BUILD-07 | multipart adds `mime`/`mime_guess`/`base64` to the default graph → contradicts "no new default dependency"; reword invariant to banned-dep-classes |
| B2 | BLOCKER | P21 · BOLA-01/BOLA-03 | userC guard optional → ships the paper's dominant FP (phpBB 374/385) as High; require triad for Firm, else cap Tentative |
| M1 | MAJOR | P21 · BOLA-04 | "enum sub-budget" doesn't reserve — enum reads decrement the shared detect budget (`harness.rs:275-285`); use a separate pool/partition |
| M2 | MAJOR | P24 · TAINT-01/03/04 | non-URL taint markers can't be deterministically seeded — `SidecarRequest` has no seed/marker field; add a request-side wire field |
| M3 | MAJOR | P22/P25 · UPLOAD-01/BUILD-08 | `build_repr_request` hardcodes urlencoded CT (`harness.rs:637-638`) + random boundary → wrong & nondeterministic; require a semantic multipart repr |
| M4 | MAJOR | P23 · PERSIST-05/BUILD-07 | `QueueItem` serde + `url/serde` must be `persist`-gated or the byte-identical/zero-size default binary claim breaks |
| M5 | MAJOR | P22/P23 · PERSIST-01 | "P22⟂P23 independent" false — persisted `Population` serde is coupled to P22's `Gene::Upload`; sequence/bump schema_version |
| M6 | MAJOR | P25 · BUILD-08 | no fixture-state-reset for the new upload POST egress → upload tests non-reproducible (v3 RT:MAJOR-7 reintroduced) |
| M7 | MAJOR | P25 | overloaded (2 safety mechs + 2-schema output + 4-path determinism + 3 artifacts + docs + close); split 25a/25b |
| m1 | MINOR | P23 · PERSIST-05 | redb MSRV 1.90 already met by the 1.96.0 pin — de-risk to a one-line assertion |
| m2 | MINOR | P25 · SEC-05 | spec is module-scoped (harness method auto-covered; 2-source cap); reframe as re-run + neg-control, run from P22 |
| m3 | MINOR | P24 · TAINT-04/BUILD-08 | taint flow proven only by `#[ignore]` real-Chrome + fixed 120ms `settle()`; state the coverage scope |
| m4 | MINOR | P24 · TAINT-01 | pin the coincidental-substring FP rule (full high-entropy match; flow-alone=Tentative) |
| m5 | MINOR | P21 · BOLA-01 | clarify numeric-suffix/composite id (`order-1042`) scope for v4 |

---

## Carried v3.0 tags (preserved — still cited by v4 ROADMAP/REQUIREMENTS `[RT:*]`)

The v4 documents reference these v3.0 red-team findings by their original tag. Definitions retained so
those citations resolve; all four were **addressed** in the shipped code and are re-verified here.

- **RT:BLOCKER-3 — gate-denied submission = neutral.** Now enforced: `evaluate` returns
  `SequenceOutcome::default()` on any harness `Err` (`default_executor.rs:494-496`). Extends to uploads
  for free (see "already right" #7). Cited by ROADMAP line 112 / UPLOAD-01.
- **RT:MAJOR-6 — determinism is only bit-exact under fixed/canned responses, not live network.**
  Carried into PERSIST-03: resume is deterministic for the GA decision layer given identical/canned
  observations; live-network non-reproducibility is documented, not over-promised. Cited by ROADMAP
  line 126 / REQUIREMENTS PERSIST-03.
- **RT:MAJOR-11 — multipart upload (paper w3) had no send path.** Closed by Phase 22 (UPLOAD-01/03):
  `submit_form_multipart` + `Action::Upload` + w3 folded into `R_fill`. The `execute.rs` "uploads out of
  scope" debt is removed. Cited by ROADMAP line 86 / UPLOAD-03.
- **RT:MAJOR-12 — evo/detect budget arbitration (starvation).** Resolved for evo via a **separate**
  `EvoEgressConfig.budget_max` / `--evo-max-requests` (`default_executor.rs:49-60`). NB: this fix does
  **not** cover BOLA enumeration, which shares the detect budget — see v4 MAJOR-1.
