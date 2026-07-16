# Requirements: EvoCrawl (Rust) — v4.0 Durability & Deep Detection

Milestone type: **brownfield build** on the shipped v1.0 + v2.0 + v3.0 foundation. Burn down the v4
backlog — make the crawler **durable** (resumable frontier), the detection **deeper** (cross-object
IDOR + full live-DOM XSS taint), and the interaction surface **wider** (file-upload/multipart) — under
three locked co-driver constraints:

1. **Single-static-musl default holds — banned dependency CLASSES, not a crate-count.** The default
   `x86_64-unknown-linux-musl` binary stays one self-contained static binary with **no C / OpenSSL /
   native-tls / `*-sys` / browser dependency**. redb persistence is an off-by-default Cargo feature;
   live-DOM taint is sidecar-only; the multipart send path is a pure-Rust reqwest feature whose crates
   (`mime`/`mime_guess`/`base64`) are enumerated + allowlisted. `[RT:BLOCKER-1]`
2. **Send-monopoly preserved.** Every new send path obeys the v2 harness gate chain
   (scope→method→destructive→budget→rate). No bypass; a gate-denied send is neutral.
3. **Black-box fitness only.** No target instrumentation. Grey-box lab fitness (DB-binlog/coverage)
   stays deferred. Page-JS instrumentation in *our* browser is our client, not the target's server.

Every requirement is **testable** and behavior-centric. Design is grounded in `.planning/research/v4/`
(SUMMARY + per-feature files) and the paper `.planning/reference/paper/2025-366-paper.pdf` (§III–V).
The independent red-team (`.planning/ROADMAP-REDTEAM.md`, verdict SHIP-WITH-CHANGES) is folded in —
see the `[RT:…]` tags.

REQ-ID format: `CATEGORY-NN`. **New** categories: PERSIST, BOLA, UPLOAD, TAINT. **Extended** from
v1/v2/v3: OUT, SEC, BUILD.

> **v1.0 (27 reqs) + v2.0 (23 reqs) + v3.0 (16 reqs) — all VALIDATED and SHIPPED.** See
> `.planning/MILESTONE-AUDIT.md` and `MILESTONES.md`. Not re-listed here.

## v4.0 Requirements

### PERSIST — Resumable, durable frontier (redb)

- [ ] **PERSIST-01**: With `--persist <path>`, a `crawl`/`crawl --evo` run durably checkpoints its
  state to a redb file. Absent the flag, behavior is byte-identical to today (pure in-memory). The
  checkpoint captures the frontier queue (`QueueItem`s + `next_seq` + `scored`), the `visited` dedup
  set, the `evo_seen` content-dedup set, and (under `--evo`) `EngineConfig` + current generation +
  `Population`.
- [ ] **PERSIST-02**: With `--resume <path>`, an interrupted run **continues from where it left off** —
  the surface already crawled is NOT re-fetched (visited/dedup survive), the frontier resumes its
  remaining ordered work, and the evo population/generation resume. Verified by a kill-mid-run → resume
  → completes-remaining-work integration test.
- [ ] **PERSIST-03**: A resumed **evo** run continues the **same GA decision stream** (deterministic
  under a fixed seed given identical/canned observations) by persisting and restoring the ChaCha RNG
  position `(seed, stream, word_pos)` — proven by a checkpoint-mid-run vs run-to-completion
  byte-identical decision-log test on canned responses. The live-network non-reproducibility limit
  (GA-layer determinism only) is documented, not over-promised. `[RT:MAJOR-6 carried]`
- [ ] **PERSIST-04**: Checkpoints are **atomic and crash-safe**: a crash mid-checkpoint resumes from
  the previous valid checkpoint (redb god-byte commit), and re-dispatched-but-incomplete work is
  absorbed idempotently by dedup on resume. A corrupt, incompatible-`schema_version`, or
  mismatched-`config_hash` db **fails open** (starts a fresh crawl with a warning) — it NEVER crashes
  the process or silently resumes a different run. **A pre-`Action::Upload` checkpoint (older gene enum)
  fails open cleanly via `schema_version`, never mis-resumes** `[RT:MAJOR-5]`. Verified by corrupt-db,
  config-mismatch, and stale-schema tests.
- [ ] **PERSIST-05**: Persistence is gated behind an **off-by-default `persist` Cargo feature** behind
  a `FrontierStore` trait seam (no-op in-memory default + `RedbStore` impl). **The serde derives on
  default-build types (`QueueItem`, etc.) are `#[cfg_attr(feature="persist", derive(Serialize,
  Deserialize))]` and `url/serde` is pulled ONLY under `persist`** `[RT:MAJOR-4]`, so the **default**
  musl-static binary neither links redb/serde-of-`Url` nor changes size — SC: a default `cargo build`
  is byte-identical with vs without the persist plumbing (or `persist`-off `cargo tree` shows no redb
  and no `url/serde` edge). Per-host GCRA rate state is intentionally NOT persisted (politeness, not
  correctness). **redb MSRV 1.90 is already satisfied by the pinned 1.96.0 toolchain — a one-line
  `rustc ≥ 1.90` assertion under `persist`, not an open build risk** `[RT:MINOR-1]`.

### BOLA — Cross-object IDOR / object-enumeration (extends v2 IDOR, CWE-639)

- [ ] **BOLA-01**: The IDOR detector adds a **cross-object pass**: at an id-bearing locus
  (`PathSegment` / id-like `QueryParam`) it parses the observed id and enumerates sibling ids over a
  **bounded, deterministic delta window** (a pure function of `(base, window, anchors)` — no RNG — so
  seed-reproducible), detecting when one identity reads **another identity's different private object**
  (severity High, CWE-639). **Enumerable id shapes: pure Numeric AND numeric-suffixed composites
  (`order-1042`, `1042.json`) — parse the numeric component; UUID/opaque/hashid are recorded
  non-enumerable and skipped** (OWASP: GUIDs are the mitigation) `[RT:MINOR-5]`.
- [ ] **BOLA-02**: Every enumerated read reuses the gated harness primitive (`inject_as`, GET-only) and
  passes **all five send-monopoly gates**; the cross-object pass introduces **no new send path** and
  **never writes** (non-GET candidates are method-gate-denied unless `--allow-destructive`). Proven by a
  test asserting only gated GETs are issued.
- [ ] **BOLA-03**: The cross-object decision applies **per-enumerated-id false-positive guards** so it
  does not flood on the paper's dominant failure mode (public-resource misclassification — §V-C phpBB
  374/385): (a) an **active per-id anonymous read** classifies PUBLIC/shared objects out; (b) a
  per-identity **soft-404 / not-found template** classifies ABSENT out; (c) a **generic-template**
  guard requires object distinctness across the window; (d) a finding requires the reader's object
  fingerprint to match the **owner-evidence** identity's PRIVATE object (not merely "got a 2xx") AND
  evidence that per-object authz exists somewhere in the window. **`[RT:BLOCKER-2]` The honesty contract
  is structural, not confidence-only: a finding is Firm/High ONLY when the paper's triad `userC`
  noise-subtraction was applied AND an enforcement-exists witness fired; WITHOUT `userC`, the detector
  caps at Tentative** (`normalize()` alone does not strip per-user content, so the non-triad path is the
  paper's 97%-FP path and must never ship as High). SC: **a personalized-but-not-leaked fixture** (same
  object shell, different username/email) yields **no High finding** without `userC`.
- [ ] **BOLA-04**: Enumeration is **bounded and cannot starve other detectors — by mechanism, not by
  name** `[RT:MAJOR-1]`: enumeration draws from a **reserved budget partition separate from the shared
  detect budget** (mirroring `EvoEgressConfig::budget_max`) so BOLA reads never deduct from the pool XSS
  / same-object IDOR use; `--idor-enum-window` and `--idor-enum-max` cap per-locus reads; enumeration
  order is deterministic under seed. Findings reuse the existing `seen` dedup (one finding per endpoint
  × identity-pair, leaked ids listed in evidence). SC: a **negative-control** properly-authorized
  endpoint yields no finding, AND **XSS still runs to completion when BOLA enumeration hits its cap**.

### UPLOAD — File-upload / multipart interaction (restores paper w3, closes RT:MAJOR-11)

- [ ] **UPLOAD-01**: The harness gains a **`submit_form_multipart`** send method (mirroring
  `submit_form_multi`, **inside `harness.rs`**) that posts `multipart/form-data` with text parts +
  in-memory synthesized `Part::bytes` file parts, routed through the **identical** send-monopoly gate
  chain via `identity.auth_ctx.send`; reqwest `multipart` feature only (not `stream`) — the pure-Rust
  crates it pulls are allowlisted per the banned-dep-class invariant `[RT:BLOCKER-1]`. **A
  multipart-aware, semantic `build_repr_request`** `[RT:MAJOR-3]` records `Content-Type:
  multipart/form-data`, the text fields, and each file as `file:<name> (<len> bytes, <mime>)` — never
  the random boundary/wire bytes (the current `build_repr_request` hardcodes urlencoded and must not be
  reused for multipart).
- [ ] **UPLOAD-02**: Upload forms are **detected and exercised**: the extractor captures
  `Form.enctype`, and a form is treated as multipart when `enctype ≈ multipart/form-data` OR it has any
  `input.kind == "file"`. File inputs are driven by a new **`Action::Upload`** gene (no longer
  mis-filled as garbage urlencoded text); text fields still flow through the unchanged urlencoded path.
- [ ] **UPLOAD-03**: The paper's **w3 "uploaded files" reward** is restored — attached-file count
  contributes to fitness, **folded into `R_fill`** (reuses `w_fill`; paper w2≈w3=20; no divergent
  constant), and `SequenceOutcome` reports `uploaded`. Closes red-team **MAJOR-11**; the `execute.rs`
  "uploads out of scope" debt comment is removed.
- [ ] **UPLOAD-04**: Synthesized upload payloads are **benign, non-executable, size-bounded (request
  cap), non-traversing (no `../`/null-byte/double-extension), and seed-deterministic** — fixed content
  + a monotonic `esm_upload{n}` filename that doubles as a **reveal canary** (full-token matched). No
  EICAR/webshell/attack payloads in the default crawler. **The semantic repr (UPLOAD-01) is
  byte-identical across runs for a fixed seed — no reqwest boundary token appears in it** `[RT:MAJOR-3]`.
- [ ] **UPLOAD-05**: Uploads stay behind the existing **destructive opt-in** (`--evo-submit-forms` →
  `allow_destructive`); no upload is sent without it, the destructive-URL blocklist applies, and a
  gate-denied upload is neutral (budget untouched). The **Digest-auth × multipart** incompatibility (a
  consumed multipart body cannot be replayed on the 401 challenge) is handled explicitly — documented
  as unsupported (Bearer/API-key/cookie/Basic work), not silently corrupt.

### TAINT — Full live-DOM XSS taint (opt-in Tier-5 sidecar)

- [ ] **TAINT-01**: The sidecar's injected `INIT_SCRIPT` gains a **marker-taint** layer that tags
  canonical client-side **sources** (location/URL, `document.referrer`, `postMessage` data, `localStorage`/
  `sessionStorage`, `window.name`) with **core-minted, seed-derived high-entropy markers** and hooks
  canonical **sinks** (`eval`/`Function`, `innerHTML`/`outerHTML`/`insertAdjacentHTML`/`document.write`,
  `setAttribute`, `script.src`, string `setTimeout`/`setInterval`, `location` assignment); a
  source-marker reaching a sink is recorded as a **source→sink flow**. **A flow requires a FULL
  high-entropy marker match, not a short/low-entropy substring** `[RT:MINOR-4]`.
- [ ] **TAINT-02**: A confirmed source→sink flow surfaces as a **distinct, honestly-labelled finding**
  (`xss: taint`), separate from the existing `xss: execution`/`xss: structural` tiers; **flow+execution
  = Firm, flow-alone = Tentative** `[RT:MINOR-4]`. The **marker/substring-taint fidelity ceiling**
  (misses base64/hash/split-rejoin-transformed flows; not byte-precise like Foxhound) is documented; the
  report layer's honesty/docs-guard discipline (OUT-06) is not violated.
- [ ] **TAINT-03**: DOM taint is **sidecar-only and adds no banned dependencies**. New wire types keep
  the `proto` crate browser-free — **a request-side channel `taint_seed`/`taint_markers` on
  `SidecarRequest` (core-minted from the run seed) `[RT:MAJOR-2]`** AND the response-side
  `WireTaintFlow` + `taint_flows` on `SidecarResponse` (mirroring `WireRevealEdge`). The default
  single-static-musl build is unchanged and the **sidecar isolation invariant holds**
  (`scripts/isolation-gate.sh` + `tests/sec_regression.rs` pass unmodified).
- [ ] **TAINT-04**: Taint collection is **deterministic and black-box** — markers expand
  deterministically from the run seed (reuse `ValueGen` discipline) via the request-side channel, and a
  single post-`settle()` poll read-back (no event-push nondeterminism); the page-JS instrumentation runs
  in *our* Chrome (our client), never instruments the target's server. **The source→sink flow itself is
  proven by a real-Chrome `#[ignore]` acceptance (fixture `location.hash → innerHTML`); the network-free
  suite covers marker minting + proto `absorb` only** `[RT:MINOR-3]`. Scope is same-origin/top-frame
  (documented).

### OUT — Honest findings output (extends v1/v2/v3 OUT)

- [ ] **OUT-07**: The new v4 findings surface in the existing **JSON / NDJSON / SARIF 2.1.0** output
  with correct `kind`/CWE/confidence and **honest fidelity labels** — cross-object BOLA as an IDOR
  finding (CWE-639) whose evidence names the reader/owner-evidence/leaked-id triple; DOM taint as
  `xss: taint` distinct from execution/structural. The SARIF rule/result mapping is extended and
  validated by a schema-checked output test; no proxy signal is presented as server-truth.

### SEC — Scanner safety under v4 (extends v1/v2/v3 SEC)

- [ ] **SEC-05**: The **module-scoped send-monopoly whole-crate SMTC spec** is **re-run** to cover the
  new v4 egress. Because the spec scopes the `detect`/`evo` modules (2-source cap), a
  `submit_form_multipart` method kept **inside `harness.rs`** is **auto-covered**, and BOLA enumeration
  reuses the already-covered `inject_as` — so no spec source is added `[RT:MINOR-2]`. The spec fails if
  any `evo::`/`detect::` symbol reaches request-send outside the shared gate module, is proven fireable
  by a negative control, and a test demonstrates scope/method/destructive/budget/rate guards hold under
  **high-throughput multipart upload and BOLA enumeration**. **The re-run + negative control run from
  Phase 22 onward** (the moment the multipart egress lands), not only at the hardening phase.

### BUILD — Packaging & quality (extends v1/v2/v3 BUILD)

- [ ] **BUILD-07**: The **default** `x86_64-unknown-linux-musl` build remains a **single static binary**
  whose CI gate asserts **banned dependency CLASSES** `[RT:BLOCKER-1]` — `ldd` = "not a dynamic
  executable"; `cargo tree` asserts redb + browser/OpenSSL/native-tls/`*-sys` are **absent** from the
  default graph, with the multipart pure-Rust crates (`mime`/`mime_guess`/`base64`) on an explicit
  allowlist (never a raw crate-count diff), and a **negative control** (adding redb or a browser dep to
  the default graph fails CI).
- [ ] **BUILD-08**: v4 ships a **deterministic, network-free test suite** extension covering every new
  stochastic path (BOLA enumeration order, `UploadGen` payloads + the **semantic multipart repr**
  `[RT:MAJOR-3]`, taint marker minting + `absorb`, resumed-RNG decision stream). **Upload/mutation
  integration tests either reset fixture state per run or drive off canned/recorded responses; multipart
  determinism is exercised via `UploadGen` + the semantic repr, not a live stateful POST** `[RT:MAJOR-6]`;
  redb-backed tests reset/scope their db per run. The release is reproducible: the default static musl
  binary + a separately-built `persist`-feature binary + the separate `evocrawl-sidecar` artifact.

## v5.0+ (Deferred — the product vision beyond this milestone)
- **Grey-box / instrumented lab-mode fitness** — the paper's DB-binlog submission reward +
  Xdebug/Coverband coverage fitness + coverage-benchmark parity (requires instrumenting the target).
- **Byte-precise engine-level DOM taint** (Foxhound/DOMsday-class) — needs a modified browser; breaks
  the user-provided-Chrome premise. v4 ships marker/substring taint only.
- **Sibling-id sourcing from list/index endpoints** for BOLA (producer→consumer recall beyond the delta
  window); blind-XSS out-of-band collaborator; WAF-evasion payload evolution.
- Non-Linux (Windows/macOS) release engineering; distributed/multi-node crawling.

## Out of Scope (v4.0, with reasoning)
- **Reading the target DB/binlog or coverage instrumentation** — grey-box; banned. Fitness stays
  black-box; lab-mode grey-box is v5.
- **A browser in the default build** — breaks single-static-musl; the sidecar (incl. DOM taint) is
  out-of-process + opt-in.
- **Byte-precise DOM taint** — requires a modified browser; v4 is marker taint, honestly labelled.
- **Enumerating UUID/opaque id spaces** — non-enumerable by design (OWASP mitigation); wasted budget.
- **Attack upload payloads** (EICAR/webshells/traversal) — out of the default black-box crawler's
  remit; benign synthesized files only.
- **New detector *engines*** — v4 extends the shipped IDOR detector (cross-object) and the sidecar XSS
  oracle (taint); it does not add a new detector kind.

## Traceability

| REQ-ID | Phase |
|---|---|
| BOLA-01, BOLA-02, BOLA-03, BOLA-04 | 21 |
| UPLOAD-01, UPLOAD-02, UPLOAD-03, UPLOAD-04, UPLOAD-05 | 22 |
| PERSIST-01, PERSIST-02, PERSIST-03, PERSIST-04, PERSIST-05 | 23 |
| TAINT-01, TAINT-02, TAINT-03, TAINT-04 | 24 |
| SEC-05, BUILD-08 | 25 |
| OUT-07, BUILD-07 | 26 |

_All 22 v4.0 requirements mapped (BOLA 4, UPLOAD 5, PERSIST 5, TAINT 4, SEC 1, BUILD 2, OUT 1).
Coverage: 100%._
