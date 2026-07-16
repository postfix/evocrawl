# v4.0 Research — Synthesis (architect, in-band)

**Date:** 2026-07-16 · **Inputs:** redb-frontier.md, bola-enum.md, multipart-upload.md, dom-taint.md
**Verdict:** all four v4 features are feasible **without breaking any locked constraint**. Each extends an
existing v3 subsystem at its documented limitation and reuses substrate that already exists. Confidence HIGH
(external claims cited to docs/paper/OWASP; integration points read from real source).

## The one cross-cutting result

Every feature holds all three locked constraints *by construction*, because each reuses an existing seam
rather than adding a parallel one:

| Constraint | redb frontier | cross-object BOLA | multipart upload | DOM taint |
|---|---|---|---|---|
| **Single-static-musl default** | off-by-default `persist` Cargo feature; redb is pure-Rust (libc is wasi-only-gated) → default binary byte-identical | detection-only, no new dep | reqwest `multipart` feature (pure-Rust mime/mime_guess/base64), pulled by default build but no C/TLS change | sidecar-only, **zero** new deps; proto stays browser-free |
| **Send-monopoly gates** | no egress (local disk I/O only) | reuses `Harness::inject_as` (gated GET) — **no new send path** | new `submit_form_multipart` runs the **identical** gate chain scope→method→destructive→budget→rate | all browser egress via the sidecar's existing CDP-Fetch gate |
| **Black-box (no target instrumentation)** | n/a | reads only, no writes | client-side action count (w3) — no target read | page-JS instrumentation is **our** client, not the target's server (same justification as the CDP-Fetch gate) |
| **Determinism (seeded)** | persist ChaCha `(seed,stream,word_pos)` → same GA stream on resume | pure-function delta window (no RNG) | seed-derived `UploadGen` (fixed bytes + filename) | high-entropy seed-derived markers; single post-`settle` poll |

## Per-feature decisions (locked for planning)

**redb resumable frontier** — redb **4.1.0**, pure-Rust ACID KV. Gate behind off-by-default `persist` feature +
a `FrontierStore` trait seam (`RedbStore` impl). Checkpoint at the coordinator's existing determinism barrier;
durable set = frontier queue+`next_seq`, `visited`, `evo_seen`, `EngineConfig`+generation+`Population`, and the
ChaCha `(seed,stream,word_pos)`. **Do not** persist per-host GCRA rate state (politeness, not correctness).
Atomic god-byte commits → mid-checkpoint crash resumes from prior valid checkpoint; corrupt/incompatible db =
**fail open** (fresh crawl). CLI `--persist <path>` / `--resume <path>`. **Risk:** redb MSRV **1.90** — verify
the pinned toolchain before committing. Honest caveat (RT:MAJOR-6 carried): resume is bit-deterministic for the
GA decision layer only, not live network I/O.

**Cross-object IDOR / BOLA** — extend `IdorDetector` with a second pass after the same-object legs. Reuse
`inject_as` (id-mutation primitive, gated GET), `normalize()`, `similarity()`, thresholds, `seen`, the
`Finding{kind:"idor",cwe:639,High}` shape. New: id parser (**enumerate Numeric only**; UUID/opaque skipped per
OWASP — GUIDs are the mitigation), deterministic delta-window `W(base)=base±k ∪ {1,2}` (pure fn), per-identity
object-set classification (DENIED/ABSENT/PUBLIC/PRIVATE via **per-enumerated-id** anonymous read + per-identity
soft-404 template), cross-set ownership inference. **The dominant FP is public-resource misclassification**
(paper §V-C: phpBB 374/385) → the public guard MUST be per-id, plus generic-template + enforcement-exists
guards. Optional co-equal **userC** identity = the paper's triad noise oracle (big FP win when present). CLI
`--idor-enum-window`/`--idor-enum-max` (+ optional userC creds). **Risk:** budget amplification (|identities|×|W|
reads) → dedicated sub-budget so enumeration can't starve XSS.

**File-upload / multipart** — add `submit_form_multipart` mirroring `submit_form_multi` (same 5 gates), reqwest
`multipart` feature only (**not** `stream`; in-memory `Part::bytes`). Capture `Form.enctype` in the extractor;
route file-bearing forms (`enctype=multipart/form-data` OR any `input.kind=="file"`) via a new `Action::Upload`
gene + seed-deterministic `UploadGen` (benign, size-bounded, non-traversing payload; filename/content doubles as
the reveal canary). Restore paper **w3** by folding uploaded-file count into `R_fill` (reuse `w_fill`; paper
w2≈w3=20) — closes red-team **MAJOR-11**. Already destructive-gated via `--evo-submit-forms`. **Risk/edge:**
Digest auth × multipart is incompatible (consumed body can't be replayed on 401 challenge) — document as
unsupported. Semantic `ReproducibleRequest` repr (random boundary → non-deterministic wire bytes).

**Full live-DOM XSS taint** — extend the sidecar `INIT_SCRIPT` with **marker-taint**: tag canonical sources
(location/URL, referrer, postMessage, storage, window.name) with high-entropy seed-derived markers; hook
canonical sinks (eval/Function, innerHTML/outerHTML/insertAdjacentHTML/document.write, setAttribute,
script.src, setTimeout-string, location); on each sink, substring-match a marker → push a flow into
`window.__evocrawl.taint[]`; read back via the existing post-`settle` poll. New `WireTaintFlow` in proto (mirror
`WireRevealEdge`), absorbed in `SidecarExecutor` (mirror `execution_xss`). This is the increment **beyond** the
paper's XVD (which is execution-confirmation + source attribution, §III-C1) — from "a payload executed" to
"which source → which sink." Engine-level byte-precise taint (Foxhound/DOMsday) is **disqualified** (requires a
modified browser → breaks the user-provided-Chrome premise). **Honest ceiling:** marker/substring taint, not
byte-precise — label `xss: taint`, distinct tier; transformed/encoded flows are missed. Sidecar-only, zero deps,
isolation invariant untouched.

## Open questions routed into planning (decide at discuss/plan)

- **redb:** checkpoint interval default (generation-boundary + ~500 URLs + graceful-stop?); serde codec
  (serde_json vs bincode); one-file-per-run vs run-id-keyed; does resumed evo re-observe the sidecar RevealMap?
- **BOLA:** first-class userC identity or accept degraded FP without it?; harvest sibling ids from list/index
  endpoints (higher recall) or blind delta only?; built-in access-denied keyword set?
- **upload:** honor `accept`-hint MIME vs fixed text+PNG pair?; separate `--evo-uploads` opt-out vs reuse
  `--evo-submit-forms`?; multi-file (`multiple`) support in v4?
- **taint:** does a confirmed flow feed fitness or detection-only?; which sources are in-scope for v4 (URL easy;
  referrer/name/storage/postMessage need deliberate seeding)?; replace fixed 120ms `settle()` with a bounded
  quiet-period wait as sink coverage grows?

## Watch out for

- redb **MSRV 1.90** toolchain gate (build-blocker if the pinned toolchain is older).
- BOLA **public-resource FP** is the paper's own dominant failure — per-id anon guard is non-negotiable.
- **Budget amplification** from BOLA enumeration starving other detectors.
- **Digest + multipart** incompatibility.
- DOM-taint **marker fidelity** honesty (don't over-claim "taint tracking"); async-sink **determinism** vs the
  fixed-sleep `settle()` smell.
