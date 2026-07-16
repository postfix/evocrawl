---
phase: 22
phase_type: implementation
hard_bar: true
security_relevant: true
design_fork: resolved (payload=fixed-synth+esm_upload{n}; reuse --evo-submit-forms; multi-file=one part/field)
---

# Phase 22 — File-upload / multipart interaction & w3 reward

## What this phase delivers
Widen the interaction surface so **upload forms become exercisable**, and restore the paper's
**w3** upload reward — under the three locked v4 constraints (single-static-musl, send-monopoly,
black-box).

- A new gated `Harness::submit_form_multipart` (inside `harness.rs`, so the module-scoped SMTC
  send-monopoly spec auto-covers it) that posts `multipart/form-data` with text parts + in-memory
  `Part::bytes` file parts through the IDENTICAL gate chain via `identity.auth_ctx.send`.
- A multipart-aware **semantic** `build_multipart_repr_request` — `Content-Type:
  multipart/form-data`, text fields, and each file as `file:<name> (<len> bytes, <mime>)`, NEVER the
  random boundary/wire bytes (RT:MAJOR-3).
- Extractor captures `Form.enctype`; `Form::is_multipart()` (enctype ≈ multipart OR any file input).
- A new `Action::Upload` gene + seed-deterministic `UploadGen`/`SynthUpload` (benign, non-executable,
  size-bounded, non-traversing `esm_upload{n}.txt` canary payloads).
- Paper **w3** restored: `SequenceOutcome.uploaded` folded into `R_fill` reusing `w_fill`.
- reqwest `multipart` feature (NOT `stream`); `mime`/`mime_guess`/`base64` allowlisted pure-Rust deps.

## The verifiable bar (Q this phase establishes)
- Multipart egress obeys scope→method→destructive→budget→rate; no upload without
  `--evo-submit-forms`→`allow_destructive`; gate-denied = neutral (budget untouched); Digest×multipart
  refused explicitly (Bearer/API-key/cookie/Basic work).
- The semantic repr is byte-identical across runs for a fixed seed and contains no boundary token.
- File inputs are driven by `Action::Upload`, never mis-filled as urlencoded text; the urlencoded
  path is unchanged and still tested.
- send-monopoly text-scan tests + SMTC spec pass; negative control fires under `--features
  test-bypass`; banned-dep-class absent from the default `cargo tree`.

## P this phase assumes (from prior work, unchanged)
- The v2 send harness (`Identity`/`AuthContext::send`/gate chain) and the v3 evo executor
  (`DefaultExecutor`/`ValueGen`/five-proxy `SequenceOutcome`+`WeightedFitness`) exist and are green.
- Substrate note: SMTC LSP is COLD; `cargo build/test/clippy` is the authoritative gating bar. The
  ldd/musl-static check is UNAVAILABLE here (`x86_64-linux-musl-gcc` missing) — the banned-dep-CLASS
  invariant is verified via `cargo tree -p evocrawl -e no-dev` instead.
