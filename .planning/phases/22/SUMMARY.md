# Phase 22 — Summary (File-upload / multipart interaction & w3 reward)

**Verdict: passed.** All six ROADMAP success criteria (UPLOAD-01..05 + SEC-05 re-run) implemented,
tested, and verified. 241 baseline tests + 17 new = **258 passing / 0 failed**; clippy adds zero new
findings; send-monopoly (text-scan + SMTC + negative control) holds; banned-dep-class absent.

## What changed (files + symbols)

- **`Cargo.toml`** — reqwest gains the `multipart` feature (NOT `stream`); new direct dep
  `mime_guess = "2"` (allowlisted pure-Rust, for `UploadGen` MIME derivation).
- **`src/surface.rs`** — `Form.enctype: Option<String>` (`#[serde(default)]`, report back-compat) +
  `Form::is_multipart()` (enctype ≈ `multipart/form-data` OR any `input.kind=="file"`).
- **`src/extract.rs`** — `forms_from_doc` captures the `enctype` attribute (trimmed, lower-cased).
- **`src/evo/gene.rs`** — new fill-class `Action::Upload` variant (doc updated).
- **`src/detect/harness.rs`** — `pub struct MultipartFile`; `Harness::submit_form_multipart`
  (mirrors `submit_form_multi`, IDENTICAL gate chain, multipart-always-POST method gate,
  Digest×multipart refused explicitly, sends via `identity.auth_ctx.send`); `build_multipart_repr_request`
  (semantic repr — Content-Type `multipart/form-data`, text fields, `file:<name> (<len> bytes, <mime>)`,
  NO boundary).
- **`src/evo/default_executor.rs`** — `SynthUpload`(+`for_filename`,`MAX_BYTES=4096`) + `UploadGen`
  (`esm_upload{n}.txt`); `DefaultExecutor.upload_gen`; `SubmitTarget.multipart`; `gene_pool` routes
  file inputs to `Action::Upload` genes; `evaluate` partitions upload genes into `MultipartFile`s and
  routes multipart forms to `submit_form_multipart` (else the unchanged `submit_form_multi`),
  reporting `uploaded`; `is_canary_marker` also matches `esm_upload{n}`; canary-echo pool includes
  synthesized file names.
- **`src/evo/execute.rs`** — `SequenceOutcome.uploaded`; "uploads out of scope" debt removed;
  `EchoExecutor` counts uploads.
- **`src/evo/fitness.rs`** — `R_fill` term = `(filled + uploaded) * w_fill` (folds paper w2+w3 under
  one `w_fill`; no divergent constant).
- **`src/evo/sidecar_executor.rs`** — `action_wire(Action::Upload)=="upload"`; `absorb` sets
  `uploaded: 0` (sidecar has no v4 upload path).
- **Callers updated for the new `Form.enctype` field** — `src/report.rs`, `tests/evo_egress.rs`,
  `tests/evo_calibration.rs`, `tests/evo_value_gate.rs`, and the `default_executor` unit test
  (`enctype: None`).
- **New tests** — `tests/upload_egress.rs` (10 integration); unit tests in `surface.rs` (2),
  `fitness.rs` (1), `default_executor.rs` (4); `sidecar_executor.rs` `action_wire` extended.

## Decisions (design-fork resolutions taken, per the brief)

1. **Upload payload = fixed synthesized content + `esm_upload{n}` canary filename.** No live
   accept-hint negotiation in v4. MIME derived deterministically via `mime_guess::from_path`
   (`esm_upload0.txt` → `text/plain`). Content embeds the filename token so a body-reflected upload
   also fires the reveal canary. Payload is benign/non-executable/size-bounded (≤4096 B, a request
   cap distinct from the response `MAX_INJECTION_BODY_BYTES`) / non-traversing (no `../`, null byte,
   double extension) — unit-verified across 2000 monotonic filenames.
2. **Reuse `--evo-submit-forms`→`allow_destructive`** as the upload opt-in (no separate `--evo-uploads`).
   Multipart is enforced against the POST method gate, so an upload can never leave without the flag.
3. **Multi-file (`multiple`) inputs = one part per field in v4** (one `Action::Upload` gene per file
   input in the form).
4. **Digest×multipart documented unsupported** — `submit_form_multipart` refuses a Digest-on-origin
   identity with an explicit error (the diqwest 401 replay cannot re-send a consumed multipart body);
   Bearer/API-key/cookie/Basic send the body once and work.

## Verification evidence (pasted)

`cargo build` (default) clean; `cargo build --all-features` clean; `cargo build --features sidecar` clean.

Full suite (241 baseline + 17 new):
```
TOTAL PASSED: 258 FAILED: 0
```

Send-monopoly (SEC-05, re-run HERE):
```
test review03_send_monopoly_no_direct_reqwest_in_detect ... ok
test evo_send_monopoly_no_direct_reqwest_in_evo ... ok
test result: ok. 7 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out
```
Negative control fires under `--features test-bypass`:
```
test evo_send_monopoly_no_direct_reqwest_in_evo ... FAILED
  panicked at tests/sec_regression.rs:375:5: send-monopoly violated — evo:: code reaches reqwest directly
```
SMTC spec (module-scoped, sources `[detect,evo]`):
```
● spec [ok]  spec `send-monopoly`: 0 finding(s)
```
> Substrate note (from shared context): SMTC LSP is COLD (Rust taint indexes JS sinks only), so the
> `submit_form_multipart` multipart egress kept **inside `harness.rs`** is auto-covered structurally
> and the cargo text-scan tests above are the load-bearing fireable enforcement. Both hold + fire.

Banned-dependency-CLASS invariant (ldd/musl check UNAVAILABLE here — `x86_64-linux-musl-gcc`
missing — verified via `cargo tree -p evocrawl -e no-dev`, per the shared context):
```
=== banned classes (openssl-sys|native-tls|hyper-tls|aws-lc|chromiumoxide|thirtyfour|fantoccini|redb|*-sys) ===
(EMPTY)
=== new pure-Rust P22 additions ===
mime v0.3.17           (via mime_guess)
mime_guess v2.0.5      (direct dep + reqwest 0.13.4)
base64 v0.22.1         (PRE-EXISTING at baseline — not a P22 addition)
```
cargo-tree diff vs baseline: baseline `grep -iE 'mime|base64|multipart'` showed **only `base64`**
(3 edges); after P22 the graph adds **`mime` + `mime_guess`** (both pure-Rust, allowlisted), and no
`*-sys`/OpenSSL/native-tls/browser/redb class. `mime_guess` provenance (inverse tree): pulled by both
`evocrawl` (direct) and `reqwest 0.13.4`; `mime` pulled by `mime_guess`.

Clippy: `cargo clippy --all-targets` — the only findings are the 3 tolerated pre-existing baseline
lints (`config.rs`, `sarif.rs`, `cli.rs`) plus pre-existing warnings in `tests/{detect_integration,
idor_integration,sec_regression,smoke}.rs` (files this phase never edited). Every file this phase
touched is clippy-clean.

## Records
```
gate_result:
  gate: verify
  phase: 22
  verdict: pass
  evaluator: Phase22Upload
  evidence_summary: >
    cargo build (default/all-features/sidecar) clean; cargo test 258 passed / 0 failed
    (241 baseline + 17 new). Send-monopoly: review03_ + evo_send_monopoly_ ok; negative control
    FIRES under --features test-bypass; SMTC send-monopoly spec 0 findings. cargo tree default graph:
    no banned dep class; only mime/mime_guess new pure-Rust (base64 pre-existing). clippy adds zero
    new findings vs baseline. Every UPLOAD-01..05 + SEC-05 criterion mapped to a passing test in
    VERIFICATION.md, incl. SC4 (semantic repr byte-identical, boundary-free), gate-denied-neutral,
    and w3-fold-into-R_fill.
```
