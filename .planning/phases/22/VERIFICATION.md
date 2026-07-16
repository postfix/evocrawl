# Phase 22 — Verification (criterion → proving test/evidence)

Legend: PASS = a concrete deterministic, network-free test or observed build/tool result proves it.

## ROADMAP success criteria

| # | Criterion | Proving test / evidence | Status |
|---|-----------|-------------------------|--------|
| 1 | `Harness::submit_form_multipart` (inside `harness.rs`) posts `multipart/form-data` (text + `Part::bytes`) through the IDENTICAL gate chain via `identity.auth_ctx.send`; reqwest `multipart` feature only; multipart-aware semantic `build_multipart_repr_request` records CT `multipart/form-data`, text fields, `file:<name> (<len> bytes, <mime>)`, never the boundary (UPLOAD-01) | `multipart_upload_allowed_sends_file_part` (fixture records CT `multipart/form-data` + filename in wire body); `multipart_semantic_repr_is_byte_identical_and_boundary_free` (repr = semantic CT + `file:esm_upload0.txt (… bytes, text/plain)`, NO `boundary`/`----`); method kept inside `harness.rs` | PASS |
| 2 | Extractor captures `Form.enctype`; multipart when enctype≈multipart OR any `input.kind=="file"`; file inputs → `Action::Upload` gene (not urlencoded text); urlencoded path unchanged & still tested (UPLOAD-02) | `form_is_multipart_by_enctype_or_file_input`, `form_deserializes_legacy_json_without_enctype` (surface); `gene_pool_routes_file_input_to_upload_gene_not_text` (file→Upload w/ `esm_upload0.txt`, text stays TypeText); `urlencoded_path_unchanged_for_text_only_form` (CT `x-www-form-urlencoded`, uploaded==0); existing `evo_egress` urlencoded tests still green | PASS |
| 3 | Paper w3 restored — `uploaded` folded into `R_fill` (reuses `w_fill`; no divergent constant); `SequenceOutcome.uploaded` reported; `execute.rs` "uploads out of scope" debt removed (UPLOAD-03) | `uploaded_folds_into_r_fill_reusing_w_fill` (fitness: `(filled+uploaded)*w_fill`, upload-alone rewarded); `file_form_uploads_via_multipart_and_reports_uploaded` (`out.uploaded==1`; removing the upload drops exactly `w_fill`); debt comment deleted from `execute.rs` `SequenceOutcome.filled` doc | PASS |
| 4 | `UploadGen` synthesizes benign, non-executable, size-bounded (request cap), non-traversing, seed-deterministic payloads (`esm_upload{n}` canary, full-token matched); semantic repr byte-identical across runs, no boundary token (UPLOAD-04, RT:MAJOR-3) | `upload_gen_is_deterministic_monotonic_and_benign`, `upload_payload_is_bounded_and_non_traversing` (≤4096 B, no `../`/`/`/`\0`/double-ext, `.txt`), `upload_filename_is_a_full_token_reveal_canary`; **`multipart_semantic_repr_is_byte_identical_and_boundary_free`** (two runs → identical repr; no `boundary`/`----`) | PASS |
| 5 | Uploads behind `--evo-submit-forms`→`allow_destructive` (no upload without it; destructive blocklist applies; gate-denied=neutral, budget untouched); Digest×multipart unsupported (Bearer/API-key/cookie/Basic work) — tested (UPLOAD-05) | `multipart_upload_denied_without_destructive_is_neutral` (MethodDenied, 0 hits, budget==5), `multipart_upload_destructive_url_blocked_is_neutral`, `multipart_upload_out_of_scope_is_neutral`, `file_form_neutral_without_submit_forms_flag` (outcome==default); `digest_multipart_is_unsupported_and_sends_nothing` (explicit Request err naming "digest", 0 hits); `bearer_multipart_works_and_redacts_authorization` (sends, auth REDACTED) | PASS |
| 6 | Module-scoped send-monopoly SMTC spec + negative control re-run HERE; standing invariants incl. seeded determinism + fixture-state reset for the upload write path (SEC-05, RT:MINOR-2) | `review03_send_monopoly_no_direct_reqwest_in_detect` ok + `evo_send_monopoly_no_direct_reqwest_in_evo` ok; negative control FIRES under `--features test-bypass`; SMTC `send-monopoly.yaml` → 0 findings; determinism = pure `UploadGen`/`SynthUpload` + semantic repr exercised, not a live stateful POST (fixtures are stateless/canned) | PASS |

## Requirement → proving test

| REQ | Proof | Status |
|-----|-------|--------|
| UPLOAD-01 | `multipart_upload_allowed_sends_file_part`, `multipart_semantic_repr_is_byte_identical_and_boundary_free` | PASS |
| UPLOAD-02 | `form_is_multipart_by_enctype_or_file_input`, `gene_pool_routes_file_input_to_upload_gene_not_text`, `urlencoded_path_unchanged_for_text_only_form` | PASS |
| UPLOAD-03 | `uploaded_folds_into_r_fill_reusing_w_fill`, `file_form_uploads_via_multipart_and_reports_uploaded` | PASS |
| UPLOAD-04 | `upload_gen_is_deterministic_monotonic_and_benign`, `upload_payload_is_bounded_and_non_traversing`, `upload_filename_is_a_full_token_reveal_canary`, `multipart_semantic_repr_is_byte_identical_and_boundary_free` | PASS |
| UPLOAD-05 | `multipart_upload_denied_without_destructive_is_neutral`, `multipart_upload_destructive_url_blocked_is_neutral`, `file_form_neutral_without_submit_forms_flag`, `digest_multipart_is_unsupported_and_sends_nothing`, `bearer_multipart_works_and_redacts_authorization` | PASS |
| SEC-05 | `review03_send_monopoly_no_direct_reqwest_in_detect`, `evo_send_monopoly_no_direct_reqwest_in_evo` (+ negative control under `test-bypass`), SMTC `send-monopoly.yaml` 0 findings | PASS |

## Standing invariants

| Invariant | Check | Status |
|-----------|-------|--------|
| Single-static-musl default, banned-dep-CLASS | `cargo tree -p evocrawl -e no-dev` — no openssl-sys/native-tls/`*-sys`/browser/redb; only `mime`/`mime_guess` new pure-Rust (base64 pre-existing). ldd/musl check UNAVAILABLE (`x86_64-linux-musl-gcc` missing) → cargo-tree class check per shared-context substrate note | PASS |
| Send-monopoly | only `harness.rs` imports reqwest / calls `.send()`; `submit_form_multipart` inside it; text-scan tests + SMTC spec + fireable negative control | PASS |
| Black-box only | upload counts a client-side action (w3); no target instrumentation; canary-echo reads only the response body | PASS |
| Deterministic + network-free | all new tests use in-process `FixtureServer`; `UploadGen`/`SynthUpload` are pure functions; fixtures are stateless/canned (fixture-state reset for the write path, RT:MAJOR-6) | PASS |
| Two-pass seam | `AttackSurface`/`Form` additively enriched with `#[serde(default)] enctype`; report back-compat proven (`form_deserializes_legacy_json_without_enctype`) | PASS |
| clippy bar | `cargo clippy --all-targets` adds ZERO new findings; touched files clippy-clean; only the 3 tolerated baseline lints + pre-existing untouched-test warnings remain | PASS |

## Totals
- `cargo test`: **258 passed / 0 failed** (241 baseline + 17 new).
- `cargo build` (default / `--all-features` / `--features sidecar`): clean.
