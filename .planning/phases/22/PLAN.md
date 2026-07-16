# Phase 22 — Executable Plan

## Files & symbols

### `Cargo.toml`
- reqwest: add `"multipart"` feature (keep `rustls-no-provider`,`cookies`,`form`; NOT `stream`).
- add `mime_guess = "2"` direct dep (for `UploadGen` MIME derivation; allowlisted pure-Rust).

### `src/surface.rs`
- `Form` gains `#[serde(default)] pub enctype: Option<String>` (report back-compat).
- `impl Form { pub fn is_multipart(&self) -> bool }` — enctype ≈ `multipart/form-data` OR any
  `input.kind == "file"`.

### `src/extract.rs`
- `forms_from_doc`: capture the `enctype` attribute (trimmed, lower-cased; empty→None).

### `src/evo/gene.rs`
- `Action::Upload` variant (fill-class, sorts before submit); update the enum doc.

### `src/evo/execute.rs`
- `SequenceOutcome.uploaded: usize` (paper w3); remove the "uploads out of scope" debt on `filled`.
- `EchoExecutor::evaluate`: `Action::Upload` arm (counts `uploaded`), construct with `uploaded`.

### `src/evo/fitness.rs`
- `WeightedFitness::score`: R_fill term = `((filled + uploaded) as f64) * w_fill` (fold w2+w3 under
  one `w_fill`; no divergent constant). Update doc.

### `src/evo/sidecar_executor.rs`
- `action_wire`: `Action::Upload => "upload"` (exhaustive). `absorb`: `uploaded: 0` (sidecar has no
  v4 upload path).

### `src/detect/harness.rs`  (send-monopoly file)
- `pub struct MultipartFile { field, filename, content, mime }`.
- `pub async fn submit_form_multipart(&self, identity, url, text_fields, files)` — mirrors
  `submit_form_multi`; gate order scope→method(POST)→destructive→budget→rate; Digest×multipart
  refused explicitly; body via `reqwest::multipart::Form` (`.text`/`Part::bytes().file_name().mime_str()`);
  send via `identity.auth_ctx.send`.
- `fn build_multipart_repr_request(...)` — semantic repr (no boundary).

### `src/evo/default_executor.rs`
- `SynthUpload { filename, content, mime }` + `SynthUpload::for_filename` (pure) + `SynthUpload::MAX_BYTES`.
- `UploadGen { counter }` (mirror `ValueGen`): `next_filename`/`next_upload` → `esm_upload{n}.txt`.
- `DefaultExecutor.upload_gen`; `SubmitTarget.multipart`.
- `gene_pool`: file input → `Action::Upload` gene (value = canary filename); `multipart` from
  `Form::is_multipart()`; captures multipart=false.
- `evaluate`: partition `Upload` genes → `Vec<MultipartFile>`; route to `submit_form_multipart` when
  `target.multipart || !files.is_empty()`, else `submit_form_multi`; `uploaded = files.len()`;
  canary-echo pool += file names.
- `is_canary_marker`: also recognize `esm_upload{digit}` (full-token upload canary).

## Callers to fix (Form gained a field)
- `src/report.rs` (4 test literals), `src/evo/default_executor.rs` test, `tests/evo_egress.rs` (5),
  `tests/evo_calibration.rs` (1), `tests/evo_value_gate.rs` (2) — add `enctype: None`.

## Tests
- Unit (surface): `form_is_multipart_by_enctype_or_file_input`, `form_deserializes_legacy_json_without_enctype`.
- Unit (fitness): `uploaded_folds_into_r_fill_reusing_w_fill`.
- Unit (default_executor): `upload_gen_is_deterministic_monotonic_and_benign`,
  `upload_payload_is_bounded_and_non_traversing`, `upload_filename_is_a_full_token_reveal_canary`,
  `gene_pool_routes_file_input_to_upload_gene_not_text`.
- Integration (`tests/upload_egress.rs`, 10): gated/neutral (method/destructive/scope), allowed send,
  semantic repr byte-identical + boundary-free (SC4), Digest unsupported, Bearer works+redacts,
  urlencoded unchanged, file-form uploads + folds w3, executor-level neutral without the flag.

## Verification gates
- `cargo build` / `--all-features` / `--features sidecar` clean; `cargo test` 241 baseline + new green.
- `cargo clippy --all-targets` adds ZERO new findings (only the 3 tolerated baseline lints + pre-existing
  test warnings remain; touched files clippy-clean).
- `review03_send_monopoly_no_direct_reqwest_in_detect` + `evo_send_monopoly_no_direct_reqwest_in_evo`
  pass; negative control fires under `--features test-bypass`; SMTC spec 0 findings.
- `cargo tree -p evocrawl -e no-dev` — no banned dep class; only `mime`/`mime_guess`/`base64` new.
