# v4.0 Research — File-Upload / Multipart Interaction

> Scope: add a `multipart/form-data` send path so upload forms become exercisable, and restore
> the EvoCrawl paper's **w3 "Uploaded Files"** reward (dropped in v3 for lack of a send path).
> Routes through the v2 send-monopoly harness gates; single-static-musl + black-box discipline held.
> Research only — no source modified.

## Summary

The multipart send path is a **near-drop-in sibling of `Harness::submit_form_multi`**: build a
`reqwest::multipart::Form`, attach text parts + in-memory `Part::bytes` file parts, call
`identity.client.post(url).multipart(form)`, and route the `RequestBuilder` through the identical
gate chain (scope→method→destructive→budget→rate) and `identity.auth_ctx.send()`. The only new
crate cost is turning on reqwest's **`multipart`** cargo feature (pure-Rust: `mime_guess`, `mime`,
`base64` — no C, no OpenSSL → musl-static clean; **do NOT** enable `stream`, which is only needed
for async `Part::file`/`Form::file`).

Uploads are POST → they are **already gated behind `allow_destructive` / `--evo-submit-forms`**
via the existing method gate (`POST ∈ DESTRUCTIVE_METHODS`); no new safety gate is required, only
benign, size-bounded, non-traversing synthesized payloads. The extractor already captures
`<input type=file>` as `Input{kind:"file"}`; the gaps are (a) the form `enctype` attribute is not
captured and (b) file inputs are currently mis-filled as a garbage urlencoded text field. On the
evo side, add an `Action::Upload` gene, a seed-deterministic `UploadGen`, count attached files
into `R_fill` (the paper folds w2+w3 into one client-side fill reward), and route file-bearing
forms to the new multipart method.

## Findings (with sources)

### 1. reqwest multipart API — v0.13.4, rustls + musl compatible  [HIGH]
Verified against docs.rs `reqwest 0.13.4` (25 May 2026), matching the repo pin `reqwest = "0.13"`
(`Cargo.toml:43`).

- **`reqwest::multipart::Form`** (`struct.Form.html`): `Form::new()`, `.text(name,value)`,
  `.part(name, Part)`, `.file(name, path)` *(async — `stream` feature only)*, `.boundary(&self)->&str`
  **(getter only; no setter)**, `.into_stream()`, `.percent_encode_*()`. Available on crate feature
  **`multipart`** only.
- **`reqwest::multipart::Part`** (`struct.Part.html`): `Part::text(v)`, `Part::bytes(v)` where
  `v: Into<Cow<'static,[u8]>>`, `Part::stream`/`stream_with_length`, `Part::file` *(async — `stream`
  feature)*, `.file_name(name)`, **`.mime_str(&str) -> reqwest::Result<Part>`** (the real method — the
  context7 autodoc's `.mime(Mime)` is wrong for this version), `.headers(HeaderMap)`.
- **Attach:** `RequestBuilder::multipart(form)` sets the body + the `Content-Type:
  multipart/form-data; boundary=…` header (boundary auto-generated). Confirmed idiom:
  `client.post(url).multipart(form).send().await?`.
- **In-memory vs streaming:** `Part::bytes(...)` needs only `multipart`; `Part::file(path)` /
  `Form::file` are `async` and require the **`stream`** feature (they open a file via tokio fs).
  For a black-box scanner synthesizing small payloads, use **in-memory `Part::bytes`** — no fs, no
  `stream` feature, deterministic.
- **musl/rustls:** the `multipart` feature pulls `mime_guess ^2.0`, `mime ^0.3`, `base64 ^0.22`
  (all pure Rust, per the crate's docs.rs dependency list); it is transport-agnostic and does not
  touch the TLS backend, so the existing `use_preconfigured_tls(rustls)` client
  (`fetch.rs:31/build_client`, `:53/build_crawl_client`) works unchanged. Static-musl default holds.

Source: https://docs.rs/reqwest/0.13.4/reqwest/multipart/struct.Form.html ,
https://docs.rs/reqwest/0.13.4/reqwest/multipart/struct.Part.html

### 2. Paper's w3 upload reward + how uploads participate  [HIGH]
NDSS-2025 EvoCrawl, **§III-B4 "Fitness Function", Table I** (paper pdf lines 187–195):
`f = Σ oᵢ·wᵢ` (Eq. 1) with `w1=40 Form Submissions, w2=20 Filled Inputs, w3=20 Uploaded Files,
w4=15 Triggered JS Events, w5=−2 Invisible Elements`. §III-B4 prose (line 183): *"actions such as
text input to a field, **sample file uploads**, form submissions, or triggering JavaScript events
increase the fitness score."* So **w3 = count of files uploaded during the sequence** — a
client-side count of the crawler's own action, requiring no target instrumentation (black-box
faithful). Uploads participate exactly like text fills: a `<input type=file>` becomes an
interaction gene inside the evo interaction sequence, with the submit gene placed last
(§III-B1, lines 143–160).

The repo **folds paper w2 (filled inputs) + w3 (uploaded files) into a single `R_fill` proxy**
(`.planning/research/v3-METHOD.md` §2c lines 136–138, 263; `REQUIREMENTS.md` EVO-05 lines 65–66).
v3 shipped `R_fill` for text fills only and **explicitly scoped uploads OUT** for lack of a send
path (`REQUIREMENTS.md:149`, `ROADMAP.md:33`, `ROADMAP-REDTEAM.md` **MAJOR-11** lines 236–245:
*"a named reward component (w3=20) has zero implementation path … add multipart support … keep
uploads in R_fill"*). The `execute.rs:29` doc-comment records the debt inline: *"R_fill — count of
inputs actually filled (client-side action; **uploads out of scope**)."* v4 closes MAJOR-11.

**Safe test-payload synthesis (black-box):** OWASP WSTG file-upload testing (WSTG-4.10.8/4.10.9)
distinguishes *benign test files* (safe to send, expose validation weaknesses) from attack payloads
(webshells, EICAR, path-traversal filenames, zip-bombs, XXE). For a **general-purpose crawler whose
default is non-destructive**, synthesize **small, non-executable, benign** files: a few-byte
`text/plain` blob and/or a fixed tiny `image/png` (1×1). **Do NOT** send EICAR, executable
extensions, `../` filenames, or large files by default — those are aggressive/AV-tripping and
belong to an explicit opt-in offensive mode, not the crawler default. [MEDIUM — OWASP secondary]

Source: `.planning/reference/paper/2025-366-paper.pdf` §III-B1/§III-B4 + Table I;
OWASP Web Security Testing Guide, "Testing for File Upload" (WSTG-BUSL / 4.10.8–4.10.9),
https://owasp.org/www-project-web-security-testing-guide/

### 3. Detecting upload forms — what the extractor captures / what's missing  [HIGH]
`src/extract.rs::forms_from_doc` (lines 84–138) selects `form` + `input, select, textarea` and
builds `surface::Form{method, action, inputs}` and `surface::Input{name, kind, value, placeholder}`
(`src/surface.rs:19-44`). For `<input type=file>` the `kind` field is populated as `"file"`
(the `type` attr is lowercased, `extract.rs:114-119`) — **so file inputs ARE already captured** and
are detectable by `input.kind == "file"`. Missing:
- **`enctype` not captured.** `Form` has no `enctype` field. The canonical upload marker is
  `<form enctype="multipart/form-data">`; without it the executor must infer multipart purely from
  a `kind=="file"` input. Recommend adding `Form.enctype: Option<String>` (extract in
  `forms_from_doc`), and treat a form as multipart when `enctype ≈ "multipart/form-data"` **OR** any
  `input.kind == "file"` (the `kind` signal is the reliable one; enctype is the confirming signal).
- **`accept` / `multiple` attrs not captured.** `Input` has no `accept`; the HTML `accept`
  attribute (e.g. `image/png,.pdf`) tells you which MIME/extension the app will accept — capturing
  it lets `UploadGen` pick a payload MIME the server won't reject, materially raising submission
  success. `multiple` allows N files per field. Both are optional enrichments (raise fitness yield,
  not required for the send path).

### 4. Safety — send-monopoly gate fit + destructive gating  [HIGH]
Multipart uploads are **POST** (a `multipart/form-data` body is meaningless on GET; a GET upload
form is malformed → skip/downgrade). `POST ∈ DESTRUCTIVE_METHODS` (`harness.rs:212`), so gate 2
(method) already denies uploads unless `allow_destructive` is set. `EvoEgressConfig::to_scan_config`
maps `submit_forms → allow_destructive` (`default_executor.rs:80`), so uploads inherit the existing
`--evo-submit-forms` opt-in. **Decision: no new gate.** Route the multipart send through the
IDENTICAL gate order used by `submit_form_multi` (scope 1 → method 2 → destructive-URL 3 → budget 4
→ rate 5, `harness.rs:333-366`), with the budget decrement staying at gate 4 so a denied upload
sends nothing and leaves the budget untouched (the EVO-09/RT:BLOCKER-3 neutral guarantee). On any
gate `Err` the executor returns `SequenceOutcome::default()` (neutral), exactly as today.

Payload-safety norms (enforced in `UploadGen`, not the gate): **benign non-executable content
only; hard size cap** (e.g. ≤ a few KiB — this is a *request* bound, distinct from the existing
`MAX_INJECTION_BODY_BYTES` *response* cap at `harness.rs:671`); **synthesized filenames only, never
target-derived, no `../` / null-byte / double-extension** (those are attack techniques, out of the
default black-box crawler's remit). These mirror OWASP's own guidance restated defensively (size
limits, no traversal). [MEDIUM]

### 5. Determinism  [HIGH]
- **Content + filenames must be seed-derived.** Add an `UploadGen` mirroring `ValueGen`
  (`default_executor.rs:124-197`): a monotonic per-file tag `n` yields a deterministic filename
  (`esm_upload{n}.txt`, or an `accept`-hint extension) and **fixed** benign bytes
  (e.g. `format!("evocrawl benign upload {n}\n")` or a constant 1×1 PNG). Fixed content ⇒ identical
  bytes every run. The `{n}` tag doubles as a **canary** the Phase-16 reveal oracle can full-token
  match in the response (filename/content echo → `R_submit`/`R_surface`), exactly like the existing
  `esm{n}` text canary (`canary_echo`, `default_executor.rs:532-539`).
- **Pitfall — random boundary.** reqwest generates the multipart boundary internally and exposes
  only a `.boundary()` *getter* (no setter) → the wire bytes differ per run. This does **not** break
  logical reproducibility: record a **semantic** body repr in `ReproducibleRequest` (fields +
  `file:<name> (<len> bytes, <mime>)`), not raw wire bytes — the same strategy the urlencoded path
  already uses (a human-readable `k=v` repr, `harness.rs:381-391`, not percent-exact bytes).

## Recommended approach

**Harness method (mirror `submit_form_multi`), `src/detect/harness.rs`:**
```rust
/// A synthesized, benign, bounded upload part (content + filename are seed-deterministic).
pub struct MultipartFile { pub field: String, pub filename: String, pub mime: String, pub bytes: Vec<u8> }

pub async fn submit_form_multipart(
    &self, identity: &Identity, url: &str, method: &str,
    text_fields: &[(String, String)], files: &[MultipartFile],
) -> Result<HarnessResult, HarnessError> {
    // Gates 1–5 byte-for-byte identical to submit_form_multi (scope→method→destructive→budget→rate).
    // Gate 6 — build multipart body:
    let mut form = reqwest::multipart::Form::new();
    for (k, v) in text_fields { form = form.text(k.clone(), v.clone()); }
    for f in files {
        let part = reqwest::multipart::Part::bytes(f.bytes.clone())
            .file_name(f.filename.clone())
            .mime_str(&f.mime)
            .map_err(|e| HarnessError::Request(anyhow::anyhow!("bad mime: {e}")))?;
        form = form.part(f.field.clone(), part);
    }
    let rb = identity.client.post(base_url.as_str()).multipart(form);
    // Gate 7 — identity.auth_ctx.send(rb, &base_url).await …  (send-monopoly preserved)
}
```
Add a `submit_form_multi`-style semantic repr and a **multipart variant of `build_repr_request`**
(the current one hardcodes `Content-Type: application/x-www-form-urlencoded`, `harness.rs:635-640`)
so the recorded Content-Type reads `multipart/form-data`.

**Keep the urlencoded path untouched:** the executor picks `submit_form_multipart` only when the
target form has ≥1 file field (or `enctype` is multipart); otherwise it keeps calling the existing,
already-tested `submit_form_multi`. A new sibling method avoids disturbing the urlencoded tests.

**Cargo.toml:** `reqwest = { version = "0.13", default-features = false, features = [
"rustls-no-provider", "cookies", "form", "multipart" ] }` — add `multipart` only (**not** `stream`).

## w3-reward wiring into evo fitness

1. **`src/evo/gene.rs`** — add `Action::Upload` (the enum doc already anticipates it: *"New actions
   (hover/drag/upload) are additive later"*, lines 35–38). It sorts as a non-submit gene (fill-class).
2. **`src/evo/default_executor.rs::gene_pool`** (lines 271–316) — for `input.kind == "file"` emit an
   `Action::Upload` gene (value = the `UploadGen` filename tag) instead of the current `TypeText`
   gene, so file inputs stop being mis-sent as garbage urlencoded text fields. Add `multipart: bool`
   (or `enctype`) to `SubmitTarget` (lines 202–206), derived from the `Form`.
3. **`evaluate`** (lines 380–498) — partition genes: `TypeText/Select → text_fields`,
   `Upload → files` (resolved via `UploadGen`). If the resolved submit target is multipart / has
   files, call `submit_form_multipart`, else `submit_form_multi`. Everything downstream
   (canary-echo, R_surface, R_state, nav observations) is unchanged.
4. **`src/evo/execute.rs::SequenceOutcome`** — add `uploaded: usize` (files actually attached),
   for observability/honesty; update the `execute.rs:29` doc-comment (drop "uploads out of scope").
5. **`src/evo/fitness.rs`** — restore w3 by folding uploads into `R_fill` (consistent with the
   repo's w2+w3→R_fill decision): score term becomes
   `((o.filled + o.uploaded) as f64) * w.w_fill`, i.e. w3 **reuses `w_fill`** (paper w2≈w3, both 20).
   Document that w2+w3 share one weight; no divergent constant invented. (Alternative: a distinct
   `w_upload` — **not recommended**; it contradicts the folded-R_fill model and the honest-fidelity
   ledger.)

## Integration points (real files/symbols)
- `src/detect/harness.rs` — new `submit_form_multipart` + `MultipartFile` (mirror
  `submit_form_multi` :323; same gates :333-366); multipart-aware `build_repr_request` (:623).
  Send-monopoly holds: the one `reqwest`-importing file, all sends via `identity.auth_ctx.send`.
- `src/extract.rs::forms_from_doc` (:84) — capture `enctype` (+ optional `accept`/`multiple`).
- `src/surface.rs` — `Form` (:37) gains `enctype: Option<String>`; `Input` (:21) optionally gains
  `accept`/`multiple`. (Serde `#[serde(default)]` keeps report back-compat.)
- `src/evo/gene.rs::Action` (:40) — add `Upload`.
- `src/evo/default_executor.rs` — new `UploadGen` (mirror `ValueGen` :124); `gene_pool` (:271) +
  `evaluate` (:380) route file forms; `SubmitTarget` (:202) gains `multipart`.
- `src/evo/execute.rs::SequenceOutcome` (:28) — add `uploaded`.
- `src/evo/fitness.rs::WeightedFitness::score` (:78) — R_fill term counts `filled + uploaded`.
- `Cargo.toml:43` — add reqwest `multipart` feature.
- CLI/`EvoEgressConfig` (`default_executor.rs:49`) — reuses `--evo-submit-forms`→`allow_destructive`
  (:80); optionally a separate `--evo-uploads` opt-out.

## Pitfalls & risks
- **Digest auth × multipart is incompatible.** `AuthContext::send` for `Auth::Digest` calls
  `rb.send_digest_auth(session)` (`auth.rs:287-290`), which does a 401-challenge→re-send round-trip;
  a consumed multipart body (not `Clone`) can't be replayed → the upload fails under Digest.
  Bearer/API-key/cookie/Basic are single-send and fine. Mitigation: document digest+upload as
  unsupported, OR rebuild the `Form` per attempt (would require passing a builder closure into
  `send`). Most upload targets use cookie/bearer, so this is an edge case — but flag it explicitly.
- **File inputs currently mis-filled.** Today `gene_pool` gives a `<input type=file>` a `TypeText`
  gene with a text value, sent as a urlencoded field — silently wrong. The `Action::Upload` split
  must *exclude* file inputs from the urlencoded field list.
- **`multipart` feature must be added** to Cargo.toml (currently absent, :43). Verify the musl-static
  build after enabling (mime_guess/mime/base64 are pure Rust — expected clean).
- **Do not enable `stream`** just to use `Form::file` — that pulls async file IO and hurts
  determinism; use in-memory `Part::bytes`.
- **Request-size bound is new.** `MAX_INJECTION_BODY_BYTES` (:671) caps the *response*; add a
  separate small cap on synthesized *upload* payload size.
- **Random boundary** → non-deterministic wire bytes; reproducibility relies on the semantic repr
  (handled by the multipart `build_repr_request`).
- **GET-with-file forms** are malformed; skip or downgrade to no-file submit.
- **Content-Type override:** if a form's own `enctype` differs, reqwest sets multipart's
  Content-Type — don't also set a manual header (would corrupt the boundary).

## Open questions
1. **Weight model:** fold uploads into `w_fill` (recommended, matches repo R_fill decision) vs a
   distinct `w_upload`? Architect to confirm the fidelity-ledger phrasing.
2. **`accept`-hint MIME synthesis** (higher submission success) vs a fixed `text/plain`+PNG pair
   (simpler, still exercises the path)? Recommend capturing `accept` and honoring it when present.
3. **Separate `--evo-uploads` flag** vs reusing `--evo-submit-forms`? Uploads are already
   destructive-gated; a separate opt-out is defensible but arguably redundant.
4. **Multi-file (`multiple`) forms** — one part or N parts per field in v4? Recommend single part
   per file field for v4 simplicity.
