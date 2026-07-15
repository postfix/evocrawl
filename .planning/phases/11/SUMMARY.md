---
author: architect
responsible: architect
phase: 11
status: complete
parent_artifacts: .planning/phases/11/PLAN.md
---

# Phase 11 Summary: Reflected + Stored XSS Detector

## What Was Built

### New file — `src/detect/xss.rs`
`XssDetector` — the first production detector, implementing the `Detector` trait plus a
separate stored-XSS re-observation pass. CWE-79, `Severity::High`.

- **Reflected XSS** (`run`): inject a unique canary `EVOXSS{n:x}z`; if reflected, classify
  the HTML sink context, then inject a context-fitted breakout carrying a fresh marker and
  run the **structural oracle**.
- **Structural oracle** (`structural_verdict` / `materialized_markers`): re-parse the
  breakout response with `scraper::Html::parse_document` and select `img[data-evo]`. A
  **Firm** finding requires the parser to materialize *our* `<img>` element with our unique
  `data-evo` marker as a live DOM node. Raw-but-not-materialized → **Tentative**. Encoded
  metacharacters → **no finding**. This is a genuine DOM materialization check, not a
  substring match.
- **Context classifier** (`classify_context`): locates the canary offset and state-scans the
  preceding bytes → `Comment` / `ScriptString{quote}` / `Attr{quote}` / `HtmlText`. Breakouts
  are fitted per context (`breakout_for`): close the quote/tag, escape `<script>` via
  `</script>`, escape comments via `-->`, then inject `<img src=x data-evo=MARKER>`.
- **Dedup (XSS-04)**: `parking_lot::Mutex<HashSet<String>>` keyed on
  `(endpoint | param | context-label)`; a triple is checked before the breakout probe and
  inserted on emit. Bounded to one canary + one breakout per candidate.
- **Stored XSS** (`stored_pass`): plants persistent `<img data-evo=EVOSTORED{n}z>` markers via
  `harness.inject`, then re-observes surface pages via `harness.observe`, applies the same
  structural oracle, and emits findings recording **both** the injection-point and the
  observation-point in `evidence`.

### `src/detect/harness.rs`
Added `Harness::observe(url) -> Result<HarnessResult, HarnessError>` — a gated read-only GET
(scope → destructive → budget → rate-limit → GET via `identity.auth_ctx.send`). This lives in
the *only* file permitted to touch reqwest, preserving the send-monopoly while giving the
stored pass a harness-routed re-fetch primitive.

### Wiring
- `src/detect/mod.rs`: `pub mod xss;`.
- `src/main.rs` `Command::Scan` step 4: `registry.register(Box::new(XssDetector::new()))`.

### `tests/xss_integration.rs` (8 tests, all passing)
Fixtures registered via `server.register(...)` (common/mod.rs untouched). A `decoded_q` helper
URL-decodes the query param so the fixtures behave like real reflection sinks (the harness
percent-encodes injected query payloads). `/xss-encoded`, `/xss-attr-encoded`,
`/xss-script-encoded` HTML-encode before reflecting.

## Stored-pass approach chosen (documented decision)
**Approach (a)** from the brief: `run_scan` is unchanged — it drives per-candidate `run()`
(reflected only). `stored_pass()` is a public method the integration test invokes directly as
the documented re-observation pass. This keeps `run_scan` additive-safe (zero risk to the
existing 107 tests) while still routing every request through the harness.

Additional design decision: the observation phase **skips re-issuing requests to the exact
injection-target URLs**. Re-submitting a state-changing write endpoint during observation
would clobber the freshly-planted marker (and, generally, re-trigger a side effect). Stored
XSS surfaces on a *different* read page, which is what gets re-observed. This is documented
inline in `stored_pass`.

## Test count
107 → **115** (8 new `xss_integration` tests). Full `cargo test` green.

## Constraints honored
- `xss.rs` contains no `reqwest` / `.send().await` / `.execute().await` token (review03 +
  SMTC `send-monopoly` both green: 0 findings).
- No new dependencies (`scraper` 0.27, `url`, `parking_lot` already present).
- Deterministic, in-process tests only.
