---
author: architect
responsible: architect
phase: 11
phase_type: implementation
status: complete
parent_artifacts: .planning/phases/11/CONTEXT.md
---

# Phase 11 Plan: Reflected + Stored XSS Detector

## Build Sequence

### Step 1 — `Harness::observe()` (src/detect/harness.rs)
Add a read-only, gated GET primitive:
```
pub async fn observe(&self, url: &str) -> Result<HarnessResult, HarnessError>
```
Gate order: scope (1) → destructive-URL (3) → budget (4) → rate-limit (5) → GET via
`identity.auth_ctx.send`. Method gate (2) is not applicable (always GET). Returns a
`HarnessResult` with a redacted `ReproducibleRequest`. This is the only new reqwest
touch, and it lives in the sanctioned file.

### Step 2 — `src/detect/xss.rs`
- `XssDetector` struct (unit) + `new()`.
- `impl Detector`:
  - `name()` → `"xss"`.
  - `candidates()` → all `CandidateExtractor::extract(surface)` candidates.
  - `run()` → reflected XSS per candidate (boxed future, EchoDetector shape).
- `XssContext` enum: `HtmlText`, `Attr { quote }`, `ScriptString { quote }`,
  `Comment`, `Url`, with `label()` for dedup/evidence.
- `classify_context(body, idx)` — state scan of preceding bytes.
- `breakout_for(ctx, marker)` — context-fitted breakout string.
- `structural_verdict(body, marker)` — scraper re-parse → Firm / Tentative / None.
- Dedup: `Mutex<HashSet<String>>` keyed on `(endpoint, param, context-label)`.
- `stored_pass(surface, harness)` — inject persistent markers, re-observe every
  page via `harness.observe`, apply the same structural oracle, emit findings with
  both injection- and observation-points.

Reflected `run()` flow:
1. Inject unique canary `EVOXSS{n:x}z`; handle gate rejections → `Ok(vec![])`.
2. If `!body.contains(canary)` → `Ok(vec![])`.
3. Classify context at the canary offset.
4. Dedup: skip if `(endpoint, param, label)` already reported.
5. Inject the context-fitted breakout carrying a new unique marker.
6. Structural verdict via scraper re-parse.
7. On Firm/Tentative → record triple, emit `Finding { kind:"xss", severity:High,
   cwe:Some(79), ... }`.

### Step 3 — Wiring
- `src/detect/mod.rs`: `pub mod xss;`.
- `src/main.rs` `Command::Scan` step 4:
  `registry.register(Box::new(crate::detect::xss::XssDetector::new()));`.

### Step 4 — `tests/xss_integration.rs`
Register fixtures via `server.register(...)`:
- `/xss-reflect` — `<p>{q}</p>` (HTML-text)
- `/xss-attr` — `<input value="{q}">` (quoted attr)
- `/xss-script` — `<script>var x='{q}';</script>` (script string)
- `/xss-encoded`, `/xss-attr-encoded`, `/xss-script-encoded` — HTML-encoded controls
- `/xss-stored-write` + `/xss-stored-read` — shared `Arc<Mutex<String>>` store

Tests:
1. `reflected_xss_html_text_context_fires`
2. `reflected_xss_quoted_attr_context_fires`
3. `reflected_xss_script_string_context_fires`
4. `reflected_xss_encoded_no_finding`
5. `each_context_has_negative_control`
6. `stored_xss_end_to_end`
7. `xss_dedup_same_endpoint_param_context`
8. `send_monopoly_still_holds` (drives `smtc spec run`; also relies on `review03`)

### Step 5 — Verify
- `cargo build` exit 0
- `cargo test` all pass, total > 107
- `cargo test --test xss_integration` all new pass
- `smtc spec run --spec-file .smtc/analyzers/send-monopoly.yaml --format pretty` → 0 findings
- `review03_send_monopoly_no_direct_reqwest_in_detect` still green

### Step 6 — Artifacts
CONTEXT.md, PLAN.md, SUMMARY.md, VERIFICATION.md; typed JSON return.

## Risks & Mitigations
- **Oracle false-positive on encoded input** → mitigated by requiring the parser to
  materialize the element; encoded negative controls per context prove it.
- **Send-monopoly regression** → `xss.rs` contains no `reqwest` token; re-fetch goes
  through `Harness::observe`; verified by review03 + SMTC spec.
- **Dedup nondeterminism** → `run_scan` is sequential; `Mutex<HashSet>` is
  deterministic.
