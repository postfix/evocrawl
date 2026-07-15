---
author: architect
responsible: architect
phase: 11
phase_type: implementation
status: complete
parent_artifacts: .planning/ROADMAP.md
hard_bar: true
security_relevant: true
design_fork: false
---

# Phase 11 Context: Reflected + Stored XSS Detector

## What Phase 11 Builds

Phase 11 adds the first production vulnerability detector on top of the Phase-10
detection substrate:

- **`src/detect/xss.rs`** — `XssDetector`, implementing the `Detector` trait.
  - **Reflected XSS** (XSS-01, XSS-02) via a *structural* re-parse oracle with
    per-context breakout.
  - **Stored XSS** (XSS-03, ENGINE-04b) via a separate re-observation pass
    (`stored_pass`).
- **`Harness::observe()`** — a minimal, gated read-only GET primitive added to
  `harness.rs` (the only file allowed to touch reqwest) so the stored pass can
  re-fetch pages through the harness without breaking the send-monopoly.
- **Wiring** — `pub mod xss;` in `src/detect/mod.rs`; `XssDetector` registered in
  `src/main.rs` `Command::Scan` step 4.
- **`tests/xss_integration.rs`** — in-process integration tests covering every
  required success criterion. Fixture endpoints are registered via
  `server.register(...)` — `tests/common/mod.rs` is NOT edited.

## Requirements Covered

- **XSS-01** — reflected XSS detected across HTML-text, quoted-attribute, and
  script-string contexts.
- **XSS-02** — the reflection oracle is *structural*: the breakout response is
  re-parsed with `scraper` and the injected element must be materialized as a live
  DOM node carrying our unique marker. Proven by an encoded negative control per
  context yielding NO finding.
- **XSS-03** — stored XSS end-to-end (inject at write endpoint, observe at read
  endpoint), reporting both injection-point and observation-point.
- **XSS-04** — probes are inert self-identifying markers; findings are deduped per
  `(endpoint, param, context)`; probes bounded to one canary + one breakout per
  candidate.
- **ENGINE-04b** — the stored pass re-observes surface pages *through the harness*
  (`Harness::observe`), never a direct reqwest call from `xss.rs`.

## Architecture Decisions (Locked)

### Structural oracle (XSS-02, CRITICAL)
A substring match is NOT sufficient. After the context-fitted breakout injection,
the response body is re-parsed with `scraper::Html::parse_document` and queried
with `Selector::parse("img[data-evo]")`. Verdict:

- **Firm** — an `<img>` node is materialized whose `data-evo` attribute equals our
  unique breakout marker. The parser proves the injected metacharacters escaped
  their context and produced a live element.
- **Tentative** — the raw unencoded breakout tag is present in the body but the
  parser did not materialize it as a live `img[data-evo]` node (e.g. reflected
  inside a `<textarea>`/comment sink).
- **No finding** — the metacharacters were HTML-encoded (`&lt;`/`&quot;`/`&#39;`),
  so no element materializes and the raw unencoded tag is absent.

This is what makes the encoded negative control provably distinguishable from a
naive `body.contains(marker)` check: the alphanumeric marker still appears in the
encoded body, but the structural oracle refuses to fire because the element is not
materialized.

### Context classification
The canary offset in the raw body is located, then a small state scan of the
preceding bytes classifies the sink:
- `Comment` — inside `<!-- ... -->`
- `ScriptString { quote }` — inside a `<script>` element (quote = pending JS string
  quote, if any)
- `Attr { quote }` — inside an open tag's attribute (quote = pending HTML attribute
  quote: `"`, `'`, or unquoted)
- `HtmlText` — otherwise (text node)

The breakout payload is fitted per context (close the quote/tag/script/comment,
then inject `<img src=x data-evo=MARKER>`).

### Stored pass wiring (approach a — Preferred)
`run_scan` only calls per-candidate `run()`, which handles reflected XSS.
`XssDetector::stored_pass(surface, harness)` is exposed as a public method that the
integration test drives directly as the documented re-observation pass. It injects a
persistent breakout marker into each candidate, then re-fetches every page in
`surface.pages` through `Harness::observe()` and applies the same structural oracle.
This keeps `run_scan` unchanged (no risk to existing tests) while still routing every
request through the harness.

## Constraints (inherited, non-negotiable)
- `src/detect/xss.rs` MUST NOT import `reqwest` or call `.send()`/`.execute()` —
  only `harness.inject()` / `harness.observe()`. Enforced by the `review03` text
  scan and the `.smtc/analyzers/send-monopoly.yaml` taint spec.
- No new dependencies (`scraper` 0.27 already present).
- Deterministic, in-process tests only (FixtureServer).
- All existing tests (107) must keep passing.
