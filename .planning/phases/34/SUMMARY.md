---
author: architect
responsible: architect
phase: 34
milestone: v6.0
status: complete
parent_artifacts:
  - .planning/phases/34/PLAN.md
---

# Phase 34 — SUMMARY (Gated JSON-body execution substrate)

## What shipped (all `#[cfg(feature = "proto")]`-gated — default build byte-unchanged)

- **`src/detect/candidate.rs`** — `Locus::JsonBody { base: String, path: Vec<String> }` variant
  (owned base body + object-key path; self-contained/re-issuable like `FormField`) + its gated
  `key()` arm (`j:<path>`).
- **`src/detect/harness.rs`**:
  - `Harness::inject_json(identity, url, method, base_body, path, payload)` — builds a `JsonBody`
    candidate and routes through `inject_as`: the IDENTICAL 5-gate chain
    (`scope → method → destructive → budget → rate`) + the sole `identity.auth_ctx.send()`.
  - `build_request` `JsonBody` arm — sends via `.body(String)` + explicit `content-type:
    application/json` header (in-tree `serde_json`; NO reqwest `json` feature → default graph intact).
  - `inject_json_at_path` helper — parses base JSON, walks the path creating intermediate objects,
    sets the leaf to a JSON string, reserializes; empty path → whole-body payload; non-object
    traversal → neutral `HarnessError::Request`.
- **5 shared detector match sites** given gated `JsonBody` arms (RT:B2 — default match stays 3-arm):
  `idor.rs` (param name → path; URL value-extract/rebuild → `None`), `xss.rs`, `test_detector.rs`
  (param name → path), + the test-local detector in `tests/detect_integration.rs`.
- **`tests/protocol_json_door.rs`** — 5 tests: end-to-end JSON send + nested-path injection (SC1);
  POST/PUT/PATCH/DELETE neutral destructive-denial with hit-count 0 + budget intact (SC2); XSS
  reflection + IDOR multi-identity substrate on a `JsonBody` candidate (SC3); v5-era candidate JSON
  still deserializes + `JsonBody` round-trip (SC4).

## Key decisions

- JSON sent via `.body()` + header, NOT reqwest's `json` feature — the research's "json already
  available" was inaccurate (reqwest is `default-features=false` without `json`); this keeps the
  default dep graph byte-identical (`a7753795…`), honoring the standing invariant.
- All P34 code gated on the umbrella `proto` feature (introduced end of P33). Default build compiles
  none of it.

## Notes for later phases

- **P36 (GraphQL):** GraphQL queries are semantically-read POSTs but SC2 destructive-gates ALL JSON
  body methods. P36 must decide how GraphQL reads flow through the destructive gate (operator
  `allow_destructive` for a read campaign, or a refinement). Flagged, not resolved here.
- Adapters call `Harness::inject_json` for JSON egress (never a direct client).
- Pre-existing v5 clippy `manual_contains` warning at `src/detect/sarif.rs:171` still present
  (orthogonal; untouched).
