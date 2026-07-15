---
author: architect
responsible: architect
phase: 12
status: complete
parent_artifacts: .planning/phases/12/CONTEXT.md
---

# Phase 12 Plan: IDOR / BOLA Detector

## Design

### Multi-identity substrate (harness.rs)
The Phase-10 `Harness` holds a single `identity`. IDOR requires replaying the same
request under several identities while preserving the send-monopoly. Chosen approach
(brief option **a** — cleanest, `run_scan` unchanged):

1. `inject_as(&self, identity, candidate, payload)` — the full gated inject, but sends
   through the supplied `identity`'s client + auth context. `build_request` is threaded
   with `identity` so the correct client issues the request.
2. `inject(&self, candidate, payload)` delegates: `self.inject_as(&self.identity, …)`.
   All gate logic lives in one method.
3. `replay_as(&self, identity, candidate)` — runs the same gates (scope → method →
   destructive → budget → rate) then issues a **verbatim GET** of `candidate.url`
   (no locus/payload substitution). Read-only default: non-GET denied by the method
   gate unless `allow_destructive`.
4. `owner(&self) -> &Identity` — accessor for the primary identity.

`IdorDetector` owns its extra identities: `others: Vec<Arc<Identity>>` (authenticated)
+ `anonymous: Arc<Identity>`. Each identity is isolated (own client + `OriginScopedJar`
+ `AuthScope`) — MAJOR-2 holds by construction.

### Detection algorithm (idor.rs)
`candidates()`: `PathSegment` (already id-shaped by the extractor) + id-like
`QueryParam` (name in an exact set, or ends `_id`/`uid`, or contains
`user`/`account`/`object`).

`run(candidate, harness)`:
1. Empty `others` → no-op (single-identity scans can't differentiate).
2. Owner leg via `replay_as(harness.owner(), …)`. Non-2xx → skip (no object).
3. Anonymous leg → **distinctness precondition** (IDOR-04): owner ≈ anon ⇒ public ⇒ skip.
4. Each other leg: 401/403 or non-2xx ⇒ denied baseline ⇒ skip; body diverges from owner
   ⇒ skip; 2xx + `similarity ≥ 0.85` ⇒ **IDOR finding** (High, CWE-639).
5. Confidence: `Firm` if `similarity ≥ 0.98`, else `Tentative`.
6. Dedup per `(endpoint, owner_label, other_label)`.

### Similarity metric (IDOR-04)
`similarity(a, b) -> f64`: normalize both bodies (regex-strip UUIDs, 10–13-digit
epochs, csrf/nonce/token pairs); normalized-equality ⇒ 1.0, else **Jaccard** overlap of
non-alphanumeric-split token sets. Documented choice: normalized-equality shortcut +
Jaccard fallback — deterministic, whitespace/order robust.

## Build sequence
1. Confirm baseline (`cargo test` = 115). ✓
2. Extend `harness.rs`: `inject_as`, `replay_as`, `owner()`; thread `identity` through
   `build_request`; `inject` delegates. ✓
3. Implement `src/detect/idor.rs`. ✓
4. Wire: `pub mod idor;` in `mod.rs`; register in `main.rs` step 4. ✓
5. `tests/idor_integration.rs` — 8 required tests via `server.register` (no edits to
   `tests/common/mod.rs`). ✓
6. Verify: build, full suite (>115), idor suite, SMTC spec (0), review03. ✓
7. Write SUMMARY.md + VERIFICATION.md. ✓

## Required tests
1. `idor_cross_identity_fires` (IDOR-02)
2. `idor_both_directions` (MINOR-3 distinct-per-owner, both A↔B)
3. `idor_public_resource_no_finding` (IDOR-04 control)
4. `idor_proper_authz_no_finding` (denied baseline)
5. `idor_anon_leg_no_cookies` (isolation, echoed headers)
6. `idor_read_only_default` (IDOR-03, POST → MethodDenied → no send)
7. `idor_distinctness_precondition` (public-case suppression)
8. `send_monopoly_still_holds` (text scan + SMTC spec)
