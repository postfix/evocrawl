---
author: architect
responsible: architect
phase: 12
phase_type: implementation
status: complete
parent_artifacts: .planning/ROADMAP.md
hard_bar: true
security_relevant: true
design_fork: false
---

# Phase 12 Context: IDOR / BOLA Detector (cross-identity differential replay)

## What Phase 12 Builds

Phase 12 adds the second production detector on the Phase-10 detection substrate
(as extended by Phase 11), targeting broken object-level authorization:

- **`src/detect/idor.rs`** — `IdorDetector`, implementing the `Detector` trait.
  - **Cross-identity differential replay** (IDOR-01, IDOR-02): replay the *same*
    concrete request under multiple isolated identities (owner / other / anonymous)
    and report when a different authenticated identity retrieves the owner's object.
  - **Distinctness precondition + denied baseline** (IDOR-04): suppress public
    resources (owner ≈ anonymous) and properly-authorized endpoints (other → 401/403
    or divergent body) to avoid false positives.
  - **Read-only default** (IDOR-03): replay is GET-only; non-GET candidates are
    denied by the harness method gate and skipped.

- **`src/detect/harness.rs`** — the multi-identity substrate (MAJOR-2). The harness
  is the ONLY file under `src/detect/` permitted to touch `reqwest`
  (ENGINE-02 / REVIEW-03 send-monopoly). Phase 12 adds:
  - `inject_as(identity, candidate, payload)` — inject via an explicitly-supplied
    identity; `inject` now delegates to it with `self.identity`, keeping all gate
    logic in one place.
  - `replay_as(identity, candidate)` — replay the candidate's ORIGINAL concrete URL
    verbatim (no payload substitution) as a gated, read-only GET, for cross-identity
    comparison.
  - `owner()` — accessor for the harness's primary identity.

## Requirements Addressed

- **IDOR-01** — multi-identity replay through the send-monopoly harness, each identity
  provably isolated (own client + cookie jar + auth scope).
- **IDOR-02** — same-object cross-identity read detected as a High / CWE-639 finding.
- **IDOR-03** — read-only by default (GET replay; non-GET denied unless
  `allow_destructive`).
- **IDOR-04** — false-positive controls: distinctness precondition (public resources)
  + denied baseline (proper authz) + similarity metric with nonce/timestamp/UUID
  normalization.
- **MAJOR-2** — per-identity isolated client + jar; cross-identity contamination is
  structurally impossible.
- **MINOR-3** — distinct-per-owner fixtures prove both directions (A↔B) independently.

## Constraints

- `src/detect/idor.rs` MUST NOT import `reqwest` or call `.send()`/`.execute()` —
  only harness methods. Enforced by `review03` (text scan) + the `send-monopoly` SMTC
  spec + a local text-scan test.
- `harness.rs` is the ONLY reqwest-touching detect file.
- No new dependencies (`regex`, `scraper`, `parking_lot` already present).
- Deterministic, in-process tests only (`FixtureServer`).
- All existing tests (115 after Phase 11) must keep passing.
