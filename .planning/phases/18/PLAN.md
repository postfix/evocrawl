---
author: architect
responsible: architect
phase: 18
phase_type: implementation
status: planned
parent_artifacts: .planning/phases/18/CONTEXT.md
hard_bar: true
security_relevant: false
design_fork: false
---

# Phase 18 Plan — Detector wiring, CLI & honest output

cargo is ground truth (SMTC LSP down). The deterministic in-process fixture is the gate; Juice Shop
is the out-of-band functional proof. NO detector-engine changes (Detector impls + CandidateExtractor
consume the enriched surface unchanged).

## Step 1 — Authenticated evo egress (src/crawl.rs) [P17 follow-up]
P17 built the evo `Harness` with an ANONYMOUS identity. Build it instead from the crawl's session
(the same `AuthContext`/jar the BFS workers use) so evo can submit forms behind a login.
- Reuse the crawl's `auth`/cookie provider to construct the evo `Identity` (or share the owner
  identity), so evo egress inherits SEC-02 origin-scoped credentials. Send-monopoly unchanged (still
  via `submit_form_multi`).
- Acceptance: an authenticated-fixture test shows evo submitting a form behind a login reaches state
  an unauthenticated evo run cannot.

## Step 2 — Detector wiring proof (tests/evo_detect_e2e.rs, fixture)
The phase payoff. Deterministic in-process fixture (canned responses) with:
- an XSS-vulnerable form field reachable ONLY via an evolved fill→submit→reveal sequence (evo-only
  surface), and
- an IDOR-vulnerable endpoint reachable ONLY on evo-discovered surface.
Run the full pipeline: `crawl --evo --evo-submit-forms` → freeze `AttackSurface` → `run_scan` with
the shipped XSS + IDOR detectors (default registry) → assert an XSS **and** an IDOR finding whose
endpoint is in the evo-only reached set.
- **NO detector-engine changes:** the findings come from the EXISTING `CandidateExtractor` + v2
  detectors over the enriched surface. If a finding needs a detector code change, STOP — the surface
  enrichment (P17) is the seam that must carry it. Prove via the existing detector registry unchanged.
- Acceptance: the e2e test asserts both findings on evo-only endpoints; a control (BFS-only crawl →
  scan) does NOT find them (they're on evo-only surface).

## Step 3 — Full `--evo` CLI surface + scan consumes enriched surface (src/cli.rs, src/main.rs)
- Finalize + document the `crawl` evo flags (P17 added `--evo`, `--evo-seed`, `--evo-generations`,
  `--evo-seq-len`, `--evo-submit-forms`, `--evo-max-requests`). Ensure `scan` reads the frozen
  enriched surface (with `EvoProvenance`) that `crawl --evo` emits — the two-command pipeline
  (`crawl --evo -o surface.json` → `scan surface.json`) works end to end.
- Acceptance: `--help` shows the documented evo flags; a pipeline test (crawl --evo → file → scan)
  produces the evo-only findings.

## Step 4 — Fidelity self-labelling (src/detect/mod.rs report layer, src/report.rs)
REPORT-LAYER, not a detector change. Every evo run + evo-derived finding self-labels fidelity.
- Add a `Fidelity` vocabulary + attach it in the OUTPUT layer: a top-level evo-run fidelity block
  (`submission: inferred`, `state: observed`, `surface: observed`, `xss: structural` on the default
  path) in the crawl/scan JSON + summary; and per-finding fidelity derived from (a) whether the
  finding's endpoint is in `EvoProvenance` (evo-derived) and (b) the finding kind
  (`xss → structural` default path; `submission → inferred`). Compute this in `ScanReport`
  construction / report emission — the `Detector` impls are untouched.
- Vocabulary marks ALL proxy-derived signals honestly: `submission: inferred` (never confirmed),
  `xss: structural|execution` (execution only via the P19 sidecar), `state/surface: observed`.
- Acceptance: JSON + summary output for an evo run carries the fidelity block; an evo-derived XSS
  finding is labelled `structural` + `inferred`-submission context; test-asserted (OUT-06).

## Step 5 — Docs guard (tests/ or CI check, README/docs)
- A test/scan asserting prose (README + docs/) never restates the paper's grey-box HEADLINE coverage
  numbers as ours (we are black-box + inferred). Extend the existing docs-guard pattern if one exists;
  else a docs source-scan test flagging banned phrasings (e.g. the paper's specific coverage %).
- Update user + contributor docs for evolutionary crawling flags with honest fidelity notes.
- Acceptance: the docs guard passes on current docs; it FAILS if a banned grey-box headline number is
  inserted (prove fireable, mirroring the send-monopoly negative-control discipline).

## Step 6 — Juice Shop external e2e (out-of-band, documented, NOT the cargo gate)
Per the `architect-testing-infra` KB note: run `crawl --evo → scan --scan xss,idor` against the OWASP
Juice Shop podman container to confirm the v2 detectors fire on evo-reachable surface in a REAL app.
- If the podman container is reachable in this environment, run it and record REAL findings output in
  SUMMARY (labelled out-of-band, non-deterministic). If it is NOT reachable, say so explicitly and
  document the exact command for the operator — do NOT fabricate results. Any helper script via
  `uv`/`uvx`.

## Step 7 — Standing invariants
`cargo test` green (P17-final baseline + new, zero regressions); evo-off byte-identical; send-monopoly
source-scan + spec pass (bypass fires); determinism holds; builds default + jstier4_qjs; clippy
zero-new-warnings; static musl `ldd`-clean; zero new deps; Cargo.toml/lock unchanged.

## Verification (phase gate)
All of Step 7 + every ROADMAP Phase-18 criterion (evo-only XSS+IDOR findings via unchanged detectors;
documented `--evo` CLI; fidelity self-labelling test-asserted; docs guard fireable). Report REAL
output incl. the e2e findings + the Juice Shop result (or its documented unavailability).

## Non-goals (later phase)
Tier-5 sidecar + `xss: execution` fidelity (P19); full release determinism suite + hardened spec +
reproducible release + final docs sweep + MILESTONE-AUDIT (P20).
