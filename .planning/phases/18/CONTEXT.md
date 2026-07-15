---
author: architect
responsible: architect
phase: 18
phase_type: implementation
status: planned
hard_bar: true
security_relevant: false
design_fork: false
parent_artifacts: .planning/ROADMAP.md, .planning/phases/17/SUMMARY.md
---

# Phase 18 Context — Detector wiring, CLI & honest output

## Requirements
EVO-08b (evo surface finds XSS+IDOR on evo-only-reachable forms via the SHIPPED v2 detectors, no
detector-engine changes), EVO-11 (operator CLI/config for evo), OUT-06 (fidelity self-labelling of
all proxy-derived signals + a docs guard).

## What this phase delivers
Harvest the payoff — an end-to-end run (`crawl --evo` → `scan`) reports an XSS **and** an IDOR
finding on a form/endpoint **only reachable via an evolved interaction sequence**, proving the whole
v3 wiring through the EXISTING `CandidateExtractor` + v2 detectors with **zero detector-engine
changes** — plus the operator CLI and the honest fidelity labelling that keeps our claims truthful.

## The verifiable bar (ROADMAP Phase 18 success criteria)
1. An end-to-end run (`crawl --evo` → `scan`) reports an XSS **and** an IDOR finding on a
   form/endpoint **only reachable via an evolved interaction sequence** — proving the wiring via the
   existing `CandidateExtractor` with **NO detector-engine changes** (EVO-08b).
2. The CLI/config exposes `--evo`, seed, generations, sequence length, `--evo-submit-forms`,
   `--evo-max-requests`; documented (EVO-11).
3. Every evo run + evo-derived finding **self-labels fidelity** in JSON + summary, with the
   vocabulary marking **all** proxy-derived signals as observed/inferred (`submission: inferred`,
   `xss: structural|execution`, `state/surface: observed`) — test-asserted; PLUS a **docs guard** so
   prose never restates the paper's grey-box headline numbers (OUT-06, RT:MINOR-4).
4. Standing invariants hold.

## Settled constraints (architect — do not relitigate)
- **NO detector-engine changes.** The v2 XSS/IDOR detectors + `CandidateExtractor` are consumed
  UNCHANGED. If a finding needs a code change in `detect::xss`/`detect::idor`, that is a red flag —
  the enriched surface (P17) must carry everything the existing extractor needs. Wiring only.
- **Honesty floor is a hard requirement, not cosmetic.** `submission` is always `inferred` (black-box
  proxy, never DB-confirmed). Default-path `xss` is `structural` (injectability via re-parse), not
  `execution` (that is the sidecar, P19). `state`/`surface` are `observed`. The fidelity vocabulary
  is test-asserted in JSON + summary output.
- **Docs guard:** a test/CI check ensures prose (README/docs) never restates the paper's grey-box
  headline coverage numbers as ours (we are black-box + inferred). Extend the existing docs-guard
  pattern if one exists; else a source/docs scan test.
- **Two-pass seam preserved:** evo emits the frozen enriched surface (P17); detect reads it unchanged.

## External validation (out-of-band, the functional proof)
Per the `architect-testing-infra` KB note: the **OWASP Juice Shop podman container** is the
functional e2e target — exercise `crawl --evo → scan --scan xss,idor` against it to confirm the v2
detectors fire on evo-reachable surface in a REAL app (manual/out-of-band, NOT the deterministic
cargo gate). The cargo gate stays the in-process network-free fixture. **security-crawl-maze** may
corroborate crawler coverage. Any Python helper runs via `uv`/`uvx` in a virtualenv.

## Locked standing invariants (verified every phase)
Single static musl (`ldd` clean); rustls-only; zero new default deps; evo send-monopoly source-scan
+ spec pass (bypass fireable); seeded determinism; the two-pass seam preserved.

## Baseline (entering Phase 18)
Reconcile against `.planning/phases/17/SUMMARY.md` at plan time — P17 lands the ESM-in-coordinator,
the scored frontier, the frozen enriched `AttackSurface` (evo provenance), and the value-gate proof
that `crawl --evo` reaches evo-only state. P18 turns that reached surface into detector findings +
honest output. SMTC LSP likely still down — cargo authoritative.

## Non-goals (later phases)
Tier-5 sidecar + execution-confirmed XSS (P19); full determinism suite + release hardening +
reproducible release + final docs sweep (P20). This phase proves the DEFAULT-path e2e + honest
labelling; `xss: execution` fidelity is P19's payoff.
