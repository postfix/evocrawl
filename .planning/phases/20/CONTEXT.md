---
author: architect
responsible: architect
phase: 20
phase_type: implementation
status: planned
hard_bar: true
security_relevant: true
design_fork: false
parent_artifacts: .planning/ROADMAP.md, .planning/phases/19/SUMMARY.md
---

# Phase 20 Context — Release, determinism suite & hardening

## Requirements
SEC-05 (send-monopoly whole-crate SMTC spec HARDENED + re-run against final code, fireable via a
negative control; a test shows scope/rate/destructive/budget hold under high-throughput evo),
BUILD-07 (full deterministic network-free suite incl. a full nodt ablation + fixture-state reset/
canned responses; reproducible single static musl release).

## What this phase delivers
Ship it — the full deterministic suite, the hardened evo send-monopoly spec, a reproducible static
musl release, and the docs. This is the milestone-close phase: after the build work, the close runs
the security review + a docs refresh + the MILESTONE-AUDIT.

## The verifiable bar (ROADMAP Phase 20 success criteria)
1. The **send-monopoly** whole-crate SMTC spec (introduced P15) is HARDENED and re-run against final
   code — fails if any `evo::` symbol reaches request-send outside the shared gate module, proven
   fireable by a negative control; a test shows scope/rate/destructive/budget hold under
   **high-throughput evo** (SEC-05).
2. A deterministic, network-free suite passes end to end — seeded GA unit tests + integration against
   the bundled server extended with dependency-gated/multi-step fixtures — **including a full
   EvoCrawl-nodt ablation**; because evo mutates state, integration **resets fixture state per run OR
   drives evo off canned/recorded responses** (BUILD-07, RT:MAJOR-7).
3. The release build produces a stripped **single static musl binary** (`ldd` clean, `Cargo.lock`
   audited, no new default C/TLS/browser dep); the optional Tier-5 sidecar builds as a separate
   artifact (BUILD-06/07).
4. User + contributor docs updated for evolutionary crawling (`--evo`, seed/generations,
   `--evo-submit-forms`, `--evo-max-requests`, `--sidecar`, honest-fidelity notes).

## Settled constraints (architect — do not relitigate)
- **Determinism gate = the in-process network-free suite.** Live-browser sidecar tests stay
  out-of-band (P19 decision) — the deterministic suite covers the DEFAULT path end to end.
- **Isolation invariant (final):** default `evocrawl` musl binary graph browser/OpenSSL/`*-sys`-free
  (`cargo tree -p evocrawl` + real `ldd`); sidecar is a separate artifact. Cargo.lock is AUDITED
  (workspace-wide lock includes sidecar deps — that is expected; the audit confirms the DEFAULT graph
  is clean, not that the lock is minimal).
- **The full nodt ablation** extends P17's mini one — run on the multi-step-dependency fixture(s)
  where dep-tracking demonstrably matters (P17 multi-step showed delta=1), reported as a release metric.
- **High-throughput send-monopoly test:** exercise the gate chain under concurrent/high-volume evo
  egress to prove scope/rate/destructive/budget hold (no bypass under load).

## Milestone-close (sequential, after the build work)
1. **Security review** (SEC-05 focus + the whole v3 evo attack surface): the send-monopoly hardening,
   gate-under-load, gate-denied=NEUTRAL, black-box-only (no target instrumentation), the sidecar
   egress boundary. Findings routed by severity. (Architect performs the review in this environment.)
2. **Docs refresh:** `docs/ARCHITECTURE.md` + `docs/BUILD.md` + README reflect the shipped v3 (evo
   engine, hybrid substrate, sidecar, honest fidelity). `docs/` must match HEAD.
3. **MILESTONE-AUDIT** (author of record: architect): re-read the SYSTEM (not the SUMMARYs) — does the
   built v3 satisfy the milestone intent (paper-grounded evolutionary crawl, hybrid substrate,
   black-box fitness, honest labelling)? Update MILESTONES.md.

## Locked standing invariants (final verification)
Default single static musl (`ldd` clean); rustls-only; `cargo tree -p evocrawl` browser/OpenSSL/
native-tls/`*-sys`-free; send-monopoly spec + source-scan pass (bypass fireable); full seeded
determinism (byte-identical decision log + frontier order + enriched surface); two-pass seam preserved.

## Baseline (entering Phase 20)
Reconcile against `.planning/phases/19/SUMMARY.md`. Landed: full default no-browser evo path (P14-18)
+ the opt-in chromiumoxide sidecar (P19). SMTC LSP may still be down — cargo authoritative; if the
send-monopoly spec can only run structurally, the source-scan test is the load-bearing hardened proof.

## Non-goals (deferred to v4)
Grey-box lab-mode fitness, cross-object IDOR, redb resumable frontier, file-upload/multipart, non-Linux
targets, full live-DOM XSS taint (per the locked v3 scope).
