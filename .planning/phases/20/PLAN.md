---
author: architect
responsible: architect
phase: 20
phase_type: implementation
status: planned
parent_artifacts: .planning/phases/20/CONTEXT.md
hard_bar: true
security_relevant: true
design_fork: false
---

# Phase 20 Plan — Release, determinism suite & hardening

cargo is ground truth (SMTC LSP down). Default determinism gate = in-process network-free suite;
sidecar live-browser tests stay out-of-band. Baseline: 215 core tests (P19 `9438025`), workspace
(evocrawl + proto + sidecar), execution-XSS at the SidecarExecutor level.

## Step 1 — Harden the send-monopoly spec + high-throughput gate test (SEC-05)
- HARDEN the evo send-monopoly enforcement against FINAL code: the source-scan test (load-bearing
  while SMTC LSP is down) must cover ALL evo egress paths incl. `SidecarExecutor` (which must NOT
  reach `reqwest`/`.send(`/`.execute(` — it uses tokio::process IPC only) — assert `src/evo/**`
  has no direct request-send outside the shared gate module, bypass fireable under `test-bypass`.
  Re-run `smtc spec run send-monopoly` (structural); record honestly if the engine degrades.
- **High-throughput gate test:** drive concurrent/high-volume evo egress through the shared
  `Harness` gate chain and assert scope/rate/destructive/budget ALL hold under load (no bypass, no
  budget overrun, rate respected). Deterministic (canned responses + a fixed concurrency).
- Acceptance: the hardened source-scan passes + fires on a bypass; the high-throughput test proves
  the gates hold under load.

## Step 2 — Full deterministic suite + full nodt ablation + fixture-state reset (BUILD-07)
- Consolidate the seeded GA unit tests + integration into a deterministic, network-free suite that
  passes end to end. Extend the bundled fixtures with the dependency-gated/multi-step forms.
- **Full EvoCrawl-nodt ablation** (extend P17's mini one): run dependency-tracking ON vs OFF across
  the multi-step fixture(s) where it matters (P17 multi-step showed delta=1); report as a release
  metric. Deterministic.
- **Fixture-state reset OR canned responses:** because evo mutates state, ensure integration either
  resets fixture state per run or drives evo off canned/recorded responses so the suite is
  repeatable (RT:MAJOR-7). Assert a re-run yields identical results.
- Acceptance: the full suite is green + deterministic (two runs identical); the nodt ablation number
  is reported.

## Step 3 — `xss: execution` fidelity surfaced end-to-end (P19 follow-up)
- Plumb the sidecar's execution-confirmed XSS into the report/finding fidelity (`EvoRunFidelity`/
  `FindingFidelity`) so a full `crawl --evo --sidecar → scan` run labels an execution-confirmed
  finding `xss: execution` (the vocabulary P18 reserved). Report-layer only; detectors untouched.
- Acceptance: a test (deterministic where possible; the execution confirmation may ride the
  out-of-band sidecar path) shows the `execution` label surfaces; the default path still labels
  `structural`.

## Step 4 — Reproducible static musl release + docs (BUILD-06/07)
- Produce the stripped single static musl release binary (release profile: opt-level z, fat LTO,
  1 codegen unit, panic=abort, strip). Verify `ldd` clean + `cargo tree -p evocrawl` audited (no new
  default C/TLS/browser dep). The Tier-5 sidecar builds as a SEPARATE artifact (gnu).
- **Reproducibility:** document the exact release build command(s) + that a fixed toolchain +
  Cargo.lock yields the same artifact (best-effort; note any non-determinism source).
- **Docs:** update README + `docs/BUILD.md` + `docs/ARCHITECTURE.md` for evolutionary crawling —
  `--evo`, `--evo-seed`, `--evo-generations`, `--evo-seq-len`, `--evo-submit-forms`,
  `--evo-max-requests`, `--sidecar`/`--sidecar-bin`, honest-fidelity notes, the hybrid substrate,
  and the isolation invariant. Docs must match HEAD. Docs guard (P18) still passes.
- Acceptance: release binary `ldd`-clean + stripped; sidecar artifact builds; docs updated + docs
  guard green.

## Step 5 — Standing invariants (final)
- `cargo test -p evocrawl` (default) green (215 baseline + new, zero regressions); evo-off + default
  path byte-identical; determinism byte-identical; builds default + jstier4_qjs; clippy
  zero-new-warnings; default musl `ldd`-clean; `cargo tree -p evocrawl` browser/OpenSSL/`*-sys`-free;
  isolation gate + negative control fire; send-monopoly bypass fires.

## Verification (phase gate)
All of Step 5 + every ROADMAP Phase-20 criterion (hardened spec + high-throughput gate; full
deterministic suite + full nodt ablation + fixture reset; reproducible static musl release + separate
sidecar artifact; docs updated). Report REAL output incl. the high-throughput gate result, the full
nodt ablation number, the release `ldd`/`cargo tree`, and the reproducible build command.

## Milestone close (LEAD-performed, AFTER this build lands — not delegated)
1. Security review (architect): send-monopoly hardening + gate-under-load + gate-denied=NEUTRAL +
   black-box-only + sidecar egress boundary; findings by severity.
2. Docs refresh confirmation: `docs/` matches HEAD (Step 4).
3. MILESTONE-AUDIT (architect, author of record): re-read the SYSTEM (not the SUMMARYs) — does v3
   satisfy the milestone intent? Update MILESTONES.md.

## Non-goals (v4)
Grey-box lab fitness, cross-object IDOR, redb frontier, uploads/multipart, non-Linux, full live-DOM
XSS taint.
