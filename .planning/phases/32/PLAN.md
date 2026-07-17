# Phase 32 — PLAN (Reproducible release, docs & milestone close — mechanical half)

**Requirements:** BUILD-09 · **SC:** 1 (BUILD-09), 2 (docs) · SC-3 (close gate) = architect, deferred.

## Approach

Two independent, read-only-over-code deliverables. No `src/` change (verify only); if a code bug is
found → STOP + report blocked.

### 1. BUILD-09 verification (SC1) — paste REAL output into VERIFICATION.md

1. `cargo tree -p evocrawl -e no-dev` (default) and `--features persist`; diff the crate sets —
   confirm the persist graph adds **only `redb`** (shipped v4) and the default graph gained **no new
   crate** vs the v4 baseline. Cargo.lock/Cargo.toml unchanged.
2. `bash scripts/banned-dep-gate.sh` (expect PASS) + `bash scripts/banned-dep-gate.sh
   --negative-control` (expect the gate FIRES on the persist/redb graph) + `cargo test --test
   banned_dep_gate`.
3. `cargo build -p evocrawl` (default), `cargo build -p evocrawl --features persist`, `cargo build -p
   evocrawl-sidecar` — all clean.
4. `cargo test -p evocrawl` + `cargo test -p evocrawl --features persist` — confirm 341 / 352 green.
5. `cargo test --features test-bypass --test sec_regression` — confirm the send-monopoly negative
   controls FIRE (the pass condition is the two expected FAILs).
6. Mark the musl static-LINK / `ldd`-clean / reproducible-artifact legs **CI-ONLY** (toolchain absent);
   do NOT claim local verification.

### 2. Docs refresh (SC2) — honest, no overclaim

- `docs/ARCHITECTURE.md` — add a **v5.0 — State-aware relational authorization** section: relation
  model, TargetRevision pinning + drift/fail-open, ControlState vs ActorStateOverlay (collapse-by-
  equality / owner+peer-share-state_id), the widened relational-authz matrix + generalized honesty
  contract + 8-row coverage table, the new CLI surface, and the send-monopoly + honest-fidelity + CI-only
  caveats.
- `docs/BUILD.md` — refresh test counts (276/282 → 341/352); add a **v5 surface** section documenting
  `--deployment-id`, the widened-matrix scan flags, the `SCHEMA_VERSION` 1→2 bump, the 8-row coverage
  table, and the CI-only legs.
- `README.md` — v5 banner note; `--deployment-id` crawl-flag row; the v5 relation/cross-tenant/BFLA/
  lifecycle scan-flag rows; a **State-aware relational authorization (v5)** scanning section with the
  honesty contract + coverage table.
- `.planning/codebase/MAP.md` — append a **v5.0 addendum** mapping `src/revision.rs`, `src/state.rs`,
  `src/detect/relation.rs`, the `idor.rs` relation-oracle extensions, and the OUT-08 coverage
  rendering, mirroring the v3/v4 addendum style; + the BUILD-09 verification note.
- `.planning/MILESTONES.md` — add the **v5.0** entry (theme; phases 27–31 shipped; 19-req roster; 341/
  352 counts; phase-32 close pending security review + audit).

### 3. Artifacts + commit

Write `CONTEXT.md`/`PLAN.md`/`SUMMARY.md`/`VERIFICATION.md`. Commit docs + planning via `anvil-cc
commit` (fallback `git add && git commit`) with `docs(32):` / `chore(32):` messages.

## Escalation

- NEW dependency / broken build / code bug → STOP, return `blocked` with evidence (do NOT fix `src/`).
- Genuine design ambiguity in the docs → `design_fork`.

## Non-goals

Security review, MILESTONE-AUDIT, `src/` edits, `.planning/STATE.md` edits, any local musl-link/ldd/
reproducibility claim.
