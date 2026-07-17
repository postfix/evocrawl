# Phase 32 — CONTEXT (Reproducible release, docs & milestone close)

**Requirements:** BUILD-09 · **SC:** 1–2 (mechanical); SC-3 (close gate) deferred to the architect ·
**Risk:** low — BUILD-09's banned-dep-class gate is a standing invariant checked every phase; this
phase is its formal verification + the docs refresh.

```yaml
phase_type: milestone_close
hard_bar: false
security_relevant: true
```

## Scope boundary (CRITICAL)

This CONTEXT covers the **MECHANICAL half** of the milestone close:
1. **BUILD-09 (SC1)** — verify the no-new-dep static release: `cargo tree` (default + persist), the
   banned-dep-class gate + firing negative control, the default/persist/sidecar builds, and the full
   test suites.
2. **Docs refresh (SC2)** — `docs/ARCHITECTURE.md`, `docs/BUILD.md`, `README.md`,
   `.planning/codebase/MAP.md` (v5.0 addendum), `.planning/MILESTONES.md` (v5.0 entry).

It **explicitly does NOT** perform SC3 — the independent **security review** (no High/Critical) and the
**MILESTONE-AUDIT** (built system re-read against the milestone intent). Those are the
co-driver/architect gate, run after a human pause. No security verdict or audit verdict is fabricated
here; the milestone remains **open** at the end of this phase.

## What already exists (grounded)

- **BUILD tooling (v4):** `scripts/banned-dep-gate.sh` (default assertion + `--negative-control` that
  proves the gate fires on the `--features persist`/redb graph) and `tests/banned_dep_gate.rs`
  (mirrors the gate + control in `cargo test`). Both shipped in P26.
- **v5 code (phases 27–31, all SHIPPED + gate-PASS):** `src/detect/relation.rs` (RelationAttrs /
  RelationClass / coverage model), `src/revision.rs` (TargetRevision + `--deployment-id`),
  `src/state.rs` (ControlState / ActorStateOverlay + persist `SCHEMA_VERSION` 1→2),
  `src/detect/idor.rs` widened matrix (cross-tenant / BFLA / lifecycle + `coverage_status()`), the
  OUT-08 coverage rendering (`src/detect/mod.rs`/`sarif.rs`/`report.rs`/`main.rs`).
- **Baselines (HEAD `a0741ed`, clean):** `cargo test` default = 341/0, `--features persist` = 352/0;
  `cargo tree -p evocrawl -e no-dev` default graph unchanged (persist adds only redb); banned-dep-gate
  PASS; clippy 17 == baseline.

## Constraints held

- **NO new crate.** Verify, don't add — no new dependency was introduced by any of phases 27–31.
- **HONEST docs.** Black-box-approximate default path vs opt-in sidecar fidelity; smtc Rust-sink=0
  limitation (the cargo source-scan is the load-bearing send-monopoly gate); musl static-link / `ldd` /
  reproducibility = **CI-only** (the `x86_64-linux-musl` toolchain is absent locally — the `cargo tree`
  triple-selection needs no toolchain and IS run); operator-gated lifecycle defaults **"not assessed"**
  (never "clean"); the honesty contract (no High/Firm without a matched control + witness). No overclaim.
- Do NOT edit `src/` code (verify + docs only) or `.planning/STATE.md` (driver owns it).
