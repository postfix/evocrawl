# Phase 32 — SUMMARY (Reproducible release, docs & milestone close — mechanical half)

**Status:** Mechanical half complete · **Verdict:** PASS (BUILD-09 SC1 + docs SC2) · **Requirements:**
BUILD-09 (MET) · **SC3 (security review + MILESTONE-AUDIT) = architect/co-driver close gate, deferred
to after the human pause — NOT performed here.**

## What was done

The MECHANICAL half of the milestone close: formal BUILD-09 release verification of the no-new-dep
static release, and a full docs / MAP / MILESTONES refresh for the shipped v5 surface (phases 27–31).
**No `src/` code changed** and no security/audit verdict was fabricated.

### BUILD-09 verification (SC1) — all runnable legs PASS

- **No new crate.** `cargo tree -p evocrawl -e no-dev` default graph = 267 crates (byte-stable);
  `--features persist` = 268, the `comm -13` diff being **exactly `redb`** (shipped v4). Cargo.lock /
  Cargo.toml unchanged vs HEAD. v5 (phases 27–31) added zero dependency — pure-Rust code on existing
  crates.
- **Banned-dep-class gate.** `scripts/banned-dep-gate.sh` PASS; `--negative-control` FIRES on the
  persist/redb graph; `cargo test --test banned_dep_gate` 3/0.
- **Builds.** `evocrawl` (default), `evocrawl` (`--features persist`), and `evocrawl-sidecar` all build
  clean.
- **Tests.** `cargo test` default **341/0**; `--features persist` **352/0**. The send-monopoly
  negative controls FIRE under `--features test-bypass` (the two expected FAILs).
- **CI-only (NOT run):** the musl static-**LINK** + `ldd`-clean + reproducible-artifact legs — the
  `x86_64-linux-musl` toolchain is absent locally; marked so, never faked. The `cargo tree` triple
  selection needs no toolchain and IS run.

Full real output + a per-item pass/fail table are in `VERIFICATION.md`.

### Docs refresh (SC2)

- **`docs/ARCHITECTURE.md`** — new **v5.0 — State-aware relational authorization** section: the
  relation model (RelationAttrs/RelationClass, 8 §13.3 rows, conservative derivation), TargetRevision
  pinning + drift/fail-open, ControlState vs ActorStateOverlay (equality-only collapse,
  over-split-impossible-by-construction, owner+peer-share-state_id), the widened relational-authz
  matrix (cross-tenant / read-only BFLA / operator-gated lifecycle) + the generalized honesty contract
  + the 8-row coverage table, the new CLI surface, and the send-monopoly + honest-fidelity + CI-only
  caveats.
- **`docs/BUILD.md`** — test counts 276/282 → **341/352**; a new **v5 surface** section (`--deployment-id`,
  the widened-matrix scan flags, `SCHEMA_VERSION` 1→2, the 8-row coverage table, the CI-only note).
- **`README.md`** — v5.0 banner note; a `--deployment-id` crawl-flag row; the v5 relation /
  cross-tenant / BFLA / lifecycle scan-flag rows; a new **State-aware relational authorization (v5)**
  scanning section (honesty contract + coverage table + black-box note).
- **`.planning/codebase/MAP.md`** — a **v5.0 addendum** mapping `src/detect/relation.rs`,
  `src/revision.rs`, `src/state.rs`, the `idor.rs` relation-oracle extensions, and the OUT-08 coverage
  rendering (mod.rs/sarif.rs/report.rs), mirroring the v3/v4 addendum style + a BUILD-09 note.
- **`.planning/MILESTONES.md`** — the **v5.0** entry (theme; phases 27–31 shipped with per-phase
  one-liners; the 19-req roster PRINCIPAL×2 / REVISION×4 / STATE×4 / AUTHZ×5 / OUT×1 / SEC×1 / BUILD×2;
  341/352 counts; **phase 32 close pending** security review + audit).

## Files touched

- `docs/ARCHITECTURE.md`, `docs/BUILD.md`, `README.md` — v5 refresh (docs only).
- `.planning/codebase/MAP.md` — v5.0 addendum.
- `.planning/MILESTONES.md` — v5.0 entry.
- `.planning/phases/32/{CONTEXT,PLAN,SUMMARY,VERIFICATION}.md` — new.

## Honest caveats (for the architect's close gate)

- **BUILD-09 CI-only legs.** musl static-link / `ldd`-clean / reproducibility were NOT verified locally
  (toolchain absent). The runnable release-verification legs (cargo tree no-new-crate, banned-dep-class
  gate + firing control, builds, suites) all PASS. If the close requires a fresh static-link proof, run
  it in CI (or install `musl-tools` as v4 did).
- **smtc Rust-sink = 0** (carried v4 limitation) — the fireable cargo source-scan is the load-bearing
  send-monopoly gate; the SMTC spec matches nothing.
- **Docs are honest, not aspirational** — black-box-approximate default vs opt-in sidecar fidelity;
  operator-gated lifecycle default = "not assessed" (never "clean"); no High/Firm without a matched
  control + witness.
- **SC3 outstanding.** The independent security review (no High/Critical) and the MILESTONE-AUDIT
  (built system re-read against the milestone intent, not the SUMMARYs) are the co-driver/architect
  gate and remain to be run after the human pause. The v5.0 milestone is **OPEN** until then.

## Records

```yaml
decision:
  record_author: engineer
  accountable_owner: engineer
  id: decision/phase-32-mechanical-close-scope
  subject_ref: .planning/phases/32/SUMMARY.md
  statement: "Do the mechanical half of the milestone close (BUILD-09 verification + docs/MAP/MILESTONES refresh) and stop at the SC3 close gate — no security-review or MILESTONE-AUDIT verdict is produced here."
  author: engineer
  status: locked
  dependency_scope: local_only
  chosen: "Verify BUILD-09 with the runnable legs (cargo tree no-new-crate default+persist, banned-dep-class gate + firing negative control, banned_dep_gate cargo test, default/persist/sidecar builds, 341/352 suites, test-bypass send-monopoly controls fire); mark the musl static-link/ldd/reproducibility legs CI-only (toolchain absent) without faking them; refresh docs/ARCHITECTURE.md + docs/BUILD.md + README.md + .planning/codebase/MAP.md (v5.0 addendum) + .planning/MILESTONES.md (v5.0 entry) honestly; leave the independent security review and MILESTONE-AUDIT to the architect/co-driver close gate after the human pause."
  why: "The security review + MILESTONE-AUDIT are the co-driver/architect gate that must re-read the built system against intent, not the SUMMARYs; producing them here would fabricate a verdict outside this role's scope. The mechanical legs are fully verifiable now and the docs must reflect the shipped v5 surface honestly (black-box-approximate default vs opt-in sidecar fidelity, smtc Rust-sink=0 with the cargo source-scan load-bearing, musl/ldd/repro CI-only, operator-gated lifecycle default not-assessed, the no-High/Firm-without-control+witness honesty contract)."
  rejected_alternatives:
    - alternative: "Run the security review + write the MILESTONE-AUDIT in this phase"
      reason: "Out of scope — that is the architect/co-driver close gate run after a human pause; producing it here would fabricate an independent verdict."
    - alternative: "Claim a local musl static-link / ldd-clean / reproducible-artifact pass"
      reason: "The x86_64-linux-musl toolchain is absent locally; those legs are CI-only and must be marked so, never faked."
gate_result:
  record_author: engineer
  accountable_owner: engineer
  id: gate_result/phase-32-build09-mechanical
  kind: phase_verification
  gates_subject: .planning/phases/32/
  evaluator: engineer
  verdict: pass
  status: accepted
  summary: "BUILD-09 mechanical release verification PASS: cargo tree shows NO new crate (default 267 crates byte-stable; --features persist adds only redb); banned-dep-class gate PASS + negative control FIRES on the persist/redb graph; banned_dep_gate cargo test 3/0; evocrawl (default + --features persist) + evocrawl-sidecar build clean; cargo test 341/0 default, 352/0 persist; send-monopoly negative controls FIRE under --features test-bypass. musl static-link/ldd/reproducibility = CI-only (toolchain absent locally), not claimed as locally verified. Docs (ARCHITECTURE/BUILD/README) + MAP v5.0 addendum + MILESTONES v5.0 entry refreshed honestly. SCOPE: mechanical half only — the independent security review and MILESTONE-AUDIT (SC3) are the architect/co-driver close gate and were NOT performed; the v5.0 milestone remains OPEN."
```
