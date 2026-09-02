# Slices: Invariant gate hardening

Build order. Every slice ends in a working, testable state, and every guarantee is closed only by
observing it **fail** on a planted defect and then pass once the defect is removed.

| Slice | Outcome | Dependencies | Exact files | Direct witness | Test prerequisites | Temporary artifacts | Visible review triggers |
|---|---|---|---|---|---|---|---|
| 1 | Tracer bullet: a drift guarantee exists, runs in the deterministic suite, and prints a verdict over the four duplicated copies of the graph guard | none | `tests/cfg_coverage_drift.rs` | Run: `cargo test -p evocrawl --test cfg_coverage_drift` — expect all tests pass, including `extractor_fires_on_a_mutated_helper`, which mutates a helper in memory and asserts the pinned comparison notices. Falsification: temporarily change one character of `package_set` in `tests/h2probe_cfg_coverage.rs`, re-run, and expect a FAILING test that names that file; revert and expect green | `cargo` (1.96.0 via rust-toolchain.toml) | The one-character mutation used for falsification is reverted within the slice | none |
| 2 | Every copy can prove its own guard is not vacuous — the three lighter copies gain the control that catches a real added dependency, and a guarantee enforces that every copy keeps it | 1 | `tests/grpcweb_reflect_cfg_coverage.rs`, `tests/h2probe_cfg_coverage.rs`, `tests/race_cfg_coverage.rs`, `tests/cfg_coverage_drift.rs` | Run: `cargo test -p evocrawl --test grpcweb_reflect_cfg_coverage --test h2probe_cfg_coverage --test race_cfg_coverage` — expect each binary to run `package_set_fires_on_a_real_added_dependency` and pass. Then `cargo test -p evocrawl --test cfg_coverage_drift` — expect the newly added `every_copy_carries_the_vacuity_control` to pass. Falsification: delete the control from one file, re-run, and expect that test to FAIL naming exactly that file; restore and expect green | `cargo`; slice 1 merged | The deletion used for falsification is restored within the slice | Code review — three files gain near-identical code, which is the duplication slice 1 exists to police; the review must confirm this does not defeat the drift guarantee |
| 3 | The repository-wide lint exception is held to its one known instance, and the check is proven immune to the linter's warning cache | 1 | `scripts/ci-correctness.sh` | Run: `bash scripts/ci-correctness.sh` — expect a named `PASS` for the lint inventory. Falsification (this is the slice's real proof): add a second `manual_contains` instance in a file **outside** the six v18-guarded files, re-run, and expect `FAIL` naming that file's path — a cached run would report clean, so this failing is what proves the cache was defeated. Revert and expect `PASS` | `cargo`, `cargo clippy` 0.1.96, `jq` | The planted second instance is reverted within the slice | Adversarial — the cache-defeat is the least certain mechanism here and must be attacked, not assumed; Code review — the `touch` approach is valid only while `src/` is a single crate |
| 4 | The linkage gate's skip is counted and named like every other skip, and a present-but-dynamic binary still fails | none | `scripts/isolation-gate.sh`, `scripts/ci-invariants.sh` | Run: `bash scripts/isolation-gate.sh` with no musl binary present — expect the skip to appear as a named skipped guarantee in the tally rather than as prose inside the gate's own output, exit 0. Falsification: point the gate at a deliberately dynamically-linked binary and expect `FAIL`, proving the change did not turn a real linkage regression into a skip | `bash`, `ldd`; a dynamically-linked binary for the negative control | The dynamically-linked binary used for the negative control | Security — this alters how a release-blocking guarantee reports itself, and threat T5 in the Gate 3 model is that it could downgrade a real failure to a skip |
| 5 | An unanswerable analysis tool resolves in seconds instead of ~100 s per call, and still resolves to "cannot answer" rather than "passed" | none | `tests/common/mod.rs`, `tests/idor_integration.rs`, `tests/xss_integration.rs` | Run: `cargo test -p evocrawl --test common` (or the suite tests that call it) — expect `spec_timeout_is_bounded_by_default`, `spec_timeout_env_override_is_honoured`, and `spec_expiry_is_unavailable_not_clean` to pass. Then time the group: `time bash scripts/ci-invariants.sh` with the daemon cold — expect the send-monopoly spec guarantee to report SKIPPED with its reason in well under 60 s where it previously took ~100 s | `cargo`; a cold analysis daemon (the current state) | none | Security — threat T2 in the Gate 3 model is that a shorter wait cuts short a check that would have answered; the audit must confirm expiry yields a counted "cannot answer" and never a pass |
| 6 | The already-shipped prose fix is reviewed under this plan and either ratified or corrected, and two comments that now misinform readers are rewritten to match measured behaviour | 3, 5 | `scripts/ci-invariants.sh` (reviewed; modified only if the review returns FIX FIRST), `scripts/ci-correctness.sh`, `docs/plans/ci-invariant-gates/03-program-design.md` | Run: the six classification probes from commit `0a3f8a3` against current bytes — expect prose violation → FAIL exit 1, real timeout → SKIPPED exit 0, `0 finding(s)` → PASS, `3 finding(s)` → FAIL, `0` before `4` → FAIL, empty → SKIPPED. Then `bash scripts/ci-invariants.sh` at **7 passed / 0 failed / 1 skipped**, exit 0 — seven, not six, because slice 4 added the counted linkage guarantee. Falsification: the review is free to return FIX FIRST, in which case the correction lands here and the probes are re-run against the corrected bytes | `cargo`, `bash`; slices 3 and 5 merged so the reviewed file is in its final state | The substituted analysis binaries used by the six probes | Code review and Security — this ratifies work that shipped with no gate and no review record, so both must run against current bytes rather than inheriting the fast-path verification |

## Notes

**Slice 1 is the tracer bullet.** It does almost nothing on its own — it compares four helpers and a
pinned constant — but it runs end to end in the deterministic suite and prints a verdict a
maintainer can see, and its firing control proves the comparison is live rather than vacuous.

**Slice 6 exists because of a process failure, not a code one.** Commit `0a3f8a3` was verified
across six paths and pushed on the fast path, with no gate and no review record. This slice does not
assume that verification was adequate; the review runs against current bytes and may return
FIX FIRST.

**red-team: not invoked — unavailable.** No `red-team` skill is installed in this environment. The
riskiest mechanism, the linter cache defeat in slice 3, instead carries an explicit adversarial
review trigger, and its falsification step is designed so that a cached run cannot pass it.

**Amendment (2026-09-01), found by building slice 1.** The original rows contradicted each other:
slice 1's witness expected every test in the drift binary to pass, while slice 2's falsification
expected `every_copy_carries_the_vacuity_control` to fail until slice 2 landed. Building slice 1
proved it — that test failed, correctly naming the three lighter copies. A slice must end in a
working state, so the test moved to slice 2, the slice that makes it true. Slice 1 keeps the
comparison guarantees and its firing control, all green. No design change: `03-program-design.md`
already lists the test under this binary and still does; only the slice that delivers it moved.

**Second amendment (2026-09-01), found by building slice 4.** The row listed
`scripts/isolation-gate.sh` alone, but that script runs as a subprocess under one
`ci_run "binary isolation"`; the tally's counters live in the parent group's shell, so a subprocess
cannot add a row to it however it prints. The outcome was unreachable from the listed file.
`scripts/ci-invariants.sh` is added, which is the file `03-program-design.md` already named for this
change. No design change.

**Third amendment (2026-09-01), found by building slice 5.** The row listed `tests/common/mod.rs`
alone, on the design's claim that it was the single place the harness reaches the analyser. That file
makes **zero** calls to it — it only classifies captured output. The real invocations are in
`tests/idor_integration.rs:461` and `tests/xss_integration.rs:405`. Gate 3 was reopened and corrected,
and this row now lists all three files. The shared runner also removes the duplicated invocation.

**Fourth amendment (2026-09-01), found by checking slice 6's row before starting it.** Two defects.
The witness expected the safety group "unchanged at 6 passed"; slice 4 added the counted linkage
guarantee, so the correct tally is 7 passed. And the comment this row was to fix is no longer merely
stale — it is backwards: it tells maintainers a cold daemon fails after ~600 s and to run with
`SMTC_CLIENT_TIMEOUT_MS=0`, when after slice 5 that is the *slow* path (~100 s) and the default
resolves in ~20 s as a graceful `Unavailable`. Scope widened from "fix a stale comment" to "rewrite
it to match measured behaviour".

**Slice ordering rationale.** Slices 1 and 2 are sequential because 2's witness is 1's test. Slices
3, 4 and 5 are independent of each other and could run in any order; they are ordered by descending
risk so the hardest mechanism is attacked earliest. Slice 6 is last because it reviews a file that
slices 3 and 5 leave in its final state.
