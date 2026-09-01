# Slice 3 direct witness (2026-09-01)

## Approved witness — full correctness group

`bash scripts/ci-correctness.sh`

```
PASS     clippy (default features)
PASS     clippy (jstier4_qjs,jstier2_ts,perf-alloc)
SKIPPED  rustfmt: cargo fmt --check fails with ~1394 diffs; blocked behind F-1
PASS     clippy::manual_contains inventory
PASS     deterministic suite
passed 4, failed 0, skipped 1        real exit 0
```

## Falsification — the inventory fires, on both feature sets

| Case | Expected | Observed |
|---|---|---|
| Clean tree | PASS | `PASS` |
| Instance in default-features code | FAIL | `FAIL … src/report.rs:1030` |
| Instance behind `#[cfg(feature = "perf-alloc")]` | FAIL | `FAIL … src/report.rs:1031` |
| Reverted | PASS | `PASS` |

The third case is the one that matters: it was found by adversarial testing, not by the approved
falsification, and the first implementation **passed** it. See `adversarial-slice-3.md`.

## A red group, found by this slice's witness and fixed

The first full run came back **FAILED** on both clippy gates, exit 101:

```
error: this `if` statement can be collapsed
   --> tests/cfg_coverage_drift.rs:104:9
```

That defect was introduced by **slice 1** and shipped as complete. Slice 1's approved witness ran
`cargo test --test cfg_coverage_drift` and nothing else, so it never saw the linter. Gate 4's own
rule says a slice whose exact files include typed source declares and runs the project's typechecker
there — slice 1's row did not, and that was not caught when the row was approved.

Fixed here by replacing the nested `if` with a `continue` guard. Both clippy gates pass, and the
drift binary is still 6 passed / 0 failed.

**Recorded as a process finding, not just a code fix:** a slice can complete green on a witness too
narrow to see what it broke. Slices 4, 5 and 6 run the linter as part of their verification
regardless of what their rows say; adding verification is not a plan change.

## Scope

`scripts/ci-correctness.sh` (the inventory, plus two corrected comments) and one lint fix in
`tests/cfg_coverage_drift.rs`. Nothing under `src/`.

## Limitations

- The group now runs clippy four times: two gates plus two inventory scans. Accepted — the inventory
  must cover every feature set the exception covers.
- `touch` measured as inert on this host and is kept only as belt-and-braces; the real protection is
  the fail-closed empty-result branch. See `review-slice-3.md`.
- If `--workspace` is ever added to the clippy gates, the exception widens to `proto` and `sidecar`
  and this inventory must widen with it.
- Nothing in this feature has run in CI yet.
