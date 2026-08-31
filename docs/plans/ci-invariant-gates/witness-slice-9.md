# Slice 9 direct witness (2026-08-31)

Approved row: run `scripts/ci-invariants.sh` with the analysis tool reachable and again with it
absent, expecting a named, visible verdict line in ordinary stdout each time and exit 0; then
confirm the plan reports no outstanding failures.

| Condition | Line printed in ordinary stdout | Tally | Real exit |
|---|---|---|---|
| `smtc` absent (`PATH` stripped of `/home/john/bin`) | `SKIPPED  send-monopoly SMTC spec: smtc not installed; the unconditional source scans in sec_regression carry the invariant` | 6 passed, 0 failed, 1 skipped | 0 |
| `smtc` present, daemon self-limiting at its 100 000 ms deadline | `SKIPPED  send-monopoly SMTC spec: spec rendered no verdict (cold index, daemon timeout or tool error); source scans still enforce` | 6 passed, 0 failed, 1 skipped | 0 |

Exit codes were captured directly from the script, not from a downstream `grep` in a pipeline — the
mistake that once made a red suite in this project look green.

Not met fresh: the clean-`PASS` condition. The daemon self-limits at 100 000 ms and
`SMTC_CLIENT_TIMEOUT_MS=0` does not lift it, so that outcome is recorded from earlier in this
session (`PASS     send-monopoly SMTC spec`, 7 passed / 0 failed / 0 skipped, exit 0) rather than
reproduced here. This is finding F-2 and is not in this slice's scope.

The second row is the stronger of the two: it is the exact unavailable-spec condition the failure
describes, and it occurred naturally rather than being simulated.
