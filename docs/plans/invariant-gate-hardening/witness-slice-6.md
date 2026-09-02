# Slice 6 direct witness (2026-09-01)

## The six recorded probes, against current bytes

| Input | Expected | Observed |
|---|---|---|
| violation in prose, exit 0 | FAIL | `FAIL`, exit 1 |
| real timeout | SKIPPED | `SKIPPED`, exit 0 |
| `0 finding(s)` | PASS | `PASS` |
| `3 finding(s)` | FAIL | `FAIL`, exit 1 |
| `0` before `4` | FAIL | `FAIL`, exit 1 |
| empty output | SKIPPED | `SKIPPED`, exit 0 |

The fix that shipped on the fast path is ratified by execution.

## The review returned FIX FIRST, and the row permitted the correction

The prose branch matched the bare word, so `0 violations found`, `no violations detected` and
`checking for violations` all FAILED the group. Corrected to exclude negated and interrogative uses;
all ten cases re-verified. Detail in `review-slice-6.md`.

## Both groups green

```
safety invariants : passed 8, failed 0, skipped 0   exit 0
correctness       : passed 4, failed 0, skipped 1   exit 0
```

**The row expected `7 passed / 0 failed / 1 skipped`. Observed `8 passed / 0 failed / 0 skipped`.**
The difference is not a defect and not a shortfall: the analyzer index warmed for the first time in
this work, so `send-monopoly SMTC spec` moved from SKIPPED to **PASS**. Same eight guarantees, none
failing, one promoted from skip to pass. Recorded explicitly rather than quietly accepted, because a
witness that does not match its row must be explained.

## Two comments rewritten

- `scripts/ci-correctness.sh` — the previous text was **backwards**, telling maintainers a cold
  daemon fails after ~600 s and to set `SMTC_CLIENT_TIMEOUT_MS=0`. Measured: default 20.69 s, with
  `0` it is 100.01 s. Following it made the gate five times slower.
- `docs/plans/ci-invariant-gates/03-program-design.md` — stated the classification ordering with the
  error check **first**, which is the masking bug the implementation exists to prevent. The code was
  always right; only the prose was wrong. Corrected, with the discrepancy left on the record.

## Bonus measurement — an accepted risk settled

Three warm spec runs: 25 ms, 17 ms, 17 ms, against a 20 000 ms bound. That is ~800× headroom, which
settles the risk `security-slice-5.md` had to accept as a guess.

## Limitations

- The prose exclusion list is lexical: `"violations: 0"` would still FAIL. Fails closed; accepted.
- The design-document prose correction has no executable witness.
- Ten obligations from earlier re-approvals are still open and must be settled before the feature
  completes.
- Nothing in this feature has run in CI yet.
