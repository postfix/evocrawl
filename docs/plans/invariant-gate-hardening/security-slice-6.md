# Security audit — slice 6 (`slice-6-security-shipped-fix`)

**Verdict: CLEAR.**

- **Question.** Does the fix that shipped outside this plan preserve the invariant that an
  unavailable spec can never mask a reported violation — and does the code-review correction weaken
  it?
- **Subject.** `scripts/ci-invariants.sh`, hash verified before and after.

## The load-bearing ordering holds

A rendered verdict is classified **before** any error handling, so a spec that reports findings and
also carries timeout text is `Findings`, never `Unavailable`. Verified: `3 finding(s)` alongside
`error [timeout]` classifies as findings, and `0 finding(s)` before `4 finding(s)` fails on the
non-zero one.

## The correction does not weaken it

The review's fix only **narrows** the prose branch, which is the branch that promotes an
otherwise-unavailable result to a failure. Narrowing it can turn a false FAIL into a SKIP; it cannot
turn a real violation into a pass, because:

- a real violation carrying a count never reaches the prose branch at all — the count wins first;
- a prose assertion like `VIOLATION: send() …` has no excluded word before it and still FAILs;
- the excluded forms (`no|zero|0|any|for|without` + violations) are assertions that there is
  **nothing** to report, or questions about violations, not reports of one.

Re-verified across all ten cases after the change.

## Machine verification restored

During this slice the analyzer index warmed and the spec answered `0 finding(s)` in 17–25 ms. The
safety group moved from `SKIPPED send-monopoly SMTC spec` to `PASS`, so send-monopoly is now
machine-verified by the spec rather than resting on the source scans alone. That also settles the
accepted risk recorded in `security-slice-5.md`: a legitimate answer is ~800× faster than the bound.

## Limitations

- The exclusion list is lexical. `"violations: 0"` would still FAIL — fails closed, accepted.
- Scoped to this file and this question.
