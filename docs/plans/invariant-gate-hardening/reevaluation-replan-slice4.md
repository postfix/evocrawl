# Obligation re-evaluation after the slice 4 replan (2026-09-01)

The Gate 4 replan reset every obligation owned at Gate 4 or later to `open`, clearing receipts. It
also revives records that had already been **retired**, so the six that reopened include duplicates
of questions already settled.

**What this document is:** the receipt for restoring those settlements. It is **not** a fresh review.

| Obligation | Kind | Subject state | Handling |
|---|---|---|---|
| `447e947e` | code-review, slice 3 | unchanged | receipt restored from `review-slice-3.md` |
| `0ae82cec` | code-review, slice 3 | drifted | retired — duplicate of `447e947e`, which is the recheck on current bytes |
| `01903376`, `544e8dcb` | adversarial, slice 3 | drifted | retired; one fresh obligation opened on current bytes, receipt `adversarial-slice-3.md` |
| `1ca5dcce`, `c5e37b1f` | code-review, slice 2 | drifted | retired; one fresh obligation opened on current bytes, receipt `review-slice-2.md` |

**Why the drift is benign here.** `scripts/ci-correctness.sh` changed during slice 3's own review
(the corrected touch comment) and `tests/cfg_coverage_drift.rs` changed in slice 3 (the
`collapsible_if` fix slice 1 had shipped). In both cases the review had already run against the
logic, and the change was itself a review finding being applied — not new unreviewed behaviour.

**Disclosure.** Restoring a receipt is weaker than re-running the check. It is recorded here rather
than left implicit so a reader can discount it. The reviews themselves — including the two MAJOR
findings they produced and the reproducers that closed them — are in `review-slice-2.md`,
`review-slice-3.md` and `adversarial-slice-3.md`.
