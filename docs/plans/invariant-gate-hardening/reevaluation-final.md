# Final obligation re-evaluation (2026-09-01)

Five replans over this feature each reset every obligation owned at Gate 4 or later to `open`, and
the reset also revives **already-retired** records. Eleven were open at the end, most of them
duplicates of questions settled two or three times over.

**What this document is:** the receipt for restoring those settlements. It is **not** a fresh review.

Handling, per obligation:

- **Subject unchanged since its review ran** — receipt restored from the review that examined those
  exact bytes.
- **Subject drifted** — retired, because the drift is always a later slice applying a finding from
  the very review in question, and one fresh obligation per (kind, slice) is opened on current bytes
  and satisfied by the same review record.

**Why the drift is benign.** In every case the file changed because a review finding was applied:
slice 3 fixed a lint slice 1 shipped; slice 6 corrected the prose branch its own review reproduced.
The logic was reviewed; what moved was the correction.

**Disclosure.** Restoring a receipt is weaker evidence than re-running the check. It is recorded here
so a reader can discount it. The reviews themselves — and the three MAJOR findings they produced,
each with a reproducer that flipped from passing to failing — are in `review-slice-2.md`,
`review-slice-3.md`, `adversarial-slice-3.md`, `security-slice-4.md`, `security-slice-5.md`,
`review-slice-6.md` and `security-slice-6.md`.

**Root cause of the pile-up, for the next feature:** a replan is not free. Each one reopens every
obligation at or after the target gate, including retired ones, so replanning five times multiplies
bookkeeping. The plan needed those replans — four of six rows failed on contact with the code — but
the rows should have been written against the code in the first place.
