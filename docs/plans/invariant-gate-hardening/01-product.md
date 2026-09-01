# Product: Invariant gate hardening

## Problem

A maintainer reading a green build still cannot fully trust it.

The previous feature made every release guarantee run on every change and report itself in one
vocabulary — passed, failed, or skipped with a reason. That worked. But its own reviews found four
places where the report can still be **quieter than the truth**, and each one was recorded as a
follow-up rather than fixed:

- A safety check can report "skipped" when the underlying tool actually **did** find a problem, if
  the tool phrases its answer in prose instead of a count. (One instance of this was fixed and
  shipped on 2026-08-31, outside any plan — see the note in the status file. It is reviewed here,
  not rebuilt.)
- The same guard exists in **four separate copies**. Nothing notices when one of them drifts away
  from the others, so three copies could silently stop checking what the fourth still checks.
- A lint exception is granted to the **whole project** so the strict lint setting stays usable. That
  also hides any *new* instance of the same problem anywhere else in the codebase.
- One gate reports its own skip **inside its output** rather than as a named skipped guarantee, so
  it does not appear in the group's tally the way every other skip does.

There is also a fifth, different in kind: running the checks **locally** can hang for ten minutes and
then fail in a way that looks identical to a genuine security violation. A maintainer who hits that
learns to distrust the local gate and stops running it — which is exactly how a project ends up back
where this all started, with guarantees that only run when someone remembers.

Each of these is small. Together they mean the honest answer to "is the build telling me
everything?" is currently "mostly".

## Success metric

**Known ways a guarantee can report success or skip while the thing it protects is actually
unchecked: 4 today → 0.**

Counted from the follow-up list the previous feature's reviews produced. Each one is closed only by
a check that can be *observed failing* when the defect is present — not by reading the code and
concluding it is fine.

Second, supporting number: **time for a maintainer to run the full safety group locally: 600 s
timeout → under 60 s**, so running it stays a habit rather than a chore.

## Non-goals

- **Not adding new safety invariants.** This feature makes the existing promises trustworthy; it
  does not promise anything new.
- **Not repairing the analysis daemon itself.** Its slow cold start is upstream. This feature only
  stops that slowness from being mistaken for a violation.
- **Not the secret-exposure detection milestone.** That is separate product work and keeps its own
  plan.
- **Not a project-wide formatting pass.** It remains blocked behind a separate guard baseline and is
  not untangled here.
- **Not re-auditing the previous feature.** Its completed slices stand; only its recorded follow-ups
  are in scope.

## Announcement — the blog post before the feature

EvoCrawl's build now tells you the whole truth, not most of it.

Every release guarantee already ran on every change and reported itself as passed, failed, or
skipped. This release closes the four remaining gaps where that report could be quieter than
reality: a check that could stay silent when its tool phrased a finding in words instead of numbers,
four copies of one guard that could drift apart unnoticed, a project-wide lint exception that could
hide new problems, and a skip that never showed up in the tally.

Running the checks on your own machine is also no longer a ten-minute gamble that ends in an error
you cannot distinguish from a real security failure. If a tool cannot answer, it now says so
quickly and plainly, and the build still tells you which guarantees genuinely held.

The point is unchanged: a check that cannot run must say so, and must never be mistaken for a check
that ran and passed.

## Screens

No UI.
