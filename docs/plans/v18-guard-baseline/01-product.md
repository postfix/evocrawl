# Product: v18 guard baseline

## Problem

The project has a guard whose stated job is to prove that six of its most sensitive source files
were not altered while a past milestone was built. It is the kind of check you want: those files
decide what the shipped binary contains, and silently changing one is exactly the mistake nobody
would notice.

It stopped doing that job the moment that milestone was committed.

The guard compares each file against the last commit. While the work was uncommitted, that was a
real comparison — it held the files against a known-good earlier state. Once the work landed, "the
last commit" became the work itself, so the guard now holds those six files against themselves. It
passes every time, and it cannot fail. The check that exists to prove nothing changed is the one
check that can no longer detect a change.

The cost is not merely a check that does nothing. It is worse in both directions at once:

- **It proves nothing where it claims to.** Anyone reading a green run reasonably concludes those six
  files are verified. They are not. That is a false assurance sitting on top of the files that most
  warrant a real one.
- **It still blocks real work.** Because it compares against the last commit, it rejects any edit to
  those files while you are working on them — even one that only adds a note to silence a warning.
  Two concrete pieces of work are stuck behind it today: a one-line quality fix that cannot be made,
  and a repository-wide formatting cleanup that cannot be run. Both were attempted and both were
  reverted.

So the project is paying the full price of a strict guard while receiving none of the protection.
The guard is not wrong to exist — it is aimed at the right files. Its reference point expired.

## Success metric

**The number of the six protected files for which the guard can actually detect a change.**

- Today: **0 of 6.** Deliberately altering any of them and committing passes the guard.
- Target: **6 of 6**, demonstrated by altering a file in a way that should be caught and watching the
  guard fail, then reverting and watching it pass.

Two supporting counts, both of which must move for the metric to mean anything: the number of pieces
of work blocked by the guard must go from **2 to 0**, and the number of the guard's *other*
assertions that break must stay at **0** — this is a repair, not a rewrite.

## Non-goals

- **Not reformatting the repository.** That is the work waiting behind this, not part of it. Doing
  both together would make it impossible to tell which change broke what.
- **Not weakening the guard.** The fix must make it stricter in practice, never looser. If the
  choice is between a guard that blocks work and a guard that proves nothing, neither is acceptable.
- **Not changing what the past milestone asserted.** The claim being protected stays exactly as it
  was; only the reference point it is measured against changes.
- **Not touching the guard's other checks.** The same file carries assertions that still work
  correctly, and they must keep working untouched.
- **Not fixing the warning or running the format in this feature.** Those become possible afterwards;
  they are separate work with their own evidence.

## Announcement — the blog post before the feature

The guard protecting EvoCrawl's most sensitive source files can detect a change again. It compares
them against a fixed point in the project's history rather than against whatever was committed last,
so it no longer quietly compares those files with themselves and reports success.

A green result from it now means what a reader would assume it means. And because it is anchored to
a fixed point instead of a moving one, it no longer refuses edits to those files while you are
working on them — which unblocks two pieces of maintenance that had been stuck behind it.

Nothing about what the guard protects has changed. It protects the same files, asserting the same
thing. It has simply been given back the ability to say no.

## Screens

No UI.
