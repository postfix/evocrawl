# Product: v18 guard baseline

> **ERRATUM — recorded 2026-08-30, after slice 1's demonstration.** This document originally claimed
> that pinning the anchor would stop the guard refusing working-tree edits, and counted "blocked work
> 2 → 0" as a supporting success measure. **That was wrong.** Measured during slice 2: with the anchor
> pinned, an ordinary edit to a protected file still fails the guard — correctly, because that is the
> guard doing its job. The rejection was never the defect; the defect was vacuity for *committed*
> code. Neither the lint fix nor the repository-wide format is unblocked by this feature; each needs
> the anchor explicitly re-pinned after its change is committed. The sections below are corrected;
> the primary metric (0 of 6 → 6 of 6 files detectable) was unaffected and is now proven.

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
- **Its refusals carry no information.** The guard rejects working-tree edits to those files, which
  is correct behaviour and stays correct after this repair. But while it compares each file to
  itself, a rejection and an acceptance mean the same thing — nothing. Two pieces of work sit behind
  it today (a one-line quality fix and a repository-wide formatting cleanup), and after this feature
  they still will; the difference is that afterwards, letting them through requires an explicit,
  visible re-pin of the anchor rather than happening automatically the moment they are committed.

So the project is paying the full price of a strict guard while receiving none of the protection.
The guard is not wrong to exist — it is aimed at the right files. Its reference point expired.

## Success metric

**The number of the six protected files for which the guard can actually detect a change.**

- Today: **0 of 6.** Deliberately altering any of them and committing passes the guard.
- Target: **6 of 6**, demonstrated by altering a file in a way that should be caught and watching the
  guard fail, then reverting and watching it pass.

One supporting count, which must hold for the metric to mean anything: the number of the guard's
*other* assertions that break must stay at **0** — this is a repair, not a rewrite.

**Explicitly not a measure:** the amount of work "unblocked". This feature unblocks nothing, and an
earlier draft was wrong to say otherwise. The guard should refuse an un-gated change to these files;
that is the point of it.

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

A green result from it now means what a reader would assume it means. It still refuses an un-gated
change to those files — that is what it is for. What changes is that a refusal now carries
information, and that letting a legitimate change through becomes a deliberate, visible act of
re-anchoring rather than something that happens silently the moment the change is committed.

Nothing about what the guard protects has changed. It protects the same files, asserting the same
thing. It has simply been given back the ability to say no.

## Screens

No UI.
