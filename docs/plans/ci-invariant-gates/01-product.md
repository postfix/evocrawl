# Product: CI invariant gates

## Problem

EvoCrawl makes three promises that matter more than any feature it has: it ships as one
self-contained binary you can drop on a box, it never sends a request except through its single
gated chokepoint, and it never lets a credential escape. Those promises are not aspirations — each
one has a check that proves it.

Nobody runs them.

There is no automation of any kind in this project. Every one of those checks runs only when a
person remembers to run it, in the right order, on a machine set up the right way. In practice that
means a maintainer about to ship cannot answer "is this still safe?" without a twenty-minute manual
ritual, performed from memory, that nobody has evidence was performed at all. The last two
milestones were declared shipped and closed while their work sat unversioned on one person's disk.

It is worse than merely absent. One of the checks currently cries wolf: on a machine that has not
warmed a background tool, it grinds for ten minutes and then reports failure with a message that
looks exactly like a genuine safety violation. A maintainer who saw that would either waste an hour
chasing a breach that never happened, or — far worse, and far more likely the second time — learn to
shrug it off. A check that fails for the wrong reason is training people to ignore the check.

So the real problem is not "we lack a build server." It is that **the guarantees EvoCrawl sells are
currently unverified on every change, and the one signal a maintainer does see is untrustworthy.**

## Success metric

**The share of changes that carry a complete, automatic pass/fail verdict on every release
guarantee.**

- Today: **0%**. No change has ever been verified automatically; there is no record for any commit.
- Target: **100% of changes on the main line, with the verdict available in under 15 minutes.**

Measured by: for a given commit, does a recorded run exist that covers every guarantee and ends in
an unambiguous pass or fail. Two supporting counts, both of which must hold for the metric to mean
anything: **zero** verdicts that fail for an infrastructure reason rather than a real violation, and
**zero** guarantees silently skipped.

The 15-minute number is chosen against observed behaviour, not preference: the full check set has
been measured at roughly ten minutes of real work when the environment is warm, and a maintainer who
waits longer than a coffee break starts merging without waiting.

## Non-goals

- **Not changing what any guarantee asserts.** Every check keeps exactly its current meaning. This
  feature makes them run; it does not make them stricter, looser, or different.
- **Not adding new guarantees.** No new safety property is invented here.
- **Not repairing the expired-baseline guard.** That is a separate, already-identified piece of work
  and this feature depends on none of it.
- **Not repository-wide reformatting.** Also separate, and blocked behind that same repair.
- **Not running the checks that need a real browser or a real network target.** Those stay manual
  and out-of-band by design; pretending to automate them would produce exactly the untrustworthy
  signal this feature exists to eliminate.
- **Not publishing, releasing, or distributing anything.** No artifact leaves the project.
- **Not making EvoCrawl itself faster.**

## Announcement — the blog post before the feature

Every change to EvoCrawl now proves, by itself, that the project's core promises still hold. The
checks that guarantee EvoCrawl stays a single self-contained binary, that every request still leaves
through one audited chokepoint, and that no credential escapes are no longer a checklist someone
runs from memory before a release — they run on their own, on every change, and they say plainly
whether they passed.

You get an answer in under fifteen minutes, and that answer means something: a check that cannot run
properly now says so in its own words instead of impersonating a security failure. When something is
genuinely broken, the report names which promise broke.

Nothing about how EvoCrawl works has changed. The guarantees are the same guarantees; they are just
finally being watched.

## Screens

No UI.
