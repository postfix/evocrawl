# Product: cargo tree graph guards

## Problem

EvoCrawl's central promise is that its optional features are genuinely optional: turning one on must
not change what the default binary contains. Four checks defend that promise. They are the reason a
maintainer can add a feature without wondering whether they just made the shipped artifact bigger.

All four are now failing, and they were failing before anyone noticed.

Each one asks the build tool to print the project's dependency list, takes a fingerprint of that
printout, and compares it to a fingerprint recorded earlier. On the machine where the fingerprint was
recorded, they pass. On a clean machine they do not — the printout comes back different, so the
fingerprint differs, so all four report that the dependency list changed. It has not. The underlying
dependency list is provably identical; it is the *printing* that differs.

This is the first defect the project's new automatic checking found, and it could not have been
found any other way. It was invisible from a developer's machine by construction: the fingerprint was
recorded there, so there it always matches.

The damage is in two directions, and the second is worse than the first:

- **Right now the checks are broken, loudly.** Two of the three groups of release checks fail on
  every change, for a reason that has nothing to do with the change. A build that is always red is a
  build people stop reading.
- **They were never trustworthy in the way they appeared to be.** A check that only passes on one
  machine was never testing the promise; it was testing whether you were on that machine. Anyone who
  saw green took it as evidence the dependency list was unchanged. It was evidence of something much
  weaker.

There is a strong hint about the shape of the fix already sitting in the project. Two *other* checks
read the same dependency list, but they look for specific forbidden names in it rather than
fingerprinting the whole printout — and both of those passed on the clean machine. The difference
between what passed and what failed is not what is being checked, but how tightly it is coupled to
the exact text a tool happens to print.

## Success metric

**The number of the four checks that give the same verdict on a clean machine as on a developer's
machine.**

- Today: **0 of 4.** All four disagree, deterministically.
- Target: **4 of 4**, demonstrated by the checks passing in the automatic build, not just locally.

One supporting count that must hold for the metric to mean anything: the number of these checks that
can still **detect a real change to the default dependency list** must stay at **4** — proven by
making such a change on purpose and watching each one fail. A check that agrees everywhere because it
stopped checking anything would satisfy the headline number and betray its purpose.

## Non-goals

- **Not weakening what is asserted.** The promise being defended — an off-by-default feature must not
  alter the default dependency list — stays exactly as strict.
- **Not removing any of the four checks.** Deleting a broken check would make the build green and the
  project less safe.
- **Not touching the two checks that already work.** The name-based ones passed on the clean machine
  and are out of scope.
- **Not changing any dependency, feature, or anything the product ships.**
- **Not diagnosing the build tool.** Understanding precisely why one machine prints differently is
  useful, but the fix must not depend on that answer — a check that survives only until the next tool
  update is not a fix.
- **Not addressing the repository-wide formatting work**, which is queued behind separate obligations.

## Announcement — the blog post before the feature

The checks that guarantee EvoCrawl's optional features stay optional now give the same answer
everywhere. Previously they compared a fingerprint of a tool's printed output against one recorded on
one particular machine, so they passed there and failed anywhere else — including on the build
machine, where it matters.

They now check the thing they were always meant to check: the set of packages the default build
depends on, rather than the exact characters a tool used to print it. That means a green result is
evidence about the project instead of evidence about whose laptop it ran on — and a real change to
the default dependency set still turns every one of them red.

Nothing about which dependencies are allowed has changed, and nothing the product ships is affected.

## Screens

No UI.
