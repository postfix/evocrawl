# Architecture: v18 guard baseline

## Fit

One file: `tests/v18_cfg_coverage.rs`. Specifically `git_show_head()` (`:310-321`) and its single
call site inside `no_always_compiled_source_diff_under_v18_cfg` (`:350-357`). Nothing under `src/`
changes, so the default dependency graph and shipped binary are untouched.

The guard has two assertions and only one is broken:

- **Check (1), marker containment** — after stripping `#[cfg(feature="proto-*")]` regions, no v18
  marker survives in an always-compiled file. This works, is independent of any baseline, and must
  be left exactly as it is.
- **Check (2), the source diff** — compares each file against `git show HEAD:<path>`. This is the
  broken half. Its own comment states the expired assumption: *"This phase is UNCOMMITTED, so HEAD
  is the pre-P101 baseline."*

**The baseline is identified and verified.** P101 is commit `3f99649 feat(101): v18 foundation &
honesty spine`; its parent — the pre-P101 state the check was written against — is
`b74a11a docs: define milestone v18.0`.

**The pin is proven viable, not assumed.** Replicating the test's own `normalize()` (strip
`NON_DEFAULT_CFGS` regions, drop blanks, trim) and comparing `b74a11a` against `HEAD` for all six
protected files yields **MATCH on all six**. The guard's original claim is therefore still true
today: every addition v18, v19 and v20 made to those files is properly cfg-gated. Pinning the
baseline restores a check that passes immediately *and* regains the ability to fail.

That last point matters for sequencing: the fix is safe to land now, and it is only safe to land
*before* the repository-wide format, which would rewrite three of the six files and destroy the
match.

**Correction (2026-08-30, after slice 1).** An earlier draft of this document and of Gate 1 claimed
the repair would stop the guard refusing working-tree edits and so unblock two pieces of maintenance.
Measured during slice 2: it does not, and should not. An ordinary edit to a protected file still
fails the guard, which is the guard working. This feature restores meaning to the verdict for
*committed* code; it unblocks nothing. Both the lint fix and the repository-wide format still require
the anchor to be explicitly re-pinned after their change is committed — the obligation already
recorded in the constant's doc comment. The design below is unchanged by this correction.

## Endpoints

None. No route, service, or network surface.

## Data

No tables or persisted records. The comparison reads two versions of six files from Git at test time.

## Flow

```
no_always_compiled_source_diff_under_v18_cfg
  for each of the six always-compiled files:
    (1) strip v18 cfg regions from the current file  -> assert no v18 marker survives   [UNCHANGED]
    (2) read the BASELINE version of the file from Git
        current:  git show HEAD:<path>          <- moves with every commit; compares a file to itself
        proposed: git show <pinned-commit>:<path>  <- fixed point, cannot drift
        normalize(current) == normalize(baseline)
```

The only behavioural change is which ref supplies the baseline. Everything downstream — the
stripping, the normalisation, the assertion, the failure message — stays as written.

## Constraints

- **The baseline commit must be reachable in the checkout.** This is the sharpest constraint and it
  interacts with the CI that just shipped: `actions/checkout` fetches with depth 1 by default, so a
  runner's clone contains HEAD and nothing else. `git show b74a11a:<path>` would fail there.
  Two things must therefore change together: the workflow must fetch enough history, and the test's
  behaviour when the baseline is unreachable must be decided deliberately (below).
- **An unreachable baseline must never be silent.** Today `git_show_head()` returns `None` on
  failure and the call site skips the comparison entirely (`if let Some(head) = …`). That is the
  same silent-vacuum failure this feature exists to remove: on a shallow clone the guard would
  report success having compared nothing. Whatever the fix does, "I could not read the baseline"
  must be loud — and the natural choice, consistent with the CI feature's own vocabulary, is to
  fail rather than skip, because unlike a missing external tool this is a repository condition the
  project controls.
- **Check (1) must keep working untouched**, and its existing negative controls must keep passing.
- **The fix must not be able to pass vacuously.** The success metric is that deliberately altering a
  protected file makes the guard fail; a fix that cannot be demonstrated failing has not fixed
  anything.
- **No product source may change**, so the default dependency-graph hash stays untouched.
- **Ordering:** this lands before the repository-wide format. Formatting first would rewrite three
  of the six files and overwrite the baseline match this fix depends on.

## External

- **Git** must be available at test time and the repository must be a real clone with history — it
  already is, for both the current and proposed forms.
- **GitHub Actions checkout depth** is the one external knob that must change, in
  `.github/workflows/ci.yml`. No secrets, no new action, no new dependency.
- No new crate, no `Cargo.toml` change, no feature flag.

---

**Red team: not triggered.** The one consequential assumption — that a fixed pre-P101 baseline still
matches today — was not argued but measured, and returned MATCH on all six files. The remaining risk
(an unreachable baseline on a shallow clone) was found during this gate and is written into the
constraints with its resolution, rather than left for implementation to discover.
