# Program Design: v18 guard baseline

## Files

| File | New/edit | Why it lives there |
|---|---|---|
| `tests/v18_cfg_coverage.rs` | edit | The guard itself. Only `git_show_head` and its call site change, plus one new fireable control. Check (1) and the nm symbol assertions are untouched. |
| `.github/workflows/ci.yml` | edit | The `correctness` and `invariants` jobs need full history so the pinned baseline is readable. `release-shape` runs no tests and is left alone. |

Nothing under `src/` changes, so the default dependency graph, the `a7753795…` hash and the shipped
binary are untouched.

**Both jobs need the history, not just one.** `scripts/ci-invariants.sh` runs
`cargo test --test v18_cfg_coverage` explicitly, and `scripts/ci-correctness.sh` runs
`cargo test -p evocrawl --no-fail-fast`, which includes that same binary. A fetch-depth change on
only one job would leave the other failing.

## Types & signatures

```rust
/// The pre-P101 baseline: the commit immediately BEFORE `3f99649 feat(101): v18 foundation &
/// honesty spine`, i.e. the last state of the tree with no v18 lines in it.
///
/// This is pinned deliberately. It used to be `HEAD`, which was correct only while v18 was
/// uncommitted; once v18 landed, `HEAD` became the work itself and the comparison degraded into
/// comparing each file with itself — a check that could not fail. A fixed anchor cannot drift.
const PRE_V18_BASELINE: &str = "b74a11aed08226f7036cb728430de70a3cb3329e";

/// `git show <PRE_V18_BASELINE>:<rel>` — the file content at the pinned baseline.
///
/// PANICS if the baseline cannot be read. This is deliberate and is a behaviour change: the previous
/// version returned `Option` and the call site silently skipped the comparison, so an unreadable
/// baseline produced a green result having compared nothing. On a shallow clone (the CI default)
/// that would have been every run.
fn git_show_baseline(rel: &str) -> String;
```

The call site changes from `if let Some(head) = git_show_head(rel) { assert_eq!(…) }` to an
unconditional `assert_eq!(normalize(&current), normalize(&git_show_baseline(rel)), …)`. The failure
message keeps naming the file and explaining what a mismatch means; only the words "vs HEAD" become
"vs the pinned pre-v18 baseline".

## Call stack

```
no_always_compiled_source_diff_under_v18_cfg
  for rel in ALWAYS_COMPILED_EDITED (six files):
    read current file
    (1) strip_v18_cfg(current) -> assert no v18 marker survives          [UNCHANGED]
        assert stripped.len() > 100                                      [UNCHANGED]
    (2) git_show_baseline(rel)          <- git show b74a11ae…:<rel>, panics if unreadable
        assert_eq!(normalize(current), normalize(baseline))              [now unconditional]

guard_fires_on_a_non_cfg_change                                          [NEW fireable control]
  take the baseline text of one protected file
  splice in a plain, non-cfg-gated line
  assert normalize(spliced) != normalize(baseline)

.github/workflows/ci.yml
  correctness  : checkout with fetch-depth 0 -> scripts/ci-correctness.sh (runs the whole suite)
  invariants   : checkout with fetch-depth 0 -> scripts/ci-invariants.sh  (runs this binary directly)
  release-shape: unchanged (runs no tests)
```

## Test plan

- `guard_fires_on_a_non_cfg_change` — **the fireable control, and the whole point of the feature.**
  Takes the baseline text of a protected file, splices in an ordinary non-cfg line, and asserts the
  normalised forms now differ. Follows the repository's existing convention
  (`docs_guard_fires_on_a_banned_number`, `build07_negative_control_gate_fires_on_redb_via_persist`).
  It must fail against today's code path in the sense that today's comparison is incapable of
  distinguishing anything — this test is what turns "0 of 6 protected" into a checkable claim.
- `guard_baseline_is_readable` — asserts `git_show_baseline` returns non-empty content for every one
  of the six files, so a shallow clone fails here with a clear message rather than deep inside an
  assertion.
- Existing `no_always_compiled_source_diff_under_v18_cfg` must still **pass** unchanged in outcome —
  proven viable at Gate 2, where all six files matched the pinned baseline after normalisation.
- The file's other tests (`cargo_tree_default_graph_byte_unchanged`,
  `default_rlib_has_no_v18_only_symbols`, and the three negative controls) must pass untouched.
- Manual, out of band: alter a protected file, run the guard, see it fail naming that file; revert,
  see it pass. This is the Gate 1 success metric demonstrated end to end.

## Least confident decisions

1. **Panicking on an unreadable baseline.** It is the honest choice — a silent skip is the defect
   being fixed — but it means anyone running the suite in a shallow clone now gets a hard failure
   where they previously got green. The message must say exactly what to do (`git fetch --unshallow`).
2. **`fetch-depth: 0` fetches the entire history on every run.** This repository has 300+ commits, so
   the cost is small, but it is a real addition to a job whose runtime budget is already the
   feature's weakest claim. A shallow fetch deep enough to include the anchor would be faster but
   brittle, since the required depth grows with every commit.
3. **Pinning a bare SHA rather than a tag.** A tag would be readable, but the project has no tag at
   that point and creating one is outward-facing. The SHA is exact and unambiguous; the constant
   carries a comment naming the commit it precedes.
4. **The control splices a synthetic line rather than editing a real file.** That keeps the test
   hermetic and avoids touching a protected file to prove a point — but it exercises `normalize`
   rather than the full read-compare path, so it is slightly weaker than the manual demonstration.
5. **Whether the anchor should move forward later.** After the repository-wide format lands, three of
   the six files will no longer match `b74a11ae…` and the anchor must be re-pinned. That is expected
   and correct, but it means this constant has a maintenance obligation attached.

## Security model

Trigger: this changes the behaviour of a security-adjacent guard whose purpose is detecting
unauthorised change to files that determine what the shipped binary contains.

- **Entry points.** The test harness; `git show` output for six paths at a pinned revision.
- **Boundaries.** None crossed. No network, no credentials, no untrusted input — the pinned revision
  is repository content the project already controls.
- **Assets.** The integrity of the guard's verdict, and by extension the claim that the six
  always-compiled files carry no un-gated change since v18.
- **Threat mechanisms.** (a) *Weakened control* — a wrong or moved anchor could make the comparison
  pass against content that should fail. (b) *Silent vacuum* — an unreadable baseline reported as
  success, which is the defect being fixed and which the naive fix would reintroduce on CI.
- **Mitigations.** (a) The anchor is a full 40-character SHA identified from history, not a
  symbolic ref that can move; the fireable control proves the comparison can still distinguish a
  change. (b) An unreadable baseline panics rather than skipping, and `guard_baseline_is_readable`
  turns that into a named test failure instead of a surprise mid-assertion.
- **Audit checks.** `guard_fires_on_a_non_cfg_change` must fail if the comparison is ever weakened;
  `guard_baseline_is_readable` must fail on a shallow clone. Both run in the default suite.

No `UNKNOWN` remains.
