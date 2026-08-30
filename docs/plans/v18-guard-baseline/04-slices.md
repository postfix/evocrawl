# Vertical slices: v18 guard baseline

Three slices. The repair itself is small, so the split is chosen so that the mechanism lands and is
witnessed before the claim that depends on it — the guard can only be *proven* able to fail once it
is actually reading a fixed reference.

Every slice has an executable local witness. Unlike the previous feature, nothing here is deferred:
the CI-facing slice is witnessed by parsing the workflow, and the run itself will confirm it on the
next push.

| Slice | Outcome | Dependencies | Exact files | Direct witness | Test prerequisites | Temporary artifacts | Visible review triggers |
|---|---|---|---|---|---|---|---|
| 1 | Tracer bullet: the guard reads its reference from a fixed commit and refuses to continue when it cannot | none | tests/v18_cfg_coverage.rs | Run: cargo test -p evocrawl --test v18_cfg_coverage — expect all existing tests to pass plus a new guard_baseline_is_readable, with the source-diff comparison now unconditional. Falsification: temporarily point the pinned constant at a non-existent revision and re-run — expect guard_baseline_is_readable to FAIL by name with an actionable message, not a silent skip; then restore the real constant and re-run green | Rust toolchain 1.96.0; a full (non-shallow) clone | The bogus-revision edit used for the falsification is reverted within the slice | none |
| 2 | The guard is proven able to detect an ordinary change again — the claim the whole feature exists to restore | 1 | tests/v18_cfg_coverage.rs | Run: cargo test -p evocrawl --test v18_cfg_coverage — expect guard_fires_on_a_non_cfg_change to pass alongside the rest. Manual demonstration of the Gate 1 metric: append a plain non-cfg line to one of the six protected files, run the guard, expect it to FAIL naming that file; revert and expect green. Both halves required | Slice 1 merged | The protected-file edit used for the manual demonstration is reverted immediately | Security — this establishes whether a security-adjacent guard can detect an unauthorised change, which is the load-bearing claim of the repair, and it covers slice 1's failure-behaviour change as well |
| 3 | The build machine fetches enough history for the guard to read its reference | 1 | .github/workflows/ci.yml | Run: uv run --with pyyaml python -c to parse .github/workflows/ci.yml and assert the correctness and invariants jobs both set fetch-depth 0 on checkout, that release-shape is unchanged, that there are still exactly three jobs, and that every action stays pinned to a 40-character commit SHA. Deferred to the next push: that the guard actually reads its reference on a runner | Slices 1 and 2 merged so the guard needs the history | none | none |

**Status after the replan (2026-08-30).** Slice 1 is already complete and stays complete: it was
built and witnessed before the replan, and the replan corrected an overstated benefit claim in Gates
1 and 2 without touching the design or this build order. Slice 2 returned to pending. The table rows
below are unchanged — deliberately, so the approved row identities that slice 1's completion was
recorded against still hold.

Slice 2's manual demonstration has in fact already been performed once, during the replan
investigation: altering `src/detect/sarif.rs` made the guard fail naming that file, and reverting
made it pass. That is what disproved the benefit claim. Slice 2's remaining job is to turn that
one-off into a permanent control that runs on every build.

**Red team: not triggered.** The one consequential assumption — that the fixed anchor still matches
today — was measured at Gate 2 and returned MATCH on all six files, and the failure mode that would
have made this repair cosmetic (a silent skip on a shallow clone) was found during Gate 2 and is
built into slices 1 and 3. Every slice carries an executable witness, and two of the three carry an
explicit falsification.

**Note on ordering.** Slice 3 could technically precede slice 2, but the guard does not yet need the
extra history until it is actually anchored and proven, so wiring the build first would add a change
whose effect could not be observed. Slice 2 before 3 keeps every step observable.

**Known follow-up, deliberately out of scope.** After the repository-wide format lands, three of the
six protected files will legitimately stop matching the pinned anchor and it must be re-pinned. That
obligation is created by this feature and is recorded here rather than discovered later.

**Unrelated finding, not addressed here.** The first CI run surfaced F-4: four cfg-coverage guards
(`v18`, `grpcweb_reflect`, `h2probe`, `race`) hash the *rendered text* of `cargo tree` and therefore
fail on a clean machine while passing locally. `v18_cfg_coverage.rs` is one of those four, but the
failing assertion is `cargo_tree_default_graph_byte_unchanged` — a different test from the one this
feature repairs. It is left untouched; fixing it means changing what four guards hash, which is its
own feature.
