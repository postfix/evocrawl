# Slice 1 direct witness (2026-09-01)

Approved row: run the drift check and expect every remaining test to pass, including
`extractor_fires_on_a_mutated_helper`. Falsification: change one character of `package_set` in
`tests/h2probe_cfg_coverage.rs`, expect a FAILING test naming that file, revert to green.

## Witness

`cargo test -p evocrawl --test cfg_coverage_drift` — **4 passed, 0 failed, 0 ignored**:

- `package_set_helper_is_identical_across_all_copies`
- `pinned_constant_is_identical_across_all_copies`
- `extractor_fires_on_a_mutated_helper`
- `extractor_reports_absence_rather_than_guessing`

## Falsification — the guarantee fires

Mutation applied to `tests/h2probe_cfg_coverage.rs` only, a single character:
`lines.sort();` → `lines.sort() ;`

```
test package_set_helper_is_identical_across_all_copies ... FAILED
the four copies of `package_set` have drifted apart; groups:
  [["tests/h2probe_cfg_coverage.rs"],
   ["tests/grpcweb_reflect_cfg_coverage.rs", "tests/race_cfg_coverage.rs", "tests/v18_cfg_coverage.rs"]]
test result: FAILED. 3 passed; 1 failed
```

The failure names the odd file out rather than merely reporting inequality. Reverted from a
byte-for-byte backup; `git diff --stat` reports no change, and the re-run is 4 passed / 0 failed.

## Design change made while building

`sha2` is an **optional** dependency in this workspace, so hashing the helper would have added a
crate to the very dependency graph these guards exist to keep minimal. The expected helper is pinned
as **text** instead. It also fails better: the assertion prints the actual difference rather than two
opaque digests.

## Scope

New: `tests/cfg_coverage_drift.rs`. Nothing under `src/` changed, so the default dependency graph and
the shipped binary are untouched. No `Cargo.toml` change.

## Limitations

- The presence guarantee (`every_copy_carries_the_vacuity_control`) is **not** in this slice; it is
  slice 2's, recorded in the file as a note. Three copies lack that control today.
- The pinned helper text must be re-pinned deliberately, in every copy at once, if the helper is
  ever legitimately edited.
- The extractor is line-based, so a reformat that changes the helper's line structure reads as drift.
  That is intended — a reformat of a duplicated guard should be deliberate — but it is friction.
