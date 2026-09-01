# Slice 2 direct witness (2026-09-01)

## Part 1 — the three copies run the control

`cargo test -p evocrawl --test grpcweb_reflect_cfg_coverage --test h2probe_cfg_coverage --test race_cfg_coverage`

```
test package_set_fires_on_a_real_added_dependency ... ok    (grpcweb_reflect: 8 passed, 0 failed)
test package_set_fires_on_a_real_added_dependency ... ok    (h2probe:         7 passed, 0 failed)
test package_set_fires_on_a_real_added_dependency ... ok    (race:            7 passed, 0 failed)
```

## Part 2 — the presence guarantee passes

`cargo test -p evocrawl --test cfg_coverage_drift` — **6 passed, 0 failed**, including
`every_copy_carries_the_vacuity_control` and the new regression
`a_commented_out_control_does_not_count_as_present`.

## Falsification — the guarantee fires and names the file

Control deleted from `tests/race_cfg_coverage.rs` only:

```
test every_copy_carries_the_vacuity_control ... FAILED
these copies pin a digest with no local proof it can ever change — they lack
`package_set_fires_on_a_real_added_dependency`: ["tests/race_cfg_coverage.rs"]
test result: FAILED. 5 passed; 1 failed
```

Restored from a byte-for-byte backup; re-run 6 passed / 0 failed; hash matches the reviewed subject.

## Correction inside this slice

The code review reproduced a MAJOR defect — the guarantee matched the control's bare NAME, so a
comment satisfied it. Corrected to match the declaration after stripping line comments, and the
original reproducer now fails correctly. Full detail in `review-slice-2.md`.

## Scope

Four test files. Nothing under `src/`; no `Cargo.toml` change; the default dependency graph and the
shipped binary are untouched.

## Limitations

- The three added controls each spawn `cargo tree --features persist`: 24.76 / 17.82 / 16.89 s cold,
  0.86 / 0.59 / 0.60 s warm.
- `without_line_comments` ignores block comments and `//` inside string literals; sufficient for
  locating a top-level `fn`, but not a lexer.
- Nothing in this feature has run in CI yet.
