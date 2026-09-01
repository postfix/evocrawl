# Code review — slice 2 (`slice-2-code-review-duplication`)

**Verdict as first returned: FIX FIRST. After correction and re-verification: SHIP.**

- **Question.** Three files gain near-identical code, which is the duplication the drift guarantee
  exists to police. Does adding the control to each copy defeat or weaken that guarantee, and is the
  added control correct in each host file?
- **Subject reviewed.** base `0a3f8a3`; `tests/cfg_coverage_drift.rs` =
  `54b6873597a9d1b067f233b20ca07b71363c8946bb4e564aebbb0213ce23c342` and the three cfg-coverage
  copies, hashes verified before and after.

## MAJOR — reproduced, then fixed

The presence guarantee matched the control's **bare name** anywhere in the file, so a comment
satisfied it. Reproduced by deleting the working control from `tests/race_cfg_coverage.rs` and
leaving `// TODO: restore package_set_fires_on_a_real_added_dependency one day`:

```
working control fns present: 0
test every_copy_carries_the_vacuity_control ... ok
test result: ok. 5 passed; 0 failed
```

A guard defeated by a comment is precisely the "guard that cannot fail" class this binary exists to
prevent — the defect reached the guard meant to stop it.

**Correction.** Match the declaration rather than the name, after stripping `//` line comments:

```rust
let needle = format!("fn {VACUITY_CONTROL}");
!without_line_comments(&read_copy(rel)).contains(&needle)
```

**Re-verified against corrected bytes** — the same reproducer now fails correctly:

```
test every_copy_carries_the_vacuity_control ... FAILED
these copies pin a digest with no local proof it can ever change — they lack
`package_set_fires_on_a_real_added_dependency`: ["tests/race_cfg_coverage.rs"]
```

Restored: 6 passed / 0 failed. A regression test, `a_commented_out_control_does_not_count_as_present`,
now pins both directions.

`without_line_comments` is deliberately not a lexer: it ignores block comments and `//` inside string
literals. Sufficient here because the target is a top-level `fn` declaration, and recorded so the
limit is visible rather than assumed.

## MINOR — accepted, not fixed

The three binaries now spawn `cargo tree -e no-dev --features persist` each: observed 24.76 s,
17.82 s and 16.89 s on first run (0.86 / 0.59 / 0.60 s warm). The control's value exceeds its cost
and it stays offline, so no change.

## Checked clean

- Appending 32 lines after `package_set` does not disturb the helper extraction — it stops at the
  first `}` line following the declaration, and the identity test stayed green.
- The control's assertions hold in all three hosts; each already declared `default_graph_package_set`
  and imported `std::process::Command`, so no new imports or dependencies.
- The falsification named only the mutated file, never its siblings.
- Restores were byte-exact, confirmed by hash.

## Process note

The finding was corrected **before** its failing observation was recorded, so the obligation's
subject bytes moved and could no longer accept a retroactive failure record. The stale obligation is
therefore retired and reopened against current bytes, with this document as the receipt. The correct
order is observe the failure, then correct, then recheck; that is not what happened here, and this
note exists so the record is not read as a review that found nothing.

## Limitations

SMTC returned `dirty_build: true` with no usable symbol result — the daemon has self-limited at its
100 000 ms deadline throughout this session — so this review is Decision-tier by execution and
Manual by direct read, not structural.
