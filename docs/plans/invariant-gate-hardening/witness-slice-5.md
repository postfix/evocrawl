# Slice 5 direct witness (2026-09-01)

## The three approved tests

`cargo test -p evocrawl --test idor_integration` — 19 passed, 0 failed:

```
test common::spec_outcome_tests::spec_timeout_is_bounded_by_default    ... ok
test common::spec_outcome_tests::spec_timeout_env_override_is_honoured ... ok
test common::spec_outcome_tests::spec_expiry_is_unavailable_not_clean  ... ok
```

## The measurement

| Configuration | Elapsed | Meaning |
|---|---|---|
| Bounded (new 20 s default) | **20.69 s** | an unanswerable analyser now costs 20 s per call |
| `SMTC_CLIENT_TIMEOUT_MS=0` | **100.01 s** | the override still wins; falls back to the daemon's own limit |

Both runs pass. The approved target was "well under 60 s where it previously took ~100 s": met, and
the same run demonstrates the operator override is intact.

## Falsification

An expired call must classify `Unavailable`, never `Clean` — pinned by
`spec_expiry_is_unavailable_not_clean`, which also asserts that a rendered `3 finding(s)` still
outranks accompanying timeout text. Speed does not buy silence.

## Duplication removed

Both integration files built their own `Command` with no bound. They now call
`common::run_send_monopoly_spec()`. The bound could previously have been applied in one and
forgotten in the other; that is why Gate 3 and the slice row were corrected before this slice began.

## Scope

`tests/common/mod.rs`, `tests/idor_integration.rs`, `tests/xss_integration.rs`. Nothing under `src/`.
`cargo clippy --all-targets -D warnings` clean, per the commitment made in slice 3 after slice 1
shipped a lint error its own witness could not see.

## Limitations

- The 20 s bound is a guess: the index has never been warm in this work, so no warm answer time
  exists to compare against. If a legitimate analysis exceeds 20 s this now reports "cannot answer"
  where it once produced a verdict — accepted risk, owner and settle-by recorded in
  `security-slice-5.md`.
- Bounding the wait does not make the analyser answer; the cold-start cost is untouched.
- Nothing in this feature has run in CI yet.
