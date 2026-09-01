# Adversarial testing — slice 3 (`slice-3-adversarial-cache-defeat`)

**Verdict: FIX (defect reproduced), then re-attacked and closed.**

- **Question.** Can the `manual_contains` inventory be made to PASS while a second instance of the
  lint is actually present anywhere the blanket allow covers?
- **Answer: yes, in the first implementation.** Reproduced, fixed, re-attacked.

## Reproduced defect — scope narrower than the exception

The blanket `-A clippy::manual_contains` is applied to **both** clippy invocations in this group:
default features, and `--features jstier4_qjs,jstier2_ts,perf-alloc`. The first inventory ran only
the default one.

Planted in `src/report.rs`:

```rust
#[cfg(feature = "perf-alloc")]
#[allow(dead_code)]
fn ci_probe_manual_contains_featured(v: &[u32], n: u32) -> bool {
    v.iter().any(|x| *x == n)
}
```

| Run | Result |
|---|---|
| Inventory (default features) | **PASS** — the code was never compiled, so the lint never fired |
| Group's featured clippy run | sees it: `src/report.rs:1031`, silenced by the blanket allow |

An inventory narrower than the exception it bounds is not an inventory: a second instance in
feature-gated code was both hidden by the allow and invisible to the check meant to bound it.

## Correction

Scan every feature set the exception covers and union the deduplicated locations, via
`mc_locations_for`.

## Re-attack against corrected bytes

| Case | Expected | Observed |
|---|---|---|
| Clean tree | PASS | `PASS` |
| Feature-gated instance (the original attack) | FAIL | `FAIL … src/report.rs:1031` |
| Default-features instance | FAIL | `FAIL … src/report.rs:1030` |
| Reverted | PASS | `PASS` |

## Two measured corrections to the approved design

1. **Gate 3 specified `assert count == 1`.** That fails on a clean tree: `--all-targets` compiles the
   lib for both the lib and test targets, so one source line is reported **twice**. The check
   deduplicates by `file:line` and compares sets.
2. **The recorded cache trap did not reproduce as described.** The register claimed a warm run
   reports zero. Observed: a warm run with no source change completed in 3.6 s and still replayed
   both diagnostics. Sources are touched anyway, so the lint is guaranteed to run against current
   bytes; and the empty-result branch **fails** rather than passing, so a genuinely vacuous run
   cannot go green.

## Invalid verification, disclosed

The first attempt to verify the fix used a probe harness whose `sed` range began after
`MANUAL_CONTAINS_PINNED` was defined, so the pinned value was absent and both attack cases reported
PASS. That was a broken harness, not a failed fix. It was caught because a case that had FAILED
before the fix also passed after — impossible if the check were working. The harness was corrected
and every case re-run; the table above is from the corrected harness.

## Limitations

- Attacks covered default and the group's one non-default feature set. A feature set used by neither
  clippy invocation is out of scope for both the exception and this inventory.
- `--all-targets` excludes benches under some configurations; not separately attacked.
- SMTC was unavailable all session, so this is Decision-tier by execution, not structural.
