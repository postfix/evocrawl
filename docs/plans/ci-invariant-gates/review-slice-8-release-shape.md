# Code review — slice 8, re-run against current bytes (2026-08-31)

**Verdict: SHIP.**

- **Question.** Does moving the toolchain acquisition into the group silently drop a guarantee, or
  produce a false PASS?
- **Subject.** `scripts/ci-release-shape.sh` = `09781b1e6d432735360a7f9a439fc4b78720d015b6eb891f5c60c30e9583eee4`,
  `.github/workflows/ci.yml` = `484cd1a2f6a5ba770f1bde75b1594dc38b3dbe91f5c935b5f17e129435c5850a`.
  Verified before and after review.
- **Why re-run rather than restored.** The earlier review of this pair returned FIX FIRST and the
  script was then corrected, so the obligation's recorded subject no longer matched disk. A
  stale-subject obligation cannot honestly be re-satisfied, so it was retired and reopened against
  these bytes.

## Nothing is dropped

Guarantee count went 3 → 4, and the added one is the toolchain itself:

| Guarantee | Before slice 8 | Now |
|---|---|---|
| musl toolchain | bare `run:` steps, outside the vocabulary | named `ci_pass` / `ci_skip` |
| musl release build | `ci_run` | `ci_run`, or `ci_skip` with the toolchain's reason |
| static linkage | `ci_run` | `ci_run`, or `ci_skip` with the toolchain's reason |
| sidecar builds separately | `ci_run` | `ci_run`, unchanged and unconditional |

- `rustup target add` is still attempted (it runs whenever the target is not already installed).
- A pre-existing `musl-gcc` or `x86_64-linux-musl-gcc` short-circuits to `ci_pass` **before** any
  `apt-get`, so a developer machine with a toolchain is never forced through a package install.
- The workflow keeps exactly one `run:` step per job — three `run:` lines across three jobs.

## Can it return 0 without a usable toolchain?

Only if `musl-gcc` (or the cross-prefixed name) is on `PATH` but is itself broken. That case does
not produce a false green: the subsequent `cargo build --target x86_64-unknown-linux-musl` fails,
and `ci_run` reports it as a FAILED guarantee. Attributing a broken linker to release shape rather
than to the toolchain is a slightly coarse label, but it fails loudly and in the right direction,
which is what this group exists to guarantee.

`cargo-zigbuild` is deliberately not accepted, and the script says why: the build below is plain
`cargo build`, so accepting zigbuild previously produced a PASS followed by a link failure reported
as a release-shape violation — the exact conflation this feature removes.

## Can a real linkage regression hide behind a SKIPPED?

Yes, but only on a host with no musl toolchain and no working `apt-get`. On the hosted runner the
toolchain installs and the PASS path is taken — CI run `33380983533` reported `release shape` as
`success` with the acquisition inside the script. So the skip path is a developer-machine
convenience, not the CI path. This is a real limitation and is stated in the script's own header.

## Findings

None at BLOCKER or MAJOR.

- **MINOR — coarse attribution.** A present-but-broken musl C compiler surfaces as a failed release
  build rather than a failed toolchain. Not worth a fix: both are failures, and both stop the
  release.

## Limitations

- Structural analysis was unavailable (the SMTC daemon self-limits at its 100 000 ms deadline
  throughout this session), so evidence here is Manual by direct read plus Decision-tier from the
  observed CI run, not structural.
- The skip path was exercised in slice 8 with a temporary probe that has since been reverted; it was
  not re-exercised for this review.
