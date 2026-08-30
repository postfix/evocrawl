#!/bin/sh
# CI guarantee group: CORRECTNESS.
#
# Lints and the deterministic, network-free test suite. Two guarantees in this group are SKIPPED
# rather than enforced, and both are printed on every run so an unchecked promise stays visible:
#
#   rustfmt                    — `cargo fmt --check` currently fails with ~1394 diffs across ~170
#                                files. Reformatting rewrites 3 of the 6 files the v18 source guard
#                                diffs against HEAD, so it is blocked behind F-1. See
#                                docs/plans/README.md.
#   clippy::manual_contains    — one known instance at src/detect/sarif.rs:171. That file is on the
#                                v18 guard's always-compiled list, so ANY edit to it fails the
#                                guard — including adding an #[allow]. Blanket-allowing the lint is
#                                the only option that keeps -D warnings usable, and it is stated
#                                here rather than buried in a flag.
#
# The blanket allow does hide new instances of that same lint elsewhere. That trade-off was taken
# knowingly at Gate 3; it is the least-confident decision in this feature and is revisited when F-1
# lands.
#
# Exit 0 = every guarantee passed or was explicitly skipped. Non-zero = at least one FAILED.
set -eu

cd "$(dirname "$0")/.."
. scripts/ci-lib.sh

CI_GROUP="correctness"

CLIPPY_EXCEPTION="-A clippy::manual_contains"

ci_run "clippy (default features)" \
  cargo clippy --all-targets -- -D warnings $CLIPPY_EXCEPTION

ci_run "clippy (jstier4_qjs,jstier2_ts,perf-alloc)" \
  cargo clippy --all-targets --features jstier4_qjs,jstier2_ts,perf-alloc -- -D warnings $CLIPPY_EXCEPTION

ci_skip "rustfmt" \
  "cargo fmt --check fails with ~1394 diffs; reformatting is blocked behind F-1 (docs/plans/README.md)"

ci_skip "clippy::manual_contains" \
  "1 known instance at src/detect/sarif.rs:171; unfixable while the v18 guard diffs that file against HEAD (F-1)"

# The deterministic suite. It is network-free, but NOT tool-free: two tests shell out to the SMTC
# analyzer spec. Where smtc is absent (a CI runner) they take a graceful skip; where smtc is present
# but its index is cold they currently fail on a client timeout after ~600s, which reads exactly
# like a send-monopoly violation. Slice 4 fixes that classification. Until then, a maintainer with a
# cold SMTC daemon runs this with SMTC_CLIENT_TIMEOUT_MS=0.
ci_run "deterministic suite" cargo test -p evocrawl --no-fail-fast

ci_summary
