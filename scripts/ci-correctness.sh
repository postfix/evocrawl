#!/bin/sh
# CI guarantee group: CORRECTNESS.
#
# Lints and the deterministic, network-free test suite. One guarantee in this group is SKIPPED
# rather than enforced, and it is printed on every run so an unchecked promise stays visible:
#
#   rustfmt                    — `cargo fmt --check` currently fails with ~1394 diffs across ~170
#                                files. Reformatting rewrites 3 of the 6 files the v18 source guard
#                                diffs against HEAD, so it is blocked behind F-1. See
#                                docs/plans/README.md.
#
# Exit 0 = every guarantee passed or was explicitly skipped. Non-zero = at least one FAILED.
set -eu

cd "$(dirname "$0")/.."
. scripts/ci-lib.sh

CI_GROUP="correctness"

ci_run "clippy (default features)" \
  cargo clippy --all-targets -- -D warnings

ci_run "clippy (jstier4_qjs,jstier2_ts,perf-alloc)" \
  cargo clippy --all-targets --features jstier4_qjs,jstier2_ts,perf-alloc -- -D warnings

ci_skip "rustfmt" \
  "cargo fmt --check fails with ~1394 diffs; reformatting is blocked behind F-1 (docs/plans/README.md)"

# The deterministic suite. It is network-free, but NOT tool-free: two tests shell out to the SMTC
# analyzer spec through common::run_send_monopoly_spec.
#
# REWRITTEN 2026-09-01 — the previous comment here was not merely stale, it was BACKWARDS. It said a
# cold index "fails on a client timeout after ~600s, which reads exactly like a send-monopoly
# violation", and told maintainers to run with SMTC_CLIENT_TIMEOUT_MS=0. Both halves are now wrong:
#
#   * An unanswerable spec is classified Unavailable and reported as a named SKIPPED guarantee. It
#     does not fail, and it cannot be mistaken for a violation.
#   * SMTC_CLIENT_TIMEOUT_MS=0 means "no client bound", which is now the SLOW path. Measured
#     2026-09-01: default 20.69 s, with 0 it is 100.01 s. A maintainer following the old advice made
#     the gate five times slower.
#
# The default bound is 20 s and needs no action. Set SMTC_CLIENT_TIMEOUT_MS only to wait LONGER for a
# genuinely slow analysis; an explicit value always wins.
ci_run "deterministic suite" cargo test -p evocrawl --no-fail-fast

ci_summary
