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
# The blanket allow hides new instances of that same lint elsewhere. That exposure is now BOUNDED by
# check_manual_contains_inventory below, which holds the exception to its one pinned location and
# FAILs on any other. The allow is still repository-wide; what changed is that a second instance can
# no longer arrive unnoticed.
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

# The blanket allow above is repository-wide, so a SECOND instance of the lint could arrive anywhere
# and never be seen. This guarantee bounds that exposure: the exception must stay exactly the one
# pinned location, and any other instance FAILs the group naming its file and line.
#
# Two measured details drive the implementation, both found before writing it:
#
#   1. `--all-targets` compiles the lib for BOTH the lib and test targets, so one source line is
#      reported TWICE. Counting raw diagnostics and asserting "== 1" fails on a clean tree. The
#      inventory therefore deduplicates by file:line and compares the resulting SET.
#   2. clippy replays cached diagnostics — a warm re-run with no source change still reported both.
#      It does not silently report zero, which is the opposite of the trap recorded in the register.
#
# What actually makes this check trustworthy is NOT the `touch` below. Code review removed the touch
# and a planted instance was still caught, because clippy recompiles when source CONTENT changes —
# which is exactly when a new instance appears — and because the empty-result branch FAILs rather
# than passing, so a vacuous run cannot go green. The touch is kept as cheap belt-and-braces for a
# host whose cargo decides freshness on mtime; it measured as inert here (a clean run is ~3 s, so
# nothing rebuilt). `touch` changes mtime, not content, so it cannot trip the v18 source-diff guard.
#
# Run WITHOUT the exception flag: the point is to see the lint, not to suppress it.
MANUAL_CONTAINS_PINNED="src/detect/sarif.rs:171"

# The inventory must cover EVERY feature set the exception covers. Adversarial testing of the first
# implementation planted a second instance behind `#[cfg(feature = "perf-alloc")]`: the inventory ran
# only default features, did not compile that code, and PASSED — while the group's featured clippy
# run saw it at src/report.rs:1031 and the blanket allow silenced it. An inventory narrower than the
# exception it bounds is not an inventory. Both feature sets are scanned and their results unioned.
mc_locations_for() {
  # shellcheck disable=SC2086  # $1 is an intentional word-split feature list, empty for defaults
  cargo clippy --all-targets $1 --message-format=json 2>/dev/null \
    | jq -r 'select(.reason=="compiler-message")
             | select(.message.code.code=="clippy::manual_contains")
             | "\(.message.spans[0].file_name):\(.message.spans[0].line_start)"'
}

check_manual_contains_inventory() {
  find src -name '*.rs' -exec touch {} + 2>/dev/null || true

  mc_found=$(
    {
      mc_locations_for ""
      mc_locations_for "--features jstier4_qjs,jstier2_ts,perf-alloc"
    } | sort -u || true
  )

  if [ -z "$mc_found" ]; then
    ci_fail "clippy::manual_contains inventory" \
      "expected the pinned instance at $MANUAL_CONTAINS_PINNED but the linter reported none — the inventory is not looking at anything and would pass a new instance"
    return 1
  fi

  mc_unexpected=$(printf '%s\n' "$mc_found" | grep -vFx "$MANUAL_CONTAINS_PINNED" || true)
  if [ -n "$mc_unexpected" ]; then
    ci_fail "clippy::manual_contains inventory" \
      "the blanket allow is hiding instances outside the pinned location: $(printf '%s' "$mc_unexpected" | tr '\n' ' ')"
    return 1
  fi

  ci_pass "clippy::manual_contains inventory"
}

printf '\n--- clippy::manual_contains inventory ---\n'
check_manual_contains_inventory || true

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
