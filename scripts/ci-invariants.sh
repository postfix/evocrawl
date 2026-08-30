#!/bin/sh
# CI guarantee group: SAFETY INVARIANTS.
#
# Slice 1 (tracer): the shared vocabulary plus one real safety check, wired end to end. The rest of
# the group lands in slice 2.
#
# Runs on a plain machine — no musl C toolchain needed. The gates it wraps resolve the dependency
# graph by naming a target triple (`cargo tree --target ...`), which selects a triple to resolve
# from Cargo.lock rather than building for it.
#
# Exit 0 = every guarantee passed or was explicitly skipped. Non-zero = at least one FAILED.
set -eu

cd "$(dirname "$0")/.."
. scripts/ci-lib.sh

CI_GROUP="safety invariants"

# TEMPORARY (slice 1 only, removed in slice 2): a probe hook so the direct witness can show that a
# failing guarantee turns the roll-up red and names itself. It injects a guaranteed-failing check;
# it never weakens or skips a real one.
if [ "${CI_FORCE_FAIL:-}" = "1" ]; then
  ci_run "probe: forced failure" false
fi

ci_run "binary isolation" scripts/isolation-gate.sh

ci_skip "banned dependency class" "lands in slice 2"
ci_skip "banned-dep negative control" "lands in slice 2"
ci_skip "send monopoly" "lands in slice 2"
ci_skip "banned-dep gate test" "lands in slice 2"
ci_skip "v18 cfg coverage" "lands in slice 2"

ci_summary
