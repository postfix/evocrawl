# Shared reporting vocabulary for the CI guarantee groups. Sourced, never executed directly.
#
# Every release guarantee reports exactly one of three outcomes, and all three are printed:
#
#   PASS     <guarantee>
#   FAIL     <guarantee>: <detail>
#   SKIPPED  <guarantee>: <reason>
#
# A guarantee is never silently absent. SKIPPED is not a failure, but it is always visible, so a
# promise that was not checked cannot be mistaken for one that was. `ci_summary` exits non-zero if
# and only if at least one guarantee FAILed.
#
# Usage:
#   . "$(dirname "$0")/ci-lib.sh"
#   ci_run  "binary isolation" scripts/isolation-gate.sh
#   ci_skip "rustfmt" "blocked on F-1"
#   ci_summary

CI_FAILED=0
CI_PASS_COUNT=0
CI_FAIL_COUNT=0
CI_SKIP_COUNT=0
CI_FAILED_NAMES=""

ci_pass() {
  printf 'PASS     %s\n' "$1"
  CI_PASS_COUNT=$((CI_PASS_COUNT + 1))
}

ci_fail() {
  printf 'FAIL     %s: %s\n' "$1" "$2"
  CI_FAIL_COUNT=$((CI_FAIL_COUNT + 1))
  CI_FAILED_NAMES="${CI_FAILED_NAMES}${CI_FAILED_NAMES:+, }$1"
  CI_FAILED=1
}

ci_skip() {
  printf 'SKIPPED  %s: %s\n' "$1" "$2"
  CI_SKIP_COUNT=$((CI_SKIP_COUNT + 1))
}

# ci_run <guarantee> <command> [args...]
# Runs the command with output streamed. Exit 0 => PASS, anything else => FAIL carrying the code.
# `set -e` must not abort the group on a failing guarantee: we want every guarantee reported, so the
# invocation is guarded and the exit status captured explicitly.
ci_run() {
  ci_run_name=$1
  shift
  printf '\n--- %s ---\n' "$ci_run_name"
  ci_run_status=0
  "$@" || ci_run_status=$?
  if [ "$ci_run_status" -eq 0 ]; then
    ci_pass "$ci_run_name"
  else
    ci_fail "$ci_run_name" "exit $ci_run_status"
  fi
}

ci_summary() {
  printf '\n== %s ==\n' "${CI_GROUP:-guarantees}"
  printf 'passed %s, failed %s, skipped %s\n' "$CI_PASS_COUNT" "$CI_FAIL_COUNT" "$CI_SKIP_COUNT"
  if [ "$CI_FAILED" -ne 0 ]; then
    printf 'FAILED: %s\n' "$CI_FAILED_NAMES"
    return 1
  fi
  printf 'OK\n'
  return 0
}
