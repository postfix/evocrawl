#!/usr/bin/env bash
# Run the real-Chrome sidecar acceptance tests (the #[ignore]d, non-deterministic partition that is
# deliberately kept OUT of the deterministic `cargo test` gate).
#
# These tests share one chromiumoxide runner profile, so running them back-to-back or in parallel
# collides on Chrome's SingletonLock and later launches are starved. This script removes that
# footgun: it builds the sidecar, runs one test binary at a time with --test-threads=1, and clears
# the shared profile between binaries.
#
#   scripts/real-chrome-tests.sh                  # every real-Chrome binary
#   scripts/real-chrome-tests.sh dom_xss_taint    # just the named one(s)
#
# Env:
#   EVOCRAWL_CHROME   path to the chrome/chromium binary (else google-chrome/chromium on PATH)
#   CHROME_PROFILE    shared runner profile to clear (default /tmp/chromiumoxide-runner)
set -euo pipefail

cd "$(dirname "$0")/.."

PROFILE="${CHROME_PROFILE:-/tmp/chromiumoxide-runner}"

# Every real-Chrome binary, with the features it needs. sidecar_exec_xss is the v3/v4 acceptance
# test (sidecar only); the dom_xss_* set is v20 and additionally needs dom-xss.
declare -A SUITES=(
  [sidecar_exec_xss]="sidecar"
  [dom_xss_taint]="sidecar,dom-xss"
  [dom_xss_clobber]="sidecar,dom-xss"
  [dom_xss_pp]="sidecar,dom-xss"
  [dom_xss_sink_tt]="sidecar,dom-xss"
  [dom_xss_spa_reach]="sidecar,dom-xss"
)

if [ "$#" -gt 0 ]; then
  selected=("$@")
  for name in "${selected[@]}"; do
    if [ -z "${SUITES[$name]:-}" ]; then
      echo "unknown suite: $name" >&2
      echo "known: ${!SUITES[*]}" >&2
      exit 2
    fi
  done
else
  # Deterministic order so a failure is reproducible.
  mapfile -t selected < <(printf '%s\n' "${!SUITES[@]}" | sort)
fi

# Free the shared profile without touching the operator's own browser: only processes whose command
# line names THIS runner profile are killed.
reset_profile() {
  pkill -9 -f -- "$PROFILE" 2>/dev/null || true
  rm -rf -- "$PROFILE"
}

echo "==> building evocrawl-sidecar"
cargo build -p evocrawl-sidecar

failed=()
for name in "${selected[@]}"; do
  echo
  echo "==> $name (--features ${SUITES[$name]})"
  reset_profile
  if ! cargo test -p evocrawl --features "${SUITES[$name]}" --test "$name" \
      -- --ignored --test-threads=1 --nocapture; then
    failed+=("$name")
  fi
done

reset_profile

echo
if [ "${#failed[@]}" -gt 0 ]; then
  echo "FAILED: ${failed[*]}"
  exit 1
fi
echo "PASS: ${selected[*]}"
