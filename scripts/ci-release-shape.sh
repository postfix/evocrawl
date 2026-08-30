#!/bin/sh
# CI guarantee group: RELEASE SHAPE.
#
# The shipped artifact is a single statically-linked x86_64-unknown-linux-musl binary — rustls, no
# OpenSSL, no runtime .so. The dependency gates in the invariants group prove the GRAPH is clean;
# this group proves the LINKED ARTIFACT actually is what the project promises, which is the one
# claim that cannot be made from Cargo.lock alone.
#
# It also builds the opt-in Tier-5 sidecar, on the host gnu target, to confirm the two artifacts
# stay separately buildable — the sidecar is the only component permitted to break self-containment.
#
# This is the slowest group: the release profile is size-optimised with fat LTO and one codegen
# unit, so a cold build takes minutes.
#
# Requires a musl C toolchain (ring, and any enabled C-linking feature, compile C for the target).
# On a host without one, cargo-zigbuild supplies the cross toolchain via zig cc; docs/BUILD.md
# covers both paths.
#
# Exit 0 = every guarantee passed or was explicitly skipped. Non-zero = at least one FAILED.
set -eu

cd "$(dirname "$0")/.."
. scripts/ci-lib.sh

CI_GROUP="release shape"

TARGET="x86_64-unknown-linux-musl"
BIN="target/${TARGET}/release/evocrawl"

# The linkage assertion. A static-PIE binary reports "statically linked"; a fully static non-PIE one
# reports "not a dynamic executable". Anything else — any listed .so — means the artifact stopped
# being self-contained, which is a release blocker rather than a warning.
assert_static() {
  if [ ! -f "$BIN" ]; then
    echo "  no binary at $BIN — the build step must run first"
    return 1
  fi
  ldd_out=$(ldd "$BIN" 2>&1 || true)
  echo "  ldd: $ldd_out"
  case "$ldd_out" in
    *"not a dynamic executable"*|*"statically linked"*)
      echo "  OK: artifact is self-contained"
      return 0
      ;;
    *)
      echo "  FAIL: artifact is dynamically linked — it is no longer a single self-contained binary"
      return 1
      ;;
  esac
}

ci_run "musl release build" \
  cargo build -p evocrawl --release --target "$TARGET"

ci_run "static linkage" assert_static

# The sidecar is a separate workspace member built for the host gnu target. Building it here proves
# the two artifacts remain independently buildable; it is NEVER linked into the musl core.
ci_run "sidecar builds separately" \
  cargo build -p evocrawl-sidecar --release

ci_summary
