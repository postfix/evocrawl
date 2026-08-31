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
# On a host without one this group reports the toolchain SKIPPED rather than building. NOTE:
# cargo-zigbuild is NOT treated as satisfying it, because the build below is plain `cargo build`;
# docs/BUILD.md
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

# The musl cross toolchain, reported as its OWN named guarantee.
#
# These two commands used to be bare `run:` steps in .github/workflows/ci.yml — outside this script
# and outside the ci-lib vocabulary. A transient package-mirror outage therefore killed the job with
# NO guarantee line, indistinguishable from the shipped binary having stopped being self-contained.
# A broken mirror is not a broken promise, so an uninstallable toolchain is SKIPPED with its reason,
# never FAILED, and the guarantees that depend on it are skipped with the same reason rather than
# reported as violations.
ensure_musl_toolchain() {
  if ! rustup target list --installed 2>/dev/null | grep -qx "$TARGET"; then
    if ! rustup target add "$TARGET" >/dev/null 2>&1; then
      ci_skip "musl toolchain" "cannot add the $TARGET rust target"
      return 1
    fi
  fi
  # Only tools the BUILD BELOW actually uses count. That build is plain `cargo build --target
  # <musl>`, which links through a musl C compiler; cargo-zigbuild is deliberately NOT accepted
  # here, because it satisfies a different build command. Accepting it produced a false PASS
  # followed by a link failure reported as a release-shape violation — the same conflation this
  # group exists to remove. If the zig path is ever wanted, the build command must change with it.
  if command -v musl-gcc >/dev/null 2>&1 \
     || command -v x86_64-linux-musl-gcc >/dev/null 2>&1; then
    ci_pass "musl toolchain"
    return 0
  fi
  if command -v apt-get >/dev/null 2>&1; then
    if sudo apt-get update >/dev/null 2>&1 && sudo apt-get install -y musl-tools >/dev/null 2>&1; then
      ci_pass "musl toolchain"
      return 0
    fi
    ci_skip "musl toolchain" "musl-tools could not be installed (package mirror unavailable?)"
    return 1
  fi
  ci_skip "musl toolchain" "no musl C toolchain present and no apt-get available to install one"
  return 1
}

printf '\n--- musl toolchain ---\n'
if ensure_musl_toolchain; then
  ci_run "musl release build" \
    cargo build -p evocrawl --release --target "$TARGET"

  ci_run "static linkage" assert_static
else
  # Skipped, not failed: without the toolchain these cannot be judged either way, and reporting them
  # as failures would be the exact conflation this slice removes.
  ci_skip "musl release build" "musl toolchain unavailable"
  ci_skip "static linkage" "musl toolchain unavailable"
fi

# The sidecar is a separate workspace member built for the host gnu target. Building it here proves
# the two artifacts remain independently buildable; it is NEVER linked into the musl core.
ci_run "sidecar builds separately" \
  cargo build -p evocrawl-sidecar --release

ci_summary
