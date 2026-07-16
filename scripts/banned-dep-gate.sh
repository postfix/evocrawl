#!/bin/sh
# BUILD-07 banned-dependency-CLASS gate — the CI check that the DEFAULT `evocrawl` musl binary graph
# carries NO banned dependency CLASS. This asserts dependency *classes* (never a raw crate-count
# diff): redb, browser engines/drivers, OpenSSL / native-tls C stacks, and any `*-sys` C-FFI crate
# must be ABSENT from the default (`-e no-dev`) graph. The only pure-Rust default additions v4 permits
# are the reqwest-multipart crates `mime`/`mime_guess`/`base64` (P22) — carried on an explicit
# ALLOWLIST, not counted.
#
# Extends `scripts/isolation-gate.sh` (BUILD-06) with the redb class + an explicit allowlist and a
# RUNNABLE negative control. Mirrors the send-monopoly negative-control discipline.
#
# Usage:
#   scripts/banned-dep-gate.sh                    # assert the default graph carries no banned class
#   scripts/banned-dep-gate.sh --negative-control # PROVE the gate fires: redb via --features persist
#
# Exit 0 = clean (or negative control proved the gate fires); non-zero = a banned class leaked (FAIL).

set -eu

TARGET="x86_64-unknown-linux-musl"
PKG="evocrawl"

# Banned CLASSES in the DEFAULT graph. `openssl-probe` (pure-Rust CA-path finder) is NOT OpenSSL and
# does not end in `-sys`, so it is NOT matched — it is allowed. The `[a-z0-9_]+-sys` catch-all bans
# every C-FFI `*-sys` crate.
BANNED='\b(redb|chromiumoxide|thirtyfour|fantoccini|headless_chrome|openssl-sys|native-tls|hyper-tls|aws-lc-sys|[a-z0-9_]+-sys)\b'
# Explicit ALLOWLIST: the ONLY pure-Rust default additions v4 permits (reqwest multipart, P22).
ALLOWLIST='mime mime_guess base64'

# Banned-class hits in the graph selected by the extra `cargo tree` args (none = the default graph).
# The graph is resolved from Cargo.lock — the musl TARGET only selects the triple, it does NOT need
# the musl toolchain installed, so this is runnable anywhere cargo is.
banned_hits() {
  cargo tree -p "$PKG" --target "$TARGET" -e no-dev "$@" 2>/dev/null \
    | grep -ioE "$BANNED" | sort -u || true
}

if [ "${1:-}" = "--negative-control" ]; then
  echo "== NEGATIVE CONTROL: banned-class detector vs the --features persist graph =="
  HITS="$(banned_hits --features persist)"
  if printf '%s\n' "$HITS" | grep -qi '^redb$'; then
    echo "  OK: gate FIRES — banned class detected in the persist graph:"
    printf '    %s\n' $HITS
    echo "NEGATIVE CONTROL PASSED: grafting redb (via --features persist) is rejected by the gate."
    exit 0
  fi
  echo "FAIL: negative control did NOT fire — redb was not detected in the persist graph."
  echo "  The gate would not catch a redb graft; the control is broken."
  exit 1
elif [ -n "${1:-}" ]; then
  echo "usage: $0 [--negative-control]" >&2
  exit 2
fi

echo "== BUILD-07 banned-dep-class gate: default ${PKG} graph (${TARGET}, no-dev) =="
HITS="$(banned_hits)"
if [ -n "$HITS" ]; then
  echo "FAIL: banned dependency CLASS in the DEFAULT ${PKG} graph:"
  printf '  %s\n' $HITS
  echo "The default musl binary must never pull redb/browser/OpenSSL/native-tls/*-sys (BUILD-07)."
  exit 1
fi
echo "  OK: no redb/browser/OpenSSL/native-tls/*-sys in the default graph."

# Explicit allowlist accounting (NOT a crate-count diff): surface the permitted pure-Rust multipart
# crates that ARE present, so an audit sees exactly what v4 added.
TREE="$(cargo tree -p "$PKG" --target "$TARGET" -e no-dev 2>/dev/null)"
for c in $ALLOWLIST; do
  if printf '%s\n' "$TREE" | grep -qE "\b${c} v"; then
    echo "  (allowlisted) ${c}"
  fi
done

# The musl static-LINK + ldd + reproducible-binary leg is CI-ONLY.
echo "== musl static-link + ldd + reproducibility: CI-ONLY =="
echo "  SKIPPED here: the x86_64-linux-musl toolchain is absent locally, so the static link and the"
echo "  'ldd => not a dynamic executable' + reproducible-artifact checks run in CI where the musl"
echo "  toolchain is present. (Do NOT ldd a stale pre-v4 binary in target/ and claim a pass.)"

echo "PASS: default binary graph carries no banned dependency class (BUILD-07)."
