#!/bin/sh
# BUILD-06 isolation gate (P19) — the hard CI check that the DEFAULT `evocrawl` musl binary graph
# stays browser/OpenSSL/native-tls/*-sys-free while the opt-in Tier-5 sidecar lives in a physically
# disjoint dependency graph (a separate `evocrawl-sidecar` workspace member the core never lists).
#
# Extends the v2 dep invariant (rustls-only, no OpenSSL/native-tls/aws-lc) with the browser check
# + a real `ldd` static-linkage assertion. Mirrors the send-monopoly negative-control discipline:
# run `scripts/isolation-gate.sh --negative-control` to see it FIRE when a browser dep is grafted
# onto the default graph.
#
# Usage:
#   scripts/isolation-gate.sh                 # assert the default graph is clean (+ ldd if built)
#   scripts/isolation-gate.sh --negative-control   # print how to prove the gate fires
#
# Exit 0 = clean; non-zero = a forbidden crate leaked into the default binary graph (CI FAIL).

set -eu

TARGET="x86_64-unknown-linux-musl"
PKG="evocrawl"
# Forbidden in the DEFAULT graph: browser engines/drivers, OpenSSL/native-tls C stacks, any *-sys.
# NOTE: `openssl-probe` (pure-Rust CA-path finder) is NOT OpenSSL and is explicitly allowed.
FORBIDDEN='\b(chromiumoxide|thirtyfour|fantoccini|headless_chrome|openssl-sys|native-tls|hyper-tls|aws-lc-sys|[a-z0-9_]+-sys)\b'

if [ "${1:-}" = "--negative-control" ]; then
  cat <<'EOF'
NEGATIVE CONTROL (prove the gate fires):
  1. Add a browser dep to the DEFAULT graph, e.g. in the root Cargo.toml [dependencies]:
       chromiumoxide = { version = "0.9.1", default-features = false }
  2. Run: scripts/isolation-gate.sh   ->   it MUST exit non-zero (FAIL), listing `chromiumoxide`.
  3. Revert the Cargo.toml change; re-run -> PASS.
This mirrors the send-monopoly negative control (a bypass makes the check FAIL).
EOF
  exit 0
fi

echo "== isolation gate: default ${PKG} graph (${TARGET}, no-dev) =="
TREE="$(cargo tree -p "$PKG" --target "$TARGET" -e no-dev 2>/dev/null)"

HITS="$(printf '%s\n' "$TREE" | grep -ioE "$FORBIDDEN" | sort -u || true)"
if [ -n "$HITS" ]; then
  echo "FAIL: forbidden crate(s) in the DEFAULT ${PKG} graph:"
  printf '  %s\n' $HITS
  echo "The default binary must never pull a browser/OpenSSL/native-tls/*-sys dependency (BUILD-06)."
  exit 1
fi
echo "  OK: no chromiumoxide/thirtyfour/fantoccini/headless_chrome/openssl-sys/native-tls/hyper-tls/*-sys"
# Surface the allowed pure-Rust openssl-probe for transparency.
printf '%s\n' "$TREE" | grep -i 'openssl' | sed 's/^/  (allowed) /' || true

# Best-effort `ldd` static-linkage assertion on the release musl binary (if already built).
BIN="target/${TARGET}/release/${PKG}"
if [ -x "$BIN" ]; then
  echo "== ldd static check: $BIN =="
  # A fully static musl binary reports either "not a dynamic executable" (classic static) or
  # "statically linked" (static-PIE, which musl-gcc/rustc emit here). A DYNAMIC binary instead
  # lists `libfoo.so => ...` mappings and matches NEITHER string — so this stays fireable.
  if ldd "$BIN" 2>&1 | grep -qE 'not a dynamic executable|statically linked'; then
    echo "  OK: fully static (no dynamic dependencies; static or static-PIE)"
  else
    echo "FAIL: $BIN is dynamically linked (expected a static musl binary)"
    exit 1
  fi
else
  # Standalone runs still report this here. Inside the CI group the reporting is owned by the
  # "static linkage (prebuilt musl binary)" guarantee in scripts/ci-invariants.sh, which counts the
  # skip in the tally — a subprocess cannot add a row to its parent's counters.
  echo "(skip ldd: no binary at $BIN — the group reports this as a counted SKIPPED guarantee)"
fi

echo "PASS: default binary graph is browser/OpenSSL/*-sys-free."
