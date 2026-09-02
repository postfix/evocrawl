#!/bin/sh
# CI guarantee group: SAFETY INVARIANTS.
#
# The machine enforcement of the project's load-bearing promises: the default binary graph stays
# browser/OpenSSL/*-sys-free and static, no banned dependency class enters it, and every outbound
# request still leaves through the one gated chokepoint. Each gate here already exists and already
# ships its own negative control; this group runs them and reports them in one vocabulary.
#
# Runs on a plain machine — no musl C toolchain needed. The dependency gates resolve the graph by
# naming a target triple (`cargo tree --target ...`), which selects a triple to resolve from
# Cargo.lock rather than building for it.
#
# Exit 0 = every guarantee passed or was explicitly skipped. Non-zero = at least one FAILED.
set -eu

cd "$(dirname "$0")/.."
. scripts/ci-lib.sh

CI_GROUP="safety invariants"

# The default binary graph carries no browser, OpenSSL/native-tls, or *-sys crate, and the built
# artifact is statically linked (BUILD-06).
ci_run "binary isolation" scripts/isolation-gate.sh

# No banned dependency CLASS in the default graph — redb, browser, OpenSSL/native-tls, any *-sys —
# with mime/mime_guess/base64 on an explicit allowlist rather than a crate count (BUILD-07).
ci_run "banned dependency class" scripts/banned-dep-gate.sh

# The same gate, proven fireable: it must detect redb entering the graph via --features persist.
# A gate that cannot fail is not a gate, so this runs on every change rather than at release only.
ci_run "banned-dep negative control" scripts/banned-dep-gate.sh --negative-control

# Send monopoly: no direct reqwest use outside detect/harness.rs, nor anywhere under src/evo/** or
# src/transport/** (ENGINE-02 / REVIEW-03), plus the BUILD-06 browser-isolation source guards.
ci_run "send monopoly" cargo test -p evocrawl --test sec_regression

# The banned-dep gate exercised from the test harness, including its own firing control.
ci_run "banned-dep gate test" cargo test -p evocrawl --test banned_dep_gate

# Static linkage of the PREBUILT musl binary, reported as its OWN named guarantee.
#
# scripts/isolation-gate.sh already carries an ldd leg, but it runs as a SUBPROCESS under the
# "binary isolation" guarantee above: the PASS/FAIL/SKIPPED counters are shell variables in THIS
# process, so nothing the child prints can add a row to this tally. Its skip was therefore invisible
# to the group — one fewer skip reported than actually occurred, in a feature whose whole purpose is
# that an unrun check says so.
#
# This guarantee owns the reporting. It does NOT build anything: ci-release-shape.sh builds the musl
# binary and asserts linkage on what it built. Here the binary is whatever a previous build left, so
# absence is a legitimate SKIPPED — never a FAIL, which would punish a clean checkout for not having
# built yet. A binary that IS present is always asserted, so a real linkage regression still FAILs.
LINK_TARGET="x86_64-unknown-linux-musl"
LINK_BIN="target/${LINK_TARGET}/release/evocrawl"

check_prebuilt_static_linkage() {
  # The path is a POSITIONAL argument, not an environment variable. An env override inside a
  # security guarantee is an ambient bypass: anything able to set it could aim the check at a known
  # static binary and mask a dynamically linked one. A parameter gives the negative control exactly
  # the same power without leaving that lever in the shipped path. Found by the slice 4 security
  # audit, which is also what T5 asks about.
  link_bin=${1:-$LINK_BIN}

  if [ ! -x "$link_bin" ]; then
    ci_skip "static linkage (prebuilt musl binary)" \
      "no binary at $link_bin; ci-release-shape.sh asserts linkage on one it builds"
    return 0
  fi

  # A fully static musl binary reports "not a dynamic executable" (classic static) or "statically
  # linked" (static-PIE). A dynamic one lists libfoo.so mappings and matches neither, so this stays
  # fireable rather than being an assertion that can only pass.
  link_out=$(ldd "$link_bin" 2>&1 || true)
  if printf '%s\n' "$link_out" | grep -qE 'not a dynamic executable|statically linked'; then
    ci_pass "static linkage (prebuilt musl binary)"
    return 0
  fi

  ci_fail "static linkage (prebuilt musl binary)" \
    "$link_bin is dynamically linked — it is no longer a single self-contained binary: $(printf '%s' "$link_out" | head -3 | tr '\n' ' ')"
  return 1
}

printf '\n--- static linkage (prebuilt musl binary) ---\n'
check_prebuilt_static_linkage || true

# The SMTC send-monopoly spec, reported as its OWN named guarantee.
#
# It used to run only inside tests/{idor,xss}_integration.rs, which print their reason with
# eprintln!. libtest CAPTURES output from tests that PASS, so an unavailable spec was invisible:
# the test reported ok and nobody was told the check had not run. Since smtc is not installed on a
# runner, that was every CI run. Gate 3 required "an unavailable spec is printed loudly rather than
# swallowed"; this is where that becomes true, because the group's vocabulary prints unconditionally.
#
# Three outcomes, matching the classifier in tests/common/mod.rs:
#   a reported finding    -> FAIL   (a count, or a violation asserted in prose)
#   an all-zero verdict   -> PASS
#   no verdict rendered   -> SKIPPED with the reason
# EVERY rendered count is scanned, not the first: a zero count preceding a non-zero one must not read
# as clean (the masking defect fixed in tests/common/mod.rs on 2026-08-31).
check_send_monopoly_spec() {
  spec_file="$(pwd)/.smtc/analyzers/send-monopoly.yaml"
  if ! command -v smtc >/dev/null 2>&1; then
    ci_skip "send-monopoly SMTC spec" \
      "smtc not installed; the unconditional source scans in sec_regression carry the invariant"
    return 0
  fi
  if [ ! -f "$spec_file" ]; then
    ci_skip "send-monopoly SMTC spec" "spec file missing at .smtc/analyzers/send-monopoly.yaml"
    return 0
  fi
  spec_out=$(smtc spec run --spec-file "$spec_file" --format pretty 2>&1 || true)
  spec_counts=$(printf '%s\n' "$spec_out" | grep -oE '[0-9]+ finding\(s\)' | grep -oE '^[0-9]+' || true)
  if [ -z "$spec_counts" ]; then
    # No machine-readable count. Before calling this unavailable, look for a violation asserted in
    # PROSE: unavailability must never mask a reported violation, and "no count" is not the same
    # claim as "no finding". Without this, a tool that says
    #   VIOLATION: send() called outside the gated chokepoint at src/net/raw.rs:41
    # and exits 0 was classified SKIPPED and the group exited 0 — reproduced 2026-08-31 during the
    # slice 9 security audit. A genuine outage says "error"/"timeout" and never uses this word, so
    # the two cases stay distinguishable.
    #
    # NEGATED AND INTERROGATIVE USES ARE EXCLUDED. Reviewed 2026-09-01 under this plan: the original
    # branch matched the bare word, so "0 violations found", "no violations detected" and even
    # "checking for violations..." all FAILED the group — text asserting the OPPOSITE of a finding,
    # and ordinary progress output. Failing closed is the right direction, but failing on a clean
    # result is still a broken gate, and this defect shipped on the fast path with no review.
    spec_prose=$(printf '%s\n' "$spec_out" \
      | grep -iE '(^|[^[:alnum:]_])violations?([^[:alnum:]_]|$)' \
      | grep -ivE '(^|[^[:alnum:]_])(no|zero|0|any|for|without)[[:space:]]+violations?' \
      || true)
    if [ -n "$spec_prose" ]; then
      ci_fail "send-monopoly SMTC spec" \
        "spec asserted a violation with no machine-readable count: $(printf '%s' "$spec_prose" | head -1 | cut -c1-140)"
      return 1
    fi
    ci_skip "send-monopoly SMTC spec" \
      "spec rendered no verdict (cold index, daemon timeout or tool error); source scans still enforce"
    return 0
  fi
  spec_nonzero=$(printf '%s\n' "$spec_counts" | grep -vE '^0+$' || true)
  if [ -n "$spec_nonzero" ]; then
    ci_fail "send-monopoly SMTC spec" \
      "spec reported findings: $(printf '%s' "$spec_nonzero" | tr '\n' ' ')"
    return 1
  fi
  ci_pass "send-monopoly SMTC spec"
}

printf '\n--- send-monopoly SMTC spec ---\n'
check_send_monopoly_spec || true

# v18 cfg coverage: every v18 marker in an always-compiled file sits inside its proto-* cfg region,
# and the default rlib carries no v18-only symbols.
#
# HONESTY NOTE: this file's source-diff assertion compares tracked files against HEAD, so on a clean
# checkout it compares them with themselves and cannot fail. It is run here for its OTHER assertions
# (marker containment and the nm symbol checks, each with a negative control). Do not read a PASS
# here as re-proving that always-compiled sources are unchanged since v18 — see F-1 in
# docs/plans/README.md.
ci_run "v18 cfg coverage" cargo test -p evocrawl --test v18_cfg_coverage

ci_summary
