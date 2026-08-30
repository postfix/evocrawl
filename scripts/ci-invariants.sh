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
