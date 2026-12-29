# CI scripts

## Overview

The CI scripts group release checks and report guarantee outcomes through a shared shell library. [ci-lib.sh:ci_run] [ci-lib.sh:ci_summary]

## Interface

- `ci_run` accepts a guarantee name and a command with arguments. `ci_skip` accepts a guarantee name and a reason. `ci_summary` reports the group's totals and exit status. [ci-lib.sh:ci_run] [ci-lib.sh:ci_skip] [ci-lib.sh:ci_summary]
- The release-shape check inspects static linkage for the built artifact. The invariants group inspects an existing release artifact when present. [ci-release-shape.sh:assert_static] [ci-invariants.sh:check_prebuilt_static_linkage]

- `banned-dep-gate.sh` checks the dependency graph of the default build and of the optional features. With `--negative-control` it proves that it detects a banned crate. [banned-dep-gate.sh:banned_hits] [banned-dep-gate.sh:synthetic_control]

## Invariants

- Exit zero from a checked command counts as PASS. Other exit codes count as FAIL. A skipped check is counted separately. [ci-lib.sh:ci_run] [ci-lib.sh:ci_skip]
- The summary returns a nonzero status when a failure was recorded. [ci-lib.sh:ci_fail] [ci-lib.sh:ci_summary]
- The invariants group marks the prebuilt linkage check as skipped when the executable is missing. [ci-invariants.sh:check_prebuilt_static_linkage]
- The `secretscan` feature may add no crate to the default graph and no banned dependency class; the dependency gate fails otherwise. [banned-dep-gate.sh:SECRET_HITS] [banned-dep-gate.sh:SECRET_EXT]

## Side Effects

- The library updates shell counters and streams check output and summaries to stdout. [ci-lib.sh:ci_pass] [ci-lib.sh:ci_fail] [ci-lib.sh:ci_run] [ci-lib.sh:ci_summary]
- The dependency gate writes short-lived crate lists to temporary files and removes them. [banned-dep-gate.sh:SS_DEF_TMP]

## Verification

- Run `cargo test -p evocrawl --test banned_dep_gate` from the workspace root for the dependency gate's integration checks.
