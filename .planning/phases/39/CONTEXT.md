---
author: architect
responsible: architect
phase: 39
milestone: v6.0
status: pending
phase_type: milestone_close
hard_bar: true
security_relevant: true
design_fork: false
parent_artifacts:
  - .planning/ROADMAP.md
---

# Phase 39 — Determinism, release & close

## Goal (Hoare frame)

`{P}`: adapters (33–37) + honest output (38) shipped. `{S}`: prove determinism + net-free
testability over every new path; verify the byte-unchanged default release + clean adapter graphs;
refresh docs; close the milestone. `{Q}` (5 SCs):

1. A deterministic, network-free suite covers every new stochastic/ordered path (GraphQL/REST
   bounded-probing order, WS read window) against in-process fixtures with seeded RNG + per-run state
   reset; byte-identical decision logs across runs.
2. BUILD-11: default `cargo tree -e no-dev` graph == v5 (`a7753795…`); banned-dep-class gate +
   firing negative control PASS across default + all three `--features proto-*` graphs
   (`aws-lc-sys`/`native-tls`/`*-sys` absent). The v6 default musl release binary byte-hashed against
   the pinned v5 release hash (CI-only, where the musl toolchain is present); locally the honest
   claim is "default dep-graph + behavior + output unchanged".
3. Each adapter feature builds; default binary + feature-gated artifacts release reproducibly.
4. Docs (`docs/`, MAP) refreshed by the archaeologist.
5. Independent security review (no High/Critical) + MILESTONE-AUDIT (built system re-read against v6
   intent).

## Notes / carried caveats

- CI-only legs: musl static-link / ldd / reproducible-artifact (toolchain absent locally). The
  banned-dep-class half runs anywhere via `cargo tree`.
- Security review must scrutinize the P36 `Harness::inject_json_read` read-classified POST path (the
  destructive-method-gate exemption for GraphQL queries) — confirm mutations never reach it.

## Requirements

BUILD-11 (byte-unchanged default + clean adapter graphs), BUILD-12 (net-free determinism suite +
reproducible release).
