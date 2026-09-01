# Slice 4 direct witness (2026-09-01)

| Case | Expected | Observed | Exit |
|---|---|---|---|
| No musl binary present | counted SKIPPED in the tally | `SKIPPED  static linkage (prebuilt musl binary): no binary at …` — 0 passed, 0 failed, 1 skipped | 0 |
| Binary present, static | PASS | `PASS     static linkage (prebuilt musl binary)` | 0 |
| **Falsification** — dynamic binary | **FAIL** | `FAIL … /bin/ls is dynamically linked …` naming `libselinux.so.1`, `libcap.so.2` | **1** |

The skip is now a counted row in the group's tally, not prose inside a subprocess's output.

## Full group

`bash scripts/ci-invariants.sh` — **7 passed, 0 failed, 1 skipped**, exit 0, with
`PASS  static linkage (prebuilt musl binary)` as its own named row. The group reported 6 guarantees
before this slice; it reports 7 now, which is the point: a skip that was invisible is now counted.

`sh -n scripts/ci-invariants.sh` parses.

## Security finding fixed inside the slice

The first implementation read the binary path from `CI_LINK_BIN`. An environment override inside a
security guarantee is an ambient bypass. Changed to a positional argument; verified that
`CI_LINK_BIN=/bin/ls` no longer has any effect. See `security-slice-4.md`.

## Scope

`scripts/ci-invariants.sh` (new guarantee), `scripts/isolation-gate.sh` (skip message repointed; its
own ldd leg kept for standalone use). Nothing under `src/`.

## Limitations

- The linkage assertion now exists in three places — this guarantee, `isolation-gate.sh`, and
  `ci-release-shape.sh`. Unifying them is a follow-up, not done here.
- Inside the group the check runs twice; cheap, and a dynamic binary fails both, so no false pass.
- The negative control uses `/bin/ls`.
- Nothing in this feature has run in CI yet.
