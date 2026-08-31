# Security audit — slice 9 (`slice-9-security-visible-guarantee`)

**Verdict: CLEAR for the modeled mitigation, with one reproduced residual carried below.**

- **Mode.** audit
- **Subject.** `scripts/ci-invariants.sh` = `40f23d13e086319082bb45930bd77d3a9c551bbc0a92ceedb8f3b853ffece06c`,
  verified before analysis and again after; unchanged across the audit.
- **Question.** Is the send-monopoly guarantee genuinely *visible* in the invariants group's ordinary
  output when the spec cannot answer, rather than merely emitted — and can the shell classifier
  itself mask a reported finding?

## Modeled mitigation — closed

*"An unavailable spec is printed loudly rather than swallowed."*

| Condition | Observed | Exit |
|---|---|---|
| Analysis tool absent (`PATH` stripped) | `SKIPPED  send-monopoly SMTC spec: smtc not installed; the unconditional source scans in sec_regression carry the invariant` | 0 |
| Tool present, daemon self-limits at its 100 000 ms deadline | `SKIPPED  send-monopoly SMTC spec: spec rendered no verdict (cold index, daemon timeout or tool error); source scans still enforce` | 0 |
| Hosted runner, no tool installed | `safety invariants` job green — CI run `33380983533` | 0 |

Both local conditions print into the group's ordinary captured stdout, outside libtest's capture,
which is the channel the original defect swallowed. The second was **not simulated** — the daemon
genuinely could not answer during this audit, so the unavailable-path is witnessed unarranged.

## Masking attempts — all refused

Executed against the live function with substituted `smtc` binaries:

| Attack | Result | Exit |
|---|---|---|
| Reports `3 finding(s)`, exits 0 | `FAIL ... spec reported findings: 3` | 1 |
| Reports `7 finding(s)` **and** exits 3 with error text | `FAIL ... spec reported findings: 7` | 1 |
| Prints `0 finding(s)` **before** `4 finding(s)` | `FAIL ... spec reported findings: 4` | 1 |

This settles the specific doubt that `check_send_monopoly_spec || true` might swallow a failure: it
does not. `ci_fail` sets the group-global `CI_FAILED`, so the group still exits non-zero. Findings
also beat error text, and every count is scanned rather than the first.

## Residual — reproduced, already tracked, not a blocker

A violation reported in **prose with no numeric count** is classified as SKIPPED and the group exits
0:

```
smtc prints: "VIOLATION: send() called outside the gated chokepoint at src/net/raw.rs:41"
observed:    SKIPPED  send-monopoly SMTC spec: spec rendered no verdict ...   exit 0
```

- **Severity: medium, bounded.** Not raised to blocker because (a) the real tool's `spec run` always
  emits a `N finding(s)` line, making this unreachable with the actual instrument; (b) the skip
  message names its own compensating control, and the unconditional source scans in `sec_regression`
  enforce send-monopoly independently of the spec.
- **Already recorded** as the "prose-without-count residual" follow-up in `docs/plans/README.md`
  before this audit; this run reproduces it rather than discovering it.

## Limitations

- The clean-`PASS` condition could not be reproduced during this audit: the daemon self-limits at
  100 000 ms and `SMTC_CLIENT_TIMEOUT_MS=0` does not lift it. That witness is from earlier in this
  session (`PASS     send-monopoly SMTC spec`, 7 passed / 0 failed / 0 skipped, exit 0), not fresh.
  It is finding F-2 in the register and is not fixed by this slice.
- Scoped to the visibility and masking questions; the other five guarantees in the group were not
  re-audited.
- SMTC structural recipes were unavailable throughout (same daemon deadline), so evidence here is
  Decision-tier by execution and Manual by direct read, not structural.
