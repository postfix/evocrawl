# Security audit — slice 4 (`slice-4-security-t5`)

**Verdict: CLEAR for T5, after one finding this audit produced was fixed.**

- **Mode.** audit, against the Gate 3 security model.
- **Subject.** `scripts/ci-invariants.sh`, `scripts/isolation-gate.sh`, hashes verified before and
  after.

## T5 — closed

*Modeled threat: making the linkage skip visible turns a real dynamic-link FAIL into a skip.*
*Approved audit check: point the gate at a dynamically-linked binary; must FAIL.*

| Case | Expected | Observed | Exit |
|---|---|---|---|
| Binary absent | counted SKIPPED, never FAIL | `SKIPPED  static linkage (prebuilt musl binary): no binary at …` | 0 |
| Binary present, static | PASS | `PASS     static linkage (prebuilt musl binary)` | 0 |
| Binary present, **dynamic** | **FAIL** | `FAIL … /bin/ls is dynamically linked …` naming `libselinux.so.1`, `libcap.so.2` | **1** |

The visible skip did not downgrade a real failure. Skip is reachable only when the binary is
*absent*; a present binary is always asserted.

## Finding produced by this audit — ambient bypass, fixed

The first implementation took the binary path from an environment variable:

```sh
link_bin=${CI_LINK_BIN:-$LINK_BIN}
```

**Property violated:** capability / ambient authority. An environment variable inside a security
guarantee is a bypass lever: anything able to set it in the CI environment could aim the check at a
known-static binary and mask a dynamically linked one. The guarantee would report PASS while the
shipped artifact had stopped being self-contained.

**Severity: low.** Anything that can set environment variables in the job can already do worse. It is
fixed anyway, because a security control should not ship its own override.

**Fix.** The path is a positional argument, `${1:-$LINK_BIN}`. The negative control gets exactly the
same power; the ambient lever is gone.

**Verified:** `CI_LINK_BIN=/bin/ls` now has no effect — the guarantee still asserts the real binary
and reports `PASS`. All three cases above were re-run through the positional form and behave
identically.

## Checked clean

- Absence yields SKIPPED, never FAIL: a clean checkout that has not built yet is not punished, and
  `ci-release-shape.sh` still asserts linkage on a binary it builds.
- The assertion stays fireable: a dynamic binary matches neither `not a dynamic executable` nor
  `statically linked`, proven with `/bin/ls`.
- `ldd` failure is absorbed by `|| true` and falls through to the FAIL branch, not to a pass.
- Running the check twice inside the group (once in the child gate, once here) cannot produce a false
  pass: a dynamic binary fails both.
- `sh -n scripts/ci-invariants.sh` parses; the full group is 7 passed / 0 failed / 1 skipped, exit 0.

## Limitations

- No structural or taint analysis: the SMTC daemon has self-limited at its deadline all session, so
  this is Decision-tier by execution and Manual by direct read.
- Scoped to T5 and the change's own surface. The other modeled threats are not re-audited here.
- The negative control uses `/bin/ls` as a convenient dynamic binary rather than a purpose-built one.
