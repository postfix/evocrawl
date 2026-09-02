# Security audit — slice 5 (`slice-5-security-t2`)

**Verdict: CLEAR for T2's stated property, with one real risk accepted and named.**

- **Question (T2).** Does the new client bound cut short a spec that WOULD have answered, so a real
  violation is never surfaced? Does speed buy silence?
- **Subject.** `tests/common/mod.rs`, `tests/idor_integration.rs`, `tests/xss_integration.rs`,
  hashes verified before and after.

## The property that matters — closed

**A bounded wait can never turn a violation into a clean result.** Expiry produces no rendered
count, so `classify_spec_output` takes the `Unavailable` branch; and a rendered finding is detected
*first*, before any error text is considered.

| Input | Required | Observed |
|---|---|---|
| Timeout body, non-zero exit | `Unavailable` | `Unavailable` |
| `3 finding(s)` **plus** `error [timeout]` | `Findings` | `Findings` |
| No env set | bound applied (`20000`) | `20000` |
| `SMTC_CLIENT_TIMEOUT_MS=0` | override wins | `0` |

Pinned by `spec_expiry_is_unavailable_not_clean`, `spec_timeout_is_bounded_by_default` and
`spec_timeout_env_override_is_honoured`.

**Measured end to end:**

| Configuration | Elapsed |
|---|---|
| Bounded (20 s default) | 20.69 s |
| `SMTC_CLIENT_TIMEOUT_MS=0` | 100.01 s |

The bound works, the override still wins, and the test passes either way — an unavailable spec
degrades to a loud, counted skip rather than a failure or a false pass.

## Accepted risk — the bound is unmeasured against a warm index

If a *legitimate* analysis takes longer than 20 s, this now reports "cannot answer" where it
previously produced a verdict. That is a real reduction in coverage, not a hypothetical one, and it
cannot be ruled out here: **the index has not been warm at any point in this work**, so no warm
answer time exists to compare against.

- **Why it is acceptable.** Three independent things stop it becoming silence: the outcome is a
  *counted, named* SKIPPED carrying its reason, so nobody is told the check ran; the unconditional
  source scans in `sec_regression` enforce send-monopoly regardless of the spec; and an operator can
  lift the bound with one environment variable.
- **Why it is not free.** A quietly-degraded check is exactly this feature's subject matter. The
  honest statement is that a 20 s bound trades a small amount of coverage for a 5× faster gate, on a
  guess about warm answer time.
- **Owner:** project maintainer. **Settle by:** timing one warm run and re-pinning the constant to a
  measured value.

### SETTLED 2026-09-01, during slice 6

The index warmed for the first time in this work and the spec answered. Three consecutive warm runs:

```
run 1:  25 ms   0 finding(s)
run 2:  17 ms   0 finding(s)
run 3:  17 ms   0 finding(s)
```

A legitimate answer takes **17–25 ms** against a **20 000 ms** bound — roughly 800× headroom. The
bound cannot cut short a real analysis; the risk this section accepted does not exist in practice.

The constant is left at 20 s rather than tightened: the measured figure is the *warm* case, and a
partly-cold index that would still answer deserves room. What changes is that 20 s is now a measured
margin rather than a guess.

The same run also moved the safety group from `SKIPPED send-monopoly SMTC spec` to `PASS` — the
send-monopoly invariant is now machine-verified by the analyzer spec, not only by the source scans.

## Checked clean

- The bound is applied to the child process only, not exported into the parent environment.
- An explicit override — including `0` — is honoured, so deliberate slow analysis is still possible.
- The two call sites now share one runner, so the bound cannot be applied in one place and forgotten
  in the other. That was previously possible and is the reason the design was corrected.
- `spec_timeout_from` is pure, so the tests do not mutate process environment; no cross-thread
  raciness and no `unsafe`.
- `cargo clippy --all-targets -D warnings` is clean.

## Limitations

- SMTC structural analysis unavailable all session; Decision-tier by execution, Manual by direct read.
- Scoped to T2 and this change's surface.
