# Code review — slice 6 (`slice-6-code-review-shipped-fix`)

**Verdict as first returned: FIX FIRST. After correction and re-verification: SHIP.**

- **Question.** Does the prose-violation branch shipped in `0a3f8a3` — outside any gate, with no
  review record — actually hold up against current bytes?
- **Subject.** `scripts/ci-invariants.sh`, hash verified before and after.

## The six recorded probes — all ratified

Re-run against current bytes, behaving exactly as recorded when the fix shipped:

| Input | Result |
|---|---|
| violation in prose, exit 0 | FAIL, exit 1 |
| real timeout | SKIPPED, exit 0 |
| `0 finding(s)` | PASS |
| `3 finding(s)` | FAIL, exit 1 |
| `0` before `4` | FAIL, exit 1 |
| empty output | SKIPPED, exit 0 |

## MAJOR — reproduced, then fixed

The branch matched the bare word `violation`, so text asserting the **opposite** failed the group:

```
'0 violations found'       -> FAIL exit 1   (false positive)
'no violations detected'   -> FAIL exit 1   (false positive)
'checking for violations'  -> FAIL exit 1   (false positive, ordinary progress output)
'VIOLATION: send() ...'    -> FAIL exit 1   (correct)
```

**Violated property:** a gate must fail on violations, not on the word. **Failure:** a clean spec run
whose output happens to say "0 violations found" breaks the build. Failing closed is the right
direction, but failing on a clean result is still a broken gate.

**This is precisely what the fast-path shipping missed.** The commit was verified across six probes
and pushed with no review; none of those six used negated phrasing.

**Correction.** Exclude negated and interrogative uses:

```sh
| grep -ivE '(^|[^[:alnum:]_])(no|zero|0|any|for|without)[[:space:]]+violations?'
```

**Re-verified — all ten cases:** the three false positives now SKIP, the real violation still FAILs,
and the six original probes are unchanged.

## Checked clean

- A rendered count still wins over prose: `3 finding(s)` with accompanying error text is `Findings`.
- The exclusion cannot swallow a real assertion: `VIOLATION:` at line start has no preceding word.
- `ci_fail` from inside the function still turns the group red despite the trailing `|| true`.

## Limitations

- The exclusion list is lexical, not semantic. `"violations: 0"` (word first, count after, with no
  `finding(s)` token) would still FAIL. Judged acceptable: it fails closed, and the real tool always
  renders a count.
- SMTC structural analysis unavailable for most of this session; Decision-tier by execution.
