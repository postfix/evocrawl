# Code review — slice 3 (`slice-3-code-review-touch-scope`)

**Verdict: SHIP, with one comment corrected.**

- **Question.** Is the touch-to-force-re-emission mechanism actually load-bearing, and is it valid
  only while `src/` is a single crate?
- **Subject.** `scripts/ci-correctness.sh`, hash verified before and after.

## MINOR — `touch` is not load-bearing, and the comment claimed it was

Removing the `find src … -exec touch` line and planting an instance still catches it:

```
FAIL  clippy::manual_contains inventory: the blanket allow is hiding instances
      outside the pinned location: src/report.rs:1030
```

So the protection does **not** come from forcing re-emission. It comes from two other things:

1. clippy recompiles when source **content** changes, which is exactly when a new instance appears;
2. the empty-result branch **fails** rather than passing, so a vacuous run cannot go green.

The measured cost of `touch` is also nil: a clean run completes in ~3 s, meaning cargo did not
rebuild despite every source file being touched — it is not deciding freshness on mtime alone here.

**Disposition: keep, comment corrected.** It is inert rather than harmful, and it remains a cheap
belt-and-braces against a host whose cargo *does* decide freshness on mtime. What is corrected is the
claim: the comment now says the fail-closed branch is the real protection, rather than crediting the
touch.

## Checked clean — workspace scope

The workspace has three members: the root `evocrawl` plus `proto` and `sidecar`, each with its own
`src/`. `find src` covers only the root.

That is **correct**, not a gap, because the scope matches: `cargo clippy` without `--workspace` lints
the current package only, so both gate invocations — and therefore the blanket `-A` — also cover only
the root crate. The inventory bounds exactly what the exception covers.

**Recorded risk:** if `--workspace` is ever added to the clippy gates, the exception widens to
`proto` and `sidecar`, and this inventory must widen with it or it silently under-checks. Noted here
because the coupling is invisible from either site alone.

## Checked clean — other lenses

- `mc_locations_for ""` under `set -u`: the empty positional is set, not unset, so word-splitting
  yields no argument rather than erroring.
- Absent `jq`, or a clippy run that fails to compile: the pipeline yields nothing, the empty-result
  branch FAILs. Fails closed in both cases.
- `ci_fail` from inside the function, whose call is followed by `|| true`: the group still exits
  non-zero, as proven for the sibling check in the previous feature.
- Deduplication by `file:line` is required, not cosmetic: `--all-targets` reports one source line
  twice.

## Cost

The group now runs clippy four times: two gate invocations plus two inventory scans (default and the
feature set). Accepted — the inventory must cover every feature set the exception covers, and that is
the finding adversarial testing produced.

## Limitations

SMTC unavailable all session, so Decision-tier by execution and Manual by direct read.
