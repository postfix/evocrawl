# Architecture: Invariant gate hardening

## Fit

Five touch points, all inside the guarantee-reporting layer built by `ci-invariant-gates`. No
crawler, scanner, or protocol code is touched, so the default dependency graph and the shipped
binary are unaffected.

**1. The duplicated graph guard — four copies.** `package_set` is duplicated verbatim in
`tests/{grpcweb_reflect,h2probe,race,v18}_cfg_coverage.rs`. Measured 2026-08-31:

| Fact | Finding |
|---|---|
| Helper body | **byte-identical** in all four — `2de59cc509b51f8f…` |
| Pinned constant `DEFAULT_GRAPH_PACKAGE_SET_SHA256` | **identical** in all four — `5b4342dd…` |
| `package_set_*` tests per file | `v18` **5**, the other three **2** each |

So the helper has *not* drifted, but the copies are already asymmetric in their controls: only `v18`
carries `package_set_fires_on_a_real_added_dependency`, the test that proves the guard is not
vacuous by making `redb` enter through `--features persist`. Three copies pin a hash with no local
proof that the hash can ever change. Nothing enforces either kind of sameness.

**2. The project-wide lint exception.** `scripts/ci-correctness.sh:29` sets
`CLIPPY_EXCEPTION="-A clippy::manual_contains"` and applies it to both clippy invocations, so the
allow is repository-wide. Line 40 records the intent in prose — one known instance at
`src/detect/sarif.rs:171` — but nothing checks that the count stays one. A new instance anywhere
else is silently permitted.

**3. The invisible linkage skip.** `scripts/isolation-gate.sh:65` reports its skipped `ldd` leg with
a bare `echo "(skip ldd: build first …)"` inside the gate's own output. Every other skip in the
system is a named `ci_skip` guarantee that lands in the group tally. This one is not, so the group
reports one fewer skip than actually occurred.

**4. The already-shipped prose fix.** `scripts/ci-invariants.sh` `check_send_monopoly_spec` gained a
prose-violation branch in commit `0a3f8a3`. It is in place and pushed. This feature reviews it; it
does not rebuild it.

**5. The slow local run.** `scripts/ci-correctness.sh` runs the deterministic suite, two of whose
tests shell out to `smtc spec run`. The *classification* problem is already fixed — `classify_spec_output`
in `tests/common/mod.rs` returns `Unavailable` rather than impersonating a violation. What remains is
the **wait**: the daemon self-limits at its 100 000 ms deadline per call, so a cold index costs
roughly 100 s per spec test before the correct verdict is reached.

Two stale artifacts of that fix are also in scope, because they now misinform a reader:
`ci-correctness.sh:46-49` still says "Slice 4 fixes that classification. Until then, a maintainer …
runs this with `SMTC_CLIENT_TIMEOUT_MS=0`", and `03-program-design.md` of the previous feature states
an ordering contradicting its own shipped decision.

## Endpoints

None. This feature adds no runtime surface.

## Data

No tables, collections, or persisted state. The only durable values are two pinned constants that
already exist: the `package_set` digest `5b4342dd…` and the v18 guard baseline commit `b74a11ae`.
Neither changes here.

## Flow

Unchanged in shape — the three groups still run in parallel and report one vocabulary. Four
reporting paths change:

```
ci-invariants.sh
  └─ check_send_monopoly_spec   ← reviewed (already shipped), not rebuilt

ci-correctness.sh
  ├─ clippy ×2 + CLIPPY_EXCEPTION
  │    └─ NEW: pinned-inventory guarantee — the exception must stay exactly one known instance
  └─ deterministic suite
       └─ tests/common/mod.rs: bounded client timeout so an unanswerable spec resolves in seconds

isolation-gate.sh
  └─ ldd leg: bare echo  →  named skipped guarantee, so it lands in the tally

tests/*_cfg_coverage.rs ×4
  └─ NEW: drift guarantee — all four copies of package_set, and the pinned constant, must agree
```

## Constraints

- **The linter caches its warnings.** `cargo clippy` re-emits `manual_contains` only on recompile, so
  an inventory check that simply greps clippy output reports **zero** on a warm target directory and
  looks clean. Any implementation must defeat that cache — this is the single hardest item here and
  Gate 3 must state exactly how.
- **`src/detect/sarif.rs` cannot be edited.** It is one of six always-compiled files the v18 guard
  diffs against baseline `b74a11ae`; touching it trips the guard. So the lint instance itself stays;
  only its *inventory* can be enforced.
- **The drift check must not simply assert four identical files.** The files legitimately differ —
  they cover different cfg features and `v18` carries more tests. Only the shared helper and the
  pinned constant must agree.
- **A skip must stay a skip.** Making the linkage leg visible must not turn a legitimate "binary not
  built yet" into a FAIL; it changes reporting, not severity.
- **Bounding the client timeout must not weaken the gate.** A shorter wait must yield `Unavailable`,
  never `Clean` — an unanswerable spec must never be reported as a passing one.

## External

None. No third-party APIs, no environment variable values. One environment variable *name* is
already read by the harness and is in scope for a changed default: `SMTC_CLIENT_TIMEOUT_MS`.

## Review disposition

- **red-team: not invoked — unavailable.** No `red-team` skill is installed in this environment. The
  plan's uncertainty is concentrated in one place, the clippy warning cache, and it is named above
  as a Gate 3 obligation rather than left implicit. Recorded as a limitation, not as a clean pass.
- Every item except the design-document prose correction has a direct executable witness available,
  and each is closed only by observing the guarantee fail on a planted defect.
