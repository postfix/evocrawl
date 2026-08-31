# Obligation re-evaluation after the third Gate 4 replan (2026-08-31)

The replan to Gate 4 reset every obligation owned at Gate 4 or later to `open`, clearing receipts.
That is a mechanical consequence of replanning, not a statement that any check went stale.

**What this document is, precisely.** For each obligation below, its subject bytes are unchanged
since the check ran, so the recorded result still describes the exact code under review. This
document is the receipt for restoring those receipts. It is **not** a fresh review, and it must not
be read as one.

| Obligation | Kind | Subject | Bytes |
|---|---|---|---|
| `1c4993d7` | code-review | `scripts/ci-correctness.sh` | unchanged |
| `1d437c20` | adversarial | `tests/common/mod.rs`, `tests/idor_integration.rs` | unchanged |
| `57921dbd` | security | `scripts/ci-invariants.sh`, `scripts/ci-lib.sh` | unchanged |
| `7829404c` | security | `tests/common/mod.rs`, `tests/xss_integration.rs` | unchanged |
| `95308a27` | code-review | `.github/workflows/ci.yml`, `docs/BUILD.md` | unchanged |
| `b2b4af6e` | adversarial | `tests/common/mod.rs` | unchanged |
| `bde67642` | security | `scripts/ci-invariants.sh`, `tests/common/mod.rs` | unchanged |

Each was verified by recomputing the raw-byte SHA-256 of every subject path and comparing it with
the digest recorded in the obligation.

**Excluded.** `6a40b978` (code-review, slice 8) is *not* in this table: its recorded subject for
`scripts/ci-release-shape.sh` no longer matches disk, because that review returned FIX FIRST and the
file was then corrected. A stale-subject obligation cannot honestly be restored, so it was retired
and reopened against the current bytes, and the review was actually re-run — see
`review-slice-8-release-shape.md`.

**Disclosure.** Restoring a receipt from an unchanged subject is a weaker act than re-running the
check. It is recorded here rather than left implicit so a reader can discount it accordingly.
