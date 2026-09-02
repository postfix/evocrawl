# Program Design: Invariant gate hardening

## Files

| File | Change | Why here |
|---|---|---|
| `tests/cfg_coverage_drift.rs` | **new** | The drift guarantee. A test binary, not a shell check, so it runs in the deterministic suite where the four copies already live. |
| `tests/grpcweb_reflect_cfg_coverage.rs` | add 3 controls | Brings the lighter copies up to `v18`'s control set so each can prove its own guard non-vacuous. |
| `tests/h2probe_cfg_coverage.rs` | add 3 controls | Same. |
| `tests/race_cfg_coverage.rs` | add 3 controls | Same. |
| `tests/common/mod.rs` | shared spec runner + bounded wait | **Corrected 2026-09-01.** The original rationale claimed this was the single place the harness reaches `smtc`. It contains zero invocations — it only classifies captured output. It now gains the runner that owns the `Command`, the bounded wait and the classification. |
| `tests/idor_integration.rs` | call the shared runner | Invokes `smtc` directly at line 461 with no timeout; this is one of the two real invocation sites. |
| `tests/xss_integration.rs` | call the shared runner | The other invocation site, line 405, duplicating the first — the same duplication class this feature polices one directory over. |
| `scripts/ci-correctness.sh` | add inventory guarantee; fix stale comment | The lint exception is set here, so its inventory belongs beside it. |
| `scripts/isolation-gate.sh` | named skip | Where the bare `echo` skip lives. |
| `docs/plans/ci-invariant-gates/03-program-design.md` | prose correction | Documentation-only; the shipped decision and its test disagree with the prose. |

`scripts/ci-invariants.sh` is **reviewed, not modified** — commit `0a3f8a3` already changed it.

## Types & signatures

```rust
// tests/cfg_coverage_drift.rs
const COPIES: [&str; 4] = [ /* the four *_cfg_coverage.rs paths */ ];
const EXPECTED_HELPER_SHA256: &str = "2de59cc5...";   // measured 2026-08-31
const EXPECTED_PINNED_CONST: &str = "5b4342dd...";

fn read_copy(path: &str) -> String;
fn extract_helper(src: &str) -> Option<String>;      // brace-balanced `fn package_set(..) { .. }`
fn extract_pinned_const(src: &str) -> Option<String>;

#[test] fn package_set_helper_is_identical_across_all_copies();
#[test] fn pinned_constant_is_identical_across_all_copies();
#[test] fn every_copy_carries_the_vacuity_control();  // names the missing file when it fails
#[test] fn extractor_fires_on_a_mutated_helper();     // firing control, in-memory
```

```rust
// tests/common/mod.rs — a shared runner, because the two call sites each build their own Command
const DEFAULT_SPEC_TIMEOUT_MS: &str = "20000";

fn spec_timeout_ms() -> String;          // SMTC_CLIENT_TIMEOUT_MS wins if already set
pub fn run_send_monopoly_spec() -> SpecOutcome;   // owns Command + bounded wait + classification
```

Both integration files collapse to `common::run_send_monopoly_spec()`, removing the duplicated
invocation. The bound is applied by setting `SMTC_CLIENT_TIMEOUT_MS` on the child, and only when the
caller has not already set it — an explicit operator override must still win.

```sh
# scripts/ci-correctness.sh
check_manual_contains_inventory()   # PASS when exactly one instance at the pinned location
```

## Call stack

```
cargo test --test cfg_coverage_drift
  package_set_helper_is_identical_across_all_copies
    read_copy(each of COPIES) -> extract_helper -> sha256 -> compare to EXPECTED_HELPER_SHA256
  every_copy_carries_the_vacuity_control
    read_copy -> substring search for the control's fn name -> collect missing -> assert empty

bash scripts/ci-correctness.sh
  check_manual_contains_inventory
    touch src/**/*.rs                       # belt-and-braces; measured inert (see below)
    mc_locations_for ""                                 # default features
    mc_locations_for "--features jstier4_qjs,..."       # every set the exception covers
      cargo clippy --all-targets $1 --message-format=json   # WITHOUT -A clippy::manual_contains
      filter code.code == "clippy::manual_contains" -> "file:line"
    sort -u                                 # --all-targets reports one line TWICE (lib + test)
    empty            -> ci_fail  (positive control: a vacuous run cannot pass)
    set != {pinned}  -> ci_fail naming every unexpected location
    otherwise        -> ci_pass

bash scripts/isolation-gate.sh
  ldd leg: binary absent -> emit the shared skip vocabulary (counted) instead of a bare echo

cargo test (deterministic suite)
  classify_spec_output <- run_spec(spec_timeout_ms())    # bounded; Unavailable on expiry
```

### The linter cache — what was assumed, and what was measured

**Corrected 2026-09-01, after building.** The register recorded that clippy reports **zero** on a warm
target directory, and this design was written around defeating that. Measured: a warm re-run with no
source change completed in ~3 s and **still replayed both diagnostics**. The trap does not reproduce
as described.

Code review then removed the `touch` entirely and a planted instance was still caught. So the
mechanism this section originally justified is **not load-bearing**. What makes the check trustworthy:

1. clippy recompiles when source **content** changes — exactly when a new instance appears;
2. the **empty-result branch FAILs**, so a vacuous run cannot go green. This is a positive control:
   the check must SEE the known instance to pass.

`touch` is kept as cheap belt-and-braces for a host whose cargo decides freshness on mtime. It
changes mtime, not content, so it cannot trip the v18 source-diff guard.

### Scope must match the exception

Adversarial testing found the first implementation scanned only default features while the blanket
`-A` covers **both** clippy invocations. An instance behind `#[cfg(feature = "perf-alloc")]` passed.
The inventory scans every feature set the exception covers and unions the results.

## Test plan

| Test | Asserts |
|---|---|
| `package_set_helper_is_identical_across_all_copies` | all four extracted helper bodies hash to `EXPECTED_HELPER_SHA256` |
| `pinned_constant_is_identical_across_all_copies` | all four pin `5b4342dd…` |
| `every_copy_carries_the_vacuity_control` | each copy contains `package_set_fires_on_a_real_added_dependency`; failure names the file |
| `extractor_fires_on_a_mutated_helper` | a helper with one character changed produces a different digest — proves the comparison is live |
| `spec_timeout_is_bounded_by_default` | `spec_timeout_ms()` returns 20 000 with no env set |
| `spec_timeout_env_override_is_honoured` | `SMTC_CLIENT_TIMEOUT_MS=0` disables the client bound |
| `spec_expiry_is_unavailable_not_clean` | an expired call classifies `Unavailable`, never `Clean` |
| shell: inventory firing control | a planted second instance makes the guarantee FAIL and name the file |
| shell: linkage skip counted | with no binary built, the group tally shows the skip |
| shell: linkage FAIL preserved | a dynamically-linked binary still FAILs rather than skipping |

## Invariants & spec dispositions

- **"All four copies of `package_set` and its pinned constant agree."** `spec-authoring`
  **not authored — tool unavailable.** A spec must be validated with `smtc spec run` against unsafe
  and safe roots; the daemon self-limits at its 100 000 ms deadline and returned
  `error [timeout] … daemon_reused=false` on a fresh daemon (verified 2026-09-01), so no spec can be
  validated today. Enforced instead by `tests/cfg_coverage_drift.rs`, which is executable in the
  deterministic suite and carries its own firing control. Revisit when the daemon answers.
- **"`clippy::manual_contains` stays exactly one instance at the pinned location."** `spec-authoring`
  **not authored — wrong instrument.** This is a linter-diagnostic inventory, not a source-structure
  rule; the authoritative source is clippy's own JSON output. Enforced by
  `check_manual_contains_inventory`.
- **"An unavailable spec is never reported as clean."** Existing check owns it —
  `classify_spec_output` plus the `SpecOutcome` tests shipped by the previous feature. This feature
  only bounds how long it waits.
- **Reporting-vocabulary invariants** (a skip is counted; a FAIL stays a FAIL) are shell behaviour,
  not code structure. No spec; each has a firing control in the table above.

## Security model

**Trigger:** this changes a security control — the reporting path for send-monopoly, the rule that
all HTTP egress leaves through one gated chokepoint.

- **Scope.** `scripts/ci-{invariants,correctness}.sh`, `scripts/isolation-gate.sh`,
  `tests/common/mod.rs`, `tests/idor_integration.rs`, `tests/xss_integration.rs`, and the four
  `*_cfg_coverage.rs` copies. The two integration files are in scope as of the 2026-09-01 correction:
  they are the real `smtc` invocation sites.
- **Entry points.** The CI workflow invoking the three group scripts; a maintainer running them
  locally.
- **Trust boundary.** The one that matters: **tool output → security verdict**. `smtc`, `cargo tree`,
  `cargo clippy` and `ldd` emit text that is parsed into a pass/fail/skip judgement about a security
  invariant. Text is data; a parser that misreads it produces a false verdict.
- **Asset.** The truthfulness of the release verdict.

| ID | Property | Mechanism | Severity | Mitigation | Audit check |
|---|---|---|---|---|---|
| T1 | Noninterference | Tool phrases a finding so the classifier reads it as clean or unavailable | high | Prose-violation branch shipped in `0a3f8a3`; every count scanned | Re-run the six classification probes against current bytes |
| T2 | Availability→integrity | **Introduced here.** The new client bound cuts short a spec that *would* have answered, so a real violation is never surfaced | medium | Bound set well above a warm answer; expiry yields a *counted, named* SKIPPED, never PASS | Time a warm run; assert it answers inside the bound and that expiry classifies `Unavailable` |
| T3 | Capability | The drift guarantee compares nothing and silently passes | medium | `extractor_fires_on_a_mutated_helper` | Run the firing control |
| T4 | Capability | The lint inventory reads clippy's cache and always reports zero | medium | Sources touched to force re-emission | Plant a second instance; the guarantee must FAIL |
| T5 | Integrity | **Introduced here.** Making the linkage skip visible turns a real dynamic-link FAIL into a skip | medium | Skip only when the binary is *absent*; presence still asserts | Point the gate at a dynamically-linked binary; must FAIL |

- **Limitations.** No structural or taint analysis was possible (daemon deadline), so this model rests
  on direct reads and executions — Manual and Decision tier, not structural. No red-team pass: the
  skill is not installed here.
- **Accepted risk.** The `manual_contains` instance at `src/detect/sarif.rs:171` stays, because that
  file is one of six the v18 guard diffs against baseline `b74a11ae`. Owner: project maintainer.
  Rationale: removing it trips a stronger guard; the inventory bounds the exposure to exactly this
  one known location.

## Least confident decisions

1. **Pinning `EXPECTED_HELPER_SHA256` as a literal.** It makes the drift test fail on any legitimate
   edit to the helper, forcing a deliberate re-pin. That is the point, but it is friction; the
   alternative — compare the four to each other without a pin — permits all four drifting together.
   Chosen: pin, because "all four wrong identically" is the failure mode a pure cross-comparison
   cannot see.
2. **`touch` over a cold target dir.** Cheaper, and correct only while `src/` remains a single crate.
   If the crate is ever split, this silently under-checks.
3. **20 000 ms as the bound.** Chosen to be far above a warm answer and far below the daemon's
   100 000 ms self-limit. Unvalidated against a warm index, because the index has not been warm in
   this session.
4. **Adding controls to three test files rather than extracting a shared helper.** Extraction would
   remove the duplication the drift test exists to police, but the four files are separate test
   binaries with no shared module today; introducing one is a larger change than this feature's scope.
5. **Reviewing rather than reverting `0a3f8a3`.** If the review returns FIX FIRST, the correction
   lands as a slice here rather than as a revert.
