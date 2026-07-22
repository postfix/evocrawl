---
phase: 83
title: "Honest output, safety, determinism & build-side close — OUT-17 + SEC-16 (final) + BUILD-27 (final) + BUILD-28"
author: engineer
responsible: engineer
phase_type: implementation
hard_bar: true
security_relevant: true
design_fork: false
verdict: passed
---

# Phase 83 — SUMMARY

**Phase:** Honest output, safety, determinism & the build-side v14.0 close.
**Requirements:** OUT-17, SEC-16 (final), BUILD-27 (final), BUILD-28.
**Verdict:** ✅ PASSED — all 3 success criteria green (the build-side of SC3; the independent security
review + MILESTONE-AUDIT are the driver's separate co-driver-gated close step, intentionally NOT run
here). Default byte-unchanged (cargo-tree sha256 `a7753795…`, Cargo.lock diff vs HEAD empty, nm
cfg-coverage 4/4 — P83 adds ZERO always-compiled source edits, only test files + the shell gate +
docs); default `cargo test` **375/0** (unchanged); `--features race` **520/0** (+3 vs P82's 517 = the
OUT-17 round-trip suite); `--features race,proto` **539/0**; `--features race,test-bypass --test
sec_regression` FIRES; `bash scripts/banned-dep-gate.sh` passes `race` + `race,proto` and its race
firing control FIRES; clippy `--features race` + `--features race,proto` **0 new** (2 pre-existing:
`inject/budget.rs:56`, `sarif.rs:171`).

**Scope note:** this is the CLOSE phase's build-side. NOT done here (driver's post-83 step): the
independent security-engineer review and `MILESTONE-AUDIT-v14.md`. The build is left READY for that
close — every gate green, byte-unchanged proven, docs refreshed.

## What landed

### 1. OUT-17 — honest race output + §9.3 coverage round-trip (`tests/race_output.rs`, new, race-gated)

The serialization was already plumbed by prior families (`Detector::family_coverage()` inject-gated →
`run_scan` → `ScanReport.family_coverage` → JSON / NDJSON `kind:"family_coverage"` / SARIF
`runs[0].properties["evocrawl/family_coverage"]`; `Finding` serde; SARIF `rule_for` CWE
auto-derivation). P83 proves it END-TO-END for race with a net-free round-trip test (mirrors
`tests/inject_output.rs` / `tests/multistep_output.rs`):

- **`race_findings_and_coverage_render_and_round_trip`** — a synthetic `ScanReport` with the two race
  finding kinds (`race-limit-overrun`/367 Firm, `race-duplicate-resource`/362 Firm, and the Tentative
  balance-TOCTOU leg riding the same `race-duplicate-resource`/362 kind) + a §9.3 coverage table
  exercising EVERY applicable status (`supported`/`degraded`/`policy_blocked`/`unavailable`/
  `not_observed`/`unassessed`). Asserts: **JSON round-trip** (serialize → deserialize → `family_coverage`
  equal, findings kind/cwe/confidence preserved); both families + all six statuses present across
  JSON/NDJSON/SARIF; **`discovery_only` absent** (N/A for race, constraint 7); no format leaks
  `not_present`/`clean`/`840`; **CWE set == {362, 367}** (never 840, never 841); SARIF `version`
  2.1.0 + one auto-derived rule per kind carrying the CWE helpUri; the `Degraded` note declares the
  distinct-connection count **non-observable** (MA-2); the **balance-TOCTOU coverage note states
  `Declared-only` + the `race,proto` composition** honestly.
- **`real_detectors_report_unavailable_before_any_burst`** — the two REAL detectors' `family_coverage()`
  before any run is `unavailable` (honest default, never a false clean). With the nm cfg-coverage gate
  (race symbols absent from the default rlib) this realizes the full "`Unavailable` when race off / no
  candidate" contract.
- **`planted_secret_never_reaches_serialized_output`** — a planted `Set-Cookie: session=…` + email +
  token routed through `redact_evidence` into a finding never survives into JSON/NDJSON/SARIF
  (credential/PII output hygiene, SEC-16 leg).

### 2. SEC-16 (final) + BUILD-27 (final) — `scripts/banned-dep-gate.sh` extended

- A **v14 race section** (after the v12 multistep block): the `--features race` and `--features
  race,proto` graphs (FORK 3 — **NO `race,multistep`**, a combination that does not exist) carry NO
  banned dependency class (`$BANNED`) AND none of the v14 scope-ceiling / supply-chain crates
  (`RACE_EXTRA_BANNED` = `tonic`/`prost-build`/`prost_build`/`protoc`/`libxml`/`serde_yaml`/`serde_yml`/
  `aws-lc-rs`/`aws-lc-sys`/`h2`). Real graphs verified clean (both).
- **`race_synthetic_control`** — a race-specific FIRING control feeding a fabricated `h2`/`tonic`/
  `prost-build` cargo-tree line through the exact `RACE_EXTRA_BANNED` regex: asserts it FIRES (fired:
  `h2`, `prost-build`, `tonic`) and is clean on benign pure-Rust crates (futures/reqwest/quick-xml).
  Runs inline on every gate invocation.
- **Send-monopoly** re-asserted: `sec_regression.rs` green under `--features race`, FIRES under
  `--features race,test-bypass` (`race_burst_body_no_direct_egress` + `review03` + evo/protocol
  controls). **Clippy zero-new** on `--features race` and `--features race,proto` (2 pre-existing:
  `inject/budget.rs:56` unused-mut, `sarif.rs:171` iter-any→contains — I did NOT touch `sarif.rs`, so
  the sarif.rs:171 warning is left as-is per the acceptance).

### 3. BUILD-28 — determinism + release + docs

- **Determinism:** the net-free race suites run green deterministically (pure `RaceContract::verdict`
  / `duplicate_verdict` byte-identical per P80/P82; rendezvous fixtures use LOGICAL arrival/check
  counts, never wall-clock; no scheduler-timed default-gate fixture asserts on `Instant`).
- **Release (musl target IS installed locally):** `cargo build --release --target
  x86_64-unknown-linux-musl` succeeded for **default AND `--features race`**. Both are static-PIE
  (`file` → `static-pie linked`, stripped; `ldd` → `statically linked` — the musl static-PIE pass
  signal). Recorded reproducible sha256:
  - default: `41d3c5436cf477a3ff91579b2366f72a4b4a3c33d13b5829e2c9d197bd89cfb8` (rebuild reproduces it)
  - `--features race`: `5e5c6de478540640e7fc3e11ff1d950eaa279160248add852b4a14d37c7d9385`
  The CI-mandatory reproducible-hash leg (`banned-dep-gate.sh` still documents it CI-only for its own
  scope) is satisfied locally here; CI re-verifies bit-reproducibility across a clean rebuild.
- **Docs:** `README.md` gained a "Race / TOCTOU business-logic detection (v14, `race`)" family section
  (scan-name table, HTTP/1.1-only structural ceiling, `--race-*` + `--allow-destructive`, honest
  coverage lattice, Declared-only balance-TOCTOU story, RoE blockquote with operators-own-residue) +
  a `--race-*` CLI-flags row + the `race = ["inject"]` feature-block line. `docs/ARCHITECTURE.md`
  gained a "v14.0 — Race / TOCTOU business-logic detection" section (burst / pure-verdict / oracles /
  Declared balance / honest coverage / send-monopoly+safety / fidelity+limits) + a Feature-flags
  table row.

## Gate results (every claim a real cargo/shell run at HEAD `fff1e4f` after the P83 edits; TMPDIR on disk)

| Gate | Command | Result |
|------|---------|--------|
| default build | `cargo build` | ✅ clean |
| default `cargo test` | `cargo test` | ✅ **375** / 0 (unchanged — no race logic; race_output is race-gated) |
| race `cargo test` | `cargo test --features race` | ✅ **520** / 0 (+3 vs P82 517 = race_output) |
| race,proto `cargo test` | `cargo test --features race,proto` | ✅ **539** / 0 |
| OUT-17 round-trip (race) | `cargo test --features race --test race_output` | ✅ **3/3** |
| OUT-17 round-trip (race,proto) | `cargo test --features race,proto --test race_output` | ✅ **3/3** |
| duplicate-resource + balance | `cargo test --features race,proto --test race_duplicate_resource` | ✅ **6/6** |
| nm cfg-coverage + byte-proofs | `cargo test --features race --test race_cfg_coverage` | ✅ **4/4** |
| cargo-tree sha | `cargo tree -e no-dev \| sha256sum` | ✅ `a7753795…` |
| Cargo.lock | `git diff --stat HEAD -- Cargo.lock` | ✅ empty |
| banned-dep gate | `bash scripts/banned-dep-gate.sh` | ✅ PASS (race + race,proto clean; race firing control FIRES on h2/tonic/prost-build) |
| sec_regression (green) | `cargo test --features race --test sec_regression` | ✅ green |
| sec_regression FIRES | `cargo test --features race,test-bypass --test sec_regression` | ✅ FAILED (race_burst_body + review03 + evo/protocol controls) |
| clippy race | `cargo clippy --features race` | ✅ 0 new (2 pre-existing: inject/budget.rs:56, sarif.rs:171) |
| clippy race,proto | `cargo clippy --features race,proto` | ✅ 0 new (same 2 pre-existing) |
| musl release default | `cargo build --release --target x86_64-unknown-linux-musl` | ✅ static-PIE, sha `41d3c543…` |
| musl release race | `cargo build --release --features race --target x86_64-unknown-linux-musl` | ✅ static-PIE, sha `5e5c6de4…` |

## Locked-constraint verification

| # | Constraint | Status | Evidence |
|---|-----------|--------|----------|
| 1 | Byte-unchanged default; race composition-only; zero new crate | ✅ | cargo-tree sha `a7753795…`; Cargo.lock empty diff; nm 4/4; P83 has ZERO always-compiled source edits (tests + shell + docs only) |
| 2 | Send-monopoly (one chokepoint; guarded inside harness.rs) | ✅ | sec_regression green under race, FIRES under race,test-bypass; race_burst_body scan intact |
| 3 | Black-box; destructive opt-in | ✅ | family_coverage PolicyBlocked without --allow-destructive (P81/P82 detectors); RoE documents operators own residue |
| 4 | Race honesty (Firm needs reproducible ≥2-of-N + discriminating control) | ✅ | verdicts unchanged (P80/P82); coverage row renders Supported only on a fired hit |
| 5 | FP spine (observable Degraded) | ✅ | race_output asserts Degraded note declares distinct-connection count non-observable |
| 6 | Determinism (verdict + concurrency-proof pure/logical) | ✅ | net-free suites green; pure verdicts byte-identical; rendezvous logical-count; no wall-clock assertion |
| 7 | Coverage lattice reuse (no new status; DiscoveryOnly N/A) | ✅ | race_output asserts all 6 applicable statuses render + discovery_only ABSENT; Unavailable honest default |
| — | Balance-TOCTOU Declared-only / proto-gated composition honest in coverage | ✅ | race_output asserts the balance coverage note states Declared-only + race,proto composition |

## No new design forks

OUT-17/SEC-16/BUILD-27/BUILD-28 realized as designed against the three resolved forks (naive-burst
through the existing chokepoint; reuse-supplied-identities-else-Degraded; `race = ["inject"]`). No new
fork. The banned-dep gate's `--features race,proto` (not `race,multistep`) is exactly FORK 3.

## Files

### New (tests)
- `tests/race_output.rs` — OUT-17 JSON/NDJSON/SARIF round-trip + real-detector Unavailable ground +
  planted-secret output-hygiene (race-gated; 3 tests).

### Modified
- `scripts/banned-dep-gate.sh` — v14 race section (`race` + `race,proto`, NO `race,multistep`; the
  `RACE_EXTRA_BANNED` h2/tonic/prost/protoc/libxml/serde_yaml/aws-lc class) + `race_synthetic_control`
  firing control (runs inline).
- `README.md` — race family section + `--race-*` CLI-flags row + `race = ["inject"]` feature-block line.
- `docs/ARCHITECTURE.md` — "v14.0 — Race / TOCTOU business-logic detection" section + Feature-flags row.

### Planning
- `.planning/phases/83/{CONTEXT,PLAN,SUMMARY}.md`.

## Readiness for the driver's milestone-close

The build is READY for the independent security review + `MILESTONE-AUDIT-v14.md`:
- All 10 v14 requirements implemented across P80–83 (RACE-01..06, OUT-17, SEC-16, BUILD-27, BUILD-28).
- Default byte-unchanged (sha `a7753795…`, Cargo.lock empty, nm 4/4); ONE gated egress; send-monopoly
  green/fires; honest §9.3 lattice; determinism (logical rendezvous, byte-identical verdicts); banned
  crates absent under race + race,proto with a firing control; clippy zero-new; musl static-PIE
  release for default + race with recorded reproducible shas; docs refreshed.
- Nothing left half-done; no stubs; no untracked files swept (`.smtc/memories/*` untouched); no commit
  (driver commits).

## gate_result

```yaml
gate_result:
  phase: 83
  verdict: passed
  criteria:
    SC1_OUT17_findings_and_coverage_serialize_roundtrip: pass
    SC2_SEC16_BUILD27_banned_dep_send_monopoly_hygiene_clippy: pass
    SC3_BUILD28_determinism_release_docs: pass   # build-side; independent review + MILESTONE-AUDIT = driver's step (not run here)
  requirements_status:
    OUT-17: pass
    SEC-16: pass    # final leg (banned-dep + send-monopoly + PII hygiene at close); body-scan P80, redaction P81
    BUILD-27: pass  # final leg (banned-dep gate race + race,proto + firing control); nm+source proof P80
    BUILD-28: pass
  locked_constraints:
    byte_unchanged_default: pass
    send_monopoly: pass
    black_box_destructive_optin: pass
    race_honesty_firm_reproducible: pass
    fp_mode_observable_degraded: pass
    determinism_pure_logical: pass
    coverage_lattice_no_new_status_discoveryonly_na: pass
    balance_toctou_declared_only_proto_gated_honest: pass
  evidence:
    default_tests: 375
    race_tests: 520              # P82 517 + 3 race_output
    race_proto_tests: 539
    race_output_tests: "3/3 (race and race,proto)"
    race_duplicate_resource_race_proto: "6/6"
    race_cfg_coverage: "4/4 (nm 2/2 + cargo-tree sha + source-diff guard)"
    cargo_tree_sha256: a7753795b130fcedf4d01ed4c55d0acccba70f739664c5faa04910406e0c6f34
    cargo_lock_diff_vs_head: empty
    banned_dep_gate: "PASS (race + race,proto clean; race firing control FIRES on h2/tonic/prost-build)"
    sec_regression_green: pass
    sec_regression_fires: "race_burst_body + review03 + evo/protocol controls under race,test-bypass"
    clippy_new: 0                # 2 pre-existing (inject/budget.rs:56, sarif.rs:171)
    determinism: logical-rendezvous-byte-identical-verdict
    musl_release_default_sha256: 41d3c5436cf477a3ff91579b2366f72a4b4a3c33d13b5829e2c9d197bd89cfb8
    musl_release_race_sha256: 5e5c6de478540640e7fc3e11ff1d950eaa279160248add852b4a14d37c7d9385
    musl_static_pie: "both default + race: file=static-pie linked, ldd=statically linked"
  block_triggered: false
  notes: >
    P83 closes the v14.0 build side. OUT-17: a net-free JSON/NDJSON/SARIF round-trip test proves the
    two race finding classes (race-limit-overrun/367, race-duplicate-resource/362 incl. the Tentative
    balance-TOCTOU leg) + the §9.3 race coverage row serialize honestly — every applicable status
    (discovery_only N/A/absent), Degraded keyed on observable proxies with distinct-connection count
    declared non-observable, CWE 362/367 never 840, Unavailable the honest default, balance-TOCTOU
    coverage reflecting its Declared-only/proto-gated composition; a planted secret never survives
    into any format. SEC-16/BUILD-27 final: banned-dep-gate.sh extended for race + race,proto (NO
    race,multistep, FORK 3) with a race firing control that FIRES on h2/tonic/prost-build; send-
    monopoly green/fires; clippy 0 new. BUILD-28: net-free deterministic suite green; musl static-PIE
    release built for default AND --features race with recorded reproducible shas; README +
    ARCHITECTURE refreshed (HTTP/1.1 ceiling, --race-*/--allow-destructive, RoE, honest lattice,
    Declared-only balance story). Default binary byte-unchanged (no always-compiled edits; sha
    a7753795…, Cargo.lock empty, nm 4/4). The independent security review + MILESTONE-AUDIT-v14.md are
    the driver's separate co-driver-gated step — NOT run here; the build is left ready for it.
```
