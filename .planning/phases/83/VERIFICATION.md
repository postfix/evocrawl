# Phase 83 — VERIFICATION

Independent QA gate (verifier ≠ build agent). Every claim below is grounded in a real command
run at HEAD `fff1e4f` (P82 commit) with the uncommitted P83 edits on disk (`TMPDIR` on disk at
`/var/tmp/evocrawl_qa83`). The build agent's self-reported `passed` was NOT trusted — all gates
were re-run and all cited source/docs re-read. Scope note: the independent security-engineer
review + `MILESTONE-AUDIT-v14.md` are the DRIVER's separate close step and were correctly NOT run
here (nor by the build agent).

## Gate runs (re-executed by QA)

| Gate | Command | Result |
|------|---------|--------|
| default build | `cargo build` | ✅ clean |
| default tests | `cargo test` | ✅ **375 passed / 0 failed** (QA-summed via awk over `test result:` lines) |
| race tests | `cargo test --features race` | ✅ **520 passed / 0 failed** (QA-summed; +3 vs P82 517 = `race_output`) |
| race,proto tests | `cargo test --features race,proto` | ✅ **539 passed / 0 failed** (QA-summed) |
| OUT-17 round-trip (race) | `cargo test --features race --test race_output` | ✅ **3/3** (round-trip + Unavailable ground + planted-secret hygiene) |
| OUT-17 round-trip (race,proto) | `cargo test --features race,proto --test race_output` | ✅ **3/3** |
| nm cfg-coverage + byte-proofs | `cargo test --features race --test race_cfg_coverage` | ✅ **4/4** |
| sec_regression (green) | `cargo test --features race --test sec_regression` | ✅ **9/9** (controls dead, not FP) |
| sec_regression FIRES | `cargo test --features race,test-bypass --test sec_regression` | ✅ **4 FAILED**: `race_burst_body_no_direct_egress` + `review03…` + `evo…` + `protocol…` (send-monopoly enforced) |
| banned-dep gate | `bash scripts/banned-dep-gate.sh` | ✅ **PASS** (exit 0); race + race,proto clean; race firing control FIRES on h2/prost-build/tonic |
| cargo-tree default sha | `cargo tree -e no-dev \| sha256sum` | ✅ `a7753795b130fcedf4d01ed4c55d0acccba70f739664c5faa04910406e0c6f34` (re-derived, MATCH) |
| Cargo.lock diff vs HEAD | `git diff HEAD -- Cargo.lock` | ✅ **0 lines** → zero new crates |
| clippy race | `cargo clippy --features race` | ✅ **0 new** — only 2 warnings, both pre-existing (`src/detect/inject/budget.rs:56`, `src/detect/sarif.rs:171`) |
| clippy race,proto | `cargo clippy --features race,proto` | ✅ **0 new** (same 2 pre-existing) |
| musl release default | `cargo build --release --target x86_64-unknown-linux-musl` | ✅ static-pie, ldd `statically linked`, sha `41d3c5436cf477a3ff91579b2366f72a4b4a3c33d13b5829e2c9d197bd89cfb8` (MATCH) |
| musl release race | `cargo build --release --features race --target x86_64-unknown-linux-musl` | ✅ static-pie, ldd `statically linked`, sha `5e5c6de478540640e7fc3e11ff1d950eaa279160248add852b4a14d37c7d9385` (MATCH) |

## Per-criterion verdict

### SC1 — OUT-17: race finding classes + §9.3 coverage row serialize (round-trip) across JSON/NDJSON/SARIF 2.1.0; Unavailable when race off — ✅ PASS

`tests/race_output.rs` (new, `#![cfg(feature = "race")]`, 3 tests) is a REAL round-trip suite,
re-read in full (lines 1–330):

- **`race_findings_and_coverage_render_and_round_trip`** — builds a synthetic `ScanReport` with
  BOTH race finding kinds (`race-limit-overrun`/367 Firm, `race-duplicate-resource`/362 Firm +
  the Tentative balance-TOCTOU leg riding the same 362 kind) and a §9.3 table exercising all six
  applicable statuses. Asserts a GENUINE round-trip: `serde_json::from_str::<ScanReport>(&json)`
  then `assert_eq!(back.family_coverage, report.family_coverage)` byte-for-byte, plus per-finding
  kind/cwe/confidence preserved. Both families present in JSON + NDJSON. Every applicable status
  (`supported`/`degraded`/`policy_blocked`/`unavailable`/`not_observed`/`unassessed`) present in
  NDJSON **and** SARIF `runs[0].properties["evocrawl/family_coverage"]`; **`discovery_only` ABSENT**
  (N/A for race, asserted in both NDJSON records and SARIF). No blob leaks `not_present`/`"clean"`/
  `840`. **CWE set asserted exactly `{362, 367}`**, `assert!(!cwes.contains(&840))`. SARIF
  `version == "2.1.0"` with one auto-derived rule per kind carrying the correct
  `cwe.mitre.org/.../{cwe}.html` helpUri. **Degraded note declares distinct-connection count
  `non-observable`** (asserted `nd.contains("non-observable")`), keyed on the observable proxies
  (`< K supplied identities` / `--rate-limit`). **Balance-TOCTOU note** asserted in all three
  formats to state `Declared-only` + the `race,proto` proto-gated composition.
- **`real_detectors_report_unavailable_before_any_burst`** — the two REAL detectors
  (`RaceLimitOverrunDetector`, `RaceDuplicateResourceDetector`) `.family_coverage()` before any run
  serializes to `status == "unavailable"`, never `not_present`/`clean`. Combined with the nm gate
  (race symbols absent from the DEFAULT rlib, 4/4) this realizes "Unavailable when race off".
- **`planted_secret_never_reaches_serialized_output`** — a planted `Set-Cookie: session=…` + email +
  token routed through `redact_evidence` into a finding; asserts `REDACTED` fires and the secret/
  PII/token never survive into JSON/NDJSON/SARIF (SEC-16 output-hygiene leg).

Evidence: 3/3 under `--features race` AND `--features race,proto`; folded into 520 / 539 totals.

### SC2 — SEC-16 (final) + BUILD-27 (final): banned-dep gate (race, race,proto; no race,multistep) + firing control + send-monopoly + PII hygiene + clippy zero-new — ✅ PASS

- **`scripts/banned-dep-gate.sh`** (re-read + re-run, exit 0): the v14 section (lines 176–226)
  loops **`for f in race race,proto`** — `race,multistep` is explicitly EXCLUDED per FORK 3 (a
  combination that does not exist), documented in the header + OK line. Both graphs verified to
  carry no banned CLASS (`$BANNED`) and none of `RACE_EXTRA_BANNED`
  (`tonic|prost-build|prost_build|protoc|libxml|serde_yaml|serde_yml|aws-lc-rs|aws-lc-sys|h2`).
- **`race_synthetic_control`** (FIRING control, runs inline every invocation): a fabricated
  `h2`/`tonic`/`prost-build` cargo-tree fragment fed through the exact `RACE_EXTRA_BANNED` regex —
  observed output `(fired) h2 / prost-build / tonic`, and clean on benign `futures/reqwest/quick-xml`.
  The gate genuinely fires, not a no-op.
- **Independent cargo-tree confirmation:** `cargo tree -e no-dev --features race` and
  `--features race,proto` grepped for the full banned set → ZERO hits (empty output both).
- **Send-monopoly:** green under `--features race` (9/9, dead controls not FP); FIRES under
  `--features race,test-bypass` — 4 FAILED incl. `race_burst_body_no_direct_egress` (the race body
  no-direct-egress scan) + review03/evo/protocol scans.
- **Credential/PII hygiene:** `planted_secret_never_reaches_serialized_output` (SC1) covers the
  output leg — no planted secret/PII/token in any format.
- **Clippy zero-new:** `--features race` and `--features race,proto` each surface EXACTLY the 2
  pre-existing warnings (`src/detect/inject/budget.rs:56` unused-mut, `src/detect/sarif.rs:171`
  iter-any→contains). Neither is a P83 file. **0 new.**

### SC3 (build-side) — BUILD-28: net-free deterministic suite + musl static-PIE release + docs — ✅ PASS

- **Determinism / net-free:** the entire race suite runs net-free in ~13s (no network). The P83
  addition `race_output.rs` is pure serialization (no `Instant`, no wall-clock). The rendezvous
  fixtures (P80–82, previously QA-verified in phase 82) use LOGICAL arrival/check counts
  (`AtomicUsize`+`watch`), never wall-clock; pure `RaceContract::verdict`/`duplicate_verdict` are
  byte-identical over recorded outcome vectors. No scheduler-timed default-gate assertion.
- **musl static-PIE release (target IS installed):** built default AND `--features race`. `file`
  → `ELF … static-pie linked … stripped`; `ldd` → `statically linked` (the musl static-PIE pass
  signal). Re-derived shas MATCH the recorded values EXACTLY: default
  `41d3c5436cf477a3ff91579b2366f72a4b4a3c33d13b5829e2c9d197bd89cfb8`, race
  `5e5c6de478540640e7fc3e11ff1d950eaa279160248add852b4a14d37c7d9385`. (Note: both builds were
  incremental/cached — `Finished` in <0.2s — so this verifies the recorded artifacts are genuine
  and their shas match; a clean-rebuild bit-reproducibility re-check remains CI's mandated leg, as
  the gate script + SUMMARY document. Not a gap: the shas match the recorded values.)
- **Docs (re-read diffs):** `README.md` gained a full "Race / TOCTOU business-logic detection (v14,
  `race`)" section — HTTP/1.1-only structural ceiling, `--race-k/-rounds/-margin` + `--allow-
  destructive`, honest coverage lattice (all statuses, `discovery_only` N/A), Declared-only
  balance-TOCTOU story, an RoE blockquote stating "operators own destructive residue", plus a
  `--race-*` CLI-flags row + the `race = ["inject"]` feature-block line. `docs/ARCHITECTURE.md`
  gained a "v14.0 — Race / TOCTOU business-logic detection" section covering burst / reserved
  budget / pure verdict / oracles / Declared balance / honest coverage / send-monopoly + safety /
  byte-unchanged proofs. Substantial, not stubs.

## Byte-unchanged default (BUILD-27, re-verified independently)

- **P83 touched ZERO always-compiled source.** `git status --porcelain`: `M README.md`,
  `M docs/ARCHITECTURE.md`, `M scripts/banned-dep-gate.sh`; untracked `.planning/phases/83/`,
  `tests/race_output.rs`, `.smtc/memories/architect-v14-kickoff.md`. `git diff HEAD --name-only |
  grep '\.rs$'` → NONE tracked. The only `.rs` added is the untracked, `race`-gated test file.
- **cargo-tree sha** re-derived == `a7753795…c6f34` (MATCH the recorded value).
- **Cargo.lock diff vs HEAD is empty** (0 lines) → zero new crates.
- **nm cfg-coverage 4/4** — race symbols absent from the default rlib, present in the race rlib,
  source-diff guard passes.
- **default `cargo test` 375** unchanged vs P82.

## Requirement status

| REQ | Status | Basis |
|-----|--------|-------|
| OUT-17 | ✅ pass | `tests/race_output.rs` proves both race finding classes + the §9.3 coverage row serialize with a real JSON round-trip across JSON/NDJSON/SARIF 2.1.0; all applicable statuses (discovery_only N/A/absent); Degraded keyed on observable proxies (distinct-connection non-observable); CWE {362,367} never 840; Unavailable when race off (real-detector + nm gate). 3/3 race + 3/3 race,proto. |
| SEC-16 | ✅ pass (final leg) | banned-dep gate race+race,proto clean + FIRING control fires on h2/tonic/prost; send-monopoly green(race)/fires(race,test-bypass incl. race_burst_body); planted-secret output hygiene. |
| BUILD-27 | ✅ pass (final leg) | banned-dep gate extended for race + race,proto (NO race,multistep, FORK 3) with a firing control; byte-unchanged default (sha a7753795…, Cargo.lock empty, nm 4/4, zero always-compiled source edits). |
| BUILD-28 | ✅ pass | net-free deterministic suite (logical rendezvous, pure verdicts, race_output pure serialization); musl static-PIE release for default + race (ldd statically linked; shas 41d3c543… / 5e5c6de4… match recorded); README + ARCHITECTURE refreshed with the race family. |

## Locked-invariant verification

| Invariant | Status | Evidence |
|-----------|--------|----------|
| Default binary byte-unchanged; race off-by-default; zero new crates | ✅ | cargo-tree sha `a7753795…` re-derived; Cargo.lock diff empty; nm 4/4; P83 ZERO always-compiled source edits (test + shell + docs only); default 375 unchanged |
| ONE gated egress; send-monopoly fires under test-bypass | ✅ | `race_burst_body_no_direct_egress` + review03/evo/protocol FAIL under `race,test-bypass` (4 failed); green (9/9) under `race` |
| Black-box; destructive opt-in | ✅ | coverage table renders `policy_blocked` "blocked without --allow-destructive"; RoE documents operators own residue |
| Race honesty (Firm reproducible ≥2-of-N) | ✅ | verdicts unchanged (P80/P82); Supported note requires a fired reproducible hit |
| FP spine (observable Degraded) | ✅ | race_output asserts Degraded note declares distinct-connection count non-observable |
| Determinism (pure/logical) | ✅ | net-free suites green; race_output pure serialization; logical rendezvous; no wall-clock assertion |
| Coverage lattice reuse (no new status; DiscoveryOnly N/A) | ✅ | all six applicable statuses render; `discovery_only` ABSENT (NDJSON + SARIF); Unavailable honest default |
| Balance-TOCTOU Declared-only / proto-gated honest in coverage | ✅ | race_output asserts the balance note states `Declared-only` + `race,proto` in all three formats |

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
    SEC-16: pass
    BUILD-27: pass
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
    race_tests: 520
    race_proto_tests: 539
    race_output_tests: "3/3 (race and race,proto)"
    race_cfg_coverage: "4/4"
    cargo_tree_sha256: a7753795b130fcedf4d01ed4c55d0acccba70f739664c5faa04910406e0c6f34
    cargo_lock_diff_vs_head: empty
    p83_always_compiled_source_edits: 0    # only tests/race_output.rs (untracked, race-gated) + shell + docs
    banned_dep_gate: "PASS (race + race,proto clean; race firing control FIRES on h2/prost-build/tonic; race,multistep excluded per FORK 3)"
    sec_regression_green: "9/9 (--features race)"
    sec_regression_fires: "4 FAILED under race,test-bypass (race_burst_body + review03 + evo + protocol)"
    clippy_new: 0    # 2 pre-existing (inject/budget.rs:56, sarif.rs:171)
    determinism: logical-rendezvous-byte-identical-verdict + race_output pure serialization
    musl_release_default_sha256: 41d3c5436cf477a3ff91579b2366f72a4b4a3c33d13b5829e2c9d197bd89cfb8   # MATCH recorded
    musl_release_race_sha256: 5e5c6de478540640e7fc3e11ff1d950eaa279160248add852b4a14d37c7d9385   # MATCH recorded
    musl_static_pie: "both default + race: file=static-pie linked, ldd=statically linked (target installed, verified locally)"
  block_triggered: false
  independent_verifier: Phase83Verifier
  notes: >
    Independent QA re-ran every gate (did NOT trust the build agent's self-report). Default 375 /
    race 520 / race,proto 539 / 0 fail confirmed by awk-summing real cargo output. OUT-17 3/3 in
    both compositions: tests/race_output.rs is a genuine serialize->deserialize->assert_eq round-trip
    across JSON/NDJSON/SARIF 2.1.0 for both race finding kinds (race-limit-overrun/367,
    race-duplicate-resource/362 incl. the Tentative balance-TOCTOU leg); every applicable §9.3 status
    renders, discovery_only is N/A/absent, Degraded declares distinct-connection count non-observable,
    CWE set exactly {362,367} never 840, Unavailable the honest default; a planted secret never
    survives into any format. SEC-16/BUILD-27 final: banned-dep-gate.sh PASSES race + race,proto
    (NO race,multistep per FORK 3) with a firing control that FIRES on h2/tonic/prost-build;
    independent cargo tree confirms zero banned crates; send-monopoly green(race)/fires(race,
    test-bypass incl race_burst_body); clippy 0 new (2 pre-existing). BUILD-28: net-free deterministic
    suite green; musl static-PIE release built for default AND race with shas MATCHING recorded
    (41d3c543… / 5e5c6de4…), ldd statically linked; README + ARCHITECTURE refreshed with the full
    race family (HTTP/1.1 ceiling, --race-*/--allow-destructive, honest lattice, Declared-only
    balance, RoE operators-own-residue). Byte-unchanged proven three ways: cargo-tree sha256 re-derived
    == a7753795…, Cargo.lock diff empty, nm 4/4; git confirms P83 made ZERO always-compiled .rs edits
    (only untracked race-gated test + shell gate + docs). Musl builds were incremental/cached so
    shas verified against recorded values (clean-rebuild bit-reproducibility remains CI's documented
    leg). The independent security review + MILESTONE-AUDIT-v14.md are the driver's separate step,
    correctly NOT run here. NO GAPS.
```
