---
author: security-engineer
responsible: security-engineer
milestone: v14.0
phase: milestone-close
status: complete
parent_artifacts:
  - .planning/REQUIREMENTS.md
  - .planning/ROADMAP.md
  - .planning/phases/80..83/SUMMARY.md
  - .planning/SECURITY-REVIEW-v13.md
---

# Security Review: EvoCrawl v14.0 — Concurrent-burst race / TOCTOU detection

**Verdict: PASSED** — no Critical/High/Medium findings. 2 Informational (RoE residue + static-guard
completeness, both non-blocking). Reviewed at HEAD `fff4bf7`.

> **Provenance note.** Unlike v13 (in-band by the driver), this review was performed by an
> **independent security-engineer subagent (`SecurityReviewV14`)** that did NOT build the feature,
> against the real code + a fresh security test battery run at HEAD `fff4bf7` — an actual
> second-pair-of-eyes pass. Grading is at **HIGH confidence** (source + reproduced test/gate
> evidence, cited inline). `cargo` is authoritative; no claim rests on the phase SUMMARYs alone.

## Scope

v14.0 adds an **off-by-default `race` feature** (`race = ["inject"]`, Cargo.toml:243) that performs
concurrent-burst race/TOCTOU detection. Reviewed surface (phases 80–83):

- Burst primitive: `Harness::race_burst` (`src/detect/harness.rs:1227`) — K concurrent sends via
  `futures::future::join_all`, ALL through the existing private `inject_as_gated` 7-gate chain.
- Race substrate `src/detect/race/**`: `contract.rs` (pure `RaceContract::verdict` / `duplicate_verdict`),
  `limit_overrun.rs` (CWE-367 oracle), `duplicate_resource.rs` (CWE-362 oracle + Declared-only
  balance-TOCTOU leg), `budget.rs`/`reserved.rs` (reserved partition), `knobs.rs` (clamps),
  `redact.rs` (PII/secret scrubber), `coverage.rs` (§9.3 honest lattice), `candidate.rs`, `mod.rs`.
- CLI: `--race-k` / `--race-rounds` / `--race-margin` (`src/cli.rs:664-674`, `src/main.rs:344-1032`).
- Output: race finding classes + §9.3 coverage across JSON/NDJSON/SARIF; `scripts/banned-dep-gate.sh`
  extended (lines 176-226).

## Methodology

Read the discipline (`skill://anvil-security-review`, noninterference/taint lens), the v13 baseline,
and the relevant source. Enumerated the v14 trust boundaries (a NEW concurrent egress path, a shared
mutable budget, a response-body → finding-evidence → serialized-output flow, a declared-invariant
source) and traced each source→sink for a missing sanitizer. Reproduced the load-bearing evidence at
HEAD: the race suite, the send-monopoly firing controls under `race,test-bypass`, the banned-dep
gate + its negative/synthetic firing controls, and the keystone `cargo tree` sha.

## Findings

**No Critical, High, or Medium findings.** The `race` feature adds concurrent, gated, honest
race/TOCTOU detection with no second egress door and no erosion of any shipped safety invariant.

### Security invariants — all upheld (evidence at HEAD fff4bf7)

1. **Send monopoly / one gated egress (ENGINE-02 / SEC-16(a)) — UPHELD.** `race_burst` issues no
   HTTP directly: its warming reads and its K burst branches BOTH call the private
   `inject_as_gated(pick(i), …, Some(race_budget))` (`harness.rs:1266,1280`) — the identical
   scope→method→destructive→budget→rate→build→send chain (`harness.rs:429-473`) every other door
   uses. `join_all` drives K borrows of `&self` inside one future (no task spawn, no new client). No
   `src/detect/race/**` file reaches an HTTP client: the only `reqwest::Client::new()` token is the
   `#[cfg(test-bypass)]` `_race_bypass_direct_send` control (`race/mod.rs:64`). **Reproduced:** the
   recursive `review03_send_monopoly` scan covers `src/detect/race/**` path-aware (sec_regression.rs:318-395,
   incl. the per-module `_race_bypass_direct_send` presence check), and the harness-exempt
   `race_burst_body_no_direct_egress` body-scan (sec_regression.rs:440-514) guards the method. Under
   `--features race,test-bypass` BOTH FIRE (observed FAIL on the injected controls, incl.
   `src/detect/race/mod.rs:65` and the in-`race_burst` `reqwest::Client::new()`), proving neither is
   vacuous; clean without bypass.

2. **Destructive safety / opt-in burst (RACE-06 / SEC-04) — UPHELD.** Two independent layers.
   (a) The oracles early-return `PolicyBlocked` with NO burst when `!allow_destructive`
   (`limit_overrun.rs:238-241`, `duplicate_resource.rs` mirror) — the burst candidates are all
   state-changing methods, so no request leaves. (b) Even if reached, `inject_as_gated` gate 2 denies
   POST/PUT/PATCH/DELETE without `allow_destructive` (`harness.rs:437-444`, `enforce_method_gate=true`
   for both warm and burst). **Reproduced:** `destructive_post_blocked_without_allow_destructive`
   (race_burst.rs:231, race_limit_overrun.rs:368, race_duplicate_resource.rs:259) all pass. RoE
   honesty (operators own residue) is documented in the module headers — see Info-01.

3. **Concurrency / budget non-starvation (RACE-06 / MI-4) — UPHELD.** The burst + warming meter a
   RESERVED `EnumBudget` partition (`RaceFamilyPartition`, `budget.rs`) passed by reference to gate 4
   as `metered` (`harness.rs:454-457`) — they can NEVER decrement the shared `ScanConfig::budget` the
   XSS/IDOR/injection oracles spend. Budget spend is lock-free `fetch_update(AcqRel, Acquire)`
   (`harness.rs:349-353`) — no data race; neutral `BudgetExhausted` on empty. `Harness` is
   `Arc`-shared and borrowed (`&self`) across the join_all branches with no interior-mutable egress
   state, so the concurrent burst is Send-safe. **Reproduced:**
   `burst_and_warming_meter_reserved_budget_not_detect` (race_burst.rs:204, asserts shared detect
   budget UNTOUCHED, l.215-219) and `rate_limit_degraded_and_no_stall` (race_limit_overrun.rs:389)
   pass.

4. **Credential / PII hygiene (SEC-16 / MA-5) — UPHELD.** `redact.rs` scrubs (case-insensitive)
   `Set-Cookie`/`cookie`/session/token/`access_token`/`refresh_token`/csrf/auth/password/secret/api-key
   families, `Bearer <token>`, and email-shaped substrings, bounded to 200 chars
   (`redact.rs:23-55`). Both oracles pipe every body snippet through `redact_evidence` before it
   enters `evidence`. **Reproduced:** end-to-end `redaction_firing_test` (race_limit_overrun.rs:456)
   — a live fixture echoes `S3cr3tSess10nV4lue`+`alice@example.com`, a Firm finding is emitted, and
   its evidence contains `REDACTED` but neither the secret nor PII. Output leg
   `planted_secret_never_reaches_serialized_output` (race_output.rs:307) asserts a planted
   secret/cookie/email/token survives into NONE of JSON/NDJSON/SARIF.

5. **Honesty / no-overclaim (OUT-17 / MA-2 / RACE-04) — UPHELD.** `race_burst_degraded`
   (`coverage.rs:29`) keys `Degraded` ONLY on observable proxies (`identity_count < k` OR
   `rate_limited`); the actual distinct-connection count is declared NON-observable (reqwest exposes
   no connection-reuse introspection) and is deliberately NOT a parameter — keying on it would tempt
   a socket-introspection second egress. CWE ∈ {367, 362}, NEVER 840 (`CWE_RACE=362`
   duplicate_resource.rs:70; KIND_CWE `race_output.rs:38`). Before any burst the real detectors
   report honest `Unavailable`, never `clean`/`not_present` (`real_detectors_report_unavailable_before_any_burst`,
   race_output.rs:290). Balance-TOCTOU is **Declared-only**: `matching_balance` returns `None` when
   `balance_decls` is empty, population is `#[cfg(feature="proto")]` and accepts ONLY
   `InvariantSource::Declared`+`NumericBounds` (never SpecDerived/inferred), and the leg is ALWAYS
   `Tentative`, never Firm (`duplicate_resource.rs:228-246,443-456`). Anti-inference unit control
   `no_balance_decl_means_no_balance_match` (duplicate_resource.rs:573) passes.

6. **Supply chain (BUILD-27 / SEC-16) — UPHELD.** `race` + `race,proto` graphs carry no banned CLASS
   and none of `tonic`/`prost-build`/`protoc`/`libxml`/`serde_yaml`/`serde_yml`/`aws-lc-rs`/
   `aws-lc-sys`/`h2` (banned-dep-gate.sh:184-201). Zero new crates (`futures` already
   direct+default). **Reproduced:** bare gate PASS on all graphs; the v14 `race_synthetic_control`
   FIRES on a fabricated `h2`/`tonic`/`prost` line (clean on futures/reqwest/quick-xml); the
   `--negative-control` FIRES on `redb` via `--features persist`. Default keystone
   `cargo tree -e no-dev` sha256 == `a7753795b130fcedf4d01ed4c55d0acccba70f739664c5faa04910406e0c6f34`
   (byte-unchanged vs v10–v13). The whole race surface is `#[cfg(feature="race")]` and clamps are
   pinned (`RACE_K_CAP=30`, `RACE_ROUNDS_FLOOR=2`, margin floor 1; knobs.rs) — a bounded burst.

### Test evidence summary (reproduced at HEAD fff4bf7)

- `cargo test --features race` → **520 passed / 0 failed** (incl. race_burst 5, race_limit_overrun 9,
  race_duplicate_resource 4, race_output 3, race_cfg_coverage 4).
- `cargo test --features race,test-bypass --test sec_regression` → the 4 send-monopoly scans FAIL as
  designed (controls FIRE), incl. `race_burst_body_no_direct_egress` + `review03…detect` catching
  `src/detect/race/mod.rs:65`.
- `scripts/banned-dep-gate.sh` (bare + `--negative-control`) → PASS; both firing controls fire.

### Info-01 (RoE residue, non-blocking) — the burst genuinely mutates target state

By design the confirmed race families (`race-limit-overrun`, `race-duplicate-resource`) succeed by
issuing K concurrent STATE-CHANGING sends (creates / redemptions) — a Firm verdict means the target
actually over-redeemed or created duplicate resources. Residue on the target is real and
operator-owned. This is correctly gated behind `--allow-destructive` (blocked otherwise, Info #2) and
bounded (`k ≤ 30`, budget-metered), and the module headers document the RoE contract. Non-security-
regression, but operators must be aware the burst is not read-safe when enabled. Disposition:
**accepted / documented** (this is the intended, gated capability, not a defect).

### Info-02 (static-guard completeness, non-blocking) — token-literal send-monopoly scans

The `race_burst` body-scan and the recursive detect scan are **text/brace/token-literal** greps (the
deterministic companions to the SMTC send-monopoly spec, per their own doc comments), not AST
dataflow. They catch a literal `reqwest::Client`/`TcpStream`/`.connect(`/`.send(`/`.execute(` token,
but a hypothetical second egress introduced as a NEW private helper inside `harness.rs` (the
send-monopoly's trust root, which is scan-exempt) and called by name from `race_burst` would not be
caught by either scan. This is a pre-existing property of all the grep-style guards in this repo, not
new to v14, and the risk lives entirely inside the already-trusted sender. Disposition: **accepted**;
a future SMTC dataflow assertion over `harness.rs` egress helpers would close it — tracked, not
blocking.

## Verdict

**PASSED.** v14.0 ships honest, gated, off-by-default concurrent race/TOCTOU detection with no new
attack surface bypassing the shipped safety spine: `race_burst` routes 100% of egress through the one
`inject_as_gated` chokepoint, the burst is PolicyBlocked without `--allow-destructive`, the reserved
race budget cannot starve detection, credential/PII is scrubbed before evidence and never reaches
serialized output, the coverage lattice keys Degraded only on observable proxies (distinct-connection
count declared non-observable), CWE stays in {362,367} (never 840), the balance-TOCTOU leg is
Declared-only/proto-gated/Tentative (anti-inference), zero new dependencies land, and the default
binary is byte-unchanged (sha `a7753795`). Two Informational items (RoE residue of the intended
destructive capability; token-literal static guards) are accepted and non-blocking.

## Records

```yaml
gate_result:
  record_author: security-engineer
  accountable_owner: security-engineer
  id: G-SEC-v14
  kind: security_review
  gates_subject: milestone-v14.0
  evaluator: security-engineer
  verdict: pass
  status: accepted
  method:
    - independent security-engineer subagent review at HEAD fff4bf7 (did not build the feature)
    - fresh security test battery (race suite, send-monopoly firing controls, banned-dep gate + controls, keystone sha)
  evidence_refs:
    - E-SEC-v14-monopoly
    - E-SEC-v14-supplychain
```

```yaml
evidence:
  record_author: security-engineer
  evidence_producer: cargo test
  commissioned_by: security-engineer
  accountable_owner: security-engineer
  id: E-SEC-v14-monopoly
  subject_ref: G-SEC-v14
  kind: test
  issuance:
    kind: substrate_issued
  warrant:
    kind: test_pass
    scope:
      - tests/sec_regression.rs
      - tests/race_burst.rs
      - tests/race_limit_overrun.rs
      - tests/race_output.rs
    rationale: "race 520/0; under race,test-bypass the 4 send-monopoly scans FIRE (race_burst_body + review03 catching race/mod.rs:65); non-starvation + hygiene + destructive-gate tests pass"
  freshness:
    status: fresh
    checked_against: HEAD fff4bf7
  supports:
    - G-SEC-v14
```

```yaml
evidence:
  record_author: security-engineer
  evidence_producer: scripts/banned-dep-gate.sh
  commissioned_by: security-engineer
  accountable_owner: security-engineer
  id: E-SEC-v14-supplychain
  subject_ref: G-SEC-v14
  kind: test
  issuance:
    kind: substrate_issued
  warrant:
    kind: test_pass
    scope:
      - scripts/banned-dep-gate.sh
    rationale: "race + race,proto graphs carry no banned class/tonic/prost/protoc/libxml/serde_yaml/aws-lc/h2; synthetic h2/tonic/prost control FIRES; redb negative control FIRES; default keystone sha a7753795 (byte-unchanged)"
  freshness:
    status: fresh
    checked_against: HEAD fff4bf7
  supports:
    - G-SEC-v14
```

```yaml
finding:
  record_author: security-engineer
  accountable_owner: security-engineer
  id: F-SEC-v14-01
  subject_ref: src/detect/race
  finder: security-engineer
  kind: other
  severity: informational
  statement: "confirmed race families issue K concurrent state-changing sends (real target residue, operator-owned RoE); correctly gated behind --allow-destructive and bounded (k<=30, budget-metered) — intended gated capability, not a defect"
  disposition: accepted
```

```yaml
finding:
  record_author: security-engineer
  accountable_owner: security-engineer
  id: F-SEC-v14-02
  subject_ref: tests/sec_regression.rs
  finder: security-engineer
  kind: other
  severity: informational
  statement: "send-monopoly scans are token-literal greps (deterministic companions to the SMTC spec); a hypothetical NEW egress helper inside scan-exempt harness.rs called from race_burst would evade both scans — pre-existing grep-guard property, risk confined to the trusted sender; a future SMTC dataflow assertion would close it"
  disposition: accepted
```
