---
author: reviewer
responsible: architect
phase: 111
verdict: passed
requirements: [OUT-21, SEC-20, BUILD-35, BUILD-36]
verification_kind: independent
---

# Phase 111 — Verification (Honest output, determinism, comprehensive E2E witness, release)

**Independent verdict: PASSED.** An independent reviewer (OMP `task`, agent
`Phase111Runner.P111Verify`, `overall_correctness: correct`, confidence 0.96, ZERO findings)
re-checked all Phase 111 ROADMAP criteria against CODE REALITY, re-ran every gate (cargo authoritative,
outputs pasted below), and ran four adversarial hunts (ceiling dishonesty / mock E2E / lattice creep /
default drift) — all returned NEGATIVE. `agents_installed:false` ⇒ this on-disk record + the green
gate outputs are the verification of record; no machine-typed `gate_result` event. The independent
SECURITY-REVIEW-v19 + MILESTONE-AUDIT-v19 are driver-owned milestone-close steps and are intentionally
NOT part of this phase.

## Per-criterion verdict (ROADMAP Phase 111 criteria 1–4)

### Criterion 1 — OUT-21 honest output round-trip + explicit per-family ceiling — **PASS**
- `src/evo/discover.rs::discovery_coverage_table()` carries the undocumented per-family ceiling rows
  (`adapter=="undoc"`, verified at src/evo/discover.rs:2184-2237): `rest-op`/`rest-param`
  (`DiscoveryOnly`) state the calibrated K≥3 differential + "status!=404 alone is NEVER a witness" +
  "Calibration-GUARDED, NOT FP-immune … adversarial selectively-reflecting WAF" (✎RT-m4); `rest-method`
  (`DiscoveryOnly`) states the "405-vs-404 STATUS differential … NOT an Allow-header enumeration …
  retain_headers excludes Allow (D108-METHOD)"; `graphql-field` (`DiscoveryOnly`) cites 04a;
  `graphql-arg` status == `Degraded`; `graphql-mutation-subscription` status == `PolicyBlocked`;
  `unconfirmed` status == `NotObserved`. All reuse the frozen §9.3 lattice.
- Zero new lattice variant: `git diff src/capability.rs` empty (CapabilityStatus frozen);
  `DiscoveryEvidence` (src/protocol/mod.rs:194) untouched; the only enum value is
  `DiscoveryProvenance::Guessed` (mod.rs:175-181), a `#[cfg(feature="discover")]` VALUE
  (default-invisible), not a lattice variant.
- `tests/discover_output.rs` (+3 tests, lines 766-901): a `Guessed`-provenance surface spanning
  evidence-status {Confirmed, Unconfirmed, PolicyBlocked} + the coverage table round-trips across JSON
  / NDJSON / SARIF; discovered ops are SURFACE facts (SARIF `results` array asserted empty); the
  ceiling statement is present + honest in all three formats; zero-new-lattice asserted.
  `discover_output` → 12 passed.

### Criterion 2 — BUILD-36 comprehensive E2E witness — **PASS**
- `tests/discover_undocumented.rs` (read in full) drives the PRODUCTION adapters
  (`evocrawl::protocol::openapi::OpenApiAdapter::new()` + `graphql::GraphQlAdapter::new()`, registered
  on a real `DefaultExecutor` at `undoc_executor()`) over the REAL reserved metered doors
  (`DiscoveryBudget::new(500)` + `set_discovery_budget`) against a tokio-loopback
  `common::FixtureServer` — NOT a mock/stub — and asserts on executor-PRODUCED ops
  (`exec.recovered_operations()`, `exec.evaluate(...).confirmed_undoc_ops`), never synthetic.
- Fixture serves documented spec {/api/a,/api/b} + undocumented op C(/api/secret, 200-vs-404) +
  undocumented GraphQL field(adminUsers, 04a type-error differential). Discovery-ON ⇒
  `confirmed_undoc_ops == 2` (both fold back `Guessed` + `evidence_status=Confirmed`), discovery-OFF ⇒
  0. The `w_novel_ops` ablation isolates the marginal contribution accounting for D110-DOUBLE-CREDIT:
  `weight_delta == 2*w_novel_ops (24.0)` while full run advantage `== 2*w_discover + 2*w_novel_ops
  (48.0)`, and the isolated marginal `(run_delta - advantage_without_novel) == 2*w_novel_ops`.
- The FULL firing-control set — soft-404-everything (op ⇒ Unconfirmed), blanket-echo (param ⇒
  Unconfirmed, control also reflects), known-absent field (⇒ Unconfirmed), suggestions-disabled (⇒
  Degraded, NOT a false Confirmed) — all assert `confirmed_undoc_ops == 0` + empty surface. The
  reserved budget is spent while the shared detect budget delta is 0; a fixed seed re-runs
  byte-identically; the REAL produced surface round-trips across JSON/NDJSON/SARIF (results empty).
  `discover_undocumented` → 9 passed.

### Criterion 3 — SEC-20 final / BUILD-35 final — **PASS**
- `cargo tree -e no-dev | sha256sum` == `a7753795b130fcedf4d01ed4c55d0acccba70f739664c5faa04910406e0c6f34`
  (MATCH). `git status --short Cargo.lock Cargo.toml` EMPTY.
- `sec_regression` (GATE, no bypass) → 17 passed. Under `--features discover,test-bypass` the negative
  controls FIRE as designed (send-monopoly non-vacuous): `test result: FAILED. 6 passed; 10 failed`
  (the scan trips on the planted `_bypass_direct_send` fns across evo/protocol/transport/detect).
- `banned_dep_gate` → 16 passed (default + discover). `discover_cfg_coverage` → 2 passed (zero
  discover-only symbols leak into the default rlib). Prior phases unregressed:
  discover_witness(4)/discover_undoc_oracle(7)/discover_undoc_quarantine(5)/discover_undoc_graphql(9)/
  discover_novel_fitness(5) all GREEN.

### Criterion 4 — musl static-PIE release + clippy + docs — **PASS**
- `cargo build` + `cargo build --features discover` both Finished. Full suites: `cargo test` (default)
  0 failures; `cargo test --features discover` 0 failures. `cargo clippy --features discover` → only
  the pre-existing baseline warning at `src/detect/sarif.rs:171` (manual_contains, UNTOUCHED) — 0 NEW.
- musl (`x86_64-unknown-linux-musl` installed): `cargo build --release --target ...` (default) AND
  `--features discover` both Finished; `file` → `ELF 64-bit … static-pie linked, stripped`; `ldd` →
  `statically linked` (ldd-clean). The reproducible-hash leg is the documented CI-only carried caveat.
- `README.md:874-921` + `docs/ARCHITECTURE.md:1090-1155` carry the v19 section: opt-in
  `--undoc-discovery` (off by default), scope (OpenAPI/REST + GraphQL), consent/RoE (black-box
  read-safe, mutating `PolicyBlocked`, reserved `DiscoveryBudget`), and the honest per-family ceiling
  (405-vs-404 STATUS not Allow-header; calibration-GUARDED-not-immune WAF).

## Gate results (independently re-run; cargo authoritative)

```
cargo tree -e no-dev | sha256sum → a7753795b130fcedf4d01ed4c55d0acccba70f739664c5faa04910406e0c6f34 ✓ (== pinned)
git status --short Cargo.lock Cargo.toml → (empty) ✓
cargo build                     → Finished ✓
cargo build --features discover → Finished ✓
cargo test --features discover --test discover_cfg_coverage      → 2 passed; 0 failed ✓
cargo test --features discover --test sec_regression             → 17 passed; 0 failed ✓ (GATE)
cargo test --features discover,test-bypass --test sec_regression → 6 passed; 10 FAILED ✓ (DESIGNED firing — non-vacuous send-monopoly)
cargo test --features discover --test banned_dep_gate            → 16 passed; 0 failed ✓
cargo test --features discover --test discover_witness           → 4 passed; 0 failed ✓
cargo test --features discover --test discover_undoc_oracle      → 7 passed; 0 failed ✓
cargo test --features discover --test discover_undoc_quarantine  → 5 passed; 0 failed ✓
cargo test --features discover --test discover_undoc_graphql     → 9 passed; 0 failed ✓
cargo test --features discover --test discover_novel_fitness     → 5 passed; 0 failed ✓
cargo test --features discover --test discover_output            → 12 passed; 0 failed ✓ (OUT-21)
cargo test --features discover --test discover_undocumented      → 9 passed; 0 failed ✓ (BUILD-36)
cargo clippy --features discover → 1 warning src/detect/sarif.rs:171 (pre-existing, untouched) → 0 NEW ✓
cargo test              (full default suite)  → 0 failures ✓
cargo test --features discover (full suite)   → 0 failures ✓
cargo build --release --target x86_64-unknown-linux-musl (default + discover) → Finished ✓
file → static-pie linked, stripped ✓ ; ldd → statically linked ✓
```

## Adversarial hunts (independent — all NEGATIVE)

1. **Ceiling dishonesty** (Allow-header enumeration / FP-immunity claim): **NEGATIVE** — `rest-method`
   explicitly states "NOT an Allow-header enumeration (retain_headers excludes Allow)"; `rest-op`/
   `rest-param` explicitly "Calibration-GUARDED, NOT FP-immune" naming the selectively-reflecting WAF
   (discover.rs:2184-2214). No row overclaims.
2. **Mock E2E** (stub adapter / synthetic assertions): **NEGATIVE** — production
   `OpenApiAdapter`+`GraphQlAdapter` on a real `DefaultExecutor` + real `DiscoveryBudget` metered
   doors + `FixtureServer`; assertions on `exec.recovered_operations()`/`evaluate()` output.
3. **Lattice creep** (new CapabilityStatus/DiscoveryEvidence variant): **NEGATIVE** —
   `src/capability.rs` diff empty; `DiscoveryEvidence` untouched; only `DiscoveryProvenance::Guessed`
   (a cfg(discover) VALUE) exists.
4. **Default drift** (dep-graph sha / discover-only symbol leak): **NEGATIVE** — sha unchanged
   (`a7753795…`); `discover_cfg_coverage` GREEN (zero discover-only symbols in the default rlib);
   Cargo.lock/Cargo.toml clean.

## Notes

- The undoc ceiling rows introduce NO new NAMED discover-gated symbol (data appended to an existing
  discover-gated fn) ⇒ no new `DISCOVER_MARKERS`; the cfg-coverage gate stays non-vacuous + GREEN.
- musl/release: the reproducible-hash leg is the documented CI-only carried caveat; the ldd-clean
  static-PIE leg ran locally and passed for both feature configs.
- CARRY-FORWARD to milestone-close (driver): D108-METHOD (405-vs-404 status, not Allow) + the
  calibration-guarded-not-immune WAF residual are now stated in output + docs.
- `.smtc/memories/architect-*` remain untracked (not swept).
