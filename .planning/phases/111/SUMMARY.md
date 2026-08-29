---
author: architect
responsible: engineer
phase: 111
verdict: passed
requirements: [OUT-21, SEC-20, BUILD-35, BUILD-36]
---

# Phase 111 — Summary (Honest output, determinism, comprehensive E2E witness, release)

**v19.0's undocumented-operation discovery is now HONEST, provable end-to-end, and shippable.** The
discovered undocumented surface + its `Confirmed`/`Unconfirmed`(→`NotObserved`)/`Degraded`/
`PolicyBlocked` status + `Guessed` provenance round-trip across JSON / NDJSON / SARIF 2.1.0 as SURFACE
facts (never SARIF results), and the `discovery_coverage` table now carries an EXPLICIT, HONEST
per-family ceiling statement (OUT-21). A NEW comprehensive net-free E2E witness drives the WHOLE loop
through the PRODUCTION adapters over the real reserved metered doors — discovery-ON reaches an
undocumented op + field `Confirmed`, discovery-OFF does not (attributable ablation isolating
`w_novel_ops` from the D110-DOUBLE-CREDIT), the full firing-control set stays honest, budget is
bounded, and a fixed seed re-runs byte-identically (BUILD-36). Every safety/build gate is re-asserted
GREEN and FIRING under `test-bypass` (SEC-20/BUILD-35 final). The musl static-PIE release (default +
`discover`) is ldd-clean; README + docs/ARCHITECTURE carry the v19 section. **ZERO new lattice variant;
ZERO new `[dependencies]`; the DEFAULT dep-graph sha `a7753795…` is unchanged.** (The independent
SECURITY-REVIEW-v19 + MILESTONE-AUDIT-v19 are driver-owned close steps, intentionally NOT authored
here.)

## What was built

- **OUT-21 per-family ceiling statement (`src/evo/discover.rs::discovery_coverage_table()`):** 8 new
  `adapter=="undoc"` rows, reusing the frozen §9.3 `CapabilityStatus` lattice verbatim (ZERO new
  variant): `rest-op`/`rest-param` (`DiscoveryOnly`, **calibration-GUARDED, NOT FP-immune** —
  adversarial selectively-reflecting WAF caveat, ✎RT-m4); `rest-method` (`DiscoveryOnly`, **405-vs-404
  STATUS differential, honestly NOT an Allow-header enumeration** — retain_headers excludes Allow,
  D108-METHOD); `graphql-field` (`DiscoveryOnly`, 04a type-error differential); `graphql-arg`
  (`Degraded`, 04b thin honesty); `graphql-mutation-subscription` (`PolicyBlocked` by construction);
  `provenance` (`DiscoveryOnly`, Guessed fold-back non-collision); `unconfirmed` (`NotObserved`, never
  `NotPresent`). Rendered across JSON/NDJSON/SARIF via the existing `report.discovery_coverage`
  plumbing.
- **OUT-21 round-trip tests (`tests/discover_output.rs`, +3):**
  `undocumented_guessed_surface_round_trips_across_json_ndjson_sarif` (Guessed provenance +
  Confirmed/Unconfirmed/PolicyBlocked survive all three formats; discovered ops are SURFACE facts —
  SARIF `results` empty), `undoc_per_family_ceiling_statement_is_present_and_honest` (D108-METHOD
  status-diff not Allow-header; ✎RT-m4 WAF caveat; 04a; 04b Degraded; mutation/subscription
  PolicyBlocked — present in all three formats), `undoc_output_introduces_zero_new_lattice_variant`.
- **BUILD-36 comprehensive E2E (`tests/discover_undocumented.rs`, NEW, 9 tests):** production
  `OpenApiAdapter` + `GraphQlAdapter` on a real `DefaultExecutor` over the real reserved
  `DiscoveryBudget` metered doors against a tokio-loopback `FixtureServer`. Fixture serves documented
  spec {/api/a,/api/b} + undocumented op C(/api/secret, 200-vs-404 calibrated differential) +
  undocumented GraphQL field(adminUsers, 04a type-error differential). Proves: discovery-ON ⇒
  `confirmed_undoc_ops == 2` (the confirmed ops fold back Guessed-tagged + evidence Confirmed),
  discovery-OFF ⇒ 0; the `w_novel_ops` ablation isolates the marginal contribution (`weight_delta =
  2*w_novel_ops = 24.0` while the full run advantage `= 2*w_discover + 2*w_novel_ops = 48.0` —
  D110-DOUBLE-CREDIT accounted for); the FULL firing-control set (soft-404-everything, blanket-echo
  param, known-absent field, suggestions-disabled) all ⇒ zero confirmed + empty surface; the reserved
  budget is spent while the shared detect budget delta is 0; a fixed seed re-runs byte-identically; and
  the REAL produced surface round-trips across JSON/NDJSON/SARIF (surface facts, results empty).
- **Docs:** README.md + docs/ARCHITECTURE.md gained a v19 GA-driven-undocumented-operation-discovery
  section — the opt-in (`--undoc-discovery`, OFF by default even under `discover`), scope (OpenAPI/REST
  + GraphQL), consent/RoE (black-box read-safe; mutating ops `PolicyBlocked`; reserved
  `DiscoveryBudget`; scope/SSRF dual-checked), and the honest per-family ceiling table.
- **UNTOUCHED:** the P108 REST oracle, the P109 GraphQL oracle, the P110 `w_novel_ops`/fold-back, the
  honesty lattice (zero new variant), and the shipped output plumbing (round-trip pre-existing for
  discovery surface — P111 adds the undoc ceiling rows + the tests that prove it).

## Files touched

| File | Change |
|---|---|
| `src/evo/discover.rs` | 8 undocumented per-family ceiling rows appended to `discovery_coverage_table()` (data only; existing discover-gated fn; no new symbol). |
| `tests/discover_output.rs` | +3 OUT-21 round-trip/ceiling/zero-lattice tests + `GUESSED_EVIDENCE_TAG` import. |
| `tests/discover_undocumented.rs` | NEW — comprehensive BUILD-36 E2E (production adapters, real doors, ablation, firing controls, budget, determinism, produced-surface round-trip). |
| `README.md` | v19 undocumented-discovery section (opt-in, scope, consent/RoE, honest per-family ceiling). |
| `docs/ARCHITECTURE.md` | v19.0 milestone section (P107-P111 architecture + honest ceilings + limits). |

## Gate results (pasted, cargo authoritative)

```
cargo tree -e no-dev | sha256sum → a7753795b130fcedf4d01ed4c55d0acccba70f739664c5faa04910406e0c6f34 ✓ (== pinned)
git status --short Cargo.lock Cargo.toml → (empty) ✓
cargo build                     → Finished ✓
cargo build --features discover → Finished ✓
cargo test --features discover --test discover_cfg_coverage      → 2 passed; 0 failed ✓ (no discover-only symbol leaks; no new marker needed)
cargo test --features discover --test sec_regression             → 17 passed; 0 failed ✓ (GATE: send-monopoly + no-new-egress + scope/SSRF)
cargo test --features discover,test-bypass --test sec_regression → 6 passed; 10 FAILED ✓ (DESIGNED firing: the negative controls trip on the planted _bypass_direct_send fns)
cargo test --features discover --test banned_dep_gate            → 16 passed; 0 failed ✓ (default + discover)
cargo test --features discover --test discover_witness           → 4 passed; 0 failed ✓ (P86 unregressed)
cargo test --features discover --test discover_undoc_oracle      → 7 passed; 0 failed ✓ (P108 unregressed)
cargo test --features discover --test discover_undoc_quarantine  → 5 passed; 0 failed ✓ (P107 unregressed)
cargo test --features discover --test discover_undoc_graphql     → 9 passed; 0 failed ✓ (P109 unregressed)
cargo test --features discover --test discover_novel_fitness     → 5 passed; 0 failed ✓ (P110 unregressed)
cargo test --features discover --test discover_fitness           → 10 passed; 0 failed ✓
cargo test --features discover --test discover_output            → 12 passed; 0 failed ✓ (9 shipped + 3 new OUT-21)
cargo test --features discover --test discover_undocumented      → 9 passed; 0 failed ✓ (NEW BUILD-36 comprehensive E2E)
cargo clippy --features discover → 1 warning, src/detect/sarif.rs:171 (UNTOUCHED, pre-existing) → 0 NEW ✓
cargo test              (full default suite)  → 0 failures ✓ (401 passed)
cargo test --features discover (full suite)   → 0 failures ✓ (684 passed; 672 P110 baseline + 12 new)
cargo build --release --target x86_64-unknown-linux-musl                    → Finished ✓
cargo build --release --features discover --target x86_64-unknown-linux-musl → Finished ✓
file target/x86_64-unknown-linux-musl/release/evocrawl → ELF 64-bit … static-pie linked, stripped ✓
ldd  target/x86_64-unknown-linux-musl/release/evocrawl → statically linked ✓ (ldd-clean)
```

## musl / release status (honest)

- The musl target `x86_64-unknown-linux-musl` **IS installed** on this host. BOTH the default and the
  `--features discover` release builds compiled to a **static-PIE, stripped, ldd-clean** binary
  (`file` → `static-pie linked`; `ldd` → `statically linked`). Confirmed on the discover binary
  (built last into the shared target path); the default build finished identically clean under the
  same musl static-pie linkage.
- The **reproducible-hash leg** remains the ALREADY-DOCUMENTED **CI-only carried caveat** (roadmap
  P111 crit-4 / carried v4-v18): byte-reproducible release hashing is a CI concern, not re-run
  locally here. No fabricated reproducibility claim.

## Notes

- **Zero new lattice variant PROVEN:** `git diff src/capability.rs` is empty; `DiscoveryEvidence`
  (src/protocol/mod.rs) untouched; the only enum touched historically is `DiscoveryProvenance::Guessed`
  (a P107 `#[cfg(discover)]` VALUE). The undoc ceiling rows reuse the frozen 7-status lattice.
- **No new `DISCOVER_MARKERS`:** P111 adds data rows to an existing discover-gated fn + tests only — no
  new NAMED gated symbol ⇒ nothing to register; `discover_cfg_coverage` stays non-vacuous + GREEN.
- **Independent verification:** reviewer `Phase111Runner.P111Verify` (`overall_correctness: correct`,
  confidence 0.96, ZERO findings) re-checked all criteria against code reality, re-ran every gate, and
  ran four adversarial hunts (ceiling dishonesty / mock E2E / lattice creep / default drift) — all
  NEGATIVE. See VERIFICATION.md.
- **CARRY-FORWARD to milestone-close (driver):** D108-METHOD (405-vs-404 status, not Allow) + the
  calibration-guarded-not-immune WAF residual are now stated in output + docs; the driver's
  SECURITY-REVIEW-v19 / MILESTONE-AUDIT-v19 should confirm them. `.smtc/memories/architect-*` remain
  untracked (not swept).
