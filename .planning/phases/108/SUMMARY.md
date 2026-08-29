---
author: architect
responsible: engineer
phase: 108
verdict: passed
requirements: [UNDOC-03]
---

# Phase 108 — Summary (REST Confirmed-witness oracle: calibrated differential)

**The load-bearing anti-ghost-op discipline ships: an undocumented REST operation/parameter/method
now reaches `Confirmed` ONLY on a false-positive-guarded CALIBRATED differential witness, and the
P107 REST quarantine LIFTS for a confirmed guessed op (credits `calibrated_ops` + folds as a
`Guessed`-tagged recovered op).** An UNCONFIRMED guessed candidate still contributes ZERO — the P107
quarantine test is unregressed. All new code is `#[cfg(feature="discover")]`; ZERO new
`[dependencies]`, no new cargo feature; the DEFAULT dep-graph sha `a7753795…` is unchanged.

## What was built

- **NEW runtime calibrated oracle (✎I-M1) in `src/evo/discover.rs`** (pure primitives + one async
  orchestrator, all discover-gated):
  - `ResponseFingerprint`/`MissProfile` + `response_fingerprint`/`miss_profile` — a cheap STRUCTURAL
    fingerprint (`status`, word/line count, top-level JSON-key set; owned `String` only, NO
    `serde_json::Value` on the struct — RT:B1). Word/line/key diffs (not raw byte length) survive a
    dynamic soft-404 that echoes the requested path (ffuf issue #387).
  - `op_differential_confirmed` — OP witness: `Confirmed` iff ≥`CONFIRM_THRESHOLD`(2) candidate trials
    DIFFER from the K≥3 miss-baseline AND share the SAME status (stable across K=3). `status != 404`
    alone / reflection alone NEVER confirms an OP.
  - `param_reflection_confirmed` — PARAM witness: ≥2-of-3 FULL-token reflection (reusing the shipped
    `reachability_verdict`) PAIRED with a random-non-param-key control that must NOT reflect
    (blanket-echo ⇒ both reflect ⇒ NOT a param).
  - `method_widening_confirmed` — METHOD witness (✎RT-m2): ≥2-of-3 GET-405 where 405 ∉ the miss set
    (the path exists but rejects GET ⇒ an undocumented non-GET method).
  - `undoc_oracle_confirm` — fingerprints K=3 known-absent controls of the candidate's base FIRST
    (`undoc_control_segment`, deterministic `TaintGen` markers), then probes the candidate K=3 times,
    all read-safe GETs on the RESERVED `DiscoveryBudget` via the SAME metered door
    `execute_for_discovery` rides (`Harness::replay_as_metered`). Returns a `Guessed`-tagged
    `RecoveredOperation` on confirm; `None` (⇒ zero-credit) otherwise and for any non-openapi gene
    (GraphQL is P109). `undoc_reflection_token` mints the full high-entropy param token.
- **Method-widening MINTED here (✎RT-m2):** `seed_undoc_op_genes` gained a leg minting one
  `GUESSED_METHOD_KEY`-tagged GET candidate per known openapi endpoint (co-located with its 405
  witness). `GUESSED_METHOD_KEY`/`UNDOC_CALIBRATION_K` consts + the marker-strip filters extended.
- **Quarantine LIFT (✎RT-B1 → P108) in `src/evo/default_executor.rs::realize_invokes`:** the P107
  unconditional `if gene_is_guessed { continue; }` is now the oracle branch — `Confirmed` ⇒
  `calibrated_ops += 1` + push the `Guessed` op into `recovered_ops_detail`; else ⇒ the exact P107
  zero-credit `continue`. The non-guessed (shipped v15) path is byte-unchanged.
- **In-phase discriminating controls (✎RT-M1):** a fixture-server catch-all (`register_fallback`)
  lets a test serve a TRUE soft-404-everything; the P107 `register_blanket_echo` was upgraded to
  install it (so it stays a VALID UNCONFIRMED control under the oracle). New
  `tests/discover_undoc_oracle.rs` carries the PAIRED POSITIVE (op + param + method the oracle
  Confirms — crediting `calibrated_ops` + folding Guessed surface) AND the FIRING negatives
  (soft-404-everything / WAF-constant-200 / blanket-echo → all Unconfirmed) + a discrimination test
  proving an always-Unconfirmed verdict FAILS the positive.
- **UNTOUCHED:** `OpenApiAdapter::confirm_reachable` (`openapi.rs:338`, `status != 404`, spec-recovery
  only, NOT reused for discovery); `retain_headers`; `ProtocolObservation`; zero new lattice variant.

## Files touched

| File | Change |
|---|---|
| `src/evo/discover.rs` | calibrated-differential primitives (`ResponseFingerprint`/`MissProfile`/`op_differential_confirmed`/`param_reflection_confirmed`/`method_widening_confirmed`), the async `undoc_oracle_confirm` + `undoc_probe`, minters (`undoc_control_segment`/`undoc_reflection_token`), `GUESSED_METHOD_KEY`/`UNDOC_CALIBRATION_K`, method-widening minting leg, extended marker-strip; `Candidate`/`Locus` import. |
| `src/evo/default_executor.rs` | `realize_invokes` restructured — guessed genes routed to `undoc_oracle_confirm` (Confirmed lifts the quarantine; else zero-credit). |
| `src/evo/mod.rs` | re-export the new P108 oracle symbols. |
| `tests/common/mod.rs` | `FixtureServer` catch-all `register_fallback` (additive; default 404 preserved). |
| `tests/discover_undoc_quarantine.rs` | `register_blanket_echo` upgraded to a TRUE soft-404-everything (installs the fallback) so it stays a valid UNCONFIRMED control under the oracle. |
| `tests/discover_cfg_coverage.rs` | 10 new P108 `DISCOVER_MARKERS`. |
| `tests/discover_undoc_oracle.rs` | NEW — paired positive (op/param/method) + firing negatives + discrimination. |

## Gate results (pasted)

```
cargo tree -e no-dev | sha256sum → a7753795b130fcedf4d01ed4c55d0acccba70f739664c5faa04910406e0c6f34 ✓ (== pinned)
git status --short Cargo.lock Cargo.toml → (empty) ✓
cargo build                     → Finished ✓
cargo build --features discover → Finished ✓
cargo test --features discover --test discover_undoc_oracle        → 7 passed; 0 failed ✓ (positive+negatives+discrimination)
cargo test --features discover --test discover_undoc_quarantine    → 5 passed; 0 failed ✓ (P107 STILL GREEN)
cargo test --features discover --test discover_witness             → 4 passed; 0 failed ✓ (shipped confirm path unregressed)
cargo test --features discover --test discover_cfg_coverage        → 2 passed; 0 failed ✓ (new symbols absent from default rlib)
cargo test --features discover --test sec_regression               → 17 passed; 0 failed ✓ (send-monopoly evo/protocol)
cargo test --features discover --test banned_dep_gate              → 16 passed; 0 failed ✓
cargo clippy --features discover → 1 warning, src/detect/sarif.rs:171 (UNTOUCHED, pre-existing) → 0 NEW ✓
cargo test              (full default suite)  → 0 failures ✓
cargo test --features discover (full suite)   → 655 passed; 0 failures ✓
```

## Notes

- Independent verification: reviewer `P108Verify` re-checked all 4 criteria against code reality +
  re-ran the gates + confirmed the discrimination (an always-Unconfirmed mutant fails the positive) —
  verdict **passed**. See VERIFICATION.md.
- **Method-widening witness = the 405 STATUS differential, NOT the `Allow` header** (D108-METHOD): the
  shipped observation surface carries only `{status, body}`; `retain_headers` (`harness.rs:1907`)
  EXCLUDES `Allow`; the metered doors are GET-only. The 405-vs-404-miss differential is read-safe +
  observable; the per-method `Allow` enumeration is out-of-ceiling and honestly deferred (extending
  the retain allowlist would touch the load-bearing AUTHVULN-02 header-retention test). ✎RT-m4: the
  REST ceiling is calibration-GUARDED, not FP-immune.
- The `Guessed` fold-back into the crawl frontier + the `w_novel_ops` reward is P110; GraphQL guessed
  genes stay quarantined (oracle returns `None`) — P109.
- `.smtc/memories/architect-*` remain untracked (not swept).
