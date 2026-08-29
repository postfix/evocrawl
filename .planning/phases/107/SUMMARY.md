---
author: architect
responsible: engineer
phase: 107
verdict: passed
requirements: [UNDOC-01, BUILD-35, SEC-20]
---

# Phase 107 — Summary (Foundation: opt-in gene-source, quarantine spine & gates)

**The v19.0 foundation is laid: an opt-in undocumented-op gene-source whose guessed candidates MINT
but are behaviourally INERT (quarantined from the legacy confirm/reward path), the `Guessed`
provenance carrier, a named gated corpus, the extended gates, the concrete probe-volume bound, and
the hoisted U1 GraphQL error-string survey — all BEFORE any oracle code.** Default single-static-musl
binary byte-unchanged (`cargo tree -e no-dev` sha `a7753795…`; `Cargo.lock`+`Cargo.toml` diff empty).
Zero new `[dependencies]`, no new cargo feature (rides the existing off-by-default `discover`).

## What was built

- **Opt-in `--undoc-discovery` + `--undoc-probe-budget`** (src/cli.rs) on both `Crawl` (functionally
  wired into `run_esm`) and `Scan` (inert mirror), each `#[cfg(feature="discover")]`, OFF by default
  even under a `discover` build. OFF ⇒ zero guessed genes minted ⇒ behaviourally byte-identical to
  v15/v18.
- **`seed_undoc_op_genes(known_ops, cap)`** (src/evo/discover.rs) beside `seed_op_genes`, called under
  the opt-in in `run_esm` (src/crawl.rs). Mints REST path-mutation / hidden-param + GraphQL
  query-field / argument candidates as `Action::Invoke` genes. **No method-widening** (deferred to P108).
- **✎RT-B1 QUARANTINE (load-bearing):** guessed genes carry NON-canary bindings (`canary_echo` cannot
  fire) + a `GUESSED_BINDING_KEY` marker; the executor guard in `realize_invokes`
  (src/evo/default_executor.rs) realizes the probe (sent, budget spent) then SKIPS all tally
  contribution — zero `calibrated_ops`, zero `recovered_ops_detail` promotion, zero op-reveal. The
  marker is stripped before `synthesize` (never sent).
- **`DiscoveryProvenance::Guessed`** value (src/protocol/mod.rs, discover-gated enum) + the reserved
  `GUESSED_EVIDENCE_TAG = "guessed"` `RestOperation.provenance` evidence-string (✎RT-M3). Zero new
  lattice variant.
- **Named gated corpus:** `undoc_rest_wordlist()` / `undoc_graphql_wordlist()` fns (not bare consts —
  ✎RT-M4), registered in `DISCOVER_MARKERS`.
- **Probe-volume bound (✎RT-m1):** candidate-cap `C` (`DEFAULT_UNDOC_CANDIDATE_CAP = 64`); the reserve
  stays the single shared `DiscoveryBudget` — no per-root sub-reserve (✎I-M3).
- **U1 survey (✎RT-m3):** the GraphQL field-not-found error-string set locked as typed decision
  D107-U1 (see CONTEXT.md) — source-verified, suggestion-independent, Degraded ceiling confirmed.
- **Gate maintenance:** `tests/v18_cfg_coverage.rs` off-by-default cfg strip set extended with
  `#[cfg(feature="discover")]` (aligning it with the sibling h2probe/race/grpcweb_reflect guards which
  already strip discover — the correct generalization for a default-inert discover-gated addition).

## Files touched

| File | Change |
|---|---|
| `src/protocol/mod.rs` | `DiscoveryProvenance::Guessed` variant (discover-gated enum). |
| `src/evo/discover.rs` | corpus fns, `GUESSED_*`/`DEFAULT_UNDOC_CANDIDATE_CAP` consts, `gene_is_guessed`, `seed_undoc_op_genes`; marker-strip in `realize_invoke`/`realize_invoke_metered`. |
| `src/evo/default_executor.rs` | quarantine guard in `realize_invokes`. |
| `src/evo/mod.rs` | re-export the new discover symbols. |
| `src/crawl.rs` | `undoc_discovery`/`undoc_probe_budget` on `EvoRunConfig` + `EvoCtx`; opt-in `seed_undoc_op_genes` call in `run_esm`; builder population. |
| `src/cli.rs` | `--undoc-discovery` + `--undoc-probe-budget` on `Crawl` + `Scan` (discover-gated). |
| `src/main.rs` | wire Crawl flags → `EvoRunConfig`; bind-ignore Scan flags (inert). |
| `tests/discover_cfg_coverage.rs` | 4 new `DISCOVER_MARKERS`. |
| `tests/discover_undoc_quarantine.rs` | NEW — the quarantine proof + discriminating control + determinism/cap/provenance tests. |
| `tests/v18_cfg_coverage.rs` | add `discover` to the off-by-default cfg strip set. |
| `tests/evo_detect_e2e.rs`, `tests/evo_value_gate.rs` | add cfg-gated `EvoRunConfig` fields to existing literals. |

## Gate results (pasted)

```
cargo tree -e no-dev | sha256sum → a7753795b130fcedf4d01ed4c55d0acccba70f739664c5faa04910406e0c6f34 ✓
git status --short Cargo.lock Cargo.toml → (empty) ✓
cargo build                     → Finished ✓
cargo build --features discover → Finished ✓
cargo test --features discover --test discover_cfg_coverage       → 2 passed; 0 failed ✓
cargo test --features discover --test sec_regression              → 17 passed; 0 failed ✓ (send-monopoly)
cargo test --features discover --test banned_dep_gate             → 16 passed; 0 failed ✓
cargo test --features discover --test discover_undoc_quarantine   → 5 passed; 0 failed ✓ (QUARANTINE)
cargo test --features discover --test discover_witness            → 4 passed; 0 failed ✓ (no regression)
cargo clippy --features discover → 1 warning, in src/detect/sarif.rs (UNTOUCHED, pre-existing) → 0 NEW ✓
cargo test              (full default suite)  → 0 failures ✓
cargo test --features discover (full suite)   → 0 failures ✓
```

## Notes

- Independent verification: reviewer `P107Verify` returned **correct/passed** (0.93) against code
  reality — no always-compiled leak, no stub, quarantine cannot be defeated. See VERIFICATION.md.
- Method-widening candidates intentionally NOT minted (P108, ✎RT-m2).
- `.smtc/memories/architect-*` remain untracked (not swept).
