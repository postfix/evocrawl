---
author: architect
responsible: engineer
phase: 109
verdict: passed
requirements: [UNDOC-04a, UNDOC-04b]
---

# Phase 109 — Summary (GraphQL field-existence oracle (ceiling lift) + argument binding)

**GraphQL query-field discovery reaches `Confirmed` for the FIRST time.** A guessed GraphQL query field
now earns `Confirmed` via a **suggestion-INDEPENDENT type-error differential** (UNDOC-04a) using the
P107-locked D107-U1 error-string set: the guessed field yields NO `Cannot query field`-class error WHILE a
high-entropy bogus control field DOES. An engine masking BOTH suggestions AND the distinguishable error
stays honestly **`Degraded`** (NOT absent, NOT a false Confirmed). SEPARATELY (UNDOC-04b), the MISSING
argument-rendering is now built into `graphql_synthesize` — it embeds a discriminator as an argument VALUE
(no longer discarded), enabling an arg-reflection witness that Confirms (adds an `undoc-graphql-arg` tag)
or lands `Degraded` when thin — a DISTINCT capability, NEVER conflated with field-existence (✎I-B1). A
Confirmed field LIFTS the P107 quarantine (credits `calibrated_ops` + folds a `Guessed`-tagged op),
mirroring P108. Mutation/subscription discovery is `PolicyBlocked` BY CONSTRUCTION. All new code is
`#[cfg(feature="discover")]`; ZERO new `[dependencies]`, no new feature; the DEFAULT dep-graph sha
`a7753795…` is unchanged.

## What was built

- **04b arg-rendering in `graphql_synthesize` (`src/protocol/graphql.rs`):** `final_bindings` are split —
  a key carrying the reserved `GRAPHQL_ARG_PREFIX` (`__esmarg__`, colon-free for the hand-rolled binding
  parser) renders as a field ARGUMENT with its VALUE (`field(name: "value")`, via `gql_string_literal`);
  every other key stays a selection subfield BYTE-IDENTICAL to v15. The value is no longer discarded
  (✎I-B1, `graphql.rs:757`).
- **P109 GraphQL oracle + primitives (`src/evo/discover.rs`, all discover-gated):**
  - `FIELD_NOT_FOUND_RE` + `field_not_found_error()` — the D107-U1 matcher
    `(?i)(cannot query field|unknown field|doesn'?t exist on type)` (NAMED gated fn ⇒ nm symbol).
  - `GraphQlFieldVerdict {Confirmed, Unconfirmed, Degraded}` — a LOCAL verdict enum (like the shipped
    `ReachabilityVerdict`), NOT a `CapabilityStatus`/`DiscoveryEvidence` lattice variant.
  - `graphql_field_verdict(guessed, control)` — the pure 04a differential (guessed no-error + control
    error ⇒ Confirmed; guessed error/none ⇒ Unconfirmed; control no-error ⇒ Degraded). Net-free.
  - `undoc_graphql_oracle_confirm(gene, adapter, harness, budget)` — the async orchestrator: sends a
    guessed-field query + a high-entropy bogus-control query through the GraphQlAdapter's read-classified
    metered door (`execute_for_discovery` → `inject_json_read_metered`) on the reserved `DiscoveryBudget`,
    applies the 04a verdict, and on Confirmed runs `undoc_graphql_arg_reflects` (04b enrichment via the new
    `graphql_synthesize` machinery + `reachability_verdict`). Returns a `Guessed`-tagged
    `RecoveredOperation` on Confirmed; `None` (⇒ zero-credit) on Unconfirmed/Degraded/any non-`query`
    op-id (mutation/subscription PolicyBlocked by construction).
  - `undoc_graphql_confirmed_op` — folds `evidence=[GUESSED_EVIDENCE_TAG, "undoc-graphql-field"]`
    (+ `"undoc-graphql-arg"` when 04b fired), `provenance=Guessed`, `evidence_status=Confirmed`.
  - `GRAPHQL_ARG_PREFIX` + `GUESSED_ENDPOINT_KEY` consts; `seed_undoc_op_genes` GraphQL leg REPLACED —
    mints `op:graphql:query <field>` candidates PER KNOWN graphql endpoint, carrying the endpoint in a
    reserved stripped `GUESSED_ENDPOINT_KEY` binding + a guessed `GRAPHQL_ARG_PREFIX` arg binding
    (D109-ENDPOINT). `GUESSED_ENDPOINT_KEY` added to the `realize_invoke`/`realize_invoke_metered` strip
    filters.
- **Quarantine LIFT (P107/P108 → P109) in `src/evo/default_executor.rs::realize_invokes`:** the guessed
  branch now routes a `graphql` gene to `undoc_graphql_oracle_confirm` (else the P108 REST
  `undoc_oracle_confirm`); Confirmed ⇒ credit `calibrated_ops` + push the op; else ⇒ the exact P107
  zero-credit `continue`.
- **In-phase discriminating controls (✎RT-M1):** new `tests/discover_undoc_graphql.rs` — paired positive
  (04a field Confirmed + 04b arg Confirmed) + firing negatives (known-absent → Unconfirmed; suppress-both
  → Degraded, NOT absent) + suggestion-independence + discrimination (always-Unconfirmed fails the
  positive) + mutation-declined + the gene-source unit tests.
- **UNTOUCHED:** `parse_field_suggestions` (source-only, never the Confirmer); the honesty lattice (zero
  new variant); the P108 REST oracle; the shipped v15 discover path (additive arg-prefix ⇒ byte-identical).

## Files touched

| File | Change |
|---|---|
| `src/protocol/graphql.rs` | 04b arg-rendering in `graphql_synthesize` (arg-prefix split + `gql_string_literal`); non-prefixed subfield path v15 byte-identical. |
| `src/evo/discover.rs` | P109 oracle (`undoc_graphql_oracle_confirm`, `undoc_graphql_arg_reflects`, `undoc_graphql_probe`, `undoc_graphql_confirmed_op`), pure primitives (`field_not_found_error`/`FIELD_NOT_FOUND_RE`, `graphql_field_verdict`, `GraphQlFieldVerdict`), `GRAPHQL_ARG_PREFIX`/`GUESSED_ENDPOINT_KEY`; `seed_undoc_op_genes` GraphQL leg per-known-endpoint; strip-filter extension. |
| `src/evo/default_executor.rs` | `realize_invokes` guessed branch routes `graphql` genes to the P109 oracle. |
| `src/evo/mod.rs` | re-export the P109 symbols. |
| `tests/discover_cfg_coverage.rs` | 3 new P109 `DISCOVER_MARKERS` (`undoc_graphql_oracle_confirm`, `graphql_field_verdict`, `field_not_found_error`). |
| `tests/discover_undoc_graphql.rs` | NEW — 04a/04b positives + firing negatives + discrimination + gene-source. |

## Gate results (pasted, cargo authoritative)

```
cargo tree -e no-dev | sha256sum → a7753795b130fcedf4d01ed4c55d0acccba70f739664c5faa04910406e0c6f34 ✓ (== pinned)
git status --short Cargo.lock Cargo.toml → (empty) ✓
cargo build                     → Finished ✓
cargo build --features discover → Finished ✓
cargo test --features discover --test discover_undoc_graphql     → 9 passed; 0 failed ✓
cargo test --features discover --test discover_witness           → 4 passed; 0 failed ✓ (v15 GraphQL UNREGRESSED, ✎I-m1)
cargo test --features discover --test discover_undoc_quarantine  → 5 passed; 0 failed ✓ (P107)
cargo test --features discover --test discover_undoc_oracle      → 7 passed; 0 failed ✓ (P108)
cargo test --features discover --test discover_cfg_coverage      → 2 passed; 0 failed ✓
cargo test --features discover --test sec_regression             → 17 passed; 0 failed ✓ (no test-bypass; no new source file ⇒ no new firing control)
cargo test --features discover --test banned_dep_gate            → 16 passed; 0 failed ✓
cargo clippy --features discover → 1 warning, src/detect/sarif.rs:171 (UNTOUCHED, pre-existing) → 0 NEW ✓
cargo test              (full default suite)  → 0 failures ✓
cargo test --features discover (full suite)   → 664 passed; 0 failures ✓ (655 P108 baseline + 9 new)
```

## Notes

- **04b honestly lands Degraded on a non-reflecting engine** (thin argument guess) — the CORRECT honest
  outcome, DISTINCT from 04a's field-existence Confirmed and never conflated (per ✎I-B1). It Confirms
  (adds `undoc-graphql-arg`) only when the discriminator reflects ≥2-of-3.
- Independent verification: reviewer `Phase109Runner.P109Verify` (`overall_correctness: correct`, conf
  0.97, zero findings) re-checked all 4 criteria against code reality + re-ran the gates. See
  VERIFICATION.md.
- No new source file (oracle homed in `discover.rs`) ⇒ no new `_*_bypass_direct_send` firing control
  required; the recursive `src/evo/**`+`src/protocol/**` send-monopoly scan stays fireable + GREEN.
- **P110:** the `w_novel_ops` fitness reward consumes this Confirmed-field witness; the GraphQL arg
  ceiling (04b possibly Degraded) + field ceiling (04a) feed P111's per-family ceiling statement.
- `.smtc/memories/architect-*` remain untracked (not swept).
