---
author: security-engineer
responsible: security-engineer
milestone: v19.0
phase: v19.0-close
status: complete
parent_artifacts:
  - .planning/REQUIREMENTS.md
  - .planning/ROADMAP.md
  - .planning/phases/107..111
  - .planning/SECURITY-REVIEW-v18.md
---

# Security Review: EvoCrawl v19.0 — evolutionary undocumented-operation discovery (SEC-20)

**Verdict: PASSED** — the v19 undocumented-discovery surface upholds every load-bearing safety
invariant with NO open finding at or above `medium`. The new GA-driven guessing search (opt-in
`--undoc-discovery`, OFF by default even inside a `discover` build) reuses the existing gated send
chokepoint verbatim, never opens a new egress, keeps all probes read-safe (GET / read-classified
query POST), spends only the reserved `DiscoveryBudget` partition (shared detect budget untouched),
keeps unconfirmed guesses fully quarantined (zero confirm / zero reward / zero surface / zero
finding), embeds the 04b discriminator as a JSON-escaped argument value that cannot break out of the
tool's own read-safe query, and leaks nothing into the default rlib (dep-graph sha unchanged, zero new
crate, zero new lattice variant, nm cfg-coverage clean). Two `info`-level defense-in-depth observations
are recorded (neither a shipped vulnerability, neither actionable as a ship-blocker). Reviewed against
the uncommitted working tree on branch `AE` atop base commit `1e60051`.

> **Provenance note.** Performed by an **independent security-engineer subagent (`SecReviewV19`)** that
> did NOT build v19.0, reading the real code in the working tree (not the phase SUMMARYs) and running
> the gates itself. Grounding tier: **HIGH (source-verified + gate-executed)** — every load-bearing
> claim rests on source read inline PLUS a `cargo test` / `cargo tree` / `git diff` command executed
> during the review. SMTC LSP not required for any verdict; the taint conclusions are grounded on the
> single-chokepoint architecture + executed send-monopoly firing controls, not a cold analyzer.

## Scope

v19.0 (phases 107–111) adds an OFF-by-default evolutionary search for UNDOCUMENTED REST
operations/parameters/methods + GraphQL query-fields/arguments, reusing the shipped GA engine.
Reviewed surface (all `#[cfg(feature="discover")]`):

- **P107 candidate/gene-source + quarantine spine** (`src/evo/discover.rs`): `seed_undoc_op_genes`
  (guessed candidate minting, non-canary bindings + `GUESSED_BINDING_KEY`), `gene_is_guessed`
  (executor quarantine guard), `undoc_rest_wordlist`/`undoc_graphql_wordlist` (NAMED gated corpus),
  `GUESSED_EVIDENCE_TAG` + `DiscoveryProvenance::Guessed` (provenance carrier, `src/protocol/mod.rs`),
  the guessed-marker binding STRIP in `realize_invoke`/`realize_invoke_metered`.
- **P108 REST calibrated-differential oracle** (`src/evo/discover.rs`): `undoc_oracle_confirm`,
  `undoc_probe` (the send), `response_fingerprint`/`miss_profile`/`op_differential_confirmed`/
  `param_reflection_confirmed`/`method_widening_confirmed`, `undoc_control_segment`/
  `undoc_reflection_token` (net-free seeded minters).
- **P109 GraphQL field-existence oracle + 04b argument binding** (`src/evo/discover.rs` +
  `src/protocol/graphql.rs`): `undoc_graphql_oracle_confirm`, `graphql_field_verdict`/
  `field_not_found_error` (D107-U1 type-error differential), `undoc_graphql_arg_reflects`, and the new
  `graphql_synthesize` argument-rendering (`gql_string_literal`, `GRAPHQL_ARG_PREFIX`).
- **P110 fitness + fold-back** (`src/evo/fitness.rs`, `src/evo/default_executor.rs`,
  `src/evo/execute.rs`): the `w_novel_ops` weight + `novel_undoc_ops`/`confirmed_undoc_ops`
  `SequenceOutcome` fields, the executor guessed-branch in `realize_invokes`, `fold_ops_into_surface`.
- **The opt-in wiring** (`src/cli.rs`, `src/crawl.rs`, `src/main.rs`): `--undoc-discovery` /
  `--undoc-probe-budget`, `EvoRunConfig`/`EvoCtx` fields, the `DiscoveryBudget` build at
  `crawl.rs:1145`.
- **The gated door + gate chain** (`src/detect/harness.rs`, UNCHANGED by v19): `replay_as_metered`,
  `inject_json_read_metered`, `inject_as_gated`, `try_spend`, `read_capped_body`, `Scope::in_scope`.
- **Machine-enforcement** (`tests/sec_regression.rs`, `tests/discover_cfg_coverage.rs`,
  `tests/discover_undoc_quarantine.rs`, `tests/discover_undocumented.rs`).

## Methodology & grounding tier

Read the discipline (`skill://anvil-security-review`, the noninterference/taint lens), the v18 baseline
(format/precedent), REQUIREMENTS.md (SEC-20, OUT-21, BUILD-35/36, UNDOC-*), ROADMAP.md, STATE.md, and
the full v19 working-tree diff. Enumerated the NEW sources → sinks → sanitizers: guessed candidate URLs
/ GraphQL docs (source: a fixed embedded corpus, never attacker-authored) → the reqwest send inside
`harness.rs` (sink: network egress) → the gate chain + `Scope::in_scope` + `read_capped_body`
(sanitizers). Traced each locked invariant to code and then EXECUTED the gate that enforces it. Note
that the send-monopoly architecture makes the taint frame degenerate in the tool's favour: there is
exactly one file (`src/detect/harness.rs`) that can open a socket, and a machine-enforced source scan
(fired live under `test-bypass`) proves no `src/evo/**` or `src/protocol/**` file reaches `reqwest`.
**Grounding tier: HIGH** — commands executed:

- `cargo test --features discover --test sec_regression` → **17 passed / 0 failed** (green gate).
- `cargo test --features discover,test-bypass --test sec_regression` → `evo_send_monopoly_*` +
  `protocol_send_monopoly_*` **FAILED (panicked "send-monopoly violated")** → the gate is NON-VACUOUS.
- `cargo tree -e no-dev | sha256sum` → `a7753795b130fcedf4d01ed4c55d0acccba70f739664c5faa04910406e0c6f34`
  (== the keystone) ; `git diff --stat Cargo.lock Cargo.toml` → **empty** (zero new crate).
- `cargo test --features discover --test discover_cfg_coverage` → **2 passed** (nm cfg-coverage).
- `cargo test --features discover --test discover_undoc_quarantine` → **5 passed** (B1 quarantine).
- `cargo test --features discover --test discover_undoc_oracle/_graphql/_novel_fitness/discover_undocumented/discover_output`
  → **7 / 9 / 5 / 9 / 12 passed** (oracles, E2E ablation, honest output).

## Findings

No finding at or above `medium`. Two `info`-level defense-in-depth observations, neither a shipped
vulnerability nor a ship-blocker (recorded for completeness; NOT emitted as typed `finding` records,
which are reserved for ≥ medium).

### INFO-01 — GraphQL 04b argument NAME is rendered unquoted (value IS escaped)

**Severity: info** (defense-in-depth; NOT attacker-controlled today). **Evidence:**
`src/protocol/graphql.rs:766-770` — `args.push(format!("{arg_name}: {}", gql_string_literal(v)))`.
The argument VALUE is passed through `gql_string_literal` = `serde_json::to_string(v)`
(`graphql.rs:794-796`), which quotes + JSON-escapes it — a valid GraphQL string-literal superset — so
an embedded discriminator token CANNOT break out of the argument (the item-6 injection concern is
**closed**: the escaped value cannot terminate the string or inject a sibling field/directive). The
argument NAME, however, is interpolated raw. This is not exploitable at HEAD because the only arg
binding minted is the hardcoded `GRAPHQL_ARG_PREFIX + "filter"` (`discover.rs` GraphQL leg), so
`arg_name` is always the tool's own constant `"filter"` — never server- or attacker-derived — and the
whole query is the tool's OWN read-safe document sent to the target it is pointed at. Same class as the
accepted v18 LOW-01 (a guard that is sound at HEAD but relies on the caller-set staying trusted).
**Recommendation (optional):** if a future phase ever sources an argument NAME from server data
(introspection-discovered args), validate it against `/^[_A-Za-z][_0-9A-Za-z]*$/` before rendering.

### INFO-02 — Unlimited reserved budget (`--evo-max-requests 0`) bounds probe volume only by the candidate cap

**Severity: info** (availability; operator-controlled; consistent with existing semantics).
**Evidence:** `crawl.rs:1145` `DiscoveryBudget::new(evo_cfg.egress.max_requests)`; `discover.rs`
`DiscoveryBudget::new` doc "`0` ⇒ unlimited, never decremented". When the operator sets the evo egress
budget to 0 (unlimited), the per-scan candidate cap `C` (default `DEFAULT_UNDOC_CANDIDATE_CAP = 64`)
bounds MINTING, but the guessed genes are re-probed each GA generation, so total undocumented egress is
`≈ C × ~8 × generations` with no hard ceiling. This exactly mirrors the pre-existing unlimited-detect-
budget semantics (the operator's explicit choice against a target they already treat as in-scope and
hostile), is NOT a v19-introduced regression, and the reserved-partition design keeps it from EVER
starving detect. When `--evo-max-requests > 0` (the recommended posture) the reserved partition is a
hard bound. **Recommendation (optional):** document the `--undoc-probe-budget` / `--evo-max-requests`
interaction in the RoE section of the README (P111 already refreshed docs; verify the note lands).

### Security invariants — all upheld (working tree atop 1e60051)

1. **SEND-MONOPOLY — every v19 probe rides the ONE gated chokepoint; no new/direct egress — UPHELD.**
   The REST probe `undoc_probe` (`discover.rs`) sends ONLY via
   `harness.replay_as_metered(owner, &candidate, budget.as_enum_budget())`; the GraphQL probe
   `undoc_graphql_probe` sends ONLY via `adapter.execute_for_discovery(..)` →
   `Harness::inject_json_read_metered`. Both land in `src/detect/harness.rs` — the file v19 does NOT
   modify (`git status` confirms `harness.rs` unchanged). `replay_as_metered` (`harness.rs:1250-1312`)
   and `inject_as_gated` (`harness.rs:456-533`) each run the FULL chain scope(1)→method(2)→
   destructive-URL(3)→budget(4)→rate(5) BEFORE the single `identity.auth_ctx.send()`. The only
   `reqwest` tokens the new code contains are the `#[cfg(feature="test-bypass")]` firing controls
   `_discover_bypass_direct_send` (`discover.rs:2237`) and `_bypass_direct_send` (`graphql.rs:817`).
   `cargo test --features discover --test sec_regression` → 17/0 (incl.
   `evo_send_monopoly_no_direct_reqwest_in_evo`, `protocol_send_monopoly_no_direct_reqwest_in_protocol`,
   `discovery_probe_gate_denies_out_of_scope_and_blocklisted`); the same test under
   `discover,test-bypass` FAILS on both monopoly clauses → NON-VACUOUS.

2. **READ-SAFE — GET / read-classified only; mutating discovery PolicyBlocked — UPHELD.**
   `undoc_probe` hardcodes `method: "GET"` (`discover.rs:1587`); `undoc_oracle_confirm` returns `None`
   unless `method.eq_ignore_ascii_case("GET")` and the method-widening leg only ever SENDS GET (it
   INFERS a non-GET method from a 405 status without issuing one — `method_widening_confirmed`). Every
   confirmed op folds back with `method: "GET"` (`undoc_confirmed_op`) or `"query"`
   (`undoc_graphql_confirmed_op`), so no mutating op ever enters the surface. GraphQL: only
   `op:graphql:query <field>` genes are minted; `undoc_graphql_oracle_confirm` does
   `op_id.strip_prefix("query ")?` → returns `None` for any mutation/subscription op-id ⇒ **PolicyBlocked
   BY CONSTRUCTION**; the read-classified `inject_json_read_metered` still runs gates 1/3/4/5 so no
   state-changing request can slip through. `discover_undoc_graphql::mutation_gene_is_declined_by_construction`
   (0 credit, empty surface) + the `undoc/graphql-mutation-subscription = PolicyBlocked` coverage row
   confirm it.

3. **SCOPE / SSRF — guessed candidates cannot reach an off-scope host — UPHELD.** Every guessed
   candidate URL is host-preserving: `seed_undoc_op_genes` appends a fixed-corpus path SEGMENT / query
   PARAM to an already-in-scope known endpoint (`{base}/{w}`, `{base}?{w}=undoc`); the corpus is 16/12
   static ASCII identifiers (no `..`, no `//`, no scheme, no host) so it cannot mint a new authority.
   The GraphQL endpoint rides a STRIPPED `GUESSED_ENDPOINT_KEY` binding sourced from a known in-scope
   graphql op. The door re-validates the FULLY-PARSED candidate URL at gate 1:
   `Scope::in_scope` (`scope.rs:79-108`) enforces `scheme ∈ {http,https}` + a host allow-list
   (`HostSpec::Host`/`Authority` exact match) + include/exclude patterns — a host not on the allow-list
   is rejected with `OutOfScope` and NO socket opens. Degenerate constructions (e.g. a control URL
   built from a path-less endpoint) parse to an empty host and are gate-1-denied (a miss, never an
   off-scope send). This is the same door gate-1 the frontier `enqueue_candidate` scope-check pairs with
   (the SSRF dual-check). `discovery_probe_gate_denies_out_of_scope_and_blocklisted` (in the green
   sec_regression run) exercises the denial.

4. **BUDGET PARTITION — undoc probes spend ONLY the reserved DiscoveryBudget; detect untouched — UPHELD.**
   `DiscoveryBudget` wraps its OWN `EnumBudget` (`discover.rs:919-921`) built fresh per crawl as
   `DiscoveryBudget::new(evo_cfg.egress.max_requests)` (`crawl.rs:1145`) — a distinct `AtomicUsize`, NOT
   an alias of `ScanConfig.budget`. `undoc_probe`/`undoc_graphql_probe` pass `budget.as_enum_budget()`;
   gate 4 of `replay_as_metered`/`inject_as_gated` spends `enum_budget.budget`, never
   `self.config.budget` (`harness.rs:494`, `harness.rs:490`). Volume is capped by `C`
   (`DEFAULT_UNDOC_CANDIDATE_CAP = 64`; `--undoc-probe-budget` overrides), worst-case `C × ~8` sends/
   candidate ≤ the reserved ceiling. Proven live: `discover_undoc_quarantine` asserts
   `reserved.remaining() < 50` (spent) AND `harness.config.budget == detect_before` (detect UNTOUCHED);
   `discover_undocumented::reserved_budget_bounds_probes_detect_budget_untouched` +
   `discover_undoc_graphql` re-assert the delta-0 detect budget (harness.rs:490). See INFO-02 for the
   unlimited-budget operator caveat.

5. **QUARANTINE INTEGRITY — unconfirmed guessed never confirm/reward/fold/finding; guard undefeatable — UPHELD.**
   The executor routes a guessed gene to the oracle branch on `gene_is_guessed(gene)` (checked on the
   ORIGINAL gene BEFORE any marker strip — `default_executor.rs:635`) and `continue`s, so a guessed gene
   NEVER reaches `realize_invoke_metered`'s legacy `canary_echo`→`calibrated_ops` path. Belt-and-braces:
   guessed bindings carry NON-canary values (`"1"`/`"undoc"`, no `esm<digit>` token), so even if the
   legacy path were reached `canary_echo` structurally cannot fire; and the marker keys are STRIPPED
   before `synthesize` (`discover.rs:452-457,502-506`) so they never leave as probe values. On
   Unconfirmed/Degraded the oracle returns `None` ⇒ the guessed branch increments ONLY
   `novel_undoc_ops` (an honest reveal count, NOT in the fitness formula) and contributes ZERO
   `calibrated_ops`, ZERO `confirmed_undoc_ops`, ZERO `recovered_ops_detail`
   (`default_executor.rs:653-672`). The fitness reward reads ONLY `confirmed_undoc_ops * w_novel_ops`
   (`fitness.rs:130-131`), so an unconfirmed guess earns nothing. `discover_undoc_quarantine`
   (net-free, production `OpenApiAdapter` + real metered door, blanket-echo/soft-404 fixture) proves
   zero `calibrated_ops` + zero surface for a REALIZED guessed probe, WITH a discriminating control (a
   non-guessed `esm` canary gene against the SAME fixture DOES credit `calibrated_ops` > 0 ⇒ the
   quarantine, not a dead fixture, is what suppresses the credit).

6. **04b ARG-RENDERING — the embedded discriminator introduces no injection/escape risk — UPHELD.**
   `gql_string_literal(v) = serde_json::to_string(v)` quotes + escapes the argument VALUE
   (`graphql.rs:794-796`); the discriminator is a `TaintGen` marker (alphanumeric) embedded as that
   escaped value inside the tool's OWN read-safe query document. It cannot terminate the string or
   inject a sibling field/argument/directive. Non-arg bindings stay selection-set subfields exactly as
   v15 (schema fields never carry `GRAPHQL_ARG_PREFIX`), so the shipped discover path is byte-identical.
   (Residual: the arg NAME is unquoted — INFO-01 — but is the tool's own constant `"filter"`, not
   attacker-derived.) `discover_undoc_graphql` (9 tests) exercises the 04a/04b split without a
   breakout.

7. **INVARIANT INTEGRITY — dep-graph sha unchanged, zero new dep, zero new lattice variant, nm clean — UPHELD.**
   `cargo tree -e no-dev | sha256sum` == `a7753795…` (the keystone in `tests/*_cfg_coverage.rs:*`);
   `git diff Cargo.lock Cargo.toml` is EMPTY (zero new `[dependencies]`). Zero new lattice variant:
   `DiscoveryProvenance::Guessed` is a PROVENANCE value (`protocol/mod.rs:173`), not a new
   `CapabilityStatus`/`DiscoveryEvidence` variant; `GraphQlFieldVerdict` is a LOCAL enum, not a lattice
   type; the 8 new `undoc/*` coverage rows reuse the §9.3 7-lattice verbatim. nm cfg-coverage:
   `discover_cfg_coverage` (2 passed) proves the NAMED gated symbols (`seed_undoc_op_genes`,
   `gene_is_guessed`, `undoc_rest_wordlist`, `undoc_graphql_wordlist`, …) are ABSENT from the default
   rlib and present under `discover` — the corpus ships as a `fn` emitting an nm symbol, not a bare
   inlined `const &[&str]`. All v19 code is `#[cfg(feature="discover")]` and `--undoc-discovery` is a
   bool defaulting OFF (`cli.rs`), so a default scan (and even a `discover` scan without the flag) mints
   no guessed candidate.

## Per-invariant confirmation table

| Invariant | Status | Primary evidence + command |
|---|---|---|
| **Send-monopoly: all probes ride the ONE gated door; no new/direct egress** | UPHELD | `undoc_probe`→`replay_as_metered`, `undoc_graphql_probe`→`inject_json_read_metered` (`discover.rs`); `harness.rs` UNCHANGED; `sec_regression` 17/0 GREEN + FAILS under `test-bypass` |
| **Full gate chain before send (scope→method→destructive→budget→rate)** | UPHELD | `replay_as_metered` (`harness.rs:1250-1312`), `inject_as_gated` (`harness.rs:456-533`) |
| **Read-safe: GET / read-classified only; mutating discovery PolicyBlocked** | UPHELD | `undoc_probe` GET-hardcoded; `strip_prefix("query ")?` declines mutation/subscription; `mutation_gene_is_declined_by_construction` |
| **Scope/SSRF: guessed candidate cannot reach off-scope host** | UPHELD | host-preserving corpus; `Scope::in_scope` allow-list (`scope.rs:79-108`); `discovery_probe_gate_denies_out_of_scope_and_blocklisted` |
| **Budget: reserved DiscoveryBudget only; detect untouched; bounded by C** | UPHELD | separate `EnumBudget` (`discover.rs:919`, `crawl.rs:1145`); gate 4 spends `enum_budget` (`harness.rs:494`); quarantine + E2E budget-delta-0 tests |
| **Quarantine: unconfirmed guessed never confirm/reward/fold/finding** | UPHELD | `gene_is_guessed` guard + `continue` (`default_executor.rs:635`); reward reads `confirmed_undoc_ops` only (`fitness.rs:130`); `discover_undoc_quarantine` 5/0 w/ discriminating control |
| **04b arg value JSON-escaped — no injection/escape** | UPHELD (arg name: INFO-01) | `gql_string_literal` (`graphql.rs:794`); `discover_undoc_graphql` 9/0 |
| **Dep-graph sha unchanged; zero new dep; zero new lattice variant; nm clean** | UPHELD | `cargo tree` sha == `a7753795…`; empty `Cargo.lock`/`toml` diff; `DiscoveryProvenance::Guessed` value only; `discover_cfg_coverage` 2/0 |

## Verdict

**PASSED.** v19.0 adds an evolutionary undocumented-operation search without weakening the safety
spine. Every guessed probe rides the single gated `harness.rs` chokepoint (unmodified by the
milestone), runs the full scope→method→destructive→budget→rate chain before any socket opens, stays
read-safe (GET / read-classified query POST; mutating discovery PolicyBlocked by construction),
spends only the reserved `DiscoveryBudget` partition (detect budget untouched, harness.rs:490), and
cannot reach an off-scope host (host-preserving fixed corpus + the door's gate-1 allow-list). The B1
quarantine is load-bearing and holds: an unconfirmed guess earns zero calibration credit, zero
`w_novel_ops`/`w_discover` reward, zero surface promotion, and never becomes a finding — proven
net-free against a blanket-echo/soft-404 fixture with a discriminating control. The 04b argument
discriminator is JSON-escaped and cannot break out of the tool's own read-safe query. The default
binary is untouched: dep-graph sha `a7753795…` unchanged, zero new crate, zero new lattice variant,
nm cfg-coverage clean, opt-in OFF by default. The send-monopoly gate is non-vacuous (it FAILS under
`test-bypass`). Two `info`-level defense-in-depth notes (INFO-01 unquoted-but-non-attacker-controlled
arg name; INFO-02 unlimited-budget operator caveat) are recorded, neither a shipped vulnerability nor a
ship-blocker. No finding at or above `medium`; nothing gates the milestone close.

## Records

```yaml
gate_result:
  record_author: security-engineer
  accountable_owner: security-engineer
  id: G-SEC-v19
  kind: security_review
  gates_subject: milestone-v19.0
  evaluator: security-engineer
  verdict: passed
  status: recorded
  reviewed_at: working-tree atop 1e60051 (branch AE, uncommitted v19 build)
  method:
    - independent security-engineer subagent review (did not build the milestone); source read of
      src/evo/discover.rs, src/evo/default_executor.rs, src/evo/fitness.rs, src/evo/execute.rs,
      src/protocol/graphql.rs, src/protocol/mod.rs, src/cli.rs, src/crawl.rs, src/main.rs,
      src/detect/harness.rs (gate chain, UNCHANGED), src/scope.rs, tests/*
    - executed gates — sec_regression GREEN (17/0) + FIRES under test-bypass (evo+protocol monopoly
      FAILED); cargo tree -e no-dev sha256 == a7753795… ; empty Cargo.lock/toml diff;
      discover_cfg_coverage 2/0; discover_undoc_quarantine 5/0; discover_undoc_oracle 7/0;
      discover_undoc_graphql 9/0; discover_novel_fitness 5/0; discover_undocumented 9/0;
      discover_output 12/0
  sec_regression_gate: green
  sec_regression_fires_under_bypass: yes
  findings:
    - id: INFO-01
      severity: info
      class: defense-in-depth / graphql arg-name rendering
      site: src/protocol/graphql.rs:766-770,794-796
      note: 04b arg VALUE is JSON-escaped (no breakout); arg NAME is unquoted but is the tool's own
            constant "filter" (never attacker-derived) — validate name if ever server-sourced
    - id: INFO-02
      severity: info
      class: availability / operator-controlled probe volume
      site: src/crawl.rs:1145 (DiscoveryBudget::new(evo max_requests==0 => unlimited))
      note: with unlimited evo egress budget the candidate cap C bounds minting but probes repeat per
            generation; mirrors existing unlimited-budget semantics, not a v19 regression; reserved
            partition is a hard bound when --evo-max-requests > 0
```
