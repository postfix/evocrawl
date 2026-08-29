---
author: architect
responsible: engineer
phase: 109
status: ready_for_execution
parent_artifacts: [.planning/phases/109/CONTEXT.md, .planning/ROADMAP.md, .planning/REQUIREMENTS.md]
requirements: [UNDOC-04a, UNDOC-04b]
phase_type: implementation
hard_bar: true
security_relevant: true
design_fork: false
---

# Phase 109 — Plan (GraphQL field-existence oracle + argument binding)

Grounded against REAL code (file:line confirmed in CONTEXT § Code context). Single wave — one engineer;
all edits `#[cfg(feature="discover")]`; zero new dependency; rides the existing `discover` feature.

## Step 1 — 04b arg-rendering machinery in `graphql_synthesize` (`src/protocol/graphql.rs`)

- Inside `graphql_synthesize` (:745): after computing `final_bindings`, split into arg-bindings vs
  selection subfields. A binding whose KEY `strip_prefix(GRAPHQL_ARG_PREFIX)` renders as
  `<arg_name>: <json-escaped-literal(value)>` (the VALUE is NO LONGER discarded); all other keys stay
  selection subfields (v15 byte-identical). Compose `field(args) { subfields }` / `field(args)` /
  `field { subfields }` / `field`. Import `GRAPHQL_ARG_PREFIX` from `crate::evo`.
- Add a tiny private helper `gql_string_literal(&str) -> String` = `serde_json::to_string` (a quoted,
  escaped literal valid as a GraphQL string). Keep it `#[cfg(feature="discover")]`.
- **Non-regression:** schema-derived bindings never carry the prefix ⇒ the shipped subfield path is
  byte-identical. `discover_witness` must stay GREEN.

## Step 2 — the P109 GraphQL oracle + primitives (`src/evo/discover.rs`)

All `#[cfg(feature="discover")]`, homed here (no new source file ⇒ no new firing control):

- Imports: add `use regex::Regex;` + `use std::sync::LazyLock;` (top-of-file, gate-neutral — used only in
  gated fns; keep behind the discover-gated block if needed to avoid default-unused warnings — prefer a
  `#[cfg(feature="discover")]` local `use` inside the fn or a gated static).
- Consts: `GRAPHQL_ARG_PREFIX = "arg:"`, `GUESSED_ENDPOINT_KEY = "__esm_undoc_endpoint"`.
- `field_not_found_error(body: &str) -> bool` — NAMED gated fn + a gated `LazyLock<Regex>` compiling the
  D107-U1 set `(?i)(cannot query field|unknown field|doesn'?t exist on type)`. Parse `errors[].message`
  when the body is a GraphQL error envelope; else scan the raw body. (Reuse the ErrorEnvelope shape or
  just regex the raw body — the regex is applied to the whole body string, sufficient + simplest.)
- `enum GraphQlFieldVerdict { Confirmed, Unconfirmed, Degraded }` — a LOCAL verdict enum (derive
  Debug/Clone/Copy/PartialEq/Eq), NOT a lattice variant.
- `graphql_field_verdict(guessed: Option<&str>, control: Option<&str>) -> GraphQlFieldVerdict` — pure,
  per D109-04A logic (guessed None/err ⇒ Unconfirmed; control err ⇒ Confirmed; else Degraded).
- `async fn undoc_graphql_probe(adapter, harness, budget, endpoint, doc) -> Option<String>` — build an
  `ExecutableMessage{adapter:"graphql", endpoint, method:"query", body: Some({"query":doc})}` and call
  `adapter.execute_for_discovery(&msg, harness, budget.as_enum_budget())`; return the first observation
  body. (Read-classified metered door; reserved partition.)
- `undoc_graphql_confirmed_op(field, endpoint, arg_confirmed: bool) -> RecoveredOperation` — adapter
  "graphql", id `query <field>`, method "query", evidence `[GUESSED_EVIDENCE_TAG, "undoc-graphql-field"]`
  (+ `"undoc-graphql-arg"` when `arg_confirmed`), provenance Guessed, evidence_status Confirmed.
- `pub async fn undoc_graphql_oracle_confirm(gene, adapter: &dyn ProtocolAdapter, harness, budget) ->
  Option<RecoveredOperation>`:
  1. `parse_op_ref` ⇒ op_id; `field = op_id.strip_prefix("query ")?` (mutation/subscription ⇒ None ⇒
     PolicyBlocked by construction). Empty field ⇒ None.
  2. endpoint = first `GUESSED_ENDPOINT_KEY` binding value (else None).
  3. 04a: send `query {{ {field} }}` (guessed) + `query {{ {bogus} }}` (bogus = `undoc_control_segment(
     op_id, 0)`); `graphql_field_verdict(guessed.as_deref(), control.as_deref())`. Not `Confirmed` ⇒
     return None (zero-credit). (Degraded + Unconfirmed both ⇒ None here; the DEGRADED-vs-UNCONFIRMED
     distinction is proven by the pure verdict test — the executor credits only Confirmed, so both map to
     zero-credit as required.)
  4. 04b (only on 04a Confirmed): read the first `GRAPHQL_ARG_PREFIX` arg binding name from the gene; if
     present, mint `undoc_reflection_token(op_id)`, synthesize `query { field(<arg>: "<token>") }` via
     `adapter.synthesize(&op, &[(arg_key, token)])` (exercises the new machinery), send K_TRIALS times,
     `reachability_verdict(token, echoes)`; `arg_confirmed = (verdict == Confirmed)`. No arg binding /
     non-reflecting ⇒ `arg_confirmed=false` (04b Degraded — honest, not conflated).
  5. Return `Some(undoc_graphql_confirmed_op(field, &endpoint, arg_confirmed))`.
- `seed_undoc_op_genes` GraphQL leg (:1370): REPLACE the endpoint-less unconditional leg with a per-known-
  graphql-endpoint leg — for each `op` with `adapter=="graphql"` && non-empty endpoint, for each wordlist
  field, mint `op:graphql:query <field>` carrying `{GUESSED_BINDING_KEY:"1", GUESSED_ENDPOINT_KEY:"<ep>",
  "arg:filter":"undoc"}` (endpoint JSON-escaped). Respect `cap` + `seen` dedup + fixed order.
- Strip filters: add `GUESSED_ENDPOINT_KEY` to the `filter(|(k,_)| ...)` in `realize_invoke` (:455) and
  `realize_invoke_metered` (:503) (defense-in-depth; the `arg:`-prefixed binding is a real synth input,
  NOT stripped).

## Step 3 — executor routing (`src/evo/default_executor.rs::realize_invokes`)

- In the `gene_is_guessed` branch (:637-658): compute `confirmed` by adapter — `graphql` ⇒
  `undoc_graphql_oracle_confirm(gene, adapter.as_ref(), &self.harness, &self.discovery_budget)`; else ⇒
  the existing `undoc_oracle_confirm(...)`. `Some(op)` ⇒ credit `calibrated_ops` + fold (dedup by
  adapter+id) exactly as today; `None` ⇒ zero-credit `continue`.

## Step 4 — re-exports + markers

- `src/evo/mod.rs` discover block: add `undoc_graphql_oracle_confirm`, `graphql_field_verdict`,
  `field_not_found_error`, `GraphQlFieldVerdict`, `GRAPHQL_ARG_PREFIX`, `GUESSED_ENDPOINT_KEY`.
- `tests/discover_cfg_coverage.rs` `DISCOVER_MARKERS`: add the P109 NAMED symbols that emit nm
  (`undoc_graphql_oracle_confirm`, `graphql_field_verdict`, `field_not_found_error`, `GraphQlFieldVerdict`
  — the `GRAPHQL_ARG_PREFIX`/`GUESSED_ENDPOINT_KEY` consts are inlined, omitted per policy).

## Step 5 — IN-PHASE controls (`tests/discover_undoc_graphql.rs`, NEW)

Net-free over `tests/common::FixtureServer` + the PRODUCTION `GraphQlAdapter` + the real reserved metered
door. A `/graphql` handler parses the query doc from the POST body and behaves per-fixture:

- **PAIRED POSITIVE (04a):** real field `adminData` ⇒ `{"data":{"adminData":...}}` (no error); any other
  field (incl. the high-entropy bogus control) ⇒ `{"errors":[{"message":"Cannot query field \"X\" on
  type \"Query\"."}]}`. Assert `calibrated_ops>0`, folded op is `Guessed` + `GUESSED_EVIDENCE_TAG` +
  `undoc-graphql-field`, reserved spent, detect budget UNTOUCHED. (First time GraphQL query-field
  Confirmed.)
- **PAIRED POSITIVE (04b arg):** the positive fixture ALSO reflects the `filter` arg token into the
  `adminData` value ⇒ assert the folded op ALSO carries `undoc-graphql-arg`.
- **FIRING NEGATIVE — known-absent:** guessed field `ghostField` ⇒ `Cannot query field` for EVERY field
  (incl. bogus) ⇒ guessed err ⇒ Unconfirmed ⇒ zero credit + empty surface.
- **FIRING NEGATIVE — suppressed-both (Degraded, NOT absent):** the engine returns `{"data":null}` (no
  error text) for EVERY field ⇒ control yields NO field-not-found error ⇒ `graphql_field_verdict` ==
  Degraded; the oracle credits ZERO (Degraded ≠ Confirmed) AND the pure verdict test asserts
  `graphql_field_verdict(Some("{\"data\":null}"), Some("{\"data\":null}")) == Degraded` (NOT Unconfirmed —
  proving "not absent").
- **SUGGESTION-INDEPENDENCE:** a fixture that emits the error WITHOUT any `Did you mean` clause still
  Confirms the real field (proving `parse_field_suggestions` is source-only, the confirm rides the error
  text). Assert via the pure verdict + an integration confirm.
- **DISCRIMINATION:** `graphql_field_verdict(Some(real_ok_body), Some(bogus_err_body)) == Confirmed` while
  an always-Unconfirmed mutant fails it; assert `graphql_field_verdict(None, Some(err)) != Confirmed`.
- **04b Degraded honesty:** a fixture that Confirms the field (04a) but does NOT reflect the arg ⇒ folded
  op carries `undoc-graphql-field` but NOT `undoc-graphql-arg` (04b Degraded, not conflated).
- **GENE-SOURCE:** unit test — `seed_undoc_op_genes(&[graphql_known_op(ep)], cap)` mints
  `op:graphql:query <field>` genes carrying the `GUESSED_ENDPOINT_KEY` endpoint binding + an `arg:` arg
  binding, all `gene_is_guessed`, non-canary, deterministic.

## Step 6 — gates (run + paste into SUMMARY/VERIFICATION)

Every gate in the phase acceptance list, in order; DEFAULT dep-graph sha, Cargo clean, both builds,
discover_cfg_coverage, sec_regression (WITHOUT test-bypass, 17+), banned_dep, discover_witness,
discover_undoc_quarantine + discover_undoc_oracle, the new discover_undoc_graphql, clippy 0-new, full
default + discover suites 0 failures.

## Risks / watch-items

- **Regex `doesn'?t`**: the apostrophe variants — the D107-U1 set is verbatim; keep the raw string exact.
- **GraphQL identifier validity of the bogus control:** `undoc_control_segment` → `esmtaint…` (alnum,
  leading letter) = a valid GraphQL name; the server returns `Cannot query field "esmtaint…"`.
- **`data:null` vs error:** the suppressed-both engine must yield NO field-not-found error text for ANY
  field (incl. bogus) — that is the Degraded trigger; ensure the fixture returns `{"data":null}` (no
  `errors`) for the bogus control too.
- **Cross-feature serde:** no new serialized field; `GraphQlFieldVerdict` is a transient local enum, never
  serialized ⇒ no RT-03 concern.
