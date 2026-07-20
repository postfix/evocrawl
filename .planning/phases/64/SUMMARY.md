---
author: architect
responsible: architect
phase: 64
status: complete
verdict: passed
parent_artifacts: [.planning/ROADMAP.md]
---

# Phase 64 SUMMARY — Honest output, safety, determinism & close

## What shipped

- **OUT-13 honest output.** The six-family adapter-capability table (deterministic order
  openapi→graphql→websocket→soap→grpcweb→asyncapi) serializes across JSON / NDJSON / SARIF 2.1.0
  relying only on the shipped `rule_for` auto-derivation. Tests (`tests/protocol_output.rs`, +2):
  `capability_table_order_is_deterministic` (first-row-per-adapter order is the canonical sequence
  under any feature combo) and `every_capability_status_renders_in_every_format` (**[RT:unassessed]
  resolved** — all seven §9.3 statuses incl. `Unassessed` render under their snake_case wire labels
  in JSON + NDJSON + SARIF, never silently omitted, and round-trip via `from_wire`). The
  every-known-adapter test now covers all six families with per-feature honest-row assertions.
  **[FLAG:findings] resolved:** the recovered-surface finding set is **EMPTY by design** — recovery
  is never itself an authz finding (the shipped GraphQL stance, `graphql.rs:11-15`); the adapters
  emit NO `Finding`s (grep-verified: no `Finding` under `src/protocol/**`), so `rule_for` needs no
  new kinds and no new CWEs ride SARIF. An exposed WSDL / reachable gRPC-Web method / discovered
  broker channel is *surface*, not a vulnerability; authz verdicts stay with the shipped detectors.
  Documented in README + ARCHITECTURE.
- **SEC-12 re-proof.** The `src/protocol/**` send-monopoly scan covers soap.rs/grpcweb.rs/
  asyncapi.rs by construction (required-file set, P60); the token set now ALSO bans the
  bespoke-client shapes `hyper` / ` h2` / `TcpStream` / `std::net` (**[RT:scan-token] resolved** —
  the hand-rolled-client temptation a reqwest-only set misses; zero false positives, grep-verified
  no live hits). A new per-adapter control assertion requires each of the six adapters' own
  `_bypass_direct_send` to be caught by the scan — and it FIRES under `--features test-bypass`
  (graphql:583, openapi:563, ws:274, soap:491, grpcweb:342, asyncapi:441 all named). Cross-family
  parse-safety suite (`tests/v10_parse_safety.rs`, +3, per-family cfg legs): entity-bomb / external-
  entity / truncated / garbage / deeply-nested / huge WSDL → `import_wsdl` never panics, never
  expands entities; oversized / truncated / all-ones / structured-garbage gRPC-Web frames →
  `parse_frames` never panics, never over-reads; malformed JSON+YAML / wrong-shape / deep / huge /
  off-scope AsyncAPI docs → `import` never panics, bounded output. No egress possible (parse paths
  are pure; egress is the send-monopoly scan's lane). Mutation/message-fuzz `PolicyBlocked`
  verified present per family (soap/grpcweb/asyncapi/graphql/openapi integration tests, unchanged).
- **BUILD-19 re-verified.** `tests/v10_cfg_coverage.rs` **2/2** (default rlib carries no v10-only
  symbols; negative control fires); `tests/banned_dep_gate.rs` **9/9** (banned-class matrix over
  proto-soap / proto-grpcweb / proto-asyncapi + combined graphs, firing negative control,
  `serde_yaml|serde_yml|libxml` name-grep); `cargo tree -e no-dev` default graph carries **no**
  quick-xml / serde_norway (0 hits). `rm -rf target/cfg-cov-* target/inject-nm` done after the run.
- **BUILD-20 determinism + docs.** Net-free suites green per feature AND combined, each family with
  its shipped firing negative control (soap: XXE-safe parse + destructive-gated execute; grpcweb:
  import-Degraded honest-coverage control; asyncapi: broker-never-sent control) — verified by the
  runs below (no gaps found, nothing added). Docs refreshed: README (new "New protocol families
  (v10)" section — the three families, `--soap-wsdl` / `--asyncapi-doc`, the no-new-findings stance,
  honest per-binding coverage, scope/consent/RoE note; feature-flag block + prose) and
  docs/ARCHITECTURE.md (new "v10.0 — New protocol families" section; v6 capability-registry bullet
  corrected to six adapters).

## Evidence (gates green)

- Default `cargo test` **360/0** (UNCHANGED — all new tests feature-gated; byte-unchanged default).
- `--features proto-soap` **384/0**; `--features proto-grpcweb` **385/0**;
  `--features proto-asyncapi` **390/0** (387+3 new); combined trio
  `proto-soap,proto-grpcweb,proto-asyncapi` **409/0**.
- `cargo test --features test-bypass --test sec_regression protocol_send_monopoly` → **FAILED as
  designed** (fires), naming all six per-adapter `_bypass_direct_send` controls.
- `cargo test --test v10_cfg_coverage` **2/2**; `cargo test --test banned_dep_gate` **9/9**;
  default `cargo tree -e no-dev` clean of quick-xml/serde_norway. cfg-cov target dirs removed.
- clippy (default AND `--features proto-asyncapi`) == pre-existing `src/detect/sarif.rs:171`
  baseline only (zero new lints).

## Notes

- [RT:unassessed] and [FLAG:findings] are RESOLVED (above). [RT:scan-token] is RESOLVED (token set
  extended in `scan_protocol_file`; clean by default, fireable under test-bypass).
- Remaining at milestone close (driver steps, NOT this phase): independent security review of the
  untrusted-wire-parsing surface (XXE, frame codec, YAML/JSON import), MILESTONE-AUDIT,
  MILESTONES.md, archaeologist docs pass, complete-milestone.
