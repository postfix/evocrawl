---
author: architect
responsible: architect
kind: milestone-audit
milestone: v10.0 — New protocol families (SOAP/WSDL + gRPC-Web + AsyncAPI)
verdict: PASS — v10.0 SHIPPED (phases 60-64; all 13 requirements met; independent security review PASSED, no Critical/High/Medium, 2 Info fixed at close cc19e1e; default binary byte-unchanged, driver-verified). Milestone-close gate presented to the co-driver.
date: 2026-07-20
grounding: HIGH — system re-read from HEAD (v10 commits c8225c3..cc19e1e): the three adapters src/protocol/{soap,grpcweb,asyncapi}.rs (502/344/467 lines at HEAD), the generic Locus::ProtoBody door + inject_proto in src/detect/harness.rs, the Cargo.toml feature graph (quick-xml >=0.41 pinned past RUSTSEC-2026-0194, serde_norway 0.9, both optional + OFF by default), the output/scan gates — NOT the phase SUMMARYs. Driver-verified at HEAD: default `cargo test` == 360/0 (byte-unchanged by v10 — 357 at v9 close + 3 v10 default-running gates); `--features proto-asyncapi` == 391/0; soap_integration 8/8 + asyncapi_integration 9/9 re-run after the close fix; protocol send-monopoly clean by default + FIRES under test-bypass (all six per-adapter controls named); banned-dep 9/9; nm cfg-coverage 2/2; clippy == sarif.rs:171 baseline only.
---

# Milestone Audit — EvoCrawl (Rust) v10.0 "New protocol families"

## Milestone intent (from PROJECT.md / REQUIREMENTS.md / ROADMAP.md)
Reach the enterprise/modern/event-driven API surface the crawler was blind to — **SOAP/WSDL**,
**gRPC-Web**, **AsyncAPI** — as feature-gated `ProtocolAdapter`s over the v6 §9.2 contract, each behind
its own off-by-default `proto-*` feature with at most one new optional pure-Rust banned-class-clean
crate, all I/O through the one gated Harness (no parallel client), honest per-binding coverage
(protobuf-without-descriptor + broker transports Degraded/Unavailable, never faked), the
single-static-musl default byte-unchanged. Risk-first order: foundation + gates (P60) → SOAP/WSDL with
XXE-safe parse (P61) → gRPC-Web with hand-rolled framing (P62, design fork: NO protobuf crate —
co-driver) → AsyncAPI with WS-door reuse + honest broker coverage (P63) → honest output + safety +
determinism + close (P64).

## Refinement check — does the concrete system satisfy the abstract intent?
**Yes.** Verified by a re-read of the shipped code from HEAD + driver-run suites + an independent
source-grounded security pass (not by trusting the phase SUMMARYs):

- **The foundation is real + byte-neutral (P60).** `proto-soap = ["proto","dep:quick-xml"]`,
  `proto-grpcweb = ["proto"]` (base64 already resolved ⇒ NO new crate), `proto-asyncapi =
  ["proto","proto-ws","dep:serde_norway"]` — the milestone adds exactly the 2 declared crates, both
  optional, pure-Rust, musl-clean, OFF by default. The generic `Locus::ProtoBody` door
  (`Harness::inject_proto`) is the one send extension both SOAP and gRPC-Web share; AsyncAPI reuses the
  shipped `ws_send`/`inject_json` doors (zero new door).
- **All three adapters are real, honest, and panic-safe.** SOAP (502 ln): WSDL 1.1/2.0 import via
  quick-xml events only — DTDs/entities inert by construction (SEC-11 firing negative control),
  `MAX_WSDL_ELEMENTS` bound; synthesize+execute destructive-gated. gRPC-Web (344 ln): hand-rolled
  bounds-checked frame codec (`parse_frames` `checked_add`, bail-on-overrun), `grpc-web-text` forced,
  trailers-only `grpc-status` via the `retain_headers` additive (4 cfg-materialized combos, default
  byte-identical), import honestly Degraded (no descriptor decode). AsyncAPI (467 ln): 2.6 + 3.0 import
  (JSON + YAML via serde_norway — never serde_yaml/yml), broker bindings first-class Unavailable with a
  broker-never-sent firing control, ws exercised through the reused `ws_send` door.
- **The send monopoly holds, extended never bypassed.** The `src/protocol/**` recursive scan covers all
  six adapters by construction; each ships a `_bypass_direct_send` control and the scan FIRES under
  `test-bypass` naming all six. v10 added bespoke-client tokens (hyper / h2 / TcpStream / std::net,
  [RT:scan-token]). Security review: no real bypass; no out-of-scope fetch (gate-1 scope is the target
  scope, never derived; no WSDL import/schemaLocation or AsyncAPI $ref chasing).
- **Honest output (OUT-13).** The six-family capability table renders in deterministic order
  (openapi→graphql→websocket→soap→grpcweb→asyncapi) across JSON/NDJSON/SARIF relying only on `rule_for`
  auto-derivation; all 7 statuses incl. `Unassessed` render and are never silently omitted
  (test-enforced). [FLAG:findings] resolved: adapters emit ZERO findings — recovery is never itself an
  authz finding (grep-verified). Parse-safety suite (`tests/v10_parse_safety.rs`): hostile WSDL /
  frames / docs → no panic, bounded output, no egress.
- **Determinism + docs (BUILD-20).** Per-feature + combined suites green (proto-soap 384/0, proto-grpcweb
  385/0, proto-asyncapi 391/0, trio 409/0 at the P64 runner's run; asyncapi +1 since, close fix);
  README + ARCHITECTURE refreshed (families, flags, per-binding honesty, no-new-findings stance,
  scope/consent/RoE).

## Requirements (13/13)
ADAPTER-03/04 (P60) · SOAP-01/02 + SEC-11 (P61) · GRPCWEB-01/02 (P62) · ASYNCAPI-01/02 (P63) ·
OUT-13 + SEC-12 + BUILD-20 (P64) · BUILD-19 established P60, re-verified P64. All met with firing
negative controls.

## Security review
`SECURITY-REVIEW-v10.md` — independent pass, **PASS** (0 Critical/High/Medium; 2 Info, both fixed at
close `cc19e1e`: absolute-only AsyncAPI fold; operator-doc fetch/parse warnings). Carried notes:
heuristic scan compensated by nm/banned-dep/byte-unchanged gates; mutate=PolicyBlocked scope boundary
coherent (`Locus::ProtoBody` explicit in every detect-family arm).

## Measurability
`debt query` = 0. `measure refusal-rate`: 38 gates, 0 material findings, 0 refusals. `self-audit`: n/a
(not a substrate target).

## Close decision
Presented to the co-driver at the milestone-close gate (autonomous run: P64 + close; security review
approved and run).
