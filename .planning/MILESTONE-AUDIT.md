---
author: architect
responsible: architect
kind: milestone-audit
milestone: v6.0 — Protocol reconstruction
verdict: PASS — v6.0 SHIPPED (phases 33-39; requirements met; independent security review PASSED, no High/Critical, no Info to track; byte-unchanged default driver-verifiable). Milestone-close gate presented to the co-driver.
date: 2026-07-17
grounding: HIGH (code re-read from HEAD + suites + independent security review + dep-graph gates). The architect BUILT + independently verified P37/P38/P39 and re-read the P33-36 shipped code/artifacts; driver-confirmed default `cargo test` == 342/0, proto-ws == 360/0, full-`proto` == 386/0; default `cargo tree -e no-dev` sha256 == a7753795b130fcedf4d01ed4c55d0acccba70f739664c5faa04910406e0c6f34 (v5 baseline, byte-unchanged across the whole milestone); banned-dep-class gate PASS across default + all proto-* graphs with a FIRING negative control; isolation-gate PASS; the protocol send-monopoly source-scan FIRES under `--features proto-ws,test-bypass` on the ws.rs control (empirically executed); an independent read-only security review (V6SecReview) returned PASS (no High/Critical) confirming all five security claims with line-level evidence. CI-ONLY legs (honestly marked, NOT faked): musl static-LINK / ldd-clean / reproducible-artifact byte-hash (x86_64-linux-musl toolchain absent locally) — the dependency-CLASS gate runs anywhere and is green.
---

# Milestone Audit — EvoCrawl (Rust) v6.0 "Protocol reconstruction"

## Milestone intent (from PROJECT.md / REQUIREMENTS.md / ROADMAP.md)
Extend the shipped v1-v5 product with **protocol-aware reach**: a uniform `ProtocolAdapter` contract
(§9.2) under which OpenAPI/REST (§9.4), GraphQL (§9.5), and WebSocket adapters recover — and,
read-only + gated, exercise — protocol surface the BFS/JS crawler cannot reach on its own, plus an
**honest §9.3 capability registry**. Under the same three locked constraints (single-static-musl
default, ONE gated send chokepoint, black-box fitness) + the 8 guardrails, with every adapter
feature-gated so the default binary is **byte-unchanged**. Risk-first order: adapter seam + registry
(P33) → JSON substrate (P34) → REST/OpenAPI (P35) → GraphQL (P36) → WebSocket, the highest-transport-
risk / first non-reqwest egress (P37) → honest output + isolation (P38) → determinism + release +
docs + security review + close (P39).

## Refinement check — does the concrete system satisfy the abstract intent?
**Yes.** Verified by re-read of the shipped code from HEAD + driver-confirmed suites + an independent
security review (not by trusting the phase SUMMARYs):

- **The uniform seam is real (P33).** `src/protocol/mod.rs` defines ONE `ProtocolAdapter` trait; the
  whole `protocol` tree is behind the internal umbrella `proto` feature (enabled iff any `proto-*`
  is), so the default binary compiles/links none of it. Recovery/parse/synthesis are pure; only
  `execute` does I/O, and only through a `Harness` door — enforced at build time by the
  `src/protocol/**` source-scan.
- **The one send chokepoint held for every new transport (§9.2, the load-bearing invariant).** JSON
  (`inject_json`/`inject_json_read`+`_metered`, P34) and WS (`ws_send`, P37) egress live ONLY in
  `src/detect/harness.rs`, sharing the one `inject_as_gated` gate chain
  (scope→method→destructive-URL→budget→rate). The read doors + `ws_send` exempt or restate exactly
  ONE gate (method) with a documented justification (a GraphQL query / a WS write), keeping the other
  four + the sole send. The independent review CONFIRMED no mutation path reaches the read door and
  no `src/protocol/**` file reaches a client outside its `test-bypass` control.
- **OpenAPI/REST recovery is spec-honest (P35).** `src/protocol/openapi.rs` imports oas3 specs
  (JSON+YAML) + recovers from observed surface under §9.1 evidence-fusion, deterministic
  `(path,method)` order; recovered concrete GETs fold into the detectors; mutating ops are
  POLICY_BLOCKED. Producer-consumer edges (DEPS-01) via `correlate`/`EffectLink`.
- **GraphQL recovery keeps existence ≠ reachability (P36, §9.5).** `src/protocol/graphql.rs` does
  introspection import (roll-your-own serde, no new crate) + a bounded fallback ladder under a
  RESERVED `EnumBudget` that never touches the detect budget; queries exercised through the
  read-classified door, mutations/subscriptions never sent; schema-existence and operation-
  reachability stay distinct (never a fabricated authz verdict).
- **WebSocket is discovered live + exercised safely (P37).** WS endpoints are recovered during the
  crawl — jstier2 static `new WebSocket(...)`/`ws://` literals + the qjs recorder — into a dedicated
  `proto`-gated channel that bypasses the http-only `normalize` (a real fix: without it, `ws://` was
  silently dropped and discovery would have been dead). `WsAdapter` normalizes frames + exercises via
  `ws_send`, which upgrades the EXISTING reqwest client (ring TLS, no 2nd provider), is
  destructive-gated (a frame requires `allow_destructive`), origin-scoped (cross-origin ws/wss carries
  no creds, SEC-07), and bounded (8×500ms read + clean close). A latent scope-gate bug (ws:// always
  OutOfScope) was found and fixed; the SC2 echo round-trip is its regression test.
- **Output is honest across formats (P38, §9.3/OUT-09).** The recovered REST/GraphQL/WS surface + the
  §9.3 capability table render in JSON/NDJSON/SARIF. The table is feature-complete: every known
  adapter has a row (a feature-disabled one reports `Unavailable`, never omitted); there is no
  `NotPresent` variant (absence is `NotObserved`); no format emits `not_present`/a misleading `clean`.
- **Determinism + byte-unchanged default hold (P39, BUILD-11/12).** The recovery + capability paths
  are byte-identical across runs (sorted/deduped, no RNG); the default dep-graph + `cargo test`
  (342/0) are unchanged; all proto-* graphs are banned-dep-class-clean.

## Per-requirement verdict (met — code + test + review grounded)
- **ADAPTER-01 (uniform §9.2 seam):** MET — `ProtocolAdapter` trait; all adapters implement it; `execute` is the sole I/O method routing through the harness.
- **ADAPTER-02 (§9.3 honest capability registry):** MET — 7-status lattice, no `NotPresent`; `adapter_capability_table` complete; `protocol_capability` + `protocol_output` tests.
- **OPENAPI-01..04 (REST recovery/fusion/reachability/read-only):** MET — `openapi.rs` import + recover + §9.1 fusion; mutating POLICY_BLOCKED; `openapi_adapter`/`openapi_integration`.
- **GRAPHQL-01..03 (introspection + §9.5 ladder + read-only exercise):** MET — `graphql.rs`; reserved EnumBudget; four-way distinction; `graphql_adapter`/`graphql_integration`.
- **WS-01 (discover + normalize):** MET — jstier2 + qjs → `ws_endpoints`; `WsAdapter` normalize; `ws_integration` sc1 + `sc1_jstier2_recovers_ws_endpoints_from_js`.
- **WS-02 (origin-scoped identity):** MET — `decorate_for_upgrade` + origin-scoped jar; `ws_integration::sc3` (firing control); security review Claim 3.
- **SEND-03 (gated one-shot WS send):** MET — `Harness::ws_send`; `ws_integration::sc2`; security review Claim 2; scope-gate bug fixed.
- **DEPS-01 (producer-consumer edges):** MET — `correlate`/`EffectLink` (openapi.rs), finding-gated growth.
- **OUT-09 (recovered surface + capability table across formats):** MET — P38 rendering; `protocol_output`.
- **SEC-07 (cross-origin credential isolation across all protocol egress):** MET — `ws_integration::sc3` + `sec06_isolation` + send-monopoly scan; security review Claim 3/4.
- **BUILD-11 (byte-unchanged default + clean adapter graphs):** MET — graph sha256 == a7753795…; banned-dep + isolation gates PASS. (static-link/ldd/byte-hash CI-only.)
- **BUILD-12 (net-free determinism + reproducible release):** MET (local half) — determinism test + net-free fixtures; reproducible byte-hash CI-only.

## Guardrails (8) — held
Single-static-musl default byte-unchanged (RT:B2); ONE gated send chokepoint (§9.2, source-scan +
firing controls); black-box fitness unchanged; no un-earned abstraction (adapters minimal, anti-
features deferred → v7); honesty contract (§9.3, no NotPresent/clean); origin-scoping (SEC-07); no new
banned dep class (ring, no aws-lc/`*-sys`); determinism (sorted outputs, bounded windows, reserved
budgets).

## Honest limits (v6)
Default no-browser path stays a black-box approximation; WS/GraphQL/REST recovery is opt-in +
feature-gated. Message-mutation campaigns, subscription fuzzing, binary/protobuf WS frames = deferred
anti-features (→ v7). The musl static-LINK / ldd / reproducible-byte-hash legs are CI-ONLY (toolchain
absent locally) — marked, not faked; the dependency-CLASS gate is the runnable local release leg and
is green. The mutating JSON door (`inject_json`) exists but has no caller yet (reserved; no live
mutation path) — the security review noted this as expected, not a gap.

## Close decision
v6.0 SHIPPED: requirements met, independent security review PASSED (no High/Critical, nothing to
track), MILESTONE-AUDIT PASS (HIGH grounding). Presented to the co-driver at the close gate.
