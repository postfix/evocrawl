---
author: architect
responsible: architect
phase_type: implementation
hard_bar: true
security_relevant: true
design_fork: false
---

# Phase 87 — Context

**Gathered:** 2026-07-22
**Status:** Ready for planning

<domain>
## Phase Boundary

Bring **SOAP** to full discovery parity on the now-proven active-discovery loop (P84 executor
realization → P85 coordinator dispatch → P86 end-to-end trio witness). SOAP gains: TRAIT
`normalize`/`correlate`/`synthesize` overrides (the op-loop calls the trait, NOT the inherent
`synthesize@211` which has the wrong signature — interrogator F3); a NEW reserved-budget SOAP
metered door (`Harness::inject_proto_metered`, FORK 3 — routing through `inject_as_gated`); a
destructive-gated active leg (SOAP POST ⇒ `classify_probe` `Mutating` ⇒ active only under
`--allow-destructive`, `PolicyBlocked` without it); its own two-axis `discovery_coverage_table`
row; and a firing negative control.

Out of scope (later phases): gRPC-Web honest-Degraded parity (88 — leg name differs; that is
AsyncAPI in the ROADMAP, gRPC-Web is folded into its own family phase); AsyncAPI leg-split parity
+ `ws_send_metered` (88); cross-format serialization + release hardening + the full extended-
`discover` BUILD-29 membership gate (90). This phase extends `discover` to add ONLY `proto-soap`.
</domain>

<decisions>
## Implementation Decisions

### Trait-not-inherent (interrogator F3)
- **D-01:** The op-loop (`realize_invoke_metered`, `probe_with_token`) calls the TRAIT
  `ProtocolAdapter::{normalize,synthesize,correlate,execute_for_discovery}`. SOAP's existing
  inherent `synthesize(&SoapOperation)@211` / `exercise`/`classify_response` are RETAINED unchanged
  (SOAP-02 library surface, existing tests green); the new TRAIT overrides BRIDGE to them. Tests
  target the TRAIT methods.

### Metered door (FORK 3, interrogator F6)
- **D-02:** `inject_proto` currently calls `inject_as` (= `inject_as_gated` with
  `enforce_method_gate=true, metered=None`) — NOT `inject_as_gated` directly, so the metered
  variant is NOT a one-arg swap. NEW `Harness::inject_proto_metered` builds the SAME
  `Locus::ProtoBody` candidate and calls `inject_as_gated(identity, &cand, body, true,
  Some(enum_budget))` — keeping gate 2 (destructive-method: a SOAP POST needs `allow_destructive`)
  AND drawing gate 4 from the RESERVED partition. NO new egress / send-class / client. Gated
  `#[cfg(feature="discover")]` (discovery-only); the general `src/detect/**` scan EXEMPTS harness.rs,
  so a door-body-scoped no-new-egress assertion (mirroring `race_burst_body_no_direct_egress`) with
  an in-body `test-bypass` control guards it and FIRES under `--features test-bypass`.

### Destructive-gate honesty (locked-constraint #3)
- **D-03:** SOAP method is `POST` ⇒ `classify_probe` already maps it `Mutating` (no change to
  `classify_probe`). The realize path sends via `inject_proto_metered`; without `--allow-destructive`
  gate 2 denies (MethodDenied) ⇒ empty observations ⇒ a NEUTRAL realization (no false clean, no
  budget spent — gate 2 precedes gate 4). Under `--allow-destructive` the reserved partition is
  spent (real-path non-starvation) and the shared detect budget is untouched.

### Coverage row (SC3 / OUT-18, red-team M4)
- **D-04:** Replace the trio-hardcoded soap `discover → Unavailable` row with SOAP's real two-axis
  status: `normalize`/`correlate` `Supported`; `discover` `DiscoveryOnly`; a soap `active-probe`
  `PolicyBlocked` row (the destructive gate). grpcweb/asyncapi stay `Unavailable` (their own phases).

### the agent's Discretion
- SOAP correlate direction (downstream = LATER observation in the vector — deterministic by order);
  net-free SOAP fixture body shape (a 200 success envelope vs a 500 `<Fault>`); evidence-status of a
  normalize'd op (`Unconfirmed` — a single observation never confirms; no schema inferred, unlike
  openapi's `Inferred`).
</decisions>

<disciplines>
## Lenses surfaced for this phase

~~~yaml
disciplines:
  - section: "inline"
    name: "send-monopoly-extend-never-bypass"
    scope: ["src/detect/harness.rs inject_proto_metered", "src/protocol/soap.rs execute_for_discovery"]
    guidance: "The new SOAP active leg adds NO new egress. inject_proto_metered delegates to the private inject_as_gated chain and nothing else; the adapter constructs no client. A door-body-scoped assertion proves it and fires under test-bypass."
    rationale: "ONE gated metered chokepoint is the milestone's load-bearing invariant."
  - section: "inline"
    name: "destructive-honesty-no-false-clean"
    scope: ["src/protocol/soap.rs", "src/evo/discover.rs classify_probe"]
    guidance: "A SOAP POST is Mutating. Without --allow-destructive the active leg is PolicyBlocked (a NEUTRAL gate-denied realization), never a fabricated clean/confirm. normalize is Observed on a 200 response, NOT on a fault."
    rationale: "Black-box, read-safe default; destructive is opt-in."
~~~
</disciplines>

<canonical_refs>
## Canonical References

- `.planning/ROADMAP.md` §Phase 87 (lines 138-153) — Goal + 3 Success Criteria (acceptance spec).
- `.planning/REQUIREMENTS.md` — SOAP-03, SOAP-04, OUT-18 (SOAP row), SEC-17 (inject_proto_metered door-body), BUILD-30 (SOAP control); `## Locked constraints`; FORK 3.
- `.planning/phases/{84,85,86}/SUMMARY.md` — executor realize path, coordinator dispatch, production-TRAIT-synthesize precedent (`openapi_synthesize`).
- `src/protocol/soap.rs` (inherent synthesize@211/exercise/classify_response, `_bypass_direct_send`@1038), `src/protocol/openapi.rs` (the trait-override precedent), `src/detect/harness.rs` (inject_proto@593, inject_as/inject_as_gated, replay_as_metered, race_burst in-body control), `src/evo/discover.rs` (classify_probe, discovery_coverage_table, realize_invoke_metered), `tests/discover_runtime.rs` (non-starvation precedent), `tests/sec_regression.rs` (race_burst_body_no_direct_egress precedent), `tests/discover_cfg_coverage.rs` (nm markers).
</canonical_refs>

<code_context>
## Existing Code Insights

### Reusable Assets
- Inherent `SoapAdapter::synthesize(&SoapOperation)@211` (envelope builder), `exercise`, `classify_response` — the SOAP-02 library the TRAIT overrides bridge to.
- `SoapAdapter::import_wsdl`'s XXE-safe quick-xml event loop + `local_name`/`attr_value` helpers — reused for SOAP response parsing (normalize/correlate leaves + op name).
- `Harness::inject_as_gated` (private, `enforce_method_gate` + `metered` toggles) — the SOLE gate chain the new door delegates to.
- P84 `DefaultExecutor` realize path (`realize_invoke_metered` → TRAIT synthesize → `execute_for_discovery` → metered door) + `DiscoveryBudget` reserved partition.
- `race_burst_body_no_direct_egress` (tests/sec_regression.rs) — the harness.rs-exempt door-body-scan pattern with an in-body test-bypass control.

### Integration Points
- `discover` feature EXTENDED to add `proto-soap` (Cargo.toml) — the discover graph now pulls quick-xml/base64 (already v10 optional deps; ZERO new crate declaration).
- `discovery_coverage_table` (`src/evo/discover.rs`) SOAP row edit lands in THIS phase (red-team M4).
</code_context>

<specifics>
## Specific Ideas
- The SOAP `execute_for_discovery` derives content-type from the envelope namespace (SOAP 1.1 → `text/xml` + empty `SOAPAction`; 1.2 → `application/soap+xml`), mirroring the inherent `exercise`, then sends via `inject_proto_metered`.
- The firing control: positive fires on a discoverable SOAP fixture (success response → normalize op; linked responses → 1 EffectLink; recovered op → synthesize envelope); the negative control (fault response / no-endpoint op / unlinked responses) does NOT fire.
</specifics>

<deferred>
## Deferred Ideas
- The full BUILD-29 extended-`discover` positive-membership gate (EXACTLY 6 proto-* + 3 crates) — P90. This phase adds a `discover`-graph banned-class-clean check to the banned-dep-gate.
</deferred>

---

*Phase: 87-soap-discovery-parity*
*Context gathered: 2026-07-22*
