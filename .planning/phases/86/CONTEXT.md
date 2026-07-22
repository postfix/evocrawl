---
author: architect
responsible: architect
phase_type: implementation
hard_bar: true
security_relevant: true
design_fork: false
---

# Phase 86 — Context

**Gathered:** 2026-07-21
**Status:** Ready for planning (retrospective — authored at close; build agent errored before writing artifacts, lead finished + verified)

<domain>
## Phase Boundary

Prove — **end-to-end on the openapi/graphql/ws trio, NET-FREE** — that v13's active-discovery
loop (realized at the executor/engine level in P84, wired to the coordinator in P85) is **no
longer dormant**, with honest two-axis reachability and an **effective `w_discover`** fitness
term. This is the milestone's acceptance proof (`calibrated_ops > 0` via an actually-executed
probe against a loopback fixture, over the PRODUCTION adapter and the real gated door — NOT a
stub, red-team m8).

Out of scope (later phases): SOAP / gRPC-Web / AsyncAPI TRAIT surfaces (87–89); cross-format
serialization + release hardening (90).
</domain>

<decisions>
## Implementation Decisions

### Trio scoping (honest — red-team m7)
- **D-01:** Only the **openapi** leg reaches `Confirmed` + calibrated. This is stated up front,
  not discovered at the end.
- **D-02:** GraphQL's `synthesize` embeds the `_disc` binding as a selection-set **field name**
  (`query { <field> { _disc } }`), NOT the token **value** — so a reflecting fixture cannot echo
  the run-scoped token ⇒ `reachability_verdict` sees 0 hits ⇒ never `Confirmed`. Honestly DROPPED
  from the Confirmed-leg claim (red-team m7: else openapi-alone satisfies the witness).
- **D-03:** WebSocket send is write-ish egress ⇒ `classify_probe` ⇒ `Mutating` ⇒ `PolicyBlocked`
  in the default (net-free, read-safe) gate ⇒ never probed. Honestly DROPPED.

### Forms-guard (carried from P85 verification)
- **D-04:** P85's dispatch rides the `!forms.is_empty()` ESM spawn guard. Rather than widen the
  runtime guard (new per-page egress surface, out of P86 scope), the witness is a **net-free
  integration test** that drives the PRODUCTION `OpenApiAdapter` + `discover_active` + the real
  `DefaultExecutor` realize path directly over a loopback `FixtureServer` — exactly the shape the
  ROADMAP build table (line 59) + red-team confirmation (line 33) specify ("net-free loopback
  fixture; production adapter, no stub"). No runtime coordinator rewiring; no live server.

### Production fix (FIT-02 root cause)
- **D-05:** `openapi_synthesize` gains a **guarded op-id fallback**: when a realize-stub op carries
  the operation only as its op-id (`"METHOD url"`, empty `endpoint`/`method` — the schema-blind
  `realize_invoke_metered` stub from P84), parse the op-id so the PRODUCTION adapter realizes a
  CONCRETE metered probe. The `discover_active` path (populated `endpoint`) is byte-unchanged.
  This closes the residual moot-fitness gap FIT-02 targets: before the fix the production
  executor-realize path synthesized an empty-endpoint (gate-denied) message ⇒ `calibrated_ops`
  structurally 0.

### the agent's Discretion
- Fixture design (reflecting vs non-reflecting `/api` route); ablation weight choice (w_discover=25
  with all other v3 proxies held identical across arms for isolatability).
</decisions>

<disciplines>
## Lenses surfaced for this phase

~~~yaml
disciplines:
  - section: "inline"
    name: "honest-reachability"
    scope: ["tests/discover_witness.rs", "src/evo/discover.rs reachability_verdict"]
    guidance: "A leg counts toward the Confirmed-leg claim ONLY if it actually executes a probe that echoes the run-scoped token; a leg that structurally cannot echo (graphql field-name binding) or is policy-blocked (ws Mutating) is DROPPED, not fudged."
    rationale: "The whole point of P86 is to prove the loop runs WITHOUT overclaiming which legs run."
    override_signals:
      - "A future phase makes graphql synthesize embed the token VALUE (then the graphql leg legitimately counts)."
~~~
</disciplines>

<canonical_refs>
## Canonical References

- `.planning/ROADMAP.md` §Phase 86 (lines 119-136) — Goal + 3 Success Criteria (acceptance spec).
- `.planning/REQUIREMENTS.md` — DISCOVER-10 (witness part), DISCOVER-11, FIT-02.
- `.planning/phases/84/SUMMARY.md`, `.planning/phases/85/SUMMARY.md` — the executor + coordinator surfaces P86 builds on.
- `tests/common` — raw-tokio `FixtureServer` loopback substrate (net-free).
</canonical_refs>

<code_context>
## Existing Code Insights

### Reusable Assets
- `tests/common::FixtureServer` — net-free loopback HTTP server; a reflecting `/api` route echoes `_disc`.
- Production `OpenApiAdapter` (`src/protocol/openapi.rs`) — `discover`/`normalize`/`synthesize`/`classify_probe`/`concrete_get_endpoints`.
- P84 `DefaultExecutor` realize path (`realize_invoke_metered` → `execute_for_discovery` → `Harness::replay_as_metered`) — the real gated door.
- `DiscoveryProvenance` / `DiscoveryEvidence` closed enums (NO `TraceInferred`) — the two independent honesty axes.

### Integration Points
- The witness exercises the real coordinator-realize path via the executor, not a stub.
</code_context>

<specifics>
## Specific Ideas
- The FIT-02 ablation is a PRE-REGISTERED protocol (recorded in the test before the run): ON=adapter registered ⇒ realized+canary-echoed ⇒ calibrated_ops>0; OFF=no adapter ⇒ calibrated_ops=0; delta == calibrated_ops(ON) × w_discover, attributable only to realized discovery.
</specifics>

<deferred>
## Deferred Ideas
- Widening the runtime ESM spawn guard to form-free pages (P85 finding) — only if a future runtime (not test) path needs form-free discovery. Not required by the witness.
</deferred>

---

*Phase: 86-end-to-end-trio-witness*
*Context gathered: 2026-07-21*
