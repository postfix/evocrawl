# Roadmap: EvoCrawl (Rust) — v15.0 Evolutionary discovery: runtime loop closure + protocol-family parity

## Overview

**Make v13's evolutionary active-discovery loop actually run at runtime, then bring the three v10 protocol
families to discovery parity on it.** The requirements-interrogator (code-verified) found v13 shipped the
discovery MACHINERY (pure `realize_invoke`/`discover_active`/`reachability_verdict`, trait methods for
openapi/graphql/ws, the `Engine::run` op-pass scaffold at `evo/mod.rs:380-432`, `w_discover`) + static
recovery (`enrich_surface`) + unit tests — but **never wired the active loop into a scan**:
`default_executor.rs:594 Action::Invoke => {}`, `observed_op_reveal` never overridden in `src`
(`execute.rs:139` default `None`), `calibrated_ops` hardcoded `0` in every runtime executor ⇒ `w_discover`
(`fitness.rs:113`) contributes 0, `crawl.rs` has no discovery dispatch. The loop is **dormant at runtime for
all six families**. "Parity" cannot extend a loop that does not run.

**Co-driver scope LOCK (kickoff, FORK 0):** v15 FIRST makes the loop real (realize `Action::Invoke` →
trait-`synthesize` → **metered** `execute_for_discovery` → `Harness`; feed `observed_op_reveal`; coordinator
dispatch with a scan-scoped reserved budget), proven **end-to-end on the openapi/graphql/ws trio**
(`calibrated_ops > 0` in a real net-free scan; `w_discover` ablation > 0), THEN rides it for SOAP / gRPC-Web
/ AsyncAPI at honest ceilings. Off-by-default `discover` extended (zero new crate DECLARATION — quick-xml /
base64 / serde_norway already v10 optional deps; default binary byte-unchanged, sha `a7753795…`).

**Per-family ceilings (research-locked; in REQUIREMENTS.md):** gRPC-Web synthesis/active-probe `Degraded`
(no descriptor; protobuf banned) — observe-only; AsyncAPI `ws://` publish is fire-and-forget (no
same-socket echo ⇒ ≥2-of-3 UNCONFIRMABLE, never `Confirmed`) while the `http`/`https` channel leg IS
echo-observable; AsyncAPI broker channels first-class `Unavailable`; SOAP + AsyncAPI-http active legs
destructive-gated (`PolicyBlocked` without `--allow-destructive`).

**Both independence gates fired + folded at intake.** Requirements-interrogator RESHAPED the milestone
(BLOCKER F1 — dormant loop → wire-then-parity). Roadmap-red-team (code-verified) then confirmed the two
load-bearing verdicts — **the P84/P85 split holds** (Engine-level realization is coordinator-independent IF
the executor adapter-registry + counting are P84 deliverables) and **the trio witness is net-free +
read-safe achievable** (openapi `execute_for_discovery` threads `_disc` into a read-classified GET; a
loopback raw-tokio echo fixture yields ≥2-of-3 → Confirmed → `calibrated_ops>0`, no live server) — and
surfaced 1 BLOCKER + 5 MAJOR + 4 MINOR, all folded below.

**Resolved design forks (in REQUIREMENTS.md):** [FORK:milestone-shape] → wire-runtime-loop-then-parity
(FORK 0); [FORK:discovery-depth] → full-loop-where-achievable-else-Degraded; [FORK:grpcweb-ceiling] →
observe-only Degraded; [FORK:metered-discovery-door] → metered variant through the existing gated chain (no
new egress).

**Why this is tractable — the machinery is shipped; the gap is the wiring.**
- **The op-pass already exists and is correct-if-fed.** `Engine::run` (`evo/mod.rs:380-432`) reads
  `observed_op_reveal()` and runs the RNG-free op-level dependency-ordered insertion — it just always reads
  `None` today. Overriding `observed_op_reveal` in the real executor lights it up (it needs seeded producer
  Invoke genes — red-team M3).
- **The helpers are adapter-agnostic.** `realize_invoke:441` / `probe_with_token:1015` / `discover_active:
  1051` / `reachability_verdict:960` take `&dyn ProtocolAdapter` — they need a runtime caller, not a rewrite
  (but `realize_invoke` must be routed through the METERED door — red-team BLOCKER B1).
- **Precedents exist.** v13 `replay_as_metered`/`inject_json_read_metered` = reserved-budget metered doors
  (SOAP/AsyncAPI variants copy the pattern); `tests/common` raw-tokio FixtureServer is the net-free loopback
  substrate for the P86 witness.

**The dependency-ordered build sequence fixes the risk gradient:**

| Phase | Risk | Lands |
|-------|------|-------|
| 84 — Runtime realization foundation (executor + engine) | **medium-HIGH** | executor adapter-registry field + `calibrated_ops`/`recovered_ops`/`correlated_links` counting + **metered** realization (fixes B1) (DISCOVER-08) + `observed_op_reveal` override so `Engine::run`'s op-pass fires (DISCOVER-09). Coordinator-independent, fully unit/engine-testable. |
| 85 — Coordinator discovery dispatch + scan-scoped budget | **HIGH (top risk)** | crawl-coordinator adapter registry + op-seeding into `gene_pool` + `DiscoveryPolicy`/**scan-scoped shared reserved `DiscoveryBudget`** + surface fold-back into frontier + detect-engine surface (DISCOVER-10 dispatch half). The iceberg (M5). |
| 86 — End-to-end trio witness + fitness + runtime honesty | **HIGH** | net-free loopback-fixture witness (production adapter, no stub — m8): ≥2-of-3 → Confirmed → `calibrated_ops>0` (DISCOVER-10 witness) + `w_discover` ablation (FIT-02) + two-axis runtime honesty (DISCOVER-11). Proves the loop is no longer dormant. |
| 87 — SOAP discovery parity | **medium** | trait `normalize`/`correlate`/`synthesize` (SOAP-03/04) + NEW `inject_proto_metered` (door-body no-new-egress) + active loop destructive-gated + SOAP §9.3 row + firing control. |
| 88 — AsyncAPI discovery parity (leg-split) | **medium** | trait `normalize`/`correlate` + http-leg ≥2-of-3 + **ws-publish never-Confirmed** + broker `Unavailable` (ASYNCAPI-03/04) + NEW `ws_send_metered` + `classify_probe` `http` arm + AsyncAPI §9.3 rows + firing control. |
| 89 — gRPC-Web observe-only Degraded | **low** | trait `normalize`/`correlate` observe-only (GRPCWEB-03) + honest `Degraded` synthesis/active + no-protobuf-body assertion (GRPCWEB-04) + gRPC-Web §9.3 row + firing control. |
| 90 — Honest output, safety, determinism, release & close | **low** | cross-format serialization/round-trip over the now-complete coverage table (OUT-18) + send-monopoly/hygiene final (SEC-17) + full byte-unchanged/banned-dep + positive discover-graph membership (BUILD-29) + determinism/release/docs (BUILD-30) + security review + MILESTONE-AUDIT. |

P84 is mechanically contained (executor+engine, fully unit-testable, no concurrency). **P85 is the true top
risk** (red-team M6): the adapter-registry lifecycle, op-seeding, concurrent scan-scoped budget partitioning,
and surface fold-back into the detect engine. P86 carries the load-bearing acceptance witness on that
plumbing. Families (87–89) then ride a proven loop at decreasing risk; close (90) is low-risk serialization +
hardening + the independent gates. AsyncAPI's F2 leg-split (88) is well-understood (the ws-publish-never-
Confirmed control is structurally forced) — kept `medium`, not moved earlier.

---

## Phase details

### Phase 84 — Runtime realization foundation (executor + engine)
**Goal:** make v13's dormant loop real at the executor/engine level — the real executor gains an adapter
registry + discovery counting, realizes an `Action::Invoke` gene through the **metered** door, and feeds the
op-level reveal map so `Engine::run`'s op-pass fires — coordinator-independent, with byte-unchanged-default
and metered non-starvation proven from the first file.
**Requirements:** DISCOVER-08, DISCOVER-09, SEC-17 (realization-path scan), BUILD-29 (byte-unchanged leg).
**Success criteria:**
1. `default_executor` (and `sidecar_executor` where applicable) gains an **adapter-registry field**
   (`{harness, forms}` today — `default_executor.rs:374-406`) + `recovered_ops`/`inferred_schemas`/
   `correlated_links`/`calibrated_ops` counting (no longer hardcoded 0, `:594,699-705`), and realizes an
   `Action::Invoke`: `realize_invoke` → the adapter's **TRAIT** `synthesize` → a **METERED** door
   (`execute_for_discovery`/`probe_with_token`, reserved `DiscoveryBudget`) → `Harness`. **BLOCKER B1 fix:**
   the shipped `realize_invoke` (`discover.rs:441`) calls the UNMETERED `execute` (⇒ `replay_as`, shared
   detect budget) — v15 routes runtime realization through the metered door. The **real-path non-starvation
   invariant test is written against the ACTUAL executor realization path** (not the library helper): realized
   discovery spends ONLY the reserved partition.
2. The real executor overrides `observed_op_reveal()` (`execute.rs:139`) to return the `ObservedOpRevealMap`
   accumulated from `correlate` → `EffectLink`s; **proven at `Engine::run` level (coordinator-independent):** a
   hand-built pool with a PRODUCER `Invoke` gene + a test executor returning a non-empty reveal map yields a
   consumer Invoke next generation; absent an edge, the population is byte-identical to the no-op-reveal run
   (determinism; RNG-free op-insertion).
3. Byte-unchanged default: `discover_cfg_coverage` `nm` gate 2/2 + `cargo tree -e no-dev` default graph
   unchanged; the recursive send-monopoly scan covers the realization path + `src/evo/discover.rs` and fires
   under `test-bypass`.

### Phase 85 — Coordinator discovery dispatch + scan-scoped budget
**Goal:** wire the discovery loop into an actual scan — the crawl coordinator owns the adapter registry,
seeds producer Invoke genes, plumbs a scan-scoped reserved budget, and folds discovered ops back into the
crawl + detect surface. (The iceberg the red-team flagged; split out from the witness so each is verifiable.)
**Requirements:** DISCOVER-10 (dispatch half).
**Success criteria:**
1. `crawl.rs run_esm` (today `DefaultExecutor::new(harness, forms)` + `gene_pool(&[])` per page in a
   concurrent `JoinSet` — `crawl.rs:564,1003`) builds + owns the adapter registry and hands it to the per-page
   discovery executors; recovered ops **seed producer `Invoke` genes** into `gene_pool` (so the op-pass can
   fire — red-team M3).
2. `DiscoveryPolicy` + a **SCAN-SCOPED shared reserved `DiscoveryBudget`** are plumbed through the concurrent
   per-page executors; a **scan-scale non-starvation test** proves probe volume is bounded ACROSS concurrent
   pages (the per-call partition, `discover.rs:857`, does not — red-team M5), and discovery never deducts from
   the shared detect budget.
3. Discovered/reachable ops fold into the frontier AND the v2 detect-engine surface
   (`rest_operations`/`concrete_get_endpoints`); a coordinator-level test shows a discovered op appears in the
   detect surface. Byte-unchanged default held.

### Phase 86 — End-to-end trio witness + fitness + runtime honesty
**Goal:** prove — end-to-end on the openapi/graphql/ws trio, net-free — that the loop is no longer dormant,
with honest two-axis reachability and an effective `w_discover`.
**Requirements:** DISCOVER-10 (witness), DISCOVER-11, FIT-02.
**Success criteria:**
1. **End-to-end trio witness (the acceptance proof):** a real net-free **loopback-fixture** scan
   (`tests/common` raw-tokio FixtureServer reflecting `_disc`; the **production `OpenApiAdapter`** over the
   real gated door, NOT a stub — red-team m8) reaches `Confirmed` reachability via an actually-executed
   ≥2-of-3 probe and yields `calibrated_ops > 0`; a paired NON-reflecting fixture stays `Unconfirmed`. The
   openapi GET leg is read-classified (no `--allow-destructive`); the graphql leg counts ONLY if `synthesize`
   embeds `_disc` into the query (red-team m7 — else openapi-alone satisfies the witness, graphql dropped
   from the Confirmed-leg claim).
2. FIT-02: a **pre-registered ablation** (discovery-on vs discovery-off) shows a `w_discover` delta > 0
   attributable to realized discoveries (seeded, single-reading gate) — closing the v13 moot-fitness gap.
3. DISCOVER-11 two-axis honesty at runtime: reachability reaches `Probed`/`Confirmed` ONLY via an
   actually-executed ≥2-of-3 probe (never surface-inferred, never a fixture short-circuit); an unprobed op
   renders `Unconfirmed`; SOURCING (`DiscoveryProvenance`, closed enum, NO `TraceInferred`) renders
   SEPARATELY from EVIDENCE-STATUS.

### Phase 87 — SOAP discovery parity
**Goal:** bring SOAP to full parity on the now-real loop — trait `normalize`/`correlate`/`synthesize` + the
new reserved-budget SOAP metered door + the destructive-gated active leg + its own coverage row + control.
**Requirements:** SOAP-03, SOAP-04, OUT-18 (SOAP row), SEC-17 (inject_proto_metered door-body), BUILD-30 (SOAP control).
**Success criteria:**
1. TRAIT `SoapAdapter::normalize` folds an observed SOAP response into op facts (`Observed` on success, NOT
   on a fault) + TRAIT `correlate` yields producer-consumer `EffectLink`s — tested on the TRAIT methods (not
   the inherent `synthesize@211`, wrong signature — F3).
2. TRAIT `synthesize(&RecoveredOperation, &bindings) -> Option<ExecutableMessage>` bridges to the envelope
   builder + `execute_for_discovery` routes through NEW **`Harness::inject_proto_metered`** (reserved budget,
   via `inject_as_gated`); SOAP POST ⇒ `classify_probe` `Mutating` ⇒ active under `--allow-destructive`,
   `PolicyBlocked` without it; real-path non-starvation test; a **door-body-scoped no-new-egress assertion**
   for `inject_proto_metered`.
3. The SOAP `discovery_coverage_table` row renders its two-axis status; a firing negative control (positive
   fires on a discoverable SOAP fixture, control does not); byte-unchanged default held (`discover` extended
   to add `proto-soap`).

### Phase 88 — AsyncAPI discovery parity (leg-split)
**Goal:** bring AsyncAPI to honest parity — trait `normalize`/`correlate`, the http-channel active leg, the
**structurally-unconfirmable ws-publish leg**, first-class broker `Unavailable`, its own rows + control.
**Requirements:** ASYNCAPI-03, ASYNCAPI-04, OUT-18 (AsyncAPI rows), SEC-17 (ws_send_metered door-body), BUILD-30 (AsyncAPI control).
**Success criteria:**
1. TRAIT `AsyncApiAdapter::normalize` folds an observed ws/http message into channel/op facts + a REAL
   `correlate` replaces the empty stub (`asyncapi.rs:396`); broker-bound channels yield NO op (`Unavailable`,
   not faked) — tested on the TRAIT methods.
2. The **http/https leg** (`inject_json`) reaches ≥2-of-3 under `--allow-destructive` (requires a
   `classify_probe` `"http"` arm — today `Unknown`→`PolicyBlocked`, `discover.rs:946`); the **ws-publish leg
   NEVER renders `Confirmed`/`Supported`** even under `--allow-destructive` (fire-and-forget, no echo —
   BLOCKER F2; the discriminating negative control); active sends route through NEW **`ws_send_metered`**
   (door-body no-new-egress); `PolicyBlocked` without the flag; real-path non-starvation.
3. The AsyncAPI `discovery_coverage_table` rows render (http leg + ws-publish + broker Unavailable); a firing
   negative control; byte-unchanged default held (`discover` extended to add `proto-asyncapi`, pulling
   `proto-ws` + serde_norway).

### Phase 89 — gRPC-Web observe-only Degraded parity
**Goal:** bring gRPC-Web to its honest ceiling — trait `normalize`/`correlate` from observed frames, with
synthesis/active-probe `Degraded` (no descriptor; protobuf banned) + its own row + control.
**Requirements:** GRPCWEB-03, GRPCWEB-04, OUT-18 (gRPC-Web row), BUILD-30 (gRPC-Web control).
**Success criteria:**
1. TRAIT `GrpcWebAdapter::normalize` folds an observed grpc-web frame (`normalize_response@131`:
   service/method/path + `grpc-status`) into op facts (`grpc-status:0` ⇒ `Observed`; non-zero ⇒ not) + TRAIT
   `correlate` where observable — pure, bounds-checked, panic-free on malformed framing, no protobuf crate.
2. NO trait `synthesize` override ⇒ the op-loop gets `None` ⇒ no gRPC-Web message is built or sent; the §9.3
   row reports `Degraded` (descriptor-absent reason); a **source-scoped assertion** that no discovery-path
   code constructs a gRPC-Web message body.
3. The gRPC-Web `discovery_coverage_table` row renders `Degraded`; a firing negative control; byte-unchanged
   default held (`discover` extended to add `proto-grpcweb`).

### Phase 90 — Honest output, safety, determinism, release & close
**Goal:** serialize the (now-complete) coverage table + discovered-op surface honestly, re-assert the
safety/determinism/byte-unchanged gates over the full composition, refresh docs, run the independent security
review + MILESTONE-AUDIT.
**Requirements:** OUT-18 (serialization), SEC-17 (final), BUILD-29 (final), BUILD-30 (aggregate + release).
**Success criteria:**
1. The v15 discovered-op surface + the per-family two-axis coverage table (rows landed in 87–89) serialize
   across JSON / NDJSON / SARIF 2.1.0 (round-trip); run-level reachability is populated ONLY by an executed
   probe (else `Unconfirmed`), kept separate from the static build-capability table; `Unavailable` when a
   family feature is off.
2. SEC-17 final: recursive scan + door-body assertions (both metered doors) + credential/PII hygiene (no
   secret in any discovered-op output / `EffectLink`) + per-request gate denial (out-of-scope/blocklisted).
   BUILD-29 final: `discover` = the 6-family composition, zero new crate declaration; `cargo tree -e no-dev`
   default sha256 == full `a7753795b130fcedf4d01ed4c55d0acccba70f739664c5faa04910406e0c6f34` (mismatch = hard
   fail); **positive discover-graph membership assertion** (exactly the 6 features / 3 added crates — m9);
   extended `discover` graph banned-dep-class-clean; `banned-dep-gate.sh` extended + firing control;
   `discover_cfg_coverage` 2/2; clippy 0 new.
3. Net-free deterministic suite green (pure normalize/correlate/synthesize byte-identical; reachability +
   realization deterministic; the P86 witness deterministic on the fixture); aggregate re-run of the
   per-family firing controls; `--release --target x86_64-unknown-linux-musl` (default + `--features
   discover`) ldd-clean static-PIE (musl reproducible-hash leg CI-only if toolchain absent); README +
   ARCHITECTURE refreshed (runtime loop closure, family parity, ceilings, discover-graph dep note);
   independent security review + MILESTONE-AUDIT = PASS.

---

## Traceability

| REQ-ID | Phase | Success criterion |
|---|---|---|
| DISCOVER-08 | 84 | SC1 (adapter registry + metered realization; B1 fix; real-path non-starvation) |
| DISCOVER-09 | 84 | SC2 (observed_op_reveal override; op-pass fires at Engine level; determinism) |
| DISCOVER-10 | 85 (dispatch) + 86 (witness) | 85-SC1/2/3 (registry, op-seeding, scan-scoped budget, fold-back) + 86-SC1 (end-to-end trio witness) |
| DISCOVER-11 | 86 | SC3 (two-axis runtime honesty; Confirmed only via executed probe) |
| FIT-02 | 86 | SC2 (w_discover ablation delta>0) |
| SOAP-03 | 87 | SC1 (trait normalize/correlate) |
| SOAP-04 | 87 | SC2 (trait synthesize + inject_proto_metered active loop, destructive-gated) |
| ASYNCAPI-03 | 88 | SC1 (trait normalize/correlate; broker Unavailable) |
| ASYNCAPI-04 | 88 | SC2 (http leg ≥2-of-3; ws-publish never Confirmed; ws_send_metered) |
| GRPCWEB-03 | 89 | SC1 (trait normalize/correlate observe-only) |
| GRPCWEB-04 | 89 | SC2 (Degraded synthesis/active; no-protobuf-body assertion) |
| OUT-18 | 87/88/89 (per-family rows) + 90 (serialization) | 87-SC3 + 88-SC3 + 89-SC3 + 90-SC1 |
| SEC-17 | 84 (realization scan) + 87 (inject_proto_metered) + 88 (ws_send_metered) + 90 (final) | 84-SC3 + 87-SC2 + 88-SC2 + 90-SC2 |
| BUILD-29 | 84/87/88/89 (per-phase byte-unchanged) + 90 (full gate + positive membership) | 84-SC3 + 90-SC2 |
| BUILD-30 | 87/88/89 (per-family controls) + 90 (aggregate + determinism + release) | 87-SC3 + 88-SC3 + 89-SC3 + 90-SC3 |

**Coverage: 15/15 requirements mapped across 7 phases (84–90). 100%.**

---
*v15.0 Evolutionary discovery roadmap. Phases continue from v14's 83. BOTH independence gates fired + folded:
requirements-interrogator (reshaped the milestone — dormant runtime loop → wire-then-parity) AND
roadmap-red-team (B1 metered realization; M2 executor-adapter foundation into P84; M3 op-seeding into P85;
M4/m10 per-family rows + controls into 87–89; M5 P85 split + scan-scoped budget; M6 P85 = top risk; m7
graphql echo; m8 production-adapter-over-loopback witness; m9 positive discover-graph membership). Pending
co-driver approval.*
