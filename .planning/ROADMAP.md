# Roadmap: EvoCrawl (Rust) — v20.0 Deep DOM-XSS: evolutionary taint, SPA reach & client-side gadget chains

## Overview

**Deepen the ALREADY-SHIPPED v4 Tier-5 chromiumoxide sidecar into a first-class deep client-side DOM-XSS
detection capability — NO engine swap — across four axes:** (1) a `w_dom` GA fitness term that closes the
v4-deferred detection↔fitness loop, (2) SPA/framework reach (client routing, open shadow DOM, web
components), (3) a broadened sink/source oracle + client-side gadget families (Trusted-Types, DOM
clobbering, prototype pollution), (4) higher-fidelity taint (char/substring provenance, partial flows,
sanitizer-bypass). Co-driver scope LOCK (kickoff 2026-07-24, FORK 0): **"KEEP chromiumoxide, no engine
swap; all four depth axes in-scope."**

Both independence gates ran and are folded: a 4-agent intake research pass (stack / features / architecture
/ pitfalls, all HIGH/source-verified — `.planning/research/v20-*.md`), an adversarial
**requirements-interrogation (RESHAPE-NEEDED; 1 BLOCKER + 6 MAJOR + 7 MINOR — ✎I —
`.planning/REQUIREMENTS-INTERROGATION-v20.md`)**, and a **roadmap-red-team (RESHAPE-NEEDED; 1 BLOCKER + 5
MAJOR + 5 MINOR — ✎RT — `.planning/ROADMAP-REDTEAM-v20.md`) whose 8/8 reuse anchors re-verified with 0
wrong (2 minor text drifts).** All folded below.

**Verdict: FEASIBLE, ZERO new crates, DEFAULT dep-graph sha `a7753795…` byte-unchanged.** Every capability
is a CDP command already generated in `chromiumoxide_cdp-0.9.1` (reachable via `Page::execute<T: Command>`)
or richer JS injected into the sidecar `INIT_SCRIPT`, wired through the dep-free `proto` crate via
`#[serde(default)]` fields (the v4 `taint_markers` pattern). The core-side `w_dom` term is pure GA math over
an already-produced signal.

**The two milestone-invalidating hazards (pitfalls research + both gates):**
- **Client-side gadget-family false positives** — reachability ≠ exploitability; the most FP-prone class in
  the DAST literature. Mitigation: per-family real oracle + a FIRING negative control; `Firm`=flow+execution
  only; stage-1 (clobberable-name / pollutable-prop) is surface fact, never a `Firm` finding. **✎RT-B1
  (load-bearing): the shipped `Firm` tier is per-RUN** (one executing XSS stamps all co-occurring flows
  `Firm` — `sidecar_executor.rs:279-298`), so gadget-family `Firm` MUST be established by **per-candidate
  oracle execution** on `gadget_chain`, decoupled from the global `xss_execution`, and `w_dom`'s gadget
  reward counts ONLY those per-candidate-confirmed executions — never the coarse per-run `taint_flow_count`
  delta.
- **Real-Chrome non-determinism** — async settle / event-loop races. Mitigation: the v4 real-Chrome test
  partition (`#[cfg(feature="sidecar")]`+`#[ignore]`, never in default `cargo test`); event-driven bounded
  settle replacing the fixed 120 ms sleep; set-membership assertions.

**Interrogation folds carried into the phases (✎I):** B1 — the source expansion is
`#[cfg(feature="dom-xss")]`-gated so default `.rodata` is unchanged. M1 — `w_dom` rewards the **Firm-only**
delta. M2 — the char-provenance anchor is **offset+length, never marker bytes**. M3 — Trusted-Types ships
its own FIRING control. M4 — a capability-status+reason wire channel is added; DOM §9.3 rows feature-gated.
M5 — fresh **browser context** per sequence. M6 — the ablation splits into a net-free synthetic test + a
separate `#[ignore]` real-Chrome E2E.

**Red-team folds carried into the phases (✎RT):** B1 — per-candidate gadget-execution attribution (above).
M1 — DOMFIT-01 mapped to P112 (base) + P116 (gadget wiring). M2 — the capability-status wire channel lands
in **P113** (first producer), P118 renders. M3 — fresh-browser-context isolation pulled to **P113**; the
gadget phase split into P115 (clobbering) + P116 (prototype-pollution + `w_dom` wiring). M4 — the `dom-xss`
source extension is a **NAMED `#[cfg(feature="dom-xss")]` item** (`DOM_XSS_TAINT_SOURCES`), nm-enrollable
(cfg-attributed literals inside the anonymous-`.rodata` `TAINT_SOURCES` const would be nm-invisible). M5 —
web-component `url_allowed` denial test → P113; clobbered-form denial → P115; P118 consolidated re-assert.

**Why this is tractable — the seams are shipped (HIGH, ✎RT re-verified 8/8, file:line).** The v4 taint
machinery (`sidecar/src/main.rs` `INIT_SCRIPT`/`taintCheck`/`taint_seed_script`/`read_flows`/
`spawn_interceptor`; `src/evo/sidecar_executor.rs` `absorb`/`TaintGen`/`Firm`-`Tentative`), the `let-f`
rebind-at-END dead-code-under-default fitness mechanism (`src/evo/fitness.rs:126-133`) + cfg-gated `Weights`
fields (fields `:39-49`, Default `:67-73`; default = 5 fields `:57-62`), the CDP Fetch egress interceptor
(`url_allowed` order **`file:`-deny → scope → destructive-URL → method** — `main.rs:439-467`), the dep-free
`proto` wire crate (`WireTaintFlow`={source,sink}, no per-flow execution linkage — `proto/src/lib.rs:108-116,165`),
and the un-gated 5-entry `TAINT_SOURCES` const (`default_executor.rs:282-288`) all exist and are reused. The
`sidecar/` crate + chromiumoxide remain the ONLY self-containment breaker, disjoint from the default graph
(BUILD-06). v20 adds only: a `dom-xss`-gated `w_dom` term + its Firm-only delta counter, SPA/shadow reach +
event-driven settle + per-sequence context isolation, broadened sinks (JS) + a NAMED `dom-xss`-gated source
item, Trusted-Types-aware downgrade, two per-candidate gadget oracles, char/substring provenance,
sanitizer-bypass witnesses, and the two-axis §9.3 output.

**Locked invariants (full text in REQUIREMENTS.md):** KEEP chromiumoxide; DEFAULT dep-graph sha `a7753795…`
unchanged + nm cfg-coverage + ZERO new default-graph crate; ONE gated egress (CDP Fetch interceptor mirrors
the core `Harness` order; mutating=`PolicyBlocked` w/o `--allow-destructive`; send-monopoly fires under
`test-bypass`); honest fidelity (`xss: taint` distinct; `Firm`=flow+execution, `Tentative`=flow-alone;
`NotObserved`≠`NotPresent`; every family ships a real oracle + a FIRING negative control); deterministic
seeded net-free DEFAULT tests with real-Chrome tests `#[cfg(sidecar)]`+`#[ignore]`. All client-side depth is
opt-in behind the off-by-default `dom-xss` (core carriers) + `sidecar` (real-Chrome worker) features
(`w_dom` real-Chrome tests need `--features dom-xss,sidecar`); the `skip_serializing_if` helper is re-gated
`any(discover, dom-xss)`.

---

### Phase 112 — Foundation: `w_dom` fitness loop closure (byte-stable default)

**Goal:** Close the v4-deferred detection↔fitness loop — the flagship. Surface the Firm-only per-eval
taint-flow delta into `SequenceOutcome`, add the `dom-xss`-gated `w_dom` term, and PROVE the default
fitness/`Weights`/dep-graph are byte-unchanged. Highest-risk invariant (byte-stable default fitness) proven
FIRST; rewards the shipped v4 Firm flows immediately (no bootstrapping gap — `location.hash→innerHTML` with
execution sets `xss_execution`, stamping the flow `Firm`).

**Requirements:** DOMFIT-01 (base term — completed in P116), DOMFIT-02.

**Success criteria:**
1. `#[cfg(feature="dom-xss")] SequenceOutcome.taint_flow_count: usize` (`src/evo/execute.rs`) = the per-eval
   delta of NEW `Firm`-tier flows — `absorb` snapshots `pre_len` filtered on `confidence == Firm` before the
   flow loop, writes the delta; `Tentative` flow-alone contributes zero (✎I-M1). `skip_serializing_if`
   helper re-gated `#[cfg(any(feature="discover", feature="dom-xss"))]` (✎I-m1). Flow dedup identity stays
   `(source, sink[, kind])` — provenance fields added later are NOT part of the `Eq` dedup key (✎RT-m4).
2. `#[cfg(feature="dom-xss")] Weights.w_dom` appended AFTER the existing cfg-gated fields (`fitness.rs:39-49`
   / Default `:67-73`); `WeightedFitness::score` appends `let f = f + (o.taint_flow_count as f64) * w.w_dom;`
   at the END of the `let-f` chain (`:126-133`, v19-P110 pattern). Default `Weights` stays 5 fields; default
   `score()` byte-identical; no new RNG draw.
3. **Net-free synthetic-outcome fitness ablation (DEFAULT gate, ✎I-M6):** over synthetic
   `SequenceOutcome{taint_flow_count:k}`, deterministic + multi-seed, ON−OFF delta == `k·w_dom` EXACTLY with
   `w_dom=0` blind control (clones `discover_fitness.rs`). Pre-registered protocol + threshold written
   BEFORE the run.
4. **Separate `#[cfg(feature="sidecar")]`+`#[ignore]` real-Chrome E2E (✎I-M6):** the sidecar produces a
   non-zero **Firm** `taint_flow_count` on a known-injectable fixture, asserting a **single isolated eval**
   (multi-eval delta correctness lands with P113 context isolation — ✎RT-m2); set-membership, NOT in the
   default gate.
5. Honest steering wording: `w_dom` **reinforces execution-confirmed client-side-injectable lineages**;
   run-level Firm attribution is a documented ceiling. `w_dom` is NOT yet wired to any gadget family
   (deferred to P116, after each gadget oracle is non-vacuous AND per-candidate — ✎RT-B1).
6. DEFAULT `cargo tree -e no-dev` sha256 == `a7753795…`; `Cargo.lock` default diff EMPTY; nm cfg-coverage
   enrolls the new `dom-xss` symbols; default `cargo test` count unchanged; clippy 0 new.

**Constraints:** dom-xss-gated (default byte-identical); no wire change (reuses shipped `taint_flows` +
`xss_execution`); no new RNG draw; no new crate.

---

### Phase 113 — SPA / shadow reach + event-driven settle + per-sequence isolation + capability-status channel

**Goal:** Reach the SPA surface deeper oracles need; land the determinism fix (bounded event-driven settle),
the per-sequence browser-context isolation that makes the `w_dom` delta correct across evals, and the
capability-status+reason wire channel — all BEFORE flaky async surface or gadget oracles arrive.

**Requirements:** DOMSPA-01, DOMSPA-02, DOMSPA-03 (+ SEC-21 isolation spine; the capability-status wire
channel that OUT-22 renders at close).

**Success criteria:**
1. `INIT_SCRIPT` (JS, disjoint graph) hooks `history.pushState`/`replaceState` + `hashchange`/`popstate` →
   `st.spa_routes`; `SidecarResponse.spa_routes: Vec<String>` (`serde(default, skip_serializing_if=
   "Vec::is_empty")` ⇒ default JSON byte-identical); the sidecar merges them into `discovered_urls`
   (scope-filtered through the existing gate → crawl frontier). Navigation driven IN-PAGE; no `page.goto` to
   a guessed URL (SEC-21).
2. `attachShadow` re-hooked so **open** shadow-root sinks are covered; shared-prototype sink hooks fire
   **mode-agnostically** (a marker→`innerHTML` inside a `mode:'closed'` root IS observed — ✎I-m4); only
   closed-root **introspection / per-root sink discovery** is opaque and **records** `NotObserved` + a reason
   sidecar-side (rendered at P118 — ✎RT-M2).
3. **Capability-status+reason wire channel (✎RT-M2, ✎I-M4):** `SidecarResponse` gains a
   `Vec<{family, status, reason}>` (`serde(default, skip_serializing_if="Vec::is_empty")`) so sidecar-only
   reasons (closed-shadow-introspection / settle-timeout / un-traversed-framework) cross the stdio boundary;
   P114–P117 populate it; P118 renders it. Default output byte-identical (skip-if-empty).
4. **Event-driven bounded settle (✎I-m3):** MutationObserver quiescence + microtask-drain under a hard cap
   replaces the fixed 120 ms sleep, idempotent append-dedup flow accumulation; optionally keyed on a
   framework-router signal where reliably exposed (no acceptance hinges on it).
5. **Per-sequence browser-context isolation (✎RT-M3, ✎I-M5):** a fresh browser context (incognito) per
   sequence — OR clear `localStorage`/`sessionStorage`/cookies before each eval — so context-persisted
   sources (`storage`, `cookie`, `windowName`) cannot game the `w_dom` per-eval delta. Makes the delta
   correct from P113 onward.
6. The DEFAULT suite stays deterministic + net-free (settle/isolation exercised only in
   `#[cfg(sidecar)]`+`#[ignore]` tests); pure-Rust default tests assert flow **set membership**, never order.
   `url_allowed` denial cases: pushState-triggered off-scope `fetch` **and web-component-internal request**
   are DENIED (✎RT-M5).

**Constraints:** SPA reach + isolation are sidecar JS/CDP (zero crate); default output byte-identical; no
real-Chrome dependency in the default gate.

---

### Phase 114 — Broadened sink/source oracle + Trusted-Types awareness

**Goal:** Widen the taint surface on the now-reachable DOM: broadened native sinks + a NAMED `dom-xss`-gated
source item, and Trusted-Types-aware honest downgrade WITH its own firing control.

**Requirements:** DOMSINK-01, DOMSINK-02.

**Success criteria:**
1. `INIT_SCRIPT` hooks the broadened **native** sink set — `document.writeln`,
   `Range.createContextualFragment`, iframe `srcdoc`, `script.text`/`.textContent`, `Element.setAttributeNS`,
   `window.open`, `fetch()`/`XMLHttpRequest.open` URLs — as distinct labeled sinks (JS, disjoint graph).
2. **Sources extended via a NAMED `#[cfg(feature="dom-xss")]` item (✎RT-M4, ✎I-B1):** a
   `#[cfg(feature="dom-xss")] const DOM_XSS_TAINT_SOURCES: &[&str]` (`document.cookie`, `window.opener`,
   `location.searchParams`) chained into `mint_markers` — NOT cfg-attributed literals inside the
   anonymous-`.rodata` `TAINT_SOURCES` (those are nm-invisible). Acceptance: the symbol appears in `nm` under
   `--features dom-xss` and is **absent** from the default build; default `TAINT_SOURCES` stays 5-entry and
   default `.rodata` byte-unchanged. `taint_seed_script` gains matching seed branches (sidecar JS).
3. **Trusted-Types mode observation + honest downgrade WITH a paired FIRING negative control (✎I-M3):** an
   enforcing `require-trusted-types-for 'script'` fixture where a marker→sink flow stays `NotObserved`
   (TT-blocked, detected via throw-on-string-sink) — downgrade fires; a report-only/no-TT fixture where the
   same flow IS reported live + note (detected via `SecurityPolicyViolationEvent.disposition==="report"`) —
   the control that turns red if the downgrade over-fires. Records the TT reason into the P113 capability
   channel.
4. DEFAULT sha `a7753795…` + `Cargo.lock` diff EMPTY re-asserted; nm cfg-coverage green over the new source
   symbol; per-family firing controls green.

**Constraints:** sinks are JS (no crate); source extension is a named dom-xss item (default byte-identical);
read-safe.

---

### Phase 115 — DOM-clobbering gadget family (FP headline, part 1)

**Goal:** The first client-side gadget oracle — DOM clobbering — with a real oracle + a FIRING negative
control and **per-candidate execution-gated `Firm`** (the ✎RT-B1 mechanism), introducing the per-candidate
gadget-execution attribution the flagship's gadget reward will consume in P116.

**Requirements:** DOMSINK-03.

**Success criteria:**
1. A DOM-clobbering named-collision oracle detects clobberable `document`/`window` named properties feeding
   a sink. **Per-candidate execution attribution (✎RT-B1):** the oracle drives ONE candidate clobber state
   and observes whether `__xss` fires for **that** probe (DOM-Invader PoC model), recording the result on a
   NEW `WireTaintFlow.gadget_chain` field with its OWN per-candidate confidence — **decoupled from the global
   `xss_execution`**. A clobberable name with no consuming gadget is surface fact / `Tentative`, NEVER `Firm`.
2. FIRING negative control: a benign fixture with the clobberable name but NO consuming gadget stays
   `NotObserved` (turns red if the oracle fires when the real gadget is removed).
3. `WireTaintFlow.gadget_chain` (`serde(default, skip_serializing_if="Vec::is_empty")`) is NOT part of the
   `Eq` dedup key `(source, sink[, kind])` (✎RT-m4). Clobbered-form auto-submit `url_allowed` denial case
   lands HERE (✎RT-M5): a clobbered-form POST is DENIED / stays `PolicyBlocked` without `--allow-destructive`.
4. DEFAULT sha + `Cargo.lock` re-asserted; send-monopoly fires under `test-bypass` over the new files.

**Constraints:** oracle is sidecar JS + core mapping (no crate); `Firm` strictly per-candidate
execution-gated; the family ships its firing control IN-PHASE.

---

### Phase 116 — Prototype-pollution gadget family + `w_dom` gadget wiring (FP headline, part 2)

**Goal:** The second gadget oracle — prototype pollution — and the safe completion of the flagship: wire
`w_dom` to the gadget families using the per-candidate gadget-execution signal (✎RT-B1), NEVER the coarse
per-run `taint_flow_count` delta.

**Requirements:** DOMSINK-04 (+ DOMFIT-01 gadget-wiring completion).

**Success criteria:**
1. **Prototype-pollution oracle across two DISTINCT finding kinds (✎I-m5):** (a) a `dom:
   prototype-pollution-source` finding whose `Firm` basis is the **pollution primitive observably executing**
   (a confirmed `Object.prototype.x` write) — NOT rendered as an XSS finding; (b) a gadget **chain** that is
   a finding ONLY when the full source→gadget→sink path executes per-candidate (`__xss` fires for that
   probe, recorded on `gadget_chain` per P115's mechanism). Known-gadget reachability only; **novel-gadget
   discovery is OUT**. FIRING negative control per kind.
2. **`w_dom` gadget wiring (DOMFIT-01 completion, ✎RT-B1):** a per-candidate-confirmed gadget execution
   (clobbering P115 + prototype-pollution here) contributes to `w_dom` via a path that counts ONLY
   `gadget_chain` per-candidate confirmations — SEPARATE from the coarse `taint_flow_count` Firm delta.
   Wired ONLY after each family's oracle is proven non-vacuous. The P112 synthetic ablation is extended /
   re-run to confirm the gadget contribution stays attributable (`delta == count·w_dom`).
3. Fresh browser context per sequence (P113) confirmed load-bearing here: prototype-pollution state does not
   leak across evals (SEC-21).
4. DEFAULT sha + `Cargo.lock` re-asserted; per-family firing controls green; send-monopoly fires under
   `test-bypass`.

**Constraints:** oracle is sidecar JS + core mapping (no crate); gadget `Firm` per-candidate only; `w_dom`
gadget reward decoupled from global `xss_execution`; each family ships its control IN-PHASE.

---

### Phase 117 — Higher-fidelity taint: char/substring provenance + sanitizer-bypass

**Goal:** Raise the honest fidelity ceiling — char/substring provenance (non-leaking anchor) + partial-flow
`Tentative`, and sanitizer-bypass witnesses that reach `Firm` only on an executing bypass.

**Requirements:** DOMTAINT-01, DOMTAINT-02.

**Success criteria:**
1. `taintCheck` (sidecar JS) adds char/substring matching above a high-entropy sub-window threshold; the
   anchor is a **non-leaking representation — matched-span offset+length (and/or a redacted source-prefix
   token), NEVER the literal marker substring** (✎I-M2, SEC-21). `WireTaintMarker.anchor` +
   `WireTaintFlow.partial` (serde-default, NOT in the `Eq` dedup key — ✎RT-m4). Partial flows are
   `Tentative`; below-threshold matches are `NotObserved`. Needs only match position/length, NOT the
   deferred value-context classification (✎I-m6). FIRING control: a benign string near a sink stays
   `NotObserved`.
2. **Sanitizer-bypass witnesses (DOMTAINT-02):** `Firm` ONLY when the bypass payload actually executes; a
   fixture where the sanitizer CORRECTLY neutralizes (e.g. `encodeURI`/HTML-encode) stays
   `NotObserved`/`Tentative` — the FIRING control. `WireTaintFlow.sanitizer_bypassed` (serde-default, not in
   dedup key). Never `Firm` on a partial/char-provenance flow without execution.
3. A SEC-21 redaction test proves the anchor never serializes marker bytes.
4. Default output byte-identical (skip-if-empty carriers); default sha + `Cargo.lock` re-asserted.

**Constraints:** provenance is sidecar JS + non-leaking wire metadata (no crate); `Firm` strictly
execution-gated; deterministic.

---

### Phase 118 — Honest two-axis output + safety + determinism + musl release (close)

**Goal:** Render + PROVE what the milestone built; re-assert every invariant with the full gate battery.

**Requirements:** OUT-22, SEC-21, BUILD-37, BUILD-38.

**Success criteria:**
1. **Two-axis §9.3 coverage (OUT-22):** per-family **capability** status × per-observation **fidelity**
   renders across JSON / NDJSON / SARIF 2.1.0, consuming the P113 capability-status+reason wire channel. DOM
   §9.3 rows are **feature-gated (present only under `dom-xss`/`sidecar`)** so DEFAULT output is
   byte-identical — a documented divergence from the always-present detect-family convention, recorded with
   an **in-code comment in the coverage module**, not only the roadmap (✎RT-m3). `xss: taint` distinct from
   `xss: structural`/`xss: execution`; `NotObserved`≠`NotPresent` (anti-status honesty, no `NotPresent` enum
   variant).
2. **Egress + safety (SEC-21):** the CDP Fetch interceptor gate order (**`file:`-deny → scope →
   destructive-URL → method** — ✎RT-m1) is re-asserted with the CONSOLIDATED `url_allowed` denial suite
   (pushState/web-component from P113 + clobbered-form from P115 + a `file:`-scheme case); mutating/destructive
   stays `PolicyBlocked` w/o `--allow-destructive`; the core half issues no HTTP; send-monopoly fires under
   `test-bypass`; marker hygiene (incl. the anchor) proven; per-sequence context isolation proven.
3. **Dep-graph (BUILD-37):** DEFAULT `cargo tree -e no-dev` sha256 == `a7753795…`; `Cargo.lock` default diff
   EMPTY; nm cfg-coverage over ALL new `dom-xss` symbols (incl. `DOM_XSS_TAINT_SOURCES`); banned-dep-class
   gate + `.rodata`-guard hold; zero new default-graph crate.
4. **Determinism + release (BUILD-38):** deterministic seeded net-free DEFAULT suite; every real-Chrome test
   `#[cfg(sidecar)]`+`#[ignore]`; a comprehensive net-free E2E witness (pure-Rust halves end-to-end) + the
   `#[ignore]` real-Chrome E2E; musl static-PIE release (default + `dom-xss` + `sidecar`) ldd-clean; clippy 0
   new.
5. README + `docs/ARCHITECTURE.md` + `.planning/codebase/MAP.md` refreshed for the v20 deep-DOM-XSS
   capability.

**Constraints:** output is read-only (renders, no new capability); default byte-identical; the close battery
is the authoritative re-assertion of the per-phase clauses.

---

## Requirement Coverage (100%)

| Requirement | Phase |
|---|---|
| DOMFIT-01 | 112 (base term) + 116 (gadget-family wiring) |
| DOMFIT-02 | 112 |
| DOMSPA-01 | 113 |
| DOMSPA-02 | 113 |
| DOMSPA-03 | 113 |
| DOMSINK-01 | 114 |
| DOMSINK-02 | 114 |
| DOMSINK-03 | 115 |
| DOMSINK-04 | 116 |
| DOMTAINT-01 | 117 |
| DOMTAINT-02 | 117 |
| OUT-22 | 118 (capability-status channel built P113) |
| SEC-21 | 118 (spine: isolation P113, egress-denial tests P113/P115, re-asserted throughout) |
| BUILD-37 | 118 (spine re-asserted every phase) |
| BUILD-38 | 118 (spine re-asserted every phase) |

**15/15 requirements mapped.** 7 phases (112–118). Ordering: byte-stable `w_dom` foundation → SPA/shadow
reach + determinism fix + isolation + capability channel → broadened sinks + Trusted-Types → DOM-clobbering
gadget → prototype-pollution gadget + `w_dom` gadget wiring → higher-fidelity taint → honest output + close.
Cross-cutting invariant clauses (BUILD-37/38, SEC-21) are re-asserted each phase and owned authoritatively
at the close. Both independence gates (✎I requirements-interrogation, ✎RT roadmap-red-team) folded; 8/8
reuse anchors re-verified.
