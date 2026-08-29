---
author: architect
responsible: architect
phase: 115
status: complete
phase_type: implementation
hard_bar: true
security_relevant: true
design_fork: false
parent_artifacts:
  - .planning/ROADMAP.md#phase-115
  - .planning/REQUIREMENTS.md#DOMSINK-03
  - .planning/phases/112/SUMMARY.md
  - .planning/phases/113/SUMMARY.md
  - .planning/phases/114/SUMMARY.md
requirements: [DOMSINK-03]
---

# Phase 115 — CONTEXT (DOM-clobbering gadget family, FP headline part 1)

## Goal (verbatim intent)
Ship the FIRST client-side gadget oracle — DOM clobbering — with a real per-candidate oracle + a
FIRING negative control and **per-candidate execution-gated `Firm`** (the ✎RT-B1 mechanism),
introducing the per-candidate gadget-execution attribution the flagship's gadget reward will consume
in P116. This phase only INTRODUCES the `gadget_chain` signal; it does NOT wire `w_dom` (P116), does
NOT add prototype-pollution (P116), char provenance (P117), or output rendering (P118).

## Contract (Hoare P / Q)

**P (precondition — verified against HEAD, not the SUMMARY):**
- `proto::WireTaintFlow` = `{source, sink}`, `#[derive(… PartialEq, Eq …)]` (derived Eq over both
  fields), no Hash. Response mirror of the sidecar taint channel (`proto/src/lib.rs:104-116`).
- `SidecarResponse.taint_flows: Vec<WireTaintFlow>` serde default + skip-if-empty (`:191`); response
  derives `PartialEq, Eq` (`:139`).
- Core `TaintFinding` = `{url, source, sink, confidence}`, `#[derive(… PartialEq, Eq)]` (dedup key is
  the whole derive) — `src/evo/sidecar_executor.rs:54-64`.
- `absorb` (`:281-383`) sets `flow_confidence = if resp.xss_execution { Firm } else { Tentative }`
  (`:304-308`) — the PER-RUN stamp (one executing XSS stamps ALL co-run flows Firm). Flows for a
  source the core never minted are dropped by the drift guard (`:314-317`). Dedup via
  `taint_findings.contains(&finding)` (`:324`). `firm_flow_count()` (`:271-277`, dom-xss-gated) counts
  `confidence == Firm`; its pre/post-loop delta feeds `SequenceOutcome.taint_flow_count` (P112 w_dom).
- Sidecar `INIT_SCRIPT` (`sidecar/src/main.rs:35-298`) hooks sinks via `sinkGuard`→`taintCheck`
  (full-marker match, JS-side dedup on `(source,sink)`), `window.__xss` sentinel (`:82`),
  `window.__evocrawl_settle` (`:242`). `url_allowed` egress gate (`:580-617`): file-deny → scope →
  destructive-URL blocklist → destructive-method default-deny. `read_flows` (`:653`) polls
  `st.flows` JSON → `Vec<WireTaintFlow>`.
- Send-monopoly: `tests/sec_regression.rs::evo_send_monopoly_no_direct_reqwest_in_evo` (`:918`)
  recursively scans `src/evo/**`, REQUIRES `sidecar_executor.rs` in coverage (`:931`), and FIRES
  under `--features test-bypass` (`:973`). The sidecar crate egress is `url_allowed` (unit-tested).
- Baseline: default `cargo tree -e no-dev | sha256sum` == `a7753795b130fcedf4d01ed4c55d0acccba70f739664c5faa04910406e0c6f34`;
  `git diff Cargo.lock` EMPTY; default `cargo test` = **405 / 0** (captured this session).

**Q (postcondition — what MUST be true at close):**
1. A DOM-clobbering named-collision oracle exists (sidecar JS + core mapping, ZERO new crate). It
   discovers clobberable `window`/`document` named properties referenced by page script that are
   currently `undefined` (clobberable), drives ONE candidate clobber state at a time, and observes
   whether `window.__xss` fires **for that candidate's probe window** (a per-candidate
   `st.xss`-length delta across an awaited settle — NOT the global `xss_execution`). The result is
   recorded on a NEW `WireTaintFlow.gadget_chain` field with its OWN per-candidate confidence.
2. A clobberable name with a consuming gadget that reaches a sink but does NOT execute is
   `Tentative` (surface fact); a clobberable name with NO consuming gadget produces NO gadget flow
   and a `dom-clobbering`/`NotObserved` capability row; a per-candidate executed gadget is `Firm`.
   The FIRING negative control fixture carries the clobberable name + an UNRELATED page XSS (so the
   global `xss_execution` is TRUE) but NO consuming gadget → the oracle MUST report the candidate
   `executed=false` and emit NO Firm gadget finding (turns red if the oracle reuses the per-run
   stamp).
3. `WireTaintFlow.gadget_chain` = `#[serde(default, skip_serializing_if="Vec::is_empty")]` and is
   NOT part of the `Eq`/dedup key `(source, sink)` — manual `PartialEq`/`Eq` over `(source, sink)`.
   `TaintFinding` gains `gadget_chain` likewise excluded from its dedup key. DEFAULT serialized
   output is byte-identical (empty → omitted). A clobbered-form auto-submit POST is DENIED / stays
   `PolicyBlocked` without `--allow-destructive` (`url_allowed` denial, net-free unit test).
4. DEFAULT `cargo tree -e no-dev` sha == `a7753795…`; `git diff Cargo.lock` EMPTY; ZERO new crate any
   graph. Send-monopoly fires under `test-bypass` over the modified core file (`src/evo/sidecar_executor.rs`,
   already covered by construction). Default + dom-xss suites green; clippy 0 new.

## Typed decision / gate_result

DEC-115-1 — **`WireTaintFlow.gadget_chain` element type = a new `proto::WireGadgetStep`
`{family, name, sink, executed}`.** A `Vec<String>` cannot carry the per-candidate `executed`
observation that IS the ✎RT-B1 decoupling; a structured step is required. serde default +
skip-if-empty on the flow field keeps default output byte-identical.

DEC-115-2 — **Manual `PartialEq`/`Eq` on `WireTaintFlow` over `(source, sink)` only.** The derived
Eq would include `gadget_chain`, splitting two flows that differ only in the chain into distinct
dedup entries — the exact ✎RT-m4 violation. Manual impl excludes it. Same for core `TaintFinding`
(key `(url, source, sink, confidence)`, `gadget_chain` excluded). `SidecarResponse`'s derived
`PartialEq` then also ignores `gadget_chain` differences, so the proto round-trip test asserts
`gadget_chain` survival by direct field inspection, not `assert_eq!`.

DEC-115-3 (LOAD-BEARING, ✎RT-B1) — **`firm_flow_count()` EXCLUDES gadget-bearing findings.** A
per-candidate-Firm gadget finding must NOT leak into the per-run `taint_flow_count` w_dom base
reward (P112 marker-flow semantics). `firm_flow_count` is narrowed to
`confidence == Firm && gadget_chain.is_empty()`. This keeps the gadget signal DECOUPLED and unwired
(P116 adds the separate per-candidate gadget counter). Default fitness math is unchanged (existing
fixtures carry empty `gadget_chain`).

DEC-115-4 — **Gadget flows bypass the core minted-source drift guard.** `domClobbering` is an
oracle-attributed source, not a core-minted marker source; a flow carrying a non-empty
`gadget_chain` is accepted (the oracle is its authority) while plain marker flows still require a
minted source.

DEC-115-5 — **Candidate discovery = inline-script `window.X`/`document.X` idents currently
`undefined` (clobberable + referenced), capped.** This is a real dynamic+static heuristic (the
DOM-Invader referenced-canary model); the documented ceiling is that gadgets reading a named prop
ONLY at first page-load (not on the oracle's generic re-trigger event) are not observed in-page. No
design fork — the roadmap grants the oracle latitude on mechanism; this is honest and testable.

**gate_result:** GENUINE unresolvable design fork? **NO.** All mechanisms are decidable from the
shipped seams; the per-candidate `executed`-delta over an awaited settle is the direct realization
of ✎RT-B1. Proceed to PLAN.

verdict: proceed
