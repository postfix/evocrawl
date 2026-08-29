---
author: architect
responsible: engineer
phase: 116
status: complete
verdict: passed
phase_type: implementation
hard_bar: true
security_relevant: true
requirements: [DOMSINK-04, DOMFIT-01]
---

# Phase 116 — Summary (Prototype-pollution gadget family + `w_dom` gadget wiring, FP headline part 2)

**The second client-side gadget oracle — prototype pollution — ships across TWO DISTINCT finding kinds, each
with a FIRING negative control, and the flagship is SAFELY COMPLETED: `w_dom` now rewards per-candidate-confirmed
gadget executions (clobbering P115 + prototype-pollution P116) via a SEPARATE `gadget_flow_count` path, decoupled
from the coarse per-run `taint_flow_count` Firm delta (✎RT-B1).** A pollution-source primitive is a NEW distinct
finding kind (`dom: prototype-pollution-source`, NOT an XSS finding) confirmed by an `Object.prototype[key]` accessor
sentinel catching the app's LIVE write; the gadget chain rides the P115 `gadget_chain` mechanism verbatim, Firm ONLY
when the full source→gadget→sink path executes per-candidate. **DEFAULT dep-graph sha `a7753795…` unchanged;
`Cargo.lock` default diff empty; ZERO new crate any graph (oracle = sidecar JS + core mapping); default `Weights`
stays 5 fields; default `score()` byte-identical (gadget reward `dom-xss`-gated); default suite 406→408, dom-xss
411→416, proto 6→7, sidecar unit 8→8; send-monopoly FIRES under `test-bypass` over `src/evo/**`; clippy 0 NEW.**
All 4 real-Chrome E2E tests (both kinds + per-kind firing controls + cross-eval no-leak) executed GREEN against
Chrome 150.

## What was built (criterion → edit)

- **SC1 — prototype-pollution oracle, TWO DISTINCT finding kinds (DOMSINK-04, ✎I-m5, ✎RT-B1):**
  - **Wire (DEC-116-2):** NEW `proto::WireProtoPollution{key,executed}` (`proto/src/lib.rs:127-143`) +
    `SidecarResponse.proto_pollution: Vec<_>` (`:269-275`, serde default + skip-if-empty ⇒ default output
    byte-identical). Kind (b) reuses the shipped `WireTaintFlow.gadget_chain` — no wire change for it.
  - **Sidecar oracle (`sidecar/src/main.rs` `INIT_SCRIPT`):** `st.pp = {results, store, fired}` where `store`/`fired`
    are **`Object.create(null)`** maps (DEC-116-4 recursion fix — a plain `{}` inherits the per-candidate
    `Object.prototype[key]` accessor and would stack-overflow on `store[key]=v`/reads; found+fixed in-phase, DEC-116-6).
    NEW `__evocrawl_pp_install_sentinel`/`_uninstall_sentinel` (an `Object.prototype[key]` accessor get/set) +
    `__evocrawl_pp_oracle` (`main.rs`, after the clobber oracle): per candidate key from a FIXED known-gadget corpus
    (`['template','content','html','evocrawlPP']`) it registers a `prototypePollution` marker + `<img onerror>`
    payload, installs the sentinel, drives the page's OWN vulnerable merge via a generic in-page `evocrawl:pp`
    CustomEvent (the oracle NEVER writes `Object.prototype` itself — DEC-116-4), then observes (a) `st.pp.fired[key]`
    (sentinel caught the live write ⇒ kind (a)) and (b) a per-candidate `__xss` delta (⇒ the `gadget_chain` step's
    `executed` ⇒ kind (b)); records `NotObserved` caps per kind when nothing fires; uninstalls the sentinel before
    the next candidate.
  - **Wiring:** `run_pp_oracle` helper (mirrors `run_clobber_oracle`) + `read_proto_pollution`; `Driver::run` calls
    `run_pp_oracle` right after `run_clobber_oracle` and reads `resp.proto_pollution` after `read_flows`.
  - **Core (`sidecar_executor.rs`):** NEW `ProtoPollutionFinding{url,key,confidence}` with
    `KIND = "dom: prototype-pollution-source"` (`:91-113`) + `proto_pollution_findings` field/init/accessor; `absorb`
    maps `resp.proto_pollution` → `ProtoPollutionFinding` (`executed?Firm:Tentative`, deduped on `(url,key,confidence)`),
    kept OUT of `taint_findings` (NOT an XSS finding, DEC-116-3). Kind (b) rides the existing gadget-flow mapping
    (family `prototype-pollution`).
  - **Real-Chrome witness (RAN, Chrome 150):** `/gadget` → 4 `ProtoPollutionFinding` (all `Firm`, keys
    template/content/html/evocrawlPP) + a `prototypePollution→innerHTML` `TaintFinding` (`Firm`,
    `gadget_chain=[{family:prototype-pollution,name:template,sink:innerHTML,executed:true}]`).

- **SC1 controls — FIRING negative control PER KIND (RAN):**
  - Kind (b): `dom_pp_source_only.html` — the source primitive fires (kind (a) Firm) but NO gadget consumes it, WHILE
    an unrelated load XSS makes `xss_execution=true`. Witness: every PP gadget step `executed=false`, NO Firm gadget
    finding, a `prototype-pollution-gadget`/`NotObserved` cap. Turns RED if the gadget oracle reused the per-run stamp.
  - Kind (a): `dom_pp_benign.html` — NO PP sink at all, WHILE an unrelated load XSS makes `xss_execution=true`.
    Witness: `proto_pollution_findings == []`, a `prototype-pollution-source`/`NotObserved` cap, despite the per-run
    stamp. Turns RED if the source oracle reported pollution from `xss_execution` rather than the sentinel.

- **SC2 — `w_dom` gadget wiring, DOMFIT-01 completion (✎RT-B1, DEC-116-1):**
  - NEW `#[cfg(feature="dom-xss")] SidecarExecutor::gadget_firm_count()` (`sidecar_executor.rs`) counts
    `Firm && !gadget_chain.is_empty()` — the EXACT complement of `firm_flow_count()` (`Firm && is_empty()`), so the
    two partition the Firm findings and neither double-counts. `absorb` snapshots it pre-loop + writes the post-loop
    delta into a NEW `#[cfg(feature="dom-xss")] SequenceOutcome.gadget_flow_count` field (`execute.rs`, serde default +
    skip-if-zero).
  - `fitness.rs::score` appends a SEPARATE `#[cfg(feature="dom-xss")] let f = f + (o.gadget_flow_count as f64) * w.w_dom;`
    rebind AFTER the base `taint_flow_count` term (its own let-f line — the v19-P110 discipline). Same weight `w_dom`
    (default `Weights` stays 5 fields; NO new weight). A consumed-but-unexecuted (Tentative) chain never increments
    `gadget_flow_count` ⇒ reachability-only earns ZERO.
  - **Ablation extended (DEFAULT-gate, `tests/dom_xss_fitness.rs`):** `w_dom_rewards_gadget_flow_delta_exactly`
    (gadget path alone == k·w_dom), `w_dom_base_and_gadget_are_independent_and_additive` (zeroing either field removes
    exactly its share), the multi-seed panel now asserts `delta == (k+g)·W_DOM_ON`, and NEW
    `ablation_gadget_contribution_is_attributable_per_seed` proves the gadget-only delta == `g·w_dom` and base-only
    delta == `k·w_dom` EXACTLY per seed. Net-free unit witness
    (`gadget_flow_count_counts_only_per_candidate_gadget_firm_separate_from_taint`): an executed PP gadget →
    `gadget_flow_count==1, taint_flow_count==0`; a Tentative chain → `gadget_flow_count==0`; a plain marker Firm →
    `taint_flow_count==1, gadget_flow_count==0`.

- **SC3 — cross-eval no-leak (SEC-21, P113 isolation load-bearing here):** `dom_pp_leak.html` sets a localStorage
  carryover key + fires a distinctive `LEAK:pp_carryover` sentinel if it survived. E2E `pp_state_does_not_leak_across_evals`
  drives two sequences (fresh incognito context per sequence, P113 DEC-113-1) → the sentinel NEVER fires. RAN GREEN.

- **SC4 — invariants:** DEFAULT `cargo tree -e no-dev` sha `a7753795…` unchanged + `Cargo.lock` default diff EMPTY;
  ZERO new crate any graph (the P116 diff touches only `.rs`/`.html`, no manifest); send-monopoly
  `evo_send_monopoly_no_direct_reqwest_in_evo` FIRES under `--features test-bypass` (covers the modified
  `sidecar_executor.rs`), passes clean; nm cfg-coverage enrolls `gadget_firm_count` (DEC-116-5); clippy 0 NEW.

## Files touched

| File | Change |
|---|---|
| `proto/src/lib.rs` | NEW `WireProtoPollution{key,executed}`; `SidecarResponse.proto_pollution` (serde default + skip-if-empty); NEW round-trip/skip-empty test. |
| `sidecar/src/main.rs` | `INIT_SCRIPT`: `st.pp` (null-proto `store`/`fired`), `__evocrawl_pp_install_sentinel`/`_uninstall_sentinel`/`_pp_oracle` (per-candidate PP oracle, both kinds); `Driver::run` calls `run_pp_oracle` + reads `proto_pollution`; NEW `run_pp_oracle` + `read_proto_pollution` helpers. |
| `src/evo/sidecar_executor.rs` | NEW `ProtoPollutionFinding` (`KIND = dom: prototype-pollution-source`) + field/init/accessor; NEW `gadget_firm_count()` (dom-xss); `absorb` gadget-Firm pre/post delta + `proto_pollution` mapping + `gadget_flow_count` in outcome; 2 NEW tests. |
| `src/evo/mod.rs` | export `ProtoPollutionFinding`. |
| `src/evo/execute.rs` | NEW `SequenceOutcome.gadget_flow_count` (dom-xss, skip-if-zero); EchoExecutor literal. |
| `src/evo/fitness.rs` | SEPARATE `w_dom` gadget sub-term (own let-f rebind); updated `w_dom` doc; test `outcome()` literal. |
| `src/evo/default_executor.rs` | submit-path outcome literal `gadget_flow_count: 0`. |
| `tests/dom_xss_fitness.rs` | EXTENDED ablation: gadget-path isolation, base+gadget additivity/attributability, multi-seed `(k+g)·w_dom`, per-seed attributable gadget/base deltas. |
| `tests/dom_xss_pp.rs` | NEW `#[cfg(feature="sidecar")]`+`#[ignore]` real-Chrome E2E: both kinds Firm + per-kind firing controls + cross-eval no-leak (loopback http). |
| `tests/fixtures/dom_pp_{gadget,source_only,benign,leak}.html` | NEW fixtures (positive both-kinds; kind-b control; kind-a control; cross-eval isolation probe). |
| `tests/dom_xss_cfg_coverage.rs` | enroll `gadget_firm_count` in `DOM_XSS_MARKERS`. |

## Honest statuses / decisions / deferrals

- **DEC-116-1 (w_dom gadget path — the design decision):** a NEW `gadget_flow_count` field on a SEPARATE `let-f`
  sub-term (same weight `w_dom`), NOT summed into the `taint_flow_count` term. Chosen for textual separation of the
  ✎RT-B1 contract, consistency with the per-dimension rebind pattern, and clean per-field attributability in the
  ablation. Default `Weights` stays 5 fields; default `score()` byte-identical.
- **DEC-116-2/3:** kind (a) is a distinct finding TYPE (`ProtoPollutionFinding`, NOT `xss: taint`, never rendered as
  XSS) and does NOT feed `w_dom`; only per-candidate gadget-CHAIN executions (kind b) do.
- **DEC-116-4 (oracle never self-pollutes):** the accessor sentinel only RECORDS the page's write; the oracle drives
  the page's own vulnerable merge via a generic `evocrawl:pp` re-trigger and observes. Only a genuine PAGE primitive
  records kind (a); only a genuine PAGE gadget records kind (b).
- **DEC-116-6 (recursion fix, found+fixed in-phase):** `st.pp.store`/`fired` MUST be `Object.create(null)` — a plain
  `{}` inherits the per-candidate `Object.prototype[key]` accessor, so `store[key]=v`/reads recurse through the
  sentinel and stack-overflow (silently zeroing all detection). Caught by the failing `/gadget` E2E, root-caused in a
  browser, fixed, re-verified GREEN.
- **Documented ceiling (known-gadget reachability only):** the PP oracle probes a FIXED known-gadget property corpus
  and drives pollution via the generic in-page `evocrawl:pp` re-trigger (the P115 re-trigger model). Novel-gadget
  discovery and source-channel discovery beyond this are OUT of scope (per roadmap). A gadget that only pollutes at
  first page-load through a channel the oracle does not drive is honestly recorded as `NotObserved`, never a false clean.
- **Real-Chrome partition / SingletonLock:** the 4 E2E tests pass individually against a cleaned
  `/tmp/chromiumoxide-runner` profile; run back-to-back they can collide on the shared-profile SingletonLock (the
  P114/P115-documented real-Chrome non-determinism, not a code defect). All 4 were RUN green individually this session.
- **Deferred (per roadmap):** char/substring provenance + sanitizer-bypass (P117); §9.3 output rendering (P118).
- Working tree left as-is (prior-session dirty state); no commit/stash/revert performed.
