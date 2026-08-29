---
author: architect
responsible: engineer
phase: 115
status: complete
verdict: passed
phase_type: implementation
hard_bar: true
security_relevant: true
requirements: [DOMSINK-03]
---

# Phase 115 — Summary (DOM-clobbering gadget family, FP headline part 1)

**The first client-side gadget oracle — DOM clobbering — ships with a real per-candidate oracle + a
FIRING negative control and `Firm` that is STRICTLY per-candidate execution-gated (✎RT-B1), decoupled
from the per-run `xss_execution` stamp.** A NEW `WireTaintFlow.gadget_chain` wire field carries the
per-candidate result (serde default + skip-if-empty, EXCLUDED from the `Eq`/dedup key `(source,sink)`);
the core maps it into `TaintFinding.gadget_chain` with per-candidate confidence and keeps it OUT of the
per-run w_dom base reward (P116 wires the gadget reward). **DEFAULT dep-graph sha `a7753795…` unchanged;
`Cargo.lock` default diff empty; ZERO new crate any graph (oracle = sidecar JS + core mapping); default
output byte-identical (empty `gadget_chain` skip-omitted); default suite 405→406, dom-xss 410→411, proto
4→6, sidecar 7→8; send-monopoly fires under `test-bypass` over `src/evo/**`; clippy 0 new.** Both
real-Chrome E2E tests (gadget Firm + firing control) executed GREEN against Chrome 150.

## What was built (criterion → edit)

- **SC1 — per-candidate DOM-clobbering oracle (DOMSINK-03, ✎RT-B1):**
  - NEW `proto::WireGadgetStep {family,name,sink,executed}` (`proto/src/lib.rs:104-125`) —
    `executed` is the per-candidate `__xss` observation. `WireTaintFlow` gains
    `#[serde(default, skip_serializing_if="Vec::is_empty")] gadget_chain: Vec<WireGadgetStep>`
    (`:135-150`).
  - `sidecar/src/main.rs` `INIT_SCRIPT`: `st.gadget` (`:38`); `window.__evocrawl_clobber_candidates`
    (`:271`) — discovers `window`/`document` named props REFERENCED by inline script that are
    currently `undefined` (clobberable), capped 16; `window.__evocrawl_clobber_oracle` (`:289`) —
    per candidate: snapshots `st.xss.length`, builds ONE clobber element `<a id/name=NAME>` carrying
    a dual payload (`<img onerror=__xss>`+marker) set via `dataset` (NOT the hooked `setAttribute`)
    and registers the `domClobbering` marker ONLY AFTER the element exists (so the oracle can never
    self-trip a sink hook), dispatches a generic `evocrawl:clobber` re-trigger, then POLLS for a
    per-candidate `__xss` delta up to the hard cap (the async `<img onerror>` does not extend DOM
    quiescence) → `executed`; ENRICHES the matching `st.flows[]` with a gadget step, or records a
    `dom-clobbering`/`NotObserved` cap for an unconsumed name. Driven from `Driver::run` via
    `run_clobber_oracle` (`:546` call; helper `:880`) after the final settle, before `read_flows`.
  - `src/evo/sidecar_executor.rs`: `absorb` (`:338-368`) maps a gadget flow — bypassing the
    minted-source drift guard for oracle-attributed `domClobbering` flows (DEC-115-4) — to a
    `TaintFinding` whose confidence is PER-CANDIDATE: any `gadget_chain[].executed` ⇒ `Firm`, a
    consumed-but-unexecuted chain ⇒ `Tentative`, empty chain ⇒ legacy per-run tiering. **This never
    reads `resp.xss_execution` for the gadget confidence** (✎RT-B1).
  - **Real-Chrome witness (RAN, Chrome 150):** `dom_clobber_gadget.html` → a
    `domClobbering→innerHTML` finding, `gadget_chain=[{name:appTemplate, executed:true}]`,
    `confidence=Firm`.

- **SC2 — FIRING negative control (DOMSINK-03):** `tests/fixtures/dom_clobber_benign.html` carries
  the clobberable name `window.appTemplate` + an UNRELATED load-time `<img onerror=__xss>` (so the
  per-run `xss_execution` is TRUE) but NO consuming gadget. **Real-Chrome witness (RAN):**
  `execution_xss` is non-empty (per-run stamp TRUE) yet `taint_findings == []` (NO Firm gadget
  finding) and a `dom-clobbering`/`NotObserved` capability row is recorded — turns RED if the oracle
  ever reuses the per-run stamp (the exact ✎RT-B1 defect).

- **SC3 — dedup-key exclusion + clobbered-form denial (✎RT-m4, ✎RT-M5):**
  - `WireTaintFlow` manual `PartialEq`/`Eq` over `(source, sink)` ONLY (`proto/src/lib.rs:156-161`);
    `TaintFinding` manual `PartialEq`/`Eq` over `(url, source, sink, confidence)`
    (`sidecar_executor.rs:74-84`) — `gadget_chain` excluded from both keys. DEFAULT tests:
    `gadget_chain_excluded_from_eq_dedup_key` (two flows differing only in `gadget_chain` are `==`
    and dedup to ONE entry) + `gadget_chain_round_trips_and_is_omitted_when_empty` (a non-empty chain
    round-trips; an EMPTY one is skip-omitted → default byte-identical).
  - `firm_flow_count` narrowed to `Firm && gadget_chain.is_empty()` (`:297-301`, DEC-115-3): a gadget
    `Firm` never leaks into the per-run `taint_flow_count` w_dom base reward (proven by
    `gadget_chain_confidence_is_per_candidate_and_excluded_from_w_dom`, which also proves a
    per-candidate `executed=true` is `Firm` with `xss_execution=false`, and a consumed-but-unexecuted
    chain is `Tentative` even with `xss_execution=true`).
  - Clobbered-form auto-submit denial: `sidecar/src/main.rs` net-free unit test
    `clobbered_form_autosubmit_post_is_denied_without_allow_destructive` — a clobbered-form POST is
    DENIED (stays `PolicyBlocked`) without `--allow-destructive`, off-scope denied regardless,
    permitted only with `allow_destructive`. No client-side bypass of the `url_allowed` gate.

- **SC4 — invariants:** DEFAULT `cargo tree -e no-dev` sha `a7753795…` unchanged + `Cargo.lock`
  default diff EMPTY re-asserted; ZERO new crate any graph (the P115 diff touches only `.rs`/`.html`,
  no manifest); send-monopoly `evo_send_monopoly_no_direct_reqwest_in_evo` FIRES under
  `--features test-bypass` over `src/evo/**` (covers the modified `sidecar_executor.rs` by
  construction — it is in the required-coverage list) and passes clean on the normal build.

## Files touched

| File | Change |
|---|---|
| `proto/src/lib.rs` | NEW `WireGadgetStep{family,name,sink,executed}`; `WireTaintFlow.gadget_chain` (serde default + skip-if-empty); manual `PartialEq`/`Eq` over `(source,sink)`; 2 NEW default tests. |
| `src/evo/sidecar_executor.rs` | `TaintFinding.gadget_chain` + manual `PartialEq`/`Eq` (key excludes it); `absorb` per-candidate gadget confidence + oracle-attributed drift-guard bypass; `firm_flow_count` narrowed (gadget excluded from w_dom); existing test literals patched; NEW decoupling test. |
| `sidecar/src/main.rs` | `INIT_SCRIPT`: `st.gadget`, `__evocrawl_clobber_candidates`, `__evocrawl_clobber_oracle` (per-candidate clobber + xss-delta poll + NotObserved cap); `Driver::run` calls `run_clobber_oracle` before `read_flows`; NEW `run_clobber_oracle` helper; NEW clobbered-form denial unit test. |
| `tests/dom_xss_clobber.rs` | NEW `#[cfg(feature="sidecar")]`+`#[ignore]` real-Chrome E2E: gadget per-candidate Firm + firing-control NotObserved (loopback http fixture server, 404s the injected `<img src=x>` so `onerror` fires). |
| `tests/fixtures/dom_clobber_gadget.html`, `dom_clobber_benign.html` | NEW fixtures (consuming gadget; benign control with unrelated load XSS). |

## Honest statuses / decisions / deferrals

- **DEC-115-1..5** (see CONTEXT.md): `WireGadgetStep` struct (carries `executed`); manual Eq excluding
  `gadget_chain` on both wire + core types; `firm_flow_count` excludes gadget findings (LOAD-BEARING
  ✎RT-B1 decoupling — gadget reward is P116); gadget flows bypass the minted-source guard;
  candidate discovery = inline-script `window.X`/`document.X` idents currently `undefined`.
- **DEC-115-6 (self-flow defense — found+fixed in-phase):** the oracle's own `setAttribute(payload)`
  initially tripped the P114 `setAttribute` sink hook (a spurious `domClobbering→setAttribute` flow).
  Fixed by setting the payload via `dataset` and registering the marker ONLY after element
  construction — a genuine PAGE gadget is now the ONLY thing that can record a gadget flow.
- **DEC-115-7 (execution-signal wait):** `<img onerror>` fires async and does not extend DOM
  quiescence, so the oracle polls the `__xss` delta directly (bounded by the hard cap) rather than
  awaiting `__evocrawl_settle` — otherwise a live gadget mis-reports `executed=false`.
- **Documented ceiling:** the oracle observes gadgets re-triggerable in-page (the generic
  `evocrawl:clobber` event); a gadget that reads the clobbered named property ONLY at first
  page-load is not observed in-page (honest — recorded as no observation, never a false clean).
- **Real-Chrome partition / SingletonLock:** the two E2E tests pass individually against a clean
  `/tmp/chromiumoxide-runner` profile; run sequentially they can collide on the shared-profile
  SingletonLock (the P114-documented real-Chrome non-determinism, not a code defect). Both were RUN
  green individually this session.
- **Deferred (per roadmap):** prototype-pollution family + `w_dom` gadget WIRING (P116); char/substring
  provenance (P117); §9.3 output rendering (P118).
- Working tree left as-is (prior-session dirty state); no commit/stash/revert performed.
