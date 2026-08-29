---
author: architect
responsible: engineer
phase: 115
status: complete
phase_type: implementation
hard_bar: true
security_relevant: true
design_fork: false
requirements: [DOMSINK-03]
---

# Phase 115 — PLAN (DOM-clobbering gadget family)

Each criterion → concrete edits at verified file:line (HEAD-grounded).

## Edit 1 — proto wire shape (`proto/src/lib.rs`) [Criterion 1, 3]

1a. NEW `WireGadgetStep { family: String, name: String, sink: String, executed: bool }`
    `#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]` inserted before `WireTaintFlow`
    (~:107). `executed` = per-candidate `__xss` observation (DECOUPLED from `xss_execution`).

1b. `WireTaintFlow` (`:107-116`): drop `PartialEq, Eq` from the derive (keep
    `Debug, Clone, Serialize, Deserialize`); add field
    `#[serde(default, skip_serializing_if = "Vec::is_empty")] pub gadget_chain: Vec<WireGadgetStep>`.
    Add manual `impl PartialEq for WireTaintFlow { eq = source==source && sink==sink }` + `impl Eq`.
    ✎RT-m4: `gadget_chain` excluded from the dedup key `(source, sink)`.

1c. Tests (proto `mod tests`, default-buildable):
    - `gadget_chain_excluded_from_eq_dedup_key`: two `WireTaintFlow` with equal `(source,sink)` but
      different `gadget_chain` are `==` and dedup to ONE entry in a `Vec::contains` filter (proves
      exclusion). (DEFAULT test (a).)
    - `gadget_chain_round_trips_and_is_omitted_when_empty`: a flow with a `gadget_chain` round-trips
      (assert by direct field inspection since Eq ignores it); `SidecarResponse::default()` and a
      taint_flows-carrying response with EMPTY gadget_chain serialize with NO `gadget_chain` key
      (skip-if-empty → default byte-identical). (DEFAULT test (b).)

## Edit 2 — sidecar oracle (`sidecar/src/main.rs`) [Criterion 1, 2]

2a. `INIT_SCRIPT` (`:35-298`): add `gadget: []` to `st` (`:38`). Add (before the dispatcher):
    - `window.__evocrawl_clobber_candidates()` — scan all inline `<script>` text for
      `(window|document|self|top|globalThis).IDENT`; keep IDENTs where
      `window[IDENT]===undefined && document[IDENT]===undefined` (clobberable + referenced),
      deduped, capped 16.
    - `window.__evocrawl_clobber_oracle(names, quietMs, capMs)` — async; per candidate:
      snapshot `beforeXss=st.xss.length`, `beforeFlows=st.flows.length`; register a per-candidate
      `domClobbering` marker into `st.markers` (so the shared `taintCheck` records the flow);
      materialize ONE clobber element `<a id=name name=name data-evocrawl-clobber=PAYLOAD>` where
      PAYLOAD = `<img src=x onerror=window.__xss('clobber:'+name)>`+marker; dispatch a generic
      re-trigger (`window`/`document` `evocrawl:clobber` Event); `await __evocrawl_settle`; then
      `executed = st.xss.length > beforeXss` (PER-CANDIDATE delta — NOT `xss_execution`); find the
      new `domClobbering` flow (index ≥ beforeFlows) and ENRICH it with a gadget step
      `{family:'dom-clobbering', name, sink, executed}`; if NO flow was produced, record a
      `dom-clobbering`/`NotObserved` capability row for the name; remove the clobber element.

2b. `Driver::run` (`:381-516`): after the final settle (`:463`) and BEFORE `read_flows` (`:472`),
    call the oracle: `run_clobber_oracle(&page).await` — evaluates candidates, then the oracle
    function (awaited promise via `evaluate_function`, mirroring `settle` `:788`). NEW helper
    `run_clobber_oracle(page)` near `settle`.

2c. `read_flows` (`:653-663`) already deserializes `Vec<WireTaintFlow>` — `gadget_chain` rides via
    serde automatically (no change needed; verify).

2d. Tests (sidecar `mod tests`, net-free pure fn) — clobbered-form auto-submit denial (Criterion 3,
    ✎RT-M5): `clobbered_form_autosubmit_post_is_denied_without_allow_destructive` mirroring
    `web_component_internal_request_is_scope_and_method_gated` (`:914`): a clobbered `<form>` whose
    `action` was clobbered to an in-scope endpoint auto-submitting POST is DENIED when
    `allow_destructive=false`; allowed with it; an off-scope clobbered action is denied regardless;
    a GET read is allowed.

## Edit 3 — core mapping (`src/evo/sidecar_executor.rs`) [Criterion 1, 3; ✎RT-B1]

3a. `TaintFinding` (`:54-64`): drop `PartialEq, Eq` from derive; add
    `pub gadget_chain: Vec<proto::WireGadgetStep>`; add manual `impl PartialEq` over
    `(url, source, sink, confidence)` (excl. `gadget_chain`) + `impl Eq`. Doc the per-candidate
    contract.

3b. `absorb` flow loop (`:313-327`): replace the minted-source guard with an ATTRIBUTED check
    (`!gadget_chain.is_empty() || minted`, DEC-115-4). Compute `confidence`:
    `gadget_chain.is_empty()` → `flow_confidence` (legacy P112); else any `executed` → `Firm`
    (per-candidate, NOT `xss_execution`); else `Tentative`. Set `gadget_chain: flow.gadget_chain.clone()`
    on the finding.

3c. `firm_flow_count` (`:271-277`): narrow filter to
    `f.confidence == Firm && f.gadget_chain.is_empty()` (DEC-115-3, ✎RT-B1 — keeps the gadget Firm
    OUT of the per-run w_dom base reward; P116 wires the separate per-candidate counter).

3d. Tests (`mod tests`, net-free, DEFAULT via the existing `cat_executor` stand-in): a test proving
    a gadget-bearing flow with `executed=false` maps to `Tentative`, one with `executed=true` maps
    to `Firm` DESPITE `xss_execution=false` (decoupling), and that a gadget-Firm finding does NOT
    increment `firm_flow_count` (dom-xss test). Where the stand-in can't inject `gadget_chain`,
    fall back to a unit test on the mapping via a constructed `SidecarResponse`.

## Edit 4 — real-Chrome E2E + fixtures (`tests/dom_xss_clobber.rs` NEW, `tests/fixtures/*` NEW) [Criterion 1, 2]

`#![cfg(feature = "sidecar")]`, every test `#[ignore]`. Loopback HTTP/1.1 fixture server (mirror
`tests/dom_xss_sink_tt.rs`). Fixtures:
- `dom_clobber_gadget.html` — inline script references `window.appTemplate` (undefined →
  clobberable) and, on `evocrawl:clobber`, writes `window.appTemplate.getAttribute('data-evocrawl-clobber')`
  into `#out`.innerHTML (the consuming gadget). Oracle clobber → flow(domClobbering→innerHTML) +
  `<img onerror>` fires __xss → per-candidate `executed=true` → Firm.
- `dom_clobber_benign.html` — FIRING control: references `window.appTemplate` (clobberable) but the
  handler only `console.log`s it (NO sink), PLUS an UNRELATED `<img src=x onerror=__xss>` at load so
  the global `xss_execution=true`. Oracle → candidate `executed=false`, NO domClobbering flow, a
  `dom-clobbering`/`NotObserved` cap. Asserts: no Firm gadget finding despite global xss_execution.

Tests: `clobber_gadget_fires_per_candidate_firm`, `clobber_benign_control_stays_notobserved`.

## Edit 5 — verification gates
- `cargo tree -e no-dev | sha256sum` == a7753795… ; `git diff Cargo.lock` empty ; `git diff Cargo.toml proto/Cargo.toml sidecar/Cargo.toml` no new dep.
- `cargo test` total vs 405 (additive), 0 fail; dedup-exclusion + skip-if-empty tests green.
- `cargo build --features dom-xss` + `cargo test --features dom-xss` green.
- `cargo test --features test-bypass --test sec_regression evo_send_monopoly` FIRES (fails by design).
- `cargo test --features dom-xss,sidecar --test dom_xss_clobber -- --list` shows the new #[ignore]
  tests; run them if Chrome present (per-candidate Firm + firing-control NotObserved + clobbered-form
  DENIED evidence) else `--no-run` compile-check honestly.
- `cargo clippy` + `cargo clippy --features dom-xss` 0 new.
