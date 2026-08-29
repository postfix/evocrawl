---
author: architect
responsible: engineer
phase: 116
status: complete
phase_type: implementation
hard_bar: true
security_relevant: true
requirements: [DOMSINK-04, DOMFIT-01]
---

# Phase 116 — Plan (executable; file:line verified against source this session)

## Edit 1 — `proto/src/lib.rs`: NEW `WireProtoPollution` + `SidecarResponse.proto_pollution` (SC1a wire; DEC-116-2)

- After `WireGadgetStep` (ends `:125`) add `pub struct WireProtoPollution { pub key: String, pub executed: bool }`
  (`#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]`, doc'd: kind (a), per-candidate observably-executing
  pollution primitive; `executed` = accessor sentinel fired for THIS candidate).
- In `SidecarResponse` (before `error` at `:251`) add
  `#[serde(default, skip_serializing_if = "Vec::is_empty")] pub proto_pollution: Vec<WireProtoPollution>`.
- Extend the proto test module: NEW `proto_pollution_round_trips_and_is_omitted_when_empty` — a non-empty
  `proto_pollution` round-trips; `SidecarResponse::default()` serialization does NOT contain `proto_pollution`
  (default byte-identity). Also extend `gadget_chain_round_trips…` is untouched.

## Edit 2 — `sidecar/src/main.rs` INIT_SCRIPT: prototype-pollution oracle (SC1; DEC-116-4)

- Add `st.pp = { probed: [], results: [], store: {} }` to the `st` init object (`:38`).
- After `__evocrawl_clobber_oracle` (ends `:351`) add:
  - `PP_CANARY_KEYS` = a fixed corpus of known-gadget property names (e.g. `['template','content','html','evocrawlPP']`)
    — known-gadget reachability only.
  - `window.__evocrawl_pp_install_sentinel(key)` — `Object.defineProperty(Object.prototype, key, {configurable:true,
    get:()=>st.pp.store[key], set:(v)=>{st.pp.store[key]=v; st.pp.fired[key]=true;}})`. The setter RECORDS the live
    write (kind (a) observation) AND stores the value so a downstream gadget read returns it. Non-enumerable
    (defineProperty default) so page `for..in` is unaffected. Oracle NEVER writes `Object.prototype` itself.
  - `window.__evocrawl_pp_uninstall_sentinel(key)` — `delete Object.prototype[key]` + clear `store`/`fired` (restore
    before the next candidate).
  - `window.__evocrawl_pp_oracle(quietMs, capMs)` — per candidate key K (mirrors `_clobber_oracle`):
    1. snapshot `beforeXss=st.xss.length`, `beforeFlows=st.flows.length`; `st.pp.fired[K]=false`.
    2. register a per-candidate marker `cm='esmpp'+K+'a1b2c3d4e5f60718'+i` under source `prototypePollution`.
    3. build the payload `pv = '<img src=x onerror="window.__xss(\'pp:'+K+'\')">' + cm` (execution vector + marker).
    4. install the sentinel for K; drive the page's OWN vulnerable merge WITHOUT self-polluting: dispatch
       `new CustomEvent('evocrawl:pp', {detail:{path:'__proto__.'+K, key:K, value:pv}})` on window+document, and set
       `location.hash` to an encoded PP payload as a second generic channel; a vulnerable page handler pollutes
       `Object.prototype[K]` → the sentinel setter fires (kind (a)).
    5. poll the per-candidate `__xss` delta (bounded by capMs, like `_clobber_oracle`) → `gadgetExecuted`.
    6. kind (a): if `st.pp.fired[K]` → push `{key:K, executed:true}` to `st.pp.results`; else
       `recordCap('prototype-pollution-source','NotObserved', reason)`.
    7. kind (b): for each new `st.flows[j].source==='prototypePollution'` in `[beforeFlows..]`, enrich its
       `gadget_chain` with `{family:'prototype-pollution', name:K, sink, executed:gadgetExecuted}`; if none flowed,
       `recordCap('prototype-pollution-gadget','NotObserved', reason)`.
    8. uninstall the sentinel for K; restore `location.hash`.
    Return `JSON.stringify(st.pp.results)`.
- `st.pp.fired` init as `{}` alongside `st.pp`.

## Edit 3 — `sidecar/src/main.rs`: `run_pp_oracle` helper + `read_proto_pollution` + wire in `Driver::run` (SC1)

- After `run_clobber_oracle` (`:902-907`) add `async fn run_pp_oracle(page:&Page)` mirroring it (calls
  `window.__evocrawl_pp_oracle(SETTLE_QUIET_MS, SETTLE_CAP_MS)`; tolerant Promise-resolve fallback).
- After `read_capabilities` (`:771-781`) add `async fn read_proto_pollution(page:&Page) -> Vec<proto::WireProtoPollution>`
  (JSON poll of `window.__evocrawl.pp.results`, like `read_flows`).
- In `Driver::run`, after `run_clobber_oracle(&page).await;` (`:561`) add `run_pp_oracle(&page).await;` (BEFORE
  `read_xss`/`read_flows` so its `<img onerror>` and flow enrichment are captured). After `resp.taint_flows =
  read_flows…` (`:570`) add `resp.proto_pollution = read_proto_pollution(&page).await;`.

## Edit 4 — `src/evo/sidecar_executor.rs`: `ProtoPollutionFinding` + field + accessor + `gadget_firm_count` + `absorb` (SC1 core, SC2; DEC-116-1/2/3)

- After `TaintFinding` block (ends `:89`) add `pub struct ProtoPollutionFinding { pub url:String, pub key:String,
  pub confidence:Confidence }` (`#[derive(Debug, Clone)]`) + `impl { pub const KIND:&'static str =
  "dom: prototype-pollution-source"; }`, doc'd DEC-116-2 (distinct kind, NOT XSS, per-candidate Firm).
- Add field `proto_pollution_findings: Vec<ProtoPollutionFinding>` to `SidecarExecutor` (after `capabilities` `:119`)
  + init `Vec::new()` in `spawn` (after `capabilities: Vec::new(),` `:167`).
- Add accessor `pub fn proto_pollution_findings(&self) -> &[ProtoPollutionFinding]` (near `capabilities()` `:227`).
- NEW `#[cfg(feature="dom-xss")] fn gadget_firm_count(&self) -> usize` (after `firm_flow_count` `:302`): filter
  `confidence == Firm && !gadget_chain.is_empty()` — the per-candidate-confirmed gadget executions (exact complement
  of `firm_flow_count`). Doc'd ✎RT-B1 (SEPARATE from `taint_flow_count`; NEVER reachability-only).
- In `absorb`: after `firm_pre_len` (`:337`) add `#[cfg(feature="dom-xss")] let gadget_pre_len =
  self.gadget_firm_count();`. After `taint_flow_count` delta (`:371`) add `#[cfg(feature="dom-xss")] let
  gadget_flow_count = self.gadget_firm_count() - gadget_pre_len;`. After the capabilities-accumulate loop (`:389-393`)
  add a loop mapping `resp.proto_pollution` → `ProtoPollutionFinding` (confidence `executed?Firm:Tentative`, deduped
  on `(url,key,confidence)` via a `contains`-style check). In the returned `SequenceOutcome` literal (`:421-422`) add
  `#[cfg(feature="dom-xss")] gadget_flow_count,` after `taint_flow_count,`.
- Extend `mod tests`: NEW `absorb_maps_proto_pollution_to_source_findings_per_candidate` (a `WireProtoPollution
  {executed:true}` → a `ProtoPollutionFinding` Firm with `KIND=="dom: prototype-pollution-source"`; dedup) and NEW
  `gadget_flow_count_counts_only_per_candidate_gadget_firm_separate_from_taint`: a PP gadget flow
  (`source=prototypePollution`, executed step) yields `outcome.gadget_flow_count==1` AND `taint_flow_count==0`
  (SEPARATE paths); a consumed-but-unexecuted PP chain yields `gadget_flow_count==0` (Tentative, never reachability);
  a plain Firm marker flow yields `taint_flow_count==1` AND `gadget_flow_count==0`.

## Edit 5 — `src/evo/execute.rs`: `SequenceOutcome.gadget_flow_count` field + literals (SC2; DEC-116-1)

- After `taint_flow_count` (`:95`) add `#[cfg(feature="dom-xss")] #[serde(default,
  skip_serializing_if="usize_is_default")] pub gadget_flow_count: usize` (doc'd: per-eval delta of NEW per-candidate
  gadget-CHAIN Firm confirmations — the ONLY quantity the P116 `w_dom` gadget sub-term rewards; SEPARATE from
  `taint_flow_count`).
- After EchoExecutor `taint_flow_count: 0,` (`:269`) add `#[cfg(feature="dom-xss")] gadget_flow_count: 0,`.

## Edit 6 — `src/evo/fitness.rs`: `w_dom` gadget sub-term + test literals (SC2; DEC-116-1)

- After the base term `let f = f + (o.taint_flow_count as f64) * w.w_dom;` (`:154-155`) add a SEPARATE
  `#[cfg(feature="dom-xss")] let f = f + (o.gadget_flow_count as f64) * w.w_dom;` (doc'd: the P116 gadget sub-term —
  rewards ONLY per-candidate-confirmed gadget executions, SEPARATE from the base `taint_flow_count` delta;
  reachability-only never reaches it because a Tentative gadget chain never increments `gadget_flow_count`).
- Extend the `w_dom` field doc (`:56-58`) to note it now ALSO rewards per-candidate gadget executions via the
  SEPARATE `gadget_flow_count` sub-term (wired P116, after both gadget oracles proven non-vacuous).
- Patch the always-compiled test `outcome()` full `SequenceOutcome` literal (after its `taint_flow_count: 0,` `:194-195`):
  add `#[cfg(feature="dom-xss")] gadget_flow_count: 0,`. (No `Weights` literal changes — reusing `w_dom`, 5-field
  default unchanged.)

## Edit 7 — `src/evo/default_executor.rs`: submit-path literal (SC2)

- After `taint_flow_count: 0,` (`:948-949`) add `#[cfg(feature="dom-xss")] gadget_flow_count: 0,`.

## Edit 8 — `tests/dom_xss_fitness.rs`: EXTEND ablation for the gadget sub-term (SC2; DEFAULT-gate proof)

- NEW `w_dom_rewards_gadget_flow_delta_exactly` — `dom_only(w)` over `SequenceOutcome{gadget_flow_count:k}`; assert
  `score == k·w` and delta over baseline `== k·w` for a k-panel (the gadget path alone).
- NEW `w_dom_gadget_and_base_are_independent_and_additive` — an outcome with BOTH `taint_flow_count:j` and
  `gadget_flow_count:k`; assert the total DOM contribution `== (j+k)·w_dom`, and that zeroing one field removes
  exactly its share (attributable separation).
- Extend `synthetic_outcome` to also derive `g := (seed % 5)` gadget confirmations; the ablation
  `ablation_on_minus_off_equals_k_w_dom_multi_seed` asserts `delta == (k+g)·W_DOM_ON` per seed (base + gadget), and a
  NEW `ablation_gadget_contribution_is_attributable` asserts, per seed, the gadget-only delta (base zeroed) `==
  g·W_DOM_ON` and the base-only delta (gadget zeroed) `== k·W_DOM_ON`. `w_dom=0` stays the blind control.

## Edit 9 — `tests/fixtures/`: PP fixtures (SC1)

- `dom_pp_gadget.html` — positive both kinds: a vulnerable `evocrawl:pp` handler that unsafely deep-merges
  `detail.path=__proto__.K` into `{}` (pollutes `Object.prototype[K]` → kind (a) sentinel fires) AND a gadget that
  reads `({}).K` and writes it to `#out.innerHTML` (chain to sink; the payload `<img onerror>` fires `__xss` → kind
  (b) per-candidate Firm).
- `dom_pp_source_only.html` — kind-(b) FIRING control: the same vulnerable merge pollutes `Object.prototype[K]` (kind
  (a) fires) but NO gadget consumes it, WHILE an unrelated load-time `<img src=x onerror=__xss>` sets the per-run
  `xss_execution=true`. Kind (b) must stay `executed=false` / not Firm.
- `dom_pp_benign.html` — kind-(a) FIRING control: NO PP-vulnerable handler (the `evocrawl:pp` payload is ignored /
  safely handled), WHILE an unrelated load-time `<img onerror=__xss>` sets `xss_execution=true`. The sentinel must
  NEVER fire → kind (a) `NotObserved`, NO source finding, despite the per-run stamp.

## Edit 10 — `tests/dom_xss_pp.rs` (NEW): real-Chrome PP oracle E2E + per-kind firing controls + no-leak (SC1, SC3)

- `#![cfg(feature="sidecar")]`, every test `#[ignore]`; loopback-http fixture server + `sidecar_bin()` (mirror
  `dom_xss_clobber.rs`). Serve `/gadget`,`/source_only`,`/benign`; 404 everything else so injected `<img src=x>`
  `onerror` fires.
- `pp_gadget_fires_both_kinds_per_candidate_firm` — kind (a): a `ProtoPollutionFinding` with `KIND` =
  `"dom: prototype-pollution-source"`, `confidence==Firm`; kind (b): a `prototypePollution→innerHTML` `TaintFinding`
  with a `gadget_chain` step `family=="prototype-pollution", executed`, `confidence==Firm`.
- `pp_source_only_control_gadget_stays_notobserved` (kind-(b) firing control): `xss_execution` non-empty (control
  premise) yet NO Firm gadget finding, every recorded PP gadget step `executed==false`, a
  `prototype-pollution-gadget`/`NotObserved` cap. Kind (a) source MAY be Firm (the primitive did fire).
- `pp_benign_control_source_stays_notobserved` (kind-(a) firing control): `xss_execution` non-empty yet NO
  `ProtoPollutionFinding`, a `prototype-pollution-source`/`NotObserved` cap.
- `pp_state_does_not_leak_across_evals` (SC3, SEC-21): eval 1 against `/gadget` pollutes `Object.prototype`; a fresh
  `SidecarExecutor` eval 2 against `/benign` must record NO Firm PP source finding for eval 2 (the fresh incognito
  context started nav in a clean realm — pollution never carried). Set-membership; NOT in the default gate.

## Edit 11 — `tests/dom_xss_cfg_coverage.rs`: enroll `gadget_firm_count` (DEC-116-5)

- Add `"gadget_firm_count"` to `DOM_XSS_MARKERS` (`:27`) + a doc line — the NAMED P116 dom-xss-only method, absent
  from the default rlib, present under `--features dom-xss`.

## Verification commands (Phase 5 captures VERBATIM)

- `cargo tree -e no-dev | sha256sum` == `a7753795…`; `git diff --stat Cargo.lock`; `git diff Cargo.toml
  proto/Cargo.toml sidecar/Cargo.toml`.
- `cargo build`; `cargo build --features dom-xss`; `cargo test` (vs 406/0); `cargo test --features dom-xss`.
- `cargo test --features dom-xss --test dom_xss_fitness`; `--test dom_xss_cfg_coverage`.
- `cargo test --features test-bypass evo_send_monopoly` (MUST FIRE).
- `cargo build -p evocrawl-sidecar` + `cargo test --features sidecar,dom-xss --test dom_xss_pp -- --list`; run
  `--ignored` if Chrome present (clear `/tmp/chromiumoxide-runner` SingletonLock between runs), else `--no-run`.
- `cargo clippy`; `cargo clippy --features dom-xss` (0 NEW).
