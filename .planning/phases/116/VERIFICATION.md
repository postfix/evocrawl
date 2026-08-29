---
author: architect
responsible: architect
phase: 116
status: complete
verdict: passed
phase_type: implementation
hard_bar: true
security_relevant: true
requirements: [DOMSINK-04, DOMFIT-01]
---

# Phase 116 — Verification (independent, goal-backward; evidence captured VERBATIM)

**Verdict: passed.** All 4 success criteria met with witnesses. DEFAULT dep-graph sha byte-unchanged, `Cargo.lock`
default diff empty, ZERO new crate any graph, default `Weights` 5 fields, default `score()` byte-identical, `w_dom`
gadget reward counts ONLY per-candidate confirmations on a path SEPARATE from `taint_flow_count` (ablation proves
`delta == count·w_dom` and attributability), both prototype-pollution kinds + per-kind firing controls RAN green on
real Chrome 150, cross-eval no-leak RAN green, send-monopoly fires, clippy 0 NEW.

## Invariant gates (pasted, cargo authoritative)

```
cargo tree -e no-dev | sha256sum
  → a7753795b130fcedf4d01ed4c55d0acccba70f739664c5faa04910406e0c6f34  -   ✓ (== pinned, unchanged post-fix)
git diff --stat Cargo.lock                        → (empty) ✓
git diff Cargo.toml proto/Cargo.toml sidecar/Cargo.toml
  → only the PRE-EXISTING P112 `dom-xss = []` dep-free feature in Cargo.toml; NO new dependency; ✓
    (P116's own diff touches only .rs / .html — zero manifest change ⇒ ZERO new crate any graph)
cargo build                     → Finished ✓
cargo build --features dom-xss  → Finished ✓
cargo test            (DEFAULT) → 408 passed; 0 failed ✓ (406 baseline + 2 new always-compiled core tests)
cargo test --features dom-xss  → 416 passed; 0 failed ✓ (411 baseline + 2 core + 3 new fitness ablation tests)
cargo test -p evocrawl-sidecar-proto → 7 passed; 0 failed ✓ (6 baseline + 1 new proto_pollution round-trip)
cargo test --features dom-xss --test dom_xss_fitness → 8 passed; 0 failed ✓ (5 baseline + 3)
cargo test --test dom_xss_cfg_coverage → 2 passed; 0 failed ✓ (gadget_firm_count now enrolled)
cargo clippy                    → 1 warning src/detect/sarif.rs:171 (pre-existing, UNTOUCHED) → 0 NEW ✓
cargo clippy --features dom-xss → same pre-existing sarif.rs:171 + tests/sec_regression.rs:1208
                                  (both pre-existing, untouched by P116) → 0 NEW ✓
```

## Send-monopoly (SC4 — MUST FIRE under test-bypass)

```
cargo test --test sec_regression evo_send_monopoly_no_direct_reqwest_in_evo
  → test evo_send_monopoly_no_direct_reqwest_in_evo ... ok            ✓ (clean build passes)
cargo test --features test-bypass --test sec_regression evo_send_monopoly_no_direct_reqwest_in_evo
  → test evo_send_monopoly_no_direct_reqwest_in_evo ... FAILED
    panicked: "send-monopoly violated — evo:: code reaches reqwest directly"  ✓ (FIRES — non-vacuous, covers modified sidecar_executor.rs)
```

## SC1 — prototype-pollution oracle, TWO DISTINCT finding kinds + firing control per kind — VERIFIED

- **Code reality:** `proto::WireProtoPollution{key,executed}` + `SidecarResponse.proto_pollution` (serde default +
  skip-if-empty). Core `ProtoPollutionFinding` with `KIND = "dom: prototype-pollution-source"` (a DISTINCT kind,
  accumulated in `proto_pollution_findings`, kept OUT of `taint_findings`). Kind (b) rides `WireTaintFlow.gadget_chain`
  (family `prototype-pollution`), mapped per-candidate `Firm`/`Tentative` by the existing `absorb` gadget path
  (`any(executed)⇒Firm`, decoupled from `resp.xss_execution`). Sidecar `INIT_SCRIPT` PP oracle drives the page's own
  vulnerable merge via a generic `evocrawl:pp` re-trigger + an `Object.prototype[key]` accessor sentinel; never writes
  `Object.prototype` itself.
- **Real-Chrome witness — POSITIVE `/gadget` (RAN, Chrome 150, cargo authoritative):**
  ```
  [p116] pp source findings = [ProtoPollutionFinding { url: ".../gadget", key: "template", confidence: Firm },
                               ... key: "content" ... "html" ... "evocrawlPP", all confidence: Firm ]
  [p116] taint findings = [TaintFinding { source: "prototypePollution", sink: "innerHTML", confidence: Firm,
                               gadget_chain: [WireGadgetStep { family: "prototype-pollution", name: "template",
                               sink: "innerHTML", executed: true }] }]
  test pp_gadget_fires_both_kinds_per_candidate_firm ... ok
  ```
  Kind (a): Firm `dom: prototype-pollution-source` findings (sentinel caught the live `Object.prototype` write). Kind
  (b): a Firm `prototypePollution→innerHTML` taint finding with a per-candidate `executed:true` gadget step.
- **FIRING control kind (b) — `/source_only` (RAN):** `test pp_source_only_control_gadget_stays_notobserved ... ok` —
  `execution_xss` non-empty (per-run stamp TRUE, control premise) yet every PP gadget step `executed=false`, NO Firm
  gadget finding, a `prototype-pollution-gadget`/`NotObserved` cap.
- **FIRING control kind (a) — `/benign` (RAN):** `test pp_benign_control_source_stays_notobserved ... ok` —
  `execution_xss` non-empty yet `proto_pollution_findings == []`, a `prototype-pollution-source`/`NotObserved` cap
  (captured caps show the per-candidate NotObserved rows). Turns RED if the source oracle read the per-run stamp.
- **Net-free unit witness:** `absorb_maps_proto_pollution_to_distinct_source_finding_kind` — a `WireProtoPollution
  {executed:true}` → a Firm `ProtoPollutionFinding` of KIND `dom: prototype-pollution-source`, deduped, with
  `taint_findings` EMPTY (kind (a) is NOT an xss finding).
- **Tier:** `DecisionGrade` for the oracle logic (net-free unit + real-Chrome E2E both RAN green); the real-Chrome
  behavior is `manual_review`-class (needs a built sidecar + browser) but was actually EXECUTED this session.

## SC2 — `w_dom` gadget wiring, SEPARATE from taint_flow_count, ablation attributable — VERIFIED

- **Code reality:** `gadget_firm_count()` filters `Firm && !gadget_chain.is_empty()` (the complement of
  `firm_flow_count`'s `Firm && is_empty()`); `absorb` writes its pre/post delta into `SequenceOutcome.gadget_flow_count`;
  `score()` adds a SEPARATE `let f = f + (o.gadget_flow_count as f64) * w.w_dom;` rebind AFTER the base term. Default
  `Weights` unchanged (5 fields; NO new weight); both terms `dom-xss`-gated.
- **Attributability witness (net-free, DEFAULT-in-dom-xss gate):**
  `gadget_flow_count_counts_only_per_candidate_gadget_firm_separate_from_taint` — executed PP gadget →
  `gadget_flow_count==1 && taint_flow_count==0`; Tentative chain → `gadget_flow_count==0` (reachability-only earns
  zero); plain marker Firm → `taint_flow_count==1 && gadget_flow_count==0`.
- **Ablation witness (RAN green):** `w_dom_rewards_gadget_flow_delta_exactly` (gadget path == k·w_dom),
  `w_dom_base_and_gadget_are_independent_and_additive` (each field's share removed exactly),
  `ablation_on_minus_off_equals_k_plus_g_w_dom_multi_seed` (delta == (k+g)·w_dom per seed),
  `ablation_gadget_contribution_is_attributable_per_seed` (gadget-only delta == g·w_dom AND base-only == k·w_dom
  EXACTLY per seed). `w_dom=0` remains the blind control.
- **Default byte-identity:** the gadget field/term are `#[cfg(feature="dom-xss")]`-erased under default; sha unchanged +
  `Cargo.lock` empty + cfg-coverage (`gadget_firm_count` ABSENT from the default rlib, PRESENT under `--features
  dom-xss`) confirm no leak into the default build; the P112 base ablation + `discover_fitness` still green.

## SC3 — cross-eval no-leak (SEC-21, P113 isolation load-bearing) — VERIFIED

- **Real-Chrome witness (RAN):** `test pp_state_does_not_leak_across_evals ... ok` — two sequences against
  `/pp_leak` with one executor; the `LEAK:pp_carryover` sentinel never fires (fresh incognito context per sequence,
  P113 DEC-113-1), and the fixture is non-vacuous (a Firm PP source finding is observed).

## SC4 — DEFAULT sha + Cargo.lock re-asserted; firing controls green; send-monopoly fires — VERIFIED

- sha == pinned + `Cargo.lock` empty (above); per-kind firing controls RAN green (SC1); send-monopoly FIRES under
  test-bypass (above); nm cfg-coverage enrolls `gadget_firm_count`.

## Adversarial / FP checks

- **Default drift?** sha == pinned, `Cargo.lock` empty, nm gate: `gadget_firm_count` + `firm_flow_count` +
  `DOM_XSS_TAINT_SOURCES` all ABSENT from the default rlib, PRESENT under `--features dom-xss` (negative control).
  NEGATIVE (no drift).
- **Gadget Firm from the per-run stamp (the ✎RT-B1 defect)?** Both real-Chrome firing controls have
  `xss_execution=true` yet produce NO Firm gadget/source finding and record `NotObserved` — the oracle keys strictly
  on the per-candidate signal (sentinel fired / per-candidate `__xss` delta). NEGATIVE.
- **Reachability-only rewarded?** `gadget_firm_count` counts ONLY `Firm && !empty`; a consumed-but-unexecuted
  (Tentative) chain scores zero (unit + ablation). NEGATIVE.
- **Kind (a) leaking into `w_dom`?** `ProtoPollutionFinding` lives in a separate vector, never touched by
  `firm_flow_count`/`gadget_firm_count` (both operate on `taint_findings`). NEGATIVE.
- **Oracle self-pollution / vacuity?** The sentinel only records the page's write; the recursion bug (DEC-116-6) that
  silently zeroed detection was caught by the failing `/gadget` E2E and fixed (null-proto maps), then re-verified —
  the oracle is proven non-vacuous by the positive E2E. NEGATIVE.

## Deferrals (honest)

- char/substring provenance + sanitizer-bypass → P117; §9.3 output rendering → P118 (consumes the capability +
  finding channels). Novel-gadget / novel-source discovery is OUT of the milestone (known-gadget reachability only).
