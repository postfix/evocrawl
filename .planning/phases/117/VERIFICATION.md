---
author: architect
responsible: architect
phase: 117
status: complete
verdict: passed
phase_type: implementation
hard_bar: true
security_relevant: true
requirements: [DOMTAINT-01, DOMTAINT-02]
parent_artifacts:
  - .planning/phases/117/SUMMARY.md
---

# Phase 117 — Verification (Higher-fidelity taint: char/substring provenance + sanitizer-bypass)

**Verdict: PASSED.** All 4 success criteria met with captured evidence. `Firm` is claimed ONLY on an
executing flow (real-Chrome witness below).

## Gate 1 — DEFAULT dep-graph byte-stability + zero new dependency

```
$ cargo tree -e no-dev | sha256sum
a7753795b130fcedf4d01ed4c55d0acccba70f739664c5faa04910406e0c6f34  -

$ git diff --stat Cargo.lock
(empty — no output)

$ git diff --stat Cargo.toml proto/Cargo.toml sidecar/Cargo.toml
 Cargo.toml | 6 ++++++
 1 file changed, 6 insertions(+), 0 deletions(-)
```
The ONLY manifest diff is the **pre-existing P112 `dom-xss` FEATURE flag** (`dom-xss = []`) — a feature,
NOT a dependency; adds NO crate to any graph. The P117 change touches only `.rs`/`.html`. **sha unchanged,
Cargo.lock empty, ZERO new crate.** New `.rs`/`.html`: `tests/dom_xss_taint.rs`,
`tests/fixtures/dom_taint_{partial,benign,bypass,encoded}.html`.

## Gate 2 — DEFAULT suite (byte-identical output; net-free)

```
$ cargo test 2>&1 | grep 'test result: ok' | awk '{p+=$4;f+=$6}END{print "pass="p" fail="f}'
pass=411 fail=0
```
408 (stated baseline) → **411**, **0 failures** (additive; proto 7→10, core-lib +3; every result "ok",
clean compile — no regression). DEFAULT output byte-identical (proto skip-if-empty/none tests below prove
the wire is unchanged for pre-P117 flows/markers).

## Gate 3 — dom-xss build + suite

```
$ cargo build --features dom-xss   # (compiles clean; see clippy gate)
$ cargo test --features dom-xss 2>&1 | grep 'test result: ok' | awk '{p+=$4;f+=$6}END{print "pass="p" fail="f}'
pass=419 fail=0
```
416 (baseline) → **419**, **0 failures**.

## Gate 4 — proto tests incl. dedup exclusion, skip-if-false byte-identity, SEC-21 redaction

```
$ cargo test -p evocrawl-sidecar-proto
running 10 tests
test tests::gadget_chain_excluded_from_eq_dedup_key ... ok
test tests::gadget_chain_round_trips_and_is_omitted_when_empty ... ok
test tests::partial_and_sanitizer_bypassed_excluded_from_eq_dedup_key ... ok
test tests::proto_pollution_round_trips_and_is_omitted_when_empty ... ok
test tests::request_round_trips_through_json_line ... ok
test tests::partial_and_sanitizer_flags_round_trip_and_are_omitted_when_false ... ok
test tests::response_round_trips_and_defaults_tolerate_missing_fields ... ok
test tests::spa_routes_and_capabilities_round_trip_and_are_omitted_when_empty ... ok
test tests::taint_flows_round_trip_and_are_omitted_when_empty ... ok
test tests::anchor_never_serializes_marker_bytes ... ok
test result: ok. 10 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out
```
- `partial_and_sanitizer_bypassed_excluded_from_eq_dedup_key` — two flows differing ONLY in
  partial/sanitizer_bypassed compare `==` and dedup to ONE entry (dedup key stays `(source,sink)`).
- `partial_and_sanitizer_flags_round_trip_and_are_omitted_when_false` — false flags + `anchor:None` are
  skip-omitted (default wire byte-identical); true flags round-trip.

## Gate 5 — SEC-21 redaction proof (load-bearing)

`proto` test `anchor_never_serializes_marker_bytes` (GREEN, above) asserts the serialized anchor contains
NO marker bytes. The load-bearing assertions:
```
let marker = "esmtaintlocation0a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6";
let anchor = WireTaintAnchor::for_marker(marker);
let anchor_json = serde_json::to_string(&anchor).unwrap();
assert!(!anchor_json.contains(marker));                 // no full marker
let tail = &marker[marker.len() - 32..];
assert!(!anchor_json.contains(tail));                   // no high-entropy hex tail
for w in 8..=bytes.len() { for o in .. {                // NO contiguous >= 8-byte marker substring
    assert!(!anchor_json.contains(&frag), "anchor leaks a {w}-byte marker substring ..."); }}
```
The anchor is a redacted one-way FNV-1a digest (uppercase-hex `T`-sentinel) + integer offset/length — it
carries NO marker byte, and cannot even furnish a ≥8-byte fragment (well below the 16-char taint threshold).
**PASS.**

## Gate 6 — sidecar real-Chrome tests (executed GREEN against google-chrome)

```
$ cargo test --features dom-xss,sidecar --test dom_xss_taint -- --list
char_provenance_benign_control_stays_notobserved: test
char_provenance_partial_is_tentative: test
sanitizer_bypass_is_firm_only_on_execution: test
sanitizer_correct_neutralization_control_stays_tentative: test
4 tests, 0 benchmarks

$ cargo build -p evocrawl-sidecar && rm -rf /tmp/chromiumoxide-runner
$ cargo test --features dom-xss,sidecar --test dom_xss_taint -- --ignored --test-threads=1 --nocapture <each>
```
- `char_provenance_partial_is_tentative` → `test result: ok. 1 passed`  (partial flow, Tentative)
- `char_provenance_benign_control_stays_notobserved`:
  `[p117] benign findings = []` → `test result: ok. 1 passed`  (NotObserved — no location flow)
- `sanitizer_bypass_is_firm_only_on_execution`:
  `[p117] bypass findings = [TaintFinding { url: ".../bypass", source: "location", sink: "innerHTML",`
  `  confidence: Firm, gadget_chain: [], partial: false, sanitizer_bypassed: true }]`
  `[p117] execution_xss = [ExecutionXss { url: ".../bypass", detail: ["sentinel:bypass:bc97463a"] }]`
  → `test result: ok. 1 passed`  (**Firm ONLY because execution fired**)
- `sanitizer_correct_neutralization_control_stays_tentative`:
  `[p117] encoded findings = [TaintFinding { ... confidence: Tentative, ... sanitizer_bypassed: false }]`
  `[p117] execution_xss = []`
  → `test result: ok. 1 passed`  (no execution ⇒ Tentative, NO witness)

**All 4 GREEN.** Firm is claimed ONLY on the executing (`/bypass`) flow; the correct-neutralization control
stays Tentative with no witness; partial stays Tentative; benign+below-threshold stay NotObserved.

## Gate 7 — clippy (0 NEW warnings)

```
$ cargo clippy               # lib: 1 warning — src/detect/sarif.rs:171 (manual_contains) — PRE-EXISTING (untouched; clippy 1.96)
$ cargo clippy --features dom-xss   # same single pre-existing sarif.rs warning
$ cargo clippy -p evocrawl-sidecar-proto   # 0 warnings
```
My changed files are clean: `proto/src/lib.rs` 0 warnings; `tests/dom_xss_taint.rs` doc-continuation
warning FIXED (blank doc line added); `sidecar/src/main.rs` warnings are at lines 13 (crate doc) and 824
(unrelated fn) — OUTSIDE the P117 edit region (92–156), PRE-EXISTING (clippy 1.96). **0 NEW warnings.**

## Per-criterion evidence (tiered honestly)

| Criterion | Evidence | Tier |
|---|---|---|
| SC1 char/substring provenance + `WireTaintMarker.anchor` + `WireTaintFlow.partial`; partial⇒Tentative; below-threshold⇒NotObserved; benign firing control | Gate 6 (`/partial` Tentative, `/benign` []); Gate 4 (dedup/skip); core mirror + `absorb_partial_flow_is_tentative_never_firm` | Executed (real Chrome) + net-free unit |
| SC2 sanitizer-bypass; `Firm` ONLY on execution; `WireTaintFlow.sanitizer_bypassed`; correct-neutralization firing control | Gate 6 (`/bypass` Firm+witness+execution; `/encoded` Tentative+no witness+no execution); `absorb_sanitizer_bypass_is_firm_only_on_execution` | Executed (real Chrome) + net-free unit |
| SC3 SEC-21 redaction proof (anchor never serializes marker bytes) | Gate 5 (`anchor_never_serializes_marker_bytes` GREEN) | DEFAULT net-free proof |
| SC4 default byte-identical; sha + Cargo.lock re-asserted; fields excluded from dedup; zero new crate | Gates 1,2,4 | Verified |

**Firm-claim honesty:** `Firm` appears ONLY on the executing `/bypass` flow (Gate 6, `execution_xss`
non-empty). Partial flows and the correct-neutralization control are Tentative; benign/below-threshold are
NotObserved. No `Firm` on any partial/char-provenance flow without execution.
