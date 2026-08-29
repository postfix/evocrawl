---
author: architect
responsible: qa
phase: 115
status: complete
verdict: passed
phase_type: implementation
hard_bar: true
security_relevant: true
requirements: [DOMSINK-03]
---

# Phase 115 — VERIFICATION (independent, goal-backward)

**Verdict: `passed`.** All 4 success criteria met with captured evidence; gadget `Firm` claimed ONLY
because a per-candidate real-Chrome oracle ACTUALLY EXECUTED (Chrome 150, this session).

## Gate outputs (verbatim)

### Dep-graph invariants (BUILD, SC4)
```
$ cargo tree -e no-dev | sha256sum
a7753795b130fcedf4d01ed4c55d0acccba70f739664c5faa04910406e0c6f34  -     ✓ (== pinned a7753795…)

$ git diff --stat Cargo.lock
(empty)                                                                  ✓

$ git diff Cargo.toml proto/Cargo.toml sidecar/Cargo.toml | grep '^+' (non-+++)
+# … dom-xss carriers … (P112 prose)  +dom-xss     = []                  ✓ (only the PRE-EXISTING
   P112 empty feature; NO new dependency; the P115 diff is .rs/.html only) — ZERO new crate any graph.
```

### DEFAULT suite (byte-identity + additive delta)
```
$ cargo test  (workspace evocrawl default) → test result: ok, summed:
PASS=406 FAIL=0                              ✓ (baseline 405 + 1: the evocrawl-lib decoupling test)
```
Default serialized output byte-identical: an empty `gadget_chain` is skip-omitted
(`gadget_chain_round_trips_and_is_omitted_when_empty`, proto).

### proto crate (dedup-exclusion + skip-if-empty — SC3)
```
$ cargo test -p evocrawl-sidecar-proto → 6 passed; 0 failed   ✓ (4 → 6, +2)
  test tests::gadget_chain_excluded_from_eq_dedup_key ... ok
  test tests::gadget_chain_round_trips_and_is_omitted_when_empty ... ok
```
- `gadget_chain_excluded_from_eq_dedup_key`: two `WireTaintFlow` differing ONLY in `gadget_chain`
  are `==` and dedup to ONE `Vec` entry; a different `sink` is a distinct flow. (PROVES ✎RT-m4.)
- `gadget_chain_round_trips_and_is_omitted_when_empty`: a non-empty chain round-trips (verified by
  direct field inspection); an EMPTY chain serializes with NO `gadget_chain` key (default byte-identical).

### sidecar crate (clobbered-form denial — SC3, SEC-21/✎RT-M5)
```
$ cargo test -p evocrawl-sidecar → 8 passed; 0 failed   ✓ (7 → 8, +1)
  test tests::clobbered_form_autosubmit_post_is_denied_without_allow_destructive ... ok
```
A clobbered-form auto-submit POST is DENIED (stays `PolicyBlocked`) without `--allow-destructive`;
off-scope denied regardless; permitted only with `allow_destructive`.

### dom-xss suite (SC3 decoupling; SC4)
```
$ cargo build --features dom-xss → Finished                     ✓
$ cargo test  --features dom-xss → PASS=411 FAIL=0              ✓ (410 → 411, +1)
```
`gadget_chain_confidence_is_per_candidate_and_excluded_from_w_dom` (evocrawl lib): a gadget
`executed=true` maps to `Firm` DESPITE `xss_execution=false` (decoupled); a consumed-but-unexecuted
chain is `Tentative` even with `xss_execution=true`; and under dom-xss the gadget-`Firm` finding
leaves `outcome.taint_flow_count == 0` (excluded from the per-run w_dom base reward, DEC-115-3).

### Send-monopoly under test-bypass (SC4 — MUST FIRE)
```
$ cargo test --features test-bypass --test sec_regression evo_send_monopoly_no_direct_reqwest_in_evo
thread 'evo_send_monopoly_no_direct_reqwest_in_evo' panicked at tests/sec_regression.rs:976:5:
send-monopoly violated — evo:: code reaches reqwest directly:
  …/src/evo/discover.rs:2237: pub async fn _discover_bypass_direct_send…
  …/src/evo/execute.rs:326:  pub async fn _evo_bypass_direct_send…
test result: FAILED. 0 passed; 1 failed                          ✓ FIRES BY DESIGN
```
The recursive `src/evo/**` scan REQUIRES + covers `sidecar_executor.rs` (the modified core file) by
construction (`sec_regression.rs:931`); it passed clean in the default run above and FIRES under
`test-bypass` — the control genuinely works over the new files.

### Real-Chrome oracle + firing control (SC1, SC2) — RAN, Chrome 150
```
$ cargo test -p evocrawl --features sidecar,dom-xss --test dom_xss_clobber -- --list
clobber_benign_control_stays_notobserved: test
clobber_gadget_fires_per_candidate_firm: test        (2 #[ignore] tests, out of default gate)

# gadget (per-candidate Firm) — RAN GREEN:
[p115] gadget findings = [TaintFinding { source: "domClobbering", sink: "innerHTML",
  confidence: Firm, gadget_chain: [WireGadgetStep { family:"dom-clobbering", name:"appTemplate",
  sink:"innerHTML", executed: true }] }]
test clobber_gadget_fires_per_candidate_firm ... ok

# benign firing control — RAN GREEN:
[p115] benign findings = []
[p115] benign caps = [WireCapability { family:"dom-clobbering", status:"NotObserved", … }]
[p115] execution_xss = [ExecutionXss { detail:["sentinel:unrelated-load-xss"] }]
test clobber_benign_control_stays_notobserved ... ok
```
The firing control is decisive: `execution_xss` is non-empty (per-run `xss_execution` TRUE) yet
NO Firm gadget finding + a `NotObserved` cap ⇒ the per-candidate attribution did NOT reuse the
per-run stamp (✎RT-B1 PROVEN). (Run individually against a clean `/tmp/chromiumoxide-runner`; the
shared-profile SingletonLock is the P114-documented real-Chrome non-determinism, not a code defect.)

### clippy (0 NEW)
```
$ cargo clippy                  → 1 warning: src/detect/sarif.rs:171 (PRE-EXISTING, untouched)   ✓ 0 new
$ cargo clippy --features dom-xss → same 1 pre-existing warning                                  ✓ 0 new
$ cargo clippy -p evocrawl-sidecar → 2 warnings: main.rs:13 (crate doc) + main.rs:687 (url_allowed,
   pre-existing P113 code — NOT touched by P115)                                                 ✓ 0 new
```

## Per-criterion verdict (tiered honestly)

| Criterion | Verdict | Evidence tier |
|---|---|---|
| SC1 — per-candidate DOM-clobbering oracle, `gadget_chain`, `Firm` decoupled from `xss_execution` | VERIFIED | real-Chrome execution (gadget Firm, executed=true) + net-free decoupling unit test |
| SC2 — FIRING negative control stays `NotObserved` (no Firm despite per-run xss) | VERIFIED | real-Chrome execution (empty findings + NotObserved cap + non-empty execution_xss) |
| SC3 — `gadget_chain` serde default+skip-if-empty, EXCLUDED from dedup key; clobbered-form POST denied | VERIFIED | proto dedup/skip tests + sidecar denial test (all net-free, default gate) |
| SC4 — DEFAULT sha + Cargo.lock re-asserted; send-monopoly fires under test-bypass over new files | VERIFIED | verbatim sha/lock/dep + firing send-monopoly panic over src/evo/** |

**Gadget `Firm` honesty floor:** claimed ONLY because the per-candidate oracle ACTUALLY executed
`__xss` for its own probe against real Chrome (not from the per-run stamp, not from a summary echo).
No gaps. No human-needed items.
