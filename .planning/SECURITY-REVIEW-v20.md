---
author: security-engineer
responsible: security-engineer
milestone: v20.0
phase: v20-close
status: complete
parent_artifacts:
  - .planning/REQUIREMENTS.md
  - .planning/ROADMAP.md
  - .planning/phases/112..118
  - .planning/SECURITY-REVIEW-v19.md
---

# Security Review: EvoCrawl v20.0 — Deep DOM-XSS (evolutionary taint, SPA reach, client-side gadget chains) — SEC-21

**Verdict: TECH_DEBT** — the v20 deep-DOM-XSS surface upholds EVERY load-bearing safety invariant with
**ZERO shipped vulnerability at any severity**. The new client-side depth (all `#[cfg(feature="dom-xss")]`
carriers + the `#[cfg(feature="sidecar")]` real-Chrome worker, OFF by default) adds no new default-graph crate
(DEFAULT `cargo tree -e no-dev` sha `a7753795…` byte-unchanged, empty `Cargo.lock` diff), opens no new egress
(every browser request rides the ONE CDP Fetch interceptor mirroring the core `Harness` gate order), keeps the
core half HTTP-free (evo/protocol/detect/transport send-monopoly FIRES under `test-bypass` over the v20 files),
is black-box / read-safe (mutating/destructive stays `PolicyBlocked` w/o `--allow-destructive`; the P118
`file:`-deny hardening additionally forbids local-file reads), keeps honest fidelity (`Firm`=flow+execution,
`Tentative`=flow-alone, gadget `Firm` strictly per-candidate execution-gated and decoupled from the per-run
stamp, `NotObserved`≠`NotPresent` with no `NotPresent` enum), and NEVER serializes marker bytes (the P117
non-leaking anchor redaction proof passes). Per-sequence incognito isolation was PROVEN on real Chrome.

**One `low` finding, disposition tech_debt (non-blocking, NOT a security weakness):** the P112 real-Chrome
E2E verification witness `firm_taint_flow_count_nonzero_via_sidecar` loads its fixture over `file://`, which the
(correct) P118 `file:`-deny egress hardening now blocks — so that ONE test can never pass. The runtime behavior
is a security POSITIVE; the DOMFIT-02 "non-zero Firm on a real-Chrome fixture" capability is independently
proven by adjacent EXECUTED real-Chrome tests (the sanitizer-bypass Firm witness + both gadget families). Plus
two `info` defense-in-depth notes. Reviewed against the uncommitted working tree on branch `AE`.

> **Provenance note.** Performed by an **independent security-engineer subagent (`V20SecurityReview`)** that did
> NOT build v20, reading the real code in the working tree (not the phase SUMMARYs) and running the gates itself.
> **Grounding tier: HIGH (source-verified + gate-executed + real-Chrome-executed).** Every load-bearing claim
> rests on source read inline PLUS a `cargo test` / `cargo tree` / `git diff` command executed during the review,
> and — uniquely for v20 — the previously `#[ignore]` real-Chrome firing controls were **actually executed against
> a live Google Chrome 150.0.7871.124** (`EVOCRAWL_CHROME=/usr/bin/google-chrome-stable`), upgrading the
> FP-headline gadget-family and Trusted-Types/taint controls from *compile-checked* to *executed*.

## Scope

v20.0 (phases 112–118) deepens the ALREADY-SHIPPED v4 Tier-5 chromiumoxide sidecar into first-class deep
client-side DOM-XSS detection — NO engine swap. Reviewed surface:

- **Sidecar worker JS + egress gate** (`sidecar/src/main.rs`, `#[cfg(sidecar)]` crate, disjoint graph):
  `INIT_SCRIPT` taint hooks (`taintCheck` :124-157, `isExecSink` :104-110, `hasMarkerSubwindow` :115-123, sink
  hooks :179-236), SPA route hooks (:48-64), Trusted-Types observation (:65-83, `sinkGuard` :166-178), shadow
  re-hook (:271-286), event-driven settle (:290-305, `settle` :1034-1045), the DOM-clobbering oracle (:315-399)
  + prototype-pollution oracle (:411-481), the CDP Fetch interceptor (`spawn_interceptor` :778-800,
  `request_allowed` :804-810, `url_allowed` :815-852), per-sequence incognito context (:609-613, :745-749).
- **Wire crate** (`proto/src/lib.rs`, dep-free apart from serde): the P117 `WireTaintAnchor` (:70-112) +
  redaction; `WireTaintFlow` `gadget_chain`/`partial`/`sanitizer_bypassed` (:214-244) with the `(source,sink)`
  dedup key (:250-255); `WireGadgetStep`/`WireProtoPollution`/`WireCapability`; skip-if-empty carriers.
- **Core executor** (`src/evo/sidecar_executor.rs`, musl-clean, no browser dep): `absorb` Firm/Tentative/gadget
  mapping (:371-533), `firm_flow_count` (:346-351) / `gadget_firm_count` (:362-367) partition, `capabilities()`
  (:269-271), per-candidate gadget confidence (:421-437), sanitizer-bypass Firm gate (:448).
- **Fitness** (`src/evo/fitness.rs`): the `w_dom` weight (:61-62, Default :90-91) + the two `let-f` rebind
  sub-terms (base :156-157, gadget :164-165).
- **Sources** (`src/evo/default_executor.rs`): the named `#[cfg(dom-xss)] static DOM_XSS_TAINT_SOURCES` (:298-299)
  chained into `mint_markers` (:353-360); default 5-entry `TAINT_SOURCES` (:282) byte-unchanged.
- **§9.3 two-axis output** (`src/report.rs`): `DomCapabilityRow` (:107-122, no `NotPresent` variant), `xss:
  taint` `TaintFlowRecord`, NDJSON/JSON/SARIF renderers, skip-if-empty carriers.
- **The send chokepoint** (`src/detect/harness.rs`, UNCHANGED by v20): the gate chain + the `test-bypass`
  `_bypass_direct_send` control (:1995-1998).
- **Machine-enforcement** (`tests/sec_regression.rs`, `tests/dom_xss_*`, `proto`/`sidecar` unit tests).

## Methodology & grounding tier

Read the discipline (`skill://anvil-security-review` — noninterference/taint lens; `skill://anvil-secure-phase`),
REQUIREMENTS.md (SEC-21 + BUILD-37/38 + OUT-22 + the DOM families), ROADMAP.md, and the v19 baseline for the
carried threat model + review shape. Enumerated the NEW sources → sinks → sanitizers/gates (below), audited the
four trust boundaries (stdio, CDP Fetch egress, send-monopoly, black-box/read-safe policy), then traced each
locked invariant to code and EXECUTED the gate that enforces it. The send-monopoly architecture makes the taint
frame degenerate in the tool's favour: the sidecar's ONLY egress is the browser's, gated at ONE pure function
(`url_allowed`); the core half provably reaches no `reqwest`.

**Grounding tier: HIGH.** Commands executed (working tree, branch `AE`):

- `git status` → dirty (uncommitted v20 source); **read-only review, no git mutation performed.**
- `cargo tree -e no-dev | sha256sum` → `a7753795b130fcedf4d01ed4c55d0acccba70f739664c5faa04910406e0c6f34`
  (== the keystone); `git diff Cargo.toml` → adds ONLY `dom-xss = []` (empty feature, zero crate);
  `git diff --stat Cargo.lock` → **EMPTY** (BUILD-37).
- `cargo test -p evocrawl-sidecar-proto` → **10 passed / 0** (incl. `anchor_never_serializes_marker_bytes`,
  `gadget_chain_excluded_from_eq_dedup_key`, `partial_and_sanitizer_bypassed_excluded_from_eq_dedup_key`).
- `cargo test --features dom-xss --test sec_regression` → **13 passed / 0** (GREEN send-monopoly, evo+detect+
  protocol+transport + build06 isolation).
- `cargo test --features dom-xss,test-bypass --test sec_regression` → **8 FAILED** (evo/detect/protocol/
  transport monopoly + door-body scans all panic "send-monopoly violated") → **NON-VACUOUS**; the evo scan that
  fires COVERS the v20 `src/evo/**` files (`sidecar_executor.rs`, `fitness.rs`, `execute.rs`, `default_executor.rs`).
- `cargo test --features dom-xss --lib sidecar_executor` → **16 passed / 0** (the net-free ✎RT-B1 decoupling
  proofs: `gadget_chain_confidence_is_per_candidate_and_excluded_from_w_dom`,
  `gadget_flow_count_counts_only_per_candidate_gadget_firm_separate_from_taint`,
  `absorb_partial_flow_is_tentative_never_firm`, `absorb_sanitizer_bypass_is_firm_only_on_execution`).
- `cargo test -p evocrawl-sidecar` → **9 passed / 0** (`url_allowed` denial suite:
  `file_scheme_is_always_denied`, `in_scope_get_allowed_out_of_scope_denied`, `destructive_method_requires_allow`,
  `pushstate_route_triggered_offscope_fetch_is_denied`, `web_component_internal_request_is_scope_and_method_gated`,
  `clobbered_form_autosubmit_post_is_denied_without_allow_destructive`, `sec21_consolidated_url_allowed_denial_suite`).
- `cargo test --features dom-xss --test dom_xss_fitness/dom_xss_cfg_coverage/dom_xss_two_axis_output` →
  **8 / 2 / 2 passed** (net-free w_dom ablation, nm cfg-coverage over `DOM_XSS_TAINT_SOURCES`, two-axis output).
- **Real Chrome (Google Chrome 150.0.7871.124), `--ignored --test-threads=1`:** `dom_xss_clobber` **2/0**,
  `dom_xss_pp` **4/0** (incl. `pp_state_does_not_leak_across_evals` — SEC-21 per-sequence isolation),
  `dom_xss_taint` **4/0** (partial=Tentative, sanitizer-bypass Firm-only-on-execution + its neutralization
  control), `dom_xss_sink_tt` **4/0** (broadened native sinks each observed, extended sources each seeded,
  TT enforcing→NotObserved downgrade + report-only→Observed firing control), `dom_xss_spa_reach` **1/0**
  (SPA/shadow reach + isolation). `dom_xss_sidecar_e2e::firm_taint_flow_count_nonzero_via_sidecar` → **FAILED**
  (the sole finding — `file://` fixture blocked by the `file:`-deny; see F-01).

> **Test-harness caveat (not a product defect).** An initial parallel real-Chrome run spuriously FAILED the
> taint/TT/SPA controls with empty outcomes; investigation found **39 leaked Chrome processes** from prior
> runs starving new launches. After `pkill -9 -f chrome` + `--test-threads=1`, every firing control passes at
> normal timing (7–8 s). I flag this so the empty-outcome symptom is not mistaken for a taint-pipeline defect;
> the real-Chrome results above are the post-cleanup truth.

## Threat model for the new surface (sources → sinks → sanitizers/gates)

**New SOURCES (attacker-influenceable taint origins).** Default 5-entry `TAINT_SOURCES`
(`location`/`referrer`/`postMessage`/`storage`/`windowName`) + the `#[cfg(dom-xss)]` `DOM_XSS_TAINT_SOURCES`
extension (`cookie`/`opener`/`searchParams`, `default_executor.rs:298-299`); SPA routes surfaced via
history/hash hooks; the two gadget-oracle-attributed pseudo-sources `domClobbering`/`prototypePollution`
(minted IN-PAGE by the oracle, `main.rs:364,437`, never core-seeded). All markers are **core-minted, pure
functions of the run seed** (`TaintGen::mint_markers`) — never attacker-authored. The `location`/`searchParams`
markers ride the URL fragment / a single read-safe GET query param (`taint_nav_url`, `main.rs:976-987`); the
fragment never reaches the target server (black-box).

**New SINKS (where a tainted value is observed).** Broadened native sinks (`document.writeln`,
`Range.createContextualFragment`, iframe `srcdoc`, `script.text`/`.textContent`, `setAttributeNS`,
`window.open`, `fetch`/`XMLHttpRequest.open`, `innerHTML`/`outerHTML`/`eval`/`Function`/timers/`location` —
`main.rs:179-236`); the two gadget sinks (clobbered name → sink, polluted `Object.prototype[key]` → sink).
Every sink is an **observation point**, not an egress: the tool records source→sink flows; the only real network
egress is the browser's outbound requests, which are all gated (below).

**SANITIZERS / GATES (every source→observation-or-egress path traverses one).**
- *Egress gate* — `url_allowed` (`main.rs:815-852`): `file:`-deny → scope host-allowlist → destructive-URL
  blocklist → destructive-method default-deny. The SOLE authority for whether a browser request leaves.
- *Firm honesty gate* — `absorb` (`sidecar_executor.rs:421-448`): a plain marker flow is `Firm` only with
  `xss_execution`; a `partial` flow is NEVER `Firm`; a gadget flow's confidence is per-candidate
  (`gadget_chain[].executed`); a sanitizer-bypass witness is `Firm` only `&& resp.xss_execution` (:448).
- *Minted-source drift guard* (:412-415): a non-gadget flow for a source the core never seeded is DROPPED.
- *Marker hygiene* — the `WireTaintAnchor` carries offset+length + a one-way FNV digest, NEVER marker bytes.
- *Reward gate* — `w_dom` rewards ONLY the Firm-only `taint_flow_count` delta + the SEPARATE per-candidate
  `gadget_flow_count`; reachability-only earns zero.

**Trust boundaries audited.**
1. **stdio (sidecar ↔ core):** line-delimited JSON via the dep-free `proto` crate; the core treats a
   `resp.error` as a NEUTRAL outcome (never a panic); a bad request line → `err_resp`, loop continues
   (`main.rs:537-543`). No code injection: payloads are `serde_json`-encoded (`json_str` :1094-1096).
2. **CDP Fetch egress:** every intercepted request → `url_allowed`; off-policy → `FailRequest(Aborted)`
   (`spawn_interceptor` :786-797). Mirrors the core `Harness` order.
3. **send-monopoly:** the core half issues no HTTP; enforced by the `test-bypass`-fireable static scans.
4. **black-box / read-safe:** GET/read-only default; mutating/destructive `PolicyBlocked` w/o consent;
   `file:` local-file reads denied unconditionally.

## Per-area verification (file:line evidence)

**(a) SEC-21 marker hygiene — the P117 anchor NEVER serializes marker bytes — UPHELD.**
`WireTaintAnchor::for_marker` (`proto/src/lib.rs:98-111`) emits `{offset,length,prefix}` where `prefix` is a
one-way FNV-1a-64 digest rendered `T{h:016X}` (uppercase-hex + `T` sentinel — structurally disjoint from a
lowercase-hex marker sub-window). `taintCheck` places only `{source,sink}` + booleans on a flow (`main.rs:145-148`),
NEVER marker bytes. `anchor_never_serializes_marker_bytes` (`lib.rs:702-742`) proves the serialized anchor
contains neither the full marker, nor its 32-hex tail, nor ANY contiguous ≥8-byte marker substring (below the
16-char taint sub-window) — **PASSED** (`cargo test -p evocrawl-sidecar-proto`, 10/0).

**(b) Consolidated `url_allowed` denial suite + mutating stays PolicyBlocked — UPHELD.**
`url_allowed` (`main.rs:815-852`) order = `file:` (819-821) → scope (822-837) → destructive-URL (838-845) →
destructive-method (846-850), mirroring the core `Harness` (`harness.rs` inject :476-488 / replay_as :1194-1204).
`sec21_consolidated_url_allowed_denial_suite` (`main.rs:1272-1315`) asserts: `file:`/`FILE:` denied; pushState
off-scope fetch denied; web-component off-scope resource denied; in-scope clobbered-form POST + web-component
POST denied w/o `allow_destructive`; scope dominates (off-scope POST denied even WITH `allow_destructive`).
Non-http(s)/non-file schemes (`data:`/`about:`/`blob:`) fall through the scope gate by design (no host, client-
only — INFO-01). **PASSED** (`cargo test -p evocrawl-sidecar`, 9/0) — and the clobbered-form / web-component /
pushState denials additionally re-executed on real Chrome via the gadget/SPA E2E suites.

**(c) send-monopoly fires under `test-bypass` over the new files — UPHELD.**
`harness.rs` UNCHANGED by v20; the ONE sender is `identity.auth_ctx.send()`. `evo_send_monopoly_no_direct_reqwest_in_evo`
(`sec_regression.rs:918`) recursively scans `src/evo/**` — INCLUDING the v20 `sidecar_executor.rs`/`fitness.rs`/
`execute.rs`/`default_executor.rs`. GREEN default (13/0); under `--features dom-xss,test-bypass` it PANICS
"send-monopoly violated" (along with detect/protocol/transport + door-body scans) → **NON-VACUOUS**. The sidecar
crate is a separate graph whose egress is the browser's, gated by `url_allowed` (correctly out of the `reqwest`
monopoly scope).

**(d) Per-sequence context isolation prevents cross-eval state leak — UPHELD (real-Chrome-proven).**
`Driver::run` starts a FRESH incognito context per sequence (`main.rs:609-613`) and disposes it after page close
(:745-749) so `localStorage`/`sessionStorage`/cookies/cache/`window.name` cannot carry across evals and corrupt
the `w_dom` per-eval Firm delta (SEC-21 ✎I-M5). `pp_state_does_not_leak_across_evals` (`dom_xss_pp.rs:255`)
PASSED on real Chrome (prototype-pollution state does not survive into the next eval).

**(e) Gadget `Firm` is strictly per-candidate execution-gated (no per-run-stamp FP leak) — UPHELD.**
`absorb` sets a gadget flow's confidence from `flow.gadget_chain.iter().any(|g| g.executed)`
(`sidecar_executor.rs:421-428`), DECOUPLED from `resp.xss_execution`; a consumed-but-unexecuted chain stays
`Tentative`. `firm_flow_count` (Firm && `gadget_chain.is_empty()`, :346-351) and `gadget_firm_count`
(Firm && `!gadget_chain.is_empty()`, :362-367) PARTITION the Firm findings, so the coarse `taint_flow_count`
base reward EXCLUDES gadget Firm; `w_dom` gets a SEPARATE `gadget_flow_count` sub-term (`fitness.rs:164-165`).
In-page, each oracle uses a PER-CANDIDATE `st.xss`-length delta (`main.rs:382,457`), not the run stamp; the PP
sentinel never self-pollutes (`Object.create(null)` maps + oracle drives the page's own merge — DEC-116-4,
`main.rs:38-41,412-420,439-445`). Proven net-free (`gadget_chain_confidence_is_per_candidate_and_excluded_from_w_dom`,
`gadget_flow_count_counts_only_per_candidate_gadget_firm_separate_from_taint` — 16/0) AND on real Chrome (clobber
`clobber_gadget_fires_per_candidate_firm` + `clobber_benign_control_stays_notobserved`; pp
`pp_gadget_fires_both_kinds_per_candidate_firm` + `pp_source_only_control_gadget_stays_notobserved` +
`pp_benign_control_source_stays_notobserved` — 6/0 across the two families, each with a FIRING negative control).

**(f) The sidecar remains the ONLY self-containment breaker — UPHELD.**
DEFAULT `cargo tree -e no-dev` sha == `a7753795…` (unchanged); `git diff --stat Cargo.lock` EMPTY;
`git diff Cargo.toml` adds only the empty `dom-xss = []` feature. All v20 core carriers are `#[cfg(dom-xss)]`
(the `w_dom` fields/terms, `SequenceOutcome.taint_flow_count`/`gadget_flow_count`, `DOM_XSS_TAINT_SOURCES`,
`firm_flow_count`/`gadget_firm_count`); the real-Chrome worker is `#[cfg(sidecar)]`. `dom_xss_cfg_coverage`
(2/0) proves the named `dom-xss` symbols (incl. the `static DOM_XSS_TAINT_SOURCES`, nm-visible where the
default `const TAINT_SOURCES` inline is not) are PRESENT under `--features dom-xss` and ABSENT from the default
rlib; default `TAINT_SOURCES` stays 5-entry (`default_executor.rs:282`, `mint_markers` :353-360).
`build06_default_manifest_has_no_browser_dependency` + `build06_sidecar_is_a_workspace_member` GREEN.

**OUT-22 honest two-axis output — UPHELD.** `DomCapabilityRow.status` is a black-box `String`, **no `NotPresent`
enum variant by design** (`report.rs:103-113`); `NotObserved` always rendered WITH a reason; `xss: taint`
(`TaintFlowRecord::KIND`) distinct from execution/structural; the DOM `dom: capability` + `xss: taint` carriers
are skip-if-empty ⇒ DEFAULT output byte-identical (`ndjson_*` tests assert `not_present` never appears).

## Findings

| ID | Severity | Class | Disposition | Site |
|---|---|---|---|---|
| **F-01** | low | verification integrity (broken real-Chrome witness from a correct hardening) | tech_debt | `tests/dom_xss_sidecar_e2e.rs:39-43,76` × `sidecar/src/main.rs:819-821` |
| **INFO-01** | info | egress defense-in-depth (`data:`/`about:`/`blob:` fall through scope) | passed | `sidecar/src/main.rs:833-836` |
| **INFO-02** | info | anchor digest is non-cryptographic FNV (adequate for non-leaking) | passed | `proto/src/lib.rs:98-111` |

**No finding at or above `medium`. No shipped vulnerability at any severity.**

### F-01 (low, tech_debt) — the P112 real-Chrome Firm E2E witness is broken by the `file:`-deny hardening

**Evidence.** `dom_xss_sidecar_e2e::firm_taint_flow_count_nonzero_via_sidecar` builds its fixture URL as
`file://{CARGO_MANIFEST_DIR}/tests/fixtures/taint_firm.html` (`fixture_url`, `dom_xss_sidecar_e2e.rs:39-43`).
The P118 egress hardening denies the `file:` scheme up front in `url_allowed` (`main.rs:819-821` — "a black-box
browser scan must NEVER fetch a local file"). The top navigation is therefore `FailRequest(Aborted)` by the CDP
interceptor, so `page.goto` yields an empty `SequenceOutcome` (`taint_flow_count:0`, `execution_xss:[]`, no
findings) and the test's `assert!(!execution_xss.is_empty())` panics (`dom_xss_sidecar_e2e.rs:76`). Reproduced on
real Chrome 150 (`… --test dom_xss_sidecar_e2e -- --ignored` → FAILED; the fixture file exists and is valid, and
the SAME `file:`-deny is asserted green by `file_scheme_is_always_denied`).

**Why this is NOT a security weakness (and the correct disposition is tech_debt, non-blocking).** The runtime
behavior is a security POSITIVE — the `file:`-deny closes a local-file-read / LFI-class vector for a black-box
scanner and is exactly what SEC-21 wants. The impact is on VERIFICATION INTEGRITY only: DOMFIT-02's mandated
"separate real-Chrome E2E asserting a non-zero Firm `taint_flow_count`" is currently non-functional. However the
underlying CAPABILITY is independently proven by adjacent EXECUTED real-Chrome tests that use an `http://127.0.0.1`
fixture server: `dom_xss_taint::sanitizer_bypass_is_firm_only_on_execution` (a `location→innerHTML` flow reaches
`Firm` with execution) and the two gadget families' per-candidate `Firm` tests (clobber/pp). The fix is to the
TEST, not the gate: serve `taint_firm.html` over the existing loopback `spawn_fixture_server` (as the other five
`dom_xss_*` E2E files already do), NOT to weaken the `file:`-deny. **Routed UP to the architect; the security
close is not gated on it.**

### INFO-01 (info) — non-http(s)/non-file schemes fall through the scope gate

`url_allowed` matches the scope host-allowlist only for URLs that parse to a host; `data:`/`about:`/`blob:`
carry no host and fall through (`main.rs:833-836`), while `file:` is denied unconditionally above. These schemes
are client-only (no network egress, no server contact), so black-box/read-safe is preserved — a `data:` top-nav
cannot exfiltrate. Documented in-code; NOT exploitable. No action.

### INFO-02 (info) — the anchor prefix is a non-cryptographic FNV-1a-64 digest

`WireTaintAnchor.prefix` is a 64-bit FNV-1a digest of the full marker (`proto/src/lib.rs:98-111`). FNV is not a
cryptographic hash, but the SEC-21 requirement is "never serializes marker bytes" (proven) and the anchor is a
non-secret attribution token, not a credential; reconstructing a 49-char marker from a 64-bit digest is
infeasible by pigeonhole. Adequate for its stated purpose. No action.

## Per-invariant confirmation table

| Invariant | Status | Primary evidence + command |
|---|---|---|
| **DEFAULT dep-graph sha `a7753795…` unchanged; zero new crate; empty Cargo.lock diff** | UPHELD | `cargo tree -e no-dev` sha == keystone; `git diff Cargo.toml` = only `dom-xss=[]`; `git diff --stat Cargo.lock` EMPTY |
| **nm cfg-coverage over `dom-xss` symbols; default `.rodata`/`TAINT_SOURCES` byte-unchanged** | UPHELD | `dom_xss_cfg_coverage` 2/0; `static DOM_XSS_TAINT_SOURCES` (default_executor.rs:298); default const 5-entry (:282) |
| **ONE gated egress; CDP Fetch mirrors Harness order (file:→scope→destructive→method)** | UPHELD | `url_allowed` (main.rs:815-852); `sec21_consolidated_url_allowed_denial_suite`; sidecar unit 9/0 |
| **Mutating/destructive stays PolicyBlocked w/o --allow-destructive** | UPHELD | `url_allowed` :846-850; `clobbered_form_autosubmit_post_is_denied…`; harness gates unchanged |
| **file: local-file reads denied unconditionally** | UPHELD (also causes F-01) | `main.rs:819-821`; `file_scheme_is_always_denied` |
| **send-monopoly: core half no HTTP; fires under test-bypass over v20 files** | UPHELD | `evo_send_monopoly…` covers src/evo/** ; GREEN 13/0 default; FAILS (8) under `dom-xss,test-bypass` |
| **Honest fidelity: Firm=flow+exec, Tentative=flow-alone; partial NEVER Firm** | UPHELD | `absorb` :421-437; `absorb_partial_flow_is_tentative_never_firm`; `dom_xss_taint` 4/0 real-Chrome |
| **Gadget Firm strictly per-candidate; decoupled from per-run stamp; excluded from base w_dom** | UPHELD | `firm_flow_count`/`gadget_firm_count` partition (:346-367); net-free 16/0; clobber+pp 6/0 real-Chrome |
| **Sanitizer-bypass witness Firm ONLY on execution** | UPHELD | `absorb` :448 (`&& resp.xss_execution`); `sanitizer_bypass_is_firm_only_on_execution` + neutralization control (real-Chrome) |
| **Trusted-Types honest downgrade WITH firing control** | UPHELD | `sinkGuard`/SPV handler (main.rs:65-83,166-178); TT enforcing→NotObserved + report-only→Observed 4/0 real-Chrome |
| **Per-sequence incognito isolation (no cross-eval leak)** | UPHELD | main.rs:609-613,745-749; `pp_state_does_not_leak_across_evals` real-Chrome |
| **Marker hygiene: anchor never serializes marker bytes** | UPHELD | `anchor_never_serializes_marker_bytes` (proto 10/0) |
| **OUT-22 two-axis honesty: NotObserved≠NotPresent (no enum variant), skip-if-empty** | UPHELD | `report.rs:103-113`; `dom_xss_two_axis_output` 2/0; ndjson `not_present`-absent test |
| **Dedup keys exclude provenance metadata (no double-count)** | UPHELD | `WireTaintFlow` PartialEq `(source,sink)` (lib.rs:250-255); `gadget_chain_excluded_from_eq_dedup_key` |

## Verdict

**TECH_DEBT** — the security POSTURE of v20.0 is **PASSED**: every locked invariant is upheld with zero shipped
vulnerability at any severity, and the milestone is MORE locked-down than v19 (the new `file:`-deny closes a
local-file vector). All FP-headline gadget-family, Trusted-Types, taint-provenance, sanitizer-bypass, SPA/shadow
and per-sequence-isolation FIRING controls were **executed against real Chrome and passed** — upgrading the
assurance from compile-checked to executed. The single `low`/tech_debt finding (F-01) is a stale verification
witness broken by that correct hardening; it does not weaken security and the capability it was meant to prove is
independently demonstrated by adjacent executed tests. Two `info` defense-in-depth notes are recorded. Nothing at
or above `medium`; nothing gates the milestone security close. F-01 is routed UP to the architect for a trivial
test fix (serve the fixture over the existing loopback server).

## Records

```yaml
gate_result:
  record_author: security-engineer
  accountable_owner: security-engineer
  id: G-SEC-v20
  kind: security_review
  gates_subject: milestone-v20.0
  evaluator: security-engineer
  verdict: tech_debt
  security_posture: passed
  status: recorded
  reviewed_at: working-tree (branch AE, uncommitted v20 build)
  grounding_tier: HIGH (source-verified + gate-executed + real-Chrome-executed on Google Chrome 150.0.7871.124)
  method:
    - independent security-engineer subagent review (did not build the milestone); source read of
      sidecar/src/main.rs, proto/src/lib.rs, src/evo/sidecar_executor.rs, src/evo/fitness.rs,
      src/evo/default_executor.rs, src/report.rs, src/detect/harness.rs (gate chain, UNCHANGED), tests/*
    - executed gates — proto 10/0 (incl. anchor redaction); sec_regression GREEN 13/0 + FIRES under
      dom-xss,test-bypass (8 monopoly FAILED); lib sidecar_executor 16/0; sidecar url_allowed 9/0;
      dom_xss_fitness 8/0; dom_xss_cfg_coverage 2/0; dom_xss_two_axis_output 2/0
    - real-Chrome firing controls EXECUTED — dom_xss_clobber 2/0, dom_xss_pp 4/0 (incl. isolation),
      dom_xss_taint 4/0, dom_xss_sink_tt 4/0, dom_xss_spa_reach 1/0
    - cargo tree -e no-dev sha256 == a7753795b130fcedf4d01ed4c55d0acccba70f739664c5faa04910406e0c6f34;
      empty Cargo.lock diff; Cargo.toml adds only dom-xss=[]
  send_monopoly_gate: green
  send_monopoly_fires_under_bypass: yes (evo/detect/protocol/transport + door-body scans)
  default_dep_graph_sha: a7753795b130fcedf4d01ed4c55d0acccba70f739664c5faa04910406e0c6f34
  findings:
    - id: F-01
      severity: low
      disposition: tech_debt
      class: verification-integrity (broken real-Chrome witness from a correct file:-deny hardening)
      site: tests/dom_xss_sidecar_e2e.rs:39-43,76 ; sidecar/src/main.rs:819-821
      evidence: >
        firm_taint_flow_count_nonzero_via_sidecar loads its fixture over file://, which url_allowed
        denies (FailRequest Aborted) -> empty outcome -> assertion panics. Reproduced on real Chrome.
        Runtime behavior is a security POSITIVE; DOMFIT-02 capability independently proven by
        sanitizer_bypass_is_firm_only_on_execution + the clobber/pp per-candidate Firm tests (http fixtures).
      remediation: serve taint_firm.html over the existing loopback spawn_fixture_server (fix the TEST,
        NOT the gate). Non-blocking; routed UP to the architect.
    - id: INFO-01
      severity: info
      disposition: passed
      class: egress defense-in-depth
      site: sidecar/src/main.rs:833-836
      note: data:/about:/blob: fall through the scope gate (no host); client-only, no egress; file: denied.
    - id: INFO-02
      severity: info
      disposition: passed
      class: anchor digest strength
      site: proto/src/lib.rs:98-111
      note: FNV-1a-64 prefix is non-cryptographic but adequate — non-secret attribution token; marker
        bytes never serialized (proven); marker not reconstructable from a 64-bit digest.
  environment_caveat: >
    initial parallel real-Chrome runs failed spuriously due to 39 leaked Chrome processes (resource
    starvation); after pkill + --test-threads=1 every firing control passes. Test-harness artifact,
    not a product defect.
```

## Close resolution (architect, 2026-07-25)

**F-01 RESOLVED during v20 close.** The architect (driver) fixed the sole tech-debt finding as
part of the milestone close rather than shipping a knowingly-broken test:
`tests/dom_xss_sidecar_e2e.rs::firm_taint_flow_count_nonzero_via_sidecar` now serves
`taint_firm.html` over the established in-process loopback HTTP/1.1 server (the `dom_xss_clobber.rs`
`spawn_fixture_server` pattern) instead of `file://` — the TEST was fixed, the `url_allowed`
`file:`-deny gate was left intact (SEC-21 upheld). Re-verified GREEN on real Chrome 150:
`taint_flow_count = 1`, `location -> innerHTML` Firm, execution sentinel fired
(`cargo test --features dom-xss,sidecar --test dom_xss_sidecar_e2e -- --ignored`). DEFAULT
dep-graph sha `a7753795…` unchanged (test-only edit). **No findings remain open; security posture
PASSED with zero shipped vulnerability at any severity.**
