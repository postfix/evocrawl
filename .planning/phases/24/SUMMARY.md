---
phase: 24
security_relevant: true
verdict: passed
---

# Phase 24 — SUMMARY (what actually changed)

## Files + symbols changed
- **`proto/src/lib.rs`** (serde-only, browser-free): added `WireTaintMarker{source,marker}`,
  `WireTaintFlow{source,sink}`; `SidecarRequest.taint_seed`/`.taint_markers`;
  `SidecarResponse.taint_flows` — all `#[serde(default)]` (response one also `skip_serializing_if`
  empty). New test `taint_flows_round_trip_and_are_omitted_when_empty`; existing request test updated.
- **`src/evo/default_executor.rs`**: `TAINT_SOURCES`, `splitmix64`, `TaintGen` (`new`, `next_marker`,
  `mint_markers`, `MIN_ENTROPY_HEX`). Marker = `esmtaint{source}{n}{32 hex}` (seed-derived, distinct,
  high-entropy). Test `taint_markers_are_seed_deterministic_distinct_and_high_entropy`.
- **`src/evo/sidecar_executor.rs`**: `TaintFinding{url,source,sink,confidence}` (`KIND="xss: taint"`);
  executor gains `taint_markers`/`taint_seed`/`taint_findings`; `spawn(..., taint_seed)` mints markers;
  `to_request` ships them; `absorb` maps `taint_flows`→tiered findings (Firm=flow+execution,
  Tentative=flow-alone), drops unminted sources, dedups; `taint_findings()` accessor. 4 new tests.
- **`sidecar/src/main.rs`**: `INIT_SCRIPT` gains `st.markers`/`st.flows` + `taintCheck` (FULL-marker
  match) + sink hooks (eval/Function, innerHTML/outerHTML/insertAdjacentHTML/document.write,
  setAttribute, script.src, string setTimeout/setInterval, location); `taint_seed_script` seeds
  window.name/storage/referrer/postMessage; `taint_nav_url` rides the `location` marker in the URL
  fragment; `read_flows` = single post-settle poll.
- **`src/report.rs`** + **`src/crawl.rs`**: `TaintFlowRecord` + `EvoProvenance.taint_flows` (mirrors
  `ExecutionXssRecord`/`execution_xss`, `skip`-omitted when empty → default output byte-identical);
  crawl sidecar branch logs + maps `exec.taint_findings()`, folded in `apply_esm_batch`.
- **`tests/`**: `sidecar_ipc.rs` asserts IPC absorb of canned `taint_flows`→Firm `xss: taint`;
  `sidecar_exec_xss.rs` + `tests/fixtures/taint_hash.html` add the real-Chrome `#[ignore]`
  `location.hash → innerHTML` acceptance; `evo_value_gate.rs`/`stub_response.json` updated additively.

## Decisions (design-fork resolutions taken + rationale)
- **Detection-only in v4** — a confirmed flow surfaces as an `xss: taint` finding (evo provenance +
  report record) but does NOT feed evo fitness. Rationale: fitness coupling is a bigger, riskier
  change; detection is the milestone value.
- **All TAINT-01 sources hooked**; deterministic seeding via the request-side channel. `location`
  seeded via URL fragment (client-only → black-box). `referrer`/`window.name`/storage seeded at
  document-start; `postMessage` posted at document-start (best-effort, async). Acceptance proves
  `location.hash → innerHTML`.
- **Kept the fixed 120ms `settle()` + single post-settle poll** (bounded quiet-period wait deferred).
- **Honesty tiering**: Firm only when real JS execution was ALSO confirmed on the same run;
  flow-alone = Tentative (RT:MINOR-4). Fidelity ceiling (marker/substring taint, not byte-precise;
  same-origin/top-frame) documented in code + CONTEXT (OUT-06 guard respected).
- **Full-entropy match**: markers are minted long + high-entropy and matched whole (`indexOf`), so a
  short/low-entropy substring never records a flow.

## Verification evidence (pasted)
- proto: `test result: ok. 3 passed; 0 failed` (incl. `taint_flows_round_trip_and_are_omitted_when_empty`).
- default `cargo test -p evocrawl`: **`TOTAL PASSED: 263`** (258 baseline + 5 new taint tests), 0 failed.
- real Chrome acceptance (`--features sidecar --ignored --test-threads=1`):
  `running 3 tests … test result: ok. 3 passed; 0 failed` — including
  `dom_taint_location_hash_to_innerhtml_via_sidecar`, whose output was:
  `[taint] taint_findings = [TaintFinding { url: ".../taint_hash.html", source: "location", sink: "innerHTML", confidence: Tentative }]`.
- `--features sidecar --no-run`: acceptance test compiles (3 tests listed).
- isolation gate: `PASS: default binary graph is browser/OpenSSL/*-sys-free.` +
  `OK: not a dynamic executable (fully static)` (real ldd on the built musl binary).
- `cargo tree -p evocrawl-sidecar-proto -e no-dev` → only `serde` (browser-free).
- `cargo tree -p evocrawl -e no-dev | grep -iE banned` → `NONE (clean)` (no browser/redb/openssl/native-tls/*-sys).
- `cargo test -p evocrawl --test sec_regression` → `7 passed` (send-monopoly evo+detect hold);
  `git diff --stat tests/sec_regression.rs scripts/isolation-gate.sh` → empty (unmodified).
- `cargo clippy --all-targets` → **zero** warnings in any touched file (baseline drift warnings in
  untouched `config.rs`/`sarif.rs`/`request_allowed` only; confirmed pre-existing via `git stash`).
- `cargo build --features persist` + `cargo test --features persist --test persist` → `6 passed`.

## Records
```yaml
gate_result:
  record_author: engineer
  accountable_owner: engineer
  id: G24-verify
  kind: phase_verification
  gates_subject: phase-24
  evaluator: engineer
  verdict: pass
  status: accepted
  method:
    - "tests: proto 3; default 263 (258 baseline + 5 new); acceptance 3 (real Chrome, serial); persist 6; sec_regression 7"
    - "invariants: ldd static OK; default graph banned-class NONE; proto serde-only; send-monopoly OK; sec_regression+isolation-gate unmodified"
    - "clippy: zero new findings in touched files (baseline toolchain-drift warnings only)"
```
