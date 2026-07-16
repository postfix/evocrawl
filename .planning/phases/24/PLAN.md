---
phase: 24
security_relevant: true
---

# Phase 24 — Executable plan

## Files / symbols

### `proto/src/lib.rs` (browser-free, serde-only) — TAINT-03
- `WireTaintMarker { source, marker }` — request-side channel entry.
- `SidecarRequest`: `+ taint_seed: u64 #[serde(default)]`, `+ taint_markers: Vec<WireTaintMarker> #[serde(default)]`.
- `WireTaintFlow { source, sink }` — response-side, mirrors `WireRevealEdge`.
- `SidecarResponse`: `+ taint_flows: Vec<WireTaintFlow> #[serde(default, skip_serializing_if=Vec::is_empty)]`.
- Tests: taint round-trip + empty-omission + back-compat deserialize of a pre-taint request.

### `src/evo/default_executor.rs` — minting (reuse ValueGen discipline) — TAINT-01/04
- `TAINT_SOURCES: &[&str]` = fixed source order (`location`,`referrer`,`postMessage`,`storage`,`windowName`).
- `splitmix64(u64)->u64` deterministic portable mix.
- `TaintGen { seed, counter }` monotonic, seed-derived, high-entropy markers (`esmtaint{source}{n}{32 hex}`).
  `mint_markers(seed) -> Vec<(source, marker)>`.
- Test: `taint_markers_are_seed_deterministic_distinct_and_high_entropy`.

### `src/evo/sidecar_executor.rs` — request minting + absorb → findings — TAINT-01/02
- `TaintFinding { url, source, sink, confidence: Confidence }`, `KIND = "xss: taint"`.
- Fields `taint_markers`/`taint_seed`/`taint_findings`; `spawn(bin,url,policy,taint_seed)` mints markers.
- `to_request` carries `taint_seed` + `taint_markers`.
- `absorb`: map `resp.taint_flows` → `TaintFinding` tiered `Firm` (resp.xss_execution) / `Tentative`;
  drop flows for unminted sources; dedup. Accessor `taint_findings()`.
- Tests: request carries markers; absorb tiering; drop-unminted+dedup; full-marker-match-not-substring.

### `sidecar/src/main.rs` — INIT_SCRIPT hooks + source seeding + read-back — TAINT-01/04
- `st.markers`/`st.flows`; `taintCheck(sink,val)` full-marker match; `hookMethod`/`hookSetter`.
- Hook sinks: eval/Function, innerHTML/outerHTML/insertAdjacentHTML/document.write, setAttribute,
  script.src, string setTimeout/setInterval, location assign/replace/href.
- `taint_seed_script(markers)` seeds windowName/storage/referrer/postMessage; `taint_nav_url` rides
  the `location` marker in the URL fragment; `read_flows` = single post-settle poll.

### `src/report.rs` + `src/crawl.rs` — surfacing (mirror `execution_xss`) — TAINT-02
- `report::TaintFlowRecord { url, source, sink, confidence }`; `EvoProvenance.taint_flows`
  (`skip_serializing_if` empty → default output byte-identical); `is_empty()` includes it.
- `crawl.rs` EsmOutput carries taint flows; sidecar branch logs + maps `exec.taint_findings()`;
  `apply_esm_batch` folds into `report.evo.taint_flows`.

### `tests/`
- `tests/sidecar_ipc.rs`: canned `taint_flows` in the stub → asserts absorb maps to a Firm
  `xss: taint` finding over real IPC (network-free).
- `tests/sidecar_exec_xss.rs` (`#![cfg(feature="sidecar")]`, `#[ignore]`): real-Chrome acceptance
  `dom_taint_location_hash_to_innerhtml_via_sidecar` + fixture `tests/fixtures/taint_hash.html`.

## Verification steps
`cargo test -p evocrawl-sidecar-proto`; `cargo test -p evocrawl` (258→263); `cargo build -p
evocrawl-sidecar`; `cargo test -p evocrawl --features sidecar --no-run` (acceptance compiles);
real-Chrome `--ignored --test-threads=1`; `cargo clippy --all-targets` (zero new); `sh
scripts/isolation-gate.sh`; `cargo tree` proto/default checks; `cargo test --test sec_regression`.
