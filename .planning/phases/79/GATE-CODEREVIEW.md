# Phase 79 — Code Review Gate

Independent code review of **honest discovery output** (OUT-16) + safety/hygiene final (SEC-15) +
byte-unchanged re-verify (BUILD-25/26): the ScanReport discovery carriers rendered across
JSON/NDJSON/SARIF. Reviewer role: `anvil-code-reviewer`.

## Scope reviewed

- `src/detect/mod.rs:230-256` (`ScanReport` discovery carriers) + `:342-380` (NDJSON render) +
  `:463-473` (`run_scan` init).
- `src/detect/sarif.rs:221-252` — SARIF discovery PropertyBags.
- `src/main.rs:1005-1011` — `discovery_coverage` post-scan attach.
- `src/evo/discover.rs:1146-1204` (`discovery_coverage_table`) + `:1214-1218`
  (`_discover_bypass_direct_send` negative control).

## Findings

- **cfg-gating + serde skip correct; default output byte-identical.** All three carriers
  (`discovered_operations`, `discovery_links`, `discovery_coverage`) are
  `#[cfg(feature="discover")] #[serde(default, skip_serializing_if = "Vec::is_empty")]`. NDJSON
  render and SARIF PropertyBags are inside `#[cfg(feature="discover")]` blocks and each guarded by
  a non-empty check ⇒ empty discovery ⇒ byte-identical output. Verified `cargo check` (default)
  EXIT=0; SUMMARY records default sha `a7753795…`.
- **Two honesty axes rendered separately.** Ops serialize both `provenance` (SOURCING) and
  `evidence_status` (EVIDENCE-STATUS) as distinct fields (not conflated). Ghost-ops are RETAINED
  in `discovered_operations` as `Unconfirmed`, never dropped (§9.3 absence-is-a-status).
- **SARIF honesty: discovered ops are surface facts, NOT findings.** They render as run-level
  `evocrawl/discovered_operations` PropertyBags (sarif.rs:227-231), never as a SARIF `result` —
  so a discovered-but-unconfirmed op cannot masquerade as a vulnerability. Correct.
- **`discovery_coverage_table` is honestly complete.** Every §9.3 `CapabilityStatus` is present
  (Supported/DiscoveryOnly/NotObserved/PolicyBlocked/Unassessed/Degraded), and feature-absent
  families (soap/grpcweb/asyncapi × discover) report `Unavailable` — present, not silently omitted.
- **Negative control fixed + correctly gated.** `_discover_bypass_direct_send` (discover.rs:1215)
  is `#[cfg(feature="test-bypass")]` only; the SUMMARY notes the latent compile bug was fixed and
  the control now fires under `discover,test-bypass`. Verified `cargo check --features
  discover,test-bypass` EXIT=0.
- **No unwraps in render paths.** NDJSON render uses `serde_json::to_value(op)?` + `if let Object`
  guarded insert (detect/mod.rs:345-373); no unwrap, propagates errors.

No material defects. Output is honest across all three formats and default-neutral.

## Records

```yaml
gate_result:
  record_author: anvil-code-reviewer
  accountable_owner: engineer
  id: p79-codereview-v13
  kind: implementation_gate
  gates_subject: phase-79
  evaluator: anvil-code-reviewer
  verdict: pass
  status: accepted
  no_material_findings: true
  method:
    - "read src/detect/mod.rs:230-256/342-380/463-473 (ScanReport carriers, NDJSON render, run_scan init) — all cfg+serde-skip gated"
    - "read src/detect/sarif.rs:221-252 — discovery rendered as run-level PropertyBags (non-empty guarded), NEVER as SARIF results"
    - "confirmed two honesty axes (provenance + evidence_status) serialized separately; ghost-ops retained Unconfirmed"
    - "read src/evo/discover.rs:1146-1204 discovery_coverage_table (every §9.3 status present; feature-off families Unavailable)"
    - "verified _discover_bypass_direct_send is test-bypass-gated; cargo check --features discover,test-bypass EXIT=0"
    - "cargo check (default) EXIT=0; cargo check --features discover EXIT=0"
```
