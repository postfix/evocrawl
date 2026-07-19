---
author: architect
responsible: architect
phase: 61
status: complete
verdict: passed
parent_artifacts: [.planning/ROADMAP.md]
---

# Phase 61 SUMMARY — SOAP / WSDL

## What shipped

- **SOAP adapter (`src/protocol/soap.rs`).** Real `SoapAdapter`:
  - `import_wsdl` — WSDL 1.1/2.0 → `SoapOperation`s (name, soapAction, port address, style, version),
    namespace-agnostic (keys on element local-names), bounded (`MAX_WSDL_ELEMENTS`), every op
    `reachable:false` (H3). **XXE-safe by construction** (quick-xml, entities/DTDs never resolved;
    `normalized_value` expands only the 5 predefined entities). (SOAP-01, SEC-11)
  - `recover_from_surface` — description-free `?wsdl`/`.asmx`/`.svc`/`.wsdl` signals → endpoint-only
    DiscoveryOnly ops. (SOAP-01)
  - `enrich_surface` ([RT:wsdl-fetch]) — fetches the WSDL via the gated `Harness::observe` read door,
    parses XXE-safely, folds each SOAP endpoint into `discovered_endpoints` (POST, `soap:wsdl`), sets
    `surface.soap_operations`. (SOAP-01)
  - `synthesize` + `exercise` — SOAP 1.1 (`text/xml` + `SOAPAction`) / 1.2 (`application/soap+xml`,
    action in content-type) envelope through `Harness::inject_proto` (destructive-gated,
    [FLAG:soap-readsafe]); `classify_response` (200 success vs 500+`Fault`). `mutate` PolicyBlocked.
    (SOAP-02)
- **Surface + output.** `SoapOperation` type (`src/surface.rs`, `#[cfg(proto)]`); `AttackSurface.soap_operations`
  field + NDJSON `soap_operation` record (`src/report.rs`); ~30 construction sites updated.
- **CLI + scan wiring.** `--soap-wsdl <URL>` (`src/cli.rs`, `#[cfg(proto-soap)]`) + a `#[cfg(proto-soap)]`
  enrich block in `src/main.rs` mirroring the openapi pattern (read-only recovery).
- **Tests (`tests/soap_integration.rs`, net-free).** import (1.1 + 1.2-detect), enrich-fetch-and-fold,
  description-free discovery, destructive-gated execute + normalize (success + fault), honest
  coverage, and the **SEC-11 XXE firing negative control** (external `file://` entity + billion-laughs
  ⇒ no file read, no OOM/hang, entity inert, no panic).

## Evidence (gates green)

- `tests/soap_integration` **8/8**.
- `--features proto-soap` full suite **381/0**; default `cargo test` **360/0** (byte-unchanged; nm
  cfg-coverage still proves no v10 symbol in the default rlib).
- Send-monopoly scan clean under proto-soap; soap.rs `_bypass_direct_send` fires under `test-bypass`.
- banned-dep gate green (proto-soap graph adds only quick-xml; no `*-sys`/libxml/serde_yaml).
- clippy == pre-existing `src/detect/sarif.rs:171` baseline (zero new; deprecated `unescape_value`
  swapped for `normalized_value`).

## Decisions (typed gate_results)

```yaml
gate_result:
  id: p61-soap-door
  phase: 61
  decision: "SOAP execute uses the P60 generic Locus::ProtoBody door (inject_proto); no per-family Locus"
  evaluator: architect
  status: pass
```
```yaml
gate_result:
  id: p61-soap-readsafe
  phase: 61
  decision: "SOAP POST is destructive-gated by default (requires allow_destructive); no read-safe classification (WSDL rarely proves side-effect-freedom)"
  evaluator: architect
  status: pass
```
