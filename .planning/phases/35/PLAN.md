---
author: architect
responsible: architect
phase: 35
milestone: v6.0
status: active
parent_artifacts:
  - .planning/phases/35/CONTEXT.md
---

# Phase 35 — PLAN

## Locked contract (architect-owned; done or in shared files)

- `src/surface.rs`: `RestOperation` + `RestParam` (gated `proto`, owned-String, Serialize/Deserialize). ✓
- `src/report.rs`: gated `AttackSurface.rest_operations: Vec<RestOperation>` (`serde(default,
  skip_serializing_if)`). ✓ + all 11 construction sites get a gated init line.
- `src/protocol/openapi.rs` PUBLIC API the engine MUST expose (subagent implements to this):
  - `fn import_spec(spec: &str) -> Result<Vec<RestOperation>, String>` — oas3 JSON-then-YAML.
  - `fn recover_from_surface(surface: &AttackSurface) -> Vec<RestOperation>` — description-free.
  - `fn fuse(spec: Vec<RestOperation>, observed: Vec<RestOperation>) -> Vec<RestOperation>` — §9.1.
  - `fn correlate(ops: &[RestOperation]) -> Vec<EffectLink>` — producer-consumer (DEPS-01).
  - `fn concrete_get_endpoints(ops: &[RestOperation]) -> Vec<DiscoveredEndpoint>` — reachable GETs to
    fold into the surface for the EXISTING detectors.
  - `async fn confirm_reachable(op: &RestOperation, base: &str, harness: &Harness) -> bool` —
    controlled discriminator probe (GET; 404 ⇒ not reachable) via the Harness (send-monopoly).
  - `impl ProtocolAdapter`: real `import`/`discover`/`correlate`/`report_capability` (import SUPPORTED,
    discover SUPPORTED, execute read-only GET SUPPORTED, mutate POLICY_BLOCKED).

## Build steps

- **[subagent] Recovery engine** `src/protocol/openapi.rs` + unit tests `tests/openapi_adapter.rs`
  (pure: import fixture spec → ops; description-free from a surface; fusion; POLICY_BLOCKED for
  mutating; NO reqwest token in the file).
- **[architect] CLI + enrichment glue** (`cli.rs`/`main.rs`, gated `proto-openapi`): `--openapi-spec
  <path>` flag; a pre-scan `enrich_surface_openapi` step that imports+recovers+fuses, sets
  `surface.rest_operations`, folds concrete reachable GET endpoints into `pages`/`discovered_endpoints`,
  runs discriminator probes (only with active-probe), all through the Harness.
- **[architect] Integration tests** `tests/openapi_integration.rs`: stale-spec-vs-live competing
  evidence + discriminator (SC4); producer-consumer → IDOR/BOLA through existing detectors (SC5);
  banned-dep + no-serde_yml assertion (SC2); mutating not auto-fired (SC6).
- **[architect] construction-site fixes** — gated `rest_operations` init in the 9 test helpers.

## Verification (6 SCs)

- SC1: import fixture spec → `RestOperation`s with params/method/path/security/server; `--features
  proto-openapi` graph banned-dep-clean.
- SC2: test asserts `cargo tree --features proto-openapi` has no `serde_yml`/`serde_yaml`.
- SC3: description-free recovery → recovered endpoints in inventory.
- SC4: stale-spec fixture — spec op reachable only after discriminator probe.
- SC5: producer-consumer → multi-step IDOR/BOLA via existing detectors; read-only GET exec.
- SC6: mutating ops POLICY_BLOCKED; test asserts no POST/PUT/DELETE leaves.
- Cross: default suite green + graph `a7753795…`; full proto suite green; send-monopoly scan covers
  `src/protocol/openapi.rs`.
