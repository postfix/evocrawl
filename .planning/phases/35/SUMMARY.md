---
author: architect
responsible: architect
phase: 35
milestone: v6.0
status: complete
parent_artifacts:
  - .planning/phases/35/PLAN.md
---

# Phase 35 — SUMMARY (REST / OpenAPI adapter, risk peak)

## What shipped

- **`src/surface.rs`** (gated `proto`): `RestOperation` + `RestParam` (owned-String, keeps
  `AttackSurface: Eq`).
- **`src/report.rs`**: gated `AttackSurface.rest_operations` field (`serde(default,
  skip_serializing_if)`); gated init at all 11 construction sites (report.rs ×2 + 9 test helpers).
- **`Cargo.toml`**: `oas3 = { version="0.22", features=["yaml-spec"], optional }` under
  `proto-openapi = ["proto", "dep:oas3"]`.
- **`src/protocol/openapi.rs`** (recovery engine, delegated to a subagent, architect-verified):
  `import_spec` (oas3 JSON-then-YAML → typed ops, always `reachable=false`), `recover_from_surface`
  (description-free from pages/discovered_endpoints), `fuse` (§9.1 evidence fusion by normalized
  path, `reachable=OR`, provenance union), `correlate` (create→read/delete-by-id producer-consumer,
  DEPS-01), `concrete_get_endpoints`, `confirm_reachable` (read-only GET discriminator probe through
  `Harness::replay_as`), `enrich_surface` (architect-authored orchestration: import+recover+fuse+
  probe+fold), + honest `report_capability` (import/discover/execute SUPPORTED, mutate POLICY_BLOCKED).
- **`src/main.rs` + `src/cli.rs`** (gated `proto-openapi`): `--openapi-spec <path>` flag + a pre-scan
  enrichment step that folds concrete reachable GETs into `pages` (so the EXISTING XSS/IDOR/BOLA
  detectors exercise them) + `discovered_endpoints`, and records typed ops on `rest_operations`.
- **`scripts/banned-dep-gate.sh`**: proto-openapi graph + M-F `serde_yml`/`serde_yaml` absence check.
- **Tests**: `tests/openapi_adapter.rs` (7 engine unit tests) + `tests/openapi_integration.rs`
  (6 end-to-end: import, M-F lockfile, discriminator probe, stale-vs-live coexistence, producer-
  consumer→IDOR, mutating POLICY_BLOCKED).

## Key decisions / findings

- **Recovered concrete GETs fold into `surface.pages`** (not just `discovered_endpoints`) because
  `CandidateExtractor` reads `pages`/`forms` — so the existing detectors exercise recovered
  endpoints with ZERO detector changes (SC5).
- **`libyaml-rs` (oas3 yaml-spec backend) is c2rust-transpiled pure unsafe-Rust libyaml** — NO C
  toolchain, NO linkage, musl-clean; the `cc` in the build graph is pre-existing `ring`, not oas3.
  M-F satisfied: `yaml_serde`/`libyaml-rs`, never `serde_yml`/`serde_yaml`. Noted honestly.
- **Delegation**: the isolated recovery engine was built by a subagent against an architect-locked
  contract + grounded oas3 API (`local://p35-oas3-grounding.md`), then verified (build, 7/7 tests,
  send-monopoly scan, honesty/H3 audit) before acceptance — not rubber-stamped.
- Pre-existing v5 clippy `manual_contains` warning at `src/detect/sarif.rs:171` still present (untouched).
