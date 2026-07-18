---
author: architect
responsible: architect
phase: 35
milestone: v6.0
status: active
phase_type: implementation
hard_bar: true
security_relevant: true
design_fork: false
parent_artifacts:
  - .planning/ROADMAP.md
  - .planning/research/v6/{SUMMARY,STACK,PITFALLS}.md
---

# Phase 35 — REST / OpenAPI adapter (risk peak — multi-plan)

## Goal (Hoare frame)

`{P}`: P33 seam + P34 JSON door shipped. `oas3` API grounded against docs.rs. Surface carries
`pages`/`forms`/`endpoints`/`discovered_endpoints`; existing XSS/IDOR/BOLA detectors extract
candidates from `pages`/`forms`.

`S`: recover REST operations from an OpenAPI v3 description AND description-free from observed
signals; fold them into the surface with evidence provenance; drive existing IDOR/BOLA via id
producer-consumer edges — read-only, gated.

`{Q}` (the 6 SCs): oas3 import → typed `RestOperation`s in the surface + banned-dep-clean graph;
no `serde_yml`/`serde_yaml`; description-free recovery → recovered endpoints in the inventory; a
stale spec op + a live observed route coexist as competing evidence, confirmed-reachable only after
a controlled discriminator probe; a create→read/delete-by-id producer-consumer edge drives a
multi-step IDOR/BOLA differential through the EXISTING detectors, read-only GET synth+execute via
the harness; mutating ops are NOT auto-fired (`POLICY_BLOCKED`, no POST/PUT/DELETE leaves).

## Architecture decision (locked)

- **Two integration paths, no detector rewrite:**
  1. Recovered **concrete** GET endpoints (real ids from observed traffic / JS call sites) fold into
     the existing `AttackSurface.pages` + `discovered_endpoints`, so the shipped `CandidateExtractor`
     + XSS/IDOR/BOLA detectors exercise them unchanged (SC3, SC5).
  2. Rich typed operations go on a NEW gated `AttackSurface.rest_operations: Vec<RestOperation>`
     field (SC1 "in the surface"). Owned-String only (RT:B1 — keeps `AttackSurface: Eq`).
- **Recovery is a pre-scan surface-enrichment step** (respects ENGINE-04a: surface frozen before
  scan). Operator supplies `--openapi-spec <path>` (gated CLI flag). §9.1 evidence fusion: a
  spec-only op is `reachable=false` until a controlled discriminator probe (needs `allow_active_probe`)
  confirms it — NEVER trusted from the spec alone (H3/SC4).
- **Mutating ops (POST/PUT/PATCH/DELETE) are never synthesized into candidates** → they stay as
  `RestOperation` records reported `POLICY_BLOCKED` in the capability table; no request leaves (SC6).
  Read-only execution reuses the harness GET path; a future §9.4 request-bootstrap solver +
  discovery capsule is DEFERRED (guardrail 4).

## Invariants (verified)

- **Byte-unchanged default (RT:B2):** all edits to shared files (`surface.rs`, `report.rs`,
  `detect/*`, `main.rs`, `cli.rs`) are `#[cfg(feature = "proto")]` / `proto-openapi`-gated; every
  `AttackSurface { … }` construction site gets a gated `rest_operations` init line. `oas3` is
  OFF-by-default (`dep:oas3` under `proto-openapi`). Default graph == `a7753795…`.
- **Banned-dep (SC1/SC2, pitfall C1/M-F):** `--features proto-openapi` graph has no
  `aws-lc-sys`/native-tls/`*-sys`, and neither `serde_yml` nor `serde_yaml`. `oas3`'s `yaml-spec`
  uses `yaml_serde` + `libyaml-rs` (**c2rust-transpiled pure unsafe-Rust libyaml — no C toolchain,
  no linkage; musl-clean**). Noted honestly as a finding.
- **Send-monopoly (§9.2):** recovery/parse is pure (no reqwest in `src/protocol/openapi.rs`); the
  discriminator probe + GET execution route through the `Harness` (source-scan covers
  `src/protocol/**`).
- **Honesty (§9.3):** spec-only ops never reported reachable; stale-vs-live retained as competing
  provenance; mutating ops `POLICY_BLOCKED` (present, not omitted).

## Sub-plans (M-E: risk peak planned as ≥2)

- **35a — spec-import + read-only execute:** `oas3` import → `RestOperation`s; fold reachable GETs
  into surface; discriminator probe; banned-dep/`serde_yml` tests; mutating-op `POLICY_BLOCKED`.
- **35b — description-free recovery + producer-consumer correlation:** recover from observed
  traffic/route-templates/JS call sites; stale-spec-vs-live competing evidence; create→read/delete
  id producer-consumer edge feeding IDOR/BOLA through the existing detectors.

## Requirements

OPENAPI-01 (spec import), OPENAPI-02 (banned-dep/supply-chain clean), OPENAPI-03 (description-free
recovery), OPENAPI-04 (stale-vs-live competing evidence + discriminator), DEPS-01 (producer-consumer).
