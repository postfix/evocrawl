---
author: architect
responsible: architect
phase: 34
milestone: v6.0
status: active
parent_artifacts:
  - .planning/phases/34/CONTEXT.md
---

# Phase 34 — PLAN

## Centerpiece symbols (SMTC-grounded)

- `src/detect/candidate.rs::Locus` (3 variants) + `Locus::key()` — add gated 4th arm.
- `src/detect/harness.rs::Harness::{inject_as, build_request}` — the gate chain + locus dispatch;
  add gated `inject_json` + gated `JsonBody` arm.
- `tests/common/mod.rs::{FixtureServer, FixtureRequest}` — in-process server; handler sees `req.body`;
  capture an `AtomicUsize` in the handler to count hits (neutral-denial proof).

## Build steps

1. **`candidate.rs`** — add, under `#[cfg(feature = "proto")]`:
   - `Locus::JsonBody { base: String, path: Vec<String> }` variant (owned base body + object-key path).
   - a `key()` match arm → `format!("j:{}", path.join("."))`.
2. **`harness.rs`** — add, under `#[cfg(feature = "proto")]`:
   - `fn inject_json_at_path(base: &str, path: &[String], payload: &str) -> Result<String, HarnessError>`
     — parse base as `serde_json::Value`, walk `path` creating intermediate objects, set the leaf to
     `Value::String(payload)`, reserialize. Empty path → whole body becomes the payload string.
   - a `build_request` arm: `Locus::JsonBody { base, path } => { let body = inject_json_at_path(...)?;
     let rb = identity.client.post(url).header("content-type","application/json").body(body.clone());
     Ok((url, rb, Some(body))) }`.
   - `pub async fn inject_json(&self, identity, url, method, base_body, path, payload)` — build a
     `JsonBody` candidate, delegate to `inject_as` (reuses the 5-gate chain + the sole `send()`).
3. **`tests/protocol_json_door.rs`** (`#![cfg(feature = "proto")]`, reuses `mod common`):
   - SC1: JSON fixture endpoint that echoes `req.body`; `inject_json` with `allow_destructive=true`
     POST → 200, response carries the injected payload at the JSON path; assert the request body was
     valid JSON with the payload at the right field.
   - SC2: `allow_destructive=false` POST → `Err(MethodDenied)`, fixture hit-count == 0, budget
     unchanged (neutral). Also assert a PUT/PATCH/DELETE denial.
   - SC3: build a `JsonBody` candidate, run it through `harness.inject(candidate, payload)` against a
     reflecting JSON endpoint → payload reflected (XSS-oracle substrate); a two-identity `inject_as`
     differential (owner vs anonymous) returns distinct bodies (IDOR substrate) — both run the
     unchanged harness path.
   - SC4: `serde_json::from_str::<Candidate>` of a v5-era `QueryParam` candidate JSON still
     deserializes (the new variant is additive, untagged-safe); assert existing
     `review03_send_monopoly_no_direct_reqwest_in_detect` still PASSES (harness.rs is the sanctioned
     sender).

## Verification (maps to 4 SCs)

- `cargo test --features proto --test protocol_json_door` → all pass.
- `cargo test` (default) → still 342 green (no regression; JsonBody not compiled).
- `cargo tree -e no-dev` default == `a7753795…` (no reqwest json feature added).
- `cargo test --features proto review03_send_monopoly` → PASS (harness scan clean).
