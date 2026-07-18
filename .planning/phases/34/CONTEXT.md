---
author: architect
responsible: architect
phase: 34
milestone: v6.0
status: active
phase_type: implementation
hard_bar: true
security_relevant: true
design_fork: false
parent_artifacts:
  - .planning/ROADMAP.md
  - .planning/phases/33/SUMMARY.md
---

# Phase 34 — Gated JSON-body execution substrate

## Goal (Hoare frame)

`{P}`: P33 shipped the `ProtocolAdapter` seam. The harness sends only GET / urlencoded form /
multipart — **no JSON-body door**. `Locus` speaks only `QueryParam | PathSegment | FormField`.

`S`: add ONE new gated harness send path for `application/json` bodies + a `Locus::JsonBody { base,
path }` arm — the shared substrate GraphQL execution (P36) requires — WITHOUT a parallel client and
WITHOUT changing the gate chain.

`{Q}`:
- `Harness::inject_json` sends a JSON body through the IDENTICAL `scope → method → destructive →
  budget → rate` chain + the sole `identity.auth_ctx.send()`; exercised end-to-end against an
  in-process JSON fixture server.
- POST/PUT/PATCH/DELETE JSON sends are destructive-gated; a gate-denied JSON send is **neutral**
  (no request leaves, budget untouched) — proven by a request-count assertion.
- `Locus::JsonBody { base, path }` injects a payload into a nested JSON field; the existing XSS +
  IDOR oracles run unchanged on a JSON-body candidate.
- Extending `Locus` breaks no v5-era surface JSON deserialization (Candidates are not in the surface
  contract); the send-monopoly source-scan still PASSES for `harness.rs`.

## Invariants (verified)

- **Byte-unchanged default (RT:B2):** ALL P34 additions to the shared files `harness.rs` +
  `candidate.rs` are `#[cfg(feature = "proto")]`-gated (the umbrella from P33) — the default build
  compiles none of them, so default codegen + the P39 byte-hash are unaffected. This is the load-
  bearing reading: `Locus::JsonBody`, its `key()` arm, `inject_json`, and the `build_request` arm
  are all gated.
- **Send-monopoly (§9.2):** `inject_json` lives in `harness.rs` (the sanctioned sender) and routes
  through `inject_as` — one gate chain, one `send()`. No new send path.
- **No new reqwest feature (RT / default-graph):** JSON is sent via `.body(String)` + an explicit
  `content-type: application/json` header using in-tree `serde_json` — NOT reqwest's `json` feature
  (which would change the default dep graph). Default graph stays `a7753795…`.
- **Owned-String (RT:B1):** `Locus::JsonBody` stores the base body as an owned `String`.

## Scope decisions (taste, non-forks)

- `Locus::JsonBody` carries `base: String` (the canonical JSON body) so a candidate stays
  self-contained + re-issuable (mirrors `FormField`'s frozen `other_fields`). Payload is injected at
  `path: Vec<String>` (object-key path; intermediate objects created if absent).
- `inject_json(identity, url, method, base_body, path, payload)` builds a `JsonBody` candidate and
  delegates to `inject_as` — the gate chain is reused, never duplicated.
- **GraphQL-read-over-POST tension (noted, deferred to P36):** SC2 gates ALL JSON body methods
  behind `allow_destructive`. GraphQL queries are semantically-read POSTs; how they flow through the
  destructive gate is a P36 decision (this phase implements the honest SC2 gating).

## Requirements

SEND-01 (gated JSON-body send door), SEND-02 (destructive-gated + neutral-denial JSON semantics).
