---
phase: 99
title: Correlate (Scan-path, names-only) + honesty matrix — executable plan
requirements: [GRPCWEB-11, GRPCWEB-12]
author: architect
responsible: architect
status: planned
---

# Phase 99 — executable PLAN (grounded against HEAD `7a9cce9`)

## Grounded seams
- `grpcweb_correlate` currently honestly EMPTY: `src/protocol/grpcweb.rs:834` (`fn grpcweb_correlate(_obs)
  -> Vec<EffectLink> { … empty … }`), wired via the trait `correlate` override (grpcweb.rs:663).
- `EffectLink` = `{ producer: String, consumer: String, identifier: String }` (`src/protocol/mod.rs:280`).
  For grpc-web, `identifier` carries a decoded field NAME (never a value).
- Closed provenance/evidence enums (anti-inference RT-07): `DiscoveryProvenance` (`mod.rs:154`, NO
  `TraceInferred`), `DiscoveryEvidence` (`mod.rs:182`, NO `TraceInferred`, `Confirmed` requires the ≥2-of-3
  discriminator witness). A single observation ⇒ `Unconfirmed`, never `Confirmed`.
- The P98 Scan-path grpc-web wiring: `src/detect/grpcweb_oracle.rs` (`run`, invoked from `main.rs`
  Command::Scan) holds the recovered `DescriptorPool`(s) + observed responses — the Scan point where
  `correlate` is reachable with real decoded fields.
- Output rendering: `src/report.rs` (JSON/NDJSON/SARIF) + `src/surface.rs` (`GrpcWebEndpoint.schema_coverage`
  runtime axis; the STATIC `report_capability` rows in `grpcweb.rs`). The status matrix test targets these.

## Build sequence

### Step 1 — non-empty `grpcweb_correlate` (GRPCWEB-11, gated all(proto-grpcweb-reflect,discover))
- Rewrite `grpcweb_correlate` (grpcweb.rs:834) so that, given observations WITH a recovered `DescriptorPool`
  in scope, it decodes each op's request/response message and emits an `EffectLink` when a response field
  NAME of op A equals a request field NAME of op B (a producer→consumer binding). `EffectLink.identifier` =
  the shared field NAME ONLY (never a decoded value). Dedup + deterministic sort (for the P100 determinism
  leg). The non-reflect `grpcweb_correlate` stays the honestly-EMPTY current impl (gate the enriched body).
- Threading the pool to correlate: the trait `correlate(&self, &[ProtocolObservation])` has no pool arg, so
  the pool must be reachable from `&self` (the `reflect_pools` field the P97/P98 adapter already carries) OR
  the Scan-path caller invokes an inherent `grpcweb_correlate_with_pool(observations, pool)` helper directly.
  Prefer reading `self.reflect_pools` (mirrors how P98 `synthesize` reads it) so the trait override stays
  the entry. Keep it gated; the engineer grounds the exact carrier.
- Reachability: ensure the Scan path (`grpcweb_oracle::run` / the grpc-web Scan enrichment) invokes correlate
  so it is NOT dead code — surface the produced `EffectLink`s onto the result the Scan path already returns
  (for P100 output). A test invokes it through that Scan entry (or the inherent helper with a real pool +
  observations) and asserts a real link.

### Step 2 — provenance/evidence honesty (GRPCWEB-11)
- Any grpc-web `RecoveredOperation`/link records use the closed `DiscoveryProvenance`/`DiscoveryEvidence`
  (no `TraceInferred` — it does not exist); a single observation is `Unconfirmed`, never `Confirmed`. Add a
  test asserting a single-observation grpc-web op renders `Unconfirmed` and that a link carries only NAMES.

### Step 3 — honesty matrix tests (GRPCWEB-12)
- Static-axis golden (extend/confirm existing): `report_capability` rows unchanged (`import` Degraded,
  `mutate` PolicyBlocked, `discover`/`execute` Supported) + a "never Supported" control on static `import`.
- NEW runtime per-endpoint status-matrix test: construct grpc-web endpoints in each runtime state and assert
  `Supported` / `PolicyBlocked` / `NotObserved` / `Degraded` each render correctly across JSON, NDJSON, and
  SARIF (`src/report.rs`), on the runtime axis, DISTINCT from the static axis. (Full serialization polish is
  P100; here the test proves the matrix is honest + format-complete.)

### Step 4 — value-redaction re-assertion (SEC-02) + gates + commit
- A control proving a decoded field VALUE never enters an `EffectLink.identifier` / evidence / output
  (non-vacuous: the value is decodable but absent from all three formats).
- Gates: `cargo tree -e no-dev|sha256sum`==`a7753795…`; `git diff Cargo.lock` empty; builds {default,
  proto-grpcweb-reflect, discover, discover,proto-grpcweb-reflect}; `cargo test --features
  discover,proto-grpcweb-reflect`; default `cargo test`; `bash scripts/banned-dep-gate.sh`; sec_regression +
  no_smuggle; nm cfg-coverage; clippy 0 new.
- Author SUMMARY.md (gate evidence + a note that op-reveal-loop feeding is deferred per the Option-A ruling)
  + VERIFICATION inputs. Commit `feat(proto-grpcweb-reflect): phase 99 — Scan-path names-only correlate +
  honesty matrix`, `git add -A` EXCEPT `.smtc/memories/*`.

## Honesty constraints
- Names-only in `EffectLink` (SEC-02). Closed provenance/evidence (no `TraceInferred`); single obs never
  `Confirmed`. Correlate reachable in the Scan path (not dead code) but NOT wired into the Crawl op-reveal
  loop (deferred, documented — do NOT fake a Crawl-path integration). Byte-unchanged default; all gated.
