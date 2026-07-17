# v7.0 ARCHITECTURE — Injection oracle suite: integration seams (confirmed `file:symbol`)

_Author: ArchIntegration-2. Every seam below was read against shipped code at HEAD (2026-07-17): `src/detect/{mod,harness,candidate,xss,idor,relation,sarif,findings}.rs`, `src/report.rs`, `src/surface.rs`, `src/protocol/{mod,capability,openapi}.rs`, `src/main.rs`, `src/destructive.rs`, `tests/sec_regression.rs`, `.smtc/analyzers/send-monopoly.yaml`. Line numbers cited are HEAD; treat as anchors, re-confirm before editing._

**Scope discipline:** v7 adds SEVEN in-band black-box injection oracles over the *already-shipped* attack surface. No new crawler/scanner/protocol-recovery machinery. Every probe goes through the ONE gated `Harness` send site; recovery/parsing stays outside `src/detect/`.

---

## 0. Confirmed seam list (the load-bearing symbols)

| Seam | `file:symbol` | v7 role |
|---|---|---|
| Detector contract | `src/detect/mod.rs::Detector` (trait: `name`, `candidates(&AttackSurface)->Vec<Candidate>`, `run(&Candidate,&Harness)->Pin<Box<Future<Vec<Finding>>>>`, `coverage()->Vec<RelationCoverage>` default-empty, L44-68) | one impl per family |
| Registry | `src/detect/mod.rs::DetectorRegistry::{new,register,filter_by_names}` (L77-104) | register the 7 families |
| Scan driver | `src/detect/mod.rs::run_scan` (L234) + `ScanReport` (L119-144) | unchanged; threads coverage |
| Send chokepoint | `src/detect/harness.rs::Harness::{inject, inject_as, inject_as_gated, submit_form_multi, submit_form_multipart, observe, build_request}` (L305-1095); proto doors `inject_json`, `inject_json_read`, `inject_json_read_metered`, `ws_send` (L434-614) | sole egress for every probe |
| Locus dispatch | `src/detect/harness.rs::Harness::build_request` (L1006-1094) — arms `QueryParam`→GET, `PathSegment`→GET, `FormField`→`post().form()`, `#[cfg(proto)] JsonBody`→`post().body(json)` | **no request-header arm today** |
| Injection point model | `src/detect/candidate.rs::{Locus (L16-33), Candidate (L52-61), CandidateExtractor::extract (L74-160), is_id_like (L170)}` | enumerate points; extend `Locus` |
| Reflection pattern | `src/detect/xss.rs::XssDetector::{run (L227-311), candidates (L223), param_name (L90)}` | mirror for SSTI / cmdi / open-redirect / traversal |
| Differential pattern | `src/detect/idor.rs::IdorDetector` (L98-125), `coverage()` override, `Harness::replay_as*` | mirror for SQLi boolean-diff / NoSQLi diff |
| Finding | `src/detect/findings.rs::Finding{kind:String, severity, confidence, cwe:Option<u32>, endpoint, param, payload, evidence, request}` (L119-137), `Severity`, `Confidence` | emit new `kind` per family |
| Honesty (authz) | `src/detect/relation.rs::CoverageStatus` (L120-133: `Assessed/AssessedControlAbsent/CapabilityUnavailable/NotAssessed/NotAssessedV5`), `RelationCoverage` (L139-147) | **NOT the right vocabulary — see §4** |
| Honesty (capability) | `src/protocol/capability.rs::CapabilityStatus` (L18-36: `Supported/DiscoveryOnly/Degraded/PolicyBlocked/Unavailable/NotObserved/Unassessed`), `AdapterCapability{adapter,capability,status,note}` (L73-83) | **the matching per-family honesty lattice (§4)** |
| Output | `src/report.rs::{AttackSurface (L266-311), ScanReport rendering}`, `src/detect/mod.rs::ScanReport::write_ndjson` (L191), `src/detect/sarif.rs::{to_sarif (L166), rule_for (L64), result_for (L80), cwe_help_uri (L43)}` | new kinds + family-coverage table |
| Recovered surface | `src/surface.rs::{RestOperation (L117-142), GraphQlOperation (L167-188), WsEndpoint (L209-219)}`; `src/report.rs::AttackSurface.{rest_operations, graphql_operations, ws_endpoints}` (all `#[cfg(proto)]`, L297-310) | new injection surface (§3) |
| OpenAPI fold | `src/protocol/openapi.rs::OpenApiAdapter::enrich_surface` (L317) — pushes concrete GETs into `surface.pages` (L351-355) | REST GETs become candidates for free |
| Wiring | `src/main.rs` Scan arm registration (L665-681), `run_scan` call (L685), `adapter_capabilities` set (L690) | register + gate the families |
| Gate 3 | `src/destructive.rs::{is_destructive, DEFAULT_BLOCKLIST, default_blocklist}` | unchanged; still fires on every probe |
| Send-monopoly enforce | `tests/sec_regression.rs::review03_send_monopoly_no_direct_reqwest_in_detect` (L271) + `.smtc/analyzers/send-monopoly.yaml` (`sources:[detect,evo]`) | auto-covers new files (§5) |

**Correction vs the v7 brief's Contract:** the brief states `src/detect/mod.rs` gained `fn adapter_capabilities(&self) -> Vec<AdapterCapability>` on the `Detector` trait. **Shipped code does not have this.** The `Detector` trait (L44-68) ends at `coverage()`. The §9.3 capability table is a *standalone* `src/protocol/mod.rs::adapter_capability_table()` set by `main.rs:690`, and per-adapter capability lives on `src/protocol/mod.rs::ProtocolAdapter::report_capability`. This matters for §4 (there is no Detector hook for per-family capability today — v7 must add one or reuse the `coverage()` threading pattern).

---

## 1. Where each oracle plugs in

**One `Detector` impl per family**, each a new file under `src/detect/` (e.g. `ssti.rs`, `open_redirect.rs`, `path_traversal.rs`, `sqli.rs`, `nosqli.rs`, `header_host.rs`, `cmdi.rs`), mirroring `xss.rs`/`idor.rs`. Each:
1. `name()` → the `--scan` filter token (`"ssti"`, `"sqli"`, …).
2. `candidates(&AttackSurface)` → `CandidateExtractor::extract(surface)` for the HTTP surface (query/path/form), optionally widened or narrowed per family (see §2 traversal), plus the proto-gated recovered-op builder for GraphQL/WS (§3).
3. `run(&Candidate,&Harness)` → synth-and-send through `harness.inject(...)` / `inject_json_read(...)` / `ws_send(...)` ONLY; classify the response; return `Vec<Finding>`. Reuse `xss.rs::XssDetector::run` control flow verbatim: match `HarnessError::{OutOfScope|MethodDenied|DestructiveUrl|BudgetExhausted}` → `Ok(Vec::new())` (neutral skip); `HarnessError::Request(e)` → `Err(e)`.
4. `coverage()` (or a new per-family capability hook, §4) → the honest per-family status row.

**Family → pattern mapping:**
- Reflection oracles (mirror `xss.rs`): **SSTI** (`{{7*7}}`→`49`), **command injection** (`;id`→`uid=`, reflected only), **open redirect** (probe → inspect `Location`/`refresh`/JS-nav for off-origin), **path traversal/LFI** (probe → match `root:x:0:0`/`[boot loader]` content signature). These inject one payload and pattern-match the single response body/headers — `Harness::inject` returns `HarnessResult{status, body, headers, final_url, request}` (harness.rs L416-422), which already retains `location`/redirect headers via `retain_headers` (L1216) — open-redirect needs no new plumbing.
- Differential oracles (mirror `idor.rs`): **SQLi** (DBMS error-fingerprint regex on body + boolean-based `AND 1=1` vs `AND 1=2` body-similarity differential — NO time-based, per lock) and **NoSQLi** (operator/JSON-injection response differential). Reuse `idor.rs`'s body-similarity machinery (`SIMILARITY_THRESHOLD`, `FIRM_THRESHOLD`) and its neutral-error handling. These are *same-endpoint* differentials (two payloads, compare responses) — simpler than IDOR's cross-identity replay; they do not need extra identities.

**Feature-gating (byte-unchanged default binary):** the 7 families carry heavy payload corpora ⇒ MUST be gated OFF by default. Recommend a single umbrella feature `oracles = []` (zero new crates — pure Rust string probes + `regex` which is already a dep, used by `idor.rs`) with optional per-family sub-features for `--scan` granularity. Registration in `main.rs:665-681`:
```rust
#[cfg(feature = "oracles")] {
    registry.register(Box::new(crate::detect::ssti::SstiDetector::new()));
    // … one register() per family …
}
```
`filter_by_names` (mod.rs L92) already lets `--scan ssti,sqli` select a subset. Default build compiles none ⇒ registry identical to v6 ⇒ binary byte-unchanged.

---

## 2. Injection-point enumeration & the `Locus` decision

`CandidateExtractor::extract` (candidate.rs L74-160) enumerates exactly three point classes today:
- `Locus::QueryParam(name)` — one per unique query-param name on each `surface.pages[].url`.
- `Locus::PathSegment(idx)` — only for segments where `is_id_like(seg)` (L106) is true (numeric / UUID / numeric-composite).
- `Locus::FormField{field, other_fields}` — one per non-empty form input.
- `#[cfg(proto)] Locus::JsonBody{base, path}` exists but is **never produced by the extractor** — it is minted only inside the harness JSON doors (harness.rs L447/477/506).

`build_request` (harness.rs L1006-1094) has a dispatch arm for each variant. **There is NO arm that sets an arbitrary request header** (it only sets `content-type` for the JSON door, L1089).

### Decision A — Header/Host injection (family 6): **NEW `Locus` variant REQUIRED.** ✅ high-confidence
Evidence: `build_request` never calls `rb.header(k, v)` from a payload; `CandidateExtractor` never emits a header point. Header/host injection cannot be expressed with any existing `Locus`. v7 must add:
```rust
// candidate.rs::Locus
Header { name: String },   // arbitrary request header (Host, X-Forwarded-Host, X-Forwarded-For, …)
```
plus a matching arm in `harness.rs::build_request`:
```rust
Locus::Header { name } => {
    let url = base_url.clone();
    let rb = identity.client.get(url.as_str()).header(name, payload);
    Ok((url, rb, None))
}
```
Back-compat is safe by the same rationale that justified `JsonBody` (candidate.rs L26-30): **`Candidate`/`Locus` are NOT serialized into `AttackSurface` JSON** (AttackSurface holds pages/forms/endpoints/discovered_endpoints only, report.rs L266-311) — extending `Locus` cannot break cross-version surface loading. `Locus::key()` (candidate.rs L37) and every `match &candidate.locus` (xss/idor/test_detector `param_name`) must gain the arm (compiler-enforced exhaustiveness). This variant lives in the send-monopoly file (`harness.rs`) + the pure `candidate.rs` — no oracle detector file touches reqwest.

**Two Host/CRLF nuances to flag for the family phase (not blocking, but real):**
- **Host override:** reqwest lets you set the `host` header explicitly; confirm hyper does not silently drop/override it before the family phase (host-header-reflection oracle depends on the injected Host reaching the server verbatim).
- **CRLF split:** a `%0d%0a`-bearing payload may be rejected by hyper's header-value validation (invalid `HeaderValue`) → the send errors rather than splitting. The oracle must treat a client-side reject as `NotObserved`/`Degraded`, never assert absence. Because the arm lives in `harness.rs`, a build/validation error there returns `HarnessError::Request` neutrally (no bypass).

### Decision B — Path traversal / LFI (family 3): **NO new variant.** ✅ high-confidence
`Locus::PathSegment` + its `build_request` arm (L1044-1058) already exist and inject the payload into a path segment via `url.set_path`; `Locus::QueryParam` covers `?file=` style. So traversal reuses existing loci. **The gap is enumeration breadth, not the model:** `CandidateExtractor` emits `PathSegment` only for `is_id_like` segments (L106) — traversal wants *any* path segment and filename-ish query params. Fix at the *detector* level (not the model): `PathTraversalDetector::candidates()` does its own widened extraction (walk every `page.url` segment + every query param), exactly as `idor.rs` overrides `candidates()` for its own enumeration. No `Locus` change, no `build_request` change.

### Decision C — Reflection/differential over HTTP: **NO new variant.** All of SSTI/cmdi/open-redirect/SQLi/NoSQLi inject at existing `QueryParam`/`PathSegment`/`FormField` loci and read `HarnessResult`. Reuse `CandidateExtractor::extract` directly.

**Net:** exactly **one** new `Locus` variant (`Header`) + one new `build_request` arm; everything else reuses the shipped injection-point model.

---

## 3. Protocol surface reuse (v6 recovered operations as injection points)

Three recovered-op stores exist on `AttackSurface` (all `#[cfg(proto)]`, report.rs L297-310), populated during the Scan pre-pass in `main.rs`:

- **REST/OpenAPI** — `OpenApiAdapter::enrich_surface` (openapi.rs L317) **folds concrete reachable GETs directly into `surface.pages`** (L351-355). ⇒ the standard `CandidateExtractor::extract` picks them up as `QueryParam`/`PathSegment` candidates automatically. **Every reflection/differential oracle runs over recovered REST GETs for FREE** — zero new code. Mutating REST ops stay in `rest_operations` with `mutating:true` and are never folded (read-only default, SC6) ⇒ correctly `PolicyBlocked`.
- **GraphQL** — `surface.graphql_operations` (Vec<GraphQlOperation>, surface.rs L167-188) is a **separate list that `CandidateExtractor` does NOT read.** ⇒ oracles do not touch GraphQL unless a new builder wires it. **This is the one real protocol-reuse seam v7 must build:** a proto-gated helper (in `candidate.rs` or a per-family `candidates()`) that, for each `op_type == "query"` operation, constructs a `Locus::JsonBody{base, path}` candidate (base = `{"query":"…","variables":{…}}`, path = a variable's key) and runs it through `Harness::inject_json_read` (harness.rs L466 — the side-effect-free query door that skips the method gate but keeps scope/destructive-URL/budget/rate). Mutations/subscriptions (`mutating:true`) stay `PolicyBlocked`, never sent. SSTI/cmdi/SQLi/NoSQLi reflection+diff logic is engine-identical whether the body came from a form or a GraphQL variable.
- **WebSocket** — `surface.ws_endpoints` (surface.rs L209-219), separate list. The only WS egress is `Harness::ws_send` (harness.rs L535, `#[cfg(feature="proto-ws")]`), and its **gate 2 requires `allow_destructive`** (a WS frame is write-ish, L562). ⇒ **by default WS oracle probing is `PolicyBlocked`** (honest, not a gap). A WS reflection oracle (SSTI/cmdi over echoed frames) is feasible only under `--allow-destructive`; default coverage rows for WS families read `PolicyBlocked`.

**Confirmation:** GraphQL/WS oracles reuse the SAME harness doors (`inject_json_read` for JSON bodies, `ws_send` for WS) — no oracle opens a client. The only additive work is candidate *synthesis* from `graphql_operations`/`ws_endpoints`, which is pure (no I/O) and lives in `candidate.rs`/the detector, not a new send path.

---

## 4. Output & honesty

### 4a. Findings — near-zero output plumbing.
`Finding.kind` is a free `String` (findings.rs L119) and `sarif.rs::rule_for` (L64) + `to_sarif` (L166) **auto-derive one SARIF rule per distinct `kind`** (deduped first-seen). `cwe_help_uri` (L43) already maps `finding.cwe` → the MITRE URL. ⇒ each family just emits a new `kind` + `cwe`, and JSON/NDJSON/SARIF render it with no code change:

| Family | `kind` | CWE |
|---|---|---|
| SSTI | `ssti` | 1336 (or 94) |
| Open redirect | `open_redirect` | 601 |
| Path traversal / LFI | `path_traversal` | 22 / 98 |
| SQLi | `sqli` | 89 |
| NoSQLi | `nosqli` | 943 |
| Header / Host injection | `header_injection` / `host_header_injection` | 113 (CRLF) / 644 |
| Command injection | `cmdi` | 78 |

`result_for`/`rule_for` need no edits (they read `kind`/`cwe`/`severity`/`confidence` generically). SARIF `security-severity` numeric mapping already exists via `security_severity` (sarif.rs L24).

### 4b. Per-family honest coverage — the pivotal decision.
The brief's Constraints say reuse `relation.rs::CoverageStatus`, but its Change-item-4 vocabulary (`SUPPORTED/DEGRADED/POLICY_BLOCKED/NOT_OBSERVED/UNASSESSED` + "`NOT_OBSERVED` is never `NOT_PRESENT`") **matches a different enum.** Ground truth:
- `relation.rs::CoverageStatus` (L120-133) = `Assessed/AssessedControlAbsent/CapabilityUnavailable/NotAssessed/NotAssessedV5` — §13.3 relational-authz vocabulary, **no `NotObserved`, no `Degraded`, no `PolicyBlocked`.** Semantically wrong for injection oracles.
- `protocol/capability.rs::CapabilityStatus` (L18-36) = `Supported/DiscoveryOnly/Degraded/PolicyBlocked/Unavailable/NotObserved/Unassessed` — **exactly the brief's vocabulary**, and its module doc (L10-15) encodes the demanded honesty contract verbatim: *"There is deliberately no `NotPresent` variant. Absence-of-evidence is `NotObserved` … never conflated with 'the capability does not exist'."*

**Recommendation (architect finalizes):** reuse `CapabilityStatus` + the `AdapterCapability{adapter,capability,status,note}` rendering pattern for per-family injection coverage — this honors "do NOT invent a new enum" (it reuses shipped machinery) while giving the honest, correct vocabulary. The `CoverageStatus` reference in the brief conflated the two *sibling* honesty enums.

**Gating obstacle (top integration risk):** `CapabilityStatus`/`AdapterCapability` live under `src/protocol/`, which is entirely gated on `any(proto-graphql, proto-openapi, proto-ws)` (protocol/mod.rs L3-6). The oracle families run over the *plain HTTP* surface with no proto features ⇒ the honesty type is not compiled in an `oracles`-only build. Two clean paths:
- **(A, recommended) Relocate** the `CapabilityStatus` enum + the manual snake_case `Serialize`/`Deserialize` pattern into an always-compiled shared module (e.g. `src/detect/coverage.rs` or fold into `src/report.rs`), and re-export from `src/protocol/capability.rs` so v6 is untouched. Then gate only the *table* behind `oracles`. Byte-unchanged default holds because the new field is `#[cfg(feature="oracles")]` + `skip_serializing_if="Vec::is_empty"`.
- **(B) Decouple** `capability.rs` from the adapter-feature gate so it compiles whenever `oracles` OR `proto` is on. Smaller diff, but leaves the honesty type nominally in the protocol tree.

**Threading (mirror the shipped `coverage` path exactly):** add `#[cfg(feature="oracles")] #[serde(default, skip_serializing_if="Vec::is_empty")] pub family_coverage: Vec<AdapterCapability>` to `ScanReport` (mod.rs L119-144), collected via a new default-empty `Detector` hook (e.g. `fn family_coverage(&self)->Vec<AdapterCapability> { Vec::new() }`, mirroring the existing `coverage()` default at mod.rs L65) + `registry.detectors.iter().flat_map(...)` in `run_scan` (mirroring L279-283). NDJSON: append a `kind:"family_coverage"` record loop in `write_ndjson` (mirror L214-221). Each family emits its status honestly: exercised→`Supported`; ran but a required control/signal absent→`Degraded`; blocked by method/destructive gate (WS default, mutations)→`PolicyBlocked`; feature/dep missing→`Unavailable`; surface had no applicable point→`NotObserved`; budget/reachability cut it short→`Unassessed`. **Every enabled family MUST emit a row even when it found nothing** (the honesty contract: silence ≠ clean). SARIF currently renders no coverage table (it is NDJSON-only, mod.rs L188); a SARIF `run.properties.family_coverage` block is an OPTIONAL extension, not required for parity.

---

## 5. Send-monopoly compliance — VERIFIED, no scan-list extension needed. ✅ high-confidence

- **Fireable test:** `tests/sec_regression.rs::review03_send_monopoly_no_direct_reqwest_in_detect` (L271) calls `collect_rs_files(&detect_dir, …)` — a **recursive walk of all `src/detect/**/*.rs`** — and fails on any `reqwest`/`.send(`/`.execute(` token outside `harness.rs` (L238-256). New oracle files (`ssti.rs`, `sqli.rs`, …) are therefore **auto-covered the moment they land**; no allow-list edit exists to forget. The `required` set (L286-295) is only a tripwire ensuring the known-critical files stay covered — it does not gate new files in.
- **SMTC spec:** `.smtc/analyzers/send-monopoly.yaml` uses `sources: [detect, evo]` (whole-module taint), and its own doc names the negative control "create `src/detect/probe.rs` with a reqwest import → FAIL." New oracle modules are in scope by construction.
- **No new egress class:** all 7 families reuse existing doors — `inject`/`inject_as` (query/path/form), `inject_json_read` (GraphQL query JSON), `ws_send` (WS). The only new *send-shaped* code is the `Locus::Header` arm inside `build_request` — which lives **inside `harness.rs`, the sanctioned sender** — so no detect file outside harness gains a reqwest token.
- **Gate reuse:** every probe still traverses scope→method→destructive-URL→budget→rate (harness.rs L363-407). Reflected-cmdi/traversal are GET ⇒ pass the method gate; JSON-query uses the read door (method gate skipped, all other gates hold); WS needs `allow_destructive` by design.

**Statement:** v7 introduces zero new egress classes and zero files that bypass the harness; the existing source-scan test + `.smtc` spec cover the new families automatically. No scan-list / spec-source extension is required.

---

## 6. Proposed phase vocabulary (roadmap input — architect finalizes)

Risk-first, independently-verifiable, demoable. **Fold all structural/shared plumbing into one foundation phase so every family phase after it is a pure additive `Detector` with zero cross-family coupling (maximally parallelizable, minimal blast radius).**

- **P-A · Oracle foundation & honesty spine** *(highest risk; everything depends on it)*
  Add `oracles` feature (+ per-family sub-features); the `Locus::Header` variant + `build_request` arm (§2A) inside `candidate.rs`/`harness.rs`; the proto-gated GraphQL/WS recovered-op→`Candidate` synthesis helper (§3); resolve the honesty-enum gating (§4b, path A) and add the `family_coverage` `Detector` hook + `ScanReport` field + NDJSON render; in-process net-free fixture-server test scaffold (BUILD-10). *Verify: default binary byte-identical (checksum vs HEAD); `oracles` build compiles; one trivial reflection probe runs end-to-end against a fixture; a `family_coverage` row renders in NDJSON; full suite green.*
- **P-B · SSTI oracle** — arithmetic-eval reflection polyglots; mirror `xss.rs`. *Verify: fixture engine returns `49`→Firm; encoded/echoed-verbatim→no finding; NotObserved row when no reflective point.*
- **P-C · Command injection oracle (reflected only)** — `;id`→`uid=` etc.; blind→v8. Mirror `xss.rs`. *Verify: fixture echoing `uid=` fires; non-echoing→NotObserved (not NotPresent).*
- **P-D · Open redirect oracle** — off-origin target in `Location`/meta-refresh/JS-nav (reuse `HarnessResult.headers`/`final_url`). *Verify: off-origin 3xx→Firm; same-origin→none.*
- **P-E · Path traversal / LFI oracle** — content-signature match; widened `PathSegment`/`QueryParam` enumeration (§2B), no new `Locus`. *Verify: fixture serving `root:x:0:0`→Firm; sanitized→none.*
- **P-F · SQLi oracle** — DBMS error-fingerprint + boolean `1=1`/`1=2` body-diff (NO time-based); mirror `idor.rs` similarity. *Verify: error-page fixture→Firm; boolean-differential fixture→Firm; stable page→none.*
- **P-G · NoSQLi oracle** — operator/JSON-injection response differential. *Verify: `$ne`/operator-injection fixture diff→finding; inert→none.*
- **P-H · Header / Host injection oracle** — consumes P-A's `Locus::Header`; host-header reflection + CRLF header-split (honest `Degraded`/`NotObserved` on client-side CRLF reject). *Verify: reflected Host→Firm; CRLF-split fixture→finding OR Degraded when hyper rejects.*
- **P-I · Output, honesty & determinism close** — confirm every enabled family emits a `family_coverage` row (silence≠clean); optional SARIF coverage block; seeded probe ordering + bounded windows; banned-dep-class CI gate + rustls `default-features=false` re-confirmed; byte-unchanged-default proof; changelog/docs; full suite green. *Verify: golden fixtures deterministic across runs; `isolation-gate.sh` green; default checksum unchanged.*

*(Ordering note: P-B…P-H are mutually independent once P-A lands — they may be parallelized. Header/Host is sequenced after P-A because it consumes the new `Locus`; it is otherwise independent. Differential families (F/G) share `idor.rs` similarity helpers; reflection families (B/C/D/E) share `xss.rs` control flow.)*

---

## 7. Confidence

| Section | Grade | Basis |
|---|---|---|
| §0 seam list, §1 plug-in | **HIGH** | every symbol read at HEAD |
| §2 Locus decision (Header new / traversal reuse) | **HIGH** | `build_request` has no header arm; `PathSegment` arm confirmed L1044 |
| §3 REST-fold / GraphQL-gap / WS-gate | **HIGH** | `enrich_surface`→`pages` (L351), `CandidateExtractor` reads pages/forms only (L74-160), `ws_send` gate 2 (L562) |
| §4a findings output | **HIGH** | `kind:String` + `rule_for` auto-derive confirmed |
| §4b honesty enum + gating | **MEDIUM** | recommendation resolves a real brief contradiction; relocation vs decouple is an architect call, not yet coded |
| §5 send-monopoly | **HIGH** | recursive `collect_rs_files` walk + `.smtc sources:[detect]` confirmed |
| §6 phase cut | **MEDIUM** | defensible risk-first proposal; architect finalizes |

**Unknowns / open questions for the architect:** (1) §4b relocation path A vs B; (2) whether per-family capability rows go on a new `Detector` hook or a standalone `injection_oracle_table()` mirroring `adapter_capability_table()`; (3) hyper's exact behavior on an injected `Host` header and on CRLF-in-`HeaderValue` (P-H must probe empirically, not assume); (4) whether GraphQL/WS oracle candidate synthesis is worth building in v7 or deferred (default build has no proto ⇒ REST-fold gives the primary protocol coverage for free).
