# Codebase Map — `src/detect/` (v2.0 active scanner)

The compounding map for the next milestone. It covers the **detection subsystem** shipped in phases
10–13. For the v1 crawler/auth/extraction/ladder modules, see the full module map in
[`docs/ARCHITECTURE.md`](../../docs/ARCHITECTURE.md) — this file assumes that surface and only maps
`src/detect/`.

## One-paragraph orientation

`src/detect/` is a **second, offline pass** over a frozen `AttackSurface` (the JSON `crawl` writes).
`run_scan` (in `mod.rs`) asks each registered `Detector` for `Candidate`s (concrete, re-issuable
injection targets from `pages[]`/`forms[]`), then runs each candidate through a shared `Harness` that
enforces the safety gates and is the **only** place HTTP requests leave the process. Detectors turn
harness responses into `Finding`s; the `ScanReport` (surface + findings) serializes to JSON / NDJSON /
SARIF 2.1.0.

## Files & public surface

| File | Key public types / fns | Role |
|---|---|---|
| `mod.rs` | `trait Detector` (`name`, `candidates`, `run`); `DetectorRegistry` (`new`, `register`, `filter_by_names`); `ScanReport{surface, findings}`; `async fn run_scan(surface, registry, config, identity)` | Engine core + orchestration (ENGINE-01/04a). Per-candidate fault tolerance: a run error is logged and skipped. |
| `candidate.rs` | `Candidate{method,url,locus,endpoint_template}`; `Locus::{QueryParam,PathSegment,FormField}` (+ `key()`); `CandidateExtractor::extract(&surface)` | Concrete-request model (MAJOR-6). Extracts from `pages[]`+`forms[]` (real ids preserved), **never** from normalized `endpoints[]`. |
| `harness.rs` | `Identity::{anonymous,authenticated,authenticated_with_jar}`; `ScanConfig`; `Harness{config,identity}` with `inject`, `inject_as`, `replay_as`, `observe`, `owner`; `HarnessResult`; `HarnessError` | **Send monopoly** — the ONLY reqwest-touching detect file. All gates live here. |
| `findings.rs` | `Finding`; `Severity`; `Confidence`; `ReproducibleRequest` (redacted headers + curl) | Output model + credential redaction (OUT-03/04). |
| `xss.rs` | `XssDetector::new`, `stored_pass` | Reflected + stored XSS (XSS-01..04, CWE-79). Structural DOM-materialization oracle via `scraper`. |
| `idor.rs` | `IdorDetector::new(others, anonymous)` | IDOR/BOLA via cross-identity differential replay (IDOR-01..04, CWE-639). |
| `sarif.rs` | `to_sarif(&ScanReport) -> serde_json::Value` | SARIF 2.1.0 export (OUT-05); pure `serde_json`, no deps. |
| `test_detector.rs` | `EchoDetector` | Public test-only reflection probe; exercises the substrate. |

## Key types at a glance

- **`Candidate`** — a concrete request: upper-cased `method`, concrete `url` (real ids intact),
  `locus` (where the payload goes), `endpoint_template` (for dedup/reporting).
- **`Identity`** — an isolated actor: own `reqwest::Client` (redirects off), own `OriginScopedJar`,
  own `AuthContext` gated on an `AuthScope`. `anonymous()` uses `AuthScope::none()` → sends no
  cookie/auth ever (MAJOR-2 / SEC-02).
- **`ScanConfig`** — immutable per-scan knobs: `scope`, `allow_destructive`, `destructive_blocklist`,
  `rate_limiter` (per-host GCRA), atomic `budget` + `budget_max`.
- **`Finding`** — `kind`, `severity`, `confidence`, `cwe`, `endpoint`, `param`, `payload`,
  `evidence`, and a fully-redacted `ReproducibleRequest`.

## The send-monopoly invariant (load-bearing)

Only `harness.rs` may import `reqwest` or call `.send()` / `.execute()` (ENGINE-02 / REVIEW-03).
Detectors reach the network exclusively through:

- `Harness::inject(candidate, payload)` — payload-substituted request (default identity).
- `Harness::inject_as(identity, candidate, payload)` — same, explicit identity (multi-identity).
- `Harness::replay_as(identity, candidate)` — verbatim **GET-only** replay (IDOR cross-identity).
- `Harness::observe(url)` — gated read-only GET (stored-XSS re-observation, ENGINE-04b).

Every one enforces the same gate order **before any send**:

```
scope (SEC-01/03) → method (SEC-04) → destructive-URL (SEC-04) → budget (ENGINE-03) → rate (CRAWL-05)
```

Enforcement is checked two ways: the `review03_send_monopoly_no_direct_reqwest_in_detect` static-scan
test and `.smtc/analyzers/send-monopoly.yaml` (both expect 0 findings). The `test-bypass` feature
compiles `harness.rs::_bypass_direct_send` as a negative control to prove the spec fires on a bypass.

## How a detector plugs in

1. Implement `Detector`: `name()` (used by `--scan`), `candidates(&surface)` (usually filter
   `CandidateExtractor::extract`), and `run(candidate, harness)` returning `Vec<Finding>`.
2. Only call `harness.inject/…` — never `reqwest` directly (keeps send-monopoly + gates intact).
3. Register in `main.rs` `Command::Scan` step 5 (`registry.register(Box::new(MyDetector::new()))`);
   `--scan name` filtering works automatically via `filter_by_names`.
4. Emit `Finding`s with a `ReproducibleRequest` from the `HarnessResult` (redaction is automatic).

## Wiring beyond `src/detect/`

- `src/cli.rs` — `Command::Scan` (surface path, `--scan`, `--allow-destructive`,
  `--injection-budget`, `--format`, `-o`, owner-identity + `--idor-*` second-identity flags).
- `src/main.rs` — `build_scan_identity(...)` + `Command::Scan` arm: load surface → `ScanConfig` →
  owner/second identities → registry → `run_scan` → JSON/NDJSON/SARIF (diagnostics to stderr).
- `src/report.rs` — `ReportFormat::{Json,Ndjson,Sarif}` (`parse`); SARIF rejected for crawl surfaces.
- `src/auth.rs` — `AuthScope::none()` (zero-credential anonymous identity, MAJOR-2 isolation leg).

---

# v3.0 addendum — Evolutionary Crawl (`src/evo/`, `sidecar/`, `proto/`)

The v3 milestone adds paper-grounded evolutionary interaction-sequence search under a **hybrid
substrate**: a single-static-musl default path + an opt-in out-of-process Tier-5 browser sidecar.
Black-box fitness only.

## Workspace shape
Root `Cargo.toml` is now a **workspace root** with members `["proto", "sidecar"]`. The default
`evocrawl` binary **never depends on** `sidecar/` or chromiumoxide — the two graphs are physically
disjoint (BUILD-06). `Cargo.lock` includes sidecar deps (expected; the invariant is the default
BINARY graph, proven clean by `cargo tree -p evocrawl` + `ldd` + `scripts/isolation-gate.sh`).

## `src/evo/` (default, musl-clean — the ESM)
- `gene.rs` — `Gene{element_ref,action,value}`, `Sequence` (submit-last), `Scored<T>`, `Population`.
- `execute.rs` — async `Executor` trait (boxed-future, mirrors `detect::Detector`), `SequenceOutcome`
  (five-proxy observation vector + `SubmitSignals`), `EchoExecutor` stub, `test-bypass` negative control.
- `fitness.rs` — `Weights` (w_submit down-weighted below surface+state), `WeightedFitness` (linear sum).
- `deps.rs` — `RevealMap` trait + `NoReveal`/`StaticRevealMap`/`ObservedRevealMap` (dependency tracking).
- `default_executor.rs` — `DefaultExecutor` (forms + Tier-4 captures → genes; unique canary tags;
  guarded multi-field submit via `Harness::submit_form_multi`; black-box oracle: canary-echo/redirect/
  novelty via `idor::normalize`). `EvoEgressConfig`, `ValueGen`.
- `sidecar_executor.rs` — `SidecarExecutor`: musl-clean IPC client (tokio::process + JSON-over-stdio,
  NO browser dep) implementing `Executor`; spawns the sidecar; maps wire responses; execution-XSS.
- `mod.rs` — `Engine` (seeded ChaCha), GA operators, generation loop (prefers `observed_reveal()`),
  `eliminate_navigating_genes` (gene elimination).

## `proto/` = `evocrawl-sidecar-proto`
Dep-free (serde-only) JSON-over-stdio wire types (`SidecarRequest/Response`, `WireGene`, `WirePolicy`,
`WireRevealEdge`). The core MAY depend on it (no browser code). Re-exported as `evocrawl::sidecar_proto`.

## `sidecar/` = `evocrawl-sidecar` (gnu, opt-in — the ONLY self-containment breaker)
`chromiumoxide 0.9.1` (no fetcher). Drives a user-provided Chrome over CDP: faithful DOM genes,
MutationObserver dependency tracking, execution-confirmed XSS. Enforces scope/destructive/method
egress policy client-side via CDP Fetch interception (`request_allowed`, mirrors the core gate order).

## Wiring beyond `src/evo/`
- `src/crawl.rs` — `CrawlOptions.evo: Option<EvoRunConfig>`; scored frontier + a second ESM `JoinSet`
  (determinism barrier: buffer → sort → enqueue, content-deduped via `idor::normalize`); `--sidecar`
  selects `SidecarExecutor`.
- `src/frontier.rs` — optional scored ordering (default FIFO; evo-off byte-identical).
- `src/report.rs` — additive `EvoProvenance` on `AttackSurface` (serde-default; detect consumes
  unchanged); fidelity vocabulary (`submission:inferred`, `state/surface:observed`, `xss:structural|execution`).
- `src/cli.rs`/`src/main.rs` — `--evo`, `--evo-seed/-generations/-seq-len`, `--evo-submit-forms`,
  `--evo-max-requests`, `--sidecar`/`--sidecar-bin`.
- Safety: `.smtc/analyzers/send-monopoly.yaml` (sources `[detect,evo]`) + the fireable source-scan
  test (`evo_send_monopoly_no_direct_reqwest_in_evo`, load-bearing while SMTC LSP is down);
  `scripts/isolation-gate.sh` (+ `--negative-control`).

---

# v4.0 addendum — Durability & Deep Detection (phases 21–26)

v4 deepens detection (cross-object BOLA, multipart upload, DOM taint) and adds durability (an
off-by-default resumable frontier), all under the **same locked invariants**: single-static-musl
default (banned dep *classes*, not a crate diff), send-monopoly (every send through `harness.rs`),
black-box only, deterministic tests. Baseline after v4: **276 default / 282 `--features persist`**
tests green.

## Cross-object BOLA / object enumeration (`src/detect/idor.rs`, phase 21)
The v2 IDOR detector (same-object cross-identity replay) is now a **first pass**; a second
`cross_object_pass` enumerates sibling objects around an observed id.
- `IdorDetector::new(others, anonymous)` keeps its signature; opt in via
  `.with_cross_object(user_c: Option<Arc<Identity>>, window: u64, max_per_locus: usize, reserved_budget: usize)`.
- `run` = `same_object_pass` (v2 logic, unchanged; runs first so its dedup keys suppress a redundant
  cross-object finding) → `cross_object_pass`.
- **Enumeration window**: `IdShape`/`parse_id` classify the locus value — a single contiguous digit
  run (incl. `word-123` / `123.json` composites, see `candidate.rs::is_numeric_composite`) is
  `Numeric`; UUID/opaque/multi-run is `NonEnumerable` (recorded + skipped, per OWASP GUID-mitigation).
  `enum_window_ids(base, k, max)` = pure `W(base) = base±1..k ∪ {1,2}`, sorted, capped, **RNG-free**
  ⇒ byte-identical enumeration order across runs.
- **Reserved `EnumBudget`** (`harness.rs`): a `(budget: Arc<AtomicUsize>, budget_max)` partition
  **distinct** from `ScanConfig`'s shared detect budget (mirrors `EvoEgressConfig::budget_max`), so
  enumeration reads can **never starve** XSS / same-object IDOR (RT:MAJOR-1 — a mechanism, not a
  naming convention). `new(0)` ⇒ unlimited. All four `ScanConfig` gate-4 blocks + the reserved one
  now decrement through the extracted `try_spend(budget, budget_max)` (single atomic `fetch_update`
  convention, race-free under load — `tests/safety_throughput.rs`).
- **userC triad honesty contract**: High/Firm is unlocked **only** when a third identity `user_c`
  confirmed the leak (userC ≉ reader ⇒ personalization/shared-noise subtracted) **and** an
  enforcement witness fired (401/403 or a built-in `ACCESS_DENIED_KEYWORDS` body). Without `--idor-userc-*`
  the pass caps findings at **Medium/Tentative** and self-labels the evidence ("no userC —
  personalization NOT excluded"). FP guards: (a) public / (b) soft-404 / (c) generic-template /
  (d) enforcement-exists.
- **`Harness::replay_as_metered(identity, candidate, &EnumBudget)`** — a sixth send entry point:
  GET-only verbatim replay, the identical five-gate chain, but gate 4 spends the RESERVED partition.
  Send monopoly intact (still originates in `harness.rs`).

## Multipart / file-upload egress (phase 22)
- `src/surface.rs` — `Form.enctype: Option<String>` (`#[serde(default)]`, report back-compat) +
  `Form::is_multipart()` (enctype ≈ `multipart/form-data` OR any `input.kind=="file"`);
  `extract.rs::forms_from_doc` captures the trimmed/lower-cased `enctype`.
- `src/detect/harness.rs` — `pub struct MultipartFile{field,filename,content,mime}`;
  `Harness::submit_form_multipart` (mirrors `submit_form_multi`, IDENTICAL five-gate chain,
  multipart-always-POST method gate, **Digest×multipart refused explicitly** — the diqwest 401 replay
  can't re-send a consumed body; Bearer/API-key/cookie/Basic work); `build_multipart_repr_request`
  emits a **boundary-free semantic repr** (`file:<name> (<len> bytes, <mime>)`) for reproducible,
  deterministic findings. `Cargo.toml`: reqwest `multipart` feature (NOT `stream`) + pure-Rust
  `mime_guess`.
- `src/evo/gene.rs` — `Action::Upload`: a **fill-class** action (sorts before submit, like
  `TypeText`/`Select`); its value is the `esm_upload{n}` canary filename.
- `src/evo/default_executor.rs` — `UploadGen` (deterministic `esm_upload{n}.txt`, MIME via
  `mime_guess::from_path`, benign/non-executable/≤4096 B/non-traversing) + `SynthUpload`; `gene_pool`
  routes file inputs to `Action::Upload`; `evaluate` partitions upload genes into `MultipartFile`s
  and routes multipart forms to `submit_form_multipart` (else the unchanged `submit_form_multi`).
  Opt-in reuses `--evo-submit-forms`→`allow_destructive`; a gate-denied upload is a NEUTRAL fitness
  outcome.
- `src/evo/fitness.rs` — the paper's w2+w3 fold into one `R_fill = (filled + uploaded) * w_fill`.
- `sidecar_executor.rs::action_wire(Action::Upload)=="upload"`; the sidecar has no v4 upload path
  (`absorb` sets `uploaded: 0`).

## Resumable frontier — the `persist` feature (`src/persist.rs`, phase 23)
**Off by default.** The entire module is `#[cfg(feature = "persist")]`-gated (`persist = ["dep:redb"]`),
so the default single-static-musl binary neither links redb nor compiles any of it — the default
dependency graph is byte-identical (proven: +224 B is only the `crawl`→`crawl_core` wrapper).
- **Seam** = the `FrontierStore` trait (`NoopStore` no-op default / `RedbStore` redb-backed).
- `SCHEMA_VERSION = 1` (the P22+ gene enum incl. `Action::Upload`); `Checkpoint`
  {`FrontierSnapshot`, `EvoSnapshot`, `config_hash`}; `QueueItemWire` persists the frontier URL as a
  **`String`** (NOT a `serde`-derived `Url`) so persist adds **exactly one crate, redb**, and no
  `url/serde` edge (RT:MAJOR-4). `PersistOptions`/`ResumeState`/`CheckpointDriver`
  (`take_resume`/`record_evo`/`on_page`/`checkpoint_now`) drive it.
- **Atomicity**: one JSON blob, one key, one redb write txn, `Durability::Immediate` ⇒ a crash leaves
  the *previous* committed checkpoint intact, never torn. **Fail-open**: corrupt file / stale
  `SCHEMA_VERSION` / mismatched `config_hash` all start fresh with a warning, never crash, never
  mis-resume a different run. `config_hash` **excludes run budgets** (a resume may raise `max_pages`
  to finish). Per-host GCRA rate state is deliberately NOT persisted (politeness ≠ correctness).
- **Determinism**: `EvoSnapshot` persists the ChaCha `(seed, stream, word_pos)` via
  `Engine::set_stream`/`set_word_pos`; the segment API `seed_population`/`evolve_generations`/`finalize`
  mirrors `run`'s RNG-call order so a resumed engine continues the identical GA decision stream
  (GA-layer determinism only — live-network runs are not bit-reproducible, documented not promised).
- Wiring: `frontier.rs` gains cfg-gated `pending_len`/`snapshot`/`restore`; `crawl.rs` `crawl` →
  `crawl_core` wrapper + cfg-gated `crawl_resumable`; `cli.rs`/`main.rs` cfg-gated `--persist`/`--resume`
  (resume wins). Interval: generation boundary + ~50 pages (`CHECKPOINT_EVERY_PAGES`) + graceful stop.

## DOM taint — deep XSS detection (phase 24, opt-in Tier-5 sidecar)
A confirmed client-side source→sink flow surfaces as the **distinct `xss: taint` finding** — kept
SEPARATE from `xss: structural` / `xss: execution` (honest-fidelity: a marker/substring flow, NEVER
server-truth execution). **Detection-only in v4** (does NOT feed evo fitness).
- **Wire (`proto/src/lib.rs`, serde-only, browser-free)**: `WireTaintMarker{source,marker}`,
  `WireTaintFlow{source,sink}`; `SidecarRequest.taint_seed`/`.taint_markers`;
  `SidecarResponse.taint_flows` (all `#[serde(default)]`, response one `skip_serializing_if` empty ⇒
  default output byte-identical).
- **Core (`src/evo/`)**: `default_executor.rs` `TaintGen`/`splitmix64` mint one marker per source
  (`TAINT_SOURCES`), seed-derived, distinct, high-entropy (`esmtaint{source}{n}{32 hex}`).
  `sidecar_executor.rs` — `TaintFinding{url,source,sink,confidence}` (`KIND = "xss: taint"`);
  executor carries `taint_markers`/`taint_seed`/`taint_findings`; `spawn(…, taint_seed)` mints them,
  `to_request` ships them, `absorb` maps `taint_flows`→tiered findings (**Firm** = flow+execution,
  **Tentative** = flow-alone, RT:MINOR-4), **drops unminted sources** + dedups; `taint_findings()`
  accessor.
- **Sidecar (`sidecar/src/main.rs`)**: `INIT_SCRIPT` (document-start) hooks sinks — eval/Function,
  innerHTML/outerHTML/insertAdjacentHTML/document.write, setAttribute, script.src, string
  setTimeout/setInterval, location — routing each through `taintCheck(sink, val)` which records a flow
  only on a **FULL** marker match (never a short substring). `taint_seed_script` seeds
  window.name/storage/referrer/postMessage; `taint_nav_url` rides the `location` marker in the URL
  **fragment** (client-only ⇒ black-box); `read_flows` = one post-settle poll.
- **Report (`report.rs` / `crawl.rs`)**: `TaintFlowRecord` (`KIND = "xss: taint"`, CWE-79) +
  `EvoProvenance.taint_flows` (mirrors `execution_xss`, `skip`-omitted when empty); crawl's sidecar
  branch maps `exec.taint_findings()` into it. `sarif.rs` `taint_rule()`/`taint_result()` emit a
  distinct `xss: taint` SARIF rule (`fidelity: dom-taint-marker`); NDJSON emits one distinct record
  per flow. Cross-object BOLA needed NO SARIF change (already `kind:"idor"`, CWE-639).

## Banned-dependency-CLASS CI gate (`scripts/banned-dep-gate.sh`, phase 26)
Extends `scripts/isolation-gate.sh` (BUILD-06) with the redb class. Asserts via
`cargo tree -p evocrawl --target x86_64-unknown-linux-musl -e no-dev` that banned CLASSES
(`redb`, browser engines/drivers, OpenSSL/native-tls C stacks, any `[a-z0-9_]+-sys`) are ABSENT from
the **default** graph — a class check, NOT a crate-count diff. `mime`/`mime_guess`/`base64` are on an
explicit allowlist; pure-Rust `openssl-probe` is not `*-sys` and is allowed. `--negative-control`
runs the SAME detector on the `--features persist` graph and asserts redb IS detected (the gate
FIRES). Mirrored in `cargo test` (`tests/banned_dep_gate.rs`). The musl static-LINK + `ldd` +
reproducible-artifact leg is **CI-ONLY** (the `x86_64-linux-musl-gcc` toolchain is absent locally;
the `cargo tree` selects the triple from `Cargo.lock` and needs no toolchain) — marked so, never faked.

## New v4 test surface
`tests/bola_integration.rs` (BOLA + enumeration-order determinism), `tests/upload_egress.rs`
(multipart), `tests/persist.rs` (`#![cfg(feature="persist")]`, fail-open/atomicity/resume),
`tests/safety_throughput.rs` (send-monopoly gate chain + reserved budget under `CONCURRENCY=200`),
`tests/banned_dep_gate.rs`, plus taint IPC/acceptance in `tests/sidecar_ipc.rs` /
`tests/sidecar_exec_xss.rs` (+`tests/fixtures/taint_hash.html`).

---

# v5.0 addendum — State-aware relational authorization (phases 27–31)

v5 makes authorization **relation-aware** on the shipped v1–v4 product: identities carry relation
attributes, the target is pinned to a revision, control state is separated from per-actor overlays,
and the IDOR/BOLA matrix widens to three §13.3 relation rows — all under the **same locked
invariants**: single-static-musl default (**no new crate** — pure-Rust code on existing crates),
send-monopoly (every relation read via `harness.rs::replay_as_metered`), black-box only, deterministic
net-free tests. Baseline after v5: **341 default / 352 `--features persist`** tests green.

## Relation model (`src/detect/relation.rs`, phase 27)
Data-only relation attributes + a derived class + the coverage data model. **New top-level detect
module.**
- `RoleClass(String)`, `TenantId(String)`, `enum Lifecycle { Active (default), Revoked }`,
  `struct RelationAttrs { role, tenant, lifecycle }` (all optional).
- `enum RelationClass` — the 8 §13.3 rows verbatim + in order: `Owner, PeerSameTenant, CrossTenant,
  LowerRole, Anonymous, Privileged, Delegated, Revoked`. Serde is `#[cfg_attr(feature="persist", …)]`
  -gated (P29) so the default graph gains no serde edge.
- `RelationClass::derive(subject, owner)` — pure, RNG-free; precedence `Revoked > CrossTenant >
  LowerRole > PeerSameTenant`. Conservative: no `CrossTenant` unless both tenants known+differ;
  `LowerRole` only for the explicit `role=="low"` trial tag; `Privileged`/`Delegated` never
  auto-derived in v5.
- `CoverageStatus` + `RelationCoverage { class, status, note }` (P30) — the honest per-relation
  coverage rows; `RelationCoverage` gets a MANUAL `Serialize`/`Deserialize` to stable snake_case
  labels (P31, leaving `RelationClass`'s persist-gated serde untouched).
- Wiring: `Identity.relation: Option<RelationAttrs>` (`harness.rs`, `with_relation`/`relation()`,
  defaulted `None` in 4 constructors = byte-identical v4); `IdorDetector::classify_identities` +
  `IdentityRelation { label, class }` (`idor.rs`).

## Target revision (`src/revision.rs`, phase 28)
A black-box `TargetRevision`, pinned at the seed, stamped on the report, drift-aware on resume.
**New top-level module** (mirrors `src/state.rs`).
- `TargetRevision { revision_id, asset_fingerprints, schema_fingerprint, build_headers,
  deployment_id, first_seen, last_confirmed }` (`Serialize+Deserialize+Default`, unconditional — it
  rides on the already-serde `AttackSurface`/`CrawlReport`). `compute(seed_links, seed_forms,
  asset_paths, build_headers, deployment_id, now)`.
- `revision_id` = `DefaultHasher` (same machinery as `persist::config_hash`; no hashing crate),
  16-hex; `--deployment-id`/`EVOCRAWL_DEPLOYMENT_ID` **dominant** (digest over the id alone ⇒
  deterministic). `schema_fingerprint` from the seed page's OWN links + form actions via
  `surface::canonical` (NOT the post-crawl surface ⇒ depth-invariant). `asset_fingerprints` = resolved
  `[contenthash]` path strings (bodies never fetched).
- Wiring: `crawl::build_seed_revision` (one seed-only GET before the loop; per-request hot path
  byte-identical); stamped on `CrawlReport`/`AttackSurface` (`#[serde(default)]`); `revision_id`
  folded into `persist::config_hash` so a drifted revision ⇒ shipped fail-open re-crawl (no new
  persisted field). `--deployment-id` on `crawl` (`cli.rs`/`main.rs`).

## Control state vs actor overlay (`src/state.rs`, phase 29)
The milestone's **one** new semantic primitive. **New top-level module.**
- `ControlState { state_id: u64, target_revision, route_class, structure_signature, client_class,
  workflow_phase, confidence }` — actor-independent; `state_id = DefaultHasher(target_revision,
  route_class, structure_signature, client_class)`. `workflow_phase` always `None` (RT:MINOR-2).
- `ActorStateOverlay { state_id, principal, relation, role, tenant, visible_actions, visible_fields,
  observation_evidence }` — layers over a SHARED `state_id`. `observe(state, …)` takes the
  ControlState's `state_id` directly ⇒ **over-split impossible by construction**; owner+peer share one
  `state_id` ⇒ the v4 BOLA differential stays sound.
- Pure builders: `structure_signature(link_hrefs, forms)` (the EQUALITY-ONLY collapse key —
  `idor::normalize → surface::canonical → template|names`), `signature_for_page`, `route_class(url)`,
  `client_class(&Signals)` (6 tier flags → u8), `compute_state_id`. Serde persist-gated (no default
  serde edge). Collapse is a `HashMap<state_id, …>` — **never** τ-fuzzy (τ = content-similarity only).
- Wiring: `crawl.rs` coordinator-level `HashMap<u64, ControlState>` assigned at the `apply_esm_batch`
  barrier AFTER `sort_by(page_url)` (deterministic); restored from + checkpointed to persist.
  `persist.rs` **`SCHEMA_VERSION` 1→2**; `Checkpoint.control_states`/`ResumeState.control_states` (a
  v1 checkpoint fails open two ways). `RelationClass` gained gated serde here.

## Widened relational-authz matrix (`src/detect/idor.rs` extensions, phase 30)
The milestone DIFFERENTIATOR — v4's `cross_object_pass` gains `classify_relations` AFTER the peer
loop, reusing the v4 differential machinery **verbatim** (same owner+anon window reads, same
`reader_absent`/`looks_absent`/`all_mutually_similar`/`is_enforcement_signal`/τ guards, same single
reserved `EnumBudget`). No new send path, no gate-chain change.
- `RelationTrial { trial, control }` + `RelationTrials { cross_tenant, lower_role, revoked }` (all
  `None` ⇒ byte-identical v4); builder `IdorDetector::with_relations(RelationTrials)` (v4's
  `with_cross_object` untouched); each class capped at ONE trial + ONE control. Each trial/control
  window enumerated once (`enum_window_for`) and classified against ALL relations in a FIXED order.
- `classify_cross_tenant` (AUTHZ-01, CWE-639) — ctrlB2 tenant-noise subtraction;
  `SECURITY_BOUNDARY_VIOLATION_VALIDATED` only on the full conjunction (control + witness + ≥2
  namespaces via `TENANT_RE`/`tenant_namespaces` + trialB-sees/ctrlB2-doesn't); else capped /
  `SUSPICIOUS_ACCESS_DIFFERENTIAL`.
- `classify_bfla` (AUTHZ-02, CWE-285) — role-restriction witness fires ONLY on trialLow's own
  denials; no witness ⇒ suppress; ctrlLow2 confirms role-general.
- `classify_lifecycle` (AUTHZ-03, CWE-613) — off by default; needs revoked cred + revocation-took-
  effect control, else INCONCLUSIVE.
- Finding classes ride `Finding.kind` (`security_boundary_violation_validated` |
  `suspicious_access_differential`); axis/CWE/namespaces/witness/coverage-note in `evidence` (no new
  `Finding` field). `IdorDetector::coverage_status()` returns the complete 8-row §13.3 set in fixed
  order (RT:BLOCKER-2). CLI: 42 new `scan` flags (`--idor-trialb-*`/`--idor-ctrlb2-*`/
  `--idor-triallow-*`/`--idor-ctrllow2-*` + `--revoked-*` + per-identity relation attrs); reserved
  `EnumBudget` defaults to 2× `budget_max` when relations configured.

## Honest output, safety spec & determinism (phase 31 — OUT-08 rendering)
RENDERS + PROVES what P27–30 built (no new capability, no new crate; output is read-only).
- **Coverage rendering (`src/detect/mod.rs`, `src/detect/idor.rs`, `src/detect/sarif.rs`,
  `src/report.rs`, `src/main.rs`):** `coverage: Vec<RelationCoverage>` threaded onto `ScanReport`
  (serde-default, skip-if-empty) via a new `Detector::coverage()` trait method (default empty;
  `IdorDetector` overrides → `coverage_status()`); `run_scan` collects it. Rendered in JSON (nested
  array), NDJSON (`kind:"coverage"` per row via `ScanReport::write_ndjson`), and SARIF
  (`runs[0].properties["evocrawl/coverage"]`, pure `serde_json`). **Exactly 8 rows** in every format;
  `Privileged`+`Delegated` = `v5_not_assessed`; a non-exercised applicable relation =
  `capability_unavailable` (never omitted). Default (xss-only / no-relation) output byte-identical.
  New finding kinds render with correct kind/level/CWE.
- **Send-monopoly (`tests/sec_regression.rs`):** `review03_send_monopoly_no_direct_reqwest_in_detect`
  rewritten recursive + control-aware + genuinely **fireable** (mirrors the evo pattern) — covers
  idor.rs's widened matrix; harness.rs's `#[cfg(feature="test-bypass")]` `_bypass_direct_send` is the
  negative control that FIRES under `--features test-bypass`. `tests/sec06_isolation.rs` (new) proves
  each new identity (trialB/ctrlB2/trialLow/ctrlLow2/revoked) is origin-scoped. smtc Rust-sink=0
  (carried v4 limitation) — the cargo source-scan is the load-bearing gate.
- **Determinism (BUILD-10):** the existing suite already covers every new stochastic/ordered path;
  the one new ordered path (coverage rendering) gained `coverage_rendering_is_deterministic`.

## New v5 test surface
`tests/relation_model.rs` (byte-identical + classification, P27), `tests/idor_cli.rs` (+CLI accept/
reject), `tests/revision.rs` + `tests/revision_drift.rs` (P28, drift persist-gated), `tests/
state_model.rs` (P29, the 8 collapse/split/overlay invariants) + `tests/persist.rs` extensions
(control-state index round-trip, schema fail-open), `tests/authz_matrix.rs` (P30, FP-defeating
fixtures), `tests/output_coverage.rs` + `tests/sec06_isolation.rs` (P31, new).

## BUILD-09 release verification (phase 32)
`cargo tree -p evocrawl -e no-dev` (default + `--features persist`) confirms the v5 default graph
gained **no new crate** (persist still adds only `redb`, shipped v4); `scripts/banned-dep-gate.sh`
PASS + `--negative-control` FIRES on the persist/redb graph; `tests/banned_dep_gate.rs` green. The
default / `--features persist` / `evocrawl-sidecar` artifacts all build. The musl static-**LINK** +
`ldd`-clean + reproducible-artifact legs are **CI-ONLY** (the `x86_64-linux-musl` toolchain is absent
locally — the `cargo tree` triple-selection needs no toolchain and IS run) — marked so, never faked.

---

# v6.0 addendum — Protocol reconstruction (phases 33–39)
The `ProtocolAdapter` seam (§9.2): OpenAPI/REST, GraphQL, and WebSocket adapters recover surface the
BFS/JS crawler can't reach, behind an honest §9.3 capability lattice; every send rides the one Harness
chokepoint and each adapter is `proto-*`-gated so the default single-static-musl binary is
byte-unchanged. Added the gated JSON substrate that later injection/authvuln families reuse.
- **Key files:** `src/protocol/mod.rs` (the `ProtocolAdapter` trait + §9.3 registry),
  `src/protocol/capability.rs` (7-status lattice, no `NotPresent`), `src/protocol/openapi.rs`
  (`RestOperation`, oas3 import + producer→consumer edges), `src/protocol/graphql.rs`
  (`GraphQlOperation`, roll-your-own introspection), `src/protocol/ws.rs` (`WsAdapter` + gated
  `Harness::ws_send`). JSON door: `Harness::inject_json[_read][_metered]` + `Locus::JsonBody` in
  `src/detect/harness.rs`.
- **Test surface:** `tests/protocol_capability.rs`, `openapi_adapter.rs`, `openapi_integration.rs`,
  `graphql_adapter.rs`, `graphql_integration.rs`, `ws_integration.rs`, `protocol_json_door.rs`,
  `protocol_output.rs`. Default 342 / `proto-ws` 360 / full proto 386.

---

# v7.0 addendum — Injection oracle suite (phases 40–45)
Seven per-class in-band black-box oracles (SSTI, reflected cmdi, open redirect, path-traversal/LFI,
SQLi error+boolean, NoSQLi, header/host) over HTTP + the v6-recovered surface, reusing the v2 detect
engine + the one gated Harness. `inject` feature; `CapabilityStatus` relocated to `src/capability.rs`
under `cfg(any(proto,inject))`; cmdi + header/host ship `Degraded`. Blind/OOB deferred to v8.
- **Key files:** `src/detect/ssti.rs`, `src/detect/cmdi.rs`, `src/detect/open_redirect.rs`,
  `src/detect/path_traversal.rs`, `src/detect/sqli.rs`, `src/detect/nosqli.rs`,
  `src/detect/header_injection.rs`; the `Locus::Header` arm in `src/detect/harness.rs`;
  `src/capability.rs`.
- **Test surface:** `tests/inject_scaffold.rs`, `inject_reflection.rs`, `inject_traversal_redirect.rs`,
  `inject_differential.rs`, `inject_header_host.rs`, `inject_output.rs`, `inject_cfg_coverage.rs`.
  Default 346 / `inject` 424 / `inject,proto` 437.

---

# v8.0 addendum — OAST & blind/out-of-band injection (phases 46–52)
The blind/OOB families v7 deferred: time-based blind SQLi + cmdi (collaborator-free, over an injectable
`Clock`), OOB-callback blind SQLi + cmdi, SSRF, OOB XXE, RFI — confirmed via an opt-in
attacker-controlled collaborator (external interactsh/Burp client + a feature-gated capture-only
listener, both off the default binary). Deferred-confirmation spine: mint → plant-through-harness →
drain-correlate.
- **Key files (`src/oast/`, oast-gated):** `mod.rs` (`Collaborator` trait, `MintedToken`), `pending.rs`
  (`PendingRegistry` + `drain_and_correlate`), `drain.rs`, `clock.rs` (injectable `Clock`), `timing.rs`
  (statistical timing contract), `interactsh.rs` (RSA-OAEP + AES-256-CTR, `oast-interactsh`),
  `listener.rs` (built-in DNS/HTTP, `oast-listener`), `mock.rs`. Oracles: `src/detect/blind_time.rs`,
  `src/detect/blind_oob.rs` (`OobDetector`: SSRF/XXE via `cfg(oast) Locus::XmlBody`/RFI).
- **Test surface:** `tests/oast_scaffold.rs`, `blind_time.rs`, `blind_oob.rs`, `ssrf.rs`, `xxe_rfi.rs`,
  `oast_listener.rs`, `oast_cfg_coverage.rs`, `oast_send_monopoly.rs`. Default 352 / `oast` 475 /
  `oast-interactsh,oast-listener` 483.

---

# v9.0 addendum — Auth & session-integrity vulnerability families (phases 53–59)
Six auth/session `Detector`s — CORS, CSRF, session fixation, OAuth2-flow abuse, JWT abuse,
mass-assignment — over HTTP + the v6 surface, reusing the v2 engine, the one Harness, the v5 relational
identities, and the shipped login flows. `authvuln` feature (inject+proto+base64/cookie/sha2, zero new
crate); read-safe, credential-clean; the JWT weak-secret crack rides `ring::hmac`.
- **Key files (`src/detect/authvuln/`):** `mod.rs`, `cors.rs`, `csrf.rs`, `session_fixation.rs`,
  `oauth.rs`, `jwt.rs`, `mass_assignment.rs`, `budget.rs`, `coverage.rs`, `reserved.rs`. The
  `retain_headers` CORS additive + the cfg-gated JWT baseline-token accessor thread through the
  harness/login seam.
- **Test surface:** `tests/authvuln_scaffold.rs`, `authvuln_families.rs`, `authvuln_session.rs`,
  `authvuln_oauth.rs`, `authvuln_jwt.rs`, `authvuln_massassign.rs`, `authvuln_output.rs`,
  `authvuln_cfg_coverage.rs`, `authvuln_send_monopoly.rs`. Default 357 / `authvuln` 490.

---

# v10.0 addendum — New protocol families (phases 60–64)
SOAP/WSDL + gRPC-Web + AsyncAPI as feature-gated `ProtocolAdapter`s over the v6 §9.2 contract, through
the generic `Locus::ProtoBody` door (`Harness::inject_proto`); each family off-by-default `proto-*` with
≤1 optional pure-Rust banned-class-clean crate; honest per-binding coverage.
- **Key files:** `src/protocol/soap.rs` (WSDL 1.1/2.0 via quick-xml events only, XXE-safe by
  construction), `src/protocol/grpcweb.rs` (hand-rolled bounds-checked frame codec, NO protobuf crate;
  `grpc-web-text` forced; import Degraded), `src/protocol/asyncapi.rs` (2.6 + 3.0 via serde_norway, ws
  exercised through the reused `ws_send` door). New optional crates: quick-xml, serde_norway (both off
  the default graph).
- **Test surface:** `tests/soap_integration.rs`, `grpcweb_integration.rs`, `asyncapi_integration.rs`,
  `v10_parse_safety.rs` (hostile-bytes), `v10_cfg_coverage.rs`. Default 360 / `proto-asyncapi` 391 /
  trio 409.

---

# v11.0 addendum — Typed-invariant business-logic detection (phases 65–69)
Business-logic typed-invariant `Detector`s — numeric bounds, non-negative money/quantity,
enum/role-gated fields, cross-field consistency — declared via `--invariants` or derived from recovered
OpenAPI/SOAP schemas, checked by differential probes over HTTP + the v6/v10 surface. `bizlogic =
["inject","proto","proto-openapi","proto-soap"]` (feature-composition only, zero new crate);
CWE-20/1284/681 (never CWE-840).
- **Key files (`src/detect/bizlogic/`):** `mod.rs`, `invariants.rs` (`--invariants` JSON + OpenAPI facet
  + WSDL `xs:restriction` sourcing), `probe.rs` (`differential_probe` 4-way acceptance matrix),
  `dec.rs` (exact-decimal), `numeric_bounds.rs`, `non_negative.rs`, `enum_role.rs` (v5 identity
  differential), `cross_field.rs` (solver-free typed-AST eval, i128-exact), `budget.rs`, `coverage.rs`,
  `reserved.rs`.
- **Test surface:** `tests/bizlogic_declarations.rs`, `bizlogic_sourcing_honesty.rs`,
  `bizlogic_numeric_bounds.rs`, `bizlogic_non_negative.rs`, `bizlogic_enum_role.rs`,
  `bizlogic_cross_field.rs`, `bizlogic_output.rs`, `bizlogic_send_monopoly.rs`,
  `bizlogic_cfg_coverage.rs`, `openapi_invariants.rs`, `soap_invariants.rs`. Default 363 / `bizlogic`
  590.

---

# v12.0 addendum — Multi-step business-logic: workflow bypass + source-to-sink chains (phases 70–73)
Two state-aware families — workflow bypass (step skip/replay/reorder, CWE-841/837) and source-to-sink
chains (stored input reaching non-XSS sinks on a later request, CWE-89/78/918/601/639) — over HTTP +
the v6/v10/v11 surface, reusing the v5 identities + `ControlState`, the v2 stored-plant→observe
discipline, and the v8 `MintedToken`/`PendingRegistry` correlation. `multistep = ["bizlogic","authvuln"]`
(feature-composition only, zero new dep). Race/TOCTOU explicitly OUT; CWE-840 PROHIBITED.
- **Key files (`src/detect/multistep/`):** `mod.rs`, `flows.rs` (`--flows` `DeclaredFlow` parser),
  `workflow.rs` (`WorkflowBypassDetector`), `chain.rs` (`ChainDetector` by `ChainClass`;
  `TaintGen::next_marker` plant → `Harness::observe` → `TaintChainRegistry`), `budget.rs`,
  `coverage.rs`, `reserved.rs`. The `Harness::replay_flow` orchestrator door +
  `drain_and_correlate_chains` (synchronous sibling to `oast/pending.rs`).
- **Test surface:** `tests/multistep_foundation.rs`, `multistep_workflow.rs`, `multistep_chain.rs`,
  `multistep_output.rs`, `multistep_send_monopoly.rs`, `multistep_cfg_coverage.rs`. Default 367 /
  `multistep` 702.
---

# v13.0 addendum — Evolutionary API/schema operation discovery (`src/evo/discover.rs`, phases 74–79)

> Map note: the v6–v12 addenda above resolved a pre-existing map gap (debt D-3, v13.0). This
> addendum covers only the v13.0 discovery subsystem; `docs/ARCHITECTURE.md` carries the full v6–v13
> sections. HEAD `3b688b9`.

## One-paragraph orientation
v13.0 closes the feedback loop between the v3 evolutionary search module (ESM, `src/evo/`) and the
v6+ protocol-recovery adapters (`src/protocol/`): the GA no longer just fuzzes a known surface — it
**discovers new operations/schemas** by evolving against a recovered protocol surface and feeding
confirmed discoveries back into the frontier. Everything is behind the off-by-default
`discover = ["proto-openapi","proto-graphql","proto-ws"]` feature (composition-only, **zero new
crates**); the default single-static-musl binary is byte-unchanged (`cargo tree -e no-dev` sha256
`a7753795…`).

## The discovery subsystem (`src/evo/discover.rs`, discover-gated)
- **Substrate (P74):** `Action::Invoke` (submit-class gene; op-ref `"op:<adapter>:<op-id>"` +
  JSON bindings), `SequenceOutcome` discovery fields (`recovered_ops`/`inferred_schemas`/
  `correlated_links`, serde-neutral by default), `DiscoveryProvenance` (SOURCING axis; NO
  `TraceInferred`), and the `OpRevealMap` trait (`NoOpRevealMap`/`StaticOpRevealMap`/
  `ObservedOpRevealMap`) + `dependency_ordered_op` (producer-before-consumer emission).
- **Engine (P75):** the pure schema-inference surface — `detect_type` (hand-rolled uuid/email/ipv4/
  int/string lattice, NO grammar crate), `extract_fields`/`merge_observation`/`freeze_schema`
  (order-preserving diff/merge; ghost-param retained), `resolve_conflict` (RT-06: stricter type wins
  + `conflicted:true`), and `correlate_observations` (RESTler-style producer→consumer `EffectLink`
  inference via run-scoped sentinel match). Per-adapter `normalize`/`correlate`/`synthesize`
  overrides on openapi/graphql/ws.
- **Active probe (P76):** `discover_active` orchestration + `DiscoveryBudget` (reserved partition
  wrapping `EnumBudget`, spent at the metered door via `execute_for_discovery` — NEVER the shared
  detect budget), `classify_probe` (RFC 7231 safe-methods; mutating ⇒ `PolicyBlocked` pre-fire),
  `reachability_verdict` (K=3, ≥2-of-3 identical high-entropy echo ⇒ `Confirmed`), and
  `mint_discriminator_token` (run-scoped, from the shipped `TaintGen`). `DiscoveryEvidence`
  (EVIDENCE-STATUS axis; NO `TraceInferred`).
- **Loop closure (P77, HIGH-risk):** `ObservedOpRevealMap` + a cfg-gated op-level pass in
  `Engine::run` (`src/evo/mod.rs`): recovered ops feed the next generation's candidate pool as
  Invoke genes with identifier-scoped dependency ordering. RT-01 dimension preservation
  (one producer → multiple identifier-scoped edges). Default path byte-unchanged.
- **Fitness (P78):** `w_discover` — a NEW cfg-gated `Weights` dimension (RT-14 isolatable, NOT a
  tightening of `w_surface`/`w_state`) rewarding ONLY calibrated (canary-witnessed) discovery; the
  v3 calibration gate extends to discovery signals (uncalibrated ⇒ `Degraded`, no false Firm). The
  pre-registered ablation (N=8 planted ops, ≥4 delta, single reading) reads delta=6.
- **Honest output (P79):** `ScanReport` discovery carriers (`discovered_operations`/
  `discovery_links`/`discovery_coverage`, all `#[cfg(feature="discover")]`+serde-neutral) render
  across JSON/NDJSON/SARIF with the two honesty axes SEPARATE; ghost-ops retained `Unconfirmed`;
  `discovery_coverage_table()` spans every §9.3 status. Discovered ops are SURFACE facts, never
  SARIF results.

## Send-monopoly + safety (unchanged invariants, re-verified)
Every discovery send rides the shipped adapter→`Harness` doors (`replay_as[_metered]`/
`inject_json_read[_metered]`/`ws_send`) — NO new send-class, NO new `Harness` door. The
`sec_regression` monopoly scan covers `src/evo/**` (incl. `discover.rs`); the
`_discover_bypass_direct_send` control fires under `discover,test-bypass`. Non-idempotent probes are
`PolicyBlocked` (DISCOVER-07 + the harness `DESTRUCTIVE_METHODS` gate, `--allow-destructive`).

## v13 test surface
`tests/discover_substrate.rs` (P74), `tests/discover_engine.rs` (P75), `tests/discover_active.rs`
(P76), `tests/discover_loop.rs` (P77), `tests/discover_ablation.rs` (P78), `tests/discover_output.rs`
(P79 OUT-16/SEC-15), `tests/discover_cfg_coverage.rs` (nm cfg-coverage 2/2, runs on default),
`tests/banned_dep_gate.rs` (grammar-generator block + discover zero-crate-delta). Default 370 /
`--features discover` 528 / `persist,discover` 539.

---

# v14.0 addendum — Race / TOCTOU business-logic detection (`src/detect/race/`, phases 80–83)

> Map note: this addendum covers only the v14.0 race subsystem; `docs/ARCHITECTURE.md` (§ "v14.0 —
> Race / TOCTOU business-logic detection") + `README.md` carry the full prose section. HEAD
> `fff4bf7`. Harness self-audit (`anvil-cc self-audit`) at close: **clean** — 0 probes, 0 findings
> (the evocrawl repo is a product tree, not an anvil deployed/source substrate, so the harness
> battery finds nothing applicable to probe; no harness rot).

## One-paragraph orientation
v14.0 lands the last business-logic oracle: concurrent-request **race / TOCTOU** detection. The GA
and every prior family fuzzed a surface one request at a time; race issues **K concurrent** sends and
decides on the accepted-count differential. Everything is behind the off-by-default `race =
["inject"]` feature (composition-only, **zero new crates** — `futures::future::join_all` is already a
direct+default dep; `RACE_EXTRA_BANNED` in `banned-dep-gate.sh` additionally forbids `h2`, keeping
HTTP/2 off the table by construction). Every v14 line in an always-compiled file is wholly
`#[cfg(feature = "race")]`-gated, so the default single-static-musl binary compiles/links NONE of it
(nm cfg-coverage gate `tests/race_cfg_coverage.rs` + no-always-compiled-source-diff guard;
`cargo tree -e no-dev` default graph byte-identical to v13, sha256 `a7753795…`). Test baseline after
v14: **default 375 / `--features race` 520 / `race,proto` 539**, all 0-fail (`cargo check --features
race` clean at HEAD).

## The race subsystem (`src/detect/race/**`, race-gated — parent `pub mod race` in `detect/mod.rs`)
The whole tree lives INSIDE the `detect::` send-monopoly scope, so the recursive `sec_regression.rs`
source-scan covers it path-aware; the concurrent burst primitive itself lives in `harness.rs` (below).
- `contract.rs` — the PURE differential decision (RACE-02; mirrors `oast::timing`): `Outcome{accepted}`,
  `RaceContract{margin≥1, min_rounds≥2}::verdict` + `duplicate_verdict` → the **distinct**
  `RaceVerdict::{Firm, Tentative, NotObserved}` enum (deliberately NOT `findings::Confidence`;
  `NotObserved` = "no finding emitted", ≠ clean). Firm iff the over-limit / duplicate-id anomaly
  recurs in ≥ `min_rounds` of the N rounds; a single anomalous batch is Tentative. Wall-clock-free
  (MI-3), unit-tested on synthetic vectors (BUILD-28 determinism spine).
- `candidate.rs` — the RACE-05 candidate-exclusion FP spine: `EndpointTraits{method, append_only,
  distinct_record_keyed}` + `is_race_candidate` drops read-only/idempotent safe methods
  (`GET/HEAD/OPTIONS/TRACE`), append-only, and distinct-record-keyed endpoints (constraint 5(a),
  "predict collisions first"). `append_only`/`distinct_record_keyed` come from spec/declared traits,
  never inferred from a live response (anti-inference, mirrors v11/v12).
- `budget.rs` — reserved per-family BURST partition (MI-4 non-starvation; mirrors `multistep::budget`):
  `RACE_FAMILIES` (`["race-limit-overrun","race-duplicate-resource"]`), `RaceFamilyPartition{burst:
  EnumBudget}`, `RaceBudgets`, `DEFAULT_PER_FAMILY_BURST = 256`. `Harness::race_burst` meters this
  partition — NEVER `ScanConfig::budget` — so a burst cannot starve the XSS/IDOR/injection/etc oracles.
  Distinctive symbol names so the `nm` cfg-coverage gate can match a race-only symbol absent from the
  default rlib.
- `knobs.rs` — `RaceKnobs{k, rounds, margin, warm}` + `RaceKnobs::clamped` applying the RACE-06 honesty
  clamps: `k` HARD-CAPPED at `RACE_K_CAP = 30`, `rounds` FLOORED at `RACE_ROUNDS_FLOOR = 2`, `margin`
  floored at 1. `warm = DEFAULT_RACE_WARM = 2` (connection-warming count, FP-mode c — not a CLI knob).
  Defaults `k=8`, `rounds=3`, `margin=1`.
- `redact.rs` — before/after-diff evidence scrubber (MA-5 credential/PII hygiene): the oracle's
  `Finding.evidence` may quote a response-body slice; `ReproducibleRequest` only scrubs REQUEST
  headers, so `redact_evidence` scrubs Set-Cookie/session/token/csrf/auth/password/secret/api-key/
  Bearer/email substrings (case-insensitive) and bounds the snippet to `EVIDENCE_MAX = 200`. Applied
  to EVERY body snippet before it enters evidence (landed with the first emitting oracle, P81).
- `coverage.rs` — reuses the shipped `inject::coverage::FamilyCoverage` row + the §9.3
  `capability::CapabilityStatus` lattice + shared `honest_status` VERBATIM (no new status; mirrors
  `multistep::coverage`). `race_burst_degraded(identity_count, k, rate_limited)` keys `Degraded` ONLY
  on OBSERVABLE proxies — `< K` supplied identities (shared-identity/session-lock false-negative risk)
  or a live `--rate-limit` spacing the burst (MA-2). The actual distinct-connection count is declared
  **non-observable** (reqwest exposes no connection-reuse introspection) and is NEVER a status trigger.
- `limit_overrun.rs` — the **`race-limit-overrun`** firing oracle (RACE-03, **CWE-367** TOCTOU;
  `FAMILY_LIMIT_OVERRUN`). Coupon/voucher reuse, redeem-once-twice, double-spend, rate-limit bypass:
  warm → spaced sequential baseline (establishes the enforced limit) → `--race-rounds` burst rounds
  via `Harness::race_burst` → the pure `RaceContract::verdict`. The redeem token rides a
  `Locus::FormField` (genuine POST body); `_evo_rv` is a benign rendezvous-cohort hint the VERDICT
  never reads. `RaceLimitOverrunDetector::new(RaceKnobs, identities)`.
- `duplicate_resource.rs` — the **`race-duplicate-resource`** firing oracle (RACE-04, **CWE-362**
  shared-resource-improper-sync; `FAMILY_DUPLICATE_RESOURCE`) + the Declared-only balance-TOCTOU leg.
  Firm leg: baseline (unique id per request) → burst → `duplicate_verdict` (colliding ids ⇒ Firm).
  Balance leg (**`#[cfg(feature = "proto")]`**, Tentative-only, anti-inference): reads a Declared
  numeric-bounds ceiling from the v11 `--invariants` carrier (`AttackSurface::declared_invariants`,
  `InvariantSource::Declared` only — no parallel flag); a concurrent over-draw ⇒ Tentative. WITHOUT a
  Declared source the leg is never emitted (`balance_decls` empty). Under bare `race` the leg is
  dormant. `RaceDuplicateResourceDetector::new(RaceKnobs, identities)`.
- `reserved.rs` — `RaceDetector` (honest-`Unavailable` reserved-name detector for both families,
  landed P80 before the real oracles), `reserved_detectors()` (empty after P82), `RACE_FAMILY_CWES`.
- `mod.rs` — re-exports the above; hosts `#[cfg(feature = "test-bypass")] _race_bypass_direct_send`
  (SEC-16 grandchild negative control proving the recursive scan reaches `src/detect/race/`).

## `Harness::race_burst` (`src/detect/harness.rs`, race-gated) — RACE-01
The ONE new concurrent primitive, in the sanctioned sender. `race_burst(&self, identities, candidate,
payload, k, warm, race_budget: &EnumBudget) -> Vec<RaceResponse>`:
- Drives K borrows of `&self` through `futures::future::join_all`, each routing through the EXISTING
  private `inject_as_gated` chain (scope → method → destructive → budget → rate → send) — **no new
  egress door, no new send-class** (the concurrent sibling of v12's `replay_flow`; sequential →
  `join_all`). No task spawn, no `'static` requirement.
- K distribute **round-robin** over the supplied slice (≥2 identities ⇒ distinct `auth_ctx`/cookie
  jars, FORK 2 Option A, defeats per-session serialization false-negatives, MA-3); empty slice ⇒
  `self.identity` (single-identity burst — caller flags `Degraded`).
- Both the burst AND the `warm` connection-warming GET reads meter the reserved `race_budget`
  partition at gate 4 (never `ScanConfig::budget`). Warming stops neutrally on `BudgetExhausted`.
- Method-gated (gate 2): a destructive POST is `MethodDenied` (no send, budget intact) unless
  `--allow-destructive` ⇒ the burst is `PolicyBlocked`, never a false clean (MI-2).
- `RaceResponse{started: Instant, identity_label, result}` — the `Instant` is runtime EVIDENCE only,
  NEVER fed to the pure verdict (MI-3), so no default-gate test depends on wall-clock timing.
- `#[cfg(feature = "test-bypass")]` constructs a bare `reqwest::Client` in-body so the NEW
  `race_burst`-body-scoped assertion in `sec_regression.rs` (the only guard on this `harness.rs`-exempt
  method, MA-1) FIRES under `--features test-bypass`, proving it is not vacuous.

## Feature, CLI, and how race composes
- **Feature (`Cargo.toml`):** `race = ["inject"]` — pulls `inject` ONLY (Locus::Header + per-family
  coverage/budget substrate + the §9.3 capability lattice). No `race,multistep` leg (CWE-841 scoped
  OUT, FORK 3). Zero new dep declarations, zero new crates in ANY graph.
- **CLI (`src/cli.rs`, `Command::Scan`, all `#[cfg(feature = "race")]`):** `--race-k` (default 8, cap
  30), `--race-rounds` (default 3, floor 2), `--race-margin` (default 1). Destructive-gating reuses the
  EXISTING `--allow-destructive` (else the burst is `PolicyBlocked`); a non-trivial `--rate-limit` ⇒
  `Degraded`. No new global flags.
- **Wiring (`src/main.rs`, `Command::Scan` arm, race-gated):** collects the v5 relational identities
  (`identity` + `idor_second` + `idor_userc`) into `race_identities` for the round-robin burst BEFORE
  they are consumed; builds `RaceKnobs::clamped(race_k, race_rounds, race_margin)`; registers
  `RaceLimitOverrunDetector` + `RaceDuplicateResourceDetector` (both default-on-`race`, `--scan`
  narrows) alongside the XSS/IDOR/inject/etc detectors; `reserved_detectors()` (empty post-P82) is
  registered for completeness. Race reuses the v2 `Detector`/`run_scan` engine, the v5 identities, and
  the one gated `Harness` unchanged — it adds a family + one concurrent send primitive, not a new
  engine or a new egress.
- **Output:** both families always render a §9.3 `FamilyCoverage` row via `honest_status` on the
  `ScanReport` coverage table across JSON, NDJSON (`kind:"family_coverage"`), and SARIF
  (`runs[0].properties["evocrawl/family_coverage"]`); SARIF rules auto-derive from `kind` + CWE
  (CWE-362/367 only — never CWE-840, never CWE-841). Default (race-off) output byte-identical.

## Send-monopoly + safety (unchanged invariants, re-verified)
Every race send rides `Harness::race_burst` → the private `inject_as_gated` chain — no new send-class,
no new door. `sec_regression.rs`'s recursive monopoly scan covers `src/detect/race/**` path-aware;
`_race_bypass_direct_send` (mod.rs) + the `race_burst`-body construction fire under
`race,test-bypass`. `banned-dep-gate.sh` asserts the `--features race` and `--features race,proto`
graphs carry no banned CLASS and none of `h2`/`tonic`/`prost`/`protoc`/`libxml`/`serde_yaml`/`aws-lc`
(`RACE_EXTRA_BANNED`, with a `race_synthetic_control` firing control on a fabricated h2/tonic/prost
line); NO `race,multistep` graph (FORK 3).

## v14 test surface
`tests/race_burst.rs` (RACE-01 concurrent primitive + gate chain), `tests/race_limit_overrun.rs`
(P81 CWE-367 oracle), `tests/race_duplicate_resource.rs` (P82 CWE-362 oracle + Declared balance leg),
`tests/race_output.rs` (JSON/NDJSON/SARIF §9.3 round-trip), `tests/race_cfg_coverage.rs` (nm
cfg-coverage — default rlib carries no race symbol), plus the `race_burst`-body + grandchild
send-monopoly controls in `tests/sec_regression.rs`. Default 375 / `race` 520 / `race,proto` 539.

---

# v17.0 addendum — gRPC-Web reflection & schema-aware BOLA/IDOR (`src/protocol/grpcweb_reflect.rs`, `src/detect/grpcweb_oracle.rs`, phases 96–100)

> Map note: this addendum covers only the v17.0 gRPC-Web reflection subsystem; `docs/ARCHITECTURE.md`
> (§ "v17.0 — gRPC-Web reflection & schema-aware BOLA/IDOR") carries the full prose section. HEAD
> `d898cf3`.

## One-paragraph orientation
v17.0 lifts the gRPC-Web adapter above its v10 observe-only `Degraded` ceiling by recovering the
protobuf message **schema** at runtime via gRPC **server reflection** — read-safe, grpc-web-text,
through the ONE gated door — then a pure-Rust `prost-reflect` **runtime** `DescriptorPool` decode
(NO protoc/prost-build/tonic/codegen). With a real `MessageDescriptor` in hand, a schema-aware
cross-tenant BOLA/IDOR oracle turns the adapter to an honest `Supported`. Everything is behind the
off-by-default `proto-grpcweb-reflect = ["proto-grpcweb", "dep:prost", "dep:prost-reflect"]` feature
(`Cargo.toml:192`). This IS the milestone that adds new crates (`prost`/`prost-reflect`/`prost-types`/
`prost-derive`/`itertools`), but ONLY in the reflect graph — the default single-static-musl binary is
byte-unchanged (`cargo tree -e no-dev` sha256 `a7753795…`; nm cfg-coverage 4/4). FORK 1 = Option A:
only a **grpc-go-class** permissive wrapper yields a pool; Envoy/grpcwebproxy/traefik/reflection-off/
non-grpc-go stay `Degraded` by construction; no native-h2 client; `no_smuggle` intact.

## The reflect codec + runtime decode (`src/protocol/grpcweb_reflect.rs`, reflect-gated)
A hand-rolled, **bounds-checked, panic-free, skip-unknown** protobuf wire codec for the reflection
messages + a NO-codegen `prost-reflect` decode. Pure — the ONLY egress is the caller routing through
the gated door. Ingests ATTACKER-CONTROLLED reflection responses ⇒ every miss is `None` (fail-safe
`Degraded`), never a panic, never a partial-fabricated descriptor.
- **Encode:** `encode_server_reflection_request_bytes` (`:118`) builds the minimal
  `ServerReflectionRequest` (`list_services:"*"` / `file_containing_symbol:<pkg.Service>`) from raw
  field tags (`:47-65`); `encode_server_reflection_request` (`:135`) wraps it in the EXISTING
  `GrpcWebAdapter::encode_text_frame` (`grpcweb.rs:100`, base64 `-text`, `0x00` data-frame flag) — no
  new frame codec. `put_varint`/`put_len_field` are the panic-free LEB128 writers.
- **Decode (bounds-checked walk):** `read_varint` (`:144`, `None` on truncated/>10-byte),
  `read_len_payload` (`:163`, `None` if declared length runs past the buffer), `skip_field` (`:177`,
  forward-compat unknown-field skip; groups/wire-3-4 ⇒ malformed `None`), `read_tag` (`:211`).
  `decode_server_reflection_response` (`:224`) is the top walk → `decode_file_descriptor_response`
  (`:252`, repeated `FileDescriptorProto` bytes) / `decode_list_service_response` (`:268`) /
  `decode_error_response` (`:300`, `error_code=12` ⇒ UNIMPLEMENTED).
- **Runtime decode (GRPCWEB-07, NO codegen):** `descriptor_pool_from_files` (`:326`) re-frames the
  extracted per-file descriptors into a `FileDescriptorSet` wire and hands it to
  `DescriptorPool::decode`; `resolve_message` (`:340`), `decode_message` (`:346`,
  `DynamicMessage::decode(...).ok()` — decode miss ⇒ `None`).
- **Schema discovery, NAMES+TYPES only (GRPCWEB-08, SEC-02 begins here):** `ReflectedService` (`:356`,
  service name + `Arc`-backed pool, cached on the adapter); `method_io_schema` (`:372`) serializes a
  method's input+output field NAMES + protobuf TYPE labels as an `InferredSchema` JSON string —
  **never touches a message body**, so no decoded value can enter the schema; `kind_label` (`:391`)
  labels message/enum fields by TYPE fqn (`message:<fqn>`/`enum:<fqn>`), never a value.

## The read-classified door (`src/detect/harness.rs`, reflect-gated) — the send-monopoly extension
`Harness::inject_proto_read` (`:669`) is a NEW gated door mirroring `inject_json_read`: it builds the
IDENTICAL `Locus::ProtoBody` candidate (same allowlisted header set via `allowlist_proto_headers`
`:1755`, same content-type) and routes through the SAME private `inject_as_gated` chain with
`enforce_method_gate = false` (`:695`) — **gate 2 (destructive-method) SKIPPED**, gates 1/3/4/5
(scope/destructive-URL/budget/rate) + the sole `identity.auth_ctx.send()` ALL kept — because a
`ServerReflectionRequest` is a READ the protocol overloads onto a POST body. NO new client, NO 2nd
egress, NO `te:trailers`. The destructive exercise instead rides the EXISTING `inject_proto` (`:636`,
gate 2 enforced ⇒ `PolicyBlocked` without `--allow-destructive`). A `#[cfg(feature="test-bypass")]`
in-body `reqwest::Client::new()` (`:682`) makes the door-body-scoped `sec_regression.rs` scan FIRE
(harness.rs is scan-exempt).

## Reflection recon + schema-aware exercise (`src/protocol/grpcweb.rs`, reflect-gated)
- **Recon (GRPCWEB-05, read-safe):** `reflect_service` (`:316`) issues a `file_containing_symbol`
  query to `<authority>/grpc.reflection.{v1,v1alpha}.ServerReflection/ServerReflectionInfo`
  (`reflection_url` `:341`; v1→v1alpha fallback ONLY on UNIMPLEMENTED) through `inject_proto_read`
  and builds a NO-codegen pool. `reflect_query` (`:352`) reads `grpc-status` from the body TRAILER
  frame OR the retained trailers-only header, strips the DATA frame, decodes via the P96 seed.
  Returns `None` on ANY of {gate-deny, transport error, empty reply, spec-compliant grpc-web wall,
  non-grpc-go, decode miss} — the honest fail-safe (FORK 1 Option A). `enrich_surface_reflect`
  (`:409`) drives recon over every discovered endpoint, lifting the RUNTIME per-endpoint
  `schema_coverage` `degraded → supported` (one recon per distinct service) — the **STATIC**
  `report_capability` `import` row (`:588`) stays `Degraded`.
- **Message synthesis (GRPCWEB-09):** `synthesize_frame` (`:551`, discover-gated) is the ONLY
  message-body builder — sets each `bindings` field on a fresh `DynamicMessage` from the INPUT
  descriptor and re-encodes; reused by BOTH the trait `synthesize` (`:683`) and the BOLA oracle so
  the peer-identity message is byte-identical. `input_descriptor`/`output_descriptor` (`:537`).
- **Destructive exercise:** the trait `execute` (`:705`) sends a synthesized message through the
  EXISTING gated `inject_proto` (destructive-gated) and folds the reply into ONE observation; a
  gate-denied/failed send ⇒ EMPTY (no fabricated observation). `report_capability` (`:575`):
  `discover` Supported / `import` Degraded / `execute` Supported / `mutate` PolicyBlocked.
- **Names-only correlate (GRPCWEB-11):** `correlate` dispatch (`:663`) picks
  `grpcweb_correlate_with_pools` (`:858`) under reflect else the empty `grpcweb_correlate` (`:843`).
  The pooled version emits `EffectLink { producer, consumer, identifier }` where a PRODUCER (OUTPUT)
  field NAME of op A equals a CONSUMER (INPUT) field NAME of op B; the producer set is refined to
  fields actually PRESENT in a decoded response (`decoded_present_output_names` `:910` — the decoded
  VALUE is read ONLY to test presence, NEVER emitted; SEC-02). `identifier` is the shared NAME only.
  BTreeSet-deduped + deterministically sorted.

## The Scan-path BOLA/IDOR oracle (`src/detect/grpcweb_oracle.rs`, `all(reflect, discover)`-gated) — the honest `Supported`
A schema-aware cross-tenant BOLA/IDOR oracle (`Command::Scan` detect path, where the recovered pools,
the operator 2nd identity `trialB`, and the gated `inject_proto` door coexist — the evo op-loop has
none of these). Reuses ONLY the v5 cross-tenant METHODOLOGY (`RelationTrials.cross_tenant` = `trialB`
+ `ctrlB2` noise-subtraction, mirroring `idor::classify_cross_tenant`), NOT the GET-URL machinery.
- `run` (`:69`) → `scan_endpoint` (`:89`) per reflection-covered endpoint: `pick_id_field` (`:167`,
  first scalar field whose name contains `id`, else first scalar) → `synthesize_frame` a
  peer-identity message over the bounded deterministic `ID_WINDOW = &[1, 2]` (`:48`, RNG-free ⇒
  seed-reproducible) → `probe` (`:202`) sends under owner/`trialB`/`ctrlB2` through the gated
  destructive `inject_proto` → `decode_data_frame` (`:252`) against the OUTPUT descriptor →
  `classify` (`:292`).
- **Fires ONLY on a decoded cross-tenant witness:** owner OK + `trialB` OK + schema-typed ID-field
  match (`read_field_string` `:267`, transient) + byte-identical distinct-tenant data
  (`same_object` `:283`), with `ctrlB2` subtraction (`ctrlB2` also sees it ⇒ globally-shared ⇒
  suppress). A `PERMISSION_DENIED` / identical-across-all-tenants response does NOT fire (the firing
  negative control). `OracleStatus` (`:34`): fired hit ⇒ `Supported`; applicable-no-hit ⇒
  `NotObserved`; gate-denied send ⇒ `PolicyBlocked`; uncovered/undecodable ⇒ `Degraded`.
- **SEC-02 (decoded VALUE redaction):** every VALUE-bearing field on `Probe` (`:50`) is transient
  (read for the comparison, dropped with the struct); the emitted `Finding` cites ONLY field NAMES +
  protobuf TYPE labels (`kind_type_label` `:185`) + `grpc-status` + a boolean cross-tenant verdict —
  no decoded value reaches a `Finding`, a log, or output. The module constructs no client.
- Wired in `src/main.rs:798` (Scan arm), folding fired findings into the report after `run_scan`.

## `Locus::ProtoBody` made ID-bearing + the two capability axes
- `Locus::ProtoBody` (`src/detect/candidate.rs:60`, `any(proto-soap,proto-grpcweb)`-gated) gained a
  `field_path: Vec<u32>` locator; `key()` (`:82`) keys on `pb:<content_type>[:<field_path>]`.
  `idor.rs` treats it as ID-bearing: `locus_value`/`rebuild` arms (`idor.rs:1382`/`:1444`) + the
  `"proto_body"` locus tag (`idor.rs:332`).
- **Static vs runtime capability axes (§9.3):** the STATIC per-adapter `adapter_capabilities` table
  (`import` Degraded, unchanged) is rendered SEPARATELY from the RUNTIME per-endpoint
  `schema_coverage` axis. `GrpcWebEndpoint.schema_coverage` (`src/surface.rs:307`) lifts
  `degraded → supported` after a successful reflection; `sarif.rs:217-228` emits it as its OWN
  run-level PropertyBag `evocrawl/grpcweb_runtime_status`, DISTINCT from `evocrawl/adapter_capabilities`
  — findings stay `results`, the two capability axes stay separate. Both PropertyBags are added only
  when non-empty ⇒ byte-identical output for a run with no gRPC-Web surface.

## Send-monopoly + safety (unchanged invariants, re-verified)
ONE gated send door: all egress rides `Harness::inject_proto_read` (read-classified, gate 2 skipped)
/ `inject_proto` (destructive-gated). No native-h2 client, no 2nd egress, no `te:trailers`. The
`sec_regression.rs` recursive monopoly scan covers `src/protocol/**` + `src/detect/grpcweb_oracle.rs`
path-aware; the `inject_proto_read`-body-scoped control (harness.rs is scan-exempt) fires under
`--features proto-grpcweb-reflect,test-bypass`; `h2desync_no_smuggle.rs` stays intact (no native h2).
`banned-dep-gate.sh` reflect clause: the reflect graph PERMITS `prost`/`prost-reflect`/`prost-types`/
`prost-derive`/`itertools` but still bans `protoc`/`tonic`/`prost-build`(runtime)/`aws-lc`/`*-sys`/
native-tls/libxml/serde_yaml; `PROTOBUF_BANNED` keeps prost OUT of the plain `proto-grpcweb`/`discover`
graphs. The untrusted-input decoder is panic-free/bounds-checked/fail-safe (miss ⇒ `None`/`Degraded`).

## v17 test surface
`tests/grpcweb_reflect_cfg_coverage.rs` (BUILD-31: nm cfg-coverage + cargo-tree default-graph sha256 +
no-always-compiled-source-diff guard — default rlib carries no reflect symbol),
`tests/grpcweb_reflect_transport.rs` (P96 feasibility spike: hand-rolled decode → prost-reflect pool →
`DynamicMessage` e2e + the SC3 grpc-go-VIABLE / Envoy+grpcwebproxy-infeasible TRANSPORT matrix),
`tests/grpcweb_reflect_recon.rs` (P97 production read-safe recon + v1→v1alpha fallback + the
grpc-go-class-only capability lift, net-controlled `FixtureServer`), `tests/grpcweb_oracle.rs` (P98
schema-aware BOLA/IDOR fires e2e through the PRODUCTION Scan path + `PERMISSION_DENIED`/shared-object
firing negative controls), `tests/grpcweb_correlate.rs` (P99 NAMES-ONLY `correlate` EffectLinks),
`tests/grpcweb_reflect_output.rs` (P100 OUT-19 JSON/NDJSON/SARIF round-trip + the SEC-02 non-vacuity
control: a decoded VALUE appears in NONE of the three serializers), plus the reflect send-monopoly +
banned-dep firing controls in `tests/sec_regression.rs` / `tests/banned_dep_gate.rs`.

---

# v18.0 addendum — gRPC completion: descriptor import, protobuf-body mutation & native-h2 reflection (`src/transport/h2grpc.rs`, `src/detect/grpcweb_mutate.rs`, `src/protocol/grpcweb_import.rs`, phases 101–106)

> Map note: this addendum covers only the v18.0 gRPC-completion legs; `docs/ARCHITECTURE.md`
> (§ "v18.0 — gRPC completion: import, mutation & native-h2 reflection") + `README.md`
> (§ "gRPC completion — import, mutation & native-h2 reflection (v18…)") carry the full prose. HEAD
> `194f277`.

## One-paragraph orientation
v18.0 finishes the gRPC story on top of the v17 reflection subsystem with THREE off-by-default legs,
each earning ONLY what its code proves. The default single-static-musl binary is byte-unchanged
(`cargo tree -e no-dev` sha256 `a7753795…`; `Cargo.lock`+`Cargo.toml` default diff empty). **Leg 2**
(`proto-grpcweb-import`) imports a local `FileDescriptorSet`/`.pb` file via `--grpc-descriptor`
(local read only, NO egress, zero codegen, zero new crate over reflect+discover). **Leg 3**
(`proto-grpcweb-mutate`) is a destructive-gated protobuf-body mutation/fuzzing detection family, all
sends through the EXISTING `Harness::inject_proto_metered` door. **Leg 1** (`proto-h2-reflect`) is a
tonic-free native-`h2 0.4` gRPC server-reflection transport — a **SECOND physical egress socket**,
walled OUTSIDE `src/detect/**` in `src/transport/h2grpc.rs`, reached ONLY through the new gated
`Harness::inject_h2_reflect` read door (which returns a NON-transport type). All three keep the ONE
gated send authority; the send-monopoly / caller-scope / no_smuggle machine-enforcement is EXTENDED
to the transport tree. The STATIC §9.3 rows stay their honest ceilings (`import = Degraded`,
`mutate = PolicyBlocked`); the lifts ride distinct RUNTIME axes.

## The walled second-egress transport (`src/transport/**`, proto-h2-reflect-gated — NEW top-level subsystem)
`pub mod transport` is registered in `src/lib.rs:77` (feature-gated) — the FIRST module outside
`src/detect/**` that touches raw egress. It exists BECAUSE `tests/h2desync_no_smuggle.rs` bans raw
`h2` frame control (`h2::client`/`SendStream`/`send_data(`) across `src/detect/**`, so the raw client
structurally cannot live under detect.
- `src/transport/mod.rs` — module doc = the BLOCKER-1/SEC-19 disclosure; `pub mod h2grpc` (`:22`) +
  `_transport_bypass_direct_send` (`:33`, `#[cfg(test-bypass)]`) — the negative control that FIRES the
  `src/transport/**` send-monopoly scan (proves the transport can't smuggle a third `reqwest` egress).
- `src/transport/h2grpc.rs` (H2GRPC-02) — the production tonic-free reflection client. `reflect`
  (`:89`, TLS from the shared `fetch::rustls_config()` + ALPN `h2`) is the production entry;
  `reflect_with_config` (`:104`) is the net-free seam (loopback fixture injects an accept-any-cert
  verifier — production `reflect` uses real webpki roots). `reflect_once` (`:133`) performs EXACTLY one
  single-request-then-half-close `ServerReflectionInfo` round-trip (TCP → rustls(ring) ALPN-`h2` →
  `h2::client::handshake` → `send_request(end=false)` → one `send_data(frame, end=true)` → drain DATA
  → read trailers `grpc-status`), with v1→v1alpha fallback (`REFLECTION_VERSIONS` `:50`;
  `GRPC_STATUS_UNIMPLEMENTED = 12` `:53`). Frame codec: `grpc_frame` (`:57`, native 5-byte
  `[0x00][BE u32 len][protobuf]`, NOT base64 — the ONLY transport delta from grpc-web-text) /
  `grpc_unframe` (`:66`, bounds-checked) / `grpc_status_of` (`:76`); the v17 reflection wire codec
  (`crate::protocol::grpcweb_reflect`) is reused BYTE-FOR-BYTE. FIXED `:path`, no request body beyond
  the one frame, no second RPC. nm marker `h2_reflect_transport_marker` (`:45`);
  `_h2grpc_abuse_control` (`:202`, `#[cfg(test-bypass)]`) plants the four banned abuse primitives so
  the `no_smuggle` companion clause fires.

## The gated native-h2 read door (`src/detect/harness.rs`, proto-h2-reflect-gated) — H2GRPC-03
`Harness::inject_h2_reflect` (`:720`) is the ONLY reach to the walled transport. It runs the
read-classified gate chain scope (gate 1) → **method SKIPPED** (gate 2, reflection is a read) →
destructive-URL (gate 3) → budget (gate 4, shared detect budget) → rate (gate 5), then DELEGATES to
`transport::h2grpc::reflect` — so `harness.rs` holds only the gate chain + the call, NO raw `h2`
token (`no_smuggle` stays green over `src/detect/**`). Returns
`Result<grpcweb_reflect::ServerReflectionResponse, HarnessError>` — a NON-transport type (owned
descriptor bytes / service names / honest error), NEVER an `h2` `SendStream`/`Connection` handle,
which is what lets the caller-scope scan ban the bare `h2grpc` identifier outside {`harness.rs`,
`src/transport/**`}. **Anonymous by construction** — takes NO identity; the raw socket carries no
seed creds (SEC-02 sidestepped by scoping recon to unauthenticated reads). Connects ONLY to the
gate-1-approved authority (no redirect/alt-svc).

## Leg 2 — local descriptor import (`src/protocol/grpcweb_import.rs`, proto-grpcweb-import-gated)
`descriptor_pool_from_bytes(&[Vec<u8>])` (`:34`, nm marker `IMPORT_MARKERS`) extracts each
`FileDescriptorProto` (field 1, wire-type 2) from every FDS buffer via `extract_file_descriptor_protos`
(`:46`, reusing the shipped bounds-checked `grpcweb_reflect` wire readers `read_tag`/`read_len_payload`/
`skip_field`), merges them, and hands the set to `grpcweb_reflect::descriptor_pool_from_files` — the
SINGLE `DescriptorPool::decode` chokepoint, NEVER duplicated. Multiple FDS files merge into one pool;
malformed/empty/unresolvable ⇒ `None` (honest, panic-free, NO egress).
- **Wiring:** `src/cli.rs:387` repeatable `--grpc-descriptor` (`grpc_descriptor: Vec<PathBuf>`) on
  Scan; `src/main.rs` reads the file(s) (fail-fast on IO error) and folds via
  `GrpcWebAdapter::enrich_with_imported_descriptors` (`grpcweb.rs:585`), which mirrors
  `enrich_surface_reflect`: lifts the RUNTIME per-endpoint `schema_coverage` degraded→supported ONLY
  for pool-covered services and caches covered pools into `reflect_pools`, so `normalize`/`synthesize`/
  the v17 BOLA oracle/`correlate`/the v18 mutation family light up for REFLECTION-OFF targets. STATIC
  §9.3 `import` row stays `Degraded` (runtime-only lift, IMPORT-03; `report_capability` untouched).
  `.proto`-text import DEFERRED (IMPORT-04, a documented +4-crate cost choice; `proto-grpcweb-import-text`
  reserved stub kept).

## Leg 3 — protobuf-body mutation family (`src/detect/grpcweb_mutate.rs`, proto-grpcweb-mutate-gated)
A REAL destructive-gated detection family backing the honest `mutate = PolicyBlocked` row with a
runtime per-family axis + firing oracles + discriminating controls. `proto-grpcweb-mutate` composes
`reflect+discover` (NOT `inject`), so `sqli.rs`/`ssti.rs` (inject-gated) are UNAVAILABLE — the
injection oracle here REUSES their METHODOLOGY + curated corpus (`SQL_ERRORS` `:113`,
`SQLI_SYNTAX_BREAKERS` `:107`, arithmetic-product SSTI), on the DEFAULT-graph crates `regex`/`rand`/
`rand_chacha` ⇒ zero crate cost. Lives INSIDE `src/detect/**` ⇒ covered by the recursive
`sec_regression.rs` send-monopoly scan path-aware.
- **Strategy engine (MUTATE-01):** `plan_mutations` (`:294`, `ChaCha8Rng::seed_from_u64`,
  `DEFAULT_SEED = 0x4D555433` `:59`) builds a deterministic, bounded plan. TYPED strategies (`Strategy`
  enum `:149`): string-injection, boundary scalars (`boundary_values` `:244`), enum-out-of-range,
  required-field omission, oversized (`OVERSIZED_CAP = 4096` `:103`), mass-assignment — all via
  `try_set_field` on a `DynamicMessage` (`SetFieldError` handled, NEVER `.unwrap`; `baseline_message`
  `:224`) → `encode_to_vec` → `encode_text_frame`. RAW-WIRE strategies `type_confusion_frame` (`:267`,
  wrong wire type) + `truncated_frame` (`:285`, post-encode byte chop) — paths `try_set_field`
  structurally can't produce.
- **Send door:** `send` (`:716`) routes EVERY frame through `Harness::inject_proto_metered` — the
  reserved-`EnumBudget` (`MUTATE_BUDGET = 128` `:64`) sibling of `inject_proto` (SAME `Locus::ProtoBody`,
  SAME 5-gate chain, gate-2 destructive ENFORCED ⇒ `PolicyBlocked` without `--allow-destructive`, no
  byte leaves; shared detect budget never starved). NO new door.
- **Oracles (each with a firing + non-firing control):** Oracle A injection — `mutate_injection_verdict`
  (`:509`, SQLi CWE-89, DBMS error-fingerprint differential + benign-control + reflection-exclusion ⇒
  **Firm**) + `mutate_ssti_fires` (`:538`, SSTI CWE-1336, materialized arithmetic product vs echo ⇒
  **Firm**); NoSQLi CWE-943 **CUT** (MUTATE-02, no clean protobuf operator plane). Oracle B —
  `mutate_mass_assignment_verdict` (`:562`, CWE-915, decoded typed witness vs without-field control ⇒
  Firm|Tentative; `PRIVILEGED_FIELDS` `:142`). Oracle C — `mutate_robustness_verdict` (`:594`, CWE-20,
  500/grpc-status-13 differential vs valid baseline ⇒ **Tentative ceiling**; Degraded if baseline
  errors). Finding kinds `grpcweb-mutate-{sqli,ssti,mass-assignment,robustness}` (`:935`/`:961`/`:1013`/
  `:1050`); NEVER CWE-840.
- **SEC-02:** decoded response VALUES are read TRANSIENTLY (`response_search_text` `:618`,
  `witness_privileged` `:666`) for the differential and dropped — the emitted `Finding` cites ONLY field
  NAMES, `grpc-status`, the boolean verdict, and OUR authored payload / computed product.
- **Wiring:** `run` (`:745`)/`scan_endpoint` (`:769`) over every descriptor-covered endpoint;
  `src/main.rs` Scan path folds fired findings + the per-endpoint `OracleStatus` after `run_scan`.
  `_h2grpc_caller_scope_control` (`:1073`, `#[cfg(test-bypass)]`) — this NON-exempt caller plants a bare
  `h2grpc` reference so the caller-scope scan FIRES.

## Runtime reach lift + the two capability axes (`src/protocol/grpcweb.rs`, `src/surface.rs`)
- **Native-h2 lift (H2GRPC-04):** `enrich_surface_reflect_h2` (`grpcweb.rs:474`) drives native-h2 recon
  over still-`degraded` endpoints via `reflect_service_h2` (`:512`, the door) → `lift_native_h2`
  (`:533`) lifts `schema_coverage` degraded→supported tagging `reflect_transport = "native-h2"`
  (`TRANSPORT_NATIVE_H2` `:302`); the v17 `enrich_surface_reflect` (`:417`) now tags its lift
  `"grpc-web-text"` (`TRANSPORT_GRPC_WEB_TEXT` `:298`). `merged_with` (`:554`) OR-merges the two passes
  (native-h2 pools merged for `normalize`/the oracle); `main.rs` runs native-h2 AFTER the grpc-web-text
  pass, recording WHICH transport won (second-socket auditability).
- **Surface field:** `GrpcWebEndpoint.reflect_transport` (`src/surface.rs:317`, `#[serde(default,
  skip_serializing_if = "String::is_empty")]` ⇒ byte-identical output when no lift) records the achieving
  transport; `schema_coverage` (`:307`) is the runtime per-endpoint axis (v17 GRPCWEB-12).

## Honest output (OUT-20 — `src/detect/mod.rs`, `src/detect/sarif.rs`)
P103 shipped the mutate `OracleStatus` verdict but only LOGGED it (an OUT-20 false-clean gap); P106
surfaces it. `GrpcWebMutateStatus{endpoint, status}` (`grpcweb_mutate.rs:72`) +
`oracle_status_label` (`:91`, the shared §9.3 vocabulary) → gated `ScanReport.grpcweb_mutate_status`
(`detect/mod.rs`, `skip_serializing_if` empty) renders across JSON, NDJSON
(`kind:"grpcweb_mutate_status"` `detect/mod.rs:423`), and SARIF (`evocrawl/grpcweb_mutate_status`
PropertyBag `sarif.rs:237`) — DISTINCT from the STATIC `evocrawl/adapter_capabilities` (`:213`,
NDJSON `kind:"adapter_capability"` `:365`) and the reflection/import runtime
`evocrawl/grpcweb_runtime_status` (`:225`, `schema_coverage` + `reflect_transport`). The four STATIC
§9.3 rows stay their honest ceilings; all PropertyBags added only when non-empty ⇒ byte-identical
output for a no-gRPC run.

## Send-monopoly + safety (ONE authority, EXTENDED — BLOCKER-1 / SEC-19)
All three legs ride a gated door: Leg 1 `inject_h2_reflect` (read-classified, gate-2 skipped), Leg 3
`inject_proto_metered` (destructive, gate-2 enforced), Leg 2 read-only (no send). The machine
enforcement is EXTENDED, never bypassed:
- `tests/sec_regression.rs` — the send-monopoly coverage set gains `src/transport/**`; a caller-scope
  scan bans the bare `h2grpc` identifier across `src/**` except {`src/detect/harness.rs`,
  `src/transport/**`}. Firing controls: `_transport_bypass_direct_send` (transport/mod.rs) +
  `_h2grpc_caller_scope_control` (grpcweb_mutate.rs) FIRE under `test-bypass`.
- `tests/h2desync_no_smuggle.rs` — a NEGATIVE companion clause bans the abuse primitives (arbitrary
  path / request-body stream / second RPC / client trailers) in `h2grpc.rs`; `_h2grpc_abuse_control`
  fires it. Bare-`h2::client`/`SendStream` stay banned in `src/detect/**`.
- `tests/banned_dep_gate.rs` — `proto-h2-reflect` = the EXACT 9-crate reflect+h2 union `{either, fnv,
  h2, itertools, prost, prost-derive, prost-reflect, prost-types, tokio-util}` (`bytes`/`tokio-rustls`
  already resolve in the DEFAULT graph ⇒ NOT in the delta, though declared in the feature);
  `proto-grpcweb-import`/`proto-grpcweb-mutate` add ZERO over the reflect+discover baseline;
  `PROTOBUF_BANNED` keeps prost OUT of plain `proto-grpcweb`/`discover`.
- **Features (`Cargo.toml`):** `proto-grpcweb-import = ["proto-grpcweb-reflect","discover"]` (`:307`),
  `proto-grpcweb-mutate = ["proto-grpcweb-reflect","discover"]` (`:308`),
  `proto-h2-reflect = ["proto-grpcweb-reflect","dep:h2","dep:bytes","dep:tokio-rustls"]` (`:313`),
  `proto-grpcweb-import-text = ["proto-grpcweb-import"]` (`:316`, reserved stub); `h2 = { version =
  "0.4", optional = true }` (`:44`).

## v18 test surface
`tests/v18_cfg_coverage.rs` (SEPARATE per-feature nm marker sets — IMPORT/MUTATE/H2_REFLECT — +
default-sha pin + no-always-compiled-source-diff guard over `lib.rs`/`protocol/mod.rs`/`detect/mod.rs`/
`main.rs`/`cli.rs`/`sarif.rs`), `tests/grpcweb_import.rs` (P102 net-free lift + firing controls),
`tests/grpcweb_mutate.rs` (P103 determinism + per-oracle firing/non-firing controls + PolicyBlocked
net-free + SEC-02 hygiene + static-row), `tests/h2grpc_spike.rs` (P104 net-free feasibility spike:
native-h2 decode where grpc-web-text is bidi-blocked + v1→v1alpha), `tests/h2grpc_transport.rs` (P105
net-free transport + door-gate + reflect/reflection-off/behind-auth/unreachable lift matrix + OR-merge),
`tests/grpcweb_v18_output.rs` (P106 OUT-20 JSON/NDJSON/SARIF round-trip + no-CWE-840 + deterministic
order), plus the transport send-monopoly / caller-scope / no_smuggle / banned-dep firing controls in
`tests/sec_regression.rs` / `tests/h2desync_no_smuggle.rs` / `tests/banned_dep_gate.rs`. Default sha
`a7753795…` held; musl static-PIE release builds (default + all three legs) ldd-clean.

# v19.0 addendum — GA-driven undocumented-operation discovery (`src/evo/discover.rs`, phases 107–111)

> Map note: this addendum covers only the v19.0 undocumented-discovery legs; `docs/ARCHITECTURE.md`
> (§ "v19.0 — GA-driven undocumented-operation discovery") + `README.md`
> (§ "GA-driven undocumented-operation discovery (v19…)") carry the full prose. Base HEAD `1e60051`
> (v19 phase work is the working tree atop the kickoff commit).

## One-paragraph orientation
v19 makes the shipped GA actively SEARCH for surface that is NOT in the spec/introspection —
undocumented REST operations / hidden parameters / widened HTTP methods + undocumented GraphQL
query-fields/arguments — REUSING the v13/v15 evolutionary engine (NO second search engine): a new
quarantined gene-source + a `w_novel_ops` fitness dimension + FP-guarded oracles steering the EXISTING
populations. Opt-in behind the runtime flag `--undoc-discovery` (OFF even within a `discover` build);
the GA-driven guessing runs during **CRAWL `--evo`** (`crawl.rs::run_esm`), NOT the static-surface
`scan` pass (the Scan subcommand mirrors the flag but bind-ignores it, `main.rs:360`). Rides the
EXISTING off-by-default `discover` feature — **no new cargo feature, zero new `[dependencies]`**; the
default single-static-musl binary is byte-unchanged (`cargo tree -e no-dev` sha256 `a7753795…`;
nm cfg-coverage `tests/discover_cfg_coverage.rs`). **Zero new lattice variant** — `DiscoveryProvenance::Guessed`
(`src/protocol/mod.rs:178`) is a provenance VALUE, and the field/arg verdicts are LOCAL enums, never a
new `CapabilityStatus`/`DiscoveryEvidence`. The spine: a QUARANTINED guessed gene-source (P107) that is
behaviourally INERT until a NEW calibrated oracle (P108 REST / P109 GraphQL) confirms it → a
`w_novel_ops` reward + confirmed-only fold-back (P110) → honest per-family-ceiling output (P111).

## P107 — opt-in quarantined guessed gene-source (`src/evo/discover.rs`, discover-gated)
`seed_undoc_op_genes(known_ops, cap)` (`:1305`) mints REST path-mutation / hidden-param + GraphQL
query-field / guessed-argument candidates as `Action::Invoke` genes from a NAMED gated corpus
(`undoc_rest_wordlist()` `:1266` / `undoc_graphql_wordlist()` `:1276` — `fn`s that emit an `nm` symbol
the cfg-coverage gate can see, NOT inlined `const`s). Each candidate carries the reserved
`GUESSED_BINDING_KEY = "__esm_undoc_guessed"` (`:1254`) marker + NON-canary bindings (`"1"`/`"undoc"`,
no `esm<digit>` token) so the legacy single-shot `canary_echo`→`calibrated_ops`→`w_discover` path
structurally CANNOT false-confirm it (✎RT-B1). **Method-widening is NOT minted here** (co-located with
its P108 witness). Bounded by `cap` (`--undoc-probe-budget`, `0` ⇒ `DEFAULT_UNDOC_CANDIDATE_CAP = 64`
`:1261`); deterministic (fixed-order corpus, order-preserving dedup by `element_ref`); PURE — every
send happens later in the executor's metered path.
- **The quarantine key:** `gene_is_guessed(gene)` (`:1289`, detects `GUESSED_BINDING_KEY`) is
  load-bearing — the executor `realize_invokes` (`default_executor.rs:619`) branches on it (`:638`) and
  skips ALL confirm/reward tally-contribution for a guessed gene (no `calibrated_ops`, no
  `recovered_ops_detail`, no op-reveal) UNLESS an oracle lifts it.
- **Provenance carriers:** `GUESSED_EVIDENCE_TAG = "guessed"` (`:1248`, lowercase, the free-form
  evidence-string on `RestOperation.provenance` `Vec<String>` `surface.rs:135`) is the companion of the
  typed `DiscoveryProvenance::Guessed` (`protocol/mod.rs:178`). Output + the `(method,path)` dedup key
  on THIS string.

## P108 — REST calibrated-differential oracle (`src/evo/discover.rs`)
`undoc_oracle_confirm(gene, adapter_id, harness, budget, miss_cache)` (`:1616`) — the anti-ghost-op
discipline (✎I-M1: NEW runtime code, NOT `canary_echo`, NOT `status!=404`). For a guessed OPENAPI
candidate it fingerprints K≥3 known-absent controls FIRST (`UNDOC_CALIBRATION_K = 3` `:1420`;
`undoc_control_segment` `:1551` = `TaintGen` unguessable ⇒ benign 404 miss), then probes the candidate
K=3 times — all read-safe GETs on the RESERVED `DiscoveryBudget` via the SAME metered door
`execute_for_discovery` rides (`Harness::replay_as_metered`, `undoc_probe` `:1585`) — and Confirms ONLY
on a FP-guarded differential:
- **op** `op_differential_confirmed` (`:1505`): ≥2-of-3 candidate trials materially DIFFER from the
  calibrated `MissProfile` (`:1455`, status SET + word/line variance envelope + top-level JSON-key
  sets; `ResponseFingerprint` `:1426` is STRUCTURAL, not raw byte-length) AND share the same status.
- **param** `param_reflection_confirmed` (`:1522`): candidate key reflects the FULL high-entropy token
  (`undoc_reflection_token` `:1563`) ≥2-of-3 AND a random-non-param control does NOT (blanket-echo ⇒
  both reflect ⇒ not a param).
- **method** `method_widening_confirmed` (`:1531`, D108-METHOD): ≥2-of-3 candidate GET trials return
  **405** AND 405 ∉ the miss set ⇒ path exists but rejects GET ⇒ undocumented non-GET method. This is
  the **405-vs-404 STATUS differential, NOT an `Allow`-header enumeration** — the shipped observation
  `retain_headers` excludes `Allow` (`GUESSED_METHOD_KEY` `:1416`).
On Confirm ⇒ `Some(RecoveredOperation)` (`undoc_confirmed_op` `:1699`, `DiscoveryProvenance::Guessed` +
`GUESSED_EVIDENCE_TAG`, `reachable=true`, `evidence_status=Confirmed`) ⇒ the executor LIFTS the P107
quarantine (credits `calibrated_ops` + folds surface); else `None` ⇒ the P107 zero-credit path.
`miss_cache` shares one calibration per base directory (budget economy).

## P109 — GraphQL field/arg oracle (`src/evo/discover.rs` + `src/protocol/graphql.rs`)
- **04a field-existence** `undoc_graphql_oracle_confirm(gene, adapter, harness, budget)` (`:1849`): a
  guessed `op:graphql:query <field>` reaches Confirmed via a suggestion-INDEPENDENT type-error
  DIFFERENTIAL (`graphql_field_verdict` `:1774` over `field_not_found_error` `:1752` /
  `FIELD_NOT_FOUND_RE` `:1743` = the D107-U1 `cannot query field|unknown field|doesn't exist on type`
  set) — the guessed field yields NO error while a high-entropy bogus CONTROL field DOES. An engine
  masking BOTH suggestions AND the error stays honestly `Degraded` (`GraphQlFieldVerdict` `:1759`, a
  LOCAL enum). `parse_field_suggestions` is a candidate-SOURCE only, never the Confirmer. Query POSTs
  ride the read-classified metered door (`undoc_graphql_probe` `:1794` ⇒
  `Harness::inject_json_read_metered`). `GUESSED_ENDPOINT_KEY` (`:1737`) carries the GraphQL op-id's
  missing URL (stripped before send).
- **04b argument rendering** — the v15-MISSING piece, built into `graphql_synthesize`
  (`protocol/graphql.rs:750`): a binding whose KEY carries `GRAPHQL_ARG_PREFIX = "__esmarg__"`
  (`discover.rs:1731`) renders as a field ARGUMENT with its VALUE (`field(name: "value")`, escaped via
  `gql_string_literal` `:795`); every other binding stays a selection subfield (byte-identical for the
  shipped schema-derived path). `undoc_graphql_arg_reflects` (`discover.rs:1890`) embeds a run-scoped
  discriminator as an arg VALUE and Confirms iff it reflects ≥2-of-3 — a DISTINCT capability
  (`undoc-graphql-arg` evidence tag), landing `Degraded` when thin, NEVER conflated with 04a.
- **Mutation/subscription** discovery is `PolicyBlocked` BY CONSTRUCTION (only `query` genes minted;
  the oracle returns `None` for any non-`query` op-id).

## P110 — novel-surface fitness + confirmed-only fold-back (`src/evo/fitness.rs`, `default_executor.rs`, `discover.rs`)
- **Fitness reward** `Weights.w_novel_ops` (`fitness.rs:49`, `#[cfg(discover)]`, default `12.0` `:73`
  — below `w_surface`(20), above `w_submit`(10)). Appended at the END of the `score()` let-`f` rebind
  chain (`:133`, `let f = f + (o.confirmed_undoc_ops as f64) * w.w_novel_ops` — never `let mut f`;
  dead-code-eliminated under default). Rewards `SequenceOutcome::confirmed_undoc_ops` (`execute.rs:87`)
  ONLY — a guessed-but-unconfirmed probe (counted in `novel_undoc_ops` `execute.rs:80`) earns ZERO.
- **Executor tally** (`default_executor.rs`): `DiscoveryTally{calibrated_ops, novel_undoc_ops,
  confirmed_undoc_ops}` (`:727`); a realized guessed probe always bumps `novel_undoc_ops` (`:659`,
  honest reveal count), and a Confirmed oracle result additively bumps BOTH `calibrated_ops` (`:661`,
  the `w_discover` steering) AND `confirmed_undoc_ops` (`:664`, the isolatable `w_novel_ops` steering)
  — D110-DOUBLE-CREDIT.
- **Fold-back** `fold_ops_into_surface` (`discover.rs:1948`, UNDOC-05 leg `:1941`): a Confirmed guessed
  op folds into `rest_ops` as a `RestOperation` deduped by `(method,path)` first-wins — its evidence
  carries `GUESSED_EVIDENCE_TAG` so `provenance` marks it `Guessed`, and the dedup guarantees a guessed
  op NEVER collides with / overwrites / `Guessed`-pollutes a spec op (spec surface is populated first).
  Confirmed non-mutating GET ops also seed the crawl frontier + the v2 detect surface (the intact v15
  path), so the shipped XSS/IDOR/authz detectors then exercise surface no spec/crawl reached.

## P111 — honest output + comprehensive E2E (`discover.rs`, `detect/mod.rs`, `detect/sarif.rs`)
`discovery_coverage_table()` (`discover.rs:2018`) gains 8 `adapter=="undoc"` rows (`:2177`–`:2225`),
reusing the frozen §9.3 `CapabilityStatus` 7-lattice VERBATIM (zero new variant): `rest-op`/`rest-param`
(`DiscoveryOnly`, **calibration-GUARDED, NOT FP-immune** vs an adversarial selectively-reflecting WAF,
✎RT-m4), `rest-method` (`DiscoveryOnly`, **405-vs-404 STATUS not Allow-header**, D108-METHOD),
`graphql-field` (`DiscoveryOnly`, 04a), `graphql-arg` (`Degraded`, 04b thin honesty),
`graphql-mutation-subscription` (`PolicyBlocked` by construction), `provenance` (`DiscoveryOnly`,
Guessed non-collision), `unconfirmed` (`NotObserved`, never `NotPresent`). Rendered across JSON / NDJSON
(`kind:"discovery_coverage"` `detect/mod.rs:408`) / SARIF (`evocrawl/discovery_coverage` PropertyBag
`sarif.rs:268`) via `ScanReport.discovery_coverage` (`detect/mod.rs:279`, `skip_serializing_if` empty ⇒
byte-identical no-discover output), attached by `main.rs:1271` after `run_scan`. Discovered undocumented
ops are SURFACE facts, NEVER SARIF results.

## Wiring + safety (ONE gated authority, EXTENDED never bypassed)
- **CLI** (`src/cli.rs`): `--undoc-discovery` (`:251` crawl / `:417` scan-mirror) + `--undoc-probe-budget`
  (`:257`/`:423`), both `#[cfg(feature="discover")]`. `main.rs` threads them into `EvoRunConfig`
  (`:187`); the Scan arm bind-ignores them (`:364`, inert — discovery runs during crawl).
- **Crawl** (`src/crawl.rs`): `EvoRunConfig.undoc_discovery`/`undoc_probe_budget` (`:77`/`:80`);
  `run_esm` extends the gene pool with `seed_undoc_op_genes(&candidates, undoc_probe_budget)` when the
  flag is set (`:659`); wired at `:1157`.
- **Send-monopoly / read-safe / SSRF:** every undoc probe rides the ONE gated door via the reserved
  `DiscoveryBudget` partition (scope→method→destructive→budget→rate; the shared detect budget is never
  touched); all probes are GET / read-classified query POSTs; a discovered mutating op stays
  `PolicyBlocked` without `--allow-destructive`; GraphQL mutation/subscription `PolicyBlocked` by
  construction. `discover.rs` homes ALL dispatch/oracle logic so the recursive `src/evo/**`
  send-monopoly scan (`tests/sec_regression.rs`) covers it path-aware; `_discover_bypass_direct_send`
  (`discover.rs:2237`, `#[cfg(test-bypass)]`) FIRES the control.

## v19 test surface
`tests/discover_undoc_quarantine.rs` (P107 quarantine: guessed genes inert, canary_echo can't fire),
`tests/discover_undoc_oracle.rs` (P108 REST op/param/method calibrated differential + firing controls),
`tests/discover_undoc_graphql.rs` (P109 04a type-error differential + 04b arg reflection + mutation
PolicyBlocked), `tests/discover_novel_fitness.rs` (P110 `w_novel_ops` rewards confirmed-only +
fold-back non-collision), `tests/discover_output.rs` (+3 OUT-21 round-trip/ceiling/zero-lattice),
`tests/discover_undocumented.rs` (NEW BUILD-36 comprehensive net-free E2E: production adapters over the
real reserved metered doors, discovery-ON/OFF ablation, full firing-control set, reserved-budget-vs-
detect-budget isolation, fixed-seed byte-identical re-run), `tests/discover_cfg_coverage.rs` (nm
cfg-coverage + default-sha pin). Default sha `a7753795…` held; musl static-PIE release (default +
`discover`) ldd-clean (reproducible-hash leg CI-only, carried caveat).

# v20.0 addendum — Deep DOM-XSS: evolutionary taint, SPA reach & client-side gadget chains (`sidecar/src/main.rs`, `src/evo/sidecar_executor.rs`, phases 112–118)

Deepens the SHIPPED Tier-5 chromiumoxide sidecar (NO engine swap) into a first-class deep client-side
DOM-XSS capability across four axes. ALL client-side depth is opt-in behind the off-by-default
`dom-xss` (core carriers) + `sidecar` (real-Chrome worker) features; the DEFAULT single-static-musl
binary + its dependency graph are byte-unchanged (dep-graph sha `a7753795…` unchanged, `nm`
cfg-coverage, ZERO new crate in ANY graph — every capability is an already-generated CDP command or
injected JS + `#[serde(default)]` wire fields). The sidecar remains the ONLY self-containment breaker
(BUILD-06); the core half (`src/evo/**`) issues no HTTP (stdio-IPC only).

## Four depth axes (phases 112–117)
- **`w_dom` fitness (P112, P116)** — `src/evo/fitness.rs` + `Weights.w_dom` (`dom-xss`-gated); the
  `let-f` rebind keeps the default fitness byte-identical. Counts ONLY Firm signals: `firm_flow_count`
  (`Firm && gadget_chain.is_empty()`, per-run marker delta) + `gadget_firm_count`
  (`Firm && !gadget_chain.is_empty()`, per-candidate gadget-execution delta, ✎RT-B1) → a separate
  `gadget_flow_count·w_dom` sub-term.
- **SPA/shadow reach + isolation + settle (P113)** — `sidecar/src/main.rs` `INIT_SCRIPT`: history/hash
  hooks → `spa_routes` (scope-filtered through the ONE `filter_scope` gate); `attachShadow` re-hook
  (open roots observed, closed roots `NotObserved`); `window.__evocrawl_settle` (event-driven bounded
  settle); per-sequence fresh incognito context (`Target.createBrowserContext`). NEW
  `proto::WireCapability{family,status,reason}` + `SidecarResponse.{spa_routes,capabilities}`
  (serde-default/skip-empty); `SidecarExecutor::capabilities()` accessor (the OUT-22 producer).
- **Broadened oracle + gadget families (P114–116)** — broadened NATIVE JS sinks;
  `#[cfg(feature="dom-xss")] static DOM_XSS_TAINT_SOURCES` (nm-enrolled, ABSENT default); Trusted-Types
  downgrade + firing control; DOM-clobbering (`proto::WireGadgetStep` + `WireTaintFlow.gadget_chain`)
  and prototype-pollution (`proto::WireProtoPollution` → distinct `dom: prototype-pollution-source`
  finding kind) — each per-candidate oracle + firing negative control.
- **Higher-fidelity taint (P117)** — char/substring partial flows (`WireTaintFlow.partial` ⇒ always
  Tentative; below-threshold NotObserved); sanitizer-bypass witnesses (`sanitizer_bypassed` ⇒ Firm
  only on execution); a NON-LEAKING `WireTaintMarker.anchor` = matched-span offset+length + a one-way
  FNV-1a digest token (NEVER marker bytes; SEC-21 redaction test). All new wire fields serde-default/
  skip + EXCLUDED from the Eq/dedup key.

## Two-axis §9.3 output (P118, OUT-22) — the RENDER + close
- **`src/report.rs`** — NEW `DomCapabilityRow{family,status,reason}` (status = the black-box wire
  `String`; NO `NotPresent` enum variant by design) + `EvoProvenance.dom_capabilities`
  (serde-default/skip-empty). An IN-CODE §9.3 divergence comment documents the skip-if-empty carrier
  (present only under a sidecar run) vs. the always-present `inject` detect-family roster.
- **Render** — JSON (serde), NDJSON (`report.rs`, tagged `dom: capability`), SARIF
  (`src/detect/sarif.rs`, run-level `evocrawl/dom_capabilities` PropertyBag). `src/crawl.rs` maps
  `exec.capabilities()` → rows 1:1 on the `--sidecar` path. The CAPABILITY axis renders alongside the
  already-shipped FIDELITY axis (`xss: taint` Firm/Tentative). DEFAULT no-browser path ⇒ empty ⇒
  omitted ⇒ output byte-identical.

## v20 safety & gates
- SEC-21: the CDP Fetch interceptor `url_allowed` (`sidecar/src/main.rs:815`) order `file:`-deny →
  scope → destructive-URL → method; the CONSOLIDATED `sec21_consolidated_url_allowed_denial_suite`
  re-asserts all 4 denial vectors + gate order. send-monopoly fires under `test-bypass`; anchor
  hygiene proven (`anchor_never_serializes_marker_bytes`).
- BUILD-37/38: `tests/dom_xss_cfg_coverage.rs` (`DOM_XSS_MARKERS`), `tests/banned_dep_gate.rs`,
  `scripts/{banned-dep,isolation}-gate.sh`. Every real-Chrome test `#[cfg(feature="sidecar")]`+
  `#[ignore]`; the net-free E2E witness is `tests/dom_xss_two_axis_output.rs` (two-axis render across
  all 3 formats + byte-identity control) + the core-half `net_free_core_half_absorbs_both_axes_and_maps_honestly`.

## v20 test surface
`tests/dom_xss_two_axis_output.rs` (P118 net-free two-axis E2E), `tests/dom_xss_cfg_coverage.rs`
(nm cfg-coverage + default-sha pin), the sidecar `mod tests` `url_allowed` denial suite (per-phase +
the P118 consolidated re-assert), and the `#[cfg(feature="sidecar")]`+`#[ignore]` real-Chrome E2Es
(`tests/dom_xss_spa_reach.rs`, `tests/dom_xss_sink_tt.rs`, gadget/pp/provenance E2Es). Baseline:
DEFAULT 411 → 414 (+3 additive net-free: 2 report render/byte-identity + 1 core-half; the two-axis
witness `tests/dom_xss_two_axis_output.rs` is `#[cfg(any(dom-xss,sidecar))]`-gated ⇒ absent from the
default gate); dom-xss 419 → 424 (verified `cargo test` / `cargo test --features dom-xss`, 0 failed). Default sha `a7753795…` held;
`Cargo.lock` default diff empty; musl static-PIE release (default + `dom-xss` + `sidecar`) ldd-clean
(reproducible-hash leg CI-only, carried caveat).
