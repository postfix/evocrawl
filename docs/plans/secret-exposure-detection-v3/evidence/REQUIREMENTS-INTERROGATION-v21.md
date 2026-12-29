# Requirements Interrogation — v21.0 Secret / credential exposure detection

**Role:** independent adversarial critic (did NOT author the requirements).
**Date:** 2026-07-26. **Interrogated:** `.planning/REQUIREMENTS.md` (SECRET-01..09, OUT-23, SEC-22, BUILD-39/40) against the shipped `src/` at HEAD.
**Method:** every code anchor in the draft + research was re-read in the real source; every finding below cites the file:symbol actually read.

## Verdict

**RESHAPE-NEEDED** — fold the 1 BLOCKER and 6 MAJOR items before LOCK.

The requirements are unusually well-grounded on the *build/byte-unchanged* axis (the two load-bearing premises verify — see "Premises that HOLD"), but the **central pivot (feature-gated content retention feeding a post-crawl `Detector`) is architecturally dead-on-arrival against the shipped two-subcommand crawl→file→scan pipeline** and, as written, produces a **silent false-clean** — the single worst outcome for an honesty-first security family. The BLOCKER has clear, buildable resolutions (in-crawl scan pass / persist-findings-not-content), so this is a reshape, not a dead end.

**Severity counts:** BLOCKER 1 · MAJOR 6 · MINOR 4.

---

## Premises that HOLD (verified — do NOT re-litigate)

- **DEFAULT dep-graph sha is CURRENT and correct.** `cargo tree -e no-dev | sha256sum` = `a7753795b130fcedf4d01ed4c55d0acccba70f739664c5faa04910406e0c6f34` — matches the draft's `a7753795…`. BUILD-39's baseline is live, not stale.
- **`base64` is genuinely zero-new-crate.** `base64 v0.22.1` IS in the default `-e no-dev` graph transitively (via the reqwest/rustls chain), despite `Cargo.toml:140` declaring it `optional`. So `dep:base64` under `secretscan` adds no crate to any graph — SECRET-03/BUILD-39's base64 premise is SOUND.
- **`regex = "1.11"` is a non-optional default dep** (`Cargo.toml:96`). `regex::bytes::RegexSet` is zero-cost. Verified.
- **The `.rodata` static-not-const trap is correctly captured.** BUILD-39/Frame mandate the corpus + entropy tables as `#[cfg(feature="secretscan")] static` (never `const`), nm-enrolled, source-diff guarded — this is the correct v20 DOMSINK-01↔BUILD-37 resolution. Stress axis (4) PASSES as written. (One nm subtlety noted in MINOR-3.)
- **The passive `Detector` trait reconciliation is legal at the trait level.** `Detector::run(&self, candidate, harness)` (`src/detect/mod.rs:153-157`) does not force a send; binding `_harness` and returning `Box::pin(async { Ok(findings) })` is a strictly-weaker impl. Send-monopoly holds by construction. The problem is not the trait — it is *what data reaches `candidates()`* (see BLOCKER-1).
- **Data-driven output is real.** `sarif.rs::rule_for`/`result_for` (`:64-102`), `cwe_help_uri` (`:43-45`), `confidence_str` (`:35-40`) render any `kind`/`cwe`/`confidence` with no code change. `ScanReport.secret_coverage` gated field + `capability.rs` gate-widen to `any(proto,inject,secretscan)` (`lib.rs:55-56`) follow the shipped idiom exactly. OUT-23 is buildable (modulo MAJOR-4).

---

## BLOCKER

### BLOCKER-1 — SECRET-01 + SEC-02: retention on a `#[serde(skip)]` surface field CANNOT reach the file-based Scan command → the family detects nothing, silently

**REQ-ID:** SECRET-01 (and the whole Frame "the pivot" §), with SEC-02 collision.

**What's wrong:** The draft's central mechanism is `#[cfg(feature="secretscan")] AttackSurface.retained_content`, marked **`#[serde(skip)]`** so the body is never written to disk (SEC-02), then read by `SecretScanDetector::candidates(&surface)` in the post-crawl scan. The research (`v21-ARCHITECTURE.md:154-156`, `SUMMARY.md:16`) asserts it "lives only in-memory between crawl and scan." **That assumption is false against the shipped code.** Crawl and scan are *separate CLI subcommands*:

- `Command::Crawl` produces a surface (serialized to a file).
- `Command::Scan { surface, .. }` (`src/main.rs:239`) does `let data = std::fs::read_to_string(surface)?; let mut attack_surface: AttackSurface = serde_json::from_str(&data)?;` (`src/main.rs:372-374`) and passes it to `detect::run_scan(attack_surface, …)` (`src/main.rs:1239`).

There is **no in-memory AttackSurface handoff** from crawl to scan. The scan ALWAYS deserializes from a JSON file. A `#[serde(skip)]` field is skipped on serialize (crawl never writes it) *and* on deserialize (scan reads `Default` = empty). Therefore `surface.retained_content` in the scan process is **always empty** ⇒ `candidates()` yields **zero** candidates ⇒ **zero findings, on every run, silently**. SEC-02 (never persist bodies) and SECRET-01 (retain bodies for the scan) are in direct, unreconciled conflict *precisely because* the scan input is a serialized file.

This also invalidates the research's headline framing ("reuse the `Detector`/`run_scan` plug point verbatim", `ARCHITECTURE.md:81-83`): every *other* detector works in the Scan command because it **re-fetches live through the harness**; a passive family that reads already-fetched bytes cannot, because those bytes were dropped after crawl (`rctx.body` is moved into `spawn_blocking` and dropped, `src/crawl.rs:1766-1789`) and the surface file carries none. The post-crawl `Detector` plug point is fundamentally mismatched to a passive body-reading family.

**Evidence:** `src/main.rs:239` (`Command::Scan`), `:372-374` (surface read from file + `serde_json::from_str`), `:1239` (`run_scan(attack_surface,…)`); `src/report.rs:310` (`AttackSurface` derives `Serialize, Deserialize`); `src/detect/mod.rs:438-452` (`run_scan` consumes the deserialized surface, `candidates(&surface)`); `src/crawl.rs:1766-1789` (body moved into the blocking closure, dropped after). Silent-empty is exactly the honesty invariant's forbidden state ("NotObserved ≠ NotPresent"; a structurally-dead scan reporting clean is a false `NotObserved`).

**Decision the architect MUST make (all buildable; pick one and LOCK it):**
- **(A) In-crawl scan pass (recommended).** Run the secret scan *during crawl* while bodies are live — mirroring how the undoc-discovery ESM "runs during CRAWL … not the static-surface Scan pass" (`src/main.rs:360-362`) and how gRPC-Web oracle/mutation findings fold in. The redacted **findings** (SEC-02-safe) are persisted onto the report; the raw bodies never are. secretscan then is NOT a post-hoc `Detector` over the Scan surface — rewrite SECRET-01 and the "reuse plug point verbatim" claim accordingly.
- **(B) Persist findings, not content.** Emit `secret: exposed` findings at crawl time into a serialized, redacted carrier (the evo-provenance / `discovered_endpoints` precedent); the Scan command renders them. Same net effect as (A).
- **(C) Combined single-process `crawl+scan` mode.** Only in a mode where the in-memory surface (with `retained_content`) is handed straight to `run_scan` without a file round-trip can retention work. If this mode is added, the **shipped scan-from-file path MUST honestly report `secret_coverage = Unavailable/Unassessed`** (retention absent on a reloaded surface), NEVER a clean `NotObserved`.

Whichever is chosen, add an explicit acceptance test: `crawl → write surface.json → scan surface.json` on a body containing a real-shaped secret **must not silently report zero** (it must either fire, under (A)/(B), or report `Unavailable`, under (C)).

---

## MAJOR

### MAJOR-1 — SECRET-02: FNV-1a is the wrong primitive for a secret fingerprint (not one-way; and it is private to `sarif.rs`)

**REQ-ID:** SECRET-02.

**What's wrong:** SECRET-02 mandates the fingerprint reuse "the FNV-1a in `sarif.rs:47-56`" as the "one-way digest." Two defects:
1. **FNV-1a is not a one-way / preimage-resistant hash.** It is a fast, non-cryptographic 64-bit mixer. SECRET-02 also emits "length + masked ends" alongside it. For a *short* secret with first/last-N revealed, the unknown middle is small and FNV is ~1 ns/candidate → the digest is offline-brute-forceable, i.e. a partial SEC-02 disclosure surface. The pitfall research itself prescribes a one-way hash (`v21-PITFALLS.md:92,98` — detect-secrets stores `SHA1(value)`), not a mixer. Using FNV here contradicts the invariant's spirit ("a captured secret VALUE never reaches output").
2. **`fnv1a` is `fn fnv1a` — module-private** (`src/detect/sarif.rs:49`), not `pub`/`pub(crate)`. It cannot be "reused" from `race/redact.rs` without a visibility change or relocation. The draft assumes an accessible helper that does not exist as such.

**Evidence:** `src/detect/sarif.rs:49-56` (`fn fnv1a`, private, 64-bit FNV); `v21-PITFALLS.md:92,98,273` ("Truncate value for fingerprint … Never — use a one-way hash").

**Rewrite:** Fingerprint via a cryptographic digest at **zero new crate**: `ring::digest::SHA256` — `ring 0.17.14` is ALREADY in the default graph via rustls (the authvuln precedent, `Cargo.toml:141-146`), pulled under `dep:ring` + `secretscan`. Emit `provider-class + truncated-SHA256`. AND: for secrets below a length floor, **mask the entire value** (no first/last-N reveal) so masked-ends never narrow the search space. Do not reuse FNV; if a shared hash helper is wanted, relocate a `pub(crate)` digest into a neutral module rather than reaching into `sarif.rs`.

### MAJOR-2 — SECRET-01: retention integration is understated; the JSON/config body it must scan is currently never read

**REQ-ID:** SECRET-01 (and SECRET-07, which depends on it).

**What's wrong:** The single anchor `crawl.rs:1760-1785` covers only the HTML/JS success path, and even there the body is **moved into** the `spawn_blocking` closure (`src/crawl.rs:1769`/`1781`, `move ||`) and dropped when it returns — so "populated while the body is live" cannot happen at that anchor without either cloning the ≤10 MiB body before the move or extracting literals *inside* the closure and threading them out (the closure today returns only `(links, forms, endpoints[, ws])`). Worse: **JSON/config bodies (`source_kind ∈ {ApiJson, ConfigBody}`) are never read at all.** The worker only calls `resp.bytes()` when `status.is_success() && (is_html || is_js)` (`src/crawl.rs:1707`); every other content type falls to the terminal-fetch else-branch (`src/crawl.rs:1804`) which returns `WorkerOutput::Fetched` **without ever reading the body**. And `WorkerOutput::Fetched` (`src/crawl.rs:394`) has no content field, so retained content cannot travel worker→aggregator (`src/crawl.rs:1450-1451`) at all.

**Evidence:** `src/crawl.rs:394` (`WorkerOutput::Fetched` fields = url/status/depth/links/forms/endpoints/[ws]/auth_state — no content); `:1707` (bytes read only for success html/js); `:1769,1781` (`move ||` consumes `rctx.body`); `:1804` (terminal else-branch, no `resp.bytes()`); `:1450-1451` (aggregation match). Reading an already-in-flight response body is NOT new egress, so this is legal — but it is a real, undisclosed code change, not a one-line hook. (Note: whatever design resolves BLOCKER-1 must still solve *capture*; this MAJOR stands independently.)

**Rewrite:** Enumerate the real edit sites in SECRET-01: (a) a `#[cfg(feature="secretscan")]` content carrier on `WorkerOutput::Fetched`; (b) literal/body capture before or inside the blocking closure (return a gated extra tuple element); (c) a NEW gated `resp.bytes()` read + bounded retain in the terminal-fetch branch (`:1804`) for success JSON/config; (d) gated push at the aggregation match. Fix the anchor to name all four (not just `:1760-1785`).

### MAJOR-3 — SECRET-01: aggregate retention memory is unbounded (self-OOM/DoS)

**REQ-ID:** SECRET-01 / BUILD-40.

**What's wrong:** BUILD-40 caps *per-body* bytes, but nothing caps the **total** retained content across a whole crawl. Prior families retained nothing; retention is the pivot and introduces a new failure mode: a crawl of thousands of pages, each retaining JS literals + inline scripts + bounded JSON (each up to the per-body cap), accumulates unbounded aggregate memory on `retained_content` (or, under the BLOCKER-1 fix, unbounded accumulated candidates/findings). `MAX_BODY_BYTES` (`src/crawl.rs:57`, 10 MiB) is per-response only. This is a self-inflicted resource-exhaustion the SEC-EXHAUSTION discipline elsewhere in `crawl.rs` explicitly guards against per-body but not in aggregate.

**Evidence:** `src/crawl.rs:57` (`MAX_BODY_BYTES` per-body); `src/crawl.rs:1708-1746` (per-body SEC-EXHAUSTION rejects, no aggregate accounting); draft BUILD-40 (per-body cap only).

**Rewrite:** Add an aggregate retention bound to SECRET-01/BUILD-40: a total-bytes AND item-count ceiling, with **honest truncation** — when the cap is hit, stop retaining and mark the affected `secret_coverage` rows `Degraded`/`Unassessed` (scan was budget-bounded), never a clean `NotObserved`. Acceptance: a synthetic large-crawl fixture stays within a fixed memory ceiling and the coverage table honestly reflects truncation.

### MAJOR-4 — OUT-23: the honest §9.3 coverage-status rule is unspecified; research conflates `Supported` with "a hit fired"

**REQ-ID:** OUT-23 (Frame honesty LOCK; stress axis 2).

**What's wrong:** OUT-23 says render "one row per provider class + one for the entropy heuristic + a validity `NotObserved` row, using the honest lattice (`Supported`/`Degraded`/`NotObserved`/`Unavailable`)" — but never states **which status a provider class gets when it is implemented but produced no hit on this scan.** The §9.3 lattice is a *capability* vocabulary: `Supported` = "discovery/execution/mutation/oracle path implemented" (`src/capability.rs:29-30`), NOT "a finding fired." `v21-ARCHITECTURE.md:221` explicitly (mis)maps "`Supported` — a provider class with a validator that FIRED and confirmed (Firm hit observed)" — that conflates capability-present with finding-count and would make the table lie in both directions (a working-but-quiet class shown as not-Supported; presence/absence of a *finding* leaking into a *capability* row). Without a stated rule, the honesty claim is untestable — the core of stress axis (2) fails.

**Evidence:** `src/capability.rs:28-45` (status semantics: `Supported` = paths implemented; `NotObserved` = "No evidence the capability applies … the capability may exist"; `Unavailable` = feature/precondition absent); `v21-ARCHITECTURE.md:221` (Supported="Firm hit observed" — misreads the lattice).

**Rewrite:** LOCK the mapping in OUT-23 as capability-not-hit-count: a provider class whose validator is compiled-and-runnable → `Supported` (independent of hits); a class whose precondition is absent (e.g. `jstier2` off ⇒ no AST source) → `Unavailable`; the entropy heuristic → `Degraded` (structural, no validator — its honest ceiling); validity/liveness → `NotObserved` (defensible: liveness may exist on the target but we observed nothing — keep, but say so in the note). Finding *counts* live in `findings`, never in the coverage status.

### MAJOR-5 — SEC-22/SECRET-05: the `redact.rs` keyword extension cannot cover the entropy path; SEC-02 for entropy hits must be never-carry, tested, across SARIF

**REQ-ID:** SEC-22, SECRET-05, SECRET-02 (stress axis 3).

**What's wrong:** SECRET-02/SEC-22 lean on extending `race/redact.rs` (keyword-driven `scrub_kv`/`scrub_bearer`/`scrub_emails`, `src/detect/race/redact.rs:57-170`) "with the provider prefixes." But the **entropy heuristic (SECRET-05) fires on novel high-entropy blobs with no provider keyword or prefix** — the keyword scrubber structurally cannot catch them. So SEC-02 for entropy hits rests *entirely* on "never construct evidence from the value," not on redaction (belt, not suspenders — the draft conflates the two). Additionally, SEC-22 names a "SARIF snippet" leak vector that does not exist in this codebase (see MINOR-2); the real SARIF vector is the message string `result_for` builds from `f.evidence`, `f.param`, `f.endpoint` (`src/detect/sarif.rs:92`) — the firing control must serialize to **SARIF too**, not just JSON.

**Evidence:** `src/detect/race/redact.rs:21-45,57-170` (keyword/prefix-driven scrubbers); `src/detect/sarif.rs:80-102` (message = `"{kind} in {param} at {endpoint}: {evidence}"`, no `snippet`/`region` field).

**Rewrite:** State SEC-02's entropy-path guarantee as **never-carry** (evidence/param/endpoint/payload built only from our-side facts + fingerprint; `payload=""`, `request.body=None`), with the keyword redactor as a secondary net for accidental provider-shaped echoes only. Make the mandatory firing control (SECRET-02) include an **entropy-class case** and assert value-absence in the **serialized JSON *and* NDJSON *and* SARIF** outputs (all three), not "every serialized field" of JSON alone.

### MAJOR-6 — SECRET-09/OUT-23: a hardcoded internal endpoint is not a "secret" — do not render it as `kind: "secret: exposed"`

**REQ-ID:** SECRET-09, OUT-23.

**What's wrong:** SECRET-09 detects internal/RFC1918/`.internal`/`localhost` endpoints as a low-severity CWE-200 **structural** finding, "honestly not a 'secret.'" But OUT-23 folds CWE-200 under the single `kind: "secret: exposed"`. Rendering an internal-URL finding as `secret: exposed` mislabels a non-secret as a secret, inflates the secret finding count, and undercuts the very honesty ceiling SECRET-09 claims. Because SARIF dedups rules by `kind` (`src/detect/sarif.rs:64-77`), lumping it also merges two semantically different rules into one SARIF rule.

**Evidence:** draft SECRET-09 ("distinct from the secret classes, honestly not a 'secret'") vs OUT-23 ("`secret: exposed` … CWE-798/312/200"); `src/detect/sarif.rs:64-77` (rule dedup by `kind`).

**Rewrite:** Give SECRET-09 its own finding `kind` (e.g. `endpoint: internal`, CWE-200), rendered by the same data-driven output. Reserve `secret: exposed` (CWE-798/312) for actual credential exposure. Update OUT-23's kind/CWE list accordingly.

---

## MINOR

### MINOR-1 — SECRET-02 anchor drift
The FNV-1a function is `src/detect/sarif.rs:49-56` (lines 47-48 are the doc comment), not `:47-56`. Correct the citation. (Subsumed by MAJOR-1's recommendation to drop FNV entirely.)

### MINOR-2 — SEC-22 "SARIF snippet" is a phantom vector
This codebase's SARIF `result_for` (`src/detect/sarif.rs:80-102`) emits `message`, `locations.artifactLocation.uri`, `properties`, `partialFingerprints` — **no `snippet`/`region`**. The "a `secret[..8]` truncation still leaks … SARIF snippet" concern (SEC-22, `v21-PITFALLS.md:78`) has no snippet to leak into. Rename the real vector: the `message` string built from `f.evidence`/`f.param`/`f.endpoint` (`:92`). Keep the concern, fix the target.

### MINOR-3 — SECRET-03 lumps three providers under one "CRC32-base62"
SECRET-03 treats GitHub, "GitLab-routable," and npm as a single "CRC32-base62" validator. These differ in polynomial, covered byte range, and encoding per provider. Not atomic/testable as one bullet.
**Rewrite:** SECRET-03 acceptance must enumerate one validated per-provider checksum spec each (with a real-shaped positive + a one-bit-corrupted negative fixture per provider), not a shared "CRC32-base62" claim.

### MINOR-4 — Retention gated on `status.is_success()` silently drops error-body secrets
Retention (MAJOR-2's edit sites) sits inside `if status.is_success() && …` (`src/crawl.rs:1707`); a 4xx/5xx body (which often leaks stack traces / config / keys) is never retained. Acceptable scope for v21, but state it as an explicit honesty note (out-of-scope, not silently unassessed) so the coverage table doesn't imply error bodies were scanned.

---

## Stress-axis scorecard

| Axis | Result |
|---|---|
| (1) Passive `Detector` + retention buildable vs real trait + crawl lifecycle | **FAIL → BLOCKER-1** (trait legal; retention cannot cross the crawl→file→scan process boundary) + MAJOR-2 (capture understated) + MAJOR-3 (unbounded aggregate) |
| (2) Firm/Tentative honesty split airtight & testable | Firm⟺self-check split is sound and correctly locked; **coverage-status rule undefined → MAJOR-4** (untestable as written) |
| (3) SEC-02 self-leak fully closed (fingerprint + logs + SARIF) | **MAJOR-1** (FNV not one-way + private) + **MAJOR-5** (entropy path + SARIF message vector); `Secret` redacted-`Debug` newtype for logs is the right call |
| (4) Byte-unchanged proof incl. `.rodata` static-not-const trap | **PASS** — `static`-not-`const` mandated + nm-enrolled + source-diff guarded; default sha verified `a7753795…`; base64 zero-new-crate verified |
| (5) 13 reqs specific/testable/atomic; missing-or-over-scoped | SECRET-09 over-lumped (MAJOR-6); SECRET-03 non-atomic (MINOR-3); **missing:** aggregate-retention bound (MAJOR-3) + a crawl→file→scan end-to-end non-false-clean acceptance test (BLOCKER-1) |

---
*Independent interrogation of v21.0 requirements. RESHAPE-NEEDED: fold BLOCKER-1 (resolve the retention-across-process-boundary fork) and MAJOR-1..6 before LOCK. All code anchors re-verified against `src/` at HEAD.*
