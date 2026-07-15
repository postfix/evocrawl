---
author: Phase18Runner
responsible: architect
phase: 18
phase_type: implementation
status: complete
hard_bar: true
security_relevant: false
design_fork: false
parent_artifacts: .planning/phases/18/PLAN.md, .planning/phases/18/CONTEXT.md
---

# Phase 18 Summary — Detector wiring, CLI & honest output

## Verdict: **passed**

The payoff is harvested end-to-end: a deterministic in-process fixture proves that
`crawl --evo --evo-submit-forms` → freeze `AttackSurface` → `run_scan` (the SHIPPED XSS + IDOR
detectors, the exact registry `main.rs` builds) reports an **XSS AND an IDOR finding on surface
reachable ONLY via an evolved fill→submit→reveal sequence** — with **zero detector-engine changes**
(`detect::xss`/`detect::idor`/`CandidateExtractor` untouched). A BFS-only control finds neither.
Evo egress now inherits the crawl's authenticated session; the `--evo` CLI is documented and the
`crawl --evo -o file → scan file` pipeline works; every evo run + evo-derived finding self-labels
fidelity (`submission: inferred`, `state/surface: observed`, `xss: structural`) in JSON + summary,
guarded by a fireable docs-guard. All standing invariants hold. Juice Shop was reachable and the
real out-of-band command was run (honest result recorded below).

## Per-criterion status (ROADMAP Phase-18 success criteria)

| # | Criterion | Status | Evidence |
|---|-----------|--------|----------|
| 1 | e2e `crawl --evo` → `scan` reports XSS **and** IDOR on form/endpoint reachable ONLY via an evolved sequence, via the existing `CandidateExtractor` with NO detector-engine changes (EVO-08b) | **PASS** | `evo_only_surface_yields_xss_and_idor_via_shipped_detectors`; both findings on the evo-only `/report` + `/record/1001` surface; `bfs_only_control_finds_neither_xss_nor_idor` control. Detectors + extractor byte-unchanged (git diff touches none of `detect/xss.rs`,`detect/idor.rs`,`detect/candidate.rs`). |
| 2 | CLI exposes `--evo`, seed, generations, seq-len, `--evo-submit-forms`, `--evo-max-requests`; documented (EVO-11) | **PASS** | `crawl --help` lists all six flags (captured below); README "Evolutionary crawling (`--evo`)" section + option-table row; `crawl_evo_to_file_then_scan_pipeline` proves the two-command pipeline. |
| 3 | Every evo run + evo-derived finding self-labels fidelity in JSON + summary (`submission: inferred`, `xss: structural\|execution`, `state/surface: observed`), test-asserted; PLUS a docs guard (OUT-06, RT:MINOR-4) | **PASS** | `evo_run_and_findings_self_label_fidelity` asserts the block + per-finding labels in JSON + both summaries; `tests/docs_guard.rs` (2 tests) + the fireable manual proof below. |
| 4 | Standing invariants hold | **PASS** | invariants table below. |

## What shipped, by file

- **`src/detect/harness.rs`** — new `Identity::from_crawl_session(label, auth, scope, extra_headers,
  jar, oauth_token)`: builds an evo identity that **shares the live crawl session** (shared cookie
  jar + `Auth` + headers + OAuth cell, origin-scoped) — same isolation as `authenticated_with_jar`
  (own client + own `OriginScopedJar`), only session *state* is shared. Send monopoly unchanged
  (still the only reqwest-touching detect file).
- **`src/crawl.rs`** — Step 1: the evo `Harness` identity is now built via `from_crawl_session`
  (was `Identity::anonymous()`), from session pieces captured before they are moved into the crawl's
  own `AuthContext`/cookie provider. Evo submits forms **behind the crawl's login**; all egress still
  flows through `submit_form_multi` (send monopoly), gate chain unchanged.
- **`src/report.rs`** — fidelity vocabulary: `SignalFidelity{Observed,Inferred,Structural,Execution}`,
  `EvoRunFidelity{submission,state,surface,xss}` + `for_surface(&EvoProvenance)` (Some iff non-empty),
  `FindingFidelity{endpoint,kind,evo_derived,confirmation,reached_via_submission}` + `derive(...)` +
  `evo_path_match`/`url_path` helpers. `AttackSurface` gains `evo_fidelity: Option<EvoRunFidelity>`
  (`#[serde(default, skip_serializing_if="Option::is_none")]`), set in `from_report`. `summary()`
  appends the honest evo-fidelity line.
- **`src/detect/mod.rs`** — `ScanReport` gains `finding_fidelity: Vec<FindingFidelity>`
  (skip-if-empty). `run_scan` computes it ONLY for an evo-derived surface (detectors untouched);
  the top-level `evo_fidelity` rides along via the flattened surface. New `ScanReport::summary()`
  renders the run block + per-finding labels.
- **`src/main.rs`** — scan arm prints `report.summary()` to **stderr** for an evo-derived run
  (stdout JSON stays clean).
- **`tests/evo_detect_e2e.rs`** (new, 5 tests) — the detector-wiring e2e + control, authenticated
  evo egress, the crawl→file→scan pipeline, and fidelity self-labelling.
- **`tests/docs_guard.rs`** (new, 2 tests) — the OUT-06 docs guard + its fireable proof.
- **`README.md`** — evo option-table row + "Evolutionary crawling (`--evo`)" section with the flag
  table + honest-fidelity notes. **`docs/ARCHITECTURE.md`** — "Evolutionary crawling — ESM (v3.0)"
  + honest-fidelity self-labelling subsection.
- Test-literal fixups: `evo_fidelity: None` added to the 7 `AttackSurface` literals; `finding_fidelity:
  Vec::new()` to the 1 `ScanReport` literal in `tests/sarif_export.rs` (additive; behavior unchanged).

## The e2e evo-only XSS + IDOR findings (REAL output)

Fixture: `/` (BFS link `/about` + `POST /submit` form, `item` field) → `/submit` reveals
`<a href="/report?name=guest">` (XSS) AND `<a href="/record/1001">` (IDOR) **only when the filled
`item` field is submitted**. `/report` reflects `name` unencoded (reflected XSS); `/record/1001`
serves the owner's object to ANY authenticated identity (IDOR), a distinct login page to anon.

```
EVO-ONLY FINDINGS: xss endpoint=…/report?name (Firm); idor endpoint=…/record/{id} (Firm)
```

- Evo-only reached set = `{ /report?name=guest, /record/1001 }` (evo_pages − bfs_pages).
- **XSS**: kind=`xss`, endpoint `/report?name`, param `name`, CWE-79, **Firm** (structural oracle
  materialized the injected `<img data-evo=…>`), request URL `…/report?name=…` ∈ evo-only set.
- **IDOR**: kind=`idor`, endpoint `/record/{id}`, param `seg1`, CWE-639, **Firm** (owner=200 and
  other=200 returned the same object, similarity 1.00; anonymous distinct), request URL
  `…/record/1001` ∈ evo-only set.
- **Control**: the BFS-only crawl never submits the form, so those pages are never revealed/crawled →
  the same scan finds **neither** XSS nor IDOR (`bfs_only_control_finds_neither_xss_nor_idor`).

## Fidelity vocabulary + where it is asserted (REAL output)

Scan JSON carries `evo_fidelity` (top-level, via the flattened surface) + `finding_fidelity[]`.
`ScanReport::summary()` (stderr for evo runs; test-asserted):

```
scan of … — 2 finding(s)
  evo-run fidelity: submission=Inferred state=Observed surface=Observed xss=Structural (black-box proxies; submission INFERRED, xss STRUCTURAL not execution)
  - xss  …/report?name  [High/Firm]  fidelity: confirmation=Structural evo_derived=true via-submission=Inferred
  - idor …/record/{id}  [High/Firm]  fidelity: confirmation=Observed  evo_derived=true via-submission=Inferred
```

Vocabulary (honesty floor, HARD): `submission: inferred` (black-box proxy, never DB-confirmed);
`state`/`surface: observed`; XSS `structural` on the default path (`execution` is the P19 sidecar).
Asserted in `evo_run_and_findings_self_label_fidelity` — JSON keys (`evo_fidelity`,
`finding_fidelity`), the run-block enum values, per-finding `confirmation`/`evo_derived`/
`reached_via_submission`, and both the crawl summary + scan summary strings.

## Docs guard — fireable proof (REAL output)

`tests/docs_guard.rs` scans `README.md` + `docs/*.md` for the paper's grey-box HEADLINE figures
(`59%`, `5×/5x/5 times … form/submission/coverage/code`) stated as ours. It passes now (2/2) and
FIRES when a banned figure is inserted (manual proof, mirroring the send-monopoly control):

```
# after appending "EvoCrawl reaches 59% code coverage on our targets." to README.md:
shipped_docs_never_restate_paper_greybox_headline_numbers ... FAILED
  README.md:243: `EvoCrawl reaches 59% code coverage on our targets.`
# reverted:
shipped_docs_never_restate_paper_greybox_headline_numbers ... ok
```

Plus `docs_guard_fires_on_a_banned_number` (always-on) feeds five synthetic banned lines to the same
scanner + an honest negative control — so the guard is enforceable, not vacuously green.

## Juice Shop external e2e (out-of-band, NOT the cargo gate) — REAL result

OWASP Juice Shop `v17.1.1` was **reachable** on `http://localhost:3000/` (`<title>OWASP Juice
Shop</title>`, HTTP 200). Real commands run (release static-musl binary):

```
evocrawl crawl http://localhost:3000/ --evo --evo-submit-forms --evo-seed 42 \
  --max-pages 30 --crawl-timeout 60 --no-robots -o js_surface.json
evocrawl scan js_surface.json --scan xss,idor --injection-budget 120 -o js_findings.json
```

REAL output: crawl reached **30 pages, 0 HTML forms**, 166 endpoints, 180 static-JS/handler
discovered endpoints; `evo` provenance EMPTY (`evo_fidelity: None`); scan found **0 findings**
(IDOR a no-op without a 2nd identity; no reflected params on the static surface). **Honest
interpretation (not a fabrication):** Juice Shop is an Angular SPA — its login/registration/search
forms are rendered client-side by JS, so the default no-browser crawler sees **zero** HTML forms and
evo's fill→submit→reveal has no seed forms. This is exactly the documented default-path SPA
limitation that motivates the **Tier-5 browser sidecar (P19)** (faithful DOM form discovery +
execution-confirmed XSS). The DETERMINISTIC in-process fixture — the cargo gate — is the
authoritative proof of the detector wiring, and it PASSES with real evo-only XSS + IDOR findings.

## Verification commands + REAL results

| Command | Result |
|---------|--------|
| `cargo build` | clean |
| `cargo build --features jstier4_qjs` | `Finished` clean |
| `cargo test` (default) | **206 passed; 0 failed** (199 baseline + 7 new) |
| `cargo test --features jstier4_qjs` | **218 passed; 0 failed** |
| `cargo clippy --lib --tests` | **zero NEW warnings in touched files** (`report`, `detect/mod`, `crawl`, `harness`, `main`, `evo_detect_e2e`, `docs_guard`). Remaining warnings are pre-existing in untouched code (`cli.rs` large-variant, `config.rs`, `sarif.rs`, older test files). |
| `cargo test --test crawl` (v1/v2 evo-off regression) | 11 passed — unchanged |
| `cargo test --test auth` (v2 regression) | 11 passed — unchanged |
| `cargo test --test xss_integration` / `idor_integration` / `detect_integration` | 8 / 8 / 15 passed — **detector tests unchanged** |
| e2e | evo-only XSS + IDOR both Firm; BFS-only control finds neither |
| Fidelity | JSON `evo_fidelity` + `finding_fidelity`; run+finding summary; test-asserted |
| Docs guard normal | `cargo test --test docs_guard` → 2 passed |
| Docs guard fireable | FAILS on inserted `59% coverage`; passes after revert |
| Negative control `cargo test --features test-bypass --test sec_regression evo_send_monopoly` | **FAILED (fires)** ✓ |
| Send-monopoly normal `cargo test --test sec_regression` | 5 passed (both source scans clean) ✓ |
| `cargo zigbuild --release --target x86_64-unknown-linux-musl` | `Finished` |
| `ldd target/x86_64-unknown-linux-musl/release/evocrawl` | `not a dynamic executable` ✓ |
| `file …/evocrawl` | `statically linked, stripped` |
| `git status --short Cargo.toml Cargo.lock` | empty (unchanged) ✓ |
| `crawl --help` | shows `--evo`, `--evo-seed`, `--evo-generations`, `--evo-seq-len`, `--evo-submit-forms`, `--evo-max-requests` ✓ |

New tests (7): `evo_detect_e2e::{evo_only_surface_yields_xss_and_idor_via_shipped_detectors,
bfs_only_control_finds_neither_xss_nor_idor, authenticated_evo_reaches_state_unauth_evo_cannot,
crawl_evo_to_file_then_scan_pipeline, evo_run_and_findings_self_label_fidelity}`;
`docs_guard::{shipped_docs_never_restate_paper_greybox_headline_numbers, docs_guard_fires_on_a_banned_number}`.

## Standing invariants

| Invariant | Status | Evidence |
|-----------|--------|----------|
| Single static musl, `ldd`-clean | ✅ | `not a dynamic executable`; `statically linked, stripped` |
| rustls-only, zero new default deps | ✅ | Cargo.toml/lock unchanged (git status empty) |
| Send-monopoly source scan + spec pass | ✅ | `sec_regression` 5 passed (review03 + evo scans clean) |
| Send-monopoly bypass fires under `test-bypass` | ✅ | negative control FAILED (fires) |
| Seeded determinism | ✅ | `evo_value_gate` determinism test unchanged (in the 206); e2e fixed seed 42 |
| Two-pass seam preserved (detect consumes surface unchanged) | ✅ | detectors + `CandidateExtractor` byte-unchanged; findings come from the enriched surface via the normal pipeline |
| Evo-off byte-identical (v1/v2 regression) | ✅ | crawl(11)/auth(11)/xss(8)/idor(8)/detect(15) unchanged; `evo_fidelity`/`finding_fidelity` omitted when evo off |
| Builds default + jstier4_qjs; clippy zero-new-warnings | ✅ | both `Finished`; no warnings in touched files |
| NO detector-engine changes | ✅ | `detect/xss.rs`, `detect/idor.rs`, `detect/candidate.rs` untouched |

## Key decisions

- **Findings reach detect through the NORMAL pipeline, not the provenance sidecar.** Evo reveals a
  deep URL → it is enqueued → the crawler FETCHES it as a normal page → it lands in `surface.pages`
  / `surface.forms`, which the UNCHANGED `CandidateExtractor` mines. The "evo-only" property is that
  BFS alone never enqueues those pages. This is why no detector change is needed (settled constraint).
- **Fidelity is a report-layer annotation.** `evo_fidelity` is computed in `AttackSurface::from_report`
  and `finding_fidelity` in `run_scan` — the `Detector` impls never see them. Both are
  `skip_serializing_if`-gated so a non-evo run's output is byte-identical to pre-P18.
- **Authenticated evo via session sharing.** `from_crawl_session` shares the crawl's jar + Auth +
  headers + OAuth cell so a form-login/OAuth `Set-Cookie` captured during the crawl authenticates
  evo egress too; the auth test proves an authenticated evo run reaches a login-gated `/deep` an
  unauthenticated evo run cannot.
- **XSS-injection encoding in the fixture.** The shipped harness URL-encodes injected breakouts;
  the reflected-XSS fixture percent-decodes the param before reflecting (mirroring the
  `xss_integration` fixtures) so the breakout materializes — a fixture concern, not a detector change.

## Follow-ups (P19 / P20)

- **P19 (Tier-5 sidecar):** the Juice Shop out-of-band run is the concrete case — a JS-rendered SPA
  exposes 0 HTML forms to the default crawler, so faithful DOM form discovery + `xss: execution`
  fidelity need the browser sidecar. The `SignalFidelity::Execution` label is already in the
  vocabulary awaiting the sidecar.
- **P20:** full determinism suite + hardened send-monopoly spec + reproducible release + final docs
  sweep + MILESTONE-AUDIT.
- **Optional:** a truly-shared `Arc<HostRateLimiter>` in `ScanConfig` for strict single-instance
  per-host limiting across BFS+ESM (P17 carry-over; moot at the tested rate).
