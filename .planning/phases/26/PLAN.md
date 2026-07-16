# Phase 26 — PLAN (implementation half: OUT-07 + BUILD-07 + docs)

> SC4 (security review + MILESTONE-AUDIT + archaeologist docs refresh) is the architect's, not in
> this plan.

## OUT-07 — new v4 findings in JSON/NDJSON/SARIF with honest labels

### (a) Cross-object BOLA → IDOR / CWE-639 (verify it already flows)
- `src/detect/idor.rs` already emits `Finding{ kind:"idor", severity, confidence, cwe:Some(639),
  evidence: "cross-object BOLA at …: reader='…' … other='…'s private object(s) id[…] …" }`.
- `src/detect/sarif.rs::to_sarif` maps every `ScanReport.findings` entry → rule+result, so the BOLA
  finding renders with `ruleId:"idor"`, `helpUri .../639.html`, `cwe:"CWE-639"`, and the triad in the
  message. **No code change** — add a schema-checked test asserting it.

### (b) DOM taint → distinct `xss: taint` label (implement render)
- `src/report.rs`: add `TaintFlowRecord::KIND = "xss: taint"`. In `AttackSurface::write_ndjson`, emit
  each `self.evo.taint_flows` as a `tag(&mut v, TaintFlowRecord::KIND)`-tagged NDJSON record (empty ⇒
  zero lines, byte-identical default). JSON already carries `evo.taint_flows`.
- `src/detect/sarif.rs`: refactor `fingerprint` → reusable `fnv1a`. Add `taint_rule()` (id
  `xss: taint`, CWE-79 helpUri, security-severity 6.1) + `taint_result()` (ruleId `xss: taint`,
  level warning, message `xss: taint: DOM taint flow src → sink (conf); black-box marker/substring,
  NOT server-truth execution`, props cwe CWE-79 + confidence + `fidelity: dom-taint-marker`). In
  `to_sarif`, append the taint rule + one result per `report.surface.evo.taint_flows` (empty ⇒ none).

### Tests
- `tests/sarif_export.rs`: `sarif_bola_cross_object_renders_as_idor_cwe639_with_triad`,
  `sarif_dom_taint_renders_as_distinct_xss_taint_rule_and_result` (schema envelope + distinct rule +
  Firm/Tentative + honesty note), `sarif_no_taint_flows_adds_no_taint_rule` (byte-identical guard).
- `src/report.rs` tests: `ndjson_renders_taint_flows_as_distinct_xss_taint_records`.

## BUILD-07 — banned-dependency-CLASS CI gate + negative control

- New `scripts/banned-dep-gate.sh`:
  - default: `cargo tree -p evocrawl --target x86_64-unknown-linux-musl -e no-dev` → assert the banned
    CLASSES `\b(redb|chromiumoxide|thirtyfour|fantoccini|headless_chrome|openssl-sys|native-tls|hyper-tls|aws-lc-sys|[a-z0-9_]+-sys)\b`
    are absent; surface the `mime`/`mime_guess`/`base64` allowlist; print the CI-only ldd/repro note.
  - `--negative-control`: run the SAME detector on the `--features persist` graph; assert redb is
    detected (gate FIRES) → exit 0; else exit 1.
- New `tests/banned_dep_gate.rs`: reimplement the class detector over `cargo tree` (string parse, no
  regex dep), asserting (1) default graph clean + allowlist present, (2) negative control FIRES on
  redb via `--features persist`, (3) the script itself runs (both modes).
- Do NOT fabricate ldd/reproducibility — mark that leg CI-only in the script + docs.

## SC3 — docs
- README.md: v4 banner; crawl table `--persist/--resume` row; scan table userC + `--idor-enum-*`
  rows; cross-object BOLA + SARIF paragraphs (idor triad + `xss: taint`); multipart uploads note;
  `xss: taint` fidelity bullet + marker ceiling; isolation-invariant rewrite (banned-dep-class gate +
  CI-only ldd/repro); feature-flag `persist`; new "Resumable crawls" section.
- docs/BUILD.md: feature matrix `persist` row; persist paragraph (shipped, off-by-default); test
  counts (276/282) + v4 test files; invariant-checks banned-dep-class gate + CI-only note; v4 surface
  section (BOLA enum/userC, uploads, `xss: taint`, resumable).

## Verification
- `cargo test` (269→276) + `cargo test --features persist` (275→282) GREEN.
- `scripts/banned-dep-gate.sh` PASS; `--negative-control` FIRES; `cargo tree` pasted.
- `cargo clippy --all-targets` (+ persist) ZERO new findings vs baseline.
- Write CONTEXT/PLAN/SUMMARY/VERIFICATION; return typed summary.
