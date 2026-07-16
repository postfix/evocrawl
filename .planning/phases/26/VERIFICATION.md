# Phase 26 — VERIFICATION (implementation half)

Maps each in-scope success criterion / requirement → proving test or evidence. **SC4 (milestone
close) is the architect's and is intentionally NOT verified here.**

## ROADMAP Phase 26 Success Criteria

| SC | Criterion | Status | Proof |
|----|-----------|--------|-------|
| SC1 | New v4 findings in JSON/NDJSON/SARIF 2.1.0 with correct kind/CWE/confidence + honest labels (BOLA=idor/639 triad; DOM taint=`xss: taint`); schema-checked output test; no proxy as server-truth (OUT-07) | **PASS** | `tests/sarif_export.rs` (3 new tests) + `src/report.rs` NDJSON/JSON taint test; rendered-binary sample |
| SC2 | Reproducible release + CI gate asserting banned dependency CLASSES; multipart crates allowlisted; negative control fails on redb/browser (BUILD-07) | **PASS (class gate) / CI-only (musl-link+ldd+repro)** | `scripts/banned-dep-gate.sh` + `tests/banned_dep_gate.rs`; `cargo tree` evidence. Musl-link/ldd/repro leg documented CI-only (toolchain absent), NOT faked |
| SC3 | User + contributor docs updated (`--persist`/`--resume`, `--idor-enum-*` + userC, uploads, `xss: taint`, honest-fidelity notes) | **PASS** | `README.md` + `docs/BUILD.md` diffs |
| SC4 | Milestone close (security review + MILESTONE-AUDIT + archaeologist docs) | **OUT OF SCOPE** | Architect's task |

## Requirement OUT-07 → proof

| Clause | Proof (PASS) |
|--------|--------------|
| Cross-object BOLA renders as an IDOR finding (CWE-639) | `to_sarif` maps `Finding{kind:"idor",cwe:639}` → `ruleId:"idor"`, `helpUri .../639.html`, `cwe:"CWE-639"`. Test: `sarif_bola_cross_object_renders_as_idor_cwe639_with_triad` |
| …whose evidence names reader/owner-evidence/leaked-id triple | Same test asserts message contains `cross-object BOLA`, `reader='userA'`, `other='userB'`, `id[1041,1043]` (the P21 evidence string flows through unchanged) |
| DOM taint as `xss: taint`, distinct from execution/structural | JSON: `kind:"xss: taint"` field via `evo.taint_flows`. NDJSON: tagged record (`ndjson_renders_taint_flows_as_distinct_xss_taint_records`). SARIF: distinct `xss: taint` rule/result alongside `xss` (`sarif_dom_taint_renders_as_distinct_xss_taint_rule_and_result`) |
| SARIF rule/result mapping extended + validated by a schema-checked output test | `tests/sarif_export.rs`: `$schema`/`version` envelope + rule ids + CWE helpUris + per-result cwe/level/confidence/fidelity asserted; `sarif_no_taint_flows_adds_no_taint_rule` proves default-path byte-identity |
| No proxy signal presented as server-truth | SARIF taint message literally carries `"black-box marker/substring, NOT server-truth execution"` + `fidelity: dom-taint-marker`; asserted in the taint test |

Evidence line (default): `cargo test` → **276 passed; 0 failed**.
Evidence line (persist): `cargo test --features persist` → **282 passed; 0 failed**.

## Requirement BUILD-07 → proof

| Clause | Proof (PASS) |
|--------|--------------|
| CI gate asserts banned dependency CLASSES via `cargo tree` (redb + browser/OpenSSL/native-tls/`*-sys` absent from default graph) | `scripts/banned-dep-gate.sh` (default mode) + `tests/banned_dep_gate.rs::build07_default_graph_carries_no_banned_dependency_class`. `cargo tree -p evocrawl -e no-dev` grep → no banned class |
| Multipart pure-Rust crates (`mime`/`mime_guess`/`base64`) on explicit allowlist (never a raw crate-count) | Gate prints `(allowlisted) mime/mime_guess/base64`; test asserts each present by name; detector is class-based (regex/string), not a count |
| Negative control: adding redb/browser to default graph fails CI | `scripts/banned-dep-gate.sh --negative-control` → FIRES on redb via `--features persist` (exit 0, names redb); `tests/banned_dep_gate.rs::build07_negative_control_gate_fires_on_redb_via_persist` + `…_gate_script_runs_and_negative_control_fires` |
| Single static musl binary; `ldd` = "not a dynamic executable" | **CI-ONLY** — `x86_64-linux-musl-gcc` absent locally; the target/ musl binary is a STALE pre-v4 artifact. Marked CI-only in the gate + README + BUILD.md; NOT fabricated |

## Standing invariants (checked)

| Invariant | Status | Evidence |
|-----------|--------|----------|
| Banned dependency CLASS absent from default graph | PASS | `cargo tree -p evocrawl -e no-dev` → no redb/browser/OpenSSL/native-tls/`*-sys` |
| Send-monopoly holds (output-only change, no send path touched) | PASS | `review03_send_monopoly_no_direct_reqwest_in_detect`, `evo_send_monopoly_no_direct_reqwest_in_evo`, `bola_pass_holds_send_monopoly` green |
| Default-path output byte-identity preserved | PASS | taint render is `skip`-omitted/zero-line when `taint_flows` empty; `sarif_no_taint_flows_adds_no_taint_rule`, `empty_evo_is_omitted_from_json` |
| clippy adds zero new findings | PASS | `cargo clippy --all-targets` (+persist): only pre-existing `sarif.rs manual_contains` (unchanged from `HEAD:sarif.rs:108`) |
| musl `ldd`-clean / reproducibility | DEFERRED (CI-only) | toolchain absent locally; documented, not faked |

## Overall verdict: **PASS** for the OUT-07 + BUILD-07 + docs half. SC4 remains for the architect.
