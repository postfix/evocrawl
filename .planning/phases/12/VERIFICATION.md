---
author: architect
responsible: architect
phase: 12
status: complete
parent_artifacts: .planning/phases/12/SUMMARY.md
---

# Phase 12 Verification: IDOR / BOLA Detector

## Build & Test Evidence

| Check | Command | Result |
|-------|---------|--------|
| Build | `cargo build` | exit 0, clean |
| Full suite | `cargo test` | **129** passed, 0 failed (was 127; +2 CLI) |
| IDOR suite | `cargo test --test idor_integration` | 8 passed, 0 failed |
| IDOR CLI suite | `cargo test --test idor_cli` | 2 passed, 0 failed |
| Send-monopoly text scan | `cargo test --test sec_regression review03` | ok |
| Send-monopoly SMTC spec | `smtc spec run --spec-file .smtc/analyzers/send-monopoly.yaml --format pretty` | **`0 finding(s)`** |
| Scan help flags | `./target/debug/evocrawl scan --help` | shows `--auth-bearer` + `--idor-auth-bearer` (and the rest) |

The gap-closure adds `tests/idor_cli.rs` (+2 end-to-end tests): 127 → 129.

### SMTC spec run output (verbatim)
```
● spec [ok]
  spec `send-monopoly`: 0 finding(s)
  data:
    {
      "findings": [],
      "spec_name": "send-monopoly",
      "trace": {
        "steps": [
          { "name": "find_sinks", "matched": 0, "filtered": 0, ... },
          ...
```
`find_sinks` matched 0 → the taint query finds no path from any `detect`/`Detector`
source to a `send`/`execute` sink. The send-monopoly invariant holds after adding
`idor.rs` (it reaches HTTP only via `harness.replay_as`).

## Requirement / Success-Criteria Checklist

| ID | Criterion | Evidence |
|----|-----------|----------|
| IDOR-01 | Multi-identity replay through the send-monopoly harness, isolated per identity, **configurable via any existing auth mechanism** | `harness.replay_as` + `Identity`; CLI-configurable owner + `--idor-*` identities (`src/cli.rs`, `src/main.rs::build_scan_identity`, `Identity::authenticated_with_jar`); `idor_cli_two_identities_fires` (end-to-end) |
| IDOR-02 | Same-object cross-identity read → High / CWE-639 finding | `idor_cross_identity_fires`, `idor_both_directions` |
| IDOR-03 | Read-only default (GET replay; non-GET denied) | `idor_read_only_default` (POST → `MethodDenied` → 0 sends, 0 findings) |
| IDOR-04 | FP controls: distinctness precondition + denied baseline + normalized similarity | `idor_public_resource_no_finding`, `idor_proper_authz_no_finding`, `idor_distinctness_precondition`, `similarity` unit tests |
| MAJOR-2 | Isolated client + jar per identity; no cross-contamination | `Identity` construction; `idor_anon_leg_no_cookies` (anon sends no Cookie) |
| MINOR-3 | Distinct-per-owner both directions | `idor_both_directions` (A-reads-B and B-reads-A fire; different objects) |

## Acceptance-criteria matrix

- [x] `cargo build` exit 0; `cargo test` exit 0, total **129** > 127, zero regressions
- [x] `src/detect/idor.rs` exists, does NOT import reqwest, implements `Detector`
- [x] `harness.rs` has `inject_as` + `replay_as`; `inject` delegates to `inject_as`
- [x] Cross-identity IDOR fires BOTH directions on the distinct-per-owner fixture
- [x] Public-resource + proper-authz controls yield NO finding
- [x] Anonymous identity provably sends no Cookie header (asserted via echoed headers)
- [x] Read-only default proven (POST candidate denied, no send)
- [x] SMTC send-monopoly spec `0 finding(s)`; review03 green
- [x] `.planning/phases/12/` has CONTEXT.md, PLAN.md, SUMMARY.md, VERIFICATION.md
- [x] No new deps in Cargo.toml (regex/scraper/parking_lot already present)
- [x] `harness.rs` has `authenticated_with_jar`; only `harness.rs` touches reqwest
- [x] `scan --help` shows `--auth-bearer` + `--idor-auth-bearer` (and the rest)
- [x] `tests/idor_cli.rs`: two bearer identities via CLI → a `kind == "idor"` finding; no second identity → no idor finding

## Multi-identity approach (recap)

`IdorDetector` owns `others` + `anonymous` (Arc-shared, isolated identities). Owner leg
uses `harness.owner()`. Every send routes through `harness.replay_as` — send-monopoly is
never violated. The anonymous leg carries no credentials by construction
(`AuthScope::none()` + `OriginScopedJar`), verified by an echoed-headers assertion.

## Verdict

**passed.**
