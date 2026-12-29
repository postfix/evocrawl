# Status: Secret exposure detection

- Gate 1 — Product: APPROVED 2026-09-07
- Gate 2 — Architecture: APPROVED 2026-09-07
- Gate 3 — Program Design: APPROVED 2026-09-07
- Gate 4 — Slice plan: APPROVED 2026-09-09

## Factory settings

- presentation: auto

## Slices

- [x] Slice 1 — tracer bullet: a planted credential is found in-crawl and appears verbatim in the approved reports. Request snapshots and debug output redact it.
- [ ] Slice 2 — a provider is Firm only when its structural validator passes
- [ ] Slice 3 — credentials in JSON/config bodies are found; oversized bodies still rejected before allocation
- [ ] Slice 4 — a scan over a body-less surface reports secretscan unavailable, never clean
- [ ] Slice 5 — credentials in JS string literals found via the Tier-2 syntax walk, ranked above minified byte runs
- [ ] Slice 6 — the same credential across bundle and API body is one finding with N locations
- [ ] Slice 7 — entropy catches unknown secrets and is never Firm

## Loop signal

{"generation":1,"boundary":{"kind":"slice","number":1},"reopened":false,"history":[{"from":"hand","to":"hand","reason":"start"},{"from":"hand","to":"hand","reason":"complete"},{"from":"hand","to":"hand","reason":"rework"},{"from":"hand","to":"engineering","reason":"start"}]}

## Notes for a fresh session

The v21.0 milestone. Requirements: SECRET-01..09, OUT-23, SEC-22, BUILD-39/40 in
`.planning/REQUIREMENTS.md`; the interrogation in `.planning/REQUIREMENTS-INTERROGATION-v21.md`
returned RESHAPE-NEEDED (1 BLOCKER, 6 MAJOR, 4 MINOR) and those are Gate 2/3 inputs.

The 2026-09-07 product decision allows verbatim credential values in scan JSON, NDJSON, and
SARIF reports for triage and revocation. The approved architecture also includes crawl-surface
JSON and NDJSON. SECRET-02 and SEC-22 in `.planning/REQUIREMENTS.md` reflect that decision.
Request snapshots, logs, and debug output exclude the matched value.

FORK-0 keeps detection passive and read-only with zero new egress. SECRET-01 requires each worker
to discard the response body after processing. The approved architecture carries findings across
the crawl-to-scan boundary.

PROCESS NOTE from the previous feature: four of six Gate 4 rows failed on contact with the code,
because rows were written from design claims rather than from the files. Read every file a row
names BEFORE Gate 4 is presented. The one time that was done, it caught two defects before any
code was written.

## Slice 1 evidence

- `cargo test -p evocrawl --features secretscan --test secretscan_tracer` passed all 16 tests. The
  same planted credential reaches scan JSON, NDJSON, and SARIF and the crawl-surface NDJSON
  finding record. Request snapshots and surface and scan debug output exclude the matched value.
- `cargo test -p evocrawl --test v18_cfg_coverage` passed all 13 tests.
- `cargo clippy --all-targets --features secretscan -- -D warnings -A clippy::manual_contains`
  passed with the lint exception specified in the approved slice plan.
- `cargo test -p evocrawl --no-fail-fast` passed all 590 tests with default features.

The next slice introduces provider-specific structural validation for Firm findings.
