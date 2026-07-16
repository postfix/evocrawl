---
author: architect
responsible: architect
kind: security-review
milestone: v4.0 — Durability & Deep Detection
verdict: PASSED — no High/Critical; 2 Info findings, BOTH closed with tests
date: 2026-07-16
reviewer: independent (reviewer agent, milestone-close pass over the v4 diff e002975..HEAD)
grounding: cargo test/tree authoritative (SMTC LSP cold); musl-link/ldd CI-only (toolchain absent)
---

# Security Review — EvoCrawl v4.0 "Durability & Deep Detection"

## Scope
The v4 diff (`git diff e002975..HEAD`) across the six feature commits: cross-object BOLA
(`src/detect/idor.rs`), multipart upload (`src/detect/harness.rs`, `src/evo/*`), redb persistence
(`src/persist.rs`, `src/frontier.rs`, `src/crawl.rs`), DOM taint (`proto/`, `sidecar/`,
`src/evo/sidecar_executor.rs`), output (`src/report.rs`, `src/detect/sarif.rs`).

## Verdict: **PASSED** — no High/Critical.

The v4 attack surface upholds every locked invariant, independently verified:
- **Send-monopoly holds.** All BOLA/upload egress routes through `harness.rs`
  (`replay_as_metered` / `submit_form_multipart` / `submit_form_multi`); the `review03` (detect) +
  `evo_send_monopoly` (evo) source scans PASS on real code and the `--features test-bypass` negative
  control FIRES on the evo bypass.
- **BOLA** enumeration is GET-only, never writes, draws from a genuinely separate `EnumBudget` atomic
  (no starvation), and the RT:BLOCKER-2 honesty contract is sound (High/Firm requires the userC
  triad AND an enforcement witness; else Medium/Tentative). Findings leak only the enumerated id,
  never owner body content.
- **Multipart** stays behind the POST/`allow_destructive` gate; payloads are benign `esm_upload{n}`
  (no `../`, null-byte, double-extension); the semantic repr omits boundary/wire bytes;
  Digest×multipart is refused explicitly.
- **redb persistence** fails open on corrupt / schema-mismatch / config-mismatch DBs (no panic on
  hostile content); redb is absent from the default cargo graph (present only under `--features
  persist`).
- **DOM taint** is sidecar-isolated (proto serde-only; chromiumoxide absent from the default graph);
  page-JS hooks only OUR Chrome (never instruments the target; markers seed-derived); honest tiering.
- **Output** redacts auth as `REDACTED`, carries no marker/secret, labels taint as NOT server-truth.

Verified commands: `cargo test` (276) + `--features persist` (282→283) green; `sec_regression` (7,
incl. both send-monopoly tests) + `--features test-bypass` negative control fires; `cargo tree`
default graph free of redb/chromiumoxide/openssl/native-tls/`*-sys`; `scripts/banned-dep-gate.sh`
PASS + `--negative-control` fires on redb.

## Findings (both Info; both CLOSED)

### Info-1 — `--persist` could silently delete an operator's non-redb file — **CLOSED**
`CheckpointDriver::new` (persist-only branch) removed+recreated the `--persist` path if it failed to
open as redb, silently clobbering an operator's unrelated file (e.g. `--persist notes.txt`). Operator
footgun, not target-exploitable (path is a CLI `PathBuf`, never target-derived).
**Disposition: FIXED** (commit `1b89f6c`). `safe_to_recreate()` now only deletes an empty file or one
carrying redb's `redb` magic prefix; a foreign file is preserved and persistence fails open with a
warning. Test: `persist::guard_tests::allows_empty_and_redb_but_preserves_foreign_file`.

### Info-2 — sidecar CDP gate let non-http(s) schemes bypass the host allowlist — **CLOSED**
`request_allowed`'s `None` arm let non-http(s) URLs (incl. `file:`) fall through the scope gate.
Not exploitable given Chrome's own scheme/origin policy (carried, accepted Info from v3 as S7), but a
defense-in-depth gap in the black-box/local-FS guarantee.
**Disposition: FIXED** (commit `1b89f6c`). The gate now default-denies the `file:` scheme up front;
the decision was refactored into a pure, unit-tested `url_allowed()`. Tests:
`tests::file_scheme_is_always_denied` (+ 3 gate tests).

## Substrate honesty
SMTC LSP was cold the whole milestone → `cargo build/test` authoritative (not SMTC specs). The
`x86_64-linux-musl` C toolchain is absent locally → the static-link + `ldd "not a dynamic
executable"` + reproducible-binary legs were NOT run (CI-only); a stale pre-v4 musl binary in
`target/` was NOT ldd'd and passed off as current. Banned-dep-CLASS verified via `cargo tree`.
