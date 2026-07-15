---
slug: architect-testing-infra
created_at: 2026-07-15T14:03:46Z
modified_at: 2026-07-15T14:03:46Z
---
EvoCrawl testing infra + env (durable, from co-driver 2026-07-15):

DETERMINISTIC GATE: cargo test is network-free, in-process tokio FixtureServer (tests/common/mod.rs). Keep it offline; it is the gating suite (137 default / 148 jstier4_qjs).

EXTERNAL VALIDATION TARGETS (manual/out-of-band, NOT in cargo test):
- Crawler coverage: github.com/google/security-crawl-maze — crawl-completeness maze; validates frontier/extraction/ladder reach.
- Scanner functional: vulnerable apps in PODMAN containers (e.g. OWASP Juice Shop), already provisioned. Exercise v2 XSS/IDOR detectors end-to-end: crawl -> scan --scan xss,idor.

ENVIRONMENT: crate is Rust (static musl). Python tooling uses uv / uvx with a virtualenv (never bare pip/python) — run helpers via uv run / uvx.

Recorded in project CLAUDE.md (Testing infrastructure + Environment sections) and docs/BUILD.md.