# CLAUDE.md

*Agent profile for this project.*

## Quick Start

See `.planning/PROJECT.md` for project overview.

## GSD Integration

This project uses GSD (Get Shit Done) for structured development. Run `/gsd-help` to see available commands.

## Testing infrastructure

The Rust unit + integration suite (`cargo test`) is **deterministic and network-free** — all
HTTP is served by in-process `tokio` fixtures (`tests/common/mod.rs` `FixtureServer`). That is the
gating suite and must stay offline. The following are **external validation targets** for manual /
out-of-band end-to-end checks of the crawler and scanner, NOT part of the deterministic suite:

- **Crawler coverage:** [google/security-crawl-maze](https://github.com/google/security-crawl-maze)
  — the canonical crawl-completeness maze. Use it to validate the crawl frontier / extraction /
  analysis-ladder reach (does EvoCrawl discover every intended URL/endpoint the maze plants).
- **Scanner functional tests:** locally-running **vulnerable apps in podman** (e.g. **OWASP Juice
  Shop**) — already provisioned as podman containers. Use these to exercise the v2 detectors
  (XSS / IDOR) end-to-end against real vulnerable endpoints: crawl → `scan --scan xss,idor`.

Keep these OUT of the `cargo test` gate (they need network + running containers); they are for
manual/CI validation runs.

## Environment

- The crate itself is **Rust** (single static musl binary; `cargo` build/test).
- Python tooling/scripts around the project use **`uv` / `uvx`** with a virtualenv — never a bare
  system `pip`/`python`. Run Python helpers via `uv run` / `uvx` (or an activated `uv` venv).
