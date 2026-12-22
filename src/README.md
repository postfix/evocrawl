# EvoCrawl source

## Overview

The Rust crate provides the command-line entry point, crawl coordination, and shared data structures for observations and reports. [main.rs:main] [crawl.rs:CrawlReport] [surface.rs:SurfaceInventory]

## Interface

- `main` loads configuration and dispatches CLI commands. `crawl` accepts a seed and `CrawlOptions` and returns a `CrawlReport`. [main.rs:main] [crawl.rs:crawl]
- `extract_page` parses supplied HTML into page observations. `AttackSurface::from_report` converts crawl observations into the surface report. [extract.rs:extract_page] [report.rs:AttackSurface::from_report]
- [Detection](./detect/README.md) documents the detector boundary. [lib.rs:detect]
- [Evolution engine](./evo/README.md) defines sequence evaluation and scoring interfaces. [lib.rs:evo]
- [Out-of-band observation](./oast/README.md) defines collaborator abstractions and mocks. [lib.rs:oast]
- [Protocol adapters](./protocol/README.md) define protocol and capability interfaces. [lib.rs:protocol]
- [Exposed credential scanning](./secretscan/README.md) examines supplied response text. [lib.rs:secretscan]
- [Protocol transport](./transport/README.md) contains the optional native HTTP/2 metadata transport. [lib.rs:transport]

## Invariants

- Configuration precedence is built-in defaults, optional TOML, environment, then explicit CLI overrides. [config.rs:Config::load]
- The scope predicate requires an HTTP(S) URL on an allowed host or authority, an include match when includes are configured, and no exclude match. Candidate enqueueing also checks depth and redirect limits. [scope.rs:Scope::in_scope] [crawl.rs:enqueue_candidate]
- The frontier deduplicates on canonical URL keys. Default dequeue order is FIFO. [frontier.rs:Frontier::push_inner] [frontier.rs:Frontier::pop]
- Persistence, protocol adapters, out-of-band observation, standalone protocol transport, and exposed credential scanning compile only under their declared feature gates. [lib.rs:persist] [lib.rs:protocol] [lib.rs:oast] [lib.rs:transport] [lib.rs:secretscan]

## Side Effects

- Configuration loading reads the optional TOML file and environment. HTTP fetching sends requests, and the robots cache can fetch and retain crawl policy per origin. [config.rs:Config::load] [fetch.rs:fetch] [robots.rs:RobotsCache::allowed]
- Surface report writing creates or truncates the requested output file. With persistence compiled in, the redb store writes checkpoints in a single transaction. [report.rs:AttackSurface::write_to] [persist.rs:RedbStore::save]
- With `secretscan` enabled, credential findings carry raw values in JSON surface reports and in `secret_finding` records in surface NDJSON. Treat both report formats as sensitive. [report.rs:AttackSurface::secret_findings] [report.rs:AttackSurface::write_ndjson] [secretscan/mod.rs:SecretValue]

## Verification

Run `cargo test` from the repository root. See the optional module contracts for feature-specific checks.
