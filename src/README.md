# EvoCrawl source

## Overview

The Rust crate provides the command-line entry point, crawl coordination, and shared data structures for observations and reports. [main.rs:main] [crawl.rs:CrawlReport] [surface.rs:SurfaceInventory]

## Interface

- `main` loads configuration and dispatches CLI commands. `crawl` accepts a seed and `CrawlOptions` and returns a `CrawlReport`. [main.rs:main] [crawl.rs:crawl]
- `extract_page` parses supplied HTML into page observations. `AttackSurface::from_report` converts crawl observations into the surface report; it takes the `CrawlReport` by value (its lists move) or by reference (they are copied). [extract.rs:extract_page] [report.rs:AttackSurface::from_report] [report.rs:SurfaceSource]
- With `discover` and `--evo`, `crawl` also learns API operations (method, path, field names and types; no values) from scripts, forms and JSON answers into `AttackSurface.evo.api`, and lists them in `rest_operations`. See [Evolution engine](./evo/README.md). [evo/api_model.rs:ApiModel] [jsanalyze/calls.rs:learn]
- `read_body_capped` reads a response body up to a byte limit and returns `BodyError::TooLarge` or `BodyError::Read`, never a partial body. [crawl.rs:read_body_capped] [crawl.rs:BodyError]
- `submit_guarded` logs in through a form. Its `LoginGuard` decides which addresses may receive the user name and password. [login.rs:submit_guarded] [login.rs:LoginGuard]
- [Detection](./detect/README.md) documents the detector boundary. [lib.rs:detect]
- [Evolution engine](./evo/README.md) defines sequence evaluation and scoring interfaces. [lib.rs:evo]
- [Out-of-band observation](./oast/README.md) defines collaborator abstractions and mocks. [lib.rs:oast]
- [Protocol adapters](./protocol/README.md) define protocol and capability interfaces. [lib.rs:protocol]
- [Exposed credential scanning](./secretscan/README.md) examines response bodies during the crawl. It is off in the default build (`--features secretscan`) and sends no request. [lib.rs:secretscan]
- [Protocol transport](./transport/README.md) contains the optional native HTTP/2 metadata transport. [lib.rs:transport]

## Invariants

- Configuration precedence is built-in defaults, optional TOML, environment, then explicit CLI overrides. [config.rs:Config::load]
- The scope predicate requires an HTTP(S) URL on an allowed host or authority, an include match when includes are configured, and no exclude match. An exclude pattern is also compared with the percent-decoded address. Candidate enqueueing also checks the destructive-action filter, depth and redirect limits, repeats and the crawl's total for stored entries. [scope.rs:Scope::in_scope] [crawl.rs:enqueue_charged]
- The frontier deduplicates on canonical URL keys. Default dequeue order is FIFO. [frontier.rs:Frontier::push_inner] [frontier.rs:Frontier::pop]
- Persistence, protocol adapters, out-of-band observation, standalone protocol transport, and exposed credential scanning compile only under their declared feature gates. The shared `capability` module compiles with `proto`, `inject` or `secretscan`. [lib.rs:persist] [lib.rs:protocol] [lib.rs:oast] [lib.rs:transport] [lib.rs:secretscan] [lib.rs:capability]
- The work and memory that a server can cause are bounded. One page may add at most 128 MiB of addresses, and all pages together may keep at most 1 GiB beyond 32 times the bytes each page sent; what does not fit is left out with a warning that gives the count. The parses of one page share 30 seconds of CPU time. [normalize.rs:MAX_ADDRESS_BYTES] [crawl.rs:MULTIPLIED_TOTAL_BYTES] [crawl.rs:FREE_MULTIPLE] [extract.rs:MAX_CPU]
- Login credentials go only to the origin of the login address, to its https upgrade on the same host (port 443 or the login's own port), and to hosts named with `--scope-host`. [login.rs:LoginGuard::allows]
- A checkpoint of another schema version, of another crawl (seed, options or deployment ID) or of another known start-page revision is not resumed. A database file that is in use, or that cannot be opened and is not known to be damaged, is left as it is, and the crawl runs without storing. [persist.rs:CheckpointDriver::for_crawl] [persist.rs:RedbStore::classify_open_error]

## Side Effects

- Configuration loading reads the optional TOML file and environment. HTTP fetching sends requests, and the robots cache can fetch and retain crawl policy per origin. [config.rs:Config::load] [fetch.rs:fetch] [robots.rs:RobotsCache::allowed]
- Surface report writing creates or truncates the requested output file. With persistence compiled in, the redb store writes checkpoints in a single transaction. [report.rs:AttackSurface::write_to] [persist.rs:RedbStore::save]
- With static JavaScript analysis (`jstier2`, on by default), the program parses a script of more than 4,000 tokens in a child process of its own executable, at most 4 at a time. [jsanalyze.rs:init_process] [jsanalyze.rs:MAX_TOKENS] [jsanalyze.rs:MAX_CHILDREN]
- With `secretscan` enabled, credential findings carry raw values in JSON surface reports and in `secret_finding` records in surface NDJSON. Treat both report formats as sensitive. [report.rs:AttackSurface::secret_findings] [report.rs:AttackSurface::write_ndjson] [secretscan/mod.rs:SecretValue]
- With `secretscan` enabled, the surface also records `secret_coverage`, `secret_scanned_bodies`, `secret_literal_scripts` and `secret_literal_incomplete`, each only when it differs from its default. Other locations and texts of the surface that hold a reported credential are withheld, `Debug` output of the reports is redacted, and only EvoCrawl's own log lines are written, without the target's address in the crawl and fetch lines. [report.rs:AttackSurface] [report.rs:AttackSurface::redact_secret_locations] [main.rs:init_logging]

## Verification

Run `cargo test` from the repository root. See the optional module contracts for feature-specific checks.
