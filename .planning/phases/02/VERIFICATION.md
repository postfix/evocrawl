# Phase 2 — Verification

Each ROADMAP Phase-2 success criterion mapped to the exact command run and the observed result.
All evidence is real command execution on 2026-07-14 (host: x86_64 Linux, cargo/rustc 1.96.0, zig
0.16.0-dev, cargo-zigbuild 0.23.0). No pass is asserted without output.

Full suite (deterministic, network-free):
```
$ cargo test
     Running unittests src/lib.rs
test result: ok. 17 passed; 0 failed; ...
     Running tests/crawl.rs
test result: ok. 11 passed; 0 failed; ...
     Running tests/smoke.rs
test result: ok. 5 passed; 0 failed; ...
```
(qjs_bound is feature-gated → 0 without `--features jstier4_qjs`.)

The integration tests (`tests/crawl.rs`) stand up an in-process raw-tokio HTTP/1.1 fixture server on
`127.0.0.1:<ephemeral>` (+ a second cross-origin listener) with per-path request counters and a
peak-concurrency gauge — so every assertion below is checked against what the server actually received.

---

## SC1 — Crawls a local test site concurrently (configurable workers) and never fetches the same canonical URL twice → **PASS**

```
$ cargo test --test crawl concurrency_and_no_double_fetch
test concurrency_and_no_double_fetch ... ok
```
`concurrency=4`; the fixture links `/a` four ways (`/a`, `/a#frag`, `/a?utm_source=x`, plus a `/a`↔`/b`
cycle) — the server's `/a` counter is asserted `== 1` (dedup on the normalized key, CRAWL-02), `/q?b=2&a=1`
and `/q?a=1&b=2` collapse to one `/q` fetch (query-sort dedup), and the peak in-flight gauge is asserted
`>= 2` (real concurrency, CRAWL-01). **PASS**

## SC2 — Stays within scope, stops cleanly at depth/page/time limits; an off-scope redirect is recorded but not followed (SEC-01) → **PASS**

```
$ cargo test --test crawl -- offhost_link_never_fetched_and_recorded max_pages_stops_the_crawl \
             max_depth_limits_discovery deadline_stops_gracefully offscope_redirect_recorded_not_followed
test offhost_link_never_fetched_and_recorded ... ok   # off-host counter == 0; link in report.off_scope (CRAWL-03)
test max_pages_stops_the_crawl ... ok                 # fetched <= 2; stopped_reason == MaxPages (CRAWL-04)
test max_depth_limits_discovery ... ok                # depth-2-only /deep never fetched at max_depth=1
test deadline_stops_gracefully ... ok                 # returns (no hang), stopped_reason == Deadline, report flushed
test offscope_redirect_recorded_not_followed ... ok   # off-host /evil counter == 0; recorded in off_scope_redirects (SEC-01)
```
`offscope_redirect_recorded_not_followed` also asserts the **in-scope** 302 `/redir-in`→`/c` IS followed
(`/c` fetched), so scope enforcement blocks only the cross-origin hop. Live CLI corroboration:
```
$ evocrawl --log-level warn crawl https://example.com/ --max-pages 1 --no-robots --rate 0
crawl of https://example.com/ — MaxPages
  fetched:              1
  off-scope links:       1     # example.com's off-scope iana.org link recorded, not fetched
  ...
```
**PASS**

## SC3 — Honors robots.txt + a per-host rate limit (both toggleable), verifiable from timing/logs → **PASS**

```
$ cargo test --test crawl -- robots_disallow_respected robots_toggle_off_fetches_disallowed
test robots_disallow_respected ... ok            # /private/secret counter == 0; recorded in skipped_robots
test robots_toggle_off_fetches_disallowed ... ok # with --no-robots, /private/secret counter == 1

$ cargo test --lib -- ratelimit
test ratelimit::tests::throttles_same_host_to_configured_rate ... ok  # 3 waits @5/s take >= ~350ms
test ratelimit::tests::disabled_limiter_is_instant ... ok             # rate 0 → no throttling
```
robots is toggled by `respect_robots` (`--no-robots`); the per-host governor limiter is toggled by
`rate_per_sec` (`--rate` / `--no-rate-limit`, `0` = off). **PASS**

## SC4 — Does not follow logout/delete/state-changing links or auto-submit destructive forms by default (CRAWL-06) → **PASS**

```
$ cargo test --test crawl destructive_links_skipped_by_default destructive_filter_toggle_off_follows
test destructive_links_skipped_by_default ... ok   # /logout & /delete/item counters == 0; both in skipped_destructive
test destructive_filter_toggle_off_follows ... ok  # with the filter off, both counters == 1
```
The fixture serves a `/logout` and a `/delete/item` link; by default both are skipped and recorded, and
the filter is toggleable (`--no-destructive-filter`) / configurable (`--destructive <tok>`). Forms are
never submitted in Phase 2 (no form-submission code path exists), satisfying the "no destructive form
submission" half of CRAWL-06 by construction. **PASS**

## SC5 — Discovered in-scope links are enqueued and crawled transitively → **PASS**

```
$ cargo test --test crawl transitive_in_scope_crawl
test transitive_in_scope_crawl ... ok
```
From seed `/` the crawler discovers and fetches `/a`, `/b`, `/c`, and `/deep` (depth-2, reachable only
via `/a`/`/b`) each exactly once, `stopped_reason == Completed` — EXTRACT-01 links feed the frontier and
are crawled transitively. **PASS**

---

## Standing invariant — single static musl binary → **HOLDS**

```
$ cargo zigbuild --release --target x86_64-unknown-linux-musl
    Finished `release` profile [optimized] target(s) in 19.40s

$ file target/x86_64-unknown-linux-musl/release/evocrawl
target/x86_64-unknown-linux-musl/release/evocrawl: ELF 64-bit LSB executable, x86-64, version 1 (SYSV), statically linked, stripped

$ ldd target/x86_64-unknown-linux-musl/release/evocrawl
	not a dynamic executable

$ cargo tree -e no-dev | grep -iE 'openssl|native-tls|aws-lc'
│   │   │   ├── openssl-probe v0.2.1     # pure-Rust CA-path finder, NOT OpenSSL — no openssl-sys/native-tls/aws-lc
```
Fully static (`file` + `ldd`), rustls-only (no OpenSSL/native-tls/aws-lc C linkage). **HOLDS**

---

## Summary

| SC | Criterion | Result |
|---|---|---|
| 1 | concurrent crawl (configurable workers), no double canonical fetch | **PASS** |
| 2 | in-scope, stops at depth/page/time limits, off-scope redirect recorded-not-followed (SEC-01) | **PASS** |
| 3 | robots.txt + per-host rate limit, both toggleable | **PASS** |
| 4 | destructive links not followed / no destructive form submit by default (CRAWL-06) | **PASS** |
| 5 | in-scope links enqueued + crawled transitively (EXTRACT-01) | **PASS** |

Standing invariants (single static musl / rustls-only / deterministic network-free tests): all hold.
