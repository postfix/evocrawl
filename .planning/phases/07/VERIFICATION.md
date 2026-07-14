# Phase 7 — Verification: Analysis ladder — bounded QuickJS (Tier 4)

Each ROADMAP Phase-7 success criterion → the command(s) exercised + observed result + verdict.
All tests are deterministic and network-free (in-process tokio fixture + direct engine calls).

## SC1 — Feature-gated; default build static musl; `--features jstier4_qjs` also static (`ldd` clean)

Feature-gating (Tier 4 compiles independently of Tier 2):
```
$ cargo build --no-default-features --features jstier4_qjs
    Finished `dev` profile [unoptimized + debuginfo] target(s) in 3.62s
```

Default static musl release:
```
$ cargo zigbuild --release --target x86_64-unknown-linux-musl
    Finished `release` profile [optimized] target(s) in 20.22s
$ file  target/x86_64-unknown-linux-musl/release/evocrawl
ELF 64-bit LSB executable, x86-64, version 1 (SYSV), statically linked, stripped
$ ldd   target/x86_64-unknown-linux-musl/release/evocrawl
	not a dynamic executable          # (5,461,824 bytes)
```

Feature (`jstier4_qjs`) static musl release — QuickJS C linked statically via `cc`, no runtime `.so`:
```
$ cargo zigbuild --release --target x86_64-unknown-linux-musl --features jstier4_qjs
    Finished `release` profile [optimized] target(s) in 24.80s
$ file  target/x86_64-unknown-linux-musl/release/evocrawl
ELF 64-bit LSB executable, x86-64, version 1 (SYSV), statically linked, stripped
$ ldd   target/x86_64-unknown-linux-musl/release/evocrawl
	not a dynamic executable          # (6,266,792 bytes — +0.8 MB = statically-linked QuickJS)
```
**Verdict: PASS.** Both builds are fully static; Tier 4 is behind `jstier4_qjs` and OFF by default.

## SC2 — Enforced memory + stack + interrupt limits bound a hostile script (killed, not the crawler); `rust-alloc`/`allocator` NOT enabled

```
$ cargo test --features jstier4_qjs --test qjs_tier4
running 9 tests
test interrupt_bounds_infinite_loop ... ok          # while(true){} under 100ms interrupt → Bounded
test stack_limit_bounds_deep_recursion ... ok       # unbounded recursion under 256 KiB JS stack → Bounded
test memory_limit_bounds_allocation_bomb ... ok     # alloc bomb under 8 MiB ceiling, 10s time → Bounded (memory)
test tier4_discovers_runtime_constructed_endpoint_and_survives_hostile ... ok  # /hostile while(true){} bounded; crawl completes
...
test result: ok. 9 passed; 0 failed; ...
```
Each hostile case runs on a watchdog thread (Phase-1 idiom): a bound failing to fire surfaces as a
*timeout failure*, never a hang. The integration test wraps the whole crawl in a 60s
`tokio::time::timeout` and asserts the crawl of a page whose inline JS is `while(true){}` completes
and the crawler moves on (sibling pages still fetched).

`rust-alloc`/`allocator` NOT enabled (would silently NO-OP `set_memory_limit`):
```
$ grep -n rquickjs Cargo.toml
27:rquickjs = { version = "0.12", default-features = false, features = ["loader", "futures", "parallel"], optional = true }
49:# NOTE: never enable rquickjs "rust-alloc"/"allocator" — it silently NO-OPs set_memory_limit.
```
That the allocation-bomb test is bounded by an 8 MiB ceiling (with a 10s time budget it never
reaches) is the functional proof the memory limit is enforced (i.e. the libc allocator, not
`rust-alloc`, is in effect).
**Verdict: PASS.**

## SC3 — On a page whose endpoints are reachable only via client-side request-construction, Tier 4 discovers requests Tiers 1-3 miss, feeding them to the surface

Fixture `/` inline JS builds the URL at runtime by concatenation (`var b='/api'; var id=6*7;
fetch(b+'/item/'+id)`) — the string `/api/item/42` never appears as a literal, so static Tiers 1-3
cannot see it.
```
$ cargo test --features jstier4_qjs --test qjs_tier4
test tier4_discovers_runtime_constructed_endpoint_and_survives_hostile ... ok
test tiers_1_3_miss_the_runtime_constructed_endpoint ... ok
test benign_request_construction_is_captured ... ok
```
- With Tier 4: `/api/item/42` is on the attack surface with `jstier4:fetch` provenance AND was
  fetched (reached the frontier, server hit-count ≥ 1).
- With `tier4:false`: `/api/item/42` is NOT discovered and never crawled (count == 0) — proving
  Tiers 1-3 genuinely miss it.
- Engine-level (`benign_request_construction_is_captured`): a runtime-concatenated `fetch`
  (`/api/item/42` GET), an `XMLHttpRequest` (`/api/save/42` POST, body `payload`), and a
  `history.pushState('/route/42')` route are all captured from the executed logic.
**Verdict: PASS.**

## SC4 — QuickJS runs only when the ladder escalates to it (justified), not on every page

```
$ cargo test --features jstier4_qjs --test qjs_tier4
test tier4_skipped_on_pure_html_page ... ok          # script-free HTML → tiers_run excludes Qjs
test tier4_runs_on_scripted_page ... ok              # <script> present → tiers_run includes Qjs
test tier4_toggle_disables_it_on_scripted_page ... ok # tier4:false → never runs
```
Justification rule: `EscalationPolicy::justifies(Qjs) = is_javascript || has_scripts` — a pure-HTML
page (no `<script>`) never invokes QuickJS; a scripted page / JS bundle does.
**Verdict: PASS.**

## Standing invariants

| Invariant | Command | Result | Verdict |
|---|---|---|---|
| Default musl build static | `file`/`ldd` (above) | `statically linked, stripped` / `not a dynamic executable` | PASS |
| Feature musl build static | `file`/`ldd` (above) | `statically linked, stripped` / `not a dynamic executable` | PASS |
| rustls only (no OpenSSL/native-tls/aws-lc) | `grep -iE 'openssl\|native-tls\|aws-lc\|boring' Cargo.lock` | NONE (only Windows-only `schannel`, not in the musl dep graph — `cargo tree -i schannel --target x86_64-unknown-linux-musl` → "nothing to print") | PASS |
| Single reqwest 0.13 | `grep -c 'name = "reqwest"' Cargo.lock` | `1` → 0.13.4 | PASS |
| No rquickjs rust-alloc/allocator | `grep rquickjs Cargo.toml` | features = loader,futures,parallel only | PASS |
| Deterministic, network-free tests | `cargo test` / `cargo test --features jstier4_qjs` | default 94 pass; feature 105 pass (0 failed) | PASS |

```
$ cargo test                        # default: 58 + 11 + 11 + 5 + 5 + 4 = 94 passed, 0 failed
$ cargo test --features jstier4_qjs # feature: 58 + 11 + 11 + 5 + 2(qjs_bound) + 9(qjs_tier4) + 5 + 4 = 105 passed, 0 failed
```

## Overall: all 4 SCs PASS; all standing invariants hold. Phase 7 = PASSED.
