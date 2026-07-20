# Stack Research

**Domain:** Typed-invariant business-logic detection in a single-static-musl Rust DAST crawler (EvoCrawl v11.0)
**Researched:** 2026-07-20
**Confidence:** HIGH (every version verified against live crates.io / docs.rs on 2026-07-20; in-tree state verified against Cargo.toml / Cargo.lock / `cargo tree -e features`)

**Headline verdict: ZERO new crates are required for v11.0 — in ANY graph, default or feature-gated.** Every capability (a) invariant declaration/parsing, (b) invariant evaluation on JSON bodies, (c) differential comparison is already in-tree or is a small hand-rolled module consistent with the repo's established hand-roll discipline (gRPC-Web framing, DNS listener, qs-parser precedents). One conditional fallback crate (`rust_decimal`) is documented and verified but **deferred, not recommended**.

## Recommended Stack

### Core Technologies (all ALREADY in-tree — nothing to add)

| Technology | Version (in-tree → latest live) | Purpose | Why Recommended |
| ---------- | ------------------------------- | ------- | --------------- |
| `figment` (features `toml`,`env`) | 0.10.19 → **0.10.19** (== latest) | User-declared per-endpoint invariants from config | Already the shipped config spine: `Config::load` in `src/config.rs:297` merges `Toml::file` + `Env("EVOCRAWL_")` + `Serialized` CLI overrides (`ConfigOverrides`, `src/config.rs:201`). An `[invariants]` table is a serde-derive struct added to `Config` — the same pattern every existing config section uses. Zero new crate, zero new mechanism. |
| `serde` derive + `serde_json` | serde 1.0.228; serde_json 1.0.150 → **1.0.151** live | Invariant wire format (TOML→struct), JSON body evaluation | In the default graph since v1. `serde_json::Number` (i64/u64/f64) plus `serde_json::value::RawValue` (std feature, already compiled) covers both structural evaluation and raw-literal capture. |
| `oas3` (feature `yaml-spec`, optional) | 0.22.0 → **0.22.0** (== latest) | Spec-derived invariants from recovered OpenAPI 3.1 schemas | Already the `proto-openapi` parser. Verified against docs.rs 0.22.0 source: `ObjectSchema` carries `minimum`/`maximum`/`exclusive_minimum`/`exclusive_maximum`/`multiple_of` as `Option<serde_json::Number>`, `enum_values: Vec<serde_json::Value>`, `required: Vec<String>`, plus `min_length`/`max_length`/`max_items: Option<u64>` and `pattern: Option<String>` — every v11.0 facet family is already parsed; only `src/protocol/openapi.rs` recovery must *thread* them (it currently keeps only name/location/required, `src/protocol/openapi.rs:71-78`). |
| `quick-xml` (default-features=false, optional) | 0.41.0 → **0.41.0** (== latest) | Spec-derived invariants from WSDL/XSD (`xs:simpleType`/`xs:restriction` facets: `minInclusive`/`maxInclusive`/`enumeration`) | Already the `proto-soap` parser; XXE-safe-by-construction bounded pull `Reader` (`src/protocol/soap.rs`, SEC-11, `MAX_WSDL_ELEMENTS`). `import_wsdl` currently recovers operations only — v11 extends the SAME reader to facet elements. No XSD-validation crate exists that is worth taking; facet extraction is ~100 lines over `quick_xml::events::Event`. |
| `regex` | 1.11 (in-tree) | `pattern` facet evaluation | Already a default-graph dependency; no second regex engine. |

### Supporting Libraries (in-tree reuse, by integration point)

| Library / module | Version | Purpose | When to Use |
| ---------------- | ------- | ------- | ----------- |
| `src/detect/inject/differential.rs` (`is_stable`, `three_way_differential`, `DEFAULT_THRESHOLD`) + `src/detect/idor.rs` (`normalize`, `similarity`) | shipped v7 | Stability gating + response similarity for the differential oracle | Every invariant probe pair (in-bounds vs out-of-bounds) MUST be stability-gated before a differential is trusted — the shipped C2 discipline (`three_way_differential` docs: unstable endpoint ⇒ no finding). Reuse verbatim; a second normalizer is prohibited by the v7 precedent ([RT:m5]). |
| `src/detect/harness.rs` `Locus::JsonBody` / `Locus::ProtoBody` / `Locus::XmlBody` doors (`inject_json`, `inject_proto`) | shipped v6/v10 | Probe egress | Invariant probes ride the EXISTING doors through the one gated send chokepoint — extend-never-bypass. No new door needed; a JSON-value (not string-payload) probe variant MAY be added to the existing `inject_json` arm if probes need typed (non-string) JSON values. |
| Hand-rolled `dec` exact-decimal module (NEW in-tree module, no crate) | n/a (~150–250 lines, pure) | Boundary-exact numeric compare + decimal add for money/quantity invariants and cross-field consistency (e.g. `total == Σ line_items`) | See "Money/decimal evaluation" below. Fits the repo's hand-roll discipline (gRPC-Web 5-byte framing, OAST DNS responder, Express-`qs` parser — all hand-rolled to avoid new crates). |
| Hand-rolled acceptance classifier (status-class + structured-error detection over `http::StatusCode` + `serde_json::Value`) | n/a | accepted/rejected/error arm of the differential oracle | The invariant oracle's verdict is acceptance-based (invariant-breaching value ACCEPTED while baseline behaves); body-similarity alone cannot classify acceptance. Small, pure, no crate. |

### Development Tools

| Tool | Purpose | Notes |
| ---- | ------- | ----- |
| `cargo tree -e features -i serde_json` | Banned-feature gate | Verified 2026-07-20: `arbitrary_precision` appears **0 times** even under `--all-features`; `preserve_order` is active only via oas3 under `proto-openapi`. Keep it that way (see What NOT to Use). |
| `nm` cfg-coverage gate + cargo-tree before/after | Byte-unchanged default-binary proof | Existing BUILD gates; the v11 family feature must be dep-free (like `inject`) so both gates pass by construction. |

## Installation

```bash
# NOTHING to install. v11.0 adds zero crates to any graph.
# New code lands behind one dep-free off-by-default feature, mirroring `inject`:
#   bizlogic = ["inject", "proto"]   # reuses Locus doors + differential substrate
# Default graph + Cargo.lock remain byte-unchanged (proved by the existing gates).
```

## Money/decimal evaluation — the i64/f64 pitfall analysis (question b)

`serde_json` (default features, as in-tree) parses numbers to `i64`/`u64`/`f64`:

1. **Integer literals are exact** up to `u64::MAX`; beyond that they silently degrade to `f64` (`as_i64`/`as_u64` → `None`) — a real pitfall for huge IDs/bounds.
2. **`f64` cannot represent integers > 2⁵³ exactly**; any bound or value above that compared via `as_f64` can be off by ≥1.
3. **Decimal literals map to the nearest `f64`** (`0.29` is inexact). For *comparison* the error is ≤1 ulp per operand — harmless everywhere EXCEPT the exact boundary, which is precisely where a bounds oracle lives.
4. **Cross-field sums drift**: `Σ f64` depends on evaluation order; `total == Σ items` needs decimal, not float, arithmetic.
5. **`Number::to_string` for f64 prints shortest-round-trip, NOT the source literal** — you cannot recover `0.290` vs `0.29` post-parse. Raw-literal capture must happen at parse time via `serde_json::value::RawValue` (available in the already-enabled `std` feature; zero cost).

**Recommendation:** a detector-owned parse that captures raw numeric literals (`RawValue` walk), feeding a hand-rolled `dec` module (normalize sign/digits/exponent → exact compare; exact add for sum-consistency). Probe GENERATION is attacker-controlled, so probes are chosen strictly across the boundary by ≥1 unit in the declared precision's last place — making the f64 path safe for integers and the `dec` path necessary only for decimal facets. oas3 hands us bounds as `serde_json::Number`, so spec-derived integer bounds are exact; decimal spec bounds go through the same `dec` comparator via `Number::to_string` (acceptable: spec-side ulp error is a documented honest-limitation, or capture the spec through `RawValue` too).

## Alternatives Considered

| Recommended | Alternative | When to Use Alternative |
| ----------- | ----------- | ----------------------- |
| Hand-rolled `dec` module | `rust_decimal` **1.42.1** (live-verified; deps `arrayvec ^0.7` + `num-traits ^0.2`, both pure-Rust, no `*-sys`/openssl/aws-lc — verified via crates.io dependencies API 2026-07-20) | Only if phase implementation proves exact decimal **multiplication/rounding modes** are needed (e.g. tax/discount cross-field invariants) beyond compare+add. 96-bit/28–29-digit capacity fits money but NOT arbitrary JSON magnitudes — it is not a general answer, so it stays OUT until a finding earns it. Would be optional + feature-gated (default graph byte-unchanged per the quick-xml/serde_norway precedent). Do NOT add `rust_decimal_macros` (optional proc-macro; nothing it offers is needed). |
| `RawValue` raw-literal capture | `serde_json` feature `arbitrary_precision` | Never here: it is a GLOBAL crate feature — feature unification flips `Number` to string-backed for the ENTIRE binary whenever the v11 feature is on, silently changing behavior of every shipped JSON path (config, oas3, report, SARIF). A feature-flag-dependent behavior split across all modules violates the honesty/byte-parity discipline. Rejected. |
| Hand-rolled facet evaluation (4 kinds: bounds/enum/required/cross-field) | `jsonschema` crate (full JSON-Schema validator) | Overkill: pulls a validation engine (+ deps) to use 5% of it; v11 needs facet extraction, not spec-conformant validation (error messages, `$ref` resolution, formats). Rejected. |
| `three_way_differential` reuse | float-cmp/`approx` crates | The differential is stability-gated similarity + acceptance classification, not epsilon float equality; both crates solve the wrong problem. Rejected. |

## What NOT to Use

| Avoid | Why | Use Instead |
| ----- | --- | ----------- |
| ANY new crate for v11.0 | Every required capability is in-tree; the project's zero-new-default-crate discipline + byte-unchanged gates make a dep-free feature the cheapest correct option. | In-tree reuse + the hand-rolled `dec` module. |
| `serde_json/arbitrary_precision` | Global `Number` behavior change via feature unification; silently alters shipped config/oas3/report paths when the v11 feature is enabled. | `serde_json::value::RawValue` capture in the detector-owned parse. |
| `bigdecimal` / `num-bigint` | Arbitrary precision v11 never exercises (money/quantity invariants fit decimal-64-range); pulls a bignum stack for nothing. | `dec` module; `rust_decimal` only if multiplication is earned. |
| `jsonschema` | Full JSON-Schema validation engine for a 4-facet problem; new crate + transitive deps. | Facet evaluation over already-parsed oas3/quick-xml data. |
| `rust_decimal_macros` | Optional proc-macro sugar; no runtime need. | `Decimal::from_str` if `rust_decimal` is ever adopted. |
| XML-Schema validation crates | Immature ecosystem; and SEC-11 requires the XXE-safe bounded quick-xml reader anyway. | Hand-rolled `xs:restriction` facet extraction in `src/protocol/soap.rs`. |
| JSON-diff crates (`json-patch`, `treediff`, …) | Cross-field consistency is a targeted numeric walker, not a general tree diff. | Hand-rolled walker over `serde_json::Value`. |
| `*-sys` / openssl / aws-lc / native-tls | Banned dep class (CI-gated, 9/9 green at v10 close). | n/a — hard rule. |

## Stack Patterns by Variant

**If the invariant is integer-only (quantity ≥ 0, id bounds, enum):**
- Use plain `serde_json::Number` compare (`as_i64`/`as_u64`), no `dec` module involvement.
- Because integer literals are exact to `u64::MAX`; probe strictly across the boundary (max+1, min−1).

**If the invariant is decimal/money or cross-field-sum:**
- Capture raw literals via `RawValue`; compare/add through the hand-rolled `dec` module.
- Because f64 boundary error and order-dependent sum drift are exactly the FPs the honesty contract forbids.

**If the endpoint has neither spec nor user declaration:**
- Emit honest `Unavailable` per the v11.0 contract — never a false clean; no stack component involved.

**If the surface is GraphQL:**
- `required` (NON_NULL) is already recovered (`src/protocol/graphql.rs:329`); GraphQL has no standard min/max facets (custom directives only) ⇒ bounds invariants are declaration-only there. Honest coverage row, no fake derivation.

## Version Compatibility

| Package A | Compatible With | Notes |
| --------- | --------------- | ----- |
| oas3 0.22.0 | serde_json 1.0.x (default features) | `ObjectSchema` bounds typed as `serde_json::Number` — inherits the i64/u64/f64 semantics above; in-tree 1.0.150, live latest 1.0.151, no action needed. |
| quick-xml 0.41.0 | default-features=false streaming Reader | `>=0.41` pins past RUSTSEC-2026-0194 (existing Cargo.toml note); live latest == 0.41.0. |
| figment 0.10.19 | features `toml`+`env` already enabled | Live latest == 0.10.19; the invariants table needs NO new figment feature. |
| rust_decimal 1.42.1 (DEFERRED) | arrayvec 0.7 + num-traits 0.2 | Pure-Rust, musl-clean, banned-class-clean (verified via live deps API); would enter optional + OFF like quick-xml. NOT in any graph today. |

## Integration Points (named)

- `src/config.rs` — `Config` (line 37) + `ConfigOverrides` (line 201) + `Config::load` (line 297): add the invariants table (serde derive, figment TOML/`EVOCRAWL_*` layering).
- `src/cli.rs` — CLI override flags following the existing `idor_auth_bearer` pattern (line 438-441).
- `src/protocol/openapi.rs` — extend param/schema recovery (lines 71-78) to thread oas3 `ObjectSchema` min/max/enum/required/pattern into the surface model.
- `src/protocol/soap.rs` — extend `SoapAdapter::import_wsdl` (line 63) with XSD facet extraction over the existing bounded XXE-safe reader.
- `src/surface.rs` — proto-gated endpoint/operation structs (e.g. `SoapOperation`, `DiscoveredEndpoint`, line 165-166) carry recovered invariant metadata; recovery emits ZERO findings (v10 contract).
- `src/detect/harness.rs` — probes ride `Locus::JsonBody` (line 1134) / `Locus::ProtoBody` (line 559) / `Locus::XmlBody` (line 1160) through the one gated chokepoint.
- `src/detect/inject/differential.rs` — `is_stable`/`three_way_differential` reused for stability gating; new detector module lives under `src/detect/` inside the recursive send-monopoly scan scope, behind one dep-free off-by-default feature (mirrors `inject`/`authvuln`; `nm` cfg-coverage + cargo-tree gates prove default byte-parity).

## Sources

- docs.rs `oas3 0.22.0` source (`spec/schema.rs`, `ObjectSchema` field types) — constraint field types verified directly from source (HIGH).
- crates.io API (live, 2026-07-20) — newest versions: rust_decimal 1.42.1, serde_json 1.0.151, oas3 0.22.0, quick-xml 0.41.0, figment 0.10.19; rust_decimal 1.42.1 dependency list (arrayvec/num-traits required, all else optional) (HIGH).
- In-tree ground truth: `Cargo.toml`, `Cargo.lock` (serde_json 1.0.150), `cargo tree -e features -i serde_json --all-features` (arbitrary_precision absent; preserve_order via oas3 only) (HIGH).
- serde_json docs (Number precision semantics, `arbitrary_precision` global-feature behavior, `RawValue` under `std`) — well-established documented behavior (HIGH; consistent with in-tree observation).
- IEEE 754 double-precision facts (2⁵³ integer boundary, decimal inexactness) — standard (HIGH).
- Unknown/stated honestly: oas3's 3.0-vs-3.1 exclusiveMinimum/exclusiveMaximum shape unification was not separately probed (Cargo.toml already documents "degrades on 3.0"); whether spec-side decimal bounds need RawValue capture depends on the oas3 parse path and is flagged as an implementation-time decision, not a stack gap.

---
*Stack research for: typed-invariant business-logic detection (EvoCrawl v11.0)*
*Researched: 2026-07-20*
