# v16.0 Research — ARCHITECTURE / Integration

**Dimension owner:** `R_Arch`
**Question:** where does HTTP/2 enablement + an h2-desync **detection** oracle family plug into EvoCrawl's existing detect engine, through the ONE gated send door, without forking a second egress client or changing the default binary — and what can that architecture *honestly* support?

---

## 0. Executive verdict (read this first)

**The load-bearing wall, stated up front:** reqwest 0.13's `http2` feature is a well-behaved `hyper`→`h2` client. It **cannot emit the deliberately-malformed/ambiguous frames that every classic h2-desync *smuggling* technique requires** (h2.CL = a `content-length` contradicting the DATA-frame length; h2.TE = a forbidden `transfer-encoding` connection-specific header; header-injection = `\r\n` inside a header value; request-splitting = crafted pseudo-headers). Those techniques — including their *timeout-based detection* variants — need a **raw h2 codec or a second egress stack**, which EvoCrawl's ONE-door invariant forbids (v14 rejected single-connection last-byte-sync races for the same reason).

**Therefore the milestone must reshape into what one well-behaved client can honestly do (all SAFE-by-construction, no poisoning):**

| Milestone oracle | Honest §9.3 status through ONE client | Why |
|---|---|---|
| **h2→h1 downgrade *surface* discovery** | `DiscoveryOnly` | ALPN-negotiate h2 + read back `Response::version()` — proves a front-end speaks h2 (the *precondition* for downgrade smuggling). Benign, no malformed send. |
| **h2.CL smuggling (active oracle)** | `Unavailable` | needs a `content-length` that disagrees with the body; `h2`/`hyper` compute CL from the body and reject/override a contradictory one. Raw codec required → forbidden. |
| **h2.TE / h2→h1 downgrade smuggling (active oracle)** | `Unavailable` | needs a forbidden `transfer-encoding` / CRLF-in-value; `http::HeaderValue` + `h2` reject connection-specific + malformed header fields. Raw codec required → forbidden. |
| **CONTINUATION-flood (CVE-2024-27316)** | `Unavailable` (true unterminated flood); at most `Degraded` for an oversized-header-list *observation* | `h2` always sets `END_HEADERS` and manages CONTINUATION framing internally; an unterminated flood is not emittable. |
| **Rapid-reset (CVE-2023-44487)** | vuln-confirm `Unavailable`; bounded *resilience observation* `Degraded`, **destructive-gated** | confirming the CVE needs sustained flood scale (thousands of streams/s) = read-unsafe → not a confirmable oracle. A tiny open+cancel burst (drop→`RST_STREAM`, no raw codec) can only *observe* GOAWAY/connection-teardown behavior ⇒ Degraded, never Firm. **3-way consensus w/ R_Features + R_Pitfalls.** |

**Net:** the architecture *cleanly* supports **(a) HTTP/2 transport on the one client** and **(b) an honest `h2desync` family that DISCOVERS the h2-downgrade surface + runs a bounded rapid-reset resilience probe, and reports the malformed-frame smuggling oracles `Unavailable` with a precise note** — never a fake `Supported`. This mirrors the v10 `import=Degraded / mutate=PolicyBlocked` and v14 `race=Degraded (observable-proxy)` honesty precedents exactly.

---

## 1. Where HTTP/2 transport enablement plugs in

### 1.1 The client is built in exactly one place — extend it, don't fork

Every `Identity` builds its own `reqwest::Client` via `reqwest::Client::builder().use_preconfigured_tls(tls)…` — four constructors, all in `src/detect/harness.rs`: `anonymous` (`:53`), `authenticated` (`:79`), `authenticated_with_jar` (`:108`), `from_crawl_session` (`:142`); plus the crawl/fetch clients in `src/fetch.rs` (`build_client :40`, `build_crawl_client :62`). All share one TLS config from `rustls_config()` (`src/fetch.rs:15`). **HIGH** (file:line verified).

HTTP/2 enablement is a **client-builder + TLS-config change on this existing client**, not a new client. Two edits, both feature-gated:

1. **Add the reqwest `http2` cargo feature** (see §4). It pulls only pure-Rust `h2` + `hyper/http2` — **no `aws-lc`** (verified below). **HIGH.**
2. **Advertise the h2 ALPN token on the preconfigured rustls config** (the load-bearing subtlety, §1.2).

### 1.2 The ALPN integration point (the one non-obvious wall)

`rustls_config()` (`src/fetch.rs:15-28`) builds the `rustls::ClientConfig` with the ring provider and **sets no `alpn_protocols`** (verified — the returned `tls` has an empty ALPN list). **HIGH.**

`h2`'s own docs state: *"The user must handle ALPN … themselves"* (docs.rs/h2 index, **HIGH**). reqwest normally injects the h2 ALPN token itself — **but only when it owns the TLS config.** With `use_preconfigured_tls` (deprecated alias of `tls_backend_preconfigured`) reqwest consumes the caller's `ClientConfig` as an opaque value and does **not** rewrite its `alpn_protocols`. So over TLS, **h2 will never be negotiated unless `rustls_config()` sets `alpn_protocols = [b"h2", b"http/1.1"]`.** **MEDIUM** (behavior inferred from the h2 docs + reqwest's preconfigured-TLS contract; **must be smoke-tested in a phase-0 spike** — hit a known-h2 origin and assert `Response::version() == HTTP_2`).

**Invariant-critical:** unconditionally adding ALPN would change the DEFAULT binary's TLS ClientHello (new ALPN extension) → violates *byte-unchanged default*. The ALPN mutation therefore **must be `#[cfg(feature = "h2")]`-gated** inside `rustls_config()` (or a gated variant). With the feature off, the ClientHello is byte-identical. **HIGH** (this is the standard cfg-coverage discipline used for every prior family; `nm` cfg-coverage gate proves it).

- **Rejected alternative:** `ClientBuilder::http2_prior_knowledge()` ("Only use HTTP/2", docs verified) skips ALPN and *forces* h2 — but a black-box scanner must also talk h1 to h1-only origins, so prior-knowledge would break the default crawl path. Use ALPN advertising **both** protocols and let the server choose. **HIGH.**

### 1.3 How a Detector requests h2 vs h1, and how the negotiated version is surfaced

Per-request version selection exists: `RequestBuilder::version(Version)` (reqwest 0.13.4, docs verified). **HIGH.** The clean seam is the single request-builder factory `Harness::build_request` (`src/detect/harness.rs:1399-1537`) — every locus arm produces the `RequestBuilder` that flows to the sole `identity.auth_ctx.send()` at gate 7. Three sub-options, in order of preference:

- **(A) Preferred — a per-candidate version hint.** Add a `#[cfg(feature="h2")]` field (e.g. `http_version: Option<http::Version>`) to `Candidate` (`src/detect/candidate.rs:83-96`) *or* a new `Locus` arm carrying it, and apply `.version(v)` once in `build_request` before returning. Mirrors how `Locus::Header`/`Locus::ProtoBody` were added as cfg-gated arms with zero default codegen change (`candidate.rs:38-61`). **HIGH** (pattern-proven).
- **(B) A dedicated gated door** `Harness::send_versioned(identity, url, method, version)` alongside `inject_proto`/`ws_send` — same gate chain via `inject_as_gated`, `.version()` applied in the builder. Use if the family needs h1-vs-h2 differential of the *same* concrete request without a synthetic candidate. **HIGH** for the gate reuse; the door body carries a `#[cfg(feature="test-bypass")]` control (see §2.3).
- **Surfacing the negotiated version:** add `version: http::Version` (or a `String` for wire-stability, per the RT:B1 owned-`String` discipline) to `HarnessResult` (`src/detect/harness.rs:216-229`), populated from `response.version()` right beside the existing `status`/`headers`/`final_url` reads (`:475-477`). This is the **ground-truth readback** the oracle keys on — it never trusts the *requested* version, only what actually negotiated. **HIGH** (`reqwest::Response::version()` is long-standing; confirm exact call in the spike).

> **Honesty note on per-request h1↔h2 to the SAME origin:** with ALPN advertising both, hyper-util's pool *may* keep distinct h1 and h2 connections per origin, so `.version(HTTP_11)` vs `.version(HTTP_2)` *should* let a differential oracle exercise both. **MEDIUM** — verify in the spike. If it proves unreliable, the honest fallback (still ONE client, no fork) is: run the probe, read `Response::version()`, and if the intended version didn't negotiate, record `NotObserved`/`Degraded` rather than a false result.

### 1.4 Dependency safety (confirm no `aws-lc`)

reqwest 0.13.4 `Cargo.toml` (verified from source): `http2 = ["dep:h2", "hyper/http2", "hyper-util/http2", "hyper-rustls?/http2"]`. `h2 = "0.4"` is pure Rust. **`aws-lc` enters ONLY via reqwest's `rustls` feature** (`rustls = ["__rustls-aws-lc-rs", …]`), which the repo already avoids by using `rustls-no-provider` + a hand-built ring `ClientConfig` (`Cargo.toml:58,66`; `fetch.rs:19-21`). Enabling `http2` does **not** re-add the `rustls`/`__rustls-aws-lc-rs` feature. **HIGH.** → banned-dep-class-clean; `h2` is a NEW crate in the *`h2`-feature* graph only, default graph byte-unchanged. (The Stack dimension owns the full cargo-tree / Cargo.lock diff — flag `R_Stack` to confirm `h2 0.4` + its deps `fnv`/`slab`/`indexmap`/`atomic-waker`/`http`/`bytes`/`tokio` are all already-in-lock or pure-Rust.)

---

## 2. Where the h2-desync oracle family lives

Mirror the v14 `race` family structure exactly — it is the closest precedent (bounded concurrent burst, observable-proxy `Degraded`, destructive-gated, primitive-in-harness).

### 2.1 Module layout — `src/detect/h2desync/**`, gated `h2` (or `desync`, see §4)

```
src/detect/h2desync/
  mod.rs            # pub mod + `_h2desync_bypass_direct_send` grandchild control (mirror race/mod.rs:63)
  reserved.rs       # honest-Unavailable reserved-name detector (mirror race/reserved.rs)
  coverage.rs       # re-export FamilyCoverage + honest_status + `*_degraded` observable-proxy fn
  knobs.rs          # bounded burst caps for the rapid-reset probe (mirror race/knobs.rs)
  downgrade.rs      # DiscoveryOnly: ALPN-h2 + Response::version() readback (surface discovery)
  rapid_reset.rs    # Degraded, destructive-gated: bounded RST_STREAM burst + mitigation observe
  contract.rs       # PURE verdict fn over synthetic outcome vectors (mirror race/contract.rs)
```
Register in `src/main.rs` behind the family cfg, beside the v14 race registrations (`main.rs:770-923` shows the exact `registry.register(Box::new(...))` pattern). **HIGH** (pattern-proven).

The whole tree is gated (parent `#[cfg(feature="h2")] pub mod h2desync;` in `detect/mod.rs`, mirroring `#[cfg(feature="race")] pub mod race;` at `mod.rs:96-97`), so the default binary neither compiles nor links any of it — proven by the `nm` cfg-coverage gate + the no-always-compiled-source-diff guard. **HIGH.**

### 2.2 Each oracle is a `Detector` (trait unchanged)

Implement `detect::Detector` (`src/detect/mod.rs:118-152`): `name()` + `candidates(surface)` + `run(candidate, harness)` + override `family_coverage()` (`:148-151`). `run` goes **only** through the harness — never a direct send (`:126-128`). The reserved-name detector reports `Unavailable` from the first file (mirror `race/reserved.rs:40-49`), so every family name is `--scan`-selectable and renders in §9.3 from day one, never a silent clean. **HIGH.**

### 2.3 Reusing the ONE door + budget + destructive gate

- **Downgrade discovery** issues a benign GET and reads `HarnessResult.version` — routes through `inject_as` / a `send_versioned` door → the IDENTICAL gate chain `scope→method→destructive→budget→rate→send()` (`harness.rs:429-473`). A GET is non-destructive ⇒ passes gate 2 regardless of `--allow-destructive`. **HIGH.**
- **Rapid-reset probe** is a **bounded concurrent burst that is cancelled** — architecturally the twin of `Harness::race_burst` (`harness.rs:1334-1397`): K borrows of `&self` driven via `futures::future::join_all`, metered against a **reserved `EnumBudget` partition** (`harness.rs:297-359`) so it NEVER decrements the shared detect budget (non-starvation), with a `knobs.rs` hard cap (mirror `RACE_K_CAP=30`, `race/knobs.rs:13`). Dropping each stream's future sends `RST_STREAM`. The primitive lives **inside `harness.rs`** (the sanctioned sender), `#[cfg(feature="h2")]`, exactly as `race_burst` does — **no new egress door, no second client.** **HIGH** for the structure; **MEDIUM** that reqwest-future-drop → prompt `RST_STREAM` gives a usable rapid-reset signal (spike it).
- **Destructive gate:** a reset-flood is a DoS-class probe ⇒ **hard `--allow-destructive`** (gate 2), same as `ws_send` treats a WS frame as write-ish (`harness.rs:762-766`) and the race burst. Without it → `MethodDenied`, neutral, family `PolicyBlocked`. **HIGH.**
- **Send-monopoly proof:** the family lives *inside* the `detect::` scope, so the shipped recursive `sec_regression.rs` source-scan covers `h2desync/**` path-aware; add a `_h2desync_bypass_direct_send` grandchild control (mirror `race/mod.rs:54-68`) + a burst-body-scoped no-new-egress assertion for the harness-exempt primitive (mirror the `race_burst` guard, `harness.rs:1344-1350`). **HIGH.**

### 2.4 Safe-by-construction (the DANGEROUS-family discipline)

Request smuggling can poison a shared cache / a real victim's request. **Every v16 oracle is self-referential / observational and NEVER injects a prefix into another party's stream:**
- downgrade discovery sends a normal request to itself and inspects its OWN negotiated protocol;
- the rapid-reset probe resets its OWN streams and observes the server's OWN connection-level reaction (GOAWAY/close);
- the malformed smuggling oracles are **not implemented at all** (they are `Unavailable`) — so there is no code path that could emit a smuggling prefix, by construction. This is stronger than "gated": the capability is architecturally absent. **HIGH.**

---

## 3. Honest §9.3 capability reporting

### 3.1 Reuse the existing lattice verbatim — no new status

The 7-status `CapabilityStatus` (`src/capability.rs:26-45`) and the ONE shared `honest_status()` decision (`src/capability.rs:169-186`) cover every v16 case; **do not add a status** (v11/v14 both reused it verbatim — `race/coverage.rs:20`). Rows flow via `Detector::family_coverage()` → `run_scan` (`detect/mod.rs:444-450`) → `ScanReport.family_coverage` (`:232-234`) → JSON/NDJSON/SARIF, gated + `skip_serializing_if` so default output is byte-identical (`:337-345`). **HIGH.**

### 3.2 The mapping — "infeasible-through-one-client" renders honestly, never fake-`Supported`

`honest_status(precondition_absent, destructive_gated_off, observational, fired_hit)` precedence (`capability.rs:154-163`) maps the v16 families as:

- **Malformed-frame smuggling oracles (h2.CL, h2.TE, CONTINUATION-flood):** these are **not "not observed" and not "policy blocked"** — they are *architecturally unexercisable through the one well-behaved client*. That is exactly `Unavailable` (*"Adapter absent or a required dependency/feature is missing"*, `capability.rs:38-39`) — here the missing capability is **raw h2 frame control**, which the ONE-door invariant refuses to add. The row's `note` must say so precisely, e.g.:
  > `"h2.CL active oracle Unavailable: emitting a content-length that contradicts the DATA-frame length requires a raw h2 codec / second egress stack; EvoCrawl's single gated reqwest client is well-behaved by construction (hyper→h2 computes CL from the body). Surface discovery reported separately."`

  This is the honest analogue of the v10 gRPC "opaque payloads honestly `Degraded` (no guessed decode)" and v14 "distinct-connection count declared NON-observable" moves (`race/coverage.rs:14-18`). **A fake `Supported` here would be a false-clean on a critical-severity class — explicitly prohibited.** **HIGH.**
- **h2→h1 downgrade surface discovery:** `DiscoveryOnly` (*"Operations can be identified but not fully exercised"*, `capability.rs:31-32`) — we can *identify* an h2-fronted origin (the desync precondition) but cannot *exercise* the smuggle. **HIGH.**
- **Rapid-reset (3-way reconciled w/ R_Features + R_Pitfalls):** split honestly into two rows. **(a) vuln-confirm = `Unavailable`** — CVE-2023-44487 only manifests at sustained flood scale (thousands of streams/s on one conn), which breaches read-safe; a bounded probe cannot distinguish "vulnerable" from "healthy, under-pushed," so there is NO Firm-positive to report. **(b) bounded resilience *observation* = `Degraded`** (`observational=true`), keyed only on observable proxies (did a small open+cancel burst trigger GOAWAY/connection-teardown/latency-climb vs an identical burst of *completed* requests — the discriminating negative control); `PolicyBlocked` without `--allow-destructive`. Hard caps per R_Pitfalls: ~5–10 concurrent open+immediate-cancel, single short round, rate-limited through gate 5, **abort on first latency climb** — orders below attack volume, never approaching a DoS. **Correction to R_Pitfalls' "lead with the SETTINGS_MAX_CONCURRENT_STREAMS static tell":** that value lives on the raw `h2` handle (`SendRequest::current_max_send_streams`, docs-verified) which reqwest does NOT surface — through the one well-behaved client the peer SETTINGS frame is **not reachable**, so the zero-churn static observation is itself `Unavailable` (only the bounded churn observation is available). **MEDIUM** (reqwest-hides-SETTINGS inferred; confirm in P-0).

### 3.3 Firing negative control (per-family, mandatory)

Every family ships a control that proves the oracle *can* fire and the status *can* flip — never vacuous. For downgrade discovery: an h1-only origin ⇒ `Response::version()==HTTP/1.1` ⇒ the family does NOT emit a downgrade-surface finding (proves it discriminates). For rapid-reset: a synthetic outcome vector in the pure `contract.rs` verdict test (mirror `race/coverage.rs` tests, `:38-83`) that flips `Degraded`↔`NotObserved` on observable inputs. **HIGH** (pattern-proven).

---

## 4. Feature-gate layout + phase build order

### 4.1 Feature layout (OFF by default, default binary byte-unchanged)

Add to `Cargo.toml [features]` (`Cargo.toml:129-250`):

```toml
# v16.0 HTTP/2 transport + black-box h2-desync detection — OFF by default so the default
# single-static-musl graph + binary are byte-unchanged (nm cfg-coverage gate proves it).
# Turns on reqwest's pure-Rust `http2` (dep h2 0.4; NO aws-lc — that only enters via reqwest's
# `rustls` feature, which the repo avoids via rustls-no-provider). Gates: the ALPN mutation in
# rustls_config, the per-request version seam in build_request, the version readback on
# HarnessResult, and the entire src/detect/h2desync/** family + its in-harness burst primitive.
h2 = ["reqwest/http2"]
```

- **One umbrella token `h2`** (not two) unless a sub-split is needed — matches the `race = ["inject"]` single-token precedent (`Cargo.toml:250`). If the family later grows an independently-shippable slice, split `desync = ["h2"]` for the oracle family vs `h2` for bare transport; **default = neither.** **HIGH.**
- **`reqwest/http2` passthrough** is the only dep edge — analogous to `proto-ws = ["dep:reqwest-websocket"]` (`Cargo.toml:160`) and `oast-interactsh = [… "reqwest/json"]` (`Cargo.toml:188`), both existing reqwest-feature-passthrough precedents. **HIGH.**
- The three always-compiled files touched (`fetch.rs` ALPN, `harness.rs` version seam + `HarnessResult` field + burst primitive, `candidate.rs` version hint) carry **zero un-gated lines** under this feature — the cfg-coverage gate + no-source-diff guard enforce it, exactly as v14 race did for its `harness.rs` edits (`Cargo.toml:246-249`). **HIGH.**

### 4.2 Suggested phase build order (risk-first, demoable each phase)

1. **P-0 — feasibility spike (throwaway, gates the whole milestone).** Behind `h2`: set ALPN in `rustls_config`, enable `reqwest/http2`, hit a known-h2 origin, assert `Response::version()==HTTP_2`; then attempt to send a contradictory `content-length` and a `transfer-encoding` header and **confirm `h2`/`hyper` reject/override them** (proves the wall empirically). *Output = the honest status assignment for §3.2.* If h2 does NOT negotiate under preconfigured-TLS, this phase reshapes the ALPN approach before any oracle is built. **This is the single highest-risk unknown — do it first.**
2. **P-1 — transport enablement.** ALPN cfg-gate + `HarnessResult.version` readback + `build_request`/door version seam + cargo-tree/`nm`/no-source-diff gates green. Demo: a scan reports negotiated protocol per request; default binary byte-identical.
3. **P-2 — downgrade-surface discovery family (`DiscoveryOnly`).** `h2desync/downgrade.rs` + reserved-name detector + §9.3 rows + firing control. Demo: h2-fronted origin flagged, h1-only origin not.
4. **P-3 — rapid-reset resilience probe (`Degraded`, destructive-gated).** `rapid_reset.rs` + `knobs.rs` bounded caps + reserved `EnumBudget` partition + the in-harness burst primitive + `_h2desync_bypass_direct_send` control + burst-body no-new-egress assertion. Demo: bounded reset burst under `--allow-destructive`; observable-proxy `Degraded`; `PolicyBlocked` without the flag.
5. **P-4 — honesty close + security review.** Assert h2.CL/h2.TE/CONTINUATION render `Unavailable` with precise notes; per-family firing controls; the DANGEROUS-family safe-by-construction review (no smuggling-prefix code path exists). Docs/§9.3 lattice refresh.

Prereqs are strictly serial only where real: P-0 gates everything; P-1's `HarnessResult.version` + version seam are the shared contract P-2/P-3 both consume, so P-1 is done inline before fanning out P-2/P-3.

---

## 5. The feasibility wall — what the architecture can honestly support through one client

| Capability | One well-behaved reqwest client? | Honest outcome |
|---|---|---|
| Negotiate h2 via ALPN + read back negotiated version | **Yes** | transport enablement; `Response::version()` ground truth |
| Prefer h1 vs h2 per request (`.version()`) | **Yes** (readback-verified) | differential probing input |
| h2→h1 downgrade *surface* discovery | **Yes** (benign) | `DiscoveryOnly` |
| Bounded rapid-reset *resilience observation* | **Partial** (drop→RST_STREAM; caps ~5–10, abort-on-latency) | `Degraded` (observable-proxy), destructive-gated |
| Rapid-reset *vuln confirmation* (CVE-2023-44487) | **No** — needs flood scale = read-unsafe | `Unavailable` |
| Read peer `SETTINGS_MAX_CONCURRENT_STREAMS` | **No** — on raw h2 handle, reqwest hides it | `Unavailable` |
| Oversized-header-list observation | **Partial** | `Degraded` at most |
| h2.CL — `content-length` ≠ DATA length | **No** — h2/hyper compute CL, reject conflict | `Unavailable` |
| h2.TE — forbidden `transfer-encoding` | **No** — RFC 9113 §8.2.2 connection-specific ⇒ h2 refuses | `Unavailable` |
| Header-injection — `\r\n` in header value | **No** — `http::HeaderValue` rejects at construction | `Unavailable` |
| Request-splitting — crafted pseudo-headers | **No** — hyper builds pseudo-headers from method/URI | `Unavailable` |
| Unterminated CONTINUATION flood | **No** — h2 always sets `END_HEADERS` | `Unavailable` |

**Rejected architectural escape hatch (documented for the architect):** a raw h2 codec (TCP+rustls + hand-rolled framing) *could* physically live INSIDE `harness.rs` under the `h2` gate — like `race_burst` does — **without** a second `reqwest::Client`. But it is a **new send-class** (own connection, own TLS wiring, own flow-control) that directly contradicts the co-driver-locked scope "*enable HTTP/2 on the one gated client — extend it, never fork a second egress stack*," and it re-opens exactly the frame-control complexity v14 rejected. **Recommendation: do NOT build it this milestone.** Ship well-behaved h2 + honest `Unavailable` for the malformed oracles. If frame-level smuggling detection is ever in scope, it is its own milestone with its own invariant renegotiation.

---

## 6. Confidence ledger & sources

**HIGH (source/file:line verified):**
- Client built only in `harness.rs`/`fetch.rs`; gate chain `harness.rs:429-473`; `build_request` seam `harness.rs:1399-1537`; `HarnessResult` `:216-229`; `race_burst` primitive `:1334-1397`; `EnumBudget` `:297-359`.
- `Detector` trait + `family_coverage` threading `detect/mod.rs:118-152, 444-450`; `race` module/registration precedents `race/mod.rs`, `main.rs:770-923`.
- `CapabilityStatus`/`honest_status` `capability.rs:26-45,169-186`; race observable-proxy honesty `race/coverage.rs:8-31`.
- `rustls_config()` sets no ALPN `fetch.rs:15-28`.
- reqwest 0.13.4 `http2 = ["dep:h2","hyper/http2","hyper-util/http2","hyper-rustls?/http2"]`; `aws-lc` only via `rustls`/`__rustls-aws-lc-rs` (reqwest `Cargo.toml`, source-verified). `RequestBuilder::version` + `ClientBuilder::http2_prior_knowledge`/`http2_*` (docs.rs/reqwest 0.13.4).
- h2 docs: *"user must handle ALPN … themselves"* (docs.rs/h2 0.4.15).
- Every h2-desync technique requires malformed sends — h2.CL (Netflix, CVE-2021-21295), h2.TE (AWS ALB; RFC quote *"any message containing connection-specific header fields MUST be treated as malformed"*), header-injection/request-splitting (Netlify/Jira) — James Kettle, *HTTP/2: The Sequel is Always Worse*, PortSwigger Research, 2021-08-05 (https://portswigger.net/research/http2).
- CVEs: rapid-reset = CVE-2023-44487; CONTINUATION-flood = CVE-2024-27316. Request-smuggling class = CWE-444; resource-exhaustion DoS = CWE-400 (NEVER CWE-840 — MITRE prohibited category, per the race CWE discipline `race/reserved.rs:25`).

**MEDIUM (inferred; smoke-test in P-0):**
- reqwest's `use_preconfigured_tls` does not override the config's ALPN ⇒ we must set `alpn_protocols` ourselves (inferred from h2's "handle ALPN yourself" + reqwest's opaque-preconfigured-TLS contract).
- Per-request h1↔h2 to the SAME origin via `.version()` + hyper-util pool holding both connection types.
- reqwest future-drop → prompt `RST_STREAM` yields a usable rapid-reset signal.
- Exact `reqwest::Response::version()` call site (long-standing API; confirm in spike).

**Hand-offs:** `R_Stack` owns the full `h2 0.4` cargo-tree / Cargo.lock diff + banned-dep confirmation; `R_Features` owns the concrete detection-signal design (what differential/timing signals each oracle keys on); `R_Pitfalls` owns the rapid-reset DoS-safety bound + false-positive spine.
