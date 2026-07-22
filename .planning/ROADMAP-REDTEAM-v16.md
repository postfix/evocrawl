# Roadmap Red-Team — v16.0 Honest HTTP/2 transport + safe h2 detection

**Gate:** independent adversarial pre-mortem on the DRAFTED v16 roadmap (phases 91–95), BEFORE lock.
**Method:** code-verified against HEAD `944406d` (grep/read/cargo-registry inspection — file:line re-verified,
NOT trusted from the roadmap). **Outcome:** 1 BLOCKER + 3 MAJOR + 3 MINOR — ALL FOLDED into REQUIREMENTS.md +
ROADMAP.md before lock.

## Verdict

The roadmap is fundamentally SOUND and unusually well-grounded — its central honesty thesis (the named
malformed-frame h2-desync suite is architecturally unreachable through the one gated well-behaved
reqwest→hyper→h2 client) is CORRECT, and every stack/dep claim was independently source-verified. One BLOCKER
stopped the milestone from compiling as specified (the `h2probe` feature token pulled neither `proto` nor
`inject`, yet the entire §9.3 honesty machinery it advertises is `#[cfg(any(proto,inject))]`/`#[cfg(inject)]`-
gated), plus three MAJORs — the sharpest that neither the ALPN-over-TLS negotiation (FORK 2) nor the h2-vs-h1
downgrade differential (H2DESYNC-01) can be produced/validated as originally claimed through one ALPN=All
client on a net-free h2c cleartext substrate. All cleanly foldable; the transport + hidden-h2 +
Unavailable-honesty core is solid.

## Confirmed TRUE (independently source-verified — the solid ground)

- `h2` is NOT in `Cargo.lock` (0 hits) and `aws-lc` is NOT in `Cargo.lock` (0 hits) at HEAD.
- `rustls_config()` (`fetch.rs:15-28`) sets NO `alpn_protocols` today → the cfg-gate-to-add-ALPN approach is
  sound for a byte-unchanged default ClientHello.
- reqwest 0.13.4 (locked): `http2 = ["dep:h2","hyper/http2","hyper-util/http2","hyper-rustls?/http2"]`;
  `aws-lc` enters ONLY via `__rustls-aws-lc-rs` (full `rustls`), NOT via `rustls-no-provider`. Repo uses
  `rustls-no-provider,cookies,form,multipart` + a separate `rustls` dep with `ring`. `reqwest/http2` adds h2,
  no aws-lc. (Verified against the actual pinned version, not just master.)
- `banned-dep-gate.sh` `RACE_EXTRA_BANNED` (line 247) bans `h2`; the race synthetic control (271-288) asserts
  h2 detection. A NEW separate h2probe clause is needed and must not touch the race ban — exactly as stated.
  The main `BANNED` regex (line 26) does NOT list h2, so an h2probe graph passes the main gate.
- `capability.rs` has the 7-status `CapabilityStatus` (28-45) + `honest_status()` (169); DiscoveryOnly /
  Degraded / Unavailable all expressible with NO new status.
- The v14 `race` family exists at `src/detect/race/**` with `_race_bypass_direct_send` (race/mod.rs:64) +
  registration in `main.rs:1021-1035` — the mirror precedent is real.
- `harness.rs` cited lines all correct: `HarnessResult` (216-229), gate chain (429-473), response reads
  (475-478), `build_request` (fn @1400), `race_burst` (fn @1335).
- reqwest 0.13.4 API exists: `RequestBuilder::version()`, `Response::version()`,
  `ClientBuilder::http2_prior_knowledge()`.
- **FORK 2 premise source-CONFIRMED (upgraded from MEDIUM):** `use_preconfigured_tls` → `TlsBackend::
  BuiltRustls` (client.rs:642-685) passes the rustls ClientConfig THROUGH UNTOUCHED; reqwest sets ALPN only
  in its own `Rustls` branch (client.rs:822-842). So h2 will NOT negotiate over TLS unless the repo sets ALPN
  itself — the architecture is correct.
- SEC-18 substrate is a proven pattern (`tests/sec_regression.rs` recursive path-aware scan + per-family
  bypass controls + body-scoped no-new-egress asserts; `tests/race_cfg_coverage.rs` sha pin + nm markers +
  no-source-diff guard; `tests/banned_dep_gate.rs` tree-sha).
- Dev-dep h2 fixture server is safe: the byte-unchanged sha + banned-dep gates use `cargo tree -e no-dev`
  (excludes dev-deps); h2 is pure-Rust; h2c cleartext loopback → no rustls/aws-lc in the DEV graph.

## Findings + fold

| ID | Sev | Phase | Challenge | Fold |
|---|---|---|---|---|
| BLOCKER-1 | BLOCKER | 91 (+all) | `h2probe = ["reqwest/http2"]` pulls neither proto nor inject, but the §9.3 machinery (`capability.rs` `#[cfg(any(proto,inject))]`; `Detector::family_coverage`/`ScanReport.family_coverage`/aggregation `#[cfg(inject)]`) does NOT compile in an h2probe-only build ⇒ 92-SC3/93-SC2/94-SC3/95-SC1 + constraint 5 unsatisfiable. | Feature token → `h2probe = ["inject", "reqwest/http2"]` (byte-unchanged-safe: `inject=[]`, zero crates, off-by-default; the `race=["inject"]` precedent). Folded: FORK 3, H2-01, constraints 1-2, P91-SC1, Overview. Side effect (as with race): `--features h2probe` also registers the 7 inject families; `--scan` narrows. |
| MAJOR-1 | MAJOR | 91 | P91-SC1 claimed the net-free h2c loopback validates the FORK-2 ALPN cfg-gate — but h2c uses `http2_prior_knowledge()` over CLEARTEXT (forces `http2_only`, never touches the BuiltRustls/ALPN path), so it CANNOT test "does ALPN over TLS negotiate h2". | Split P91-SC1: (a) h2 codec + `Response::version()` readback net-free via h2c; (b) ALPN-over-TLS via a dev-dep rustls+ring self-signed TLS loopback fixture (no aws-lc, `-e no-dev`-invisible) OR a CI/manual live check. FORK-2 premise source-confirmed at BuiltRustls, so the "reshape if ALPN fails" branch is about the TLS-fixture result. Folded: H2-01, P91-SC1. |
| MAJOR-2 | MAJOR | 91/92 | H2-02/H2DESYNC-01 rested on a per-request `.version()` seam to get both h2 and h1 legs — but reqwest routes all non-H3 versions through the SAME pooled hyper client; an ALPN-negotiated h2 connection sends EVERY request as h2, `.version(HTTP_11)` does NOT downgrade it ⇒ the differential silently collapses to always-NotObserved. | Use a version-pinned client PAIR (one `http1_only`/ALPN=[http/1.1] + one h2) on the SAME `rustls_config` + same gated `inject_as_gated` door — an EXTENSION, not a 2nd egress. P91 spike records the mechanism. Folded: H2-02, H2DESYNC-01, constraint 2, Overview. |
| MAJOR-3 | MAJOR | 91 | Constraint 2 claimed ALL builder sites are `harness.rs:53/79/108/142` + `fetch.rs:40/62` — grep found MORE: `fetch.rs:86`, `login.rs:267`, `oauth.rs:107`, `oast/interactsh.rs:127` (+ `Client::new()` in session.rs). The ALPN change lands in the SHARED `rustls_config()` ⇒ touches every rustls_config client. | Corrected the builder-site inventory; state the ALPN mutation is in the shared `rustls_config()` (acceptable: ALPN advertises both + h2probe off by default; `oast/interactsh.rs:127` uses reqwest-default TLS = separate carve-out); nm cfg-coverage + no-source-diff guard cover the `fetch.rs` edit (already listed in BUILD-31). Folded: constraint 2, Overview. |
| MINOR-1 | MINOR | 91/93 | P91-SC3's wall-proof (contradictory CL + transfer-encoding rejected) strongly implies SC3(ii)'s planting vector is ALSO walled ⇒ P93 almost certainly renders Branch B (Unavailable) — a whole phase for a render-Unavailable outcome. | Acknowledge Branch B is the EXPECTED outcome; right-size P93 (deliverable = the honest Unavailable row + the source-scoped no-smuggling-prefix assertion). Decouple the H2-01/H2-02 transport SCs from the SC3 gate_result within P91. Folded: P93 goal, P91-SC1. |
| MINOR-2 | MINOR | 94 | H2DESYNC-03 keyed on "GOAWAY / teardown / latency" — but reqwest hides the h2 connection; GOAWAY is not a directly-readable signal (manifests only as follow-up errors/latency). | Reworded the observable proxy → "connection error-rate / latency-climb on a follow-up burst vs an identical burst of completed requests" (the v14 observable-proxy Degraded pattern); dropped GOAWAY-as-direct-signal. Folded: H2DESYNC-03, P94-SC1. |
| MINOR-3 | MINOR | 92 | H2-03 hidden-h2 was labeled "Supported/DiscoveryOnly" — but a prior-knowledge probe only IDENTIFIES an h2-only origin (no execute/mutate axis); `Supported` overreaches the enum definition. | Pinned to a single status: `DiscoveryOnly` (`capability.rs:31-32`). Folded: H2-03, constraint 5, Reshape headline, BUILD-32 docs note, ROADMAP Overview + P92 heading + traceability. |

## Note

Read-only analysis; the red-team edited no files. The one research claim graded on API-surface evidence
(rather than direct h2-internal `check_headers` source re-read) is that no frame-level control is reachable —
independently corroborated by the reqwest public-API surface. All BLOCKER/MAJOR findings folded before lock;
MINORs folded as polish.

---
*v16.0 roadmap-red-team — code-verified independence gate, all findings folded. HEAD 944406d.*
