# v8.0 STACK — OAST / out-of-band collaborator client + built-in listener: dependency & tooling analysis

_Author: V8ResearchStack (`skill://anvil-research`, stack/tooling lens). Protocol facts verified against the **actual interactsh Go source** (`projectdiscovery/interactsh`, `main` branch) — NOT from blog posts, several of which are wrong on the crypto (see §2.1). Crate facts verified against this repo's `Cargo.toml` + `Cargo.lock` (2026-07-18) and crates.io/RustCrypto upstream._

---

## 0. Headline verdict

- **New crates are UNAVOIDABLE for the external-client (`oast`) path, but ALL land off-by-default.** An interactsh-compatible client is defined by a fixed crypto handshake (RSA-OAEP-unwrap of an AES key, AES-256-CTR data decrypt). There is no cleartext mode; talking to any standard `interactsh-server` (self-hosted or hosted `oast.*`) *requires* those primitives. Ring/rustls do **not** expose RSA-OAEP decryption or a raw AES-CTR stream to application code, so the client must add pure-Rust RustCrypto crates (`rsa`, `aes`, `ctr`, `sha2` + their transitive deps).
- **The built-in listener (`oast-listener`) path needs NO crypto crates** — it captures interactions locally, so it never polls or decrypts. It needs a DNS building block (`hickory-server`/`hickory-proto`) and can reuse `hyper` (already in the default graph via reqwest) for the HTTP capture endpoint.
- **The DEFAULT single-static-musl binary stays byte-unchanged**, exactly as `inject`/`proto`/`persist` do: every v8 crate is `optional = true` and reachable ONLY through new OFF-by-default features (`oast`, `oast-listener`). `cargo tree -e no-dev` for the default build is identical before/after.
- **Banned class stays clean.** All proposed crates are **pure-Rust** and **musl-static-safe** — none is a `*-sys` C-linking crate, none pulls OpenSSL / aws-lc / a second TLS stack. Confirmed absent from the current lock today: `openssl`, `openssl-sys`, `native-tls`, `aws-lc-rs` (grep of `Cargo.lock`). The one caveat is a RUSTSEC advisory on `rsa` (§4), which is a low-severity fit for this trust model, not a banned-class violation.
- **reqwest is reused, not replaced.** register/poll/deregister are plain HTTP(S) GET/POST → go through the existing reqwest 0.13 + rustls+ring client via the `Harness` chokepoint, consistent with the v6 §9.2 "no parallel client" discipline.

---

## 1. What OAST actually requires from the stack

The v8 OOB families (time/OOB blind SQLi + cmdi, SSRF, OOB XXE, RFI) all reduce to the same primitive: **inject a payload containing a unique callback host/URL, then observe whether that host was contacted out-of-band.** Two ways to observe:

1. **External collaborator (default, `oast`):** the binary registers with an interactsh-compatible server, embeds the server-issued subdomain in probes, and polls the server for interactions. Needs only a URL + optional auth token — NO inbound listener, NO open ports on the scanner host. This is the pragmatic single integration point (§3).
2. **Built-in listener (opt-in, `oast-listener`):** the binary itself runs an authoritative DNS server + HTTP capture endpoint on a domain the operator controls, and reads interactions directly (no polling, no crypto). Needs inbound network + DNS delegation.

Both are OFF the default binary.

---

## 2. Interactsh client protocol (source-verified)

Endpoints (all HTTP, three routes) — verified in `pkg/server/http_server.go` router and `pkg/client/client.go`:

| Route | Method | Body / query | Purpose |
|---|---|---|---|
| `/register` | POST | JSON `{public-key, secret-key, correlation-id}` (RSA public key = base64(PEM(PKIX/SPKI DER))) | Upload client RSA public key + session ids |
| `/poll` | GET | query `?id={correlation-id}&secret={secret-key}` | Retrieve encrypted interactions |
| `/deregister` | POST | JSON `{correlation-id, secret-key}` | Tear down session |

Optional `Authorization: {token}` header on all three when the server requires auth. Default hosted servers: `oast.pro,oast.live,oast.site,oast.online,oast.fun,oast.me` (client picks one at random; HTTPS with HTTP fallback unless `INTERACTSH_TLS_VERIFY=true`). Source: `pkg/client/client.go` `DefaultOptions`, `getInteractions`, `performRegistration`, `Close`. <https://github.com/projectdiscovery/interactsh/blob/main/pkg/client/client.go> · <https://github.com/projectdiscovery/interactsh/blob/main/pkg/server/http_server.go>

### 2.1 EXACT crypto primitives (⚠ blog posts are wrong — source is authoritative)

From `client.go::initializeRSAKeys`, `encodePublicKey`, and `decryptMessage`:

- **RSA key size = 2048 bits**, not 4096. `rsa.GenerateKey(rand.Reader, 2048)`. (Multiple third-party writeups claim 4096 — incorrect.)
- **Public-key wire format:** `x509.MarshalPKIXPublicKey` → **PKIX/SPKI DER** → PEM block (type literally `"RSA PUBLIC KEY"`) → **base64 StdEncoding** (padded). Note the PEM *header* string is unusual (`RSA PUBLIC KEY` around a PKIX/SPKI body, not a PKCS#1 body) but the DER inside is SPKI; a compliant client just needs to emit `base64(PEM(spki_der))`.
- **AES key unwrap:** the poll response carries one `aes_key` (base64) shared across that response's `data[]`. Decrypt it with **RSA-OAEP using SHA-256** as the OAEP hash, empty label: `rsa.DecryptOAEP(sha256.New(), rand.Reader, privKey, decodedKey, nil)`. The unwrapped key is a **32-byte AES-256** key.
- **Data decrypt = AES-256-CTR**, NOT GCM and NOT CFB. `decryptMessage` does `aes.NewCipher(key)` then `cipher.NewCTR(block, iv)` where **the IV is the first `aes.BlockSize` (16) bytes** of the base64-decoded ciphertext, remainder is the CTR-encrypted JSON. (Sources variously claim GCM / CFB / CTR — the current `main` uses **CTR**. Historically older interactsh used CFB; a robust client targeting current PD servers implements CTR. This is the single most important correction for crate selection: **CTR mode is a stream cipher, not AEAD → we do NOT need `aes-gcm`; we need `aes` + `ctr`.**) Source: `decryptMessage`, <https://github.com/projectdiscovery/interactsh/blob/main/pkg/client/client.go>
- **Hashes:** SHA-256 (OAEP MGF1 + hash). `sha2` crate.
- **base64:** Go `StdEncoding` (standard alphabet, padded) for public key, `aes_key`, and each `data[]` entry.

### 2.2 Correlation-id + subdomain scheme

- `correlation-id` = a `xid` (globally-unique 20-char base32hex-lowercase id), truncated to `CorrelationIdLength` (**default 20**). `secret-key` = a UUIDv4 string. Both minted client-side at `New()`.
- Per-probe **payload host** = `correlationID` + `zbase32(random nonce)` truncated to `CorrelationIdNonceLength` (**default 13**) + `"." + serverHost` → a **33-char** label prefix (`URL()` in `client.go`). Because the correlation id is a *prefix* of every subdomain, DNS queries, HTTP `Host` headers, and SMTP envelopes all carry it automatically; the server extracts it by sliding-window match (`Options.getURLIDComponent` / `isCorrelationID`).
- **Integration nuance for a Rust client:** the correlation id must satisfy the server's `isCorrelationID` charset/length check. Safest is to reproduce the `xid` format (20 chars, base32hex-lowercase `0-9a-v`) rather than an arbitrary string; the per-probe nonce must be zbase32 (`ybndrfg8ejkmcpqxot1uwisza345h769`). Both are trivial to generate deterministically from the seeded ChaCha RNG already in-tree — **no `xid`/`uuid`/`zbase32` crate is required** if we emit the char*sets* directly (recommended, keeps determinism + avoids 3 crates). `uuid` for the secret can likewise be a random 128-bit ChaCha draw formatted as a UUIDv4 string.

### 2.3 Interaction record shape

`server.Interaction` JSON (from `pkg/server/server.go`): `protocol` (`"dns"|"http"|"smtp"|...`), `unique-id`, `full-id`, `q-type` (DNS qtype), `raw-request`, `raw-response`, `smtp-from`, `remote-address`, `timestamp`, `asninfo`. The oracle matches an interaction to a probe by correlation-id/full-id and asserts on `protocol` (+ `q-type` for DNS A/AAAA/TXT). Source: <https://github.com/projectdiscovery/interactsh/blob/main/pkg/server/server.go>

---

## 3. Burp-Collaborator-style polling (compatibility note)

Burp Collaborator uses the same conceptual model: a public collaborator server issues per-payload subdomains under a **biid**-scoped identifier and the client polls a `/burpresults`-style endpoint for interactions; PortSwigger documents the public interaction model but the poll wire format/crypto is proprietary and not an open protocol. <https://portswigger.net/burp/documentation/collaborator>

**Verdict:** implement ONE integration — an **interactsh-compatible client** — not a Burp-native one. Rationale: (a) interactsh is open-source with a source-readable protocol (§2); (b) the same client speaks to *both* a self-hosted `interactsh-server` and the hosted `oast.*` instances; (c) nuclei/the wider DAST ecosystem standardized on it, so operators already run one. A Burp-Collaborator adapter would require reverse-engineering a proprietary poll format for marginal benefit — explicitly out of scope. Keep the collaborator-client behind a small trait (`CollaboratorClient`) so a Burp adapter *could* be added later without touching oracles.

---

## 4. Crate-by-crate table

Legend: **pure-Rust?** = no C/asm requiring a C toolchain (musl-relevant); **musl-clean?** = links statically on `x86_64-unknown-linux-musl` with no `*-sys`/glibc pull; **banned-safe?** = no OpenSSL/aws-lc/native-tls/second-TLS; **in lock?** = present in current `Cargo.lock` today.

### 4a. `oast` (external collaborator CLIENT) — crypto + client

| Need | Crate | Version (line) | pure-Rust? | musl-clean? | banned-safe? | Feature | In lock? |
|---|---|---|---|---|---|---|---|
| RSA-OAEP(SHA-256) private-key unwrap of AES key; RSA keygen; SPKI/PEM public-key export | **rsa** | `0.9.x` (latest 0.9.8/0.9.9 line) | ✅ | ✅ | ✅ | `oast` | ❌ NEW |
| bignum backend for `rsa` | **num-bigint-dig** | `0.8.x` | ✅ | ✅ | ✅ | (via `rsa`) | ❌ NEW |
| num support for bignum | **num-iter** | `0.1.x` | ✅ | ✅ | ✅ | (via `rsa`) | ❌ NEW |
| num support | num-integer / num-traits | `0.1.46` / `0.2.19` | ✅ | ✅ | ✅ | (via `rsa`) | ✅ already in lock |
| AES-256 block cipher | **aes** | `0.8.x` (align w/ `cipher` gen) | ✅ (portable soft impl; AES-NI intrinsics, no C) | ✅ | ✅ | `oast` | ❌ NEW |
| CTR stream mode over `aes` | **ctr** | `0.9.x` (align w/ `cipher` gen) | ✅ | ✅ | ✅ | `oast` | ❌ NEW |
| trait glue for aes/ctr | **cipher** + **inout** | `0.4.x` / `0.1.x` | ✅ | ✅ | ✅ | (via `aes`/`ctr`) | ❌ NEW |
| SHA-256 for OAEP | **sha2** | `0.10.9` | ✅ | ✅ | ✅ | `oast` (as `dep:` or via `rsa`) | ✅ in lock (0.10.9) |
| digest/buffer glue | digest / block-buffer / crypto-common / generic-array / typenum | 0.10.7 / 0.10.4 / 0.1.7 / 0.14.7 / 1.20.1 | ✅ | ✅ | ✅ | (transitive) | ✅ all in lock |
| SPKI/PKCS8/PKCS1 DER + PEM encode of RSA public key | **spki / pkcs8 / pkcs1** (+ `pem-rfc7468`) | 0.7.x / 0.10.x / 0.7.x | ✅ | ✅ | ✅ | (via `rsa` `pem` feature) | ❌ NEW (const-oid 0.10.2 already in lock) |
| RSA signing traits (pulled by `rsa`) | **signature** | `2.x` | ✅ | ✅ | ✅ | (via `rsa`) | ❌ NEW |
| base64 StdEncoding for pubkey/aes_key/data | **base64** | `0.22.1` | ✅ | ✅ | ✅ | reuse | ✅ in lock (reqwest) — DEFAULT graph |
| CSPRNG for RSA keygen / nonce | **getrandom** + **rand**/**rand_chacha** | 0.2.17/0.3.4 / 0.9 | ✅ | ✅ | ✅ | reuse | ✅ in lock (rand/rand_chacha are direct deps) |
| secret zeroization | **zeroize** / **subtle** | 1.9.0 / 2.6.1 | ✅ | ✅ | ✅ | (via `rsa`) | ✅ in lock |
| register/poll/deregister HTTP | **reqwest** (via `Harness`) | `0.13` rustls+ring | ✅ | ✅ | ✅ | reuse | ✅ DEFAULT |
| interaction JSON de/serialize | **serde / serde_json** | 1.0.228 / 1.0 | ✅ | ✅ | ✅ | reuse | ✅ DEFAULT |

**Net NEW crates for `oast`:** `rsa`, `num-bigint-dig`, `num-iter`, `aes`, `ctr`, `cipher`, `inout`, `spki`, `pkcs8`, `pkcs1`, `pem-rfc7468`, `signature` (~12 direct+transitive, all pure-Rust). Everything else (sha2, digest stack, base64, rand, zeroize, subtle, num-integer/traits, const-oid, serde) is **already resolved** in `Cargo.lock`, so the incremental dep-class footprint is only the RSA + AES-CTR machinery. **Minimize direct edges:** declare only `rsa` (with `features=["pem"]` → pulls spki/pkcs8/pkcs1/pem-rfc7468/sha2/signature transitively), `aes`, and `ctr`; let the rest resolve transitively.

> **Version-pin caveat [INFERENCE]:** RustCrypto has two generations partially present in the lock (`digest` 0.10.7 *and* 0.11.3; `crypto-common` 0.1.7 *and* 0.2.2). Pick the `rsa`/`aes`/`ctr` line whose `cipher`/`digest` generation matches what's already resolved (the 0.10 `digest` / 0.4 `cipher` line) to avoid a duplicate transitive tree bloating the `oast` build. Exact pins are `cargo tree`-authoritative at implementation time; do not hard-assert them from this doc.

### 4b. `oast-listener` (built-in DNS + HTTP capture SERVER)

| Need | Crate | Version | pure-Rust? | musl-clean? | banned-safe? | Feature | In lock? |
|---|---|---|---|---|---|---|---|
| Authoritative DNS server: parse/answer A/AAAA/TXT on a wildcard zone, capture query source + qtype | **hickory-server** | `0.25.x` | ✅ | ✅ (with `default-features=false`) | ✅ *iff* no `*-openssl`/`native-tls` features | `oast-listener` | ❌ NEW |
| DNS wire codec (can be used standalone over a tokio UDP socket for a *minimal* capture, no full server) | **hickory-proto** | `0.25.x` | ✅ | ✅ | ✅ | `oast-listener` | ❌ NEW |
| HTTP(S) callback capture endpoint | **hyper** (+ enable `server` feature) | `1.10.1` | ✅ | ✅ | ✅ | `oast-listener` | ✅ in lock (reqwest client) — enabling `server` adds NO crate |
| async HTTP plumbing | **hyper-util** | `0.1.20` | ✅ | ✅ | ✅ | reuse | ✅ in lock |
| HTTPS listener TLS (optional) | **rustls** server config | `0.23.42` ring | ✅ | ✅ | ✅ | reuse | ✅ DEFAULT |
| UDP/TCP sockets + tasks | **tokio** (`net`,`rt`,`time` already enabled) | 1.52.3 | ✅ | ✅ | ✅ | reuse | ✅ DEFAULT |

**Net NEW crates for `oast-listener`:** `hickory-server` + `hickory-proto` (+ their small pure-Rust transitive set: `hickory-resolver` optional, `idna`/`tinyvec`/`enum-as-inner` etc.; several already in lock via `url`/scraper). **No new HTTP crate** — reuse `hyper` (already present) by enabling its `server` feature under `oast-listener`; **no `axum`** (would drag `tower-http`, `matchit`, `mime` extras for a one-route capture endpoint — reject in favor of a raw hyper `service_fn`, matching the "smallest surface" discipline).

> ⚠ **hickory feature discipline (banned-class landmine):** hickory's TLS/DNSSEC features can pull OpenSSL. MUST build hickory with `default-features = false` and, if any transport TLS is ever wanted, ONLY the `*-ring` variants (`tls-ring`, `https-ring`, `dnssec-ring`) — NEVER `native-tls`, `dnssec-openssl`, or any `aws-lc`-backed feature. For plain UDP/TCP authoritative capture (all we need for A/AAAA/TXT), **no TLS feature at all** is required, so ring is the only crypto provider and it's already in the tree. Sources: hickory-dns TLS backend feature docs — <https://github.com/hickory-dns/hickory-dns>, <https://docs.rs/hickory-server>, <https://crates.io/crates/hickory-proto>. A `cargo tree --features oast-listener | grep -E 'openssl|aws-lc|native-tls'` MUST return empty (CI gate).
>
> **Minimalism option [INFERENCE]:** if `hickory-server`'s zone/catalog machinery is heavier than a capture server needs, the DNS side can be built on **`hickory-proto` alone** (decode inbound `Message`, log the qname/qtype/source, return a canned A/NXDOMAIN) over a raw tokio `UdpSocket` — fewer transitive deps, full control of the capture. Recommend prototyping with `hickory-proto`-only first; escalate to `hickory-server` only if zone management is genuinely wanted.

---

## 5. Feature layout & no-new-crate-in-default verdict

Mirror the shipped `proto`/`inject`/`persist` discipline exactly. Add to `[features]` (and matching `optional = true` deps):

```toml
# v8.0 OAST / out-of-band injection. Two OFF-by-default features so the default
# single-static-musl graph + binary are byte-unchanged (RT: byte-unchanged invariant).
#
# `oast` = external interactsh-compatible collaborator CLIENT (register/poll/deregister
# through the EXISTING reqwest+rustls Harness; no inbound listener). Pulls pure-Rust
# RustCrypto (rsa + aes + ctr, OAEP-SHA256 / AES-256-CTR) — musl-static, no *-sys,
# no OpenSSL/aws-lc/2nd-TLS. This is the shared umbrella: the CollaboratorClient trait,
# the interaction model, and every OOB family (blind SQLi/cmdi time+callback, SSRF,
# OOB XXE, RFI) are `#[cfg(feature = "oast")]`-gated.
oast          = ["dep:rsa", "dep:aes", "dep:ctr"]   # sha2/base64/rand resolve transitively/already-present
# `oast-listener` = opt-in built-in DNS(+HTTP) capture SERVER for operators who control a
# delegated zone and cannot use an external collaborator. Adds hickory + enables hyper's
# server feature. Implies `oast` (reuses the interaction model + family wiring; the listener
# is just an alternative InteractionSource — it needs NO crypto, so rsa/aes/ctr stay
# compiled but the decrypt path is simply unused on this branch).
oast-listener = ["oast", "dep:hickory-server", "dep:hickory-proto"]  # + hyper `server` feature
```

Deps section additions (all `optional = true`):
```toml
rsa            = { version = "0.9",  features = ["pem"], optional = true }
aes            = { version = "0.8",  optional = true }
ctr            = { version = "0.9",  optional = true }
hickory-proto  = { version = "0.25", default-features = false, optional = true }
hickory-server = { version = "0.25", default-features = false, optional = true }
# hyper: bump the existing (transitive) edge to a direct optional edge ONLY if the
# `server` feature must be selected here; otherwise select it via a feature passthrough.
```

**Byte-unchanged proof obligations (architect MUST run — same gate battery as v6/v7):**
- `cargo tree -e no-dev` (default) **identical** before/after v8 — proves default graph untouched (all v8 deps are `dep:`-gated behind non-default features).
- `cargo tree -e no-dev --features oast | grep -E 'openssl|openssl-sys|aws-lc|native-tls'` → **empty** (banned-class gate).
- `cargo tree -e no-dev --features oast-listener | grep -E 'openssl|aws-lc|native-tls|dnssec-openssl'` → **empty** (hickory feature-discipline gate).
- `cargo build --release` default vs. pre-v8 checkout → **byte-identical binary** (or identical default `cargo tree` + zero un-gated v8 lines in always-compiled files — the cfg-coverage gate the `inject` suite already uses).
- send-monopoly SMTC spec still PASSES for every new `src/detect/**` + `src/oast/**` file: the collaborator client's HTTP goes through `Harness`, NOT a raw reqwest call (§6).

**Verdict on new-crate cost:** ~12 pure-Rust crates for `oast` (dominated by the RSA + AES-CTR trees), ~2 direct + a small pure-Rust transitive set for `oast-listener`. **Zero of them enter the default graph.** This is a larger footprint than v6/v7 (which were zero-crate), but it is irreducible: the interactsh handshake *is* an RSA+AES protocol, and ring/rustls deliberately do not expose those primitives to app code. The cost is fully quarantined behind opt-in features and stays inside the banned-class rules.

---

## 6. reqwest reuse (§9.2 "no parallel client")

**Confirmed: the collaborator client's outbound HTTP MUST reuse the existing reqwest 0.13 + rustls+ring stack via the `Harness` chokepoint — do NOT add a second HTTP client** (interactsh's own Go client uses `retryablehttp`, which is irrelevant to us). Concretely:

- register/poll/deregister are ordinary GET/POST to the collaborator server. They are **infrastructure calls to a trusted endpoint, not probe sends to the target**, but they are still HTTP and MUST NOT bypass the single-client discipline. Route them through `Harness` (a dedicated non-probe method, e.g. `Harness::collaborator_request`, that is exempt from the target scope/destructive gates because the destination is the operator's own collaborator, but still counts against the client/rate budget). This preserves "one HTTP client, one TLS config (rustls+ring), no aws-lc, no second webpki-roots" — the exact C1/H1 pitfall the proto-ws work avoided by upgrading the existing reqwest client.
- The **probe-carrying** requests (the ones that embed the OAST subdomain into a target parameter) go through the normal gated `Harness::inject_*` path — scope→method→destructive→budget→rate — unchanged. OAST only adds an *observation* channel (polling), not a new *send* channel.
- Async polling must be testable without network: put register/poll/deregister behind a `CollaboratorClient` trait with a deterministic in-memory fake for `cargo test` (net-free, seeded), and a real impl that calls `Harness`. This satisfies the deterministic-test constraint and the injectable-collaborator requirement.

---

## 7. Security: the scanner MUST NOT become an SSRF/exfil vector

- **Collaborator client (`oast`):** it only ever contacts the operator-configured collaborator URL (register/poll) and embeds that server's subdomains into probes. It never follows attacker-influenced callback URLs. Pin the collaborator origin at config time; reject a collaborator URL that resolves into target scope. The RSA private key stays in memory (never written unless an explicit session-save is added) and is `zeroize`d on drop.
- **Built-in listener (`oast-listener`):** an authoritative DNS + HTTP capture server is inbound attack surface. It MUST (a) bind only where the operator says, (b) answer with inert canned records (no recursion, no zone transfer, no dynamic content that could reflect attacker input), (c) treat every captured `raw-request` as untrusted data (log/inspect only, never execute/deserialize), (d) be strictly correlation-id-scoped so it only records interactions for the current run's payloads. This is a design constraint for the ARCHITECTURE/PITFALLS lenses; noted here because it drives the "no `axum` reflection middleware, raw hyper `service_fn` returning a fixed 200" recommendation.

---

## 8. RUSTSEC / advisory surface

- **`rsa` — RUSTSEC-2023-0071 ("Marvin Attack", timing sidechannel in RSA private-key decryption).** Unfixed upstream (no patched release; it's an algorithmic constant-time gap in the pure-Rust bignum path). <https://rustsec.org/advisories/RUSTSEC-2023-0071.html> **Fit assessment: LOW risk for this usage.** The attack recovers the private key via *chosen-ciphertext timing measurement of our decryptor*. In OAST the party sending us RSA-OAEP-wrapped AES keys is the collaborator server — our own self-hosted instance or a PD-operated one we chose to trust — not the scan target. An attacker would need to (a) be the collaborator server or MITM it, and (b) mount a precise remote timing oracle against a short-lived per-run keypair. Document the advisory, `cargo-audit`-allowlist it with this rationale (as many rustls-adjacent projects do), and rotate the keypair per run (already the case — keygen at client `New()`). If ever unacceptable, the `oast-listener` path avoids RSA entirely.
- `aes`, `ctr`, `sha2`, `hickory-*` — no open advisories relevant to this usage as of 2026-07-18 (verify with `cargo audit` at implementation). AES uses the portable/const-time software backend on targets without AES-NI; on the `x86_64` build target AES-NI intrinsics are used (still pure-Rust, no C).
- **Contrast with the banned class:** the alternative (linking Go's crypto or an OpenSSL-backed Rust client) would violate the no-OpenSSL / no-`*-sys` rule outright. The RustCrypto path is the *only* one that satisfies both "implements the interactsh handshake" and "pure-Rust musl-static, ring/rustls-only" — the `rsa` advisory is the accepted, scoped cost of staying inside the rules.

---

## 9. Rejected alternatives

- **`aes-gcm` / any AEAD crate** — rejected: interactsh data is AES-256-**CTR** (§2.1), not GCM. Adding `aes-gcm` would be dead weight and signals a misread of the protocol.
- **A bespoke/native TLS or a second HTTP client for polling** — rejected: violates §9.2; reuse reqwest via `Harness` (§6).
- **`xid` / `uuid` / `zbase32` crates** — rejected as unnecessary: generate the correlation-id (base32hex-lowercase, 20) and nonce (zbase32, 13) charsets directly from the seeded ChaCha RNG (§2.2). Keeps determinism, adds zero crates. (Revisit only if matching the server's `isCorrelationID` proves fiddly — a 3-crate cost is not worth it up front.)
- **`axum` for the HTTP capture endpoint** — rejected: raw `hyper` (already present) `service_fn` returning a fixed response is smaller and reflection-free (§7).
- **`trust-dns` (old name)** — rejected: superseded by `hickory-dns`; use hickory.
- **Burp-Collaborator-native client** — rejected: proprietary poll format, no open protocol; interactsh-compat covers self-hosted + hosted with a source-readable spec (§3).

---

## Confidence

**HIGH** on the interactsh protocol + crypto primitives — read directly from `projectdiscovery/interactsh` `main` source (`pkg/client/client.go`, `pkg/server/*.go`), which overrides the contradictory secondary sources on key size (2048 not 4096) and AES mode (CTR not GCM/CFB). **HIGH** on the feature-gating / byte-unchanged mechanics — grounded in this repo's `Cargo.toml`/`Cargo.lock` and the shipped `proto`/`inject`/`persist` precedent, and on the banned-class-absence check (openssl/aws-lc/native-tls confirmed absent from the lock). **MEDIUM** on exact crate version pins (RustCrypto's two-generation split in the lock means the `rsa`/`aes`/`ctr`/`cipher` line must be reconciled with `cargo tree` at implementation — flagged, not asserted) and on whether the DNS side lands on `hickory-server` vs a `hickory-proto`-only minimal capture (recommend the smaller path first).

## Sources

- interactsh source (authoritative protocol/crypto): client <https://github.com/projectdiscovery/interactsh/blob/main/pkg/client/client.go>, HTTP router <https://github.com/projectdiscovery/interactsh/blob/main/pkg/server/http_server.go>, interaction/options types <https://github.com/projectdiscovery/interactsh/blob/main/pkg/server/server.go>, repo/README <https://github.com/projectdiscovery/interactsh>
- ProjectDiscovery interactsh overview docs <https://docs.projectdiscovery.io/tools/interactsh/overview>
- Burp Collaborator (public interaction model, proprietary poll) <https://portswigger.net/burp/documentation/collaborator>
- RustCrypto `rsa` <https://crates.io/crates/rsa> · <https://github.com/RustCrypto/RSA> ; advisory RUSTSEC-2023-0071 <https://rustsec.org/advisories/RUSTSEC-2023-0071.html>
- RustCrypto `aes` <https://crates.io/crates/aes> ; `ctr` <https://crates.io/crates/ctr> (aes-ctr is deprecated/merged into aes+ctr) ; `sha2` <https://crates.io/crates/sha2>
- hickory-dns (pure-Rust, rustls/ring not OpenSSL when default-features=false) <https://github.com/hickory-dns/hickory-dns> · `hickory-server` <https://crates.io/crates/hickory-server> · `hickory-proto` <https://crates.io/crates/hickory-proto>
- `hyper` (already in default graph via reqwest; enable `server` feature) <https://crates.io/crates/hyper>
- Repo grounding: `Cargo.toml` (feature layout: `inject`/`proto`/`persist`/`sidecar`; reqwest 0.13 rustls-no-provider; rustls 0.23 ring), `Cargo.lock` (present today: base64 0.22.1, sha2 0.10.9, hyper 1.10.1, hyper-util 0.1.20, num-integer 0.1.46, num-traits 0.2.19, rand/rand_chacha 0.9, ring 0.17.14, zeroize 1.9.0, subtle 2.6.1, const-oid 0.10.2; ABSENT: rsa, aes, ctr, num-bigint-dig, hickory-*, openssl, openssl-sys, native-tls, aws-lc-rs — verified 2026-07-18), v7 precedent `.planning/research/v7/STACK.md`.
