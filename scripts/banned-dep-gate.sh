#!/bin/sh
# BUILD-07 banned-dependency-CLASS gate — the CI check that the DEFAULT `evocrawl` musl binary graph
# carries NO banned dependency CLASS. This asserts dependency *classes* (never a raw crate-count
# diff): redb, browser engines/drivers, OpenSSL / native-tls C stacks, and any `*-sys` C-FFI crate
# must be ABSENT from the default (`-e no-dev`) graph. The only pure-Rust default additions v4 permits
# are the reqwest-multipart crates `mime`/`mime_guess`/`base64` (P22) — carried on an explicit
# ALLOWLIST, not counted.
#
# Extends `scripts/isolation-gate.sh` (BUILD-06) with the redb class + an explicit allowlist and a
# RUNNABLE negative control. Mirrors the send-monopoly negative-control discipline.
#
# Usage:
#   scripts/banned-dep-gate.sh                    # assert the default graph carries no banned class
#   scripts/banned-dep-gate.sh --negative-control # PROVE the gate fires: redb via --features persist
#
# Exit 0 = clean (or negative control proved the gate fires); non-zero = a banned class leaked (FAIL).

set -eu

TARGET="x86_64-unknown-linux-musl"
PKG="evocrawl"

# Banned CLASSES in the DEFAULT graph. `openssl-probe` (pure-Rust CA-path finder) is NOT OpenSSL and
# does not end in `-sys`, so it is NOT matched — it is allowed. The `[a-z0-9_]+-sys` catch-all bans
# every C-FFI `*-sys` crate.
BANNED='\b(redb|chromiumoxide|thirtyfour|fantoccini|headless_chrome|openssl-sys|native-tls|hyper-tls|aws-lc-sys|[a-z0-9_]+-sys)\b'
# Explicit ALLOWLIST: the ONLY pure-Rust default additions v4 permits (reqwest multipart, P22).
ALLOWLIST='mime mime_guess base64'

# The v6 protocol-adapter features. Each MUST resolve to a graph free of every banned class
# (esp. `aws-lc-sys` — rustls 0.23's default provider, pitfall C1 — and any `*-sys`). At P33 these
# graphs are vacuously clean (no adapter deps yet); the substantive per-graph hits land as
# `oas3` (P35) / `reqwest-websocket` (P37) are added — each MUST arrive banned-class-clean.
PROTO_FEATURES='proto-graphql proto-openapi proto-ws proto-soap proto-grpcweb proto-asyncapi'

# Banned-class hits in the graph selected by the extra `cargo tree` args (none = the default graph).
# The graph is resolved from Cargo.lock — the musl TARGET only selects the triple, it does NOT need
# the musl toolchain installed, so this is runnable anywhere cargo is.
banned_hits() {
  cargo tree -p "$PKG" --target "$TARGET" -e no-dev "$@" 2>/dev/null \
    | grep -ioE "$BANNED" | sort -u || true
}

# SYNTHETIC firing control (RT:M-A / pitfall C1): prove the banned-class detector catches a bad
# TLS/`*-sys` wiring an adapter graph might introduce, WITHOUT polluting Cargo.toml. Feeds a
# fabricated `cargo tree` line through the exact detector regex and asserts it fires — and that a
# benign pure-Rust adapter crate name (oas3 / reqwest-websocket) does NOT trip it.
synthetic_control() {
  echo "== SYNTHETIC CONTROL: banned-class detector vs a fabricated aws-lc-sys/*-sys adapter graph =="
  BAD='|-- aws-lc-sys v0.34.0
|-- some_native-tls v1.0
|-- foo-sys v2.1'
  GOOD='|-- oas3 v0.22.0
|-- reqwest-websocket v0.6.0
|-- openssl-probe v0.1.6'
  BAD_HITS="$(printf '%s\n' "$BAD" | grep -ioE "$BANNED" | sort -u)"
  if ! printf '%s\n' "$BAD_HITS" | grep -qi '^aws-lc-sys$'; then
    echo "FAIL: synthetic control did NOT fire — aws-lc-sys not detected. Detector is broken."
    exit 1
  fi
  if printf '%s\n' "$GOOD" | grep -qiE "$BANNED"; then
    echo "FAIL: synthetic control false-positived on a benign pure-Rust adapter crate."
    exit 1
  fi
  echo "  OK: detector FIRES on aws-lc-sys/native-tls/*-sys and is clean on oas3/reqwest-websocket:"
  printf '    (fired) %s\n' $BAD_HITS
}

if [ "${1:-}" = "--negative-control" ]; then
  echo "== NEGATIVE CONTROL: banned-class detector vs the --features persist graph =="
  HITS="$(banned_hits --features persist)"
  if printf '%s\n' "$HITS" | grep -qi '^redb$'; then
    echo "  OK: gate FIRES — banned class detected in the persist graph:"
    printf '    %s\n' $HITS
    echo "NEGATIVE CONTROL PASSED: grafting redb (via --features persist) is rejected by the gate."
    exit 0
  fi
  echo "FAIL: negative control did NOT fire — redb was not detected in the persist graph."
  echo "  The gate would not catch a redb graft; the control is broken."
  exit 1
elif [ "${1:-}" = "--synthetic-control" ]; then
  synthetic_control
  echo "SYNTHETIC CONTROL PASSED: the banned-class detector catches a bad TLS/*-sys adapter wiring."
  exit 0
elif [ -n "${1:-}" ]; then
  echo "usage: $0 [--negative-control | --synthetic-control]" >&2
  exit 2
fi

echo "== BUILD-07 banned-dep-class gate: default ${PKG} graph (${TARGET}, no-dev) =="
HITS="$(banned_hits)"
if [ -n "$HITS" ]; then
  echo "FAIL: banned dependency CLASS in the DEFAULT ${PKG} graph:"
  printf '  %s\n' $HITS
  echo "The default musl binary must never pull redb/browser/OpenSSL/native-tls/*-sys (BUILD-07)."
  exit 1
fi
echo "  OK: no redb/browser/OpenSSL/native-tls/*-sys in the default graph."

# Explicit allowlist accounting (NOT a crate-count diff): surface the permitted pure-Rust multipart
# crates that ARE present, so an audit sees exactly what v4 added.
TREE="$(cargo tree -p "$PKG" --target "$TARGET" -e no-dev 2>/dev/null)"
for c in $ALLOWLIST; do
  if printf '%s\n' "$TREE" | grep -qE "\b${c} v"; then
    echo "  (allowlisted) ${c}"
  fi
done

# v6 (SEND-04/DEPS): every proto-* adapter graph MUST also be banned-class-clean. Vacuously clean at
# P33 (empty features); substantive once oas3 (P35) / reqwest-websocket (P37) land.
echo "== v6 protocol-adapter graphs (${TARGET}, no-dev) =="
for f in $PROTO_FEATURES; do
  PHITS="$(banned_hits --features "$f")"
  if [ -n "$PHITS" ]; then
    echo "FAIL: banned dependency CLASS in the --features ${f} graph:"
    printf '  %s\n' $PHITS
    echo "A protocol adapter must never pull aws-lc-sys/native-tls/OpenSSL/*-sys (pitfall C1)."
    exit 1
  fi
  echo "  OK: --features ${f} graph carries no banned class."
done
# Also assert the all-three-together graph (feature unification can differ from per-feature graphs).
ALL_HITS="$(banned_hits --features proto-graphql,proto-openapi,proto-ws,proto-soap,proto-grpcweb,proto-asyncapi)"
if [ -n "$ALL_HITS" ]; then
  echo "FAIL: banned class in the combined proto-* (v6+v10) graph:"
  printf '  %s\n' $ALL_HITS
  exit 1
fi
echo "  OK: combined proto-* graph carries no banned class."

# RT:M-F supply-chain rule: the proto-openapi graph must carry NEITHER `serde_yml`
# (RUSTSEC-2025-0068, unsound+unmaintained) NOR the deprecated `serde_yaml` — pure-Rust so invisible
# to the `*-sys` class gate. oas3's `yaml-spec` uses the maintained `yaml_serde` backend instead.
YAML_HITS="$(cargo tree -p "$PKG" --target "$TARGET" -e no-dev --features proto-openapi 2>/dev/null \
  | grep -ioE '\b(serde_yml|serde_yaml)\b' | sort -u || true)"
if [ -n "$YAML_HITS" ]; then
  echo "FAIL: banned YAML crate in the proto-openapi graph (RT:M-F / RUSTSEC-2025-0068):"
  printf '  %s\n' $YAML_HITS
  exit 1
fi
echo "  OK: proto-openapi graph carries neither serde_yml nor serde_yaml (uses yaml_serde)."

# v10 (RT:asyncapi-yaml / SEC-11 / [RT:dep]) supply-chain rule: the v10 family graphs must carry NO
# banned pure-Rust crate invisible to the `*-sys` class gate — `serde_yaml`/`serde_yml`
# (RUSTSEC-2025-0068, unsound/unmaintained) NOR `libxml` (C libxml2 via bindgen, breaks musl-static).
# AsyncAPI YAML uses the maintained `serde_norway` backend; SOAP XML uses the XXE-safe `quick-xml`.
V10_BANNED="$(cargo tree -p "$PKG" --target "$TARGET" -e no-dev --features proto-soap,proto-grpcweb,proto-asyncapi 2>/dev/null \
  | grep -ioE '\b(serde_yml|serde_yaml|libxml)\b' | sort -u || true)"
if [ -n "$V10_BANNED" ]; then
  echo "FAIL: banned pure-Rust crate in the combined v10 graph (serde_yaml/serde_yml/libxml):"
  printf '  %s\n' $V10_BANNED
  exit 1
fi
echo "  OK: v10 graphs carry neither serde_yaml/serde_yml nor libxml (quick-xml + serde_norway)."

# v15.0 (BUILD-29 partial / P87-89): the `discover` feature is EXTENDED to compose the v10 families
# (P87 adds proto-soap; P88 adds proto-asyncapi; P89 adds proto-grpcweb — observe-only Degraded), so
# the resolved `discover` graph now pulls quick-xml/base64/serde_norway (all already v10 optional
# deps; proto-grpcweb pulls only base64, ALREADY in the default graph ⇒ zero new crate). Feature
# unification can differ from the per-feature graphs, so assert the `--features discover` graph
# carries NO banned dependency CLASS, none of the v10 forbidden pure-Rust crates, AND — the
# GRPCWEB-04 invariant — NO protobuf-class crate (the gRPC-Web frame codec is hand-rolled; message
# bodies are never decoded). The FULL POSITIVE discover-graph membership assertion (BUILD-29 / P90 /
# red-team m9) follows below.
PROTOBUF_BANNED='\b(protobuf|protobuf-codegen|prost|prost-build|prost_build|prost-types|protoc|tonic|tonic-build)\b'
echo "== v15.0 discover graph (${TARGET}, -e no-dev, --features discover) =="
DISCOVER_HITS="$(cargo tree -p "$PKG" --target "$TARGET" -e no-dev --features discover 2>/dev/null \
  | grep -ioE "$BANNED" | sort -u || true)"
if [ -n "$DISCOVER_HITS" ]; then
  echo "FAIL: banned dependency class in the --features discover graph:"
  printf '  %s\n' $DISCOVER_HITS
  exit 1
fi
DISCOVER_PURE_HITS="$(cargo tree -p "$PKG" --target "$TARGET" -e no-dev --features discover 2>/dev/null \
  | grep -ioE '\b(serde_yml|serde_yaml|libxml)\b' | sort -u || true)"
if [ -n "$DISCOVER_PURE_HITS" ]; then
  echo "FAIL: banned pure-Rust crate in the --features discover graph (serde_yaml/serde_yml/libxml):"
  printf '  %s\n' $DISCOVER_PURE_HITS
  exit 1
fi
# GRPCWEB-04: NO protobuf crate in the proto-grpcweb / discover graphs (message bodies never decoded).
for f in proto-grpcweb discover; do
  PB_HITS="$(cargo tree -p "$PKG" --target "$TARGET" -e no-dev --features "$f" 2>/dev/null \
    | grep -ioE "$PROTOBUF_BANNED" | sort -u || true)"
  if [ -n "$PB_HITS" ]; then
    echo "FAIL: banned protobuf-class crate in the --features $f graph (GRPCWEB-04 — codec is hand-rolled):"
    printf '  %s\n' $PB_HITS
    exit 1
  fi
done
echo "  OK: --features discover graph carries no banned class, no serde_yaml/serde_yml/libxml, and no protobuf class (quick-xml + base64 + serde_norway)."

# BUILD-29 (v15.0 P90; red-team m9): POSITIVE discover-graph membership. The full-hash byte gate is
# BLIND to the discover graph (it hashes ONLY the default -e no-dev graph), so a benign silent 4th
# crate would pass every byte gate. Pin the discover graph exactly: (a) the 3 vetted crates are
# PRESENT; (b) the v15 EXTENSION delta over the v13 trio (proto-openapi/proto-graphql/proto-ws) is
# EXACTLY {quick-xml, serde_norway, unsafe-libyaml-norway} — a silent 4th declared crate fails here.
echo "== v15.0 discover-graph POSITIVE membership (BUILD-29 / m9) =="
_names() { cargo tree -p "$PKG" --target "$TARGET" -e no-dev "$@" 2>/dev/null \
  | sed 's/^[^a-zA-Z0-9]*//' | awk '{print $1}' | sort -u; }
DISCOVER_NAMES="$(_names --features discover)"
for vetted in quick-xml base64 serde_norway; do
  if ! printf '%s\n' "$DISCOVER_NAMES" | grep -qx "$vetted"; then
    echo "FAIL: vetted crate '$vetted' MISSING from the --features discover graph (BUILD-29)"
    exit 1
  fi
done
TRIO_TMP="$(mktemp)"
_names --features proto-openapi,proto-graphql,proto-ws > "$TRIO_TMP"
EXT="$(printf '%s\n' "$DISCOVER_NAMES" | grep -Fxv -f "$TRIO_TMP" | tr '\n' ' ' | sed 's/ *$//')"
rm -f "$TRIO_TMP"
EXPECT_EXT='quick-xml serde_norway unsafe-libyaml-norway'
if [ "$EXT" != "$EXPECT_EXT" ]; then
  echo "FAIL: discover-graph v15 extension over the v13 trio is '$EXT', expected '$EXPECT_EXT' (BUILD-29 m9 — a silent 4th crate)"
  exit 1
fi
echo "  OK: discover graph adds EXACTLY {quick-xml, serde_norway, unsafe-libyaml-norway} over the v13 trio; the 3 vetted crates present."

# v12 (P73, [RT:banned-dep-gate-not-extended]): the multistep feature is the union of bizlogic +
# authvuln, but feature unification can change the resolved graph. Assert the `--features multistep`
# graph carries NO banned class AND none of the v10/v11 forbidden pure-Rust crates.
echo "== v12.0 multistep graph (${TARGET}, -e no-dev, --features multistep) =="
MULTISTEP_HITS="$(cargo tree -p "$PKG" --target "$TARGET" -e no-dev --features multistep 2>/dev/null \
  | grep -ioE "$BANNED" | sort -u || true)"
if [ -n "$MULTISTEP_HITS" ]; then
  echo "FAIL: banned class in the --features multistep graph:"
  printf '  %s\n' $MULTISTEP_HITS
  exit 1
fi
MULTISTEP_PURE_HITS="$(cargo tree -p "$PKG" --target "$TARGET" -e no-dev --features multistep 2>/dev/null \
  | grep -ioE '\b(serde_yml|serde_yaml|libxml)\b' | sort -u || true)"
if [ -n "$MULTISTEP_PURE_HITS" ]; then
  echo "FAIL: banned pure-Rust crate in the --features multistep graph (serde_yml/serde_yaml/libxml):"
  printf '  %s\n' $MULTISTEP_PURE_HITS
  exit 1
fi
echo "  OK: --features multistep graph carries no banned class and no serde_yml/serde_yaml/libxml."

# v14.0 (BUILD-27 / SEC-16 / FORK 3): the `race` family composes over `inject` ONLY
# (race = ["inject"]; FORK 3 DROPS the `race,multistep` leg — a combination that does NOT exist), so
# BUILD-27 exercises the `race` and `race,proto` graphs. v14 adds ZERO new crates (`futures` is
# already direct+default), so these are the inject / inject+proto graphs unchanged — but feature
# unification is re-verified here. Each MUST carry NO banned dependency CLASS, none of the
# v10/v11 forbidden pure-Rust crates, NOR the v14 scope-ceiling transports: `h2` (the HTTP/2
# single-packet attack is off the table by construction), `tonic`/`prost-build`/`protoc` (gRPC),
# `libxml`, `serde_yaml`/`serde_yml`, `aws-lc-rs`/`aws-lc-sys`.
RACE_EXTRA_BANNED='\b(tonic|prost-build|prost_build|protoc|libxml|serde_yaml|serde_yml|aws-lc-rs|aws-lc-sys|h2)\b'
echo "== v14.0 race graphs (${TARGET}, -e no-dev; race + race,proto — NO race,multistep per FORK 3) =="
for f in race race,proto; do
  RHITS="$(banned_hits --features "$f")"
  if [ -n "$RHITS" ]; then
    echo "FAIL: banned dependency class in the --features $f graph:"
    printf '  %s\n' $RHITS
    exit 1
  fi
  RPURE="$(cargo tree -p "$PKG" --target "$TARGET" -e no-dev --features "$f" 2>/dev/null \
    | grep -ioE "$RACE_EXTRA_BANNED" | sort -u || true)"
  if [ -n "$RPURE" ]; then
    echo "FAIL: forbidden crate in the --features $f graph (tonic/prost/protoc/libxml/serde_yaml/aws-lc/h2):"
    printf '  %s\n' $RPURE
    exit 1
  fi
done
echo "  OK: race + race,proto graphs carry no banned class and no tonic/prost/protoc/libxml/serde_yaml/aws-lc/h2 (zero new crate; race=[\"inject\"], FORK 3 drops race,multistep)."

# v14 race-specific FIRING control: prove the race extra-banned detector catches the HTTP/2 (h2) /
# gRPC (tonic/prost) transport classes the race scope ceiling forbids — a fabricated cargo-tree line
# fed through the exact detector regex, WITHOUT polluting Cargo.toml. Mirrors synthetic_control.
race_synthetic_control() {
  echo "== SYNTHETIC CONTROL: race extra-banned detector vs a fabricated h2/tonic/prost graph =="
  RBAD='|-- h2 v0.4.7
|-- tonic v0.12.3
|-- prost-build v0.13.4'
  RGOOD='|-- futures v0.3.31
|-- reqwest v0.12.9
|-- quick-xml v0.37.2'
  RBAD_HITS="$(printf '%s\n' "$RBAD" | grep -ioE "$RACE_EXTRA_BANNED" | sort -u)"
  if ! printf '%s\n' "$RBAD_HITS" | grep -qi '^h2$'; then
    echo "FAIL: race synthetic control did NOT fire — h2 not detected. Detector is broken."
    exit 1
  fi
  if printf '%s\n' "$RGOOD" | grep -qiE "$RACE_EXTRA_BANNED"; then
    echo "FAIL: race synthetic control false-positived on a benign pure-Rust crate."
    exit 1
  fi
  echo "  OK: race detector FIRES on h2/tonic/prost and is clean on futures/reqwest/quick-xml:"
  printf '    (fired) %s\n' $RBAD_HITS
}
race_synthetic_control

# v16.0 (BUILD-31 / P91): the `h2probe` per-feature clause. UNLIKE the race ceiling, h2probe PERMITS
# the `h2` crate (reqwest's pure-Rust `http2` codec) but must carry NO aws-lc / native-tls / OpenSSL
# / *-sys / gRPC(tonic/prost/protoc) / libxml / serde_yaml class. A DEDICATED extra-banned regex that
# does NOT list h2 (the race ban forbids h2 — do NOT reuse it, do NOT touch it). aws-lc-rs is not a
# `*-sys` crate so the main BANNED gate misses it — list it here.
H2PROBE_EXTRA_BANNED='\b(tonic|tonic-build|prost|prost-build|prost_build|protoc|libxml|serde_yaml|serde_yml|aws-lc-rs)\b'
echo "== v16.0 h2probe graph (${TARGET}, -e no-dev, --features h2probe; PERMITS h2, bans aws-lc/*-sys/native-tls/gRPC) =="
H2_CLASS_HITS="$(banned_hits --features h2probe)"
if [ -n "$H2_CLASS_HITS" ]; then
  echo "FAIL: banned dependency class in the --features h2probe graph:"
  printf '  %s\n' $H2_CLASS_HITS
  exit 1
fi
H2_EXTRA="$(cargo tree -p "$PKG" --target "$TARGET" -e no-dev --features h2probe 2>/dev/null \
  | grep -ioE "$H2PROBE_EXTRA_BANNED" | sort -u || true)"
if [ -n "$H2_EXTRA" ]; then
  echo "FAIL: forbidden crate in the --features h2probe graph (tonic/prost/protoc/libxml/serde_yaml/aws-lc-rs):"
  printf '  %s\n' $H2_EXTRA
  exit 1
fi
# Positive membership: h2 PRESENT; NO aws-lc/-sys of ANY kind; the graph adds EXACTLY {fnv, h2,
# tokio-util} over the default graph (a silent extra declared crate would enlarge this set and FAIL).
if ! cargo tree -p "$PKG" --target "$TARGET" -e no-dev --features h2probe 2>/dev/null | grep -qiE '\bh2 v0\.'; then
  echo "FAIL: the h2probe graph does NOT contain the h2 crate — reqwest/http2 did not resolve."
  exit 1
fi
H2_AWSLC="$(cargo tree -p "$PKG" --target "$TARGET" -e no-dev --features h2probe 2>/dev/null \
  | grep -iE 'aws-lc|-sys' | sort -u || true)"
if [ -n "$H2_AWSLC" ]; then
  echo "FAIL: aws-lc / *-sys crate in the h2probe graph:"
  printf '  %s\n' $H2_AWSLC
  exit 1
fi
_h2names() { cargo tree -p "$PKG" --target "$TARGET" -e no-dev "$@" 2>/dev/null \
  | sed 's/^[^a-zA-Z0-9]*//' | awk '{print $1}' | sort -u; }
DEF_TMP="$(mktemp)"
_h2names > "$DEF_TMP"
H2_EXT="$(_h2names --features h2probe | grep -Fxv -f "$DEF_TMP" | tr '\n' ' ' | sed 's/ *$//')"
rm -f "$DEF_TMP"
H2_EXPECT_EXT='fnv h2 tokio-util'
if [ "$H2_EXT" != "$H2_EXPECT_EXT" ]; then
  echo "FAIL: h2probe graph delta over default is '$H2_EXT', expected '$H2_EXPECT_EXT' (a silent extra crate?)."
  exit 1
fi
echo "  OK: h2probe graph permits h2, carries no aws-lc/*-sys/native-tls/gRPC/libxml/serde_yaml, and adds EXACTLY {fnv, h2, tokio-util} over default."

# v16 h2probe-specific FIRING control (the INVERSE of the race control): the detector PASSES on an
# h2-present / aws-lc-absent graph and FIRES if `aws-lc-sys` (or a gRPC transport) appears — a
# fabricated cargo-tree line fed through the exact detector regexes, WITHOUT polluting Cargo.toml.
h2probe_synthetic_control() {
  echo "== SYNTHETIC CONTROL: h2probe detector — PASS on h2-present/aws-lc-absent, FIRE on aws-lc-sys =="
  H2_GOOD='|-- h2 v0.4.15
|-- fnv v1.0.7
|-- tokio-util v0.7.13'
  H2_BAD='|-- h2 v0.4.15
|-- aws-lc-sys v0.23.0
|-- tonic v0.12.3'
  # The benign h2-present graph must NOT trip the class gate NOR the extra-banned regex.
  if printf '%s\n' "$H2_GOOD" | grep -qiE "$BANNED"; then
    echo "FAIL: h2probe control false-positived (class gate) on a benign h2-present graph."
    exit 1
  fi
  if printf '%s\n' "$H2_GOOD" | grep -qiE "$H2PROBE_EXTRA_BANNED"; then
    echo "FAIL: h2probe control false-positived (extra-banned) on a benign h2-present graph."
    exit 1
  fi
  BAD_CLASS="$(printf '%s\n' "$H2_BAD" | grep -ioE "$BANNED" | sort -u)"
  if ! printf '%s\n' "$BAD_CLASS" | grep -qi 'aws-lc-sys'; then
    echo "FAIL: h2probe control did NOT fire on aws-lc-sys — the class detector is broken."
    exit 1
  fi
  BAD_EXTRA="$(printf '%s\n' "$H2_BAD" | grep -ioE "$H2PROBE_EXTRA_BANNED" | sort -u)"
  if ! printf '%s\n' "$BAD_EXTRA" | grep -qi 'tonic'; then
    echo "FAIL: h2probe control did NOT fire on tonic — the extra-banned detector is broken."
    exit 1
  fi
  echo "  OK: h2probe detector clean on {h2,fnv,tokio-util}; FIRES on aws-lc-sys + tonic."
}
h2probe_synthetic_control

# v17.0 (BUILD-31 / P96): the `proto-grpcweb-reflect` per-feature clause. UNLIKE the `PROTOBUF_BANNED`
# clause on proto-grpcweb/discover (which keeps prost OUT of those graphs — left UNTOUCHED, still
# enforced above), the reflect graph PERMITS the pure-Rust prost family (prost/prost-reflect/
# prost-types/prost-derive/itertools) but must carry NO codegen/toolchain protobuf class
# (prost-build/protoc/tonic/tonic-build), NO aws-lc/native-tls, NO `*-sys`, NO libxml/serde_yaml. A
# DEDICATED extra-banned regex that PERMITS bare `prost` (do NOT reuse `PROTOBUF_BANNED`, which bans
# prost outright; do NOT touch it). aws-lc-rs is not a `*-sys` crate so the main BANNED gate misses it
# — list it here.
REFLECT_EXTRA_BANNED='\b(prost-build|prost_build|protoc|tonic|tonic-build|aws-lc-rs|aws-lc-sys|native-tls|libxml|serde_yaml|serde_yml)\b'
echo "== v17.0 proto-grpcweb-reflect graph (${TARGET}, -e no-dev, --features proto-grpcweb-reflect; PERMITS prost, bans prost-build/protoc/tonic/aws-lc/native-tls/*-sys) =="
REFLECT_CLASS_HITS="$(banned_hits --features proto-grpcweb-reflect)"
if [ -n "$REFLECT_CLASS_HITS" ]; then
  echo "FAIL: proto-grpcweb-reflect graph carries a banned class:"; echo "$REFLECT_CLASS_HITS"; exit 1
fi
REFLECT_EXTRA="$(cargo tree -p "$PKG" --target "$TARGET" -e no-dev --features proto-grpcweb-reflect 2>/dev/null \
  | grep -ioE "$REFLECT_EXTRA_BANNED" | sort -u || true)"
if [ -n "$REFLECT_EXTRA" ]; then
  echo "FAIL: proto-grpcweb-reflect graph carries a banned protobuf-toolchain/TLS class:"; echo "$REFLECT_EXTRA"; exit 1
fi
# Positive membership: prost + prost-reflect PRESENT; NO aws-lc/-sys; the reflect graph adds EXACTLY
# {either, itertools, prost, prost-derive, prost-reflect, prost-types} over the default graph (a silent
# extra declared crate would enlarge this set and FAIL).
if ! cargo tree -p "$PKG" --target "$TARGET" -e no-dev --features proto-grpcweb-reflect 2>/dev/null | grep -qiE '\bprost v0\.'; then
  echo "FAIL: prost missing from the proto-grpcweb-reflect graph."; exit 1
fi
if ! cargo tree -p "$PKG" --target "$TARGET" -e no-dev --features proto-grpcweb-reflect 2>/dev/null | grep -qiE '\bprost-reflect v0\.'; then
  echo "FAIL: prost-reflect missing from the proto-grpcweb-reflect graph."; exit 1
fi
REFLECT_AWSLC="$(cargo tree -p "$PKG" --target "$TARGET" -e no-dev --features proto-grpcweb-reflect 2>/dev/null \
  | grep -iE 'aws-lc|-sys' | sort -u || true)"
if [ -n "$REFLECT_AWSLC" ]; then
  echo "FAIL: proto-grpcweb-reflect graph carries aws-lc / *-sys:"; echo "$REFLECT_AWSLC"; exit 1
fi
_rnames() { cargo tree -p "$PKG" --target "$TARGET" -e no-dev "$@" 2>/dev/null \
  | sed 's/^[^a-zA-Z0-9]*//' | awk '{print $1}' | sort -u; }
RDEF_TMP="$(mktemp)"
_rnames > "$RDEF_TMP"
REFLECT_EXT="$(_rnames --features proto-grpcweb-reflect | grep -Fxv -f "$RDEF_TMP" | tr '\n' ' ' | sed 's/ *$//')"
rm -f "$RDEF_TMP"
REFLECT_EXPECT_EXT='either itertools prost prost-derive prost-reflect prost-types'
if [ "$REFLECT_EXT" != "$REFLECT_EXPECT_EXT" ]; then
  echo "FAIL: proto-grpcweb-reflect graph delta over default is unexpected."
  echo "  expected: $REFLECT_EXPECT_EXT"
  echo "  actual:   $REFLECT_EXT"
  exit 1
fi
# PROTOBUF_BANNED still keeps prost OUT of the plain discover graph (proto-grpcweb-reflect is NOT part
# of discover). Positive: bare `prost` ABSENT from `discover`, PRESENT in `discover,proto-grpcweb-reflect`.
if _rnames --features discover | grep -qx 'prost'; then
  echo "FAIL: prost leaked into the plain discover graph (PROTOBUF_BANNED invariant broken)."; exit 1
fi
if ! _rnames --features discover,proto-grpcweb-reflect | grep -qx 'prost'; then
  echo "FAIL: prost missing from the discover,proto-grpcweb-reflect union graph."; exit 1
fi
echo "  OK: proto-grpcweb-reflect graph permits prost family, carries no prost-build/protoc/tonic/aws-lc/native-tls/*-sys, adds EXACTLY {either,itertools,prost,prost-derive,prost-reflect,prost-types} over default; prost stays OUT of plain discover."

# v17 reflect-specific FIRING control: the detector PASSES on a prost-family-present / toolchain-absent
# graph and FIRES if prost-build / tonic / aws-lc-sys appears — a fabricated cargo-tree line fed through
# the exact detector regexes, WITHOUT polluting Cargo.toml. Mirrors h2probe_synthetic_control.
reflect_synthetic_control() {
  echo "== SYNTHETIC CONTROL: reflect detector — PASS on prost-present/toolchain-absent, FIRE on prost-build/tonic/aws-lc-sys =="
  R_GOOD='|-- prost v0.14.4
|-- prost-reflect v0.16.5
|-- prost-types v0.14.4
|-- prost-derive v0.14.4
|-- itertools v0.14.0'
  R_BAD='|-- prost v0.14.4
|-- prost-build v0.14.4
|-- tonic v0.12.3
|-- aws-lc-sys v0.23.0'
  if printf '%s\n' "$R_GOOD" | grep -qiE "$BANNED"; then
    echo "FAIL: reflect control false-positived (class gate) on a benign prost-present graph."; exit 1
  fi
  if printf '%s\n' "$R_GOOD" | grep -qiE "$REFLECT_EXTRA_BANNED"; then
    echo "FAIL: reflect control false-positived (extra-banned) on a benign prost-present graph."; exit 1
  fi
  R_BAD_EXTRA="$(printf '%s\n' "$R_BAD" | grep -ioE "$REFLECT_EXTRA_BANNED" | sort -u)"
  if ! printf '%s\n' "$R_BAD_EXTRA" | grep -qi 'prost-build'; then
    echo "FAIL: reflect control did NOT fire on prost-build — the extra-banned detector is broken."; exit 1
  fi
  if ! printf '%s\n' "$R_BAD_EXTRA" | grep -qi 'tonic'; then
    echo "FAIL: reflect control did NOT fire on tonic — the extra-banned detector is broken."; exit 1
  fi
  R_BAD_CLASS="$(printf '%s\n' "$R_BAD" | grep -ioE "$BANNED" | sort -u)"
  if ! printf '%s\n' "$R_BAD_CLASS" | grep -qi 'aws-lc-sys'; then
    echo "FAIL: reflect control did NOT fire on aws-lc-sys — the class detector is broken."; exit 1
  fi
  echo "  OK: reflect detector clean on {prost,prost-reflect,prost-types,prost-derive,itertools}; FIRES on prost-build + tonic + aws-lc-sys."
}
reflect_synthetic_control

# v21.0 (BUILD-39): the `secretscan` feature adds NO dependency. Its graph carries no banned class
# and no `*-sys`/TLS crate, and its crate-name delta over the default graph is EMPTY (the scan is
# hand-written on regex/serde_json/oxc, which the default graph already holds), so a silent declared
# crate fails here. The hash of the default graph itself is a separate byte gate.
echo "== v21.0 secretscan graph (${TARGET}, -e no-dev, --features secretscan) =="
SECRET_HITS="$(banned_hits --features secretscan)"
if [ -n "$SECRET_HITS" ]; then
  echo "FAIL: banned dependency class in the --features secretscan graph:"
  printf '  %s\n' $SECRET_HITS
  exit 1
fi
SS_DEF_TMP="$(mktemp)"
_names > "$SS_DEF_TMP"
SECRET_EXT="$(_names --features secretscan | grep -Fxv -f "$SS_DEF_TMP" | tr '\n' ' ' | sed 's/ *$//')"
rm -f "$SS_DEF_TMP"
if [ -n "$SECRET_EXT" ]; then
  echo "FAIL: the --features secretscan graph adds '$SECRET_EXT' over the default graph (BUILD-39: no new crate)."
  exit 1
fi
echo "  OK: --features secretscan graph carries no banned class and adds no crate over the default graph."

# Always run the synthetic firing control inline so a routine gate run PROVES the detector still
# fires on a bad TLS/*-sys adapter wiring (RT:M-A) — not only under the explicit control flag.
synthetic_control

# The musl static-LINK + ldd + reproducible-binary leg is CI-ONLY.
echo "== musl static-link + ldd + reproducibility: CI-ONLY =="
echo "  SKIPPED here: the x86_64-linux-musl toolchain is absent locally, so the static link and the"
echo "  'ldd => not a dynamic executable' + reproducible-artifact checks run in CI where the musl"
echo "  toolchain is present. (Do NOT ldd a stale pre-v4 binary in target/ and claim a pass.)"

echo "PASS: default binary graph carries no banned dependency class (BUILD-07)."
