//! BUILD-07: the banned-dependency-CLASS gate + its negative control, exercised by `cargo test`.
//!
//! The DEFAULT `evocrawl` musl graph must carry NO banned dependency CLASS — redb, browser
//! engines/drivers, OpenSSL / native-tls C stacks, or any `*-sys` C-FFI crate. This asserts
//! dependency *classes* (never a raw crate-count diff); the pure-Rust reqwest-multipart crates
//! (`mime`/`mime_guess`/`base64`, P22) are the ONLY permitted additions, on an explicit allowlist.
//!
//! Grounded on `cargo tree -p evocrawl -e no-dev` — deterministic + network-free: the graph is
//! resolved from Cargo.lock, and the musl `--target` only selects the triple (it does NOT need the
//! musl toolchain installed). The negative control proves the gate is not vacuous: the
//! `--features persist` graph pulls redb, and the SAME class detector catches it.
//!
//! The musl static-LINK + `ldd` + reproducible-binary leg is CI-ONLY (the x86_64-linux-musl
//! toolchain is absent in this environment); see `scripts/banned-dep-gate.sh`.

use std::process::Command;

const TARGET: &str = "x86_64-unknown-linux-musl";

/// The crate names in the `evocrawl` dependency graph (`-e no-dev`) for the given extra `cargo tree`
/// args (empty = the default graph). Parses each tree line down to its crate name.
fn crate_names(extra: &[&str]) -> Vec<String> {
    let cargo = option_env!("CARGO").unwrap_or("cargo");
    let out = Command::new(cargo)
        .args(["tree", "-p", "evocrawl", "--target", TARGET, "-e", "no-dev"])
        .args(extra)
        .output()
        .expect("run cargo tree");
    assert!(
        out.status.success(),
        "cargo tree failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let text = String::from_utf8(out.stdout).expect("cargo tree output is utf8");
    let mut names = Vec::new();
    for line in text.lines() {
        // Strip the tree-drawing prefix (│ ├ └ ─ and spaces) up to the first crate-name char, then
        // take the token before " v<version>" / " (*)" dedup marker / path.
        let trimmed = line.trim_start_matches(|c: char| !c.is_ascii_alphanumeric());
        if let Some(name) = trimmed.split_whitespace().next()
            && !name.is_empty()
        {
            names.push(name.to_string());
        }
    }
    names
}

/// Banned dependency CLASSES present in `names`, sorted + deduped.
fn banned_hits(names: &[String]) -> Vec<String> {
    const BROWSER: &[&str] = &[
        "chromiumoxide",
        "thirtyfour",
        "fantoccini",
        "headless_chrome",
    ];
    const TLS_C: &[&str] = &["openssl-sys", "native-tls", "hyper-tls", "aws-lc-sys"];
    // v13.0 (BUILD-25): parser-GENERATOR / grammar-codegen crates are banned in EVERY graph — the
    // DISCOVER-01 schema/type inference is hand-rolled, never a RESTler-style grammar. This lists the
    // codegen generators specifically. NOTE: `nom` (a parser-combinator LIBRARY, not a codegen tool)
    // is a PRE-EXISTING legit transitive dep via `texting_robots` (robots.txt parsing — unrelated to
    // discovery) and is part of the unchanged default sha `a7753795…`; it is NOT banned here. The v13
    // "no grammar for discovery" discipline is enforced by the zero-crate-delta check in
    // `build25_discover_graph_carries_no_banned_dependency_class` (discover adds NO crate over its
    // proto composition ⇒ it cannot have added any grammar crate).
    const GRAMMAR: &[&str] = &[
        "pest",
        "pest_derive",
        "pest_generator",
        "lalrpop",
        "lalrpop-util",
        "peg",
    ];
    let mut hits: Vec<String> = names
        .iter()
        .filter(|n| {
            let n = n.as_str();
            n == "redb"
                || BROWSER.contains(&n)
                || TLS_C.contains(&n)
                || GRAMMAR.contains(&n)
                || n.ends_with("-sys") // any C-FFI *-sys crate (openssl-probe is NOT -sys → allowed)
        })
        .cloned()
        .collect();
    hits.sort();
    hits.dedup();
    hits
}

#[test]
fn build07_default_graph_carries_no_banned_dependency_class() {
    let names = crate_names(&[]);
    // Sanity: the graph actually resolved (proves the detector sees real deps, not an empty parse).
    assert!(
        names.iter().any(|n| n == "reqwest"),
        "cargo tree resolved the evocrawl graph"
    );

    let hits = banned_hits(&names);
    assert!(
        hits.is_empty(),
        "BUILD-07: banned dependency CLASS in the DEFAULT graph: {hits:?} \
         (redb/browser/OpenSSL/native-tls/*-sys must be absent)"
    );

    // Explicit ALLOWLIST (not a crate-count diff): the ONLY permitted pure-Rust default additions.
    for allowed in ["mime", "mime_guess", "base64"] {
        assert!(
            names.iter().any(|n| n == allowed),
            "allowlisted pure-Rust multipart crate present: {allowed}"
        );
    }
}

#[test]
fn build07_negative_control_gate_fires_on_redb_via_persist() {
    // Baseline: the default graph is clean.
    assert!(
        banned_hits(&crate_names(&[])).is_empty(),
        "default graph clean baseline"
    );

    // Negative control: the `--features persist` graph pulls redb — a banned class. The SAME class
    // detector MUST catch it, proving the gate is not vacuously green.
    let persist_hits = banned_hits(&crate_names(&["--features", "persist"]));
    assert!(
        persist_hits.iter().any(|h| h == "redb"),
        "NEGATIVE CONTROL: the gate must FIRE on redb in the persist graph, got: {persist_hits:?}"
    );
}

#[test]
fn build07_gate_script_runs_and_negative_control_fires() {
    let script =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("scripts/banned-dep-gate.sh");
    assert!(script.exists(), "gate script exists: {}", script.display());

    // Default mode PASSES on the clean default graph.
    let pass = Command::new("sh")
        .arg(&script)
        .output()
        .expect("run gate script");
    assert!(
        pass.status.success(),
        "gate must PASS on the default graph:\n{}",
        String::from_utf8_lossy(&pass.stdout)
    );

    // Negative control mode PROVES the gate fires (exit 0 = redb detected in the persist graph).
    let nc = Command::new("sh")
        .arg(&script)
        .arg("--negative-control")
        .output()
        .expect("run gate negative control");
    assert!(
        nc.status.success(),
        "negative control must prove the gate FIRES on redb:\n{}",
        String::from_utf8_lossy(&nc.stdout)
    );
    let nc_out = String::from_utf8_lossy(&nc.stdout);
    assert!(
        nc_out.contains("redb"),
        "negative control names redb: {nc_out}"
    );
}

// ── BUILD-13 (v7.0): the banned-dep-class gate extended to the injection feature graphs ──────────
//
// The `inject` oracle suite adds ZERO new crates (reuses in-tree regex/serde_json/url/scraper/
// reqwest). The SAME class detector must therefore be clean on `--features inject` AND
// `--features inject,proto` — no `*-sys`/native-tls/openssl-sys/aws-lc-sys/redb/browser class. The
// redb-via-persist negative control above already proves the detector is not vacuous.

#[test]
fn build13_inject_graph_carries_no_banned_dependency_class() {
    let names = crate_names(&["--features", "inject"]);
    // Sanity: the inject graph resolved.
    assert!(names.iter().any(|n| n == "reqwest"), "inject graph resolved");
    let hits = banned_hits(&names);
    assert!(
        hits.is_empty(),
        "BUILD-13: banned dependency CLASS in the --features inject graph: {hits:?} \
         (*-sys/native-tls/aws-lc-sys/openssl-sys/redb/browser must be absent)"
    );
    // `inject` adds NO new crate class vs the default graph — it is a dep-free umbrella feature.
    let default = crate_names(&[]);
    let new_crates: Vec<&String> = names.iter().filter(|n| !default.contains(n)).collect();
    assert!(
        new_crates.is_empty(),
        "BUILD-13: --features inject must add NO crate to the graph, but added: {new_crates:?}"
    );
}

#[test]
fn build13_inject_proto_graph_carries_no_banned_dependency_class() {
    let names = crate_names(&["--features", "inject,proto"]);
    assert!(names.iter().any(|n| n == "reqwest"), "inject,proto graph resolved");
    let hits = banned_hits(&names);
    assert!(
        hits.is_empty(),
        "BUILD-13: banned dependency CLASS in the --features inject,proto graph: {hits:?} \
         (*-sys/native-tls/aws-lc-sys/openssl-sys must be absent)"
    );
}

// ── BUILD-15 (v8.0): the banned-dep-class gate extended to the OAST feature graphs ──────────────
//
// P46 lands the `oast` dep-free umbrella + the `oast-interactsh`/`oast-listener` features with their
// dep edges DEFERRED to P48 — so in P46 all three graphs add ZERO crate over the default graph. The
// SAME class detector must be clean on all three; P48 (crypto under `oast-interactsh`, listener under
// `oast-listener`) re-verifies with the real dep edges. The redb-via-persist negative control above
// already proves the detector is not vacuous.

/// `--features oast` adds no crate (dep-free umbrella = inject) and no banned class.
#[test]
fn build15_oast_graph_carries_no_banned_dependency_class() {
    let names = crate_names(&["--features", "oast"]);
    assert!(names.iter().any(|n| n == "reqwest"), "oast graph resolved");
    let hits = banned_hits(&names);
    assert!(
        hits.is_empty(),
        "BUILD-15: banned dependency CLASS in the --features oast graph: {hits:?}"
    );
    let default = crate_names(&[]);
    let new_crates: Vec<&String> = names.iter().filter(|n| !default.contains(n)).collect();
    assert!(
        new_crates.is_empty(),
        "BUILD-15: --features oast must add NO crate to the graph, but added: {new_crates:?}"
    );
}

/// `--features oast-interactsh` / `oast-listener` carry no banned class (P46: dep edges deferred, so
/// no new crate either; P48 wires + re-verifies the crypto/listener graphs).
#[test]
fn build15_oast_subfeature_graphs_carry_no_banned_dependency_class() {
    for feat in ["oast-interactsh", "oast-listener"] {
        let names = crate_names(&["--features", feat]);
        assert!(
            names.iter().any(|n| n == "reqwest"),
            "{feat} graph resolved"
        );
        let hits = banned_hits(&names);
        assert!(
            hits.is_empty(),
            "BUILD-15: banned dependency CLASS in the --features {feat} graph: {hits:?}"
        );
    }
}

// ── BUILD-17 (v9.0): the banned-dep-class gate extended to the authvuln feature graph ─────────────
//
// The `authvuln` suite pulls `inject` + `proto` (dep-free umbrellas) + the base64/cookie/sha2 optional
// crates, ALL already resolved in Cargo.lock (transitively present in the default graph). So the
// `--features authvuln` `-e no-dev` graph must (1) carry NO banned dependency CLASS and (2) add ZERO
// crate over the default graph — the byte-unchanged-default guarantee at the graph level (the binary
// hash / ldd / reproducible legs stay CI-only). The nm cfg-coverage gate (tests/authvuln_cfg_coverage.rs)
// proves the intra-crate byte-neutrality that `cargo tree` cannot see.
#[test]
fn build17_authvuln_graph_carries_no_banned_dependency_class() {
    let names = crate_names(&["--features", "authvuln"]);
    // Sanity: the authvuln graph resolved.
    assert!(names.iter().any(|n| n == "reqwest"), "authvuln graph resolved");
    let hits = banned_hits(&names);
    assert!(
        hits.is_empty(),
        "BUILD-17: banned dependency CLASS in the --features authvuln graph: {hits:?} \
         (openssl/aws-lc*/native-tls/*-sys/redb/browser must be absent)"
    );
    // `authvuln` adds NO new crate vs the default graph — base64/cookie/sha2 are already resolved
    // (transitively present), so `dep:base64`/`dep:cookie`/`dep:sha2` + inject/proto grow nothing.
    let default = crate_names(&[]);
    let new_crates: Vec<&String> = names.iter().filter(|n| !default.contains(n)).collect();
    assert!(
        new_crates.is_empty(),
        "BUILD-17: --features authvuln must add NO crate to the graph, but added: {new_crates:?}"
    );
}

// ── BUILD-19 (v10.0): the banned-dep-class gate extended to the three new-protocol-family graphs ───
//
// Each v10 family feature (`proto-soap`/`proto-grpcweb`/`proto-asyncapi`) + the combined graph must
// (1) carry NO banned dependency CLASS (openssl/aws-lc*/native-tls/*-sys/redb/browser), (2) carry no
// banned pure-Rust YAML/XML crate invisible to the `*-sys` gate (`serde_yaml`/`serde_yml`/`libxml`),
// and (3) match the declared dep budget: proto-grpcweb adds NO crate (base64 already in the lock),
// proto-soap adds `quick-xml` (its one dep), proto-asyncapi adds `serde_norway` (its one dep;
// [RT:asyncapi-yaml]) — pulling `reqwest-websocket` only because it reuses the shipped proto-ws door.
// The default graph stays byte-unchanged (proven at the crate level here + intra-crate by the nm
// cfg-coverage gate, tests/v10_cfg_coverage.rs).
#[test]
fn build19_v10_family_graphs_carry_no_banned_dependency_class() {
    let default = crate_names(&[]);
    for feat in [
        "proto-soap",
        "proto-grpcweb",
        "proto-asyncapi",
        "proto-soap,proto-grpcweb,proto-asyncapi",
    ] {
        let names = crate_names(&["--features", feat]);
        assert!(names.iter().any(|n| n == "reqwest"), "{feat} graph resolved");
        let hits = banned_hits(&names);
        assert!(
            hits.is_empty(),
            "BUILD-19: banned dependency CLASS in the --features {feat} graph: {hits:?}"
        );
        // Pure-Rust YAML/XML crates the `*-sys` gate can't see (RUSTSEC-2025-0068 / C libxml2).
        for banned in ["serde_yaml", "serde_yml", "libxml"] {
            assert!(
                !names.iter().any(|n| n == banned),
                "BUILD-19: banned crate `{banned}` in the --features {feat} graph"
            );
        }
    }
    // Dep-budget accounting: proto-grpcweb adds NO crate over the default graph (base64 present).
    let grpcweb = crate_names(&["--features", "proto-grpcweb"]);
    let grpcweb_new: Vec<&String> = grpcweb.iter().filter(|n| !default.contains(n)).collect();
    assert!(
        grpcweb_new.is_empty(),
        "BUILD-19: --features proto-grpcweb must add NO crate, but added: {grpcweb_new:?}"
    );
    // proto-soap adds quick-xml (its one declared dep); proto-asyncapi adds serde_norway.
    assert!(
        crate_names(&["--features", "proto-soap"]).iter().any(|n| n == "quick-xml"),
        "BUILD-19: proto-soap graph must carry quick-xml (the XXE-safe XML reader)"
    );
    assert!(
        crate_names(&["--features", "proto-asyncapi"]).iter().any(|n| n == "serde_norway"),
        "BUILD-19: proto-asyncapi graph must carry serde_norway (the maintained YAML backend)"
    );
}

// ── BUILD-25 (v13.0; EXTENDED v15.0 P87-89): the banned-dep-class gate for the discover feature graph ─
//
// v13 `discover = ["proto-openapi","proto-graphql","proto-ws"]` was COMPOSITION-ONLY and added ZERO
// crate to ANY graph. v15.0 EXTENDS `discover` to bring the v10 families to discovery parity; P87
// adds `proto-soap`, P88 adds `proto-asyncapi`, P89 adds `proto-grpcweb` (observe-only Degraded), so
// the `discover` graph now ALSO composes them (⇒ it pulls `quick-xml` / `base64` / `serde_norway`,
// ALREADY v10 optional deps — banned-dep-class-clean + musl-clean since v10; proto-grpcweb pulls
// only `base64`, ALREADY in the default graph ⇒ zero new crate even into discover). Honesty
// distinction (v15 locked-constraint 1): "zero new crate in ANY graph" NO LONGER holds; "ZERO new
// crate DECLARATION + default byte-unchanged + extended `discover` graph banned-class-clean" DOES.
// So the `--features discover` `-e no-dev` graph must (1) carry NO banned dependency CLASS (incl. the
// grammar-codegen block pest/lalrpop AND the protobuf class — the gRPC-Web codec is hand-rolled,
// GRPCWEB-04), and (2) add ZERO crate over the union of the proto features it NOW composes (the
// composition is still free — no crate DECLARATION). The default byte-unchanged guarantee is proven
// at the crate level here + intra-crate by the nm cfg-coverage gate (tests/discover_cfg_coverage.rs).
#[test]
fn build25_discover_graph_carries_no_banned_dependency_class() {
    let names = crate_names(&["--features", "discover"]);
    assert!(names.iter().any(|n| n == "reqwest"), "discover graph resolved");

    let hits = banned_hits(&names);
    assert!(
        hits.is_empty(),
        "BUILD-25: banned dependency CLASS in the --features discover graph: {hits:?} \
         (redb/browser/OpenSSL/native-tls/*-sys/grammar-codegen must be absent)"
    );

    // The parser-GENERATOR block, explicitly (the black-box-no-spec discipline: no RESTler-style
    // grammar; the DISCOVER-01 type/schema inference is hand-rolled). `nom` is excluded — it is a
    // pre-existing legit transitive dep (texting_robots, robots.txt) in the unchanged default sha,
    // not a discovery grammar; the zero-crate-delta check below proves discover added no grammar.
    for banned in ["pest", "pest_derive", "pest_generator", "lalrpop", "lalrpop-util", "peg"] {
        assert!(
            !names.iter().any(|n| n == banned),
            "BUILD-25: banned grammar-codegen crate `{banned}` in the --features discover graph"
        );
    }

    // GRPCWEB-04 (v15.0 P89): NO protobuf crate in the discover graph — the gRPC-Web frame codec is
    // hand-rolled; message bodies are NEVER decoded (no descriptor + protobuf crate class banned,
    // FORK:grpcweb-ceiling). Assert the whole protobuf class is absent from the discover graph.
    for banned in [
        "protobuf", "protobuf-codegen", "prost", "prost-build", "prost-types", "protoc",
        "tonic", "tonic-build",
    ] {
        assert!(
            !names.iter().any(|n| n == banned),
            "GRPCWEB-04: banned protobuf-class crate `{banned}` in the --features discover graph"
        );
    }

    // Composition-only: discover adds NO crate over the union of the proto features it composes
    // (v15.0 P87: proto-soap; P88: proto-asyncapi; P89: proto-grpcweb — `quick-xml`/`base64` pulled by
    // proto-soap/proto-grpcweb + `serde_norway` by proto-asyncapi, NOT declared anew by discover; so
    // the delta stays empty).
    let proto = crate_names(&["--features", "proto-openapi,proto-graphql,proto-ws,proto-soap,proto-asyncapi,proto-grpcweb"]);
    let discover_new: Vec<&String> = names.iter().filter(|n| !proto.contains(n)).collect();
    assert!(
        discover_new.is_empty(),
        "BUILD-25: --features discover must add NO crate over its proto composition, but added: {discover_new:?}"
    );
}

// ── BUILD-29 (v15.0 P90; red-team m9): POSITIVE discover-graph membership ─────────────────────────
//
// The full-hash byte gate (`a7753795…`) hashes ONLY the DEFAULT `-e no-dev` graph — it is deliberately
// BLIND to the `discover` graph. So a silent extra crate creeping into `discover` would pass every
// byte gate. The negative banned-class guard (build25) catches a *banned-class* crate but not a benign
// silent 4th. This POSITIVE membership gate pins the discover graph exactly:
//   (1) the `discover` FEATURE composes EXACTLY the 6 expected proto-* features (parsed from Cargo.toml);
//   (2) the 3 vetted crates (quick-xml / base64 / serde_norway) are PRESENT in the discover graph;
//   (3) the v15 EXTENSION delta — `discover` graph MINUS the v13 trio graph
//       (proto-openapi∪proto-graphql∪proto-ws) — is EXACTLY {quick-xml, serde_norway,
//       unsafe-libyaml-norway}: quick-xml (proto-soap), serde_norway + its libyaml backend
//       (proto-asyncapi), and proto-grpcweb's base64 adds NOTHING (already in the default graph). A
//       silent 4th declared crate would enlarge this set and FAIL.
// Gated on `discover` (unlike the ungated build07/build25 cargo-tree checks) so the DEFAULT
// `cargo test` count stays 375/0 — this positive-membership assertion belongs to the discover suite.
#[cfg(feature = "discover")]
#[test]
fn build29_discover_graph_positive_membership() {
    // (1) Cargo.toml `discover` = EXACTLY the 6 proto-* features (no silent 7th).
    let manifest = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml"),
    )
    .expect("read Cargo.toml");
    let line = manifest
        .lines()
        .find(|l| l.trim_start().starts_with("discover") && l.contains('='))
        .expect("a `discover = [...]` feature line");
    let inner = line
        .split_once('[')
        .and_then(|(_, r)| r.split_once(']'))
        .map(|(l, _)| l)
        .expect("`discover = [ ... ]` list");
    let mut got: Vec<String> = inner
        .split(',')
        .map(|t| t.trim().trim_matches('"').to_string())
        .filter(|t| !t.is_empty())
        .collect();
    got.sort();
    let mut want = [
        "proto-openapi",
        "proto-graphql",
        "proto-ws",
        "proto-soap",
        "proto-asyncapi",
        "proto-grpcweb",
    ]
    .map(String::from);
    want.sort();
    assert_eq!(
        got,
        want.to_vec(),
        "BUILD-29: `discover` must compose EXACTLY the 6 proto-* families (no silent 7th feature)"
    );

    // (2) the 3 vetted crates are PRESENT in the discover graph (positive membership).
    let discover = crate_names(&["--features", "discover"]);
    for vetted in ["quick-xml", "base64", "serde_norway"] {
        assert!(
            discover.iter().any(|n| n == vetted),
            "BUILD-29: the vetted crate `{vetted}` must be present in the --features discover graph"
        );
    }

    // (3) the v15 EXTENSION delta over the v13 trio is EXACTLY the allowlisted set — no silent 4th.
    let trio = crate_names(&["--features", "proto-openapi,proto-graphql,proto-ws"]);
    let mut ext: Vec<&String> = discover.iter().filter(|n| !trio.contains(n)).collect();
    ext.sort();
    ext.dedup();
    let ext: Vec<&str> = ext.iter().map(|s| s.as_str()).collect();
    assert_eq!(
        ext,
        vec!["quick-xml", "serde_norway", "unsafe-libyaml-norway"],
        "BUILD-29 (m9): the discover graph's v15 extension over the v13 trio must be EXACTLY \
         {{quick-xml (proto-soap), serde_norway + unsafe-libyaml-norway (proto-asyncapi)}} — \
         proto-grpcweb's base64 is already in the default graph; a silent 4th crate FAILS here"
    );
}

// ── BUILD-31 (v16.0 P91): the banned-dep-class gate + POSITIVE membership for the h2probe graph ────
//
// `h2probe = ["inject", "reqwest/http2"]` PERMITS the `h2` crate (reqwest's pure-Rust http2 codec)
// but must carry NO aws-lc / native-tls / OpenSSL / *-sys / gRPC(tonic/prost) class, and must add
// EXACTLY {fnv, h2, tokio-util} over the default graph — a silent extra declared crate FAILS. `h2`
// enters ONLY this graph; the default `-e no-dev` graph is byte-unchanged (the full-hash gate in
// tests/h2probe_cfg_coverage.rs proves that). Ungated cargo-tree check ⇒ runs on default cargo test.
#[test]
fn build31_h2probe_graph_permits_h2_bans_class_and_pins_membership() {
    let h2 = crate_names(&["--features", "h2probe"]);
    // (1) NO banned dependency class — h2 is NOT a banned class, so it is permitted.
    let hits = banned_hits(&h2);
    assert!(
        hits.is_empty(),
        "BUILD-31: banned dependency class in the --features h2probe graph: {hits:?}"
    );
    // (2) NO aws-lc of ANY kind (aws-lc-rs is not a `*-sys` crate, so assert by substring too).
    let awslc: Vec<&String> = h2.iter().filter(|n| n.contains("aws-lc")).collect();
    assert!(
        awslc.is_empty(),
        "BUILD-31: aws-lc crate leaked into the h2probe graph (reqwest's full `rustls` feature must \
         stay unselected — rustls-no-provider + ring): {awslc:?}"
    );
    // (3) h2 PRESENT (the permitted crate) — proves reqwest/http2 resolved.
    assert!(
        h2.iter().any(|n| n == "h2"),
        "BUILD-31: the h2 crate must be present in the --features h2probe graph"
    );
    // (4) POSITIVE membership: the delta over the default graph is EXACTLY {fnv, h2, tokio-util}.
    let def = crate_names(&[]);
    let mut ext: Vec<&String> = h2.iter().filter(|n| !def.contains(n)).collect();
    ext.sort();
    ext.dedup();
    let ext: Vec<&str> = ext.iter().map(|s| s.as_str()).collect();
    assert_eq!(
        ext,
        vec!["fnv", "h2", "tokio-util"],
        "BUILD-31: the h2probe graph must add EXACTLY {{fnv, h2, tokio-util}} over the default graph \
         — a silent extra declared crate FAILS here"
    );
}

// ── BUILD-31 (v17.0 P96): the banned-dep-class gate + POSITIVE membership for the reflect graph ────
//
// `proto-grpcweb-reflect = ["proto-grpcweb", "dep:prost", "dep:prost-reflect"]` PERMITS the pure-Rust
// prost family (prost/prost-reflect/prost-types/prost-derive/itertools) — UNLIKE `PROTOBUF_BANNED`,
// which keeps prost OUT of the proto-grpcweb/discover graphs (still enforced) — but must carry NO
// codegen/toolchain protobuf class (prost-build/protoc/tonic), NO aws-lc/native-tls/OpenSSL/*-sys,
// and must add EXACTLY {either, itertools, prost, prost-derive, prost-reflect, prost-types} over the
// default graph — a silent extra declared crate FAILS. prost enters ONLY this graph; the default
// `-e no-dev` graph is byte-unchanged (the full-hash gate in tests/grpcweb_reflect_cfg_coverage.rs
// proves that). Ungated cargo-tree check ⇒ runs on default cargo test.
#[test]
fn build31_grpcweb_reflect_graph_permits_prost_bans_class_and_pins_membership() {
    let reflect = crate_names(&["--features", "proto-grpcweb-reflect"]);
    // (1) NO banned dependency class — prost/prost-reflect are NOT a banned class, so permitted.
    let hits = banned_hits(&reflect);
    assert!(
        hits.is_empty(),
        "BUILD-31: banned dependency class in the --features proto-grpcweb-reflect graph: {hits:?}"
    );
    // (2) NO protobuf codegen/toolchain class + NO aws-lc of ANY kind (substring — not all are `-sys`).
    let bad: Vec<&String> = reflect
        .iter()
        .filter(|n| {
            let n = n.as_str();
            n == "prost-build"
                || n == "prost_build"
                || n == "protoc"
                || n == "tonic"
                || n == "tonic-build"
                || n.contains("aws-lc")
                || n == "native-tls"
        })
        .collect();
    assert!(
        bad.is_empty(),
        "BUILD-31: a protobuf-toolchain / TLS class crate leaked into the reflect graph (prost-reflect \
         must stay pure-Rust runtime; NO prost-build/protoc/tonic/aws-lc/native-tls): {bad:?}"
    );
    // (3) prost + prost-reflect PRESENT (the permitted crates) — proves the deps resolved.
    assert!(
        reflect.iter().any(|n| n == "prost") && reflect.iter().any(|n| n == "prost-reflect"),
        "BUILD-31: prost + prost-reflect must be present in the --features proto-grpcweb-reflect graph"
    );
    // (4) POSITIVE membership: the delta over the default graph is EXACTLY the reflect closure.
    let def = crate_names(&[]);
    let mut ext: Vec<&String> = reflect.iter().filter(|n| !def.contains(n)).collect();
    ext.sort();
    ext.dedup();
    let ext: Vec<&str> = ext.iter().map(|s| s.as_str()).collect();
    assert_eq!(
        ext,
        vec![
            "either",
            "itertools",
            "prost",
            "prost-derive",
            "prost-reflect",
            "prost-types"
        ],
        "BUILD-31: the reflect graph must add EXACTLY the prost closure over the default graph — a \
         silent extra declared crate FAILS here"
    );
    // (5) PROTOBUF_BANNED invariant: bare `prost` stays OUT of the plain `discover` graph.
    let discover = crate_names(&["--features", "discover"]);
    assert!(
        !discover.iter().any(|n| n == "prost"),
        "BUILD-31: prost leaked into the plain discover graph — PROTOBUF_BANNED invariant broken"
    );
}

// ── BUILD-33 (v18.0 P101): banned-dep-class + POSITIVE membership for the three v18 gRPC graphs ────
//
// The DEFAULT full-hash byte gate (`a7753795…`) is BLIND to the non-default graphs, so a silent extra
// crate creeping into a v18 graph would pass every byte gate. These POSITIVE membership pins close
// that (delta-over-DEFAULT / delta-over-baseline convention). ✎RT-MAJOR-B: `proto-h2-reflect`
// composes the reflect graph + the direct optional `h2` client, so its delta over the DEFAULT graph
// is the EXACT 9-crate reflect+h2 union — NOT the `{fnv,h2,tokio-util}` h2-increment (that is the
// delta over the reflect graph, not the default). ✎RT-MAJOR-C: `proto-grpcweb-import` (FDS) /
// `proto-grpcweb-mutate` compose `proto-grpcweb-reflect + discover` and add ZERO crate over that
// baseline. Ungated cargo-tree checks ⇒ run on the default cargo test.
#[test]
fn build33_proto_h2_reflect_graph_pins_the_9_crate_reflect_h2_union() {
    let g = crate_names(&["--features", "proto-h2-reflect"]);
    // (1) NO banned dependency class — prost/prost-reflect/h2 are NOT a banned class, so permitted.
    let hits = banned_hits(&g);
    assert!(
        hits.is_empty(),
        "BUILD-33: banned dependency class in the --features proto-h2-reflect graph: {hits:?}"
    );
    // (2) NO protobuf codegen/toolchain class + NO aws-lc of ANY kind (h2 rides the ring-backed
    //     rustls; reqwest's full `rustls`/aws-lc feature must stay unselected).
    let bad: Vec<&String> = g
        .iter()
        .filter(|n| {
            let n = n.as_str();
            n == "prost-build"
                || n == "prost_build"
                || n == "protoc"
                || n == "tonic"
                || n == "tonic-build"
                || n.contains("aws-lc")
                || n == "native-tls"
        })
        .collect();
    assert!(
        bad.is_empty(),
        "BUILD-33: a protobuf-toolchain / TLS class crate leaked into the proto-h2-reflect graph \
         (NO prost-build/protoc/tonic/aws-lc/native-tls): {bad:?}"
    );
    // (3) h2 PRESENT — the newly-compiled crate this graph adds (proves `dep:h2` resolved).
    assert!(
        g.iter().any(|n| n == "h2"),
        "BUILD-33: the h2 crate must be present in the --features proto-h2-reflect graph"
    );
    // (4) POSITIVE membership: the delta over the DEFAULT graph is EXACTLY the 9-crate reflect+h2
    //     union — a silent extra declared crate FAILS here.
    let def = crate_names(&[]);
    let mut ext: Vec<&String> = g.iter().filter(|n| !def.contains(n)).collect();
    ext.sort();
    ext.dedup();
    let ext: Vec<&str> = ext.iter().map(|s| s.as_str()).collect();
    assert_eq!(
        ext,
        vec![
            "either",
            "fnv",
            "h2",
            "itertools",
            "prost",
            "prost-derive",
            "prost-reflect",
            "prost-types",
            "tokio-util"
        ],
        "BUILD-33 (✎RT-MAJOR-B): the proto-h2-reflect graph must add EXACTLY the 9-crate reflect+h2 \
         union over the DEFAULT graph — NOT the {{fnv,h2,tokio-util}} h2-increment; a silent extra \
         declared crate FAILS here"
    );
    // (5) PROTOBUF_BANNED invariant: bare `prost` stays OUT of the plain `discover` graph.
    let discover = crate_names(&["--features", "discover"]);
    assert!(
        !discover.iter().any(|n| n == "prost"),
        "BUILD-33: prost leaked into the plain discover graph — PROTOBUF_BANNED invariant broken"
    );
}

/// `proto-grpcweb-import` (FDS) composes `proto-grpcweb-reflect + discover` (✎RT-MAJOR-C) and adds
/// ZERO crate over that baseline — no descriptor-import shim crate, zero codegen.
#[test]
fn build33_proto_grpcweb_import_graph_adds_zero_over_reflect_discover() {
    let g = crate_names(&["--features", "proto-grpcweb-import"]);
    let hits = banned_hits(&g);
    assert!(
        hits.is_empty(),
        "BUILD-33: banned dependency class in the --features proto-grpcweb-import graph: {hits:?}"
    );
    let base = crate_names(&["--features", "proto-grpcweb-reflect,discover"]);
    let mut ext: Vec<&String> = g.iter().filter(|n| !base.contains(n)).collect();
    ext.sort();
    ext.dedup();
    let ext: Vec<&str> = ext.iter().map(|s| s.as_str()).collect();
    assert!(
        ext.is_empty(),
        "BUILD-33 (✎RT-MAJOR-C): proto-grpcweb-import (FDS) must add ZERO crate over the \
         reflect+discover baseline — got: {ext:?}"
    );
}

/// `proto-grpcweb-mutate` composes `proto-grpcweb-reflect + discover` (✎RT-MAJOR-C) and adds ZERO
/// crate over that baseline — the DynamicMessage mutation engine is zero-new-crate.
#[test]
fn build33_proto_grpcweb_mutate_graph_adds_zero_over_reflect_discover() {
    let g = crate_names(&["--features", "proto-grpcweb-mutate"]);
    let hits = banned_hits(&g);
    assert!(
        hits.is_empty(),
        "BUILD-33: banned dependency class in the --features proto-grpcweb-mutate graph: {hits:?}"
    );
    let base = crate_names(&["--features", "proto-grpcweb-reflect,discover"]);
    let mut ext: Vec<&String> = g.iter().filter(|n| !base.contains(n)).collect();
    ext.sort();
    ext.dedup();
    let ext: Vec<&str> = ext.iter().map(|s| s.as_str()).collect();
    assert!(
        ext.is_empty(),
        "BUILD-33 (✎RT-MAJOR-C): proto-grpcweb-mutate must add ZERO crate over the reflect+discover \
         baseline — got: {ext:?}"
    );
}
