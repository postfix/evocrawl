//! Phase 64 (SEC-12) — cross-family parse safety: hostile, target-supplied bytes fed to each v10
//! adapter's import/parse path cause NO panic and NO out-of-scope egress.
//!
//! The parse paths are PURE by construction (they take bytes, never a `Harness`), so egress is
//! impossible here — the send-monopoly source-scan (`tests/sec_regression.rs`) covers the egress
//! side; this suite covers the panic/robustness side, composing with the per-family tests
//! (soap XXE, grpcweb oversized/truncated frames) rather than duplicating them.
//!
//! Gated per family so each feature build runs its own leg; the combined build runs all three.
//!   cargo test --features proto-soap,proto-grpcweb,proto-asyncapi --test v10_parse_safety
#![cfg(feature = "proto")]

/// SEC-12: malformed/hostile WSDL bytes never panic the SOAP importer. quick-xml is XXE-safe by
/// construction (entities/DTDs never resolved); a billion-laughs bomb, broken XML, and random
/// garbage must all return promptly with bounded, file-content-free output.
#[cfg(feature = "proto-soap")]
#[test]
fn soap_import_never_panics_on_hostile_wsdl() {
    use evocrawl::protocol::soap::SoapAdapter;

    let cases: Vec<String> = vec![
        // Not XML at all.
        "garbage \u{0}\u{1}\u{2} not even xml <<<".to_string(),
        // Truncated mid-tag.
        "<?xml version=\"1.0\"?><definitions><portType name=\"P\"><operation na".to_string(),
        // Unclosed / mismatched tags.
        "<definitions><portType></definitions></portType>".to_string(),
        // A billion-laughs-style entity bomb (must not expand, must return promptly).
        "<?xml version=\"1.0\"?><!DOCTYPE r [<!ENTITY a \"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\">\
         <!ENTITY b \"&a;&a;&a;&a;&a;&a;&a;&a;&a;&a;\">\
         <!ENTITY c \"&b;&b;&b;&b;&b;&b;&b;&b;&b;&b;\">\
         <!ENTITY d \"&c;&c;&c;&c;&c;&c;&c;&c;&c;&c;\">]>\
         <definitions><operation name=\"&d;\"/></definitions>"
            .to_string(),
        // An external-entity probe pointing off-host (must never be fetched or echoed).
        "<?xml version=\"1.0\"?><!DOCTYPE d [<!ENTITY xxe SYSTEM \"file:///etc/passwd\">]>\
         <definitions><portType name=\"&xxe;\"><operation name=\"Get\"/></portType></definitions>"
            .to_string(),
        // Deep nesting.
        format!("{}x{}", "<a>".repeat(10_000), "</a>".repeat(10_000)),
        // A large document.
        format!(
            "<definitions>{}</definitions>",
            "<portType name=\"P\"><operation name=\"Op\"/></portType>".repeat(5_000)
        ),
    ];
    for (i, doc) in cases.iter().enumerate() {
        let ops = SoapAdapter::import_wsdl(doc); // must not panic
        for op in &ops {
            assert!(
                !op.name.contains("root:") && !op.endpoint.contains("root:"),
                "case {i}: entity expansion leaked local-file content into a recovered op"
            );
            assert!(
                op.name.len() < 1_000_000,
                "case {i}: entity bomb expanded into a recovered op name"
            );
        }
    }
}

/// SEC-12: oversized, truncated, and garbage gRPC-Web frame bytes never panic the hand-rolled
/// frame codec. The codec is bounds-checked; an unsatisfiable declared length flags `truncated`
/// and never slices past the end of the buffer.
#[cfg(feature = "proto-grpcweb")]
#[test]
fn grpcweb_parse_frames_never_panics_on_hostile_bytes() {
    use evocrawl::protocol::grpcweb::GrpcWebAdapter;

    let mut cases: Vec<Vec<u8>> = vec![
        vec![],                                            // empty
        vec![0x00],                                        // partial header
        vec![0x80, 0xFF, 0xFF, 0xFF, 0xFF],                // trailer, max length, no payload
        vec![0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0x01],          // declared 4GiB, 1 byte present
        vec![0xFF; 64],                                    // all-ones garbage
        b"\x00\x00\x00\x00\x05hi".to_vec(),                // declared 5, 2 present
        (0..=255u8).cycle().take(4096).collect(),          // structured garbage
    ];
    // A valid frame followed by a hostile one.
    let mut mixed = GrpcWebAdapter::encode_text_frame(b"ok").into_bytes();
    mixed.extend_from_slice(&[0x00, 0xFF, 0xFF, 0xFF, 0xFF]);
    cases.push(mixed);

    for (i, raw) in cases.iter().enumerate() {
        let (frames, _truncated) = GrpcWebAdapter::parse_frames(raw); // must not panic
        let total: usize = frames.iter().map(|f| f.data.len()).sum();
        assert!(
            total <= raw.len(),
            "case {i}: frames carry more payload than the input buffer"
        );
    }
}

/// SEC-12: malformed/hostile AsyncAPI documents never panic the importer — bad JSON, bad YAML,
/// wrong shape, deep nesting, and off-scope channel addresses are all rejected or bounded, never
/// fetched (import is pure; it cannot egress).
#[cfg(feature = "proto-asyncapi")]
#[test]
fn asyncapi_import_never_panics_on_hostile_docs() {
    use evocrawl::protocol::asyncapi::AsyncApiAdapter;

    let cases: Vec<String> = vec![
        "".to_string(),
        "not json or yaml at all \u{0}\u{1} {{{".to_string(),
        "{".to_string(),
        "[".to_string(),
        "{\"asyncapi\":".to_string(),                       // truncated JSON
        "{\"asyncapi\": 3}".to_string(),                    // wrong type
        "{\"asyncapi\": \"3.0.0\", \"channels\": \"nope\"}".to_string(), // wrong shape
        "asyncapi: \"3.0.0\"\nchannels: [unclosed".to_string(), // broken YAML
        "\t\tyaml\twith\ttabs\t:".to_string(),
        // Deep JSON nesting.
        format!("{{\"asyncapi\":\"3.0.0\",\"channels\":{{\"c\":{}}}}}", "{\"a\":".repeat(2_000) + &"}".repeat(2_000)),
        // A doc whose channels point off-scope — import parses bytes only, never fetches them.
        r#"{"asyncapi":"3.0.0","servers":{"evil":{"host":"169.254.169.254","protocol":"ws"}},
            "channels":{"c":{"address":"ws://169.254.169.254/latest/meta-data"}}}"#.to_string(),
        // Large doc.
        format!(
            "{{\"asyncapi\":\"2.6.0\",\"channels\":{{{}}}}}",
            (0..2_000)
                .map(|i| format!("\"ch{i}\":{{\"publish\":{{}}}}"))
                .collect::<Vec<_>>()
                .join(",")
        ),
    ];
    for (i, doc) in cases.iter().enumerate() {
        let chans = AsyncApiAdapter::import(doc); // must not panic
        assert!(
            chans.len() <= 10_000,
            "case {i}: recovered channel count is bounded"
        );
    }
}
