//! A hostile JWT header must not be expanded into a parsed document (SECRET-03, design lines 25 and
//! 109: bounded parser state on hostile bodies). This is the only test in this file so that no other
//! test shares the process and moves its peak memory.
#![cfg(all(feature = "secretscan", target_os = "linux"))]

use evocrawl::secretscan::{scan_body, SourceKind};

fn base64url(data: &[u8]) -> String {
    const A: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity(data.len() / 3 * 4 + 4);
    for chunk in data.chunks(3) {
        let n = chunk.iter().enumerate().fold(0u32, |n, (i, &b)| n | u32::from(b) << (16 - 8 * i));
        for i in 0..=chunk.len() {
            out.push(A[(n >> (18 - 6 * i) & 63) as usize] as char);
        }
    }
    out
}

/// Peak resident set of this process in MiB (`VmHWM`).
fn peak_mib() -> u64 {
    let status = std::fs::read_to_string("/proc/self/status").unwrap();
    let line = status.lines().find(|l| l.starts_with("VmHWM")).unwrap();
    line.split_whitespace().nth(1).unwrap().parse::<u64>().unwrap() / 1024
}

#[test]
fn a_10_mib_jwt_header_does_not_raise_peak_memory() {
    // A header of about 7.9 MB made of tiny objects: parsed into a value tree it needs hundreds of MiB.
    let mut json = String::from("{\"a\":[{\"\":0}");
    while json.len() < 7_863_000 {
        json.push_str(",{\"\":0}");
    }
    json.push_str("],\"alg\":\"x\"}");
    let body = format!("{}.a.b", base64url(json.as_bytes()));
    drop(json);
    assert!(body.len() > 10_000_000);
    // warm the pattern sets so their one-time cost is not counted
    scan_body("warm-up", "https://fixture.invalid/", SourceKind::InlineScript);
    let before = peak_mib();
    scan_body(&body, "https://fixture.invalid/", SourceKind::InlineScript);
    let after = peak_mib();
    assert!(after - before < 64, "scanning the header raised peak memory by {} MiB", after - before);
}
