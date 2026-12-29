//! The JSON walk holds one decoded string at a time, never a value tree (SECRET-07, BUILD-40). This is
//! the only test in this file so that no other test shares the process and moves its peak memory.
#![cfg(all(feature = "secretscan", target_os = "linux"))]

use evocrawl::secretscan::scan_json_body;

/// Peak resident set of this process in MiB (`VmHWM`).
fn peak_mib() -> u64 {
    let status = std::fs::read_to_string("/proc/self/status").unwrap();
    let line = status.lines().find(|l| l.starts_with("VmHWM")).unwrap();
    line.split_whitespace().nth(1).unwrap().parse::<u64>().unwrap() / 1024
}

#[test]
fn a_10_mib_json_array_of_small_objects_does_not_raise_peak_memory() {
    // a value tree of this body needs hundreds of MiB; every object holds one string with an escape
    let item = r#"{"k":"value\nvalue"},"#;
    let mut body = String::from("[");
    while body.len() < 10 * 1024 * 1024 - item.len() - 2 {
        body.push_str(item);
    }
    body.push_str("{\"k\":\"x\"}]");
    assert!(body.len() <= 10 * 1024 * 1024);
    // warm the pattern sets so their one-time cost is not counted
    scan_json_body(b"{\"k\":\"warm\\nup\"}", "https://fixture.invalid/");
    let before = peak_mib();
    let found = scan_json_body(body.as_bytes(), "https://fixture.invalid/");
    let after = peak_mib();
    assert!(found.is_empty());
    assert!(after - before < 64, "walking the body raised peak memory by {} MiB", after - before);
}
