//! v16.0 reserved h2desync-family detectors (H2DESYNC honesty spine).
//!
//! P92 ships TWO real oracles ([`super::HiddenH2Detector`] `hidden-h2`, [`super::DowngradeDetector`]
//! `downgrade`); every OTHER h2desync family name is served here by an honest-`Unavailable`
//! [`H2desyncReservedDetector`] so it is `--scan`-selectable and renders in the §9.3 coverage table
//! from the FIRST file — never a silent clean (the exact P70→P71 multistep / P80 race progression).
//!
//! The reserved families stay `Unavailable` for SOURCE-CITED reasons (H2DESYNC-04 + the P91
//! feasibility verdict), NOT budget/reachability:
//! - `tunnelling` — the P91 H2DESYNC-02 feasibility spike recorded `infeasible` (the transmit side is
//!   walled: the one gated well-behaved client cannot emit a caller-influenced request-framing
//!   ambiguity). P93 renders it `Unavailable` (Branch B); no oracle code path is built.
//! - `h2.CL` / `h2.TE` / `h2-header-injection` / `h2-pseudo-injection` / `continuation-flood` /
//!   `rapid-reset-vuln-confirm` — raw h2 frame control is required to emit these; the one gated
//!   well-behaved reqwest→hyper→h2 client cannot, and a raw codec would be a banned second egress
//!   (H2DESYNC-04). They stay `Unavailable` with the raw-frame-control note.
//! - `rapid-reset` — the bounded-resilience `Degraded` observation lands in P94; reserved here.
//!
//! The oracles live INSIDE the `detect::` send-monopoly scope, so the shipped recursive
//! `sec_regression.rs` source-scan covers `h2desync/**` by construction; the
//! [`super::_h2desync_bypass_direct_send`] grandchild control proves it empirically under `test-bypass`.

use std::future::Future;
use std::pin::Pin;

use super::coverage::{honest_status, CapabilityStatus, FamilyCoverage};
use crate::detect::candidate::Candidate;
use crate::detect::findings::Finding;
use crate::detect::harness::Harness;
use crate::detect::Detector;
use crate::report::AttackSurface;

/// The CWE record for each RESERVED h2desync family (the two shipped oracles carry their own CWEs).
/// **NEVER CWE-840** (MITRE PROHIBITED category). Smuggling-family divergence = CWE-444; CRLF header
/// injection = CWE-113; DoS (rapid-reset / CONTINUATION-flood) = CWE-400.
pub const H2DESYNC_FAMILY_CWES: &[(&str, u32)] = &[
    ("tunnelling", 444),
    ("rapid-reset", 400),
    ("h2.CL", 444),
    ("h2.TE", 444),
    ("h2-header-injection", 113),
    ("h2-pseudo-injection", 444),
    ("continuation-flood", 400),
    ("rapid-reset-vuln-confirm", 400),
];

/// The h2desync families whose real oracle has NOT landed and are therefore served by the reserved
/// honest-`Unavailable` [`H2desyncReservedDetector`]. `hidden-h2` + `downgrade` (P92) and `rapid-reset`
/// (P94 — the destructive-gated `Degraded` resilience observation) are REAL oracles and are NOT listed
/// here. Every entry has a matching [`H2DESYNC_FAMILY_CWES`] record. `rapid-reset-vuln-confirm` stays
/// reserved (a bounded probe cannot confirm the vuln — H2DESYNC-04).
pub const RESERVED_H2DESYNC_FAMILIES: &[&str] = &[
    "tunnelling",
    "h2.CL",
    "h2.TE",
    "h2-header-injection",
    "h2-pseudo-injection",
    "continuation-flood",
    "rapid-reset-vuln-confirm",
];

/// The source-cited one-line `Unavailable` note for a reserved family (H2DESYNC-04 / P91 verdict).
fn reserved_note(name: &str, cwe: u32) -> String {
    let reason = match name {
        "tunnelling" => {
            "P91 H2DESYNC-02 feasibility gate_result = infeasible (Branch B): the transmit side is \
             WALLED — h2 rejects the connection-specific transfer-encoding header, the `http` crate \
             rejects CRLF in header values, pseudo-headers/content-length are derived from the \
             Request, and the self-canary is observable only as inert h2 DATA-frame body bytes; wall \
             proof tests/h2probe_feasibility.rs. P93 renders Unavailable, NO oracle path built"
        }
        "rapid-reset-vuln-confirm" => {
            "vuln-confirmation is not attempted — a bounded probe cannot distinguish vulnerable from \
             healthy-under-pushed; no flood is ever emitted (Unavailable)"
        }
        "continuation-flood" => {
            "raw h2 CONTINUATION-frame control required; the one gated well-behaved client cannot emit \
             it and a raw codec would be a banned second egress (Unavailable)"
        }
        _ => {
            "raw h2 frame control required (malformed CL/TE, CRLF header/value, pseudo-header/\
             request-line injection); the one gated well-behaved client cannot emit it and a raw codec \
             would be a banned second egress (Unavailable)"
        }
    };
    format!("{reason}; CWE-{cwe}")
}

/// A reserved-name h2desync detector: an honest no-op that reports its family `Unavailable` until (if
/// ever) a real oracle replaces it. Extracts no candidates and emits no findings. `Unavailable` is the
/// honest-spine decision (`honest_status(precondition_absent=true, …)`): the family precondition is
/// absent (no sourced oracle — the raw-frame-control wall / the P91 infeasible verdict), so the family
/// is `Unavailable`, never silently clean. Distinctive symbol name so the nm cfg-coverage gate matches
/// an h2probe-only symbol absent from the default rlib.
pub struct H2desyncReservedDetector {
    name: &'static str,
    cwe: u32,
}

impl H2desyncReservedDetector {
    /// Construct a reserved h2desync detector for `name` (its `--scan` selector) with its CWE.
    pub fn new(name: &'static str, cwe: u32) -> Self {
        Self { name, cwe }
    }
}

impl Detector for H2desyncReservedDetector {
    fn name(&self) -> &str {
        self.name
    }

    fn candidates(&self, _surface: &AttackSurface) -> Vec<Candidate> {
        Vec::new()
    }

    fn run<'a>(
        &'a self,
        _candidate: &'a Candidate,
        _harness: &'a Harness,
    ) -> Pin<Box<dyn Future<Output = anyhow::Result<Vec<Finding>>> + Send + 'a>> {
        Box::pin(async { Ok(Vec::new()) })
    }

    fn family_coverage(&self) -> Vec<FamilyCoverage> {
        // No sourced oracle for this family ⇒ precondition absent ⇒ Unavailable (honest, never clean).
        let status = honest_status(true, false, false, false);
        debug_assert_eq!(
            status,
            CapabilityStatus::Unavailable,
            "reserved h2desync family must be Unavailable"
        );
        vec![FamilyCoverage::new(
            self.name,
            status,
            reserved_note(self.name, self.cwe),
        )]
    }
}

/// Build the reserved h2desync family detectors for every family whose real oracle has NOT landed
/// ([`RESERVED_H2DESYNC_FAMILIES`]) — so all seven render honestly in §9.3 from the first file.
pub fn reserved_detectors() -> Vec<Box<dyn Detector>> {
    RESERVED_H2DESYNC_FAMILIES
        .iter()
        .filter_map(|&name| {
            H2DESYNC_FAMILY_CWES
                .iter()
                .find(|&&(n, _)| n == name)
                .map(|&(n, cwe)| Box::new(H2desyncReservedDetector::new(n, cwe)) as Box<dyn Detector>)
        })
        .collect()
}

/// **H2DESYNC-04 passive-fingerprint ceiling (a behaviour assertion, NOT a network test).** For the
/// DoS families (`continuation-flood`, `rapid-reset-vuln-confirm`) the ABSOLUTE safe ceiling of what a
/// black-box scanner could observe is a *passive* version fingerprint (e.g. a `Server` header matched
/// against a known-vulnerable build) — which tops out at [`CapabilityStatus::NotObserved`], NEVER an
/// active flood. EvoCrawl emits NO such flood and builds NO active DoS oracle (those families render
/// `Unavailable` above), so this ceiling documents the honest maximum and is asserted as a pure
/// behaviour (no `h2` frame control, no network). CWE-400.
pub fn passive_dos_fingerprint_ceiling() -> CapabilityStatus {
    CapabilityStatus::NotObserved
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seven_families_reserved_after_p94() {
        // hidden-h2 + downgrade (P92) + rapid-reset (P94 real Degraded oracle) are NOT reserved; the
        // remaining seven malformed/DoS families stay reserved (Unavailable).
        assert_eq!(RESERVED_H2DESYNC_FAMILIES.len(), 7);
        assert!(!RESERVED_H2DESYNC_FAMILIES.contains(&"hidden-h2"));
        assert!(!RESERVED_H2DESYNC_FAMILIES.contains(&"downgrade"));
        assert!(
            !RESERVED_H2DESYNC_FAMILIES.contains(&"rapid-reset"),
            "rapid-reset is a REAL Degraded oracle after P94, no longer reserved"
        );
        assert!(RESERVED_H2DESYNC_FAMILIES.contains(&"rapid-reset-vuln-confirm"));
        assert_eq!(reserved_detectors().len(), 7);
    }

    #[test]
    fn every_reserved_family_has_a_cwe_and_is_scan_selectable() {
        for &name in RESERVED_H2DESYNC_FAMILIES {
            let d = H2DESYNC_FAMILY_CWES.iter().find(|&&(n, _)| n == name);
            assert!(d.is_some(), "{name} missing a CWE record");
            // Each reserved detector's name() IS the family selector (so --scan can pick it).
            let det = H2desyncReservedDetector::new(name, d.unwrap().1);
            assert_eq!(det.name(), name);
        }
    }

    #[test]
    fn every_reserved_family_renders_unavailable_never_not_present() {
        for d in reserved_detectors() {
            let cov = d.family_coverage();
            assert_eq!(cov.len(), 1);
            let v = serde_json::to_value(&cov[0]).unwrap();
            assert_eq!(v["status"], "unavailable", "family {} must be unavailable", d.name());
            assert_ne!(v["status"], "not_present");
        }
    }

    #[test]
    fn cwe_never_840() {
        for &(_, cwe) in H2DESYNC_FAMILY_CWES {
            assert_ne!(cwe, 840, "CWE-840 is a PROHIBITED MITRE category");
        }
    }

    #[test]
    fn tunnelling_note_cites_p91_infeasible_gate_result() {
        // SC2 (Branch B): the tunnelling row's Unavailable note MUST cite the recorded P91
        // H2DESYNC-02 `gate_result: verdict: infeasible` as its basis, name Branch B, and point at
        // the permanent wall proof — never a bare "unavailable".
        let note = reserved_note("tunnelling", 444);
        assert!(note.contains("P91"), "note must cite the P91 phase: {note}");
        assert!(note.contains("infeasible"), "note must cite the infeasible verdict: {note}");
        assert!(note.contains("Branch B"), "note must name Branch B: {note}");
        assert!(
            note.contains("tests/h2probe_feasibility.rs"),
            "note must cite the wall-proof test: {note}"
        );
        assert!(note.contains("NO oracle path built"), "note must state no oracle built: {note}");
        assert!(note.contains("CWE-444"), "note must carry the smuggling CWE: {note}");
    }

    #[test]
    fn passive_dos_fingerprint_ceiling_is_not_observed() {
        // H2DESYNC-04 behaviour: the passive ceiling for the DoS families tops out at NotObserved —
        // never an active flood, never a higher status.
        assert_eq!(
            passive_dos_fingerprint_ceiling(),
            CapabilityStatus::NotObserved
        );
    }

    #[test]
    fn malformed_family_notes_cite_the_raw_frame_wall() {
        // H2DESYNC-04: each malformed/DoS family's Unavailable note is precise + source-cited (raw h2
        // frame control required; a raw codec = a banned second egress) and carries its CWE.
        for &(name, cwe) in H2DESYNC_FAMILY_CWES {
            if name == "tunnelling" || name == "rapid-reset" {
                continue; // tunnelling cites P91; rapid-reset is a real oracle (not reserved).
            }
            let note = reserved_note(name, cwe);
            assert!(
                note.contains("raw") || note.contains("flood") || name == "rapid-reset-vuln-confirm",
                "{name} note must cite the raw-frame / no-flood wall: {note}"
            );
            assert!(note.contains("Unavailable"), "{name} note must state Unavailable: {note}");
            assert!(note.contains(&format!("CWE-{cwe}")), "{name} note must carry its CWE: {note}");
        }
    }
}
