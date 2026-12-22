//! v14.0 race / TOCTOU business-logic detection family — shared substrate + honesty spine (RACE-01,
//! RACE-02, RACE-05).
//!
//! Everything here is `race`-gated (the parent `pub mod race` in `detect/mod.rs` is
//! `#[cfg(feature = "race")]`), so the default single-static-musl binary neither compiles nor links
//! any of it (nm cfg-coverage gate + no-always-compiled-source-diff guard prove it). `race =
//! ["inject"]` (FORK 3, composition-only — zero new crates; `futures::future::join_all` for the
//! concurrent burst is already a direct+default dep).
//!
//! - [`budget`]   — the reserved per-family BURST partition ([`budget::RaceBudgets`] /
//!   [`budget::RaceFamilyPartition`]); `Harness::race_burst` meters it, NEVER the shared detect
//!   budget (non-starvation, red-team MI-4). Mirrors `multistep::budget`.
//! - [`contract`] — the PURE [`contract::RaceContract::verdict`] → [`contract::RaceVerdict`]
//!   (distinct enum, MI-5; mirrors `oast::timing`) — the statistical differential decision, tested
//!   on synthetic outcome vectors (RACE-02, BUILD-28 determinism spine).
//! - [`candidate`] — the RACE-05 candidate-exclusion FP spine
//!   ([`candidate::is_race_candidate`]): drops read-only/idempotent/append-only/distinct-record
//!   endpoints (constraint 5(a)).
//! - [`coverage`] — the shipped [`coverage::FamilyCoverage`] row + shared `honest_status` +
//!   [`coverage::race_burst_degraded`] (observable-proxy `Degraded`, MA-2).
//! - [`reserved`] — [`reserved::RaceDetector`], the reserved-name honest-`Unavailable` detector for
//!   both family names (P81/P82 land the real oracles).
//!
//! The concurrent burst primitive itself — `Harness::race_burst` — lives in the sanctioned sender
//! `src/detect/harness.rs` (`#[cfg(feature = "race")]`), driving K borrows of `&self` through the
//! EXISTING private `inject_as_gated` gate chain via `futures::future::join_all` (NO new egress door,
//! NO new send-class). Because `race/**` lives INSIDE the `detect::` send-monopoly scope, the shipped
//! recursive `sec_regression.rs` source-scan covers it path-aware; the [`_race_bypass_direct_send`]
//! control below proves it empirically, and a NEW `race_burst`-body-scoped assertion guards the
//! `harness.rs`-exempt method (red-team MA-1).

pub mod budget;
pub mod candidate;
pub mod contract;
pub mod coverage;
pub mod duplicate_resource;
pub mod knobs;
pub mod limit_overrun;
pub mod redact;
pub mod reserved;

pub use budget::{RaceBudgets, RaceFamilyPartition, RACE_FAMILIES};
pub use candidate::{is_race_candidate, EndpointTraits};
pub use contract::{accepted_count, duplicate_verdict, Outcome, RaceContract, RaceVerdict};
pub use coverage::{race_burst_degraded, FamilyCoverage};
pub use duplicate_resource::RaceDuplicateResourceDetector;
pub use knobs::RaceKnobs;
pub use limit_overrun::RaceLimitOverrunDetector;
pub use redact::redact_evidence;
pub use reserved::{reserved_detectors, RaceDetector, RACE_FAMILY_CWES};

// ── One rule for what a burst or baseline branch said ──────────────────────────────────────────

use crate::capability::CapabilityStatus;

/// What one branch of a baseline or burst said. Both race detectors read branches through
/// [`classify`], so one rule decides what "says nothing" means.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Branch {
    /// A 2xx: the action was granted.
    Accepted,
    /// Any other answer (3xx, 4xx but 408 and 429): the server answered and refused.
    Rejected,
    /// No answer that says anything: a failed send (timeout, broken or refused connection), or a 408,
    /// 429 or 5xx. The write may have been committed.
    NoAnswer,
    /// Refused before sending: the reserved race budget was used up.
    NotSentBudget,
    /// Refused before sending: the address is outside the scan scope.
    NotSentScope,
    /// Refused before sending: the address holds a blocked word.
    NotSentAddress,
    /// Refused before sending: a state-changing method without `--allow-destructive`.
    NotSentMethod,
}

/// Read one branch (see [`Branch`]).
pub(crate) fn classify(r: &crate::detect::harness::RaceResponse) -> Branch {
    use crate::detect::harness::HarnessError as E;
    match &r.result {
        Ok(res) if (200..300).contains(&res.status) => Branch::Accepted,
        Ok(res) if res.status == 408 || res.status == 429 || res.status >= 500 => Branch::NoAnswer,
        Ok(_) => Branch::Rejected,
        Err(E::Request(_)) => Branch::NoAnswer,
        Err(E::BudgetExhausted) => Branch::NotSentBudget,
        Err(E::OutOfScope(_)) => Branch::NotSentScope,
        Err(E::DestructiveUrl(_)) => Branch::NotSentAddress,
        Err(E::MethodDenied { .. }) => Branch::NotSentMethod,
    }
}

/// What a family could not test: the requests without an answer, and the requests that were
/// refused before sending, by reason (the reasons decide the address outcome, see [`Addresses`]).
#[derive(Default, Clone, Copy)]
pub(crate) struct Untested {
    pub no_answer: usize,
    /// Of `no_answer`: the answer was 2xx but its body was cut off, so a value read from it (an id)
    /// is missing.
    pub cut: usize,
    pub budget: usize,
    pub scope: usize,
    pub address: usize,
    pub method: usize,
}

impl Untested {
    /// Count a request that was refused before sending (the other kinds are counted by the caller,
    /// who knows whether they could change the verdict).
    pub fn add_refused(&mut self, b: Branch) {
        match b {
            Branch::NotSentBudget => self.budget += 1,
            Branch::NotSentScope => self.scope += 1,
            Branch::NotSentAddress => self.address += 1,
            Branch::NotSentMethod => self.method += 1,
            _ => {}
        }
    }

    pub fn not_sent(&self) -> usize {
        self.budget + self.scope + self.address + self.method
    }

    /// The text for the note: the requests that got no answer (empty when none did).
    pub fn text(&self) -> String {
        if self.no_answer > 0 {
            let cut = if self.cut > 0 {
                format!(" ({} answered 2xx but the answer was cut off, so its body was not read)", self.cut)
            } else {
                String::new()
            };
            format!(
                "{} request(s) got no answer (no connection, timeout, 408, 429 or 5xx){cut}; the write may have been committed",
                self.no_answer
            )
        } else {
            String::new()
        }
    }
}

/// How the addresses of a family ended, counted once each. Shared by both race detectors; the refusal
/// table (some tested and some not is `Degraded`, none tested and all refused by the method or address
/// rule is `PolicyBlocked`, none tested for another reason is `Unassessed`, out of scope is only
/// named) lives in [`Addresses::status`].
#[derive(Default, Clone, Copy)]
pub(crate) struct Addresses {
    pub tested: usize,
    pub limit: usize,
    pub method: usize,
    pub address: usize,
    pub scope: usize,
    pub failed: usize,
}

impl Addresses {
    /// Count an address that was refused before it could be tested, by the first reason it met.
    /// Returns `false` (and counts nothing) when `u` holds no refusal.
    pub fn refused(&mut self, u: &Untested) -> bool {
        if u.method > 0 {
            self.method += 1
        } else if u.address > 0 {
            self.address += 1
        } else if u.budget > 0 {
            self.limit += 1
        } else if u.scope > 0 {
            self.scope += 1
        } else {
            return false;
        }
        true
    }

    /// The status of a family without a finding, from how its addresses ended; `None` = as today.
    pub fn status(&self) -> Option<CapabilityStatus> {
        let untested = self.limit + self.method + self.address + self.failed;
        if untested == 0 {
            // Only out-of-scope addresses were left: named, but a family that tested nothing says so.
            return (self.tested == 0 && self.scope > 0).then_some(CapabilityStatus::Unassessed);
        }
        Some(if self.tested > 0 {
            CapabilityStatus::Degraded
        } else if self.limit == 0 && self.failed == 0 && self.scope == 0 {
            CapabilityStatus::PolicyBlocked
        } else {
            CapabilityStatus::Unassessed
        })
    }

    /// The untested addresses by reason, naming the option that changes it; empty when none.
    pub fn text(&self) -> String {
        let mut parts = Vec::new();
        if self.limit > 0 {
            parts.push(format!("{} address(es) not tested: the request limit was reached (raise --injection-budget, 0 = unlimited)", self.limit));
        }
        if self.method > 0 {
            parts.push(format!("{} address(es) not tested: the method changes state and --allow-destructive is not set", self.method));
        }
        if self.address > 0 {
            parts.push(format!("{} address(es) not tested: the address holds a blocked word", self.address));
        }
        if self.scope > 0 {
            parts.push(format!("{} address(es) not tested: the address is outside the scan scope", self.scope));
        }
        if self.failed > 0 {
            parts.push(format!("{} address(es) not judged: requests got no answer", self.failed));
        }
        parts.join("; ")
    }
}

// ── Negative control (test-bypass feature only) ────────────────────────────────

/// NEGATIVE CONTROL (SEC-16 grandchild proof) — exists only to prove the shipped
/// `sec_regression.rs` send-monopoly source-scan (which recurses `src/detect/**` via
/// `collect_rs_files`) catches a rogue direct-send inside the `detect::` GRANDCHILD directory
/// `src/detect/race/`, not just a top-level detect file.
///
/// Compiled only under `--features race,test-bypass` (never in production/regular test builds). The
/// attribute line is EXACTLY `#[cfg(feature = "test-bypass")]` so the source-scanner recognises it as
/// a control (not a real violation) on the default `cargo test`. Mirrors
/// `multistep::_multistep_bypass_direct_send`.
#[cfg(feature = "test-bypass")]
pub async fn _race_bypass_direct_send(url: &str) -> anyhow::Result<()> {
    let _client = reqwest::Client::new();
    let _ = url;
    Ok(())
}
