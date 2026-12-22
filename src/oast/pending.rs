//! Deferred plant→harvest confirmation registry (OAST-04, `[RT:M7]`, `[RT:H1]`).
//!
//! An OOB oracle cannot confirm synchronously — the target contacts the collaborator *later*, out of
//! band. So a `Detector::run()` mints a token, sends the token-carrying payload THROUGH the harness,
//! and **records a [`PendingProbe`] here** (returning `Ok(vec![])` — no synchronous finding). After
//! the whole scan, [`super::drain::drain_and_correlate`] polls the collaborator and correlates each
//! interaction back to its pending probe **by exact token key**, turning a correlated hit into a
//! [`Finding`] + `Supported` coverage.
//!
//! The registry is a shared `Arc<PendingRegistry>`: the OOB detectors hold a clone (so no new state
//! threads through `run_scan` — it stays byte-identical), and `main.rs` holds a clone to hand the
//! drain. Every field is data-only.

use dashmap::DashMap;

use crate::detect::findings::{Confidence, ReproducibleRequest, Severity};

/// How a correlated OOB finding's [`Confidence`] is decided **at correlation time** (`[RT:m3]`).
///
/// The `PendingProbe` carries no hardcoded confidence: most families are [`ConfidenceRule::Fixed`],
/// but SSRF (P50) is [`ConfidenceRule::ByProtocol`] — an HTTP callback is `Firm`, a DNS-only lookup is
/// `Tentative` (honestly labelled, never upgraded).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConfidenceRule {
    /// Always this confidence regardless of interaction protocol (SQLi/cmdi/XXE/RFI OOB).
    Fixed(Confidence),
    /// Confidence depends on the interaction protocol (SSRF): HTTP ⇒ `http`, DNS ⇒ `dns`.
    ByProtocol { http: Confidence, dns: Confidence },
}

impl ConfidenceRule {
    /// Resolve the confidence for an observed interaction protocol.
    pub fn resolve(&self, protocol: super::InteractionProtocol) -> Confidence {
        match self {
            ConfidenceRule::Fixed(c) => *c,
            ConfidenceRule::ByProtocol { http, dns } => match protocol {
                super::InteractionProtocol::Http => *http,
                super::InteractionProtocol::Dns => *dns,
            },
        }
    }
}

/// One planted-but-not-yet-confirmed OOB probe, keyed by its minted token. Carries everything the
/// drain needs to build a [`Finding`] on correlation — so the drain is fully generic (no
/// family-specific code) and families 47–51 are pure additions.
#[derive(Debug, Clone)]
pub struct PendingProbe {
    /// The minted correlation token (also the [`PendingRegistry`] key).
    pub token: String,
    /// The OOB family this probe belongs to (its detector `name()`, e.g. `"ssrf"`). Used to reconcile
    /// the honest per-family coverage row after correlation.
    pub family: String,
    /// The finding `kind` emitted on a hit (`sarif::rule_for` auto-derives the SARIF rule from
    /// `kind`+`cwe`), e.g. `"sqli-blind-oob"`.
    pub kind: String,
    /// Severity of the emitted finding.
    pub severity: Severity,
    /// CWE of the emitted finding.
    pub cwe: u32,
    /// How the confidence is decided at correlation time.
    pub confidence: ConfidenceRule,
    /// Endpoint template of the finding.
    pub endpoint: String,
    /// Injectable parameter name of the finding.
    pub param: String,
    /// The token-carrying payload that was planted.
    pub payload: String,
    /// The redacted reproducible request snapshot (from the harness send that planted the probe).
    pub request: ReproducibleRequest,
    /// Evidence prefix describing the oracle (the interaction detail is appended at correlation time).
    pub note: String,
}

/// Why an input of an OOB family was not probed (or not probed in full): the drain names the number of
/// such inputs and the reason, so that a family with inputs and no sent probe is never read as "no
/// injectable loci observed".
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Unprobed {
    /// The address of the input is outside the scan's scope.
    OutOfScope,
    /// The method of the input is refused (a mutating method without `--allow-destructive`).
    MethodRefused,
    /// The address of the input is refused (a destructive URL).
    AddressRefused,
    /// The scan's request budget was used up.
    RequestBudget,
    /// The family's own probe budget was used up.
    FamilyBudget,
    /// The request could not be built, so nothing was sent.
    NotBuilt,
    /// No connection to the target came up, so nothing was sent.
    NoConnection,
}

impl Unprobed {
    /// The reason as the coverage note words it.
    pub fn label(self) -> &'static str {
        match self {
            Unprobed::OutOfScope => "out of scope",
            Unprobed::MethodRefused => "refused by the method rule, needs --allow-destructive",
            Unprobed::AddressRefused => "refused by the address rule",
            Unprobed::RequestBudget => "scan request budget used up",
            Unprobed::FamilyBudget => "family probe budget used up",
            Unprobed::NotBuilt => "request could not be built",
            Unprobed::NoConnection => "no connection to the target",
        }
    }
}

/// The shared registry of pending OOB probes + the set of registered OOB families (register-always).
///
/// Keyed by exact token. Correlation is exact-key; a stale prior-run interaction carries a different
/// (run-scoped, unguessable) token and so simply never matches (`[RT:H1]`); [`PendingRegistry::take`]
/// removes on correlate so a duplicate interaction reports the finding at most once (dedup).
pub struct PendingRegistry {
    /// token → planted probe.
    pending: DashMap<String, PendingProbe>,
    /// family → planted-any-probe? (register-always: registered even before any candidate is seen, so
    /// the family always appears in the coverage table).
    families: DashMap<String, bool>,
    /// family → input (`endpoint|param`) → why it was not probed in full (the first reason; one entry
    /// per distinct input, however often its candidate comes up). A family whose inputs were all
    /// refused by the method or address rule reports `PolicyBlocked` (`[RT:M5]`), distinct from "no
    /// injectable loci" ⇒ `NotObserved`.
    unprobed: DashMap<String, std::collections::HashMap<String, Unprobed>>,
}

impl PendingRegistry {
    /// A fresh, empty registry.
    pub fn new() -> Self {
        Self {
            pending: DashMap::new(),
            families: DashMap::new(),
            unprobed: DashMap::new(),
        }
    }

    /// Register an OOB family (register-always). Idempotent; does not clear a prior `planted` flag.
    pub fn register_family(&self, family: &str) {
        self.families.entry(family.to_string()).or_insert(false);
    }

    /// Note that `input` of `family` was not probed in full, for `reason`. An input counts once, with
    /// the reason that came first.
    pub fn note_unprobed(&self, family: &str, input: &str, reason: Unprobed) {
        self.unprobed.entry(family.to_string()).or_default().entry(input.to_string()).or_insert(reason);
    }

    /// The inputs of `family` that were not probed in full, counted per reason (sorted by reason).
    pub fn unprobed(&self, family: &str) -> Vec<(Unprobed, usize)> {
        let mut counts = std::collections::BTreeMap::new();
        for reason in self.unprobed.get(family).into_iter().flat_map(|m| m.values().copied().collect::<Vec<_>>()) {
            *counts.entry(reason).or_insert(0) += 1;
        }
        counts.into_iter().collect()
    }

    /// Record a planted probe (marks its family planted). The token is the correlation key.
    pub fn record(&self, probe: PendingProbe) {
        self.families.insert(probe.family.clone(), true);
        self.pending.insert(probe.token.clone(), probe);
    }

    /// Correlate + dedup: remove and return the pending probe for `token`, if any. A second
    /// interaction for the same token finds nothing (reports at most once).
    pub fn take(&self, token: &str) -> Option<PendingProbe> {
        self.pending.remove(token).map(|(_, p)| p)
    }

    /// The registered OOB family names + `(planted ≥1 probe, policy-blocked)`, sorted by name
    /// (deterministic). `policy_blocked` is honest only when nothing planted (`[RT:M5]`).
    pub fn registered_families(&self) -> Vec<(String, bool, bool)> {
        let mut out: Vec<(String, bool, bool)> = self
            .families
            .iter()
            .map(|e| {
                let planted = *e.value();
                let blocked = self
                    .unprobed(e.key())
                    .iter()
                    .any(|(r, _)| matches!(r, Unprobed::MethodRefused | Unprobed::AddressRefused));
                (e.key().clone(), planted, blocked)
            })
            .collect();
        out.sort_by(|a, b| a.0.cmp(&b.0));
        out
    }

    /// Count of still-pending (un-correlated) probes.
    pub fn pending_len(&self) -> usize {
        self.pending.len()
    }

    /// The tokens of all still-pending (un-correlated) probes (observability / tests).
    pub fn pending_tokens(&self) -> Vec<String> {
        self.pending.iter().map(|e| e.key().clone()).collect()
    }
}

impl Default for PendingRegistry {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An input counts once, with the reason that came first.
    #[test]
    fn an_input_keeps_the_first_reason_it_was_given() {
        let registry = PendingRegistry::new();
        registry.note_unprobed("ssrf", "a|b", Unprobed::OutOfScope);
        registry.note_unprobed("ssrf", "a|b", Unprobed::RequestBudget);
        assert_eq!(registry.unprobed("ssrf"), vec![(Unprobed::OutOfScope, 1)]);
    }
}
