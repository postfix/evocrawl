//! Deferred confirmation drain (OAST-04, `[RT:M7]`, `[RT:M5]`, `[RT:m4]`).
//!
//! Runs AFTER `run_scan` in `main.rs`'s Scan arm (the P38 post-scan-attach precedent) so `run_scan`
//! stays **byte-identical**: the OOB detectors plant [`PendingProbe`]s into a shared
//! `Arc<PendingRegistry>` during the synchronous scan; this drain then polls the collaborator (a
//! bounded, operator-configurable window), correlates interactions back to their probes **by exact
//! token key**, appends [`Finding`]s, and reconciles each OOB family's honest coverage row.
//!
//! Fully generic — a correlated [`PendingProbe`] carries everything needed to build a finding, so no
//! family-specific code lives here and families 47–51 are pure additions.

use crate::detect::findings::Finding;
use crate::detect::ScanReport;

use super::pending::{PendingRegistry, Unprobed};
use super::{Collaborator, Interaction};
use crate::capability::CapabilityStatus;
use crate::detect::inject::coverage::FamilyCoverage;

/// Bounded, operator-configurable poll window (`[RT:m4]`): poll up to `rounds` times, sleeping
/// `interval` between rounds. Tests use `interval == Duration::ZERO` (net-free, no real sleep); a scan
/// terminates when the window elapses even if no callback ever arrives (honest, never a silent hang).
#[derive(Debug, Clone, Copy)]
pub struct PollConfig {
    /// Maximum poll rounds (≥1 in practice; `0` ⇒ no poll, only reconcile).
    pub rounds: usize,
    /// Delay between poll rounds.
    pub interval: std::time::Duration,
}

impl Default for PollConfig {
    fn default() -> Self {
        Self {
            rounds: 3,
            interval: std::time::Duration::from_secs(2),
        }
    }
}

/// Poll the collaborator, correlate interactions into findings, and reconcile OOB family coverage.
///
/// Reconciliation (`[RT:M5]`, one canonical mapping):
/// - no collaborator / collaborator not `Supported` ⇒ every registered OOB family ⇒ `Unavailable`
///   (never `PolicyBlocked`, never omitted, never clean); no poll.
/// - a family with ≥1 correlated hit ⇒ `Supported` (+ one `Finding` per correlated probe).
/// - a family that planted probes but got no hit ⇒ `NotObserved`, when at least one poll succeeded; a
///   failed poll is logged and the next round goes on, and a note names the number of failed polls.
///   When no poll succeeded while a probe is still pending, the result is unknown ⇒ `Unavailable`.
/// - a registered family that planted nothing (no loci / unsupported engine) ⇒ `NotObserved`.
/// - inputs that were left out (out of scope, a used-up budget, a request never built) are counted in
///   the registry: a family without a hit that has some is `Degraded` when other inputs were probed
///   and `Unassessed` when none were, its note names the number and reasons; an input out of scope is
///   only named.
pub async fn drain_and_correlate(
    report: &mut ScanReport,
    registry: &PendingRegistry,
    collaborator: Option<&dyn Collaborator>,
    poll: &PollConfig,
) -> anyhow::Result<()> {
    let families = registry.registered_families();
    if families.is_empty() {
        // No OOB family registered (e.g. P46, or `--scan` selected only sync families): nothing to
        // reconcile; `run_scan`'s output is untouched.
        return Ok(());
    }

    // ── No usable collaborator ⇒ every OOB family is Unavailable (never PolicyBlocked/clean). ──
    let collaborator = match collaborator {
        Some(c) if c.status() == CapabilityStatus::Supported => c,
        _ => {
            reconcile_unavailable(report, &families);
            return Ok(());
        }
    };

    // ── Bounded poll → exact-key correlate → finding. ──
    let mut hits: Vec<String> = Vec::new(); // families with ≥1 correlated hit
    let mut outcome = PollOutcome::default();
    // the collaborator's count is cumulative: this drain names only what its own polls skipped
    let skipped_before = collaborator.undecodable();
    // Hits by DNS alone whose HTTP request may still follow: a client resolves the name before it
    // fetches it, so the finding of a DNS hit is raised to its HTTP confidence if that request comes.
    // token → (index of its finding, the confidence of an HTTP callback)
    let mut dns_only: std::collections::HashMap<String, (usize, crate::detect::findings::Confidence)> =
        std::collections::HashMap::new();
    for round in 0..poll.rounds {
        if registry.pending_len() == 0 && dns_only.is_empty() {
            break; // everything already correlated
        }
        // A failed poll must not end the scan: the report is still written, with the hits of the
        // rounds that worked (one dropped connection would otherwise lose every finding).
        let interactions: Vec<Interaction> = match collaborator.poll().await {
            Ok(interactions) => {
                outcome.polled += 1;
                interactions
            }
            Err(e) => {
                outcome.polled += 1;
                outcome.failed += 1;
                tracing::warn!("OAST poll failed: {}; the next round goes on", logged(&e));
                Vec::new()
            }
        };
        for interaction in interactions {
            if let Some((index, firm)) = dns_only.get(&interaction.token).copied() {
                if interaction.protocol == super::InteractionProtocol::Http {
                    let finding = &mut report.findings[index];
                    finding.confidence = firm;
                    finding.evidence.push_str("; an HTTP request for the same token followed the DNS lookup");
                    dns_only.remove(&interaction.token);
                }
                continue;
            }
            if let Some(probe) = registry.take(&interaction.token) {
                let confidence = probe.confidence.resolve(interaction.protocol);
                if interaction.protocol == super::InteractionProtocol::Dns {
                    let firm = probe.confidence.resolve(super::InteractionProtocol::Http);
                    if firm != confidence {
                        dns_only.insert(interaction.token.clone(), (report.findings.len(), firm));
                    }
                }
                report.findings.push(Finding {
                    kind: probe.kind,
                    severity: probe.severity,
                    confidence,
                    cwe: Some(probe.cwe),
                    endpoint: probe.endpoint,
                    param: probe.param,
                    payload: probe.payload,
                    evidence: format!(
                        "{note}; out-of-band {proto} interaction (token {token}) attributed to the target",
                        note = probe.note,
                        proto = interaction.protocol.as_str(),
                        token = interaction.token,
                    ),
                    request: probe.request,
                });
                if !hits.contains(&probe.family) {
                    hits.push(probe.family);
                }
            }
            // An interaction for an unknown/stale token (wrong run) simply doesn't match — ignored.
        }
        // Bounded, operator-configurable window: sleep between rounds unless this is the last one or
        // there is nothing left to wait for. `interval == 0` (tests) makes this a no-op.
        if round + 1 < poll.rounds
            && (registry.pending_len() > 0 || !dns_only.is_empty())
            && !poll.interval.is_zero()
        {
            tokio::time::sleep(poll.interval).await;
        }
    }

    outcome.unresolved = registry.pending_len() > 0;
    outcome.skipped = collaborator.undecodable().saturating_sub(skipped_before);
    reconcile(report, &families, &hits, outcome, collaborator, registry);
    Ok(())
}

/// The text of a poll error for the log. The error of an HTTP client names the collaborator URL (with
/// the session secret), so with `secretscan` on a fixed text is logged instead.
fn logged(e: &anyhow::Error) -> String {
    #[cfg(feature = "secretscan")]
    {
        let _ = e;
        "[withheld]".to_string()
    }
    #[cfg(not(feature = "secretscan"))]
    format!("{e:#}")
}

/// What the polls of one drain did.
#[derive(Debug, Default, Clone, Copy)]
struct PollOutcome {
    /// Rounds that polled.
    polled: usize,
    /// Rounds whose poll failed.
    failed: usize,
    /// A probe was still pending after the last round.
    unresolved: bool,
    /// Entries of the answers that the collaborator could not read.
    skipped: usize,
}

impl PollOutcome {
    /// No poll succeeded while a probe is still waiting: nothing can be said about the callbacks.
    fn unknown(self) -> bool {
        self.unresolved && self.polled == self.failed
    }
}

/// Drop the OOB families' existing (provisional) coverage rows and return the retained set's family
/// name set — the shared prefix of both reconcile paths.
fn drop_oob_rows(report: &mut ScanReport, families: &[(String, bool, bool)]) {
    let names: std::collections::HashSet<&str> =
        families.iter().map(|(f, _, _)| f.as_str()).collect();
    report
        .family_coverage
        .retain(|row| !names.contains(row.family.as_str()));
}

/// No usable collaborator ⇒ every registered OOB family reports `Unavailable` (`[RT:M5]`: never
/// `PolicyBlocked`, never omitted, never a silent clean).
fn reconcile_unavailable(report: &mut ScanReport, families: &[(String, bool, bool)]) {
    drop_oob_rows(report, families);
    for (family, _planted, _blocked) in families {
        report.family_coverage.push(FamilyCoverage::new(
            family.clone(),
            CapabilityStatus::Unavailable,
            "no OAST collaborator configured/reachable — out-of-band confirmation unavailable"
                .to_string(),
        ));
    }
}

/// Replace the OOB families' coverage rows with reconciled honest rows after a poll. `hits` names the
/// families that got ≥1 correlated interaction.
fn reconcile(
    report: &mut ScanReport,
    families: &[(String, bool, bool)],
    hits: &[String],
    outcome: PollOutcome,
    collaborator: &dyn Collaborator,
    registry: &PendingRegistry,
) {
    let (cause, limit, unreachable) = (collaborator.undecodable_cause(), collaborator.limits_note(), collaborator.callbacks_may_be_unreachable());
    drop_oob_rows(report, families);
    for (family, planted, blocked) in families {
        let (mut status, mut note) = reconciled_status(family, *planted, *blocked, hits);
        // "nothing observed" needs a successful poll: a family that waits for a callback and has no hit
        // is unknown when every poll failed (or none was made), and names the failed polls otherwise
        if status == CapabilityStatus::NotObserved && *planted && !hits.contains(family) {
            if outcome.unknown() {
                status = CapabilityStatus::Unavailable;
                note = if outcome.polled == 0 {
                    "probes planted through the harness; result unknown: no out-of-band poll was made".to_string()
                } else {
                    format!(
                        "probes planted through the harness; result unknown: no out-of-band poll succeeded ({} of {} polls failed)",
                        outcome.failed, outcome.polled
                    )
                };
            } else if outcome.skipped > 0 {
                // entries were delivered that could not be read, and a server hands each out once: a
                // callback may have been among them, so later empty answers prove nothing
                status = CapabilityStatus::Unavailable;
                note = "probes planted through the harness; result unknown: callbacks may have arrived that could not be read".to_string();
            } else if outcome.failed > 0 {
                note = format!("{note}; {} of {} polls failed, so a callback may have been missed", outcome.failed, outcome.polled);
            }
            // nothing shows that a callback could arrive (the DNS port is not the one a resolver asks and
            // no query came): the missing hit proves nothing; the note names the port to forward
            if unreachable && status == CapabilityStatus::NotObserved {
                status = CapabilityStatus::Degraded;
            }
        }
        // callbacks that arrived but were not understood: no result may claim to be complete
        if *planted && outcome.skipped > 0 {
            note = format!("{note}; {} {cause}", outcome.skipped);
        }
        // Inputs that were left out (or refused) were not probed, so "nothing observed" holds for the other
        // inputs only. The status follows the shared table of the other families: some probed and some
        // not is `Degraded`; none probed, all refused by the method or address rule, is `PolicyBlocked`;
        // none probed for another reason (budget, request never built), with or without refused ones, is
        // `Unassessed`. A family that is unknown stays `Unavailable` with both reasons named, a hit keeps
        // `Supported`, and an input outside the scope is only named (the operator's choice).
        let left_out = registry.unprobed(family);
        let counted = |kind: fn(Unprobed) -> bool| -> usize { left_out.iter().filter(|(r, _)| kind(*r)).map(|(_, n)| n).sum() };
        let refused = counted(|r| matches!(r, Unprobed::MethodRefused | Unprobed::AddressRefused));
        let other = counted(|r| matches!(r, Unprobed::RequestBudget | Unprobed::FamilyBudget | Unprobed::NotBuilt | Unprobed::NoConnection));
        let total = counted(|_| true);
        if total > 0 {
            let reasons: Vec<String> = left_out.iter().map(|(r, n)| format!("{n} {}", r.label())).collect();
            let text = format!(
                "{total} input{} not probed{} ({})",
                if total == 1 { " was" } else { "s were" },
                if *planted { " in full" } else { "" },
                reasons.join(", ")
            );
            match status {
                CapabilityStatus::NotObserved if *planted && refused + other > 0 => status = CapabilityStatus::Degraded,
                CapabilityStatus::NotObserved | CapabilityStatus::PolicyBlocked if !*planted && other > 0 => {
                    status = CapabilityStatus::Unassessed;
                    note = "nothing was sent for this family".to_string();
                }
                // only inputs outside the scope: the status stays, but "no injectable loci" would say that
                // there were none
                CapabilityStatus::NotObserved if !*planted => note = "nothing was sent for this family".to_string(),
                _ => {}
            }
            note = format!("{note}; {text}");
        }
        // a limit of the collaborator that bounds every family (the status stays what it is)
        if let Some(limit) = limit {
            note = format!("{note}; {limit}");
        }
        report
            .family_coverage
            .push(FamilyCoverage::new(family.clone(), status, note));
    }
}

/// The honest reconciled status for one OOB family. Split out for direct unit testing of the canonical
/// mapping (`[RT:M5]`). Priority: correlated hit ⇒ `Supported`; else planted-but-no-hit ⇒ `NotObserved`;
/// else policy-disabled probe (method/destructive gate) ⇒ `PolicyBlocked`; else no injectable loci ⇒
/// `NotObserved`. `PolicyBlocked` appears ONLY for a genuinely policy-disabled probe.
fn reconciled_status(
    family: &str,
    planted: bool,
    policy_blocked: bool,
    hits: &[String],
) -> (CapabilityStatus, String) {
    if hits.iter().any(|h| h == family) {
        (
            CapabilityStatus::Supported,
            "out-of-band interaction correlated to the target (Firm/Tentative per interaction)"
                .to_string(),
        )
    } else if planted {
        (
            CapabilityStatus::NotObserved,
            "probes planted through the harness; no out-of-band interaction observed within the poll window".to_string(),
        )
    } else if policy_blocked {
        (
            CapabilityStatus::PolicyBlocked,
            "probe policy-disabled by the send-monopoly method/destructive gate".to_string(),
        )
    } else {
        (
            CapabilityStatus::NotObserved,
            "no injectable loci observed for this out-of-band family".to_string(),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_logged_text_of_a_poll_error_holds_no_url_with_secretscan() {
        let e = anyhow::anyhow!("error sending request for url (https://collab.example/poll?id=x&secret=s3cret)");
        assert_eq!(logged(&e).contains("s3cret"), !cfg!(feature = "secretscan"));
    }

    #[test]
    fn reconciled_status_hit_is_supported() {
        let (s, _) = reconciled_status("ssrf", true, false, &["ssrf".to_string()]);
        assert_eq!(s, CapabilityStatus::Supported);
    }

    #[test]
    fn reconciled_status_planted_no_hit_is_not_observed() {
        let (s, note) = reconciled_status("ssrf", true, false, &[]);
        assert_eq!(s, CapabilityStatus::NotObserved);
        assert!(note.contains("no out-of-band interaction observed"));
    }

    #[test]
    fn reconciled_status_not_planted_is_not_observed_not_notpresent() {
        let (s, note) = reconciled_status("ssrf", false, false, &[]);
        assert_eq!(s, CapabilityStatus::NotObserved);
        // NotObserved is never conflated with "not present".
        assert!(!note.contains("not present"));
    }

    #[test]
    fn reconciled_status_policy_blocked_probe_is_policy_blocked() {
        // A family whose only loci were method/destructive-gated (e.g. XXE POST without
        // allow_destructive) reports PolicyBlocked, never a misleading "no injectable loci".
        let (s, note) = reconciled_status("xxe-oob", false, true, &[]);
        assert_eq!(s, CapabilityStatus::PolicyBlocked);
        assert!(note.contains("policy-disabled"));
    }

    #[test]
    fn reconciled_status_planted_beats_policy_blocked() {
        // If anything planted, a stray gate-denial does not downgrade to PolicyBlocked.
        let (s, _) = reconciled_status("ssrf", true, true, &[]);
        assert_eq!(s, CapabilityStatus::NotObserved);
    }
}
