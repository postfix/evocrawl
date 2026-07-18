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

use super::pending::PendingRegistry;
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
/// - a family that planted probes but got no hit ⇒ `NotObserved`.
/// - a registered family that planted nothing (no loci / unsupported engine) ⇒ `NotObserved`.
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
    for round in 0..poll.rounds {
        if registry.pending_len() == 0 {
            break; // everything already correlated
        }
        let interactions: Vec<Interaction> = collaborator.poll().await?;
        for interaction in interactions {
            if let Some(probe) = registry.take(&interaction.token) {
                let confidence = probe.confidence.resolve(interaction.protocol);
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
            && registry.pending_len() > 0
            && !poll.interval.is_zero()
        {
            tokio::time::sleep(poll.interval).await;
        }
    }

    reconcile(report, &families, &hits);
    Ok(())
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
fn reconcile(report: &mut ScanReport, families: &[(String, bool, bool)], hits: &[String]) {
    drop_oob_rows(report, families);
    for (family, planted, blocked) in families {
        let (status, note) = reconciled_status(family, *planted, *blocked, hits);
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
            "probe policy-disabled by the send-monopoly method/destructive gate (needs --allow-destructive)".to_string(),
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
