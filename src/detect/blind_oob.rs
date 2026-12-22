//! Out-of-band (collaborator-correlated) blind injection oracle (SQLI-03, CMDI-03; extended by SSRF
//! (P50) + XXE/RFI (P51), v8.0). CWE per family.
//!
//! **Send monopoly**: every probe rides `Harness::inject`; no `reqwest`/`.send()`/`.execute()` token
//! here. The collaborator's OWN outbound lives only in `src/oast/interactsh.rs` (the audited carve-out).
//!
//! The deferred-confirmation shape ([RT:M7]): a `run()` mints a run-scoped token from the configured
//! `Collaborator`, embeds the callback host in a **read-safe** payload, sends it THROUGH the harness,
//! records a [`PendingProbe`], and returns `Ok(vec![])` (NO synchronous finding). After the scan,
//! `drain_and_correlate` (P46) polls the collaborator and turns a correlated interaction into a
//! `Finding` + `Supported` coverage. No collaborator ⇒ nothing planted ⇒ the drain reports `Unavailable`
//! (never a false-clean). Destructive variants are NOT in the corpus (deferred behind `allow_destructive`).

use std::collections::HashSet;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use parking_lot::Mutex;

use super::candidate::{Candidate, CandidateExtractor};
use super::findings::{Confidence, Finding, Severity, Skipped};
use super::harness::{Harness, HarnessError};
use super::inject::budget::FamilyBudgets;
use super::inject::coverage::FamilyCoverage;
use super::inject::param_name;
use super::Detector;
use crate::capability::CapabilityStatus;
use crate::oast::pending::{ConfidenceRule, PendingProbe, PendingRegistry, Unprobed};
use crate::oast::Collaborator;
use crate::report::AttackSurface;

#[derive(Default)]
struct OobObs {
    probed: bool,
}

/// A generic collaborator-correlated OOB injection detector, parameterized by family. The read-safe
/// per-engine payload builders each embed the minted callback host; a `param_filter` optionally scopes
/// the family to forgery-/include-prone parameters (SSRF/RFI).
pub struct OobDetector {
    name: &'static str,
    cwe: u32,
    severity: Severity,
    confidence: ConfidenceRule,
    note: &'static str,
    /// Read-safe payload builders: `host -> injection payload`. Non-capturing ⇒ `fn` pointers.
    primitives: Vec<fn(&str) -> String>,
    /// Optional parameter-name filter (SSRF/RFI target specific params); `None` ⇒ all params.
    param_filter: Option<fn(&str) -> bool>,
    /// How this family enumerates candidates (standard extract+synth, or synthesized XML bodies for XXE).
    candidate_source: fn(&AttackSurface) -> Vec<Candidate>,
    pending: Arc<PendingRegistry>,
    collaborator: Option<Arc<dyn Collaborator>>,
    budgets: FamilyBudgets,
    seen: Mutex<HashSet<String>>,
    obs: Mutex<OobObs>,
    /// The inputs a gate refused, by reason (the drain also names them, see `Unprobed`).
    skipped: Mutex<Skipped>,
}

impl OobDetector {
    /// OOB blind SQLi (`sqli-blind-oob`, CWE-89): read-safe per-DBMS OOB primitives (Oracle
    /// UTL_INADDR/UTL_HTTP DNS/HTTP; MSSQL xp_dirtree UNC; MySQL LOAD_FILE UNC). Destructive
    /// (`INTO OUTFILE`/`COPY PROGRAM`) deferred.
    pub fn sqli_oob(
        pending: Arc<PendingRegistry>,
        collaborator: Option<Arc<dyn Collaborator>>,
    ) -> Self {
        Self::new(
            "sqli-blind-oob",
            89,
            Severity::High,
            ConfidenceRule::Fixed(Confidence::Firm),
            "sqli: read-safe out-of-band interaction primitive carrying a minted token",
            sqli_oob_primitives(),
            None,
            standard_candidates,
            pending,
            collaborator,
        )
    }

    /// OOB blind command injection (`cmdi-blind-oob`, CWE-78): read-safe `nslookup`/`curl` callback via
    /// shell metacharacter contexts.
    pub fn cmdi_oob(
        pending: Arc<PendingRegistry>,
        collaborator: Option<Arc<dyn Collaborator>>,
    ) -> Self {
        Self::new(
            "cmdi-blind-oob",
            78,
            Severity::Critical,
            ConfidenceRule::Fixed(Confidence::Firm),
            "cmdi: read-safe out-of-band callback primitive (nslookup/curl) via shell metacharacters",
            cmdi_oob_primitives(),
            None,
            standard_candidates,
            pending,
            collaborator,
        )
    }

    /// Server-side request forgery (`ssrf`, CWE-918, P50): inject a minted collaborator URL into
    /// forgery-prone parameters; confidence set AT CORRELATION time ([RT:m3]) — HTTP ⇒ `Firm`,
    /// DNS-only ⇒ `Tentative` (`ByProtocol`; the probe carries no hardcoded confidence). Cloud-metadata
    /// / gopher / DNS-rebinding are out of scope (NOT in the corpus).
    pub fn ssrf(
        pending: Arc<PendingRegistry>,
        collaborator: Option<Arc<dyn Collaborator>>,
    ) -> Self {
        Self::new(
            "ssrf",
            918,
            Severity::High,
            ConfidenceRule::ByProtocol {
                http: Confidence::Firm,
                dns: Confidence::Tentative,
            },
            "ssrf: minted collaborator URL injected into a forgery-prone parameter",
            ssrf_primitives(),
            Some(is_ssrf_param),
            standard_candidates,
            pending,
            collaborator,
        )
    }

    /// Out-of-band XXE (`xxe-oob`, CWE-611, P51): a read-safe external/parameter-entity payload
    /// referencing the callback host, sent as a raw XML body (`Locus::XmlBody`) to XML-accepting
    /// endpoints. File-exfil / error-based / in-band XXE are out of scope. Confidence at correlation
    /// (HTTP ⇒ Firm, DNS-only ⇒ Tentative).
    pub fn xxe(
        pending: Arc<PendingRegistry>,
        collaborator: Option<Arc<dyn Collaborator>>,
    ) -> Self {
        Self::new(
            "xxe-oob",
            611,
            Severity::High,
            ConfidenceRule::ByProtocol {
                http: Confidence::Firm,
                dns: Confidence::Tentative,
            },
            "xxe: read-safe external-entity payload referencing the collaborator host",
            xxe_primitives(),
            None,
            xml_body_candidates,
            pending,
            collaborator,
        )
    }

    /// Remote file inclusion (`rfi`, CWE-98, P51): inject a minted remote include URL into
    /// include/template/path parameters and correlate the collaborator fetch — distinct from v7 LFI
    /// (in-band signature). Read-safe include only (no webshell/RCE escalation).
    pub fn rfi(
        pending: Arc<PendingRegistry>,
        collaborator: Option<Arc<dyn Collaborator>>,
    ) -> Self {
        Self::new(
            "rfi",
            98,
            Severity::High,
            ConfidenceRule::ByProtocol {
                http: Confidence::Firm,
                dns: Confidence::Tentative,
            },
            "rfi: minted remote include URL injected into an include/template parameter",
            rfi_primitives(),
            Some(is_rfi_param),
            standard_candidates,
            pending,
            collaborator,
        )
    }

    /// Shared constructor (also used by P50 SSRF / P51 XXE+RFI).
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new(
        name: &'static str,
        cwe: u32,
        severity: Severity,
        confidence: ConfidenceRule,
        note: &'static str,
        primitives: Vec<fn(&str) -> String>,
        param_filter: Option<fn(&str) -> bool>,
        candidate_source: fn(&AttackSurface) -> Vec<Candidate>,
        pending: Arc<PendingRegistry>,
        collaborator: Option<Arc<dyn Collaborator>>,
    ) -> Self {
        // Register-always: the family appears in the coverage table regardless of collaborator/loci.
        pending.register_family(name);
        Self {
            name,
            cwe,
            severity,
            confidence,
            note,
            primitives,
            param_filter,
            candidate_source,
            pending,
            collaborator,
            budgets: FamilyBudgets::with_defaults(),
            seen: Mutex::new(HashSet::new()),
            obs: Mutex::new(OobObs::default()),
            skipped: Mutex::new(Skipped::default()),
        }
    }

    fn spend(&self) -> bool {
        match self.budgets.for_family(self.name) {
            Some(eb) => eb.try_spend_one().is_ok(),
            None => true,
        }
    }
}

impl Detector for OobDetector {
    fn name(&self) -> &str {
        self.name
    }

    fn candidates(&self, surface: &AttackSurface) -> Vec<Candidate> {
        (self.candidate_source)(surface)
    }

    fn run<'a>(
        &'a self,
        candidate: &'a Candidate,
        harness: &'a Harness,
    ) -> Pin<Box<dyn Future<Output = anyhow::Result<Vec<Finding>>> + Send + 'a>> {
        Box::pin(async move {
            let param = param_name(candidate);
            if let Some(filter) = self.param_filter
                && !filter(&param)
            {
                return Ok(Vec::new()); // not a forgery-/include-prone param for this family
            }
            let triple = candidate.dedup_key(&param);
            {
                if self.seen.lock().contains(&triple) {
                    return Ok(Vec::new());
                }
            }

            // No collaborator ⇒ plant nothing; the drain reports the family `Unavailable`.
            let Some(collab) = self.collaborator.as_ref() else {
                return Ok(Vec::new());
            };

            // The first request error: the probe is still recorded (the request may have left and
            // the callback may still arrive), the other primitives are still sent, and the error is
            // returned at the end.
            let input = triple.as_str();
            let mut failed: Option<anyhow::Error> = None;
            // why part of this input was not probed, if it was not: the drain names the inputs (own-2)
            let mut left_out: Option<Unprobed> = None;
            for build in &self.primitives {
                if !self.spend() {
                    left_out.get_or_insert(Unprobed::FamilyBudget);
                    break;
                }
                let minted = collab.mint();
                let payload = build(&minted.host);
                let (result, sent) = harness.inject_recorded(candidate, &payload).await;
                let request = match result {
                    Ok(r) => r.request,
                    // A policy gate (method / destructive-URL) denial ⇒ honest `PolicyBlocked` for a
                    // family whose only loci are gate-blocked (e.g. XXE POST without allow_destructive),
                    // never a misleading `NotObserved` "no injectable loci" (`[RT:M5]`).
                    Err(e @ HarnessError::MethodDenied { .. }) => {
                        self.skipped.lock().refusal(&e);
                        self.pending.note_unprobed(self.name, input, Unprobed::MethodRefused);
                        return Ok(Vec::new());
                    }
                    Err(e @ HarnessError::DestructiveUrl(_)) => {
                        self.skipped.lock().refusal(&e);
                        self.pending.note_unprobed(self.name, input, Unprobed::AddressRefused);
                        return Ok(Vec::new());
                    }
                    Err(e @ HarnessError::OutOfScope(_)) => {
                        self.skipped.lock().refusal(&e);
                        self.pending.note_unprobed(self.name, input, Unprobed::OutOfScope);
                        return Ok(Vec::new());
                    }
                    Err(e @ HarnessError::BudgetExhausted) => {
                        self.skipped.lock().refusal(&e);
                        self.pending.note_unprobed(self.name, input, Unprobed::RequestBudget);
                        return Ok(Vec::new());
                    }
                    Err(err @ HarnessError::Request(_)) => {
                        // no connection came up: nothing left, so there is no callback to wait for
                        let never_connected = err.never_connected();
                        let HarnessError::Request(e) = err else { unreachable!() };
                        failed.get_or_insert(e);
                        if never_connected {
                            left_out.get_or_insert(Unprobed::NoConnection);
                            continue;
                        }
                        match sent {
                            Some(request) => request,
                            None => {
                                // never built: nothing to record, but the input was not probed
                                left_out.get_or_insert(Unprobed::NotBuilt);
                                continue;
                            }
                        }
                    }
                };
                // A request was sent: the family is probed (not before, a refusal sent nothing).
                self.obs.lock().probed = true;
                // Record the pending probe; correlation happens out of band in the drain.
                self.pending.record(PendingProbe {
                    token: minted.token,
                    family: self.name.to_string(),
                    kind: self.name.to_string(),
                    severity: self.severity,
                    cwe: self.cwe,
                    confidence: self.confidence,
                    endpoint: candidate.endpoint_template.clone(),
                    param: param.clone(),
                    payload,
                    request,
                    note: self.note.to_string(),
                });
            }
            if let Some(reason) = left_out {
                self.pending.note_unprobed(self.name, input, reason);
            }
            if let Some(e) = failed {
                return Err(e);
            }
            // Dedup this locus (don't re-plant on a repeated candidate).
            self.seen.lock().insert(triple);
            Ok(Vec::new())
        })
    }

    fn family_coverage(&self) -> Vec<FamilyCoverage> {
        // Provisional — `drain_and_correlate` reconciles by exact family match after polling.
        let (status, note) = if self.collaborator.is_none() {
            (
                CapabilityStatus::Unavailable,
                "no OAST collaborator configured — out-of-band confirmation unavailable".to_string(),
            )
        } else if self.obs.lock().probed {
            (
                CapabilityStatus::NotObserved,
                "out-of-band probes planted; awaiting collaborator correlation".to_string(),
            )
        } else {
            (
                CapabilityStatus::NotObserved,
                "no injectable loci observed for this out-of-band family".to_string(),
            )
        };
        vec![FamilyCoverage::new(self.name, status, self.skipped.lock().annotate(&note))]
    }
}

/// Read-safe OOB SQLi primitives (host callback). Destructive (`INTO OUTFILE`/`COPY … PROGRAM`) omitted.
fn sqli_oob_primitives() -> Vec<fn(&str) -> String> {
    vec![
        |h| format!("' || UTL_INADDR.get_host_address('{h}')-- -"), // Oracle DNS
        |h| format!("' || UTL_HTTP.request('http://{h}/')-- -"),    // Oracle HTTP
        |h| format!(r"'; EXEC master..xp_dirtree '\\{h}\x'-- -"),   // MSSQL UNC (read-safe dir list)
        |h| format!(r"' AND LOAD_FILE(CONCAT('\\{h}\x'))-- -"),     // MySQL UNC LOAD_FILE (Windows)
    ]
}

/// Read-safe OOB command-injection callback primitives (DNS/HTTP; no file write / exec-escalation).
fn cmdi_oob_primitives() -> Vec<fn(&str) -> String> {
    vec![
        |h| format!("; nslookup {h}"),
        |h| format!("$(nslookup {h})"),
        |h| format!("`nslookup {h}`"),
        |h| format!("; curl http://{h}/"),
        |h| format!("| nslookup {h}"),
    ]
}

/// Read-safe SSRF URL forms embedding the callback host. No cloud-metadata/gopher/rebinding (out of
/// scope). The scanner never resolves these itself — only the target's fetch reaches the collaborator.
fn ssrf_primitives() -> Vec<fn(&str) -> String> {
    vec![
        |h| format!("http://{h}/"),
        |h| format!("https://{h}/"),
        |h| format!("//{h}/"),
        |h| h.to_string(),
    ]
}

/// Forgery-prone parameter names (SSRF-01): case-insensitive substring match on the common set.
fn is_ssrf_param(name: &str) -> bool {
    const TOKENS: &[&str] = &[
        "url", "uri", "dest", "callback", "webhook", "image", "img", "src", "link", "fetch",
        "proxy", "redirect", "return", "next", "feed", "site", "domain", "host", "remote",
        "load", "path", "file", "target", "resource", "open", "page", "render",
    ];
    let lower = name.to_ascii_lowercase();
    TOKENS.iter().any(|t| lower.contains(t))
}

/// Standard candidate source: the shared extractor + (under `proto`) the protocol-plane synthesis.
/// Used by every URL-/param-injecting OOB family (SQLi/cmdi/SSRF/RFI).
fn standard_candidates(surface: &AttackSurface) -> Vec<Candidate> {
    let cands = CandidateExtractor::extract(surface);
    #[cfg(feature = "proto")]
    let cands = {
        let mut cands = cands;
        cands.extend(super::inject::synth::synthesize_protocol_candidates(surface));
        cands
    };
    cands
}

/// XML-body candidate source (XXE): one `Locus::XmlBody` POST candidate per page (and form action) —
/// the black-box set of endpoints that MIGHT parse an XML body. The injected payload IS the XML doc.
fn xml_body_candidates(surface: &AttackSurface) -> Vec<Candidate> {
    use super::candidate::Locus;
    let mut out: Vec<Candidate> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    for url in surface
        .pages
        .iter()
        .map(|p| p.url.clone())
        .chain(surface.forms.iter().map(|f| f.form.action.to_string()))
    {
        if seen.insert(url.clone()) {
            out.push(Candidate {
                method: "POST".to_string(),
                url: url.clone(),
                locus: Locus::XmlBody {
                    base: "<?xml version=\"1.0\"?><r/>".to_string(),
                },
                endpoint_template: url,
            });
        }
    }
    out
}

/// Read-safe OOB XXE payloads (external + parameter entity) referencing the callback host. File-exfil
/// / error-based / in-band variants omitted (out of scope).
fn xxe_primitives() -> Vec<fn(&str) -> String> {
    vec![
        |h| format!("<?xml version=\"1.0\"?><!DOCTYPE r [<!ENTITY x SYSTEM \"http://{h}/e\">]><r>&x;</r>"),
        |h| format!("<?xml version=\"1.0\"?><!DOCTYPE r [<!ENTITY % p SYSTEM \"http://{h}/p\">%p;]><r/>"),
    ]
}

/// Read-safe RFI remote-include URL forms embedding the callback host (no webshell/RCE payloads).
fn rfi_primitives() -> Vec<fn(&str) -> String> {
    vec![
        |h| format!("http://{h}/i"),
        |h| format!("https://{h}/i"),
        |h| format!("//{h}/i"),
    ]
}

/// Include-/template-prone parameter names (RFI-01): case-insensitive substring match.
fn is_rfi_param(name: &str) -> bool {
    const TOKENS: &[&str] = &[
        "include", "require", "template", "tpl", "tmpl", "page", "file", "path", "view", "module",
        "mod", "load", "doc", "lang", "theme", "layout", "content", "src",
    ];
    let lower = name.to_ascii_lowercase();
    TOKENS.iter().any(|t| lower.contains(t))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// SQLI-03/CMDI-03: the OOB corpus is READ-SAFE — no destructive/mutating primitive is present
    /// (deferred behind `allow_destructive`).
    #[test]
    fn oob_corpus_is_read_safe() {
        let destructive = [
            "INTO OUTFILE",
            "INTO DUMPFILE",
            "COPY ",
            "PROGRAM",
            "xp_cmdshell",
            "sp_configure",
            "DROP ",
            "DELETE ",
            "UPDATE ",
            "INSERT ",
            "rm ",
            "> /",
        ];
        for build in sqli_oob_primitives().iter().chain(cmdi_oob_primitives().iter()) {
            let payload = build("tok.oast.example");
            for d in destructive {
                assert!(
                    !payload.to_uppercase().contains(&d.to_uppercase()),
                    "OOB payload must be read-safe, found `{d}` in `{payload}`"
                );
            }
            assert!(payload.contains("tok.oast.example"), "payload embeds the callback host");
        }
    }
}
