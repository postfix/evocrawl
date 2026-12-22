//! method-in-dedup-keys, step 1: the shared pieces. `Candidate::dedup_key` carries the method that
//! goes on the wire, `HarnessError::is_refusal` names the gate refusals, and `Skipped` counts the
//! fields a detector could not test so that "nothing found" is never silent about them.

#[cfg(any(feature = "proto", feature = "inject"))]
use evocrawl::capability::CapabilityStatus;
use evocrawl::detect::candidate::{Candidate, Locus};
use evocrawl::detect::findings::{ReproducibleRequest, SendVerdict, Skipped, Untested};
use evocrawl::detect::harness::{BodyEnd, HarnessError, HarnessResult};

fn candidate(method: &str, locus: Locus) -> Candidate {
    Candidate {
        method: method.to_string(),
        url: "https://t.test/search?q=1".to_string(),
        locus,
        endpoint_template: "/search".to_string(),
    }
}

fn query() -> Locus {
    Locus::QueryParam("q".to_string())
}

#[test]
fn a_get_and_a_post_of_one_path_and_field_have_different_keys() {
    let get = candidate("GET", query()).dedup_key("q");
    let post = candidate("POST", query()).dedup_key("q");
    assert_eq!(get, "GET|/search|q");
    assert_eq!(post, "POST|/search|q");
}

#[test]
fn the_method_of_the_key_is_the_one_on_the_wire() {
    // a method in lower case, and a write method, are sent as themselves, upper-cased
    assert_eq!(candidate("put", query()).dedup_key("q"), "PUT|/search|q");
    // any other method is a read at a query locus
    assert_eq!(candidate("HEAD", query()).dedup_key("q"), "GET|/search|q");
}

#[cfg(feature = "oast")]
#[test]
fn an_xml_body_is_a_post_in_the_key_whatever_the_candidate_says() {
    let c = candidate("GET", Locus::XmlBody { base: "<a/>".to_string() });
    assert_eq!(c.dedup_key("xml_body"), "POST|/search|xml_body");
}

#[cfg(feature = "proto")]
#[test]
fn a_json_body_with_a_read_method_is_a_post_in_the_key() {
    let c = candidate("GET", Locus::JsonBody { base: "{}".to_string(), path: vec!["a".to_string()] });
    assert_eq!(c.dedup_key("a"), "POST|/search|a");
}

#[test]
fn only_the_four_gate_errors_are_refusals() {
    assert!(HarnessError::OutOfScope("x".into()).is_refusal());
    assert!(HarnessError::MethodDenied { method: "POST".into() }.is_refusal());
    assert!(HarnessError::DestructiveUrl("x".into()).is_refusal());
    assert!(HarnessError::BudgetExhausted.is_refusal());
    assert!(!HarnessError::Request(anyhow::anyhow!("closed")).is_refusal());
}

fn answer(end: BodyEnd) -> Result<HarnessResult, HarnessError> {
    Ok(HarnessResult {
        status: 200,
        body: String::new(),
        end,
        request: ReproducibleRequest::from_redacted("GET", "https://t.test/", vec![], None),
        headers: vec![],
        final_url: "https://t.test/".to_string(),
        #[cfg(feature = "h2probe")]
        version: String::new(),
    })
}

#[test]
fn a_whole_answer_is_judged_and_counts_nothing() {
    let mut s = Skipped::default();
    let r = answer(BodyEnd::Complete);
    assert!(matches!(s.judge(&r), SendVerdict::Judged(res) if res.status == 200));
    assert_eq!(s.total(), 0);
    assert_eq!(s.annotate("probed"), "probed", "no count, no text");
    #[cfg(any(feature = "proto", feature = "inject"))]
    assert_eq!(s.status(true, CapabilityStatus::NotObserved), CapabilityStatus::NotObserved);
}

#[test]
fn a_gate_refusal_is_refused_and_counted_by_reason() {
    let mut s = Skipped::default();
    let cases = [
        (HarnessError::OutOfScope("u".into()), Untested::OutOfScope),
        (HarnessError::MethodDenied { method: "POST".into() }, Untested::MethodDenied),
        (HarnessError::DestructiveUrl("u".into()), Untested::DestructiveUrl),
        (HarnessError::BudgetExhausted, Untested::BudgetExhausted),
    ];
    for (e, why) in cases {
        let r: Result<HarnessResult, HarnessError> = Err(e);
        assert!(matches!(s.judge(&r), SendVerdict::Refused(w) if w == why), "{why:?}");
    }
    assert_eq!(s.total(), 4);
}

#[test]
fn a_cut_answer_is_cut_and_never_judged() {
    let mut s = Skipped::default();
    for (end, why) in [(BodyEnd::TooLarge, Untested::TooLarge), (BodyEnd::Broken, Untested::Broken), (BodyEnd::TimedOut, Untested::TimedOut)] {
        let r = answer(end);
        assert!(matches!(s.judge(&r), SendVerdict::Cut(w) if w == why), "{end:?}");
    }
    assert_eq!(s.total(), 3);
}

#[test]
fn a_request_error_is_failed_and_counted() {
    let mut s = Skipped::default();
    let r: Result<HarnessResult, HarnessError> = Err(HarnessError::Request(anyhow::anyhow!("closed")));
    assert!(matches!(s.judge(&r), SendVerdict::Failed(_)));
    assert_eq!(s.total(), 1);
}

#[test]
fn refusal_counts_a_gate_error_for_a_caller_that_reads_no_body() {
    let mut s = Skipped::default();
    s.refusal(&HarnessError::MethodDenied { method: "POST".into() });
    s.refusal(&HarnessError::Request(anyhow::anyhow!("closed")));
    assert_eq!(s.total(), 1, "only a refusal is recorded; a request error stays the caller's error");
}

#[test]
fn annotate_names_the_count_and_each_reason() {
    let mut s = Skipped::default();
    s.refusal(&HarnessError::MethodDenied { method: "POST".into() });
    s.refusal(&HarnessError::MethodDenied { method: "PUT".into() });
    let _ = s.judge(&answer(BodyEnd::Broken));
    assert_eq!(
        s.annotate("probed"),
        "probed (3 fields not tested: 2 refused by the method gate, 1 body cut by a broken transfer)"
    );
    let mut one = Skipped::default();
    one.refusal(&HarnessError::BudgetExhausted);
    assert_eq!(one.annotate("probed"), "probed (1 field not tested: 1 over the budget)");
}

#[cfg(any(feature = "proto", feature = "inject"))]
#[test]
fn status_is_degraded_when_something_was_not_tested() {
    let mut s = Skipped::default();
    let _ = s.judge(&answer(BodyEnd::TimedOut));
    assert_eq!(s.status(true, CapabilityStatus::NotObserved), CapabilityStatus::Degraded);
    // nothing tested and only the method gate refused: the policy blocked it
    let mut gate = Skipped::default();
    gate.refusal(&HarnessError::MethodDenied { method: "POST".into() });
    gate.refusal(&HarnessError::DestructiveUrl("u".into()));
    assert_eq!(gate.status(false, CapabilityStatus::NotObserved), CapabilityStatus::PolicyBlocked);
    // the same refusals beside a field that was tested: degraded, not blocked
    assert_eq!(gate.status(true, CapabilityStatus::NotObserved), CapabilityStatus::Degraded);
    // nothing tested and a cut: degraded
    let mut cut = Skipped::default();
    let _ = cut.judge(&answer(BodyEnd::TooLarge));
    assert_eq!(cut.status(false, CapabilityStatus::NotObserved), CapabilityStatus::Degraded);
}
