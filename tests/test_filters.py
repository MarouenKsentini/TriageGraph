from triagegraph.models import Category, Finding, Severity, Verdict, finding_id
from triagegraph.triage.filters import Baseline, decide, is_catch_all, summarise_reasons


def make(rule_id: str, name: str, severity: Severity, url: str = "http://h/a") -> Finding:
    return Finding(
        id=finding_id("zap", rule_id, url),
        scanner="zap",
        rule_id=rule_id,
        name=name,
        severity=severity,
        matched_at=url,
    )


def test_informational_severity_is_dropped():
    decision = decide(make("nuclei-x", "Something Odd", Severity.info))
    assert decision.keep is False
    assert decision.reason == "informational_severity"
    assert decision.category is Category.informational


def test_cache_and_storable_alerts_are_dropped_as_no_action():
    decision = decide(make("zap-10049", "Storable and Cacheable Content", Severity.low))
    assert decision.keep is False
    assert decision.reason == "informational_no_action"


def test_header_family_is_a_config_issue_not_a_vulnerability():
    decision = decide(
        make("zap-10038", "Content Security Policy (CSP) Header Not Set", Severity.medium)
    )
    assert decision.keep is True
    assert decision.category is Category.config_issue
    assert decision.verdict is Verdict.config_issue
    assert decision.reason == "config_issue_headers"


def test_cors_is_a_config_issue():
    decision = decide(make("zap-10098", "Cross-Domain Misconfiguration", Severity.medium))
    assert decision.keep is True
    assert decision.category is Category.config_issue


def test_unknown_medium_finding_is_kept_for_the_verifier():
    decision = decide(make("nuclei-x", "Publicly accessible panel", Severity.medium))
    assert decision.keep is True
    assert decision.verdict is Verdict.needs_review
    assert decision.reason == "kept_for_review"


def test_catch_all_matches_same_hash_or_close_length():
    baseline = [Baseline(status=200, length=1000, body_hash="abc")]
    assert is_catch_all(Baseline(200, 1000, "abc"), baseline)
    assert is_catch_all(Baseline(200, 1010, "zzz"), baseline)
    assert not is_catch_all(Baseline(404, 1000, "abc"), baseline)
    assert not is_catch_all(Baseline(200, 5000, "zzz"), baseline)
    assert not is_catch_all(Baseline(200, 1000, "abc"), [])


def test_reason_summary_counts_each_decision():
    decisions = [
        decide(make("zap-10038", "Content Security Policy (CSP) Header Not Set", Severity.medium)),
        decide(make("zap-10038", "Content Security Policy (CSP) Header Not Set", Severity.medium)),
        decide(make("nuclei-x", "Something Odd", Severity.info)),
    ]
    assert summarise_reasons(decisions) == {"config_issue_headers": 2, "informational_severity": 1}
