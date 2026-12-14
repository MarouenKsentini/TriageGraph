from triagegraph.models import SEVERITY_RANK, Finding, Severity, finding_id


def test_id_is_stable_and_ignores_query_order():
    a = finding_id("nuclei", "exposed-panels", "http://x/ftp?a=1&b=2")
    b = finding_id("nuclei", "exposed-panels", "http://x/ftp?b=2&a=1")
    assert a == b


def test_id_changes_with_param_and_scanner():
    base = finding_id("zap", "zap-10038", "http://x/a")
    assert base != finding_id("zap", "zap-10038", "http://x/a", "q")
    assert base != finding_id("nuclei", "zap-10038", "http://x/a")


def test_finding_round_trips_through_json():
    finding = Finding(
        id=finding_id("zap", "zap-10038", "http://x/a"),
        scanner="zap",
        rule_id="zap-10038",
        name="Content Security Policy (CSP) Header Not Set",
        severity=Severity.medium,
        matched_at="http://x/a",
    )
    assert Finding.model_validate_json(finding.model_dump_json()) == finding


def test_severity_rank_is_ordered():
    order = [Severity.info, Severity.low, Severity.medium, Severity.high, Severity.critical]
    ranks = [SEVERITY_RANK[s] for s in order]
    assert ranks == sorted(ranks)
    assert len(set(ranks)) == len(ranks)
