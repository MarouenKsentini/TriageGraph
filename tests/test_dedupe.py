from triagegraph.models import Finding, Severity, finding_id
from triagegraph.triage.dedupe import collapse, fingerprint, group_counts, path_of, root_cause_group


def make(
    rule_id: str, name: str, url: str, severity: Severity = Severity.medium, scanner: str = "zap"
) -> Finding:
    return Finding(
        id=finding_id(scanner, rule_id, url),
        scanner=scanner,
        rule_id=rule_id,
        name=name,
        severity=severity,
        matched_at=url,
    )


def test_path_of_drops_query_and_fragment():
    assert path_of("http://h:3000/a/b?x=1#frag") == "http://h:3000/a/b"
    assert path_of("http://h:3000") == "http://h:3000/"


def test_collapse_merges_same_rule_on_same_path():
    findings = [
        make("zap-10038", "Content Security Policy (CSP) Header Not Set", "http://h/a?x=1"),
        make("zap-10038", "Content Security Policy (CSP) Header Not Set", "http://h/a?x=2"),
        make("zap-10038", "Content Security Policy (CSP) Header Not Set", "http://h/b"),
    ]
    clusters = collapse(findings)
    assert len(clusters) == 2
    assert clusters[0].occurrences == 2
    assert clusters[1].occurrences == 1


def test_collapse_keeps_alerts_that_share_a_plugin_id():
    # ZAP uses plugin 90004 for both COEP and COOP: same rule id, different alerts.
    findings = [
        make("zap-90004", "Cross-Origin-Embedder-Policy Header Missing or Invalid", "http://h/"),
        make("zap-90004", "Cross-Origin-Opener-Policy Header Missing or Invalid", "http://h/"),
    ]
    assert len(collapse(findings)) == 2


def test_cluster_severity_is_the_maximum():
    findings = [
        make("zap-1", "Something", "http://h/a", Severity.low),
        make("zap-1", "Something", "http://h/a", Severity.high),
    ]
    assert collapse(findings)[0].severity is Severity.high


def test_root_cause_groups():
    assert (
        root_cause_group(
            make("zap-10038", "Content Security Policy (CSP) Header Not Set", "http://h/")
        )
        == "security_headers"
    )
    assert (
        root_cause_group(
            make("zap-90004", "Cross-Origin-Opener-Policy Header Missing or Invalid", "http://h/")
        )
        == "security_headers"
    )
    assert (
        root_cause_group(make("zap-10098", "Cross-Domain Misconfiguration", "http://h/")) == "cors"
    )
    assert (
        root_cause_group(make("zap-10110", "Dangerous JS Functions", "http://h/")) == "insecure_js"
    )
    assert (
        root_cause_group(make("zap-10049", "Storable and Cacheable Content", "http://h/"))
        == "cache_headers"
    )
    assert root_cause_group(make("nuclei-x", "Unmapped thing", "http://h/")) == "other"


def test_group_counts_are_sorted_by_size():
    findings = [
        make("zap-10038", "Content Security Policy (CSP) Header Not Set", "http://h/a"),
        make("zap-10038", "Content Security Policy (CSP) Header Not Set", "http://h/b"),
        make("zap-10110", "Dangerous JS Functions", "http://h/"),
    ]
    assert list(group_counts(findings)) == ["security_headers", "insecure_js"]


def test_fingerprint_is_scanner_independent():
    zap = make("exposed-panels", "Publicly accessible panel", "http://h/x")
    nuclei = make("exposed-panels", "Publicly accessible panel", "http://h/x", scanner="nuclei")
    assert fingerprint(zap) != fingerprint(
        nuclei
    )  # correlation is a later step, not silent merging
