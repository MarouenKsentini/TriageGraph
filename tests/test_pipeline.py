from pathlib import Path

import pytest

from triagegraph.models import Report
from triagegraph.pipeline import funnel_lines, group_of, run_scan, triage
from triagegraph.triage.filters import Baseline
from triagegraph.triage.normalise import load_findings

FIXTURES = Path(__file__).parent / "fixtures"


def test_funnel_on_the_zap_fixture():
    report = run_scan(FIXTURES / "zap_extract.json")
    m = report.metrics
    assert (m.raw, m.unique, m.kept, m.dropped) == (4, 4, 3, 1)
    assert m.dropped_by_reason == {"informational_severity": 1}
    assert m.groups == {"security_headers": 3}
    assert m.reduction_rate == pytest.approx(0.25, abs=1e-3)
    assert m.soft_404_checked is False


def test_counts_are_internally_consistent():
    report = run_scan(FIXTURES / "zap_extract.json")
    m = report.metrics
    assert m.unique == m.kept + m.dropped
    assert m.kept == len(report.findings)
    assert m.dropped == len(report.dropped)
    assert sum(m.groups.values()) == m.kept


def test_kept_findings_carry_occurrences_and_a_rule_decision():
    report = run_scan(FIXTURES / "zap_extract.json")
    csp = next(t for t in report.findings if "Content Security Policy" in t.finding.name)
    assert csp.triage.occurrences == 1
    assert csp.triage.decided_by == "rule:config_issue_headers"
    assert csp.triage.confidence > 0
    assert "config" in csp.triage.rationale.lower()


def test_repeated_ingest_does_not_inflate_unique_findings():
    findings = load_findings(FIXTURES / "zap_extract.json")
    report = triage(findings + findings, target="t")
    assert report.metrics.raw == 8
    assert report.metrics.unique == 4
    assert report.findings[0].triage.occurrences == 2


def test_dropped_rows_name_their_reason():
    report = run_scan(FIXTURES / "zap_extract.json")
    assert [d.reason for d in report.dropped] == ["informational_severity"]


def test_report_round_trips_through_json():
    report = run_scan(FIXTURES / "zap_extract.json")
    again = Report.model_validate_json(report.model_dump_json())
    assert again.metrics == report.metrics
    assert [t.finding.id for t in again.findings] == [t.finding.id for t in report.findings]


def test_two_runs_are_identical_except_for_the_timestamp():
    first = run_scan(FIXTURES / "zap_extract.json")
    second = run_scan(FIXTURES / "zap_extract.json")
    assert first.model_dump(exclude={"generated_at"}) == second.model_dump(exclude={"generated_at"})


def test_nuclei_artifact_runs_through_the_same_funnel():
    report = run_scan(FIXTURES / "nuclei_extract.jsonl")
    assert (report.metrics.raw, report.metrics.unique) == (2, 2)
    assert report.metrics.kept == 1
    assert report.findings[0].triage.root_cause_group == "exposure"


def test_catch_all_suppression_is_opt_in_and_recorded():
    findings = load_findings(FIXTURES / "zap_extract.json")
    baseline = [Baseline(status=200, length=1000, body_hash="catchall")]
    probes = {
        f.matched_at: Baseline(status=200, length=1000, body_hash="catchall") for f in findings
    }

    offline = triage(findings, target="t")
    assert offline.metrics.soft_404_checked is False

    probed = triage(findings, target="t", baseline=baseline, probes=probes)
    assert probed.metrics.soft_404_checked is True
    assert probed.metrics.kept == 0
    assert probed.metrics.dropped_by_reason == {
        "informational_severity": 1,
        "soft_404_catch_all": 3,
    }


def test_funnel_lines_and_groups_render():
    report = run_scan(FIXTURES / "zap_extract.json")
    text = "\n".join(funnel_lines(report))
    assert "raw instances" in text
    assert "security_headers" in text
    assert group_of(report) == {"security_headers": 3}
