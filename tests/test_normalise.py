from pathlib import Path

import pytest

from triagegraph.models import Severity
from triagegraph.triage.dedupe import collapse
from triagegraph.triage.normalise import from_nuclei_jsonl, load_findings

FIXTURES = Path(__file__).parent / "fixtures"


def test_zap_expands_every_instance():
    findings = load_findings(FIXTURES / "zap_extract.json")
    assert len(findings) == 4  # 2 + 1 + 1 instances, not 3 alerts
    assert len(collapse(findings)) == 4  # the two CSP hits are on different paths


def test_zap_maps_risk_and_cwe():
    by_name = {f.name: f for f in load_findings(FIXTURES / "zap_extract.json")}
    csp = by_name["Content Security Policy (CSP) Header Not Set"]
    assert csp.severity is Severity.medium
    assert csp.cwe == "CWE-693"
    assert csp.scanner == "zap"
    assert by_name["Modern Web Application"].severity is Severity.info


def test_zap_keeps_param_and_evidence_when_present():
    findings = load_findings(FIXTURES / "zap_extract.json")
    coep = next(f for f in findings if "Embedder" in f.name)
    assert coep.param == "Cross-Origin-Embedder-Policy"

    csp = next(f for f in findings if "Content Security Policy" in f.name)
    assert csp.param is None

    modern = next(f for f in findings if f.name == "Modern Web Application")
    assert modern.evidence is not None
    assert "cookieconsent" in modern.evidence


def test_zap_findings_have_unique_ids_per_instance():
    findings = load_findings(FIXTURES / "zap_extract.json")
    assert len({f.id for f in findings}) == len(findings)


def test_nuclei_jsonl_maps_severity_tags_and_cwe():
    findings = load_findings(FIXTURES / "nuclei_extract.jsonl")
    assert [f.severity for f in findings] == [Severity.medium, Severity.info]
    assert findings[0].cwe == "CWE-200"
    assert "exposure" in findings[0].tags
    assert findings[0].scanner == "nuclei"


def test_nuclei_bad_line_names_the_line():
    with pytest.raises(ValueError, match="line 2"):
        from_nuclei_jsonl('{"template-id":"a"}\nnot json\n')


def test_unknown_json_is_refused(tmp_path):
    artifact = tmp_path / "x.json"
    artifact.write_text('{"alerts": []}', encoding="utf-8")
    with pytest.raises(ValueError, match="neither a ZAP report"):
        load_findings(artifact)
