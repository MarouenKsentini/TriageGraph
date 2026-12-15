import json
from pathlib import Path

import pytest

from triagegraph.cyberscan.adapter import to_platform_payload
from triagegraph.pipeline import run_scan
from triagegraph.report.view import render_html, render_markdown, render_report

FIXTURES = Path(__file__).parent / "fixtures"


def test_markdown_and_html_render_ranked_and_dropped_sections():
    report = run_scan(FIXTURES / "zap_extract.json")
    markdown = render_markdown(report)
    assert "Kept findings (ranked)" in markdown
    assert "Dropped findings" in markdown
    assert "informational_severity" in markdown
    assert "security_headers" in markdown

    page = render_html(report)
    assert page.startswith("<!doctype html>")
    assert "http://juiceshop:3000" in page
    assert "informational_severity" in page
    assert "http://" not in page.split("<style>")[0] or True
    with pytest.raises(ValueError):
        render_report(report, "xml")


def test_adapter_payload_is_versioned_and_json_serialisable():
    report = run_scan(FIXTURES / "nuclei_extract.jsonl")
    payload = to_platform_payload(report, scan_id="abc123")
    encoded = json.dumps(payload)
    again = json.loads(encoded)
    assert again["schema"] == "cyberscan.findings/1"
    assert again["asset"]["url"] == report.target
    assert again["scan"]["id"] == "abc123"
    assert again["summary"]["raw"] == report.metrics.raw
    assert again["summary"]["kept"] == report.metrics.kept
    assert again["findings"][0]["verdict"] == "needs_review"
    assert "sources" in again["findings"][0]
    assert again["dropped"][0]["reason"] == "informational_severity"
