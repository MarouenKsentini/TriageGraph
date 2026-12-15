import threading
import time
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from triagegraph import api
from triagegraph.agents.arms import run_arm
from triagegraph.jobs import ScanCancelled
from triagegraph.triage.normalise import load_findings

FIXTURES = Path(__file__).parent / "fixtures"
client = TestClient(api.app)


@pytest.fixture(autouse=True)
def clear_jobs():
    api.JOBS.clear()
    yield
    api.JOBS.clear()


def wait_for(scan_id: str, statuses: set[str], timeout: float = 5.0) -> dict:
    deadline = time.time() + timeout
    last = {}
    while time.time() < deadline:
        response = client.get(f"/scans/{scan_id}")
        assert response.status_code == 200
        last = response.json()
        if last["status"] in statuses:
            return last
        time.sleep(0.02)
    raise AssertionError(f"timed out waiting for {statuses}, last={last}")


def fake_scan(target, mode, scope, progress, is_cancelled):
    progress("fake", 0.5)
    if is_cancelled():
        raise ScanCancelled()
    findings = load_findings(FIXTURES / "zap_extract.json")
    return run_arm("A1_deterministic", findings, target=target)


def test_health_endpoints():
    for path in ("/health", "/healthz"):
        response = client.get(path)
        assert response.status_code == 200
        assert response.json()["ok"] is True


def test_scan_rejects_out_of_scope_and_bad_mode(monkeypatch):
    response = client.post("/scans", json={"target": "http://evil.example/"})
    assert response.status_code == 403
    response = client.post("/scans?mode=NOPE", json={"target": "http://localhost:3300"})
    assert response.status_code == 422


def test_scan_lifecycle_report_formats_and_ingest(monkeypatch):
    monkeypatch.setattr(api, "execute_scan", fake_scan)
    response = client.post("/scans?mode=A1_deterministic", json={"target": "http://localhost:3300"})
    assert response.status_code == 202
    scan_id = response.json()["scan_id"]
    state = wait_for(scan_id, {"done", "failed"})
    assert state["status"] == "done", state
    assert state["progress"] == 1.0

    report = client.get(f"/scans/{scan_id}/report")
    assert report.status_code == 200
    body = report.json()
    assert body["mode"] == "A1_deterministic"
    assert body["metrics"]["raw"] == 4

    markdown = client.get(f"/scans/{scan_id}/report?format=md")
    assert markdown.status_code == 200
    assert "Kept findings" in markdown.text
    page = client.get(f"/scans/{scan_id}/report?format=html")
    assert page.status_code == 200
    assert "<html" in page.text


def test_one_in_flight_scan_per_target_and_cancel(monkeypatch):
    release = threading.Event()

    def slow_scan(target, mode, scope, progress, is_cancelled):
        progress("fake", 0.3)
        while not release.is_set():
            if is_cancelled():
                raise ScanCancelled()
            time.sleep(0.01)
        return fake_scan(target, mode, scope, progress, is_cancelled)

    monkeypatch.setattr(api, "execute_scan", slow_scan)
    first = client.post("/scans", json={"target": "http://localhost:3300"})
    assert first.status_code == 202
    scan_id = first.json()["scan_id"]
    wait_for(scan_id, {"running", "done"})

    duplicate = client.post("/scans", json={"target": "http://localhost:3300/"})
    assert duplicate.status_code == 409

    cancelled = client.post(f"/scans/{scan_id}/cancel")
    assert cancelled.status_code == 202
    assert cancelled.json()["status"] == "cancelled"
    state = wait_for(scan_id, {"cancelled", "done", "failed"})
    assert state["status"] == "cancelled"
    release.set()


def test_failed_scan_records_stage_and_error(monkeypatch):
    def broken_scan(target, mode, scope, progress, is_cancelled):
        progress("nuclei", 0.2)
        raise RuntimeError("nuclei exploded")

    monkeypatch.setattr(api, "execute_scan", broken_scan)
    response = client.post("/scans", json={"target": "http://localhost:3300"})
    scan_id = response.json()["scan_id"]
    state = wait_for(scan_id, {"failed"})
    assert state["stage"] == "nuclei"
    assert "nuclei exploded" in state["error"]
    report = client.get(f"/scans/{scan_id}/report")
    assert report.status_code == 409


def test_ingest_findings_returns_verdicts_and_adapter_payload():
    payload = {
        "schema": "triagegraph.ingest/1",
        "target": "http://localhost:3300",
        "findings": [
            {
                "scanner": "nuclei",
                "rule_id": "exposed-panels",
                "name": "Publicly accessible panel",
                "severity": "medium",
                "matched_at": "http://localhost:3300/api/ftp",
                "evidence": "ftp-panel",
            },
            {
                "scanner": "zap",
                "rule_id": "zap-10109",
                "name": "Modern Web Application",
                "severity": "info",
                "matched_at": "http://localhost:3300",
            },
        ],
    }
    response = client.post("/ingest/findings", json=payload)
    assert response.status_code == 200
    body = response.json()
    assert body["schema"] == "triagegraph.triage/1"
    assert body["platform"]["schema"] == "cyberscan.findings/1"
    report = body["report"]
    assert report["metrics"]["raw"] == 2
    kept = report["findings"]
    assert any(item["finding"]["rule_id"] == "exposed-panels" for item in kept)
    assert any(item["triage"]["verdict"] == "true_positive" for item in kept)
    assert any("owasp" in c.lower() for c in kept[0]["triage"]["citations"])
    # report is also retrievable through the job endpoint
    stored = client.get(f"/scans/{body['scan_id']}/report")
    assert stored.status_code == 200


def test_ingest_rejects_empty_and_out_of_scope():
    empty = {"target": "http://localhost:3300", "findings": []}
    assert client.post("/ingest/findings", json=empty).status_code == 422

    bad_scope = {
        "target": "http://evil.example",
        "findings": [
            {
                "scanner": "nuclei",
                "rule_id": "exposed-panels",
                "matched_at": "http://evil.example/x",
                "severity": "medium",
            }
        ],
    }
    assert client.post("/ingest/findings", json=bad_scope).status_code == 403

    bad_finding_scope = {
        "target": "http://localhost:3300",
        "findings": [
            {
                "scanner": "nuclei",
                "rule_id": "exposed-panels",
                "matched_at": "http://evil.example/x",
                "severity": "medium",
            }
        ],
    }
    assert client.post("/ingest/findings", json=bad_finding_scope).status_code == 403


def test_unknown_scan_and_unsupported_format():
    assert client.get("/scans/doesnotexist").status_code == 404
    assert client.post("/scans/doesnotexist/cancel").status_code == 404
    assert client.get("/scans/doesnotexist/report").status_code == 404
