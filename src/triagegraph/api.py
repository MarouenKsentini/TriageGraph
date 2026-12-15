"""FastAPI demo surface: scan jobs, drop-in finding ingest, and report views.

Job states stay in memory (``jobs.py``). One in-flight scan per target is allowed.
The target is validated at submission time (403), not inside the worker.
"""

from __future__ import annotations

import logging
import shutil
import threading
from datetime import UTC, datetime
from typing import Any

from fastapi import FastAPI, HTTPException, Query
from fastapi.responses import HTMLResponse, PlainTextResponse
from pydantic import BaseModel, ConfigDict, Field

from triagegraph.agents.arms import ARMS, run_arm
from triagegraph.cyberscan.adapter import to_platform_payload
from triagegraph.jobs import JobStore, ScanCancelled, ScanJob
from triagegraph.models import Finding, Report, Severity, finding_id
from triagegraph.report.view import render_html, render_markdown
from triagegraph.scope import Scope, ScopeError
from triagegraph.tools import http_probe, nuclei_runner

logger = logging.getLogger(__name__)

app = FastAPI(title="TriageGraph", version="0.1.0")
JOBS = JobStore()
_JOB_TIMEOUT_SECONDS = 180.0


class ScanRequest(BaseModel):
    target: str
    mode: str | None = None


class IngestFinding(BaseModel):
    model_config = ConfigDict(extra="ignore")

    id: str | None = None
    scanner: str = "unknown"
    rule_id: str
    name: str | None = None
    severity: Severity = Severity.info
    cwe: str | None = None
    matched_at: str
    param: str | None = None
    evidence: str | None = None
    request: str | None = None
    response: str | None = None
    tags: list[str] = Field(default_factory=list)

    def to_finding(self) -> Finding:
        fid = self.id or finding_id(self.scanner, self.rule_id, self.matched_at, self.param)
        return Finding(
            id=fid,
            scanner=self.scanner,
            rule_id=self.rule_id,
            name=self.name or self.rule_id,
            severity=self.severity,
            cwe=self.cwe,
            matched_at=self.matched_at,
            param=self.param,
            evidence=self.evidence,
            request=self.request,
            response=self.response,
            tags=list(self.tags),
        )


class IngestRequest(BaseModel):
    model_config = ConfigDict(populate_by_name=True, extra="ignore")

    schema_: str = Field(default="triagegraph.ingest/1", alias="schema")
    target: str | None = None
    findings: list[IngestFinding] = Field(default_factory=list)


def execute_scan(
    target: str,
    mode: str,
    scope: Scope,
    progress,
    is_cancelled,
) -> Report:
    """Default live scan executor: Nuclei runner + bounded HTTP probes + triage arm."""
    progress("nuclei", 0.15)
    findings = nuclei_runner.run_nuclei(target, scope)
    if is_cancelled():
        raise ScanCancelled()

    progress("probe", 0.45)
    baseline: list = []
    probes: dict = {}
    try:
        baseline = http_probe.capture_baselines(target, scope, timeout=3.0)
        if baseline:
            for finding in findings[:12]:
                if is_cancelled():
                    raise ScanCancelled()
                try:
                    probes[finding.matched_at] = http_probe.baseline_for(
                        finding.matched_at, scope, timeout=3.0
                    )
                except Exception:  # probe failures do not fail the scan
                    logger.debug("probe failed for %s", finding.matched_at, exc_info=True)
    except ScanCancelled:
        raise
    except Exception:  # noqa: BLE001 - soft-404 probing is best effort
        baseline = []
        probes = {}

    progress("triage", 0.75)
    retest_fn = None
    if mode in {"A2_verifier", "A3_full"}:
        retest_fn = lambda finding: (
            (
                http_probe.probe_http(finding.matched_at, scope, timeout=3.0, resolve_dns=True)
            ).body_snippet
        )
    report = run_arm(
        mode,
        findings,
        target=target,
        scope=scope,
        baseline=baseline,
        probes=probes,
        retest_fn=retest_fn,
    )
    if is_cancelled():
        raise ScanCancelled()
    return report


def _worker(job: ScanJob, scope: Scope) -> None:
    started = datetime.now(UTC)

    def progress(stage: str, fraction: float) -> None:
        if job.cancelled:
            raise ScanCancelled()
        elapsed = (datetime.now(UTC) - started).total_seconds()
        if elapsed > _JOB_TIMEOUT_SECONDS:
            raise TimeoutError(f"job timed out after {_JOB_TIMEOUT_SECONDS:.0f}s at stage {stage}")
        JOBS.update(
            job.scan_id,
            status="running",
            stage=stage,
            progress=max(job.progress, min(max(fraction, 0.0), 1.0)),
        )

    def is_cancelled() -> bool:
        return job.cancelled

    try:
        if job.cancelled:
            raise ScanCancelled()
        JOBS.update(job.scan_id, status="running", stage="starting", progress=0.05)
        report = execute_scan(job.target, job.mode, scope, progress, is_cancelled)
        if job.cancelled:
            return
        JOBS.update(
            job.scan_id,
            status="done",
            stage="done",
            progress=1.0,
            report=report,
            finished_at=datetime.now(UTC),
            error=None,
        )
    except ScanCancelled:
        JOBS.update(job.scan_id, status="cancelled", stage=job.stage, finished_at=datetime.now(UTC))
    except Exception as exc:  # noqa: BLE001 - record the stage that died
        if job.cancelled:
            return
        JOBS.update(
            job.scan_id,
            status="failed",
            stage=job.stage,
            error=str(exc),
            finished_at=datetime.now(UTC),
        )


def _resolve_mode(mode: str | None) -> str:
    selected = mode or "A1_deterministic"
    if selected not in ARMS:
        raise HTTPException(status_code=422, detail=f"unknown mode: {selected}")
    return selected


@app.get("/health")
@app.get("/healthz")
def health() -> dict[str, Any]:
    return {
        "ok": True,
        "version": "0.1.0",
        "tools": "local",
        "nuclei": shutil.which("nuclei") is not None,
    }


@app.post("/scans", status_code=202)
def submit_scan(request: ScanRequest, mode: str | None = Query(default=None)) -> dict[str, Any]:
    selected = _resolve_mode(mode or request.mode)
    scope = Scope.from_env()
    try:
        target = scope.check(request.target)
    except ScopeError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    in_flight = JOBS.in_flight_target(target)
    if in_flight is not None:
        raise HTTPException(
            status_code=409,
            detail=f"a scan is already in flight for this target: {in_flight.scan_id}",
        )
    job = JOBS.create(target, selected)
    thread = threading.Thread(target=_worker, args=(job, scope), daemon=True)
    thread.start()
    return {"scan_id": job.scan_id, "status": "queued"}


@app.get("/scans/{scan_id}")
def get_scan(scan_id: str) -> dict[str, Any]:
    job = JOBS.get(scan_id)
    if job is None:
        raise HTTPException(status_code=404, detail="scan not found")
    return job.public()


@app.post("/scans/{scan_id}/cancel", status_code=202)
def cancel_scan(scan_id: str) -> dict[str, Any]:
    job = JOBS.get(scan_id)
    if job is None:
        raise HTTPException(status_code=404, detail="scan not found")
    if job.status in {"done", "failed"}:
        raise HTTPException(status_code=409, detail=f"scan already {job.status}")
    JOBS.cancel(scan_id)
    return {"scan_id": scan_id, "status": "cancelled", "stage": job.stage}


@app.get("/scans/{scan_id}/report")
def get_report(scan_id: str, format: str = Query(default="json")):
    job = JOBS.get(scan_id)
    if job is None:
        raise HTTPException(status_code=404, detail="scan not found")
    if job.report is None:
        if job.status == "failed":
            raise HTTPException(status_code=409, detail=f"scan failed: {job.error}")
        raise HTTPException(status_code=409, detail=f"scan not done yet ({job.status})")
    fmt = format.lower()
    if fmt == "json":
        return job.report.model_dump(mode="json")
    if fmt == "md":
        return PlainTextResponse(render_markdown(job.report), media_type="text/markdown")
    if fmt == "html":
        return HTMLResponse(render_html(job.report))
    raise HTTPException(status_code=422, detail=f"unsupported format: {format}")


@app.post("/ingest/findings")
def ingest_findings(
    request: IngestRequest,
    mode: str = Query(default="A3_full"),
) -> dict[str, Any]:
    selected = _resolve_mode(mode)
    scope = Scope.from_env()
    if not request.findings:
        raise HTTPException(status_code=422, detail="no findings supplied")
    target = request.target or request.findings[0].matched_at
    try:
        checked_target = scope.check(target)
        for item in request.findings:
            scope.check(item.matched_at)
    except ScopeError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc

    findings = [item.to_finding() for item in request.findings]
    report = run_arm(selected, findings, target=checked_target, scope=scope)
    job = JOBS.create(checked_target, selected)
    JOBS.update(
        job.scan_id,
        status="done",
        stage="done",
        progress=1.0,
        report=report,
        finished_at=datetime.now(UTC),
    )
    payload = to_platform_payload(report, scan_id=job.scan_id)
    return {
        "scan_id": job.scan_id,
        "status": "done",
        "schema": "triagegraph.triage/1",
        "report": report.model_dump(mode="json"),
        "platform": payload,
    }


__all__ = ["JOBS", "app", "execute_scan", "to_platform_payload"]
