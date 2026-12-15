"""Proposed CyberScan integration payload adapter.

This is a proposed, versioned mapping — not a claim about CyberScan's private schema.
Swapping field names later is a one-function change.
"""

from __future__ import annotations

from typing import Any

from triagegraph.models import Report

SCHEMA = "cyberscan.findings/1"


def to_platform_payload(report: Report, *, scan_id: str = "") -> dict[str, Any]:
    metrics = report.metrics
    findings = []
    for item in report.findings:
        triage_result = item.triage
        findings.append(
            {
                "id": item.finding.id,
                "title": item.finding.name,
                "severity": triage_result.severity.value,
                "cwe": item.finding.cwe,
                "url": item.finding.matched_at,
                "evidence": item.finding.evidence,
                "verdict": triage_result.verdict.value,
                "category": triage_result.category.value,
                "confidence": triage_result.confidence,
                "root_cause_group": triage_result.root_cause_group,
                "occurrences": triage_result.occurrences,
                "rationale": triage_result.rationale,
                "decided_by": triage_result.decided_by,
                "sources": list(triage_result.citations),
                "remediation": (
                    item.remediation.model_dump(mode="json") if item.remediation else None
                ),
            }
        )
    return {
        "schema": SCHEMA,
        "asset": {"url": report.target},
        "scan": {
            "id": scan_id,
            "mode": report.mode,
            "started_at": report.generated_at.isoformat(),
            "model_calls": metrics.model_calls,
            "tokens": metrics.tokens,
            "cost_usd": metrics.cost_usd,
        },
        "summary": {
            "raw": metrics.raw,
            "unique": metrics.unique,
            "kept": metrics.kept,
            "dropped": metrics.dropped,
            "reduction_rate": metrics.reduction_rate,
            "dropped_by_reason": dict(metrics.dropped_by_reason),
            "groups": dict(metrics.groups),
            "soft_404_checked": metrics.soft_404_checked,
        },
        "findings": findings,
        "dropped": [dropped.model_dump(mode="json") for dropped in report.dropped],
    }
