"""Contracts shared by every stage: ingest, filters, and (later) the verifier.

Nothing here touches the network, the model, or the filesystem. If a field is not in
one of these models, it does not belong in the pipeline.
"""

from __future__ import annotations

import hashlib
from datetime import UTC, datetime
from enum import Enum

from pydantic import BaseModel, Field


class Severity(str, Enum):
    info = "info"
    low = "low"
    medium = "medium"
    high = "high"
    critical = "critical"


SEVERITY_RANK: dict[Severity, int] = {
    Severity.info: 0,
    Severity.low: 1,
    Severity.medium: 2,
    Severity.high: 3,
    Severity.critical: 4,
}


class Verdict(str, Enum):
    true_positive = "true_positive"
    false_positive = "false_positive"
    needs_review = "needs_review"
    config_issue = "config_issue"
    informational = "informational"


class Category(str, Enum):
    vulnerability = "vulnerability"
    config_issue = "config_issue"
    informational = "informational"


class Finding(BaseModel):
    """One scanner observation. Instances are not merged here; dedupe does that."""

    id: str
    scanner: str
    rule_id: str
    name: str
    severity: Severity = Severity.info
    cwe: str | None = None
    matched_at: str
    param: str | None = None
    evidence: str | None = None
    request: str | None = None
    response: str | None = None
    tags: list[str] = Field(default_factory=list)


class Remediation(BaseModel):
    steps: list[str] = Field(default_factory=list)
    citations: list[str] = Field(default_factory=list)


class TriageResult(BaseModel):
    """What the pipeline decided about one unique finding, and why."""

    finding_id: str
    verdict: Verdict = Verdict.needs_review
    category: Category = Category.vulnerability
    severity: Severity = Severity.info
    confidence: float = 0.0
    root_cause_group: str = "other"
    occurrences: int = 1
    rationale: str = ""
    decided_by: str = "rule"
    citations: list[str] = Field(default_factory=list)


class Triaged(BaseModel):
    finding: Finding
    triage: TriageResult
    remediation: Remediation | None = None


class Dropped(BaseModel):
    finding_id: str
    name: str
    matched_at: str
    reason: str


class Metrics(BaseModel):
    """The funnel. Every number here is produced by a run, never hand-written."""

    raw: int = 0
    unique: int = 0
    kept: int = 0
    dropped: int = 0
    reduction_rate: float = 0.0
    dropped_by_reason: dict[str, int] = Field(default_factory=dict)
    groups: dict[str, int] = Field(default_factory=dict)
    soft_404_checked: bool = False
    model_calls: int = 0
    tokens: int = 0
    cost_usd: float = 0.0


class Report(BaseModel):
    target: str
    mode: str = "A1_deterministic"
    generated_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    metrics: Metrics = Field(default_factory=Metrics)
    findings: list[Triaged] = Field(default_factory=list)
    dropped: list[Dropped] = Field(default_factory=list)


def finding_id(scanner: str, rule_id: str, url: str, param: str | None = None) -> str:
    """Stable id: ignores query-string order and fragments, keeps scheme/host/path.

    Two scans of the same target must produce the same id, otherwise dedupe and
    correlation across runs stop working.
    """
    base = url.split("#", 1)[0].split("?", 1)[0]
    raw = f"{scanner}|{rule_id}|{base}|{param or ''}"
    return hashlib.sha1(raw.encode("utf-8")).hexdigest()[:12]


def severity_from_zap_risk(value: str | int | None) -> Severity:
    return {
        "0": Severity.info,
        "1": Severity.low,
        "2": Severity.medium,
        "3": Severity.high,
        "4": Severity.critical,
    }.get(str(value), Severity.info)
