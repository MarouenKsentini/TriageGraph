"""The deterministic arm: ingest -> dedupe -> filter -> report.

`A1_deterministic` is the reproducible floor of the benchmark: no model, no network,
same input gives the same report. Every later arm must beat it or justify itself.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from pathlib import Path

from triagegraph.models import (
    SEVERITY_RANK,
    Dropped,
    Finding,
    Metrics,
    Report,
    Triaged,
    TriageResult,
)
from triagegraph.triage.dedupe import Cluster, collapse, root_cause_group
from triagegraph.triage.filters import Baseline, Decision, decide, is_catch_all
from triagegraph.triage.normalise import load_findings

ARM_DETERMINISTIC = "A1_deterministic"


def _confidence(cluster: Cluster) -> float:
    """Confidence from evidence, not from a model: more instances, higher severity."""
    base = 0.25 * min(cluster.occurrences, 3)
    base += 0.1 * SEVERITY_RANK[cluster.severity]
    return round(min(base, 0.95), 2)


def _rationale(decision: Decision, cluster: Cluster) -> str:
    examples = {
        "config_issue_headers": "Missing or weak security header: a configuration fix, not an exploitable defect.",
        "kept_for_review": "Survives the deterministic filters and needs a verdict from the verifier.",
    }
    text = examples.get(decision.reason, decision.reason)
    return f"{text} ({cluster.occurrences} instance(s), group={decision.group})"


def triage(
    findings: Sequence[Finding],
    *,
    target: str = "unknown",
    mode: str = ARM_DETERMINISTIC,
    baseline: Sequence[Baseline] | None = None,
    probes: Mapping[str, Baseline] | None = None,
) -> Report:
    """Run the deterministic funnel and return a report whose numbers are all measured."""
    baseline = tuple(baseline or ())
    probes = probes or {}
    clusters = collapse(list(findings))

    kept: list[Triaged] = []
    dropped: list[Dropped] = []
    reasons: dict[str, int] = {}
    groups: dict[str, int] = {}

    for cluster in clusters:
        finding = cluster.representative
        decision = decide(finding)

        if decision.keep and baseline:
            probe = probes.get(finding.matched_at)
            if probe is not None and is_catch_all(probe, baseline):
                decision = Decision(
                    keep=False,
                    reason="soft_404_catch_all",
                    category=decision.category,
                    verdict=decision.verdict,
                    group=decision.group,
                )

        if not decision.keep:
            dropped.append(
                Dropped(
                    finding_id=finding.id,
                    name=finding.name,
                    matched_at=finding.matched_at,
                    reason=decision.reason,
                )
            )
            reasons[decision.reason] = reasons.get(decision.reason, 0) + 1
            continue

        groups[decision.group] = groups.get(decision.group, 0) + 1
        kept.append(
            Triaged(
                finding=finding,
                triage=TriageResult(
                    finding_id=finding.id,
                    verdict=decision.verdict,
                    category=decision.category,
                    severity=cluster.severity,
                    confidence=_confidence(cluster),
                    root_cause_group=decision.group,
                    occurrences=cluster.occurrences,
                    rationale=_rationale(decision, cluster),
                    decided_by=f"rule:{decision.reason}",
                ),
            )
        )

    unique = len(clusters)
    metrics = Metrics(
        raw=len(findings),
        unique=unique,
        kept=len(kept),
        dropped=len(dropped),
        reduction_rate=round(len(dropped) / unique, 4) if unique else 0.0,
        dropped_by_reason=dict(sorted(reasons.items(), key=lambda item: (-item[1], item[0]))),
        groups=dict(sorted(groups.items(), key=lambda item: (-item[1], item[0]))),
        soft_404_checked=bool(baseline),
    )
    return Report(target=target, mode=mode, metrics=metrics, findings=kept, dropped=dropped)


def run_scan(
    path: str | Path,
    *,
    mode: str = ARM_DETERMINISTIC,
    baseline: Sequence[Baseline] | None = None,
    probes: Mapping[str, Baseline] | None = None,
) -> Report:
    """Load a saved scanner artifact and triage it. Offline by construction."""
    findings = load_findings(path)
    target = findings[0].matched_at if findings else str(path)
    return triage(findings, target=target, mode=mode, baseline=baseline, probes=probes)


def funnel_lines(report: Report) -> list[str]:
    """Human-readable summary used by the CLI and by the tests."""
    m = report.metrics
    lines = [
        f"target           {report.target}",
        f"arm              {report.mode}",
        f"raw instances    {m.raw}",
        f"unique findings  {m.unique}",
        f"kept             {m.kept}",
        f"dropped          {m.dropped}  (reduction {m.reduction_rate:.1%} of unique)",
        f"soft-404 checked {m.soft_404_checked}",
    ]
    for reason, count in m.dropped_by_reason.items():
        lines.append(f"  drop reason    {reason}: {count}")
    for group, count in m.groups.items():
        lines.append(f"  kept group     {group}: {count}")
    return lines


def group_of(report: Report) -> dict[str, int]:
    """Kept findings grouped by root cause, for the report view and the README."""
    counts: dict[str, int] = {}
    for item in report.findings:
        group = item.triage.root_cause_group or root_cause_group(item.finding)
        counts[group] = counts.get(group, 0) + 1
    return dict(sorted(counts.items(), key=lambda item: (-item[1], item[0])))
