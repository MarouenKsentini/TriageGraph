"""Deterministic filters: the layer that removes work before the model is asked.

Every drop carries a reason code, because 'the AI decided' is not an answer a reviewer
accepts. The soft-404 check needs a probe result and is therefore opt-in: offline runs
say so in `metrics.soft_404_checked` instead of pretending it happened.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass

from triagegraph.models import SEVERITY_RANK, Category, Finding, Severity, Verdict
from triagegraph.triage.dedupe import INFO_GROUP, root_cause_group

SEVERITY_FLOOR = Severity.low

INFO_GROUPS = frozenset({INFO_GROUP, "cache_headers"})
CONFIG_GROUPS = frozenset({"security_headers", "cors"})


@dataclass(frozen=True)
class Decision:
    keep: bool
    reason: str
    category: Category
    verdict: Verdict
    group: str


@dataclass(frozen=True)
class Baseline:
    """A probe result, comparable to the baseline captured on a nonexistent path."""

    status: int
    length: int
    body_hash: str = ""


def decide(finding: Finding) -> Decision:
    """The whole rule pack, in the order that matters."""
    group = root_cause_group(finding)
    if group in INFO_GROUPS:
        return Decision(
            keep=False,
            reason="informational_no_action",
            category=Category.informational,
            verdict=Verdict.informational,
            group=group,
        )
    if SEVERITY_RANK[finding.severity] < SEVERITY_RANK[SEVERITY_FLOOR]:
        return Decision(
            keep=False,
            reason="informational_severity",
            category=Category.informational,
            verdict=Verdict.informational,
            group=group,
        )
    if group in CONFIG_GROUPS:
        return Decision(
            keep=True,
            reason="config_issue_headers",
            category=Category.config_issue,
            verdict=Verdict.config_issue,
            group=group,
        )
    return Decision(
        keep=True,
        reason="kept_for_review",
        category=Category.vulnerability,
        verdict=Verdict.needs_review,
        group=group,
    )


def is_catch_all(
    probe: Baseline,
    baseline: Sequence[Baseline],
    length_tolerance: float = 0.05,
) -> bool:
    """True when a probe looks like the site's catch-all page rather than a real hit.

    Same status, same body hash, or length within tolerance of a known fake path.
    """
    if not baseline:
        return False
    for known in baseline:
        if probe.status != known.status:
            continue
        if probe.body_hash and probe.body_hash == known.body_hash:
            return True
        if known.length > 0:
            ratio = abs(probe.length - known.length) / known.length
            if ratio <= length_tolerance:
                return True
    return False


def summarise_reasons(decisions: Sequence[Decision]) -> dict[str, int]:
    counts: dict[str, int] = {}
    for decision in decisions:
        counts[decision.reason] = counts.get(decision.reason, 0) + 1
    return dict(sorted(counts.items(), key=lambda item: (-item[1], item[0])))
