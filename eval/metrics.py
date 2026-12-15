"""Scoring metrics for evaluation against a hand-labelled golden set."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Any

from triagegraph.models import SEVERITY_RANK, Report, Severity, Verdict, finding_id

NON_ACTIONABLE_VERDICTS = frozenset({Verdict.false_positive, Verdict.informational})


def confusion(y_true: Sequence[bool], y_pred: Sequence[bool]) -> dict[str, int]:
    if len(y_true) != len(y_pred):
        raise ValueError("y_true and y_pred must have the same length")
    tp = sum(1 for t, p in zip(y_true, y_pred, strict=True) if t and p)
    fp = sum(1 for t, p in zip(y_true, y_pred, strict=True) if not t and p)
    fn = sum(1 for t, p in zip(y_true, y_pred, strict=True) if t and not p)
    tn = sum(1 for t, p in zip(y_true, y_pred, strict=True) if not t and not p)
    return {"tp": tp, "fp": fp, "fn": fn, "tn": tn}


def scores_from_confusion(counts: Mapping[str, int]) -> dict[str, float]:
    tp = counts.get("tp", 0)
    fp = counts.get("fp", 0)
    fn = counts.get("fn", 0)
    precision = tp / (tp + fp) if (tp + fp) else 0.0
    recall = tp / (tp + fn) if (tp + fn) else 0.0
    f1 = 2 * precision * recall / (precision + recall) if (precision + recall) else 0.0
    return {
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1": round(f1, 4),
    }


def binary_scores(y_true: Sequence[bool], y_pred: Sequence[bool]) -> dict[str, float | int]:
    counts = confusion(y_true, y_pred)
    return {**counts, **scores_from_confusion(counts)}


def _finding_id_of(item: Any) -> str:
    if hasattr(item, "finding"):
        return item.finding.id
    if hasattr(item, "finding_id"):
        return item.finding_id
    if isinstance(item, Mapping):
        return str(item.get("finding_id") or item.get("id") or "")
    return str(item)


def build_label_index(
    labels: Mapping[str, Mapping[str, Any]],
) -> dict[str, dict[str, Any]]:
    """Accept labels keyed either by stable finding id or by finding_id explicit."""
    index: dict[str, dict[str, Any]] = {}
    for key, value in labels.items():
        entry = dict(value or {})
        fid = str(entry.get("finding_id") or key)
        index[fid] = entry
    return index


def predictions_from_report(
    report: Report,
    labels: Mapping[str, Mapping[str, Any]],
) -> tuple[list[bool], list[bool], list[str]]:
    label_index = build_label_index(labels)
    by_id = {item.finding.id: item for item in report.findings}
    y_true: list[bool] = []
    y_pred: list[bool] = []
    ids: list[str] = []
    for fid, entry in label_index.items():
        truth = bool(entry.get("actionable", entry.get("expected_positive", True)))
        item = by_id.get(fid)
        predicted = item is not None and item.triage.verdict not in NON_ACTIONABLE_VERDICTS
        y_true.append(truth)
        y_pred.append(predicted)
        ids.append(fid)
    return y_true, y_pred, ids


def score_report(
    report: Report,
    labels: Mapping[str, Mapping[str, Any]],
) -> dict[str, Any]:
    label_index = build_label_index(labels)
    y_true, y_pred, _ = predictions_from_report(report, labels)
    result: dict[str, Any] = binary_scores(y_true, y_pred)
    result["labelled"] = len(label_index)
    result["kept"] = report.metrics.kept
    result["dropped"] = report.metrics.dropped
    result["unique"] = report.metrics.unique

    per_severity: dict[str, dict[str, Any]] = {}
    by_id = {item.finding.id: item for item in report.findings}
    severities_by_id: dict[str, str] = {}
    for fid, entry in label_index.items():
        sev = entry.get("severity")
        if not sev and fid in by_id:
            sev = by_id[fid].triage.severity.value
        severities_by_id[fid] = str(sev or "unknown")
    for severity in sorted(
        set(severities_by_id.values()),
        key=lambda value: (
            SEVERITY_RANK.get(Severity(value), -1) if value in Severity._value2member_map_ else -1
        ),
    ):
        idxs = [i for i, fid in enumerate(label_index) if severities_by_id[fid] == severity]
        if not idxs:
            continue
        sev_scores = binary_scores([y_true[i] for i in idxs], [y_pred[i] for i in idxs])
        per_severity[severity] = sev_scores
    result["per_severity"] = per_severity
    return result


def truth_from_labels(labels: Mapping[str, Mapping[str, Any]]) -> dict[str, bool]:
    return {
        fid: bool(entry.get("actionable", entry.get("expected_positive", True)))
        for fid, entry in build_label_index(labels).items()
    }


__all__ = [
    "binary_scores",
    "build_label_index",
    "confusion",
    "finding_id",
    "predictions_from_report",
    "score_report",
    "scores_from_confusion",
]
