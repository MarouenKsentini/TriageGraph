"""Minimal ranked report views (Markdown and self-contained HTML)."""

from __future__ import annotations

import html
from collections.abc import Sequence

from triagegraph.models import SEVERITY_RANK, Report, Triaged


def ranked_findings(report: Report) -> list[Triaged]:
    return sorted(
        report.findings,
        key=lambda item: (
            -SEVERITY_RANK[item.triage.severity],
            -item.triage.confidence,
            item.finding.id,
        ),
    )


def render_markdown(report: Report) -> str:
    metrics = report.metrics
    lines = [
        f"# TriageGraph report — {report.target}",
        "",
        f"- Mode: `{report.mode}`",
        f"- Generated: {report.generated_at.isoformat()}",
        (
            f"- Funnel: raw {metrics.raw} → unique {metrics.unique} → kept {metrics.kept} "
            f"→ dropped {metrics.dropped} (reduction {metrics.reduction_rate:.1%})"
        ),
        f"- Soft-404 checked: {metrics.soft_404_checked}",
        (
            f"- Model calls / tokens / cost: {metrics.model_calls} / {metrics.tokens} / "
            f"${metrics.cost_usd:.4f}"
        ),
        "",
        "## Kept findings (ranked)",
        "",
    ]
    if not report.findings:
        lines.append("_No findings kept._")
    for index, item in enumerate(ranked_findings(report), start=1):
        t = item.triage
        lines.extend(
            [
                f"### {index}. [{t.severity.value.upper()}] {item.finding.name}",
                "",
                f"- Verdict: `{t.verdict.value}` ({t.decided_by})",
                (
                    f"- Category: `{t.category.value}` · group: `{t.root_cause_group}` · "
                    f"confidence: {t.confidence:.2f} · occurrences: {t.occurrences}"
                ),
                f"- URL: {item.finding.matched_at}",
                f"- Rationale: {t.rationale}",
            ]
        )
        if t.citations:
            lines.append(f"- Citations: {', '.join(t.citations)}")
        if item.remediation and item.remediation.steps:
            lines.append("- Remediation:")
            for step in item.remediation.steps:
                lines.append(f"  - {step}")
        lines.append("")
    lines.extend(["## Dropped findings", ""])
    if not report.dropped:
        lines.append("_None._")
    for dropped in report.dropped:
        lines.append(f"- `{dropped.reason}` — {dropped.name} ({dropped.matched_at})")
    lines.append("")
    return "\n".join(lines)


def render_html(report: Report) -> str:
    metrics = report.metrics
    kept_rows = []
    for item in ranked_findings(report):
        t = item.triage
        citations = ", ".join(html.escape(c) for c in t.citations) or "—"
        steps = ""
        if item.remediation and item.remediation.steps:
            steps = "".join(f"<li>{html.escape(s)}</li>" for s in item.remediation.steps)
            steps = f"<ul>{steps}</ul>"
        kept_rows.append(
            "<tr>"
            f"<td>{html.escape(t.severity.value)}</td>"
            f"<td>{html.escape(item.finding.name)}<br><small>{html.escape(item.finding.matched_at)}</small></td>"
            f"<td>{html.escape(t.verdict.value)}</td>"
            f"<td>{html.escape(t.root_cause_group)}</td>"
            f"<td>{t.confidence:.2f}</td>"
            f"<td>{html.escape(t.rationale)}{steps}<small>{citations}</small></td>"
            "</tr>"
        )
    dropped_rows = "".join(
        "<li><code>"
        + html.escape(d.reason)
        + "</code> — "
        + html.escape(d.name)
        + f" ({html.escape(d.matched_at)})</li>"
        for d in report.dropped
    )
    kept_body = "\n".join(kept_rows) or '<tr><td colspan="6">No findings kept.</td></tr>'
    dropped_body = dropped_rows or "<li>None.</li>"
    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>TriageGraph report — {html.escape(report.target)}</title>
<style>
body {{ font-family: system-ui, sans-serif; margin: 2rem; color: #1f2937; }}
table {{ border-collapse: collapse; width: 100%; }}
th, td {{ border: 1px solid #d1d5db; padding: .5rem; text-align: left; vertical-align: top; }}
th {{ background: #f3f4f6; }}
small {{ color: #6b7280; word-break: break-all; }}
.meta {{ color: #374151; }}
</style>
</head>
<body>
<h1>TriageGraph report</h1>
<p class="meta">Target: {html.escape(report.target)} · Mode: {html.escape(report.mode)}</p>
<p class="meta">Raw {metrics.raw} → unique {metrics.unique} → kept {metrics.kept} → dropped {metrics.dropped}
(reduction {metrics.reduction_rate:.1%}) · soft-404 checked: {metrics.soft_404_checked} ·
model calls {metrics.model_calls} · tokens {metrics.tokens}</p>
<h2>Kept findings (ranked)</h2>
<table>
<thead><tr><th>Severity</th><th>Finding</th><th>Verdict</th><th>Group</th><th>Conf.</th><th>Rationale</th></tr></thead>
<tbody>
{kept_body}
</tbody>
</table>
<h2>Dropped findings</h2>
<ul>{dropped_body}</ul>
</body>
</html>
"""


def render_report(report: Report, fmt: str = "json") -> str:
    fmt = fmt.lower()
    if fmt == "md":
        return render_markdown(report)
    if fmt == "html":
        return render_html(report)
    if fmt == "json":
        return report.model_dump_json(indent=2)
    raise ValueError(f"unsupported report format: {fmt}")


def group_totals(items: Sequence[Triaged]) -> dict[str, int]:
    totals: dict[str, int] = {}
    for item in items:
        group = item.triage.root_cause_group
        totals[group] = totals.get(group, 0) + 1
    return dict(sorted(totals.items(), key=lambda pair: (-pair[1], pair[0])))
