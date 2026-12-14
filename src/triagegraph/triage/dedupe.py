"""Deterministic collapse and root-cause grouping.

The rule that earns trust: the same scanner reporting the same rule on the same path
is one finding, not five. No model is involved, so the output is reproducible.
"""

from __future__ import annotations

from dataclasses import dataclass
from urllib.parse import urlsplit

from triagegraph.models import SEVERITY_RANK, Finding, Severity

INFO_GROUP = "informational"
OTHER_GROUP = "other"

# Matched on the alert name, lowercased, so a ZAP version bump does not break the mapping.
GROUP_HINTS: tuple[tuple[str, tuple[str, ...]], ...] = (
    (
        "security_headers",
        (
            "content security policy",
            "cross-origin-embedder-policy",
            "cross-origin-opener-policy",
            "x-content-type-options",
            "x-frame-options",
            "strict-transport-security",
            "referrer-policy",
            "permissions-policy",
            "header not set",
            "header missing",
        ),
    ),
    ("cors", ("cross-domain misconfiguration", "cross-origin resource sharing", "cors")),
    ("insecure_js", ("dangerous js", "dangerous javascript")),
    ("cache_headers", ("storable", "cacheable", "cache-control")),
    (
        "info_disclosure",
        ("modern web application", "information disclosure", "x-powered-by", "server leaks"),
    ),
    ("transport", ("tls", "ssl", "certificate")),
    ("injection", ("sql injection", "xss", "cross site scripting", "command injection")),
    ("exposure", ("exposed", "directory listing", "backup file", "source code")),
)


def path_of(url: str) -> str:
    """Scheme + host + port + path. Query and fragment are noise for identity."""
    if not url:
        return ""
    parts = urlsplit(url)
    if not parts.scheme and not parts.netloc:
        return url.split("?", 1)[0].split("#", 1)[0]
    return f"{parts.scheme}://{parts.netloc}{parts.path or '/'}"


def fingerprint(finding: Finding) -> str:
    """Identity of a finding for dedupe and for cross-tool correlation."""
    return f"{finding.scanner}|{finding.rule_id}|{finding.name}|{path_of(finding.matched_at)}"


def root_cause_group(finding: Finding) -> str:
    name = finding.name.lower()
    rule = finding.rule_id.lower()
    for group, hints in GROUP_HINTS:
        if any(hint in name or hint in rule for hint in hints):
            return group
    return OTHER_GROUP


@dataclass
class Cluster:
    """One unique finding plus every instance the scanners reported for it."""

    key: str
    findings: list[Finding]

    @property
    def representative(self) -> Finding:
        return self.findings[0]

    @property
    def occurrences(self) -> int:
        return len(self.findings)

    @property
    def severity(self) -> Severity:
        return max((f.severity for f in self.findings), key=lambda s: SEVERITY_RANK[s])


def collapse(findings: list[Finding]) -> list[Cluster]:
    """Group by fingerprint, preserving first-seen order."""
    order: list[str] = []
    buckets: dict[str, list[Finding]] = {}
    for finding in findings:
        key = fingerprint(finding)
        if key not in buckets:
            buckets[key] = []
            order.append(key)
        buckets[key].append(finding)
    return [Cluster(key=key, findings=buckets[key]) for key in order]


def group_counts(findings: list[Finding]) -> dict[str, int]:
    counts: dict[str, int] = {}
    for finding in findings:
        group = root_cause_group(finding)
        counts[group] = counts.get(group, 0) + 1
    return dict(sorted(counts.items(), key=lambda item: (-item[1], item[0])))
