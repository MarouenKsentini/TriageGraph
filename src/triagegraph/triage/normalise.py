"""Scanner JSON in, Finding objects out. No network, no model, no guessing.

Both parsers are driven by saved artifacts: the ZAP JSON the lab produces and the
Nuclei JSONL the runner emits. If a shape is missing here, the fix is in the parser,
not in the pipeline.
"""

from __future__ import annotations

import json
from collections.abc import Iterable
from pathlib import Path
from typing import Any

from triagegraph.models import Finding, Severity, finding_id, severity_from_zap_risk

ZAP_CONFIDENCE = {"0": "false_positive", "1": "low", "2": "medium", "3": "high", "4": "confirmed"}

NUCLEI_SEVERITY = {
    "info": Severity.info,
    "low": Severity.low,
    "medium": Severity.medium,
    "high": Severity.high,
    "critical": Severity.critical,
    "unknown": Severity.info,
}


def _clean(value: Any) -> str | None:
    text = str(value).strip() if value is not None else ""
    return text or None


def _zap_cwe(raw: Any) -> str | None:
    try:
        cweid = int(str(raw).strip())
    except (TypeError, ValueError):
        return None
    return f"CWE-{cweid}" if cweid > 0 else None


def from_zap(payload: dict[str, Any]) -> list[Finding]:
    """Expand every alert instance of a ZAP JSON report into one Finding.

    ZAP reports per alert, with an `instances` array; the pipeline wants per
    observation, so the expansion happens once, here.
    """
    findings: list[Finding] = []
    for site in payload.get("site", []) or []:
        site_name = _clean(site.get("@name")) or ""
        for alert in site.get("alerts", []) or []:
            rule_id = f"zap-{alert.get('pluginid', 'unknown')}"
            name = _clean(alert.get("alert")) or rule_id
            severity = severity_from_zap_risk(alert.get("riskcode"))
            cwe = _zap_cwe(alert.get("cweid"))
            confidence = ZAP_CONFIDENCE.get(str(alert.get("confidence")), "unknown")
            instances = alert.get("instances") or [{"uri": site_name}]
            for instance in instances:
                url = _clean(instance.get("uri")) or site_name
                param = _clean(instance.get("param"))
                evidence = _clean(instance.get("evidence"))
                findings.append(
                    Finding(
                        id=finding_id("zap", rule_id, url, param),
                        scanner="zap",
                        rule_id=rule_id,
                        name=name,
                        severity=severity,
                        cwe=cwe,
                        matched_at=url,
                        param=param,
                        evidence=evidence,
                        tags=[f"confidence:{confidence}", f"risk:{severity.value}"],
                    )
                )
    return findings


def from_nuclei_jsonl(text: str) -> list[Finding]:
    """One Finding per JSONL line. Blank lines are ignored, bad lines are named."""
    findings: list[Finding] = []
    for lineno, line in enumerate(text.splitlines(), start=1):
        line = line.strip()
        if not line:
            continue
        try:
            item = json.loads(line)
        except json.JSONDecodeError as exc:
            raise ValueError(f"nuclei JSONL line {lineno} is not JSON: {exc}") from exc
        info = item.get("info") or {}
        template = _clean(item.get("template-id")) or _clean(item.get("templateID")) or "unknown"
        name = _clean(info.get("name")) or template
        severity = NUCLEI_SEVERITY.get(str(info.get("severity", "info")).lower(), Severity.info)
        url = _clean(item.get("matched-at")) or _clean(item.get("host")) or ""
        classification = info.get("classification") or {}
        cwe_ids = classification.get("cwe-id") or classification.get("cwe_id") or []
        if isinstance(cwe_ids, str):
            cwe_ids = [cwe_ids]
        tags = info.get("tags") or []
        if isinstance(tags, str):
            tags = [tags]
        findings.append(
            Finding(
                id=finding_id("nuclei", template, url, _clean(item.get("matcher-name"))),
                scanner="nuclei",
                rule_id=template,
                name=name,
                severity=severity,
                cwe=cwe_ids[0] if cwe_ids else None,
                matched_at=url,
                evidence=_clean(item.get("extracted-results")) or _clean(item.get("matcher-name")),
                tags=[str(t) for t in tags],
            )
        )
    return findings


def load_findings(path: str | Path) -> list[Finding]:
    """Dispatch on extension: `.jsonl`/`.ndjson` is Nuclei, `.json` is a ZAP report."""
    file = Path(path)
    # utf-8-sig: Windows tooling likes to prepend a BOM; a report is not invalid because of it.
    text = file.read_text(encoding="utf-8-sig")
    if file.suffix.lower() in {".jsonl", ".ndjson"}:
        return from_nuclei_jsonl(text)
    payload = json.loads(text)
    if isinstance(payload, dict) and "site" in payload:
        return from_zap(payload)
    raise ValueError(f"{file} is neither a ZAP report (no 'site' key) nor JSONL")


def merge(scanner_outputs: Iterable[Iterable[Finding]]) -> list[Finding]:
    """Concatenate several scans, keeping first-seen order."""
    merged: list[Finding] = []
    for batch in scanner_outputs:
        merged.extend(batch)
    return merged
