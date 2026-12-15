# CyberScan integration contract (proposed)

This is the payload TriageGraph proposes for integration with CyberScan's findings
module. It is **not** a claimed copy of CyberScan's private schema; aligning field names
is a one-function change in `src/triagegraph/cyberscan/adapter.py`.

## Mode A — wrap the scanner: `POST /scans?mode=<arm>`

Request:

```json
{"target": "http://localhost:3300"}
```

Response `202`:

```json
{"scan_id": "<12 hex chars>", "status": "queued"}
```

- `GET /scans/{id}` → `status` (`queued|running|done|failed|cancelled`), `stage`, `progress`,
  `error`.
- `GET /scans/{id}/report?format=json|md|html` → full report (409 before done).
- `POST /scans/{id}/cancel` → 202 `status=cancelled` (409 if already done/failed).
- Out-of-scope target → 403 at submission. Second in-flight scan for same target → 409.
- Arms: `A0_raw`, `A1_deterministic`, `A2_verifier`, `A3_full`, `B1_single_prompt`.

## Mode B — drop-in ingest: `POST /ingest/findings`

Request schema `triagegraph.ingest/1`:

```json
{
  "schema": "triagegraph.ingest/1",
  "target": "http://localhost:3300",
  "findings": [
    {
      "scanner": "nuclei",
      "rule_id": "exposed-panels",
      "name": "Publicly accessible panel",
      "severity": "medium",
      "cwe": "CWE-200",
      "matched_at": "http://localhost:3300/api/ftp",
      "param": null,
      "evidence": "ftp-panel",
      "request": null,
      "response": null
    }
  ]
}
```

Response `200`:

```json
{
  "scan_id": "...",
  "status": "done",
  "schema": "triagegraph.triage/1",
  "report": { "...": "full Report JSON (metrics, findings, dropped)" },
  "platform": { "...": "cyberscan.findings/1 payload" }
}
```

The target and every `matched_at` URL are scope-checked (403 on violation). Missing
finding ids are derived with the same stable `finding_id()` rule as scanner ingestion.

## Outbound payload: `cyberscan.findings/1`

`to_platform_payload(report, scan_id=...)` produces:

| Field | Content |
|---|---|
| `schema` | `cyberscan.findings/1` |
| `asset.url` | report target |
| `scan` | id, mode, started_at, model_calls, tokens, cost_usd |
| `summary` | raw, unique, kept, dropped, reduction_rate, dropped_by_reason, groups, soft_404_checked |
| `findings[]` | id, title, severity, cwe, url, evidence, verdict, category, confidence, root_cause_group, occurrences, rationale, decided_by, sources, remediation |
| `dropped[]` | finding_id, name, matched_at, reason |

## Field mapping

| Contract field | Nuclei source | ZAP source |
|---|---|---|
| `rule_id` | `template-id` | `pluginid` prefixed `zap-` |
| `name` | `info.name` | `alert` |
| `severity` | `info.severity` | `riskcode` (0–4) |
| `cwe` | `info.classification.cwe-id` | `cweid` as `CWE-n` |
| `matched_at` | `matched-at` or `host` | instance `uri` |
| `param` | `matcher-name` fallback | instance `param` |
| `evidence` | `extracted-results` / matcher | instance `evidence` |
| `request` / `response` | Nuclei JSONL fields when present | full report message fields when present |

Contract test: `tests/test_report_adapter.py` round-trips the adapter payload through JSON
and checks schema/asset/scan/summary/findings/dropped fields.
