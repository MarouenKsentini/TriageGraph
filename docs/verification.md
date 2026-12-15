# Verification transcript

Captured 15 December 2026, Windows 11, Python 3.11.16 (managed by uv), uv 0.12.5.
Every block is pasted from a real run, trimmed of package-hash noise. Re-run the commands in
order and this file reproduces itself; if a number changes, regenerate it.

Repository: `C:\Users\marou\Downloads\project_securas\TriageGraph`.

## 1. Environment

```
$ uv run python --version
3.11.16
$ uv lock --check
(exit 0, silent)
```

## 2. Tests — 89, offline, no network/Docker/API key

```
$ uv run pytest -q
........................................................................ [ 80%]
.................                                                        [100%]
89 passed in 4.46s
```

| Area | Test files prove |
|---|---|
| Contracts & deterministic | `test_models.py`, `test_normalise.py`, `test_dedupe.py`, `test_filters.py`, `test_pipeline.py` — stable ids, ZAP/Nuclei parsing, fingerprint collapse, rule-pack reason codes, funnel consistency, determinism, opt-in catch-all |
| Tools & safety | `test_scope.py`, `test_http_probe.py`, `test_nuclei_runner.py`, `test_mcp_server.py` — scheme/userinfo/host/port/metadata/rebinding/redirect guards, bounded MockTransport probe, fake-runner Nuclei allowlist/timeout, exactly two MCP tools |
| Agents & RAG | `test_rag.py`, `test_injection.py` — corpus/index build, threshold refusal, citation membership, hostile-page escaping, fixed permissions/scope, fabricated-citation refusal, bounded retest, LangGraph arm offline |
| API & contract | `test_api.py`, `test_report_adapter.py` — health, 403/422/409, job lifecycle, cancel, failed-stage recording, report formats, ingest verdicts, `cyberscan.findings/1` payload |
| Evaluation | `test_eval.py` — toy confusion matrix, golden loading, five arms, gate pass/fail |

## 3. Lint and format

```
$ uv run ruff check .
All checks passed!
$ uv run ruff format --check .
59 files already formatted
```

## 4. CLI on the committed fixtures (what CI runs)

```
$ uv run python -m triagegraph.cli tests\fixtures\zap_extract.json
target           http://juiceshop:3000
arm              A1_deterministic
raw instances    4
unique findings  4
kept             3
dropped          1  (reduction 25.0% of unique)
soft-404 checked False
  drop reason    informational_severity: 1
  kept group     security_headers: 3

$ uv run python -m triagegraph.cli tests\fixtures\nuclei_extract.jsonl
target           http://juiceshop:3000/api/ftp
arm              A1_deterministic
raw instances    2
unique findings  2
kept             1
dropped          1  (reduction 50.0% of unique)
soft-404 checked False
  drop reason    informational_severity: 1
  kept group     exposure: 1
```

## 5. RAG index build

```
$ uv run python -m triagegraph.rag.build_index
indexed 16 chunks -> index\cheatsheets
```

## 6. Evaluation gate and full table

```
$ uv run python -m eval.run_eval --arm A1_deterministic --gate 0.80 --no-write --runs 1
...
GATE OK: all selected arms have precision >= 0.8

$ uv run python -m eval.run_eval --runs 3
```

Writes `docs/results.md`; the measured summary is:

| Arm | Precision | Recall | F1 | Kept | Dropped | Model calls | p50 latency (ms) |
|---|---|---|---|---|---|---|---|
| `A0_raw` | 0.667 | 1.000 | 0.800 | 6 | 0 | 0 | 0.12 |
| `A1_deterministic` | 1.000 | 1.000 | 1.000 | 4 | 2 | 0 | 0.10 |
| `A2_verifier` | 1.000 | 1.000 | 1.000 | 4 | 2 | 1 | 4.60 |
| `A3_full` | 1.000 | 1.000 | 1.000 | 4 | 2 | 1 | 5.34 |
| `B1_single_prompt` | 1.000 | 1.000 | 1.000 | 6 | 0 | 2 | 0.29 |

Golden set: 6 labelled findings across the committed ZAP and Nuclei extracts; 0 exclusions.
LLM arms use the offline deterministic `StubModel`; tokens/cost are 0 for the stub.

## 7. What this transcript does not prove

- **No real LLM call.** `StubModel` is deterministic keyword logic. A Gemini run
  (`TRIAGEGRAPH_MODEL=gemini` + `GOOGLE_API_KEY`, `LLM_MODEL=gemini-3.5-flash`) is supported
  by the factory but is not claimed here until run and recorded.
- **No live Nuclei/Docker scan in this transcript.** The Nuclei runner and HTTP probe are
  covered by fake-runner/MockTransport tests; `scripts\up.ps1`, ZAP baseline and live API
  scans require Docker Desktop, labs, and `nuclei` on PATH. See `docs/demo.md`.
- **Soft-404 is wired only in the live API path.** Offline CLI/eval runs explicitly report
  `soft_404_checked = false`.
- **Golden set is small** (6 findings from fixture extracts), not live-scan labels.
