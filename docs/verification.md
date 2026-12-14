# Verification transcript

Captured 14 December 2026, Windows 11, Python 3.11.16 (managed by uv), uv 0.12.5, Docker 25.0.3.
Every block is pasted from a real run, trimmed of package-hash noise. Re-run the commands in order
and this file reproduces itself; if a number changes, the file is wrong and must be regenerated.

Repository: `C:\Users\marou\Downloads\project_securas\TriageGraph` (commit `472643b`).

## 1. Environment

```
$ uv sync
Resolved 106 packages
Built triagegraph @ file:///.../TriageGraph
Installed 1 package: triagegraph==0.1.0
$ uv run python -c "import sys; print(sys.version.split()[0])"
3.11.16
```

## 2. Tests — 35, offline, no network

```
$ uv run pytest -q
...................................                                      [100%]
35 passed in 0.11s
```

| File | Tests | Proves |
|---|---|---|
| `tests/test_models.py` | 4 | ids stable and query-order independent; contracts round-trip JSON; severity ranks ordered |
| `tests/test_normalise.py` | 7 | ZAP instance expansion, risk/CWE/param/evidence mapping, Nuclei JSONL, bad-line reporting, unknown JSON refused |
| `tests/test_dedupe.py` | 7 | collapse by fingerprint, alerts sharing a plugin id stay separate, severity = max, group mapping |
| `tests/test_filters.py` | 7 | informational dropped with a reason, header families are config issues, catch-all detection, reason counts |
| `tests/test_pipeline.py` | 9 | funnel consistency, determinism, opt-in catch-all, JSON round-trip, Nuclei path |

## 3. Lint and format

```
$ uv run ruff check .
All checks passed!
$ uv run ruff format --check .
22 files already formatted
```

## 4. Machine readiness

```
$ uv run --env-file .env python scripts\doctor.py
OK   python 3.11.16 (want 3.11)
OK   running from .venv (...\.venv\Scripts\python.exe)
OK   import fastapi / uvicorn / pydantic / httpx / langgraph / langchain_core / faiss / fastmcp / pytest
OK   nuclei on PATH
OK   docker CLI
OK   docker daemon 25.0.3
OK   .env present
OK   GOOGLE_API_KEY visible to the process
OK   LLM_MODEL = gemini-3.5-flash
RESULT: ready
```

## 5. Pipeline on the real ZAP artifact

Input: `data/zap_juiceshop.json`, produced by the passive ZAP baseline against Juice Shop
(8 alert types, 33 instances, `FAIL-NEW: 0 WARN-NEW: 6 PASS: 62`).

```
$ uv run python -m triagegraph.cli data\zap_juiceshop.json
target           http://juiceshop:3000
arm              A1_deterministic
raw instances    33
unique findings  30
kept             20
dropped          10  (reduction 33.3% of unique)
soft-404 checked False
  drop reason    informational_no_action: 6
  drop reason    informational_severity: 4
  kept group     security_headers: 13
  kept group     cors: 5
  kept group     insecure_js: 2
```

Latency, 20 in-process runs: min 0.9 ms, median 1.1 ms, max 2.5 ms. Model calls, tokens, cost: 0.

## 6. The same pipeline on the committed fixture (what CI runs)

```
$ uv run python -m triagegraph.cli tests\fixtures\zap_extract.json
raw instances    4
unique findings  4
kept             3
dropped          1  (reduction 25.0% of unique)
  drop reason    informational_severity: 1
  kept group     security_headers: 3
```

## 7. Docker image

```
$ docker build -t triagegraph:0.1.0 .
$ docker images triagegraph --format '{{.Repository}}:{{.Tag}}  {{.Size}}'
triagegraph:0.1.0  1.08GB

$ docker run --rm triagegraph:0.1.0
raw instances    4
unique findings  4
kept             3
dropped          1  (reduction 25.0% of unique)

$ docker run --rm --mount type=bind,source=<repo>/data,target=/app/data,readonly \
    triagegraph:0.1.0 data/zap_juiceshop.json
raw instances    33
unique findings  30
kept             20
dropped          10
```

The image runs as uid 10001, reads its input read-only, and needs no key and no network.

## 8. What this transcript does not prove

- **No model was called.** No verdict here came from an LLM: findings stop at `needs_review`
  or `config_issue`. There is no precision/recall number anywhere in this repository.
- **No Nuclei scan.** The Nuclei parser is tested on a synthetic fixture, not on a real run.
- **Soft-404 is offline.** `metrics.soft_404_checked` is `false`; the detector is tested but no
  probe feeds it yet.
- **No API and no UI.** The only interfaces today are the CLI and `pipeline.triage()`.
- **Image size.** 1.08 GB because every declared dependency is installed (faiss, langgraph,
  fastmcp, langchain are not used by the deterministic arm yet). Trimming to `pydantic` only
  would land near 200 MB; that is a packaging task, not a claim.
