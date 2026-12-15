# TriageGraph

AI-assisted triage of DAST findings against deliberately vulnerable labs (OWASP Juice Shop,
DVWA). Deterministic dedupe and soft-404 filtering run **before** any model call, so the LLM
only ever sees the findings a human would actually have to think about.

**Status: P0–P8 implemented.** The deterministic arm, LangGraph verifier with fixed
permissions and grounded retrieval, FastAPI scan/ingest API, report views, CyberScan
payload adapter, MCP tools, golden eval harness and docs are all in this repo. The
recorded evaluation currently uses the offline deterministic `StubModel`; a real Gemini
run is a config switch and is listed under Roadmap until measured.

---

## Contents

- [Why this exists](#why-this-exists)
- [Design principles](#design-principles)
- [Pipeline](#pipeline)
- [Repo layout](#repo-layout)
- [Stack](#stack)
- [Quick start](#quick-start)
- [CLI](#cli)
- [API](#api)
- [MCP tools and scope guard](#mcp-tools-and-scope-guard)
- [Retrieval (RAG)](#retrieval-rag)
- [Evaluation and measured results](#evaluation-and-measured-results)
- [Tests and CI](#tests-and-ci)
- [Local labs and ZAP baseline](#local-labs-and-zap-baseline)
- [Environment setup](#environment-setup)
- [Docker](#docker)
- [Scope and safety rules](#scope-and-safety-rules)
- [Limits and roadmap](#limits-and-roadmap)
- [Troubleshooting](#troubleshooting)

---

## Why this exists

A DAST scanner answers "what could be wrong?". It does not answer "what should I fix first?".
A passive ZAP baseline against Juice Shop already returns a mix of real misconfigurations,
low-value informational alerts and noise that repeats across every URL it touched. Run an
active scan plus Nuclei on top and the reviewer gets hundreds of rows that must be sorted by
hand: duplicates of the same root cause, false positives from the SPA returning `200` for
unknown routes, and real alerts already covered elsewhere.

TriageGraph takes scanner output and produces one triaged, ranked, deduplicated report:

| Input | Output |
|---|---|
| ZAP JSON report, Nuclei JSONL, scoped target list, or `POST /ingest/findings` | Per-finding verdict, severity, confidence, root-cause group, rationale, citations, remediation, evidence trail |

Everything it filters out stays auditable — every dropped finding carries the rule that
dropped it, so the tool never silently loses information.

## Design principles

1. **Deterministic filters first.** Dedupe by normalised fingerprint, collapse repeated
   instances of the same plugin, and apply the rule pack before any model call. Cheap,
   explainable, reproducible.
2. **The LLM only adjudicates ambiguity.** Config issues and informational rows are decided
   by rules; only `needs_review` findings enter the verifier graph.
3. **Untrusted input, fixed capabilities.** Scanner output and HTTP responses are untrusted
   text. Finding fields are JSON-encoded/escaped inside explicit data delimiters; the
   verifier's permissions (`probe_http` only) and scope allowlist are fixed in code and
   cannot be widened by anything the model reads.
4. **Structured output, not prose.** Every verdict is a Pydantic model instance — no regex
   parsing of free text downstream. Invalid model output falls back to `needs_review`.
5. **Grounded citations, explicit refusal.** Retrieval uses a local FAISS index over OWASP
   Cheat Sheet excerpts. Citations are filtered against retrieved sources; fabricated
   citations are discarded, and no hit above threshold means remediation is withheld.
6. **Measured, not asserted.** Quality claims come from a hand-labelled golden set in
   `eval/golden/*.yaml`; numbers go into `docs/results.md` and this README only after a
   reproducible harness run.

## Pipeline

```
 scanner artifacts / POST /ingest/findings
        │
        ▼
 ┌──────────────────────────────┐    ┌─────────────────────────────────────────────┐
 │ normalise → unified Finding  │    │ LangGraph: classify → verify → (retest once) │
 │ dedupe (fingerprint)         │───▶│            → decide                         │
 │ rule pack, reason codes      │    │  verifier: Pydantic VerifierOutput           │
 │ soft-404 filter (live API)   │    │  RAG: local OWASP Cheat Sheet excerpts       │
 └──────────────────────────────┘    └─────────────────────────────────────────────┘
        │                                              │
        ▼                                              ▼
 dropped findings with reason code            ranked report (JSON / Markdown / HTML)
                                               + cyberscan.findings/1 adapter
```

A0_raw has no triage; A1_deterministic is the rule-pack floor; A2_verifier adds the
LangGraph verifier without retrieval; A3_full adds grounded Cheat Sheet retrieval;
B1_single_prompt sends one batch prompt with no tools or graph.

## Repo layout

| Path | Purpose |
|---|---|
| `pyproject.toml` | Project metadata, runtime + dev deps, hatchling src layout, pytest/ruff config |
| `uv.lock` | Locked dependency graph — committed |
| `.python-version` | Pins the managed interpreter to 3.11 |
| `src/triagegraph/models.py` | Pydantic contracts: `Finding`, `TriageResult`, `Metrics`, `Report`, stable `finding_id()` |
| `src/triagegraph/triage/` | `normalise.py` (ZAP + Nuclei ingestion), `dedupe.py` (fingerprint/root-cause groups), `filters.py` (rule pack, soft-404 `is_catch_all`) |
| `src/triagegraph/pipeline.py` | Deterministic arm: `triage()`, `run_scan()`, `funnel_lines()`, `group_of()` |
| `src/triagegraph/cli.py` | `python -m triagegraph.cli ARTIFACT [--json] [--out PATH] [--mode NAME]` |
| `src/triagegraph/scope.py` | Target allowlist, scheme/port/userinfo checks, metadata/link-local block, DNS rebinding guard, redirect check |
| `src/triagegraph/tools/` | `http_probe.py` (bounded probe), `nuclei_runner.py` (allowlisted templates + timeout), `mcp_server.py` (FastMCP: `run_nuclei`, `probe_http`) |
| `src/triagegraph/agents/` | `model_factory.py` (offline `StubModel` / Gemini adapter), `verifier.py` (structured verdict, fixed permissions, citations), `graph.py` (LangGraph), `arms.py` (A0/A1/A2/A3/B1) |
| `src/triagegraph/rag/` | `corpus/*.md` (local OWASP Cheat Sheet excerpts), `build_index.py` (FAISS), `store.py` (thresholded search + citation membership) |
| `src/triagegraph/api.py` | FastAPI app: `/scans`, `/scans/{id}`, `/scans/{id}/report`, `/scans/{id}/cancel`, `/ingest/findings`, `/health`, `/healthz`; job store in `jobs.py` |
| `src/triagegraph/report/view.py` | Ranked Markdown and self-contained HTML report views |
| `src/triagegraph/cyberscan/adapter.py` | Proposed `cyberscan.findings/1` payload adapter |
| `tests/` | 89 offline tests (~4 s) + committed ZAP/Nuclei fixtures |
| `eval/` | `golden/*.yaml`, `metrics.py`, `arms.py`, `run_eval.py`; results in `docs/results.md` |
| `docs/` | `notes.md` (decisions/limits), `results.md` (generated), `cyberscan-contract.md`, `demo.md`, `verification.md` |
| `hostile_pages/` | Prompt-injection HTML fixtures |
| `scripts/` | `doctor.py`, `up.ps1`, `scan.ps1`, `test.ps1`, `demo.ps1`, `task.ps1`, `bootstrap.ps1` |
| `docker-compose.yml` | Juice Shop (`:3300`), DVWA (`:8800`), ZAP baseline runner (`scan` profile), CLI (`cli` profile) |
| `data/` | Runtime artifacts — gitignored, only `.gitkeep` committed |
| `index/` | Rebuilt FAISS index — gitignored |

## Stack

| Layer | Choice | Why |
|---|---|---|
| Packaging | **uv** (`pyproject.toml` + `uv.lock`) | Fast, reproducible; no `requirements.txt` |
| Runtime | Python 3.11 | Pinned via `.python-version`; system Python may differ |
| API | FastAPI + Uvicorn | Typed endpoints, auto docs |
| Contracts | Pydantic v2 | Structured model output, validation at the boundary |
| Orchestration | LangGraph | Explicit, inspectable state machine |
| Model | `StubModel` by default; Gemini 3.5 Flash via LangChain when configured | Offline tests/eval need no network; model id is config (`LLM_MODEL`) |
| Agent tools | FastMCP | Exactly two scope-checked tools: `run_nuclei`, `probe_http` |
| Retrieval | FAISS + local Markdown corpus | Offline, deterministic hashed embeddings, no vector service |
| Scanners | ZAP + Nuclei | Passive baseline + allowlisted templates |
| Labs | Docker Compose: Juice Shop, DVWA | Intentionally vulnerable, local only |
| Tests | pytest + pytest-asyncio | `asyncio_mode = "auto"` |
| Lint | ruff (`line-length = 100`, py311) | Single tool, no extra config |

## Quick start

Run from `TriageGraph/` in PowerShell:

```powershell
uv sync                              # .venv from pyproject.toml + uv.lock (Python 3.11 pinned)
uv run pytest -q                     # 89 offline tests, ~4 s
uv run ruff check .                  # lint
uv run ruff format --check .         # formatting gate
uv run python -m eval.run_eval       # five arms, writes docs/results.md (~seconds)
.\scripts\task.ps1 test              # doctor + ruff + format + pytest + eval gate
```

`uv sync` resolves the pinned Python 3.11 regardless of the system interpreter. Commit
`uv.lock`; regenerate with `uv lock` only when changing pins. Do not add `requirements.txt`,
use a `Makefile` (use `scripts\task.ps1`), or install with `pip` into `.venv`.

## CLI

```powershell
# human-readable funnel (ZAP JSON or Nuclei JSONL; dispatch is by extension/key)
uv run python -m triagegraph.cli tests\fixtures\zap_extract.json
uv run python -m triagegraph.cli tests\fixtures\nuclei_extract.jsonl

# full report JSON to file, with an arm label recorded
uv run python -m triagegraph.cli data\zap_juiceshop.json --json --out data\report.json
uv run python -m triagegraph.cli data\nuclei.jsonl --mode A1_deterministic
```

Offline CLI runs report `soft_404_checked = false` unless baseline/probes are supplied
programmatically.

## API

```powershell
uv run --env-file .env uvicorn triagegraph.api:app --port 8000
```

| Endpoint | Behavior |
|---|---|
| `GET /health`, `GET /healthz` | `{"ok": true, "version": ..., "tools": "local", "nuclei": bool}` |
| `POST /scans?mode=<arm>` | Body `{"target": "http://localhost:3300"}`; scope-validated (403), one in-flight scan per target (409), returns `202 {"scan_id", "status": "queued"}` |
| `GET /scans/{id}` | `status` (`queued|running|done|failed|cancelled`), `stage`, `progress`, `error` |
| `GET /scans/{id}/report?format=json\|md\|html` | Full report; 409 until done/failed |
| `POST /scans/{id}/cancel` | `202` cancelled while queued/running; 409 if already terminal |
| `POST /ingest/findings?mode=A3_full` | Drop-in mode: accepts `triagegraph.ingest/1` findings, returns `scan_id`, full `report`, and proposed `platform` payload (`cyberscan.findings/1`) |

Live `POST /scans` runs allowlisted Nuclei templates, captures soft-404 baselines with the
scope-checked probe (best effort), and triages with the chosen arm. A failed/cancelled job
records the stage where it died. `scripts\scan.ps1` and `scripts\demo.ps1` wrap this flow;
see [docs/cyberscan-contract.md](docs/cyberscan-contract.md) and [docs/demo.md](docs/demo.md).

Request example:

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
      "matched_at": "http://localhost:3300/api/ftp",
      "evidence": "ftp-panel"
    }
  ]
}
```

## MCP tools and scope guard

`src/triagegraph/tools/mcp_server.py` builds a FastMCP server exposing **exactly two**
tools, both captured against a fixed `Scope`:

- `run_nuclei(target, templates=None, timeout=60)` — template allowlist
  (`exposed-panels`, `tech-detect`, `http-missing-security-headers`, `ssl-dns-names`),
  hard timeout, parsed `Finding[]` (never a raw stdout dump).
- `probe_http(url, method="GET")` — fixed headers, bounded redirects/body size, truncated
  snippet and body hash. Only `GET`/`HEAD`.

`Scope.from_env()` reads `ALLOWED_HOSTS` (default `localhost,juiceshop,dvwa`) and
`ALLOWED_PORTS` (default `80,443,3000,3300,8000,8080,8800`). It rejects non-HTTP(S)
schemes, userinfo, off-allowlist hosts/ports, metadata/link-local/unspecified addresses,
and DNS answers resolving to blocked addresses; every redirect is re-validated.

## Retrieval (RAG)

```powershell
uv run python -m triagegraph.rag.build_index   # writes index/cheatsheets/ (gitignored)
```

The corpus lives in `src/triagegraph/rag/corpus/` (short local OWASP Cheat Sheet excerpts
with source URLs). Embeddings are deterministic hashed token vectors (dim 256) in a FAISS
inner-product index. `CheatSheetStore.search()` applies a similarity threshold (0.20) and
returns `[]` below it; `valid_citations()` keeps only citations present in the retrieved
set. `CheatSheetStore.load()` builds in memory if the index has not been built.

## Evaluation and measured results

```powershell
uv run python -m eval.run_eval --runs 3              # all five arms -> docs/results.md
uv run python -m eval.run_eval --arm A1_deterministic --gate 0.80 --no-write
```

Golden labels live in `eval/golden/*.yaml` (6 unique findings across the committed ZAP and
Nuclei fixture extracts; all scored, 0 exclusions). The harness runs each arm on the same
inputs, scores precision/recall/F1 (overall + per severity), and records kept/dropped counts,
model calls, tokens, cost and wall-clock latency. The latest generated table is
[docs/results.md](docs/results.md).

Measured summary from the last `--runs 3` run (2026-12-15, offline `StubModel` for LLM arms):

| Arm | Precision | Recall | F1 | Kept | Dropped | Model calls | p50 latency (ms) |
|---|---|---|---|---|---|---|---|
| `A0_raw` | 0.667 | 1.000 | 0.800 | 6 | 0 | 0 | 0.12 |
| `A1_deterministic` | 1.000 | 1.000 | 1.000 | 4 | 2 | 0 | 0.10 |
| `A2_verifier` | 1.000 | 1.000 | 1.000 | 4 | 2 | 1 | 4.60 |
| `A3_full` | 1.000 | 1.000 | 1.000 | 4 | 2 | 1 | 5.34 |
| `B1_single_prompt` | 1.000 | 1.000 | 1.000 | 6 | 0 | 2 | 0.29 |

Read these honestly:

- The golden set is small (6 findings from two committed fixture extracts), not a live scan.
- `StubModel` is a deterministic keyword stub, not an LLM. Tokens and cost are 0 for the
  stub; real Gemini numbers are **n/a until run** (`TRIAGEGRAPH_MODEL=gemini` +
  `GOOGLE_API_KEY`). `B1_single_prompt` keeps all 6 findings but marks informational ones
  non-actionable; that is why its predicted-positive precision matches A1 here.
- Latency is wall-clock on this Windows machine and varies between runs; see
  [docs/results.md](docs/results.md) for min/max and per-severity rows.
- `A0_raw` keeps informational rows too, hence lower precision; the deterministic arm is
  the reproducible floor. `A2`/`A3` invoke the verifier only on the 1 ambiguous kept
  finding (`exposed-panels`); `A3` grounds its verdict in the retrieved Cheat Sheet source.

## Tests and CI

```powershell
uv run pytest -q                              # 89 tests, offline, ~4 s
uv run pytest tests/test_pipeline.py -q       # one file
uv run pytest tests/test_api.py::test_health_endpoints -q   # one test
uv run ruff check .
uv run ruff format --check .
```

Test files cover contracts, normalisation, dedupe, filters, pipeline determinism, scope
guard, HTTP probe (MockTransport), Nuclei runner (fake runner), MCP tool contract, RAG
index/citations, prompt-injection/permission invariants, graph retest bound, API lifecycle
and ingest, adapter/report views, and eval metrics/gate. No network, Docker, or API key is
needed. `.github/workflows/ci.yml` runs `uv sync --frozen`, ruff check, ruff format check,
pytest, CLI on fixture, and the A1 eval gate (precision >= 0.80). `scripts/test.ps1` also
runs `doctor.py`, which checks the local machine (Docker daemon, nuclei, `.env`, key).

## Local labs and ZAP baseline

```powershell
.\scripts\task.ps1 up                       # Juice Shop :3300, DVWA :8800
docker compose --profile scan run --rm zap  # regenerate data\zap_juiceshop.json
```

- Juice Shop: `http://localhost:3300` (container `juiceshop:3000`, Node SPA).
- DVWA: `http://localhost:8800` (container `dvwa:80`; log in `admin`/`password`; open
  `/setup.php` once and click "Create / Reset Database").
- Both are intentionally vulnerable and must stay bound to localhost.
- `zap-baseline.py` exits **2** with WARN alerts and **1** with FAIL alerts — non-zero is
  expected; read the `FAIL-NEW / WARN-NEW` summary line. Reports land in `data/` (gitignored;
  committed test fixtures are under `tests/fixtures/`).

## Environment setup

Run in PowerShell from `TriageGraph/`. Each step proves the previous one; do them in order.

1. **Tools:** `uv` (>= 0.12), Python 3.11 via uv (not python.org), git, Docker Desktop,
   Go only if installing Nuclei, Nuclei 3.x. No `make`, `jq`, `pip`, or `venv` needed.
2. **Pin interpreter:** `uv python install 3.11` then `uv python pin 3.11`
   (`.python-version` must contain exactly `3.11`).
3. **Environment:** `uv sync`. Variants: `uv sync --frozen` (reproduce lock, no resolve),
   `uv sync --no-dev` (Docker), `uv add <pkg>`, `uv add --dev <pkg>`. Never
   `python -m venv .venv`, `pip install`, or `Activate.ps1`.
4. **Prove it:** `uv run python --version` → 3.11.x from `.venv\Scripts\`; bare `python`
   may still be 3.13 and is ignored by this project. `uv lock --check` must exit 0.
5. **Doctor:** `uv run --env-file .env python scripts\doctor.py` → `RESULT: ready`.
   Checks interpreter, `.venv`, imports, nuclei, docker CLI/daemon, `.env`, `GOOGLE_API_KEY`,
   `LLM_MODEL`.
6. **`.env`:** `Copy-Item .env.example .env` if missing, fill `GOOGLE_API_KEY` bare (no
   quotes/spaces), `ALLOWED_HOSTS`, `LLM_MODEL=gemini-3.5-flash`,
   `LLM_MAX_OUTPUT_TOKENS=1200`, `MAX_CONCURRENCY=4`. `--env-file` loads keys for one
   process only; never `setx`, never commit `.env`. Write ASCII: PowerShell 5.1
   `Set-Content -Encoding utf8` adds a BOM that breaks parsing. `python-dotenv` is not a
   dependency; only `uv run --env-file .env ...` sees the file.

From-zero rebuild proof:

```powershell
uv lock --check
Remove-Item -Recurse -Force .venv
uv sync --frozen
uv run pytest -q
```

## Docker

The image runs the deterministic CLI only: no lab, no key, no network at run time.

```powershell
docker build -t triagegraph:0.1.0 .

# committed fixture, no mount
docker run --rm triagegraph:0.1.0 tests/fixtures/zap_extract.json

# real artifact from data\ (read-only mount)
docker run --rm --mount "type=bind,source=$((Resolve-Path data).Path),target=/app/data,readonly" `
  triagegraph:0.1.0 data/zap_juiceshop.json

# or through compose, same mount declared
docker compose --profile cli run --rm triage
```

The container runs as uid 10001, honours `.dockerignore`, and writes nothing to the mounted
folder. `docs/verification.md` holds a captured command transcript.

## Scope and safety rules

- Scan only systems you own or intentionally vulnerable local labs (Juice Shop, DVWA).
  Never a third-party site, never a production host.
- The scope allowlist is enforced in code, at the tool layer, not in the prompt.
- `probe_http` refuses non-HTTP(S) schemes, userinfo, disallowed ports, link-local and
  cloud-metadata ranges, and follows redirects only when the destination remains in scope.
- Agent-readable target output is untrusted data; the agent cannot expand its own
  permissions or target list from anything it reads.
- Scan artifacts stay local under `data/` and are gitignored; keys never go in code, the
  README, or git.

## Limits and roadmap

**Limits**

- Golden set: 6 hand-labelled unique findings from committed fixtures (ZAP extract and
  Nuclei sample), not live scans. Labels are binary actionable/non-actionable.
- Evaluation results are the offline `StubModel`; no real LLM quality, token or cost claim
  is made yet.
- CI runs offline with fake Nuclei runner/MockTransport; live Docker labs and a real
  Gemini run must be executed manually.
- `cyberscan.findings/1` is a proposed schema, not a known CyberScan internal contract.

**Roadmap**

- Run and record a real Gemini `A2_verifier` / `A3_full` / `B1_single_prompt` evaluation
  and add tokens/cost/spread to `docs/results.md`.
- Expand golden labels with live Juice Shop/DVWA scans and false-positive cases.
- Align adapter field names with CyberScan's real schema.
- Platform variant: PostgreSQL, JWT/OAuth2 + RBAC, hash-chained audit log, segmented Docker
  networks, Nginx TLS, Vault, Keycloak OIDC.

## Troubleshooting

| Symptom | Cause / fix |
|---|---|
| Wrong Python / imports fail | Run through `uv run`, never bare `python`; `uv sync` after dependency edits; never `pip install` into `.venv` |
| `uv lock --check` fails | Lock stale relative to `pyproject.toml`: run `uv lock`, commit `uv.lock`, retry `uv sync --frozen` |
| ZAP exits 1 or 2 | Expected for FAIL/WARN alerts; check `FAIL-NEW / WARN-NEW` summary |
| Report missing in `data/` | Start scan with `--profile scan`; `data/` must be mounted at `/zap/wrk` |
| Ports in use | Juice Shop host port 3300, DVWA host port 8800; change the left side of mappings |
| Compose cannot reach labs | Use `http://juiceshop:3000` inside Compose, `http://localhost:3300` from host |
| `.env` parse warning / variable is `None` | File was written with UTF-8 BOM (PowerShell 5.1); rewrite with `-Encoding ascii` |
| Model returns `404 ... no longer available` | `LLM_MODEL` is retired (`gemini-2.5-flash`); use `gemini-3.5-flash` or `gemini-3.5-flash-lite` |
| Model returns `401 / API key not valid` | Key has quotes/trailing space or was rotated; value must be bare |
| Key visible in `doctor.py`? | Load with `uv run --env-file .env ...`; bare processes do not read `.env` |
| API scan fails at `nuclei` | `nuclei` not on PATH or target unresolved; `scripts\doctor.py` reports which layer |
| `npm`/`make` commands in old guides | Ignore them; this repo uses `uv run` and `scripts\task.ps1` |
