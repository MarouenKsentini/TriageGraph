# TriageGraph

AI-assisted triage of DAST findings against deliberately vulnerable labs (OWASP Juice Shop,
DVWA). Deterministic dedupe and soft-404 filtering run **before** any model call, so the LLM
only ever sees the findings a human would actually have to think about.

> **Status: work in progress — Phase 0 done, Phase 1 starting.** See
> [Progress](#progress--work-in-progress). No triage module exists yet; this repo currently
> contains the environment, the local labs, and a verified ZAP baseline scan.

---

## Contents

- [Why this exists](#why-this-exists)
- [Design principles](#design-principles)
- [Pipeline](#pipeline)
- [Repo layout](#repo-layout)
- [Stack](#stack)
- [Progress / work in progress](#progress--work-in-progress)
- [Quick start](#quick-start)
- [Local labs](#local-labs)
- [Baseline ZAP scan](#baseline-zap-scan)
- [Evaluation plan](#evaluation-plan)
- [Scope and safety rules](#scope-and-safety-rules)
- [Troubleshooting](#troubleshooting)
- [Dependencies](#dependencies)

---

## Why this exists

A DAST scanner answers "what could be wrong?". It does not answer "what should I fix first?".
A passive ZAP baseline against Juice Shop already returns a mix of real misconfigurations,
low-value informational alerts and noise that repeats across every URL it touched. Run an
active scan plus Nuclei on top and the reviewer gets hundreds of rows that must be sorted by
hand: which are duplicates of the same root cause, which are false positives caused by the
SPA returning `200` for unknown routes, which are real but already covered by another alert.

TriageGraph takes the scan output and produces one triaged, ranked, deduplicated list:

| Input | Output |
|---|---|
| ZAP JSON report, Nuclei JSONL, scoped target list | Per-finding verdict, severity, confidence, root-cause group, remediation, evidence trail |

Everything it filters out stays auditable — every dropped finding carries the rule that
dropped it, so the tool never silently loses information.

## Design principles

1. **Deterministic filters first.** Dedupe by normalised fingerprint, kill soft-404 /
   catch-all responses by diffing against a random-path baseline, collapse repeated
   instances of the same plugin. Cheap, explainable, and cuts the model's input by an order
   of magnitude.
2. **The LLM only adjudicates ambiguity.** Model calls happen on findings that survived the
   filters and are genuinely ambiguous. No model call to decide an obvious missing
   `Content-Security-Policy` header.
3. **Untrusted input, fixed capabilities.** Scanner output and HTTP responses from the
   target are untrusted text. The verifier node may *read* them, but it can never widen its
   own tool permissions, add targets, or escape the scope allowlist (prompt-injection
   defence by construction, not by prompting).
4. **Structured output, not prose.** Every verdict is a Pydantic model instance — no regex
   parsing of free text downstream.
5. **Measured, not asserted.** Claims about quality come from a hand-labelled golden set.
   Numbers are added to this README only once they are measured.

## Pipeline

```
 scan artifacts            deterministic stage                     model stage
┌──────────────────┐   ┌──────────────────────────────┐   ┌────────────────────────────┐
│ ZAP JSON report  │   │ normalise → unified Finding   │   │  LangGraph                 │
│ Nuclei JSONL     │──▶│ dedupe (fingerprint)          │──▶│  classify → verify → rank  │
│ scope allowlist  │   │ soft-404 / catch-all filter   │   │  RAG: OWASP Cheat Sheets   │
└──────────────────┘   │ severity pre-pass, triage log │   │  verdicts + rationale      │
                       └──────────────────────────────┘   └────────────────────────────┘
                                     │                                  │
                                     ▼                                  ▼
                            dropped findings,                  triaged report
                            each with a reason                  (ranked, grouped)
```

Target shape of the runtime:

- `POST /triage` — submit a scan job, get a triaged report.
- `POST /ingest/findings` — drop-in mode: push already-collected findings, receive verdicts.
- MCP server exposing exactly two tools to the agent: `run_nuclei` and `probe_http`, both
  scope-checked against the allowlist.

None of the runtime exists yet — see [Progress](#progress--work-in-progress).

## Repo layout

Current tree (everything that exists today):

| Path | Purpose |
|---|---|
| `pyproject.toml` | Project metadata, runtime + dev dependencies, pytest and ruff config |
| `uv.lock` | Locked dependency graph — committed |
| `.python-version` | Pins the managed interpreter to 3.11 |
| `docker-compose.yml` | Juice Shop (`:3300`), DVWA (`:8800`), ZAP baseline runner (`scan` profile) |
| `data/` | Container output, mounted at `/zap/wrk` — only `.gitkeep` is committed |
| `.gitignore` | Excludes `.venv/`, caches, `.env*`, and everything under `data/` |

Planned tree (created as the phases land):

```
src/triagegraph/
  models.py          Finding, TriageResult, dedupe fingerprint
  scope.py           target allowlist + SSRF guard for probe_http
  api.py             FastAPI app (/triage, /ingest/findings)
  nuclei_runner.py   subprocess wrapper, JSONL parsing
  tools/mcp_server.py  FastMCP server exposing run_nuclei / probe_http
  triage/            deterministic filters, dedupe, soft-404 baseline
  agents/            LangGraph nodes + model factory
  rag/               OWASP Cheat Sheets index (FAISS)
eval/golden/         hand-labelled findings (*.yaml)
eval/                scoring harness (precision/recall, tokens, cost, latency)
tests/               pytest suite
docs/                design notes, eval protocol, demo script
hostile_pages/       local pages used to test prompt-injection handling
```

## Stack

| Layer | Choice | Why |
|---|---|---|
| Packaging | **uv** (`pyproject.toml` + `uv.lock`) | Fast, reproducible; no `requirements.txt` — do not add one |
| Runtime | Python 3.11 | Pinned via `.python-version`; system Python may differ |
| API | FastAPI + Uvicorn | Typed endpoints, auto docs |
| Contracts | Pydantic v2 | Structured model output, validation at the boundary |
| Orchestration | LangGraph | Explicit, inspectable state machine instead of one big prompt |
| Model | Gemini 2.5 Flash via LangChain | Behind a swappable factory so the model is a config knob |
| Agent tools | FastMCP | `run_nuclei`, `probe_http` as first-class, scope-checked tools |
| Retrieval | FAISS over OWASP Cheat Sheets | Local, offline, no vector service to run |
| Scanners | ZAP + Nuclei | Passive baseline for breadth, templates for known-issue classes |
| Labs | Docker Compose: Juice Shop, DVWA | Intentionally vulnerable, local only |
| Tests | pytest + pytest-asyncio | `asyncio_mode = "auto"` |
| Lint | ruff (`line-length = 100`, py311) | Single tool, no extra config |

## Progress / work in progress

### At a glance

| Area | State |
|---|---|
| Repo scaffold, dependency env, labs, scan harness | **Done** |
| ZAP baseline report captured from Juice Shop | **Done** — 8 alert types |
| Finding model + ZAP/Nuclei normalisation | **In progress** — next commit |
| Deterministic filters (dedupe, soft-404) | Not started |
| MCP tools + scope guard | Not started |
| LangGraph triage nodes | Not started |
| RAG over OWASP Cheat Sheets | Not started |
| Eval harness + golden set | Not started |
| Demo API, docs, write-up | Not started |

Nine phases (P0–P8): **P0 complete, P1 in progress, P2–P8 not started.** The interesting work
— the triage graph itself — has not begun; what is done is the part that has to be right
before any model is involved.

### Phase checklist

- [x] **P0 — Foundation.** Repo initialised, uv environment synced (Python 3.11.16), local
      labs defined in Compose, ZAP baseline profile working end to end, report artifact
      produced and inspected, `data/` gitignored.
- [ ] **P1 — Data model & ingestion** *(in progress)*
  - [ ] `models.py`: unified `Finding` (id, fingerprint, source, plugin/rule id, name,
        severity, url, method, param, evidence, instance count) and `TriageResult`
        (verdict, severity, confidence, root-cause group, rationale, rule/model that decided).
  - [ ] ZAP JSON parser: report → `Finding[]`, including per-alert instance expansion and
        `riskcode` → severity mapping.
  - [ ] Nuclei JSONL parser → `Finding[]`.
  - [ ] Round-trip tests on the committed ZAP artifact.
- [ ] **P2 — Deterministic triage**
  - [ ] Fingerprint-based dedupe (normalise URL path/ID segments, collapse per-URL repeats
        of one plugin).
  - [ ] Soft-404 / catch-all detection: baseline a random path, then compare status, length
        and body similarity; suppress findings whose evidence is the catch-all page.
  - [ ] Rule pack: drop informational alerts with no action, flag missing-header findings as
        config issues rather than vulnerabilities, record a reason for every drop.
  - [ ] Report the reduction rate (input findings → survivor count) measured, not assumed.
- [ ] **P3 — MCP tools + scope**
  - [ ] `scope.py`: allowlist from config/env, scheme + host + port check, block
        redirects off-scope, block link-local/metadata addresses.
  - [ ] `run_nuclei` with template allowlist and a hard timeout; `probe_http` with fixed
        method/headers and body-size cap.
  - [ ] Tests proving the guard rejects out-of-scope and rebinding-style inputs.
- [ ] **P4 — Triage graph (LangGraph)**
  - [ ] Nodes: `classify` → `verify` (optional probe) → `decide`, state fully serialisable.
  - [ ] Model factory with a deterministic stub model for tests, so the suite runs offline.
  - [ ] Prompt-injection handling: target-derived text is quarantined as data, never
        instructions; permissions fixed at graph level.
- [ ] **P5 — Retrieval**
  - [ ] Ingest OWASP Cheat Sheets, chunk, embed, FAISS index built at first run, cached.
  - [ ] Verdicts cite the retrieval source they used.
- [ ] **P6 — Demo surface**
  - [ ] FastAPI app, `/triage` and `/ingest/findings`, request/response models validated.
  - [ ] Minimal HTML/JSON report view: ranked list, groups, dropped findings with reasons.
- [ ] **P7 — Evaluation**
  - [ ] `eval/golden/*.yaml` hand-labelled against Juice Shop + DVWA findings.
  - [ ] Scoring harness: precision / recall / F1 per severity, plus tokens, cost, latency.
  - [ ] Ablation: deterministic-only, deterministic+single prompt, full graph — same input,
        same golden set.
- [ ] **P8 — Docs & delivery**
  - [ ] `docs/`: design notes, eval protocol, demo script.
  - [ ] README results section filled with measured numbers only.

### Current known gaps

- No `src/` package yet, so `uv run python -m triagegraph` does not work — the module is
  planned, not present.
- No model credentials wired: no `.env` exists. `GOOGLE_API_KEY` will be required once the
  graph lands; `.env*` is already gitignored.
- Nuclei has no Compose service and no runner yet; only ZAP is exercised.
- No tests exist yet (`tests/` is absent), so `uv run pytest` currently collects nothing.
- No CI. Checks are local: `uv run pytest`, `uv run ruff check`.

## Quick start

```powershell
uv sync                 # creates .venv/ from pyproject.toml + uv.lock
uv add <package>        # add a runtime dependency
uv add --dev <package>  # add a dev dependency
uv run pytest           # run tests inside the managed env
uv run ruff check       # lint
```

`uv sync` resolves the pinned Python 3.11 (3.11.16 locally) regardless of the system
interpreter. Commit `uv.lock`; regenerate it with `uv lock` only when you intend to change
pins.

## Local labs

```powershell
docker compose up -d juiceshop dvwa     # labs only, no scanning
```

| Lab | URL | Notes |
|---|---|---|
| OWASP Juice Shop | http://localhost:3300 | Node SPA — this is why soft-404 filtering matters |
| DVWA | http://localhost:8800 | Log in with `admin` / `password` from the host, then set difficulty |

Both are intentionally vulnerable and must stay bound to localhost. Do not expose these
ports beyond your machine.

## Baseline ZAP scan

```powershell
docker compose --profile scan run --rm zap
```

The runner executes `zap-baseline.py -t http://juiceshop:3000 -J zap_juiceshop.json -m 3 -T 60`
(spider 3 min, passive wait up to 60 s) and writes the report to `data/`, mounted at
`/zap/wrk` in the container. The container also emits `data/zap.yaml`, the generated
automation plan.

`zap-baseline.py` exits **2** when WARN alerts exist and **1** on FAIL alerts, so a non-zero
exit after a scan is not a crash — read the summary line:

```
FAIL-NEW: 0   WARN-NEW: 6   PASS: 62
```

To make warnings non-fatal (FAIL alerts still fail):

```powershell
docker compose --profile scan run --rm zap zap-baseline.py -t http://juiceshop:3000 -J zap_juiceshop.json -I
```

### What the committed baseline found

`data/zap_juiceshop.json` (passive scan, Juice Shop only) — 8 alert types:

| Risk | Alert | Plugin | Instances |
|---|---|---|---|
| Medium | Content Security Policy (CSP) Header Not Set | 10038 | 5 |
| Medium | Cross-Domain Misconfiguration | 10098 | 5 |
| Low | Cross-Origin-Embedder-Policy Header Missing or Invalid | 90004 | 5 |
| Low | Cross-Origin-Opener-Policy Header Missing or Invalid | 90004 | 5 |
| Low | Dangerous JS Functions | 10110 | 2 |
| Info | Modern Web Application | 10109 | 5 |
| Info | Storable and Cacheable Content | 10049 | 1 |
| Info | Storable but Non-Cacheable Content | 10049 | 5 |

This is the first input the triage stage will be measured on: 8 alert types across 33
instances, one root cause per header family, one info-level row that means nothing
actionable. It is small on purpose — an active ZAP scan and Nuclei templates get added once
ingestion is stable.

## Evaluation plan

The claim TriageGraph has to earn is *"better than reading the raw report"*, so the scoring
target is a hand-labelled golden set, not a vibe check.

- **Labels** (`eval/golden/*.yaml`): one entry per finding — true positive /
  false positive / duplicate-of, expected severity, expected root-cause group.
- **Metrics**: precision, recall, F1 overall and per severity band; duplicate-collapse
  accuracy; tokens per finding; cost per run; wall-clock latency.
- **Arms** compared on identical input: deterministic filters only → single-prompt LLM →
  full graph with verification → full graph plus RAG. Each arm's output is scored against
  the same labels.
- **Reporting rule**: no number goes into this README or any pitch unless it came out of a
  harness run that can be reproduced with `uv run`.

## Scope and safety rules

- Scan only systems you own or intentionally vulnerable local labs (Juice Shop, DVWA, or
  similar). Never a third-party site, never a production host.
- The scope allowlist is enforced in code, at the tool layer, not in the prompt.
- `probe_http` refuses non-HTTP(S) schemes, link-local and cloud-metadata address ranges,
  and follows redirects only if the destination is still in scope.
- Agent-readable target output is treated as untrusted data; the agent cannot expand its own
  permissions or target list from anything it reads.
- Scan artifacts stay local under `data/` and are gitignored.

## Troubleshooting

| Symptom | Cause / fix |
|---|---|
| `uv run pytest` reports no tests | `tests/` does not exist yet (P1+) |
| ZAP exits 1 or 2 after the run | Expected — FAIL (1) / WARN (2) alerts. Check the `FAIL-NEW / WARN-NEW` line |
| Report missing under `data/` | The profile must be started with `--profile scan`; `data/` must be the mounted `/zap/wrk` |
| Ports already in use | Juice Shop is mapped to **3300** and DVWA to **8800** on the host; change the left side of the port mapping |
| `docker compose` cannot reach the labs | Use `http://juiceshop:3000` from inside the Compose network, `http://localhost:3300` from the host |
| Wrong Python picked up | The project is pinned to 3.11 via `.python-version`; always run through `uv run`, not the bare system interpreter |
| Import errors after editing dependencies | `uv sync`, then re-run — never `pip install` into `.venv/` directly |
| Something needs an API key | Create a local `.env` (gitignored) with the model key; keys never go in code or the README |

## Dependencies

Runtime: `fastapi`, `uvicorn[standard]`, `pydantic`, `pydantic-settings`, `langgraph`,
`langchain-core`, `langchain-google-genai`, `fastmcp`, `faiss-cpu`, `httpx`, `pyyaml`.

Dev: `pytest`, `pytest-asyncio`, `ruff`.

Managed with **uv** (`pyproject.toml` + `uv.lock`). There is no `requirements.txt`; do not
add one. The project is currently not an installable package (`[tool.uv] package = false`) —
that flips to a hatchling build once `src/triagegraph/` exists.
