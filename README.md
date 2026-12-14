# TriageGraph

AI-assisted triage of DAST findings against deliberately vulnerable labs (OWASP Juice Shop,
DVWA). Deterministic dedupe and soft-404 filtering run **before** any model call, so the LLM
only ever sees the findings a human would actually have to think about.

> **Status: work in progress — Phase 0 done, Phase 1 starting.** See
> [Progress](#progress-work-in-progress). No triage module exists yet; this repo currently
> contains the environment, the local labs, and a verified ZAP baseline scan.

---

## Contents

- [Why this exists](#why-this-exists)
- [Design principles](#design-principles)
- [Pipeline](#pipeline)
- [Repo layout](#repo-layout)
- [Stack](#stack)
- [Progress: work in progress](#progress-work-in-progress)
- [Environment setup: verify the tools, create the uv env](#environment-setup-verify-the-tools-create-the-uv-env)
- [Quick start](#quick-start-daily-commands)
- [Local labs](#local-labs)
- [Baseline ZAP scan](#baseline-zap-scan)
- [Results (measured)](#results-measured)
- [How to test](#how-to-test)
- [Docker](#docker)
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

None of the model stage or the runtime exists yet — see [Progress](#progress-work-in-progress).
What does exist is the deterministic stage end to end: `triagegraph.pipeline.triage()` turns a
saved artifact into a `Report` with per-finding reasons and a measured funnel, and
`python -m triagegraph.cli` runs it. Representative run: 33 ZAP instances → 30 unique → 20 kept,
10 dropped, 0 model calls (details under [Results](#results-measured)).

## Repo layout

Current tree (everything that exists today):

| Path | Purpose |
|---|---|
| `pyproject.toml` | Project metadata, runtime + dev dependencies, hatchling src layout, pytest and ruff config |
| `uv.lock` | Locked dependency graph — committed |
| `.python-version` | Pins the managed interpreter to 3.11 |
| `docker-compose.yml` | Juice Shop (`:3300`), DVWA (`:8800`), ZAP baseline runner (`scan` profile) |
| `.env.example` | Committed template; `.env` is local and gitignored |
| `src/triagegraph/` | `models.py` (contracts), `pipeline.py` (deterministic arm), `cli.py`, `triage/normalise.py`, `triage/dedupe.py`, `triage/filters.py` |
| `tests/` | 35 tests, offline, ~0.2 s; `tests/fixtures/` holds a trimmed ZAP extract and a Nuclei JSONL sample |
| `scripts/` | `doctor.py`, `up.ps1`, `scan.ps1`, `test.ps1`, `demo.ps1`, `task.ps1`, `bootstrap.ps1` |
| `eval/golden/` | Empty until the labels are written (P7) |
| `data/` | Container output and run reports — ignored, only `.gitkeep` is committed |
| `.gitignore` | Excludes `.venv/`, caches, `.env*`, everything under `data/`, and `index/` |

Planned and not built yet:

```
src/triagegraph/scope.py        target allowlist + SSRF guard for probe_http
src/triagegraph/tools/          nuclei runner, HTTP probe, FastMCP server
src/triagegraph/agents/         verifier node, model factory, LangGraph assembly
src/triagegraph/rag/            OWASP Cheat Sheets index (FAISS)
src/triagegraph/api.py          FastAPI app (/scans, /ingest/findings)
src/triagegraph/report/         ranked report view
eval/golden/                    hand-labelled findings (*.yaml)
docs/                           design notes, eval protocol, demo script
hostile_pages/                  local pages used to test prompt-injection handling
```

## Stack

| Layer | Choice | Why |
|---|---|---|
| Packaging | **uv** (`pyproject.toml` + `uv.lock`) | Fast, reproducible; no `requirements.txt` — do not add one |
| Runtime | Python 3.11 | Pinned via `.python-version`; system Python may differ |
| API | FastAPI + Uvicorn | Typed endpoints, auto docs |
| Contracts | Pydantic v2 | Structured model output, validation at the boundary |
| Orchestration | LangGraph | Explicit, inspectable state machine instead of one big prompt |
| Model | Gemini 3.5 Flash via LangChain | Id in `.env` (`LLM_MODEL`), behind a swappable factory so the model is a config knob |
| Agent tools | FastMCP | `run_nuclei`, `probe_http` as first-class, scope-checked tools |
| Retrieval | FAISS over OWASP Cheat Sheets | Local, offline, no vector service to run |
| Scanners | ZAP + Nuclei | Passive baseline for breadth, templates for known-issue classes |
| Labs | Docker Compose: Juice Shop, DVWA | Intentionally vulnerable, local only |
| Tests | pytest + pytest-asyncio | `asyncio_mode = "auto"` |
| Lint | ruff (`line-length = 100`, py311) | Single tool, no extra config |

## Progress: work in progress

### At a glance

| Area | State |
|---|---|
| Repo scaffold, dependency env, labs, scan harness | **Done** |
| ZAP baseline report captured from Juice Shop | **Done** — 8 alert types, 33 instances |
| Finding model + ZAP/Nuclei normalisation | **Done** — covered by tests |
| Deterministic triage (dedupe, rule pack, funnel) | **Done** — 33 → 30 unique → 20 kept, measured below |
| Soft-404 detection | Implemented and tested, **not wired** — needs the probe (P3) |
| MCP tools + scope guard | Not started |
| LangGraph triage nodes | Not started |
| RAG over OWASP Cheat Sheets | Not started |
| Eval harness + golden set | Not started |
| Demo API, docs, write-up | Not started |

Nine phases (P0–P8): **P0 and P1 complete, P2 complete except the online soft-404 probe,
P3–P8 not started.** The interesting work — the model layer — has not begun; what is done is
the part that has to be right before any model is involved.

### Phase checklist

- [x] **P0 — Foundation.** Repo initialised, uv environment synced (Python 3.11.16), local
      labs defined in Compose, ZAP baseline profile working end to end, report artifact
      produced and inspected, `data/` gitignored.
- [x] **P1 — Data model & ingestion.**
  - [x] `models.py`: unified `Finding` (id, scanner, rule id, name, severity, CWE, url, param,
        evidence, tags), `TriageResult` (verdict, category, severity, confidence, root-cause
        group, occurrences, rationale, decided_by), `Triaged`, `Dropped`, `Metrics`, `Report`.
  - [x] ZAP JSON parser: report → `Finding[]`, per-alert instance expansion, `riskcode` →
        severity, `cweid` → `CWE-n`, empty strings → `None`.
  - [x] Nuclei JSONL parser → `Finding[]`, with line-numbered errors instead of silent drops.
  - [x] Round-trip tests on a committed ZAP extract, no network.
- [x] **P2 — Deterministic triage** *(offline half)*
  - [x] Fingerprint-based dedupe (scanner + rule + alert name + path, query stripped), occurrence
        counts, severity = max of instances.
  - [x] Rule pack: informational dropped with a reason code, missing-header families flagged as
        config issues, everything else kept as `needs_review` for the verifier.
  - [x] Soft-404 / catch-all detection as a pure function (`filters.is_catch_all`), tested.
  - [ ] Baseline probe that feeds it — needs `tools/http_probe.py` (P3), so
        `metrics.soft_404_checked` is `false` on every current run.
  - [x] Reduction rate reported by the pipeline, measured, not assumed.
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

- **No model layer.** `agents/`, the verifier and the LangGraph assembly are not written, so a
  report stops at `needs_review` / `config_issue`. No verdict here is model-made.
- **Soft-404 is offline.** `filters.is_catch_all` has tests, but no probe feeds it yet:
  `metrics.soft_404_checked` is `false` on every current run.
- **Nuclei is parse-only.** The JSONL parser is tested on a small synthetic fixture; there is no
  Compose service, no runner, and no real Nuclei artifact in `data/` yet.
- **No golden set and no scoring harness**, so this README makes no precision/recall claim.
- **No API and no report view** (P6). CI runs lint + format + tests on every push
  (`.github/workflows/ci.yml`), and `docs/verification.md` is the captured transcript.
- `tests/fixtures/zap_extract.json` is a trimmed extract of the real report (3 alerts,
  4 instances) so the suite stays fast and offline.

## Environment setup: verify the tools, create the uv env

Everything below is run from the repo root in **PowerShell**:

```powershell
cd C:\Users\marou\Downloads\project_securas\TriageGraph
```

Do the steps in order. Each one ends with an **Expected** line — do not start the next step
until it is true. A demo built on a half-verified environment fails later, in a place that
looks like a code bug and is not.

### What must be installed

| Tool | Minimum | Used for | Needed at |
|---|---|---|---|
| **uv** | 0.12 | Interpreter, environment, lockfile, every command | Step 1 |
| **Python** | 3.11 | Runtime — installed *through uv*, not from python.org | Step 2 |
| **git** | any current | History, clean-clone test | Step 1 |
| **Docker Desktop** | 25.x | Juice Shop, DVWA, ZAP container | Step 6 |
| **Go** | 1.21+ | Only to `go install` Nuclei | Step 6 |
| **Nuclei** | 3.x | Second scanner, template matches | Step 6 |
| **Model API key** | — | Verifier node (Phase P4) | Step 6 |

`make`, `jq`, `pip`, `virtualenv` and `Activate.ps1` are **not** part of this setup. Nothing
here requires them, and mixing them in is what produces the "wrong interpreter" class of bug.

### Step 1 — verify the five base tools

```powershell
uv --version
uv python list
git --version
docker --version
go version
```

| Command | Expected on this machine | If it fails |
|---|---|---|
| `uv --version` | `uv 0.12.5 (...)` | `winget install --id=astral-sh.uv -e`, then reopen the shell |
| `uv python list` | a long list; several `3.11.x` entries | empty list? Step 2 downloads one |
| `git --version` | `git version 2.54.0.windows.1` | `winget install --id=Git.Git -e` |
| `docker --version` | `Docker version 25.0.3, ...` | install Docker Desktop; the CLI alone is not enough |
| `go version` | `go version go1.24.1 windows/amd64` | only needed for Nuclei; `winget install --id=GoLang.Go -e` |

Measured state of this machine when this section was written:

| Component | State | Action |
|---|---|---|
| uv | 0.12.5, on PATH | none |
| Python (global) | 3.13.2 — **unused by this project** | ignore it |
| Python 3.11 | 3.11.16 managed by uv, `.venv` exists | none |
| git | 2.54.0.windows.1 | none |
| Docker CLI | 25.0.3 | daemon was **stopped** — start Docker Desktop (Step 6) |
| Go | 1.24.1 | none |
| Nuclei | v3.11.1 installed | run `nuclei -update-templates` once |
| `.env` | missing | create in Step 6 |

> **Verify the daemon separately.** `docker --version` only proves the CLI exists:
>
> ```powershell
> docker info --format "{{.ServerVersion}} {{.OSType}}"
> ```
>
> A stopped daemon prints `error during connect: ... open //./pipe/docker_engine: The system
> cannot find the file specified`. Start Docker Desktop and wait 60–90 s; do not reinstall.

### Step 2 — install and pin Python 3.11 through uv

No `python.org` installer, no `-m venv`. uv downloads a managed CPython into
`%APPDATA%\uv\python\` and pins it for this repo.

```powershell
uv python install 3.11
uv python pin 3.11
Get-Content .python-version        # -> 3.11
```

Why 3.11 and not the 3.13 already on the machine:

- **Wheels.** `faiss-cpu`, some LangChain extras and a few FastMCP dependencies publish
  Windows wheels for 3.11 first and later for new interpreters. 3.11 is the safe floor.
- **One floor, not two.** `requires-python = ">=3.11"` in `pyproject.toml` must match
  `.python-version`, otherwise uv resolves a lock for an interpreter you never run.

**Expected:** `.python-version` contains exactly `3.11`.

**Failure → fix:** `error: No interpreter found for 3.11` means the download was blocked
(corporate proxy / TLS interception). Set `$env:UV_NATIVE_TLS=1` for the session or point
`SSL_CERT_FILE` at the proxy CA. If downloading is impossible, install CPython 3.11 by hand
and run `uv python pin --no-python-downloads 3.11`.

### Step 3 — create the environment with `uv sync`

This is the whole "create the venv" step. There is no `venv` command, and nothing to
activate: `.venv/` is created, populated from `uv.lock`, and thrown away whenever you like.

```powershell
uv sync                 # create/repair .venv from pyproject.toml + uv.lock
```

What it touches, so the command stops being magic:

| File | Role | Who writes it |
|---|---|---|
| `pyproject.toml` | what you asked for (direct deps, python floor) | you / `uv add` |
| `uv.lock` | exact versions + hashes, full graph — **committed** | only uv |
| `.python-version` | which interpreter | `uv python pin` |
| `.venv/` | disposable install target — **gitignored** | uv |

Variants you will actually use:

| Command | Meaning |
|---|---|
| `uv sync` | make `.venv` match the lock (and the lock match `pyproject.toml`) |
| `uv sync --frozen` | reproduce the lock exactly, refuse to update it — the clean-clone test |
| `uv sync --no-dev` | production/Docker: no pytest, no ruff |
| `uv sync --reinstall` | folder was moved, or `.venv` is broken beyond trust |
| `uv add <pkg>` | add a dependency: edits `pyproject.toml` + `uv.lock` + `.venv` |
| `uv add --dev <pkg>` | same, into the `dev` group |
| `uv remove <pkg>` | the inverse of `uv add` |

**Expected:** the first run downloads the interpreter and wheels (slow, once); later runs
print `Resolved 106 packages` and finish in well under a second, and
`.venv\Scripts\python.exe` exists.

**Do not** type `python -m venv .venv`, `pip install`, or `Activate.ps1`. Installing into
`.venv` with pip leaves the lock stale, and the next `uv sync` removes what you installed.
If you truly need the pip interface it is `uv pip install` — and you accept the lock is now
stale.

### Step 4 — prove the environment is the one you think it is

```powershell
uv run python --version                                  # -> Python 3.11.16
uv run python -c "import sys; print(sys.executable)"      # -> ...\.venv\Scripts\python.exe
python --version                                          # -> Python 3.13.2 (global, unused)
```

That pair is the point of uv: bare `python` is still 3.13, `uv run python` is 3.11 from
`.venv\Scripts\`. Both are true; only the second is the project's.

Now prove the dependency set actually imports — a lock can resolve and still have a broken
wheel:

```powershell
uv run python -c "import fastapi, pydantic, langgraph, langchain_google_genai, fastmcp, faiss, httpx, yaml; print('imports ok')"
```

Then the two reproducibility checks:

```powershell
uv lock --check          # silent, exit 0 = lock matches pyproject.toml (this is the CI gate)
uv tree --depth 1        # why each package is installed
```

**Expected:** `imports ok`; `uv lock --check` prints nothing and exits 0; `uv tree --depth 0`
shows `triagegraph v0.1.0` at the root.

Known-good versions from the current lock:

| Package | Version |
|---|---|
| Python (in `.venv`) | 3.11.16 |
| fastapi | 0.165.2 |
| pydantic | 2.14.4 |
| langgraph | 1.2.25 |
| fastmcp | 4.2.7 |
| faiss-cpu | 1.16.1 |
| httpx | 0.29.0 |
| langchain-google-genai | 4.6.0 |
| packages in lock | 106 |

### Step 5 — the doctor script: one command that proves the machine is ready

Save this as `scripts\doctor.py`. It checks the interpreter, the environment, the imports and
the external tools, and names the layer that is lying. Run it first whenever something feels
broken.

```python
# scripts/doctor.py
import importlib, os, shutil, subprocess, sys
from pathlib import Path

REQUIRED = [
    "fastapi",
    "uvicorn",
    "pydantic",
    "httpx",
    "langgraph",
    "langchain_core",
    "faiss",
    "fastmcp",
    "pytest",
]


def line(ok, msg):
    print(("OK   " if ok else "FAIL ") + msg)
    return ok


def main():
    ok = True
    ok &= line(sys.version_info[:2] == (3, 11), f"python {sys.version.split()[0]} (want 3.11)")
    ok &= line(
        Path(sys.executable).parts[-3:-1] == (".venv", "Scripts"),
        f"running from .venv ({sys.executable})",
    )
    for mod in REQUIRED:
        try:
            importlib.import_module(mod)
            ok &= line(True, f"import {mod}")
        except Exception as e:
            ok &= line(False, f"import {mod}: {e}")
    ok &= line(shutil.which("nuclei") is not None, "nuclei on PATH")
    ok &= line(shutil.which("docker") is not None, "docker CLI")
    try:
        v = subprocess.run(
            ["docker", "info", "--format", "{{.ServerVersion}}"],
            capture_output=True,
            text=True,
            timeout=20,
        )
        server = v.stdout.strip()
        # on Windows the CLI still exits 0 when the daemon is down, so check the output
        ok &= line(bool(server), "docker daemon " + (server or "(stopped, start Docker Desktop)"))
    except Exception:
        ok &= line(False, "docker daemon")
    ok &= line(Path(".env").exists(), ".env present")
    ok &= line(bool(os.getenv("GOOGLE_API_KEY")), "GOOGLE_API_KEY visible to the process")
    print("\nRESULT:", "ready" if ok else "not ready")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
```

```powershell
uv run --env-file .env python scripts\doctor.py
```

**Expected:** every line starts with `OK` and the last line is `RESULT: ready`.

Two assertions earn their keep. The **interpreter** check catches a bare
`python scripts\doctor.py`, which would run the global 3.13. The **`.venv`** check catches
the uv-era mistake — forgetting the `uv run` prefix — and prints the interpreter path, so the
cause is one readable line instead of a silent wrong-environment run. The **daemon** check
reads `docker info` output rather than its exit code, because on Windows the CLI exits `0`
with an empty version while the daemon is stopped.

On this checkout today the `.env` and `GOOGLE_API_KEY` lines fail (no key yet), and the
docker daemon line fails while Docker Desktop is stopped. That is the script doing its job.

### Step 6 — the parts that are not Python

Short version; details in [Local labs](#local-labs) and [Baseline ZAP scan](#baseline-zap-scan).

```powershell
# Docker daemon, then labs
Start-Process "C:\Program Files\Docker\Docker\Docker Desktop.exe"       # wait 60-90 s
docker compose up -d juiceshop dvwa
(Invoke-WebRequest -UseBasicParsing http://localhost:3300).StatusCode   # 200
(Invoke-WebRequest -UseBasicParsing http://localhost:8800).StatusCode   # 200

# Nuclei (Go must be on PATH)
go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest
nuclei -version
nuclei -update-templates
```

On the labs: open `http://localhost:8800/setup.php` **once** and click "Create / Reset
Database", or DVWA answers with a database error and every scan against it is noise.

Model key — file, never `setx`:

```powershell
# .env  (gitignored; commit .env.example instead)
GOOGLE_API_KEY=your-key-here          # bare value: no quotes, no trailing space
ALLOWED_HOSTS=localhost,juiceshop,dvwa
LLM_MODEL=gemini-3.5-flash            # gemini-2.5-flash is retired: it returns 404
LLM_MAX_OUTPUT_TOKENS=1200
MAX_CONCURRENCY=4
```

```powershell
# copy the committed template, then fill the one secret line
Copy-Item .env.example .env
# .env already exists? edit instead of copying:
(Get-Content .env) -replace '^GOOGLE_API_KEY=.*$', 'GOOGLE_API_KEY=AIza...' |
  Set-Content .env -Encoding ascii
```

```powershell
uv run --env-file .env python -c "import os; print(bool(os.getenv('GOOGLE_API_KEY')))"
# True
```

`--env-file` loads the keys for that one process only. `setx` would write the key into the
user environment, where every process and every screenshot can read it, and it survives
rotation.

### From-zero rebuild (single block)

The proof that the environment is disposable. Run it before a demo, or after cloning
somewhere else:

```powershell
uv python install 3.11
uv python pin 3.11
uv lock --check                 # silent + exit 0 = pyproject and lock agree
Remove-Item -Recurse -Force .venv
uv sync --frozen                # rebuild from the lock only — no resolution
uv run pytest                   # exits 5 "no tests ran" until tests/ exists — normal
uv run ruff check .
```

`--frozen` is the important flag: it refuses to resolve, so success proves another machine
gets the same wheels from `git clone` + `uv sync`. If it fails, the lock was stale — run
`uv lock`, then repeat.

### Setup checklist

- [ ] `uv --version` is 0.12 or newer
- [ ] `.python-version` exists and says `3.11`
- [ ] `uv run python --version` prints 3.11.x from `.venv\Scripts\`
- [ ] all dependencies import in one `uv run python -c ...`
- [ ] `uv lock --check` silent, exit 0
- [ ] `uv.lock` committed; no `requirements.txt` anywhere
- [ ] `.venv/` gitignored and rebuildable with `uv sync --frozen`
- [ ] `docker info --format "{{.ServerVersion}}"` answers
- [ ] both labs answer 200 on `:3300` and `:8800`
- [ ] `nuclei -version` prints v3.x
- [ ] `.env` present locally, `.env.example` committed, no key in git
- [ ] `uv run --env-file .env python scripts\doctor.py` prints `RESULT: ready`

## Quick start (daily commands)

For a checkout whose environment already exists — first-time setup is the section above.

```powershell
uv sync                 # creates .venv/ from pyproject.toml + uv.lock
uv add <package>        # add a runtime dependency
uv add --dev <package>  # add a dev dependency
uv run pytest -q        # the offline suite, ~0.2 s
uv run ruff check .     # lint
uv run ruff format .    # format

# triage a saved scanner artifact (ZAP JSON or Nuclei JSONL)
uv run python -m triagegraph.cli data\zap_juiceshop.json
uv run python -m triagegraph.cli data\zap_juiceshop.json --json --out data\report.json

# everything, one entry point: sync | doctor | up | scan | test | demo | bootstrap | clean
.\scripts\task.ps1 test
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

## Results (measured)

Run on 14 December 2026, arm `A1_deterministic`, input `data/zap_juiceshop.json` (passive ZAP
baseline against Juice Shop: 8 alert types, 33 instances). Reproduce with the two commands in
"How to test" below; nothing in this table was typed by hand.

| Metric | Value |
|---|---|
| Raw instances from ZAP | 33 |
| Unique findings after dedupe | 30 |
| Kept after the rule pack | 20 |
| Dropped | 10 |
| Reduction (of unique) | 33.3 % |
| `informational_no_action` | 6 |
| `informational_severity` | 4 |
| Kept group `security_headers` | 13 |
| Kept group `cors` | 5 |
| Kept group `insecure_js` | 2 |
| Model calls / tokens / cost | 0 / 0 / 0 — deterministic arm |
| Pipeline latency | min 0.9 ms, median 1.1 ms, max 2.5 ms (20 in-process runs) |

Read it honestly: Juice Shop's passive findings sit on many distinct paths, so dedupe collapses
only 3 of 33 instances. The reduction worth demonstrating here is the rule pack — 10 of 30 unique
findings dropped, all informational — not the dedupe. An active scan or a Nuclei run will move the
first two numbers; nothing in the table is extrapolated from them.

## How to test

```powershell
uv sync                              # environment from uv.lock
uv run pytest -q                     # 35 tests, offline, ~0.2 s
uv run ruff check .                  # lint
uv run ruff format --check .         # formatting
.\scripts\task.ps1 doctor            # machine readiness, 17 checks

# the pipeline itself, on the artifact the lab produced
uv run python -m triagegraph.cli data\zap_juiceshop.json

# all gates at once (doctor + ruff + format + pytest + eval once it exists)
.\scripts\task.ps1 test
```

What each test file proves:

| File | Proves |
|---|---|
| `tests/test_models.py` | ids are stable and query-order independent; contracts round-trip JSON; severity ranks are ordered |
| `tests/test_normalise.py` | ZAP instances expand; risk, CWE, param and evidence map; Nuclei JSONL parses; a bad line is named, not dropped |
| `tests/test_dedupe.py` | one rule on one path is one finding; alerts sharing a plugin id stay separate; group mapping |
| `tests/test_filters.py` | informational is dropped with a reason; headers are config issues, not vulnerabilities; catch-all detection |
| `tests/test_pipeline.py` | funnel numbers are internally consistent; two runs are identical; catch-all suppression is opt-in |

Live lab checks (optional, Docker Desktop running):

```powershell
.\scripts\task.ps1 up                       # Juice Shop :3300, DVWA :8800
docker compose --profile scan run --rm zap  # regenerate data\zap_juiceshop.json
```

Expected: `FAIL-NEW: 0 WARN-NEW: 6 PASS: 62` and a fresh report under `data\`.

## Docker

The image runs the deterministic arm only: no lab, no key, no network at run time.

```powershell
docker build -t triagegraph:0.1.0 .

# the committed fixture, no mount needed
docker run --rm triagegraph:0.1.0

# a real artifact from data\ (read-only mount)
docker run --rm --mount "type=bind,source=$((Resolve-Path data).Path),target=/app/data,readonly" `
  triagegraph:0.1.0 data/zap_juiceshop.json

# or through compose, with the same mount declared
docker compose --profile cli run --rm triage
```

The container runs as uid 10001 and writes nothing to the mounted folder. Image size is ~1.08 GB
because every declared dependency is installed; only `pydantic` is used by this arm so far.
A pasted, re-runnable transcript of every command in this README lives in
[`docs/verification.md`](docs/verification.md).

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
| `warning: Failed to parse environment file .env at position 0` and the variable is `None` | The file was written with `Set-Content -Encoding utf8` on PowerShell 5.1, which adds a BOM. Rewrite with `-Encoding ascii` |
| Model call returns `404 NOT_FOUND ... no longer available to new users` | The model id in `LLM_MODEL` is retired (`gemini-2.5-flash` is). Use a current one: `gemini-3.5-flash` or `gemini-3.5-flash-lite` |
| Model call returns `401` / `API key not valid` | Key value has quotes or a trailing space, or the key was rotated. The value must be bare: `GOOGLE_API_KEY=AQ.Ab...` |
| `401` on the key check but the value looks right | `python-dotenv` is not installed; only `uv run --env-file .env ...` and later `pydantic-settings` read `.env`. Bare `python` sees nothing |

## Dependencies

Runtime: `fastapi`, `uvicorn[standard]`, `pydantic`, `pydantic-settings`, `langgraph`,
`langchain-core`, `langchain-google-genai`, `fastmcp`, `faiss-cpu`, `httpx`, `pyyaml`.

Dev: `pytest`, `pytest-asyncio`, `ruff`.

Managed with **uv** (`pyproject.toml` + `uv.lock`). There is no `requirements.txt`; do not
add one. The project is currently not an installable package (`[tool.uv] package = false`) —
that flips to a hatchling build once `src/triagegraph/` exists.
