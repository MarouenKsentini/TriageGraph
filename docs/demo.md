# Demo script (four beats, Windows PowerShell)

Run from `TriageGraph/`, no venv activation.

## 1. Labs up

```powershell
.\scripts\task.ps1 up
```

Juice Shop: `http://localhost:3300`; DVWA: `http://localhost:8800` (one-time `/setup.php`
database reset if first run). Docker Desktop must be running.

## 2. API up (second terminal)

```powershell
uv run --env-file .env uvicorn triagegraph.api:app --port 8000
```

Check `http://localhost:8000/healthz` → `{"ok": true, ...}`.

## 3. Three arms on the same target

```powershell
.\scripts\scan.ps1 -Mode A0_raw
.\scripts\scan.ps1 -Mode A1_deterministic
.\scripts\scan.ps1 -Mode A3_full
```

Each call posts `POST /scans`, polls `/scans/{id}`, and writes
`data/report_<scan_id>.json`. Live scans run the allowlisted Nuclei templates plus
scope-checked soft-404 probes; the offline CLI/eval paths remain probe-free.

## 4. Show the evidence

- Reports in `data/report_*.json`: funnel (`raw → unique → kept → dropped`), dropped
  reasons, ranked kept findings, verifier verdicts/citations.
- Markdown/HTML view: `GET /scans/{id}/report?format=md` or `?format=html`.
- Offline drop-in mode demo:

```powershell
uv run python -c "import httpx, json; r=httpx.post('http://localhost:8000/ingest/findings', json={'schema':'triagegraph.ingest/1','target':'http://localhost:3300','findings':[{'scanner':'nuclei','rule_id':'exposed-panels','name':'Publicly accessible panel','severity':'medium','matched_at':'http://localhost:3300/api/ftp'}]}); print(r.status_code); print(json.dumps(r.json()['report']['metrics'], indent=2))"
```

- Measured table: `uv run python -m eval.run_eval` writes `docs/results.md`.
- Offline test suite: `.\scripts\task.ps1 test` (doctor, ruff, format, pytest, eval gate).
