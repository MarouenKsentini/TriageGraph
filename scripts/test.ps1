# scripts/test.ps1 - the quality gates, one command, no activation
# usage: .\scripts\test.ps1            (add -SkipEval while eval/ does not exist yet)
param(
    [switch]$SkipEval
)

$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root

$failed = @()

function Gate([string]$name, [scriptblock]$cmd) {
    Write-Host "`n== $name ==" -ForegroundColor Cyan
    & $cmd
    if ($LASTEXITCODE -ne 0) { $script:failed += $name }
}

Gate "doctor"          { uv run --env-file .env python scripts\doctor.py }
Gate "ruff check"      { uv run ruff check . }
Gate "ruff format"     { uv run ruff format --check . }
Gate "pytest"          { uv run pytest -q }

if ($SkipEval -or -not (Test-Path eval\run_eval.py)) {
    Write-Host "`nWARN eval gate skipped (eval/run_eval.py absent until D13)" -ForegroundColor Yellow
} else {
    Gate "eval A1"     { uv run --env-file .env python -m eval.run_eval --arm A1_deterministic --gate 0.80 }
}

if ($failed.Count -gt 0) {
    Write-Host "`nFAILED: $($failed -join ', ')" -ForegroundColor Red
    exit 1
}
Write-Host "`nall gates green" -ForegroundColor Green
