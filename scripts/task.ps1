# scripts/task.ps1 - the make replacement: one entry point, no make on Windows
# usage:
#   .\scripts\task.ps1 sync      uv sync (create/refresh .venv from uv.lock)
#   .\scripts\task.ps1 doctor    prove the machine is ready
#   .\scripts\task.ps1 up        start Juice Shop + DVWA and wait
#   .\scripts\task.ps1 scan      one scan, default arm A1_deterministic
#   .\scripts\task.ps1 test      all quality gates
#   .\scripts\task.ps1 demo      the four demo beats
#   .\scripts\task.ps1 bootstrap from-zero: sync, .env, doctor
#   .\scripts\task.ps1 clean     drop caches and build output (.venv untouched)
param(
    [Parameter(Position = 0)]
    [ValidateSet("sync", "doctor", "up", "scan", "test", "demo", "bootstrap", "clean", "help")]
    [string]$Task = "help",
    [Parameter(ValueFromRemainingArguments = $true)]
    [string[]]$Rest
)

$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root

switch ($Task) {
    "sync"      { uv sync }
    "doctor"    { uv run --env-file .env python scripts\doctor.py }
    "up"        { & "$PSScriptRoot\up.ps1" }
    "scan"      { & "$PSScriptRoot\scan.ps1" @Rest }
    "test"      { & "$PSScriptRoot\test.ps1" @Rest }
    "demo"      { & "$PSScriptRoot\demo.ps1" }
    "bootstrap" { & "$PSScriptRoot\bootstrap.ps1" }
    "clean" {
        Remove-Item -Recurse -Force .pytest_cache, .ruff_cache -ErrorAction SilentlyContinue
        Get-ChildItem -Recurse -Directory -Filter __pycache__ | Remove-Item -Recurse -Force -ErrorAction SilentlyContinue
        Write-Host "caches cleared"
    }
    default {
        Write-Host "usage: .\scripts\task.ps1 <sync|doctor|up|scan|test|demo|bootstrap|clean> [args]"
        exit 0
    }
}

if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
