# scripts/bootstrap.ps1 - from zero to a working machine, for "next time"
# usage: .\scripts\bootstrap.ps1
# Checks the three non-Python tools, syncs the env, creates .env if missing, runs the doctor.
# Safe to re-run: it never overwrites an existing .env.

$ErrorActionPreference = "Continue"
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root

function Check([string]$name, [scriptblock]$probe, [string]$hint) {
    try {
        $ok = & $probe
        if ($ok) { Write-Host ("OK   {0}" -f $name); return $true }
    } catch { }
    Write-Host ("FAIL {0}  -> {1}" -f $name, $hint) -ForegroundColor Red
    return $false
}

Write-Host "== base tools ==" -ForegroundColor Cyan
$missing = 0
if (-not (Check "uv" { (uv --version) -match "uv" } "scoop install uv   /   pipx install uv")) { $missing++ }
if (-not (Check "docker" { $v = docker info --format '{{.ServerVersion}}' 2>$null; $LASTEXITCODE -eq 0 -and $v } "start Docker Desktop")) { $missing++ }
if (-not (Check "nuclei" { (Get-Command nuclei -ErrorAction Stop) -ne $null } "go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest")) { $missing++ }
if ($missing -gt 0) {
    Write-Host "`n$missing tool(s) missing - fix the lines above, then re-run." -ForegroundColor Red
    exit 1
}

Write-Host "`n== uv sync ==" -ForegroundColor Cyan
uv sync

Write-Host "`n== .env ==" -ForegroundColor Cyan
if (Test-Path .env) {
    Write-Host "OK   .env already exists, left untouched"
} elseif (Test-Path .env.example) {
    Copy-Item .env.example .env
    Write-Host "NEW  .env created from .env.example - fill GOOGLE_API_KEY, then re-run" -ForegroundColor Yellow
    exit 0
} else {
    Write-Host "FAIL neither .env nor .env.example exists" -ForegroundColor Red
    exit 1
}

Write-Host "`n== doctor ==" -ForegroundColor Cyan
uv run --env-file .env python scripts\doctor.py
if ($LASTEXITCODE -ne 0) {
    Write-Host "`ndoctor is not ready - fix its FAIL lines in order, then: .\scripts\task.ps1 doctor" -ForegroundColor Yellow
    exit 1
}

Write-Host "`n== lab ==" -ForegroundColor Cyan
& "$PSScriptRoot\up.ps1"

Write-Host "`nnext: .\scripts\task.ps1 scan   (after D11)   |   uv run pytest -q   (after D1)" -ForegroundColor Green
