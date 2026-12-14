# scripts/demo.ps1 - the four beats of the live demo, in order
# 1) lab up   2) API up (own window)   3) A0 raw vs A1 deterministic vs A3 full   4) report file
# usage: .\scripts\demo.ps1
param(
    [string]$Api = "http://localhost:8000"
)

$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root

Write-Host "`n[1/4] lab" -ForegroundColor Cyan
& "$PSScriptRoot\up.ps1"

Write-Host "`n[2/4] API - open a second terminal and run:" -ForegroundColor Cyan
Write-Host "  uv run --env-file .env uvicorn triagegraph.api:app --port 8000"
do {
    Start-Sleep -Seconds 2
    try { $null = Invoke-RestMethod "$Api/health" -TimeoutSec 3; $up = $true }
    catch { $up = $false; Write-Host "waiting for $Api ..." }
} while (-not $up)

Write-Host "`n[3/4] three arms on the same target" -ForegroundColor Cyan
foreach ($mode in @("A0_raw", "A1_deterministic", "A3_full")) {
    Write-Host "`n--- $mode ---"
    & "$PSScriptRoot\scan.ps1" -Mode $mode -Api $Api
}

Write-Host "`n[4/4] reports in data\ :" -ForegroundColor Cyan
Get-ChildItem data\report_*.json | Select-Object Name, Length, LastWriteTime | Format-Table
