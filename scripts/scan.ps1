# scripts/scan.ps1 - start one scan through the job API and wait for the report
# Before D11 this fails on the HTTP call on purpose: the script is the acceptance test.
# usage: .\scripts\scan.ps1 -Mode A1_deterministic
param(
    [ValidateSet("A0_raw", "A1_deterministic", "A2_verifier", "A3_full", "B1_single_prompt")]
    [string]$Mode = "A1_deterministic",
    [string]$Target = "http://localhost:3300",
    [string]$Api = "http://localhost:8000"
)

$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root

$body = @{ target = $Target } | ConvertTo-Json
$job = Invoke-RestMethod -Method Post -Uri "$Api/scans?mode=$Mode" `
        -Body $body -ContentType "application/json"
Write-Host "scan_id: $($job.scan_id)"

do {
    Start-Sleep -Seconds 3
    $st = Invoke-RestMethod "$Api/scans/$($job.scan_id)"
    Write-Host ("{0}  {1}" -f $st.status, $st.stage)
} while ($st.status -in @("queued", "running"))

if ($st.status -ne "done") { throw "scan ended as '$($st.status)': $($st.error)" }

$out = Join-Path $root "data\report_$($job.scan_id).json"
Invoke-RestMethod "$Api/scans/$($job.scan_id)/report" |
    ConvertTo-Json -Depth 8 | Set-Content -Encoding utf8 $out
Write-Host "report written: $out"
