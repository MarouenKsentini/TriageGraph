# scripts/up.ps1 - start the lab and wait until both apps answer
# usage: .\scripts\up.ps1            (Juice Shop on 3300, DVWA on 8800)
param(
    [int]$TimeoutSeconds = 120
)

$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
Push-Location $root
try {
    docker compose up -d juiceshop dvwa
    if ($LASTEXITCODE -ne 0) { throw "docker compose up failed (is Docker Desktop running?)" }

    $targets = [ordered]@{ "http://localhost:3300" = "Juice Shop"; "http://localhost:8800" = "DVWA" }
    $deadline = (Get-Date).AddSeconds($TimeoutSeconds)

    foreach ($url in $targets.Keys) {
        $name = $targets[$url]
        $ok = $false
        while (-not $ok) {
            if ((Get-Date) -gt $deadline) { throw "$name did not answer at $url within $TimeoutSeconds s" }
            try {
                $r = Invoke-WebRequest -UseBasicParsing -Uri $url -TimeoutSec 5
                Write-Host ("OK   {0,-10} {1}  HTTP {2}" -f $name, $url, $r.StatusCode)
                $ok = $true
            } catch {
                Start-Sleep -Seconds 2
            }
        }
    }
    Write-Host "`nlab ready - scan from inside compose: http://juiceshop:3000"
} finally {
    Pop-Location
}
