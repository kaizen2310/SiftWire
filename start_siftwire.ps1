<#
.SYNOPSIS
    Launch the local SiftWire services (tshark_service.py, ai_whole_pipeline.py, bridge_sender.py).
.EXAMPLE
    .\start_siftwire.ps1
    .\start_siftwire.ps1 -NoBridge
#>
param(
    [switch]$NoBridge
)

$ErrorActionPreference = "Stop"
$ProjectRoot = $PSScriptRoot

if (-not (Get-Command uv -ErrorAction SilentlyContinue)) {
    Write-Error "uv was not found on PATH. Install uv before running SiftWire."
    exit 1
}

if (-not (Test-Path (Join-Path $ProjectRoot ".env"))) {
    Write-Warning ".env file not found in $ProjectRoot. Copy .env.example to .env to configure bridge settings."
}

$Services = @(
    @{ Title = "SiftWire - Tshark Capture (:5000)"; Script = "tshark_service.py" },
    @{ Title = "SiftWire - AI Pipeline (:5001)";    Script = "ai_whole_pipeline.py" }
)

if (-not $NoBridge) {
    $Services += @{ Title = "SiftWire - Cloud Bridge"; Script = "bridge_sender.py" }
}

foreach ($svc in $Services) {
    $scriptPath = Join-Path $ProjectRoot $svc.Script
    if (-not (Test-Path $scriptPath)) {
        Write-Warning "Skipping missing script: $scriptPath"
        continue
    }

    $cmd = "Set-Location '$ProjectRoot'; `$host.UI.RawUI.WindowTitle = '$($svc.Title)'; uv run python '$($svc.Script)'"
    Start-Process powershell -ArgumentList "-NoExit", "-Command", $cmd
    Write-Host "[SiftWire] Started $($svc.Script) ($($svc.Title))" -ForegroundColor Green
    Start-Sleep -Milliseconds 800
}

Write-Host ""
Write-Host "All SiftWire services launched." -ForegroundColor Cyan
Write-Host "  Capture API : http://127.0.0.1:5000/status"
Write-Host "  Engine API  : http://127.0.0.1:5001/status"
Write-Host "Close the spawned PowerShell windows (or press Ctrl+C in each) to stop."
