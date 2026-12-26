<#
.SYNOPSIS
  Runs every simulation in order, cleans up after each one, and writes a timing log
  that tools/score_detections.py uses to work out what was detected and how fast.

.EXAMPLE
  .\run-all.ps1                       # all techniques
  .\run-all.ps1 -Only T1059.001,T1105 # selected techniques
  .\run-all.ps1 -PauseSeconds 120     # wait longer between techniques

.NOTES
  LAB VM ONLY. Run as Administrator.
  Copy the CSV it writes (C:\SOCLab\simulation_log.csv) to results/simulation_log.csv in the repo.
#>
[CmdletBinding()]
param(
    [string[]]$Only,
    [int]$PauseSeconds = 60,
    [string]$LogPath = 'C:\SOCLab\simulation_log.csv'
)

$ErrorActionPreference = 'Continue'
if ($env:COMPUTERNAME -ne 'SOCLAB-WIN01' -and $env:SOCLAB_ALLOW_SIMULATION -ne 'I-OWN-THIS-LAB-VM') {
    throw 'Refusing to run: this is not the lab VM (SOCLAB-WIN01).'
}
$here = Split-Path -Parent $MyInvocation.MyCommand.Path

# T1070.001 clears logs, so it always runs last
$order = @(
    'T1082', 'T1059.001', 'T1218.005', 'T1105', 'T1053.005', 'T1547.001',
    'T1136.001', 'T1110.001-success', 'T1110.001', 'T1562.001', 'T1003.001', 'T1490', 'T1070.001'
)
if ($Only) { $order = $order | Where-Object { $Only -contains $_ } }

New-Item -ItemType Directory -Force -Path (Split-Path $LogPath) | Out-Null
if (-not (Test-Path $LogPath)) {
    'technique,script,host,started_utc,finished_utc,status' | Out-File -FilePath $LogPath -Encoding utf8
}

foreach ($tech in $order) {
    $script = Join-Path $here "$tech.ps1"
    if (-not (Test-Path $script)) { Write-Warning "Missing $script"; continue }

    Write-Host "=== $tech ==="
    $start = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
    $status = 'ok'
    try { & $script } catch { $status = 'error: ' + ($_.Exception.Message -replace ',', ';') }
    $end = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')

    try { & $script -Cleanup } catch { Write-Warning "Cleanup failed for $tech" }

    "$tech,$tech.ps1,$env:COMPUTERNAME,$start,$end,$status" | Out-File -FilePath $LogPath -Append -Encoding utf8
    Start-Sleep -Seconds $PauseSeconds
}

Write-Host ''
Write-Host "Log written to $LogPath"
Write-Host 'Give Sentinel 30-60 minutes, then run tools/score_detections.py on your laptop.'
