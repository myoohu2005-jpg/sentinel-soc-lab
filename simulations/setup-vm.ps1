<#
.SYNOPSIS
  Prepares and hardens the lab VM: audit policy, larger logs, script block logging, account lockout,
  firewall, Sysmon (sysmon-modular config), and optionally Invoke-AtomicRedTeam.

.NOTES
  Run on the LAB VM only. From your laptop (no open ports needed):
    az vm run-command invoke -g rg-soclab -n vm-soclab --command-id RunPowerShellScript --scripts "@simulations/setup-vm.ps1" --parameters "InstallAtomicRedTeam=true"
#>
[CmdletBinding()]
param(
    # 'true' or 'false' (a string, so it also works through az vm run-command --parameters)
    [string]$InstallAtomicRedTeam = 'false'
)

$ErrorActionPreference = 'Stop'
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
$work = 'C:\SOCLab'
New-Item -ItemType Directory -Force -Path $work | Out-Null

Write-Host '[1/4] Audit policy and bigger event logs (so nothing is overwritten before it is sent)'
auditpol /set /subcategory:"User Account Management" /success:enable /failure:enable | Out-Null
auditpol /set /subcategory:"Logon" /success:enable /failure:enable | Out-Null
auditpol /set /subcategory:"Security Group Management" /success:enable | Out-Null
auditpol /set /subcategory:"Audit Policy Change" /success:enable /failure:enable | Out-Null
wevtutil sl Security /ms:1073741824                       # 1 GB
wevtutil sl "Microsoft-Windows-PowerShell/Operational" /ms:268435456

Write-Host '[2/4] Hardening'
# PowerShell script block logging: records the real script text, even when it was encoded
$sbl = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging'
New-Item -Path $sbl -Force | Out-Null
Set-ItemProperty -Path $sbl -Name EnableScriptBlockLogging -Value 1 -Type DWord
# Lock an account for 30 minutes after 10 wrong passwords
net accounts /lockoutthreshold:10 /lockoutduration:30 /lockoutwindow:30 | Out-Null
# Windows Firewall on for every profile, inbound blocked unless a rule allows it
Set-NetFirewallProfile -Profile Domain, Public, Private -Enabled True -DefaultInboundAction Block
# SMBv1 off (already off on Server 2022; this makes it explicit)
Set-SmbServerConfiguration -EnableSMB1Protocol $false -Force
# Defender: cloud protection and PUA blocking on
Set-MpPreference -MAPSReporting Advanced -SubmitSamplesConsent SendSafeSamples -PUAProtection Enabled

Write-Host '[3/4] Sysmon with the sysmon-modular default config'
$zip = Join-Path $work 'Sysmon.zip'
Invoke-WebRequest -Uri 'https://download.sysinternals.com/files/Sysmon.zip' -OutFile $zip -UseBasicParsing
Expand-Archive -Path $zip -DestinationPath (Join-Path $work 'Sysmon') -Force
$config = Join-Path $work 'sysmonconfig.xml'
Invoke-WebRequest -Uri 'https://raw.githubusercontent.com/olafhartong/sysmon-modular/master/sysmonconfig.xml' -OutFile $config -UseBasicParsing
$sysmon = Join-Path $work 'Sysmon\Sysmon64.exe'
if (Get-Service -Name Sysmon64 -ErrorAction SilentlyContinue) {
    & $sysmon -c $config | Out-Null
    Write-Host '      Sysmon already installed, config updated'
} else {
    & $sysmon -accepteula -i $config | Out-Null
    Write-Host '      Sysmon installed'
}

if ($InstallAtomicRedTeam -eq 'true') {
    Write-Host '[4/4] Invoke-AtomicRedTeam'
    Install-PackageProvider -Name NuGet -MinimumVersion 2.8.5.201 -Force | Out-Null
    Invoke-Expression (Invoke-WebRequest 'https://raw.githubusercontent.com/redcanaryco/invoke-atomicredteam/master/install-atomicredteam.ps1' -UseBasicParsing).Content
    Install-AtomicRedTeam -getAtomics -Force
} else {
    Write-Host '[4/4] Skipped Atomic Red Team (add -InstallAtomicRedTeam true to install it)'
}

Write-Host ''
Write-Host 'Done. Check in Sentinel after about 10 minutes:'
Write-Host '  Event | where Source == "Microsoft-Windows-Sysmon" | take 10'
Write-Host '  SecurityEvent | take 10'
