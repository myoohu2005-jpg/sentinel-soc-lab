<#
.SYNOPSIS
  Tampers with Microsoft Defender settings, then restores them.
  MITRE ATT&CK T1562.001 | Detection rule SOC-009

.NOTES
  LAB VM ONLY. Run as Administrator. Use -Cleanup to undo.
  Atomic Red Team equivalent: Invoke-AtomicTest T1562.001 -ShowDetailsBrief
#>
[CmdletBinding()]
param([switch]$Cleanup)
$ErrorActionPreference = 'Continue'

# Safety guard: these scripts perform real attack techniques. They only run on the lab VM.
if ($env:COMPUTERNAME -ne 'SOCLAB-WIN01' -and $env:SOCLAB_ALLOW_SIMULATION -ne 'I-OWN-THIS-LAB-VM') {
    throw "Refusing to run: this is not the lab VM (SOCLAB-WIN01). Never run attack simulations on a machine you do not own."
}
# If Tamper Protection is on, Defender may ignore the change. The command line is still logged.
if ($Cleanup) {
    Set-MpPreference -DisableRealtimeMonitoring $false
    Remove-MpPreference -ExclusionPath 'C:\SOCLabExclusion' -ErrorAction SilentlyContinue
    return
}
powershell.exe -NoProfile -Command "Set-MpPreference -DisableRealtimeMonitoring `$true"
powershell.exe -NoProfile -Command "Add-MpPreference -ExclusionPath 'C:\SOCLabExclusion'"
Start-Sleep -Seconds 5
Set-MpPreference -DisableRealtimeMonitoring $false
Remove-MpPreference -ExclusionPath 'C:\SOCLabExclusion' -ErrorAction SilentlyContinue
