<#
.SYNOPSIS
  Clears Windows event logs. Run this one LAST.
  MITRE ATT&CK T1070.001 | Detection rule SOC-008

.NOTES
  LAB VM ONLY. Run as Administrator. Use -Cleanup to undo.
  Atomic Red Team equivalent: Invoke-AtomicTest T1070.001 -ShowDetailsBrief
#>
[CmdletBinding()]
param([switch]$Cleanup)
$ErrorActionPreference = 'Continue'

# Safety guard: these scripts perform real attack techniques. They only run on the lab VM.
if ($env:COMPUTERNAME -ne 'SOCLAB-WIN01' -and $env:SOCLAB_ALLOW_SIMULATION -ne 'I-OWN-THIS-LAB-VM') {
    throw "Refusing to run: this is not the lab VM (SOCLAB-WIN01). Never run attack simulations on a machine you do not own."
}
if ($Cleanup) { return }
wevtutil.exe cl "Windows PowerShell"
if ($env:SOCLAB_CLEAR_SECURITY -eq '1') {
    # Also clears the Security log, which raises event 1102. Logs already sent to Sentinel are safe.
    wevtutil.exe cl Security
}
