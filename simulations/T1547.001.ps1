<#
.SYNOPSIS
  Adds a Run key value for persistence.
  MITRE ATT&CK T1547.001 | Detection rule SOC-002

.NOTES
  LAB VM ONLY. Run as Administrator. Use -Cleanup to undo.
  Atomic Red Team equivalent: Invoke-AtomicTest T1547.001 -ShowDetailsBrief
#>
[CmdletBinding()]
param([switch]$Cleanup)
$ErrorActionPreference = 'Continue'

# Safety guard: these scripts perform real attack techniques. They only run on the lab VM.
if ($env:COMPUTERNAME -ne 'SOCLAB-WIN01' -and $env:SOCLAB_ALLOW_SIMULATION -ne 'I-OWN-THIS-LAB-VM') {
    throw "Refusing to run: this is not the lab VM (SOCLAB-WIN01). Never run attack simulations on a machine you do not own."
}
$key = 'HKCU\Software\Microsoft\Windows\CurrentVersion\Run'
if ($Cleanup) {
    reg.exe delete $key /v SOCLabT1547 /f
    return
}
reg.exe add $key /v SOCLabT1547 /t REG_SZ /d "C:\Windows\System32\notepad.exe" /f
