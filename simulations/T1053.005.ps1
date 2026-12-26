<#
.SYNOPSIS
  Creates a scheduled task from the command line.
  MITRE ATT&CK T1053.005 | Detection rule SOC-001

.NOTES
  LAB VM ONLY. Run as Administrator. Use -Cleanup to undo.
  Atomic Red Team equivalent: Invoke-AtomicTest T1053.005 -ShowDetailsBrief
#>
[CmdletBinding()]
param([switch]$Cleanup)
$ErrorActionPreference = 'Continue'

# Safety guard: these scripts perform real attack techniques. They only run on the lab VM.
if ($env:COMPUTERNAME -ne 'SOCLAB-WIN01' -and $env:SOCLAB_ALLOW_SIMULATION -ne 'I-OWN-THIS-LAB-VM') {
    throw "Refusing to run: this is not the lab VM (SOCLAB-WIN01). Never run attack simulations on a machine you do not own."
}
if ($Cleanup) {
    schtasks.exe /delete /tn "SOCLab-T1053" /f
    return
}
schtasks.exe /create /tn "SOCLab-T1053" /tr "cmd.exe /c echo soclab" /sc onlogon /ru SYSTEM /f
