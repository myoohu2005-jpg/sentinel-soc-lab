<#
.SYNOPSIS
  Runs a burst of discovery commands from one parent process.
  MITRE ATT&CK T1082 | Detection rule SOC-007

.NOTES
  LAB VM ONLY. Run as Administrator. Use -Cleanup to undo.
  Atomic Red Team equivalent: Invoke-AtomicTest T1082 -ShowDetailsBrief
#>
[CmdletBinding()]
param([switch]$Cleanup)
$ErrorActionPreference = 'Continue'

# Safety guard: these scripts perform real attack techniques. They only run on the lab VM.
if ($env:COMPUTERNAME -ne 'SOCLAB-WIN01' -and $env:SOCLAB_ALLOW_SIMULATION -ne 'I-OWN-THIS-LAB-VM') {
    throw "Refusing to run: this is not the lab VM (SOCLAB-WIN01). Never run attack simulations on a machine you do not own."
}
if ($Cleanup) { return }
cmd.exe /c "whoami /all & hostname & systeminfo & ipconfig /all & net user & net localgroup administrators & tasklist & netstat -ano" | Out-Null
