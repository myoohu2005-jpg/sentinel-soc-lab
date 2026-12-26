<#
.SYNOPSIS
  Creates a local user account.
  MITRE ATT&CK T1136.001 | Detection rule SOC-003

.NOTES
  LAB VM ONLY. Run as Administrator. Use -Cleanup to undo.
  Atomic Red Team equivalent: Invoke-AtomicTest T1136.001 -ShowDetailsBrief
#>
[CmdletBinding()]
param([switch]$Cleanup)
$ErrorActionPreference = 'Continue'

# Safety guard: these scripts perform real attack techniques. They only run on the lab VM.
if ($env:COMPUTERNAME -ne 'SOCLAB-WIN01' -and $env:SOCLAB_ALLOW_SIMULATION -ne 'I-OWN-THIS-LAB-VM') {
    throw "Refusing to run: this is not the lab VM (SOCLAB-WIN01). Never run attack simulations on a machine you do not own."
}
if ($Cleanup) {
    net.exe user soclab_t1136 /delete
    return
}
$pw = 'Lab-' + [guid]::NewGuid().ToString('N').Substring(0, 12) + '!'
net.exe user soclab_t1136 $pw /add
