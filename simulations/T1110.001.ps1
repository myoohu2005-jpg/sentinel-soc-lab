<#
.SYNOPSIS
  Generates 15 failed network logons (password guessing) against the VM itself.
  MITRE ATT&CK T1110.001 | Detection rule SOC-012

.NOTES
  LAB VM ONLY. Run as Administrator. Use -Cleanup to undo.
  Atomic Red Team equivalent: Invoke-AtomicTest T1110.001 -ShowDetailsBrief
#>
[CmdletBinding()]
param([switch]$Cleanup)
$ErrorActionPreference = 'Continue'

# Safety guard: these scripts perform real attack techniques. They only run on the lab VM.
if ($env:COMPUTERNAME -ne 'SOCLAB-WIN01' -and $env:SOCLAB_ALLOW_SIMULATION -ne 'I-OWN-THIS-LAB-VM') {
    throw "Refusing to run: this is not the lab VM (SOCLAB-WIN01). Never run attack simulations on a machine you do not own."
}
if ($Cleanup) {
    net.exe use \\127.0.0.1\IPC$ /delete 2>$null
    return
}
1..15 | ForEach-Object {
    net.exe use \\127.0.0.1\IPC$ /user:soclab_fakeuser ("Wrong-" + $_) 2>$null | Out-Null
}
