<#
.SYNOPSIS
  Creates a temporary account, fails its password 8 times, then logs on with the right one.
  MITRE ATT&CK T1110.001 | Detection rule SOC-013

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
    net.exe user soclab_t1110s /delete 2>$null
    return
}
$pw = 'Lab-' + [guid]::NewGuid().ToString('N').Substring(0, 12) + '!'
net.exe user soclab_t1110s $pw /add | Out-Null
1..8 | ForEach-Object {
    net.exe use \\127.0.0.1\IPC$ /user:soclab_t1110s ("Wrong-" + $_) 2>$null | Out-Null
}
net.exe use \\127.0.0.1\IPC$ /user:soclab_t1110s $pw | Out-Null
net.exe use \\127.0.0.1\IPC$ /delete 2>$null
