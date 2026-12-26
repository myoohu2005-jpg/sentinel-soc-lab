<#
.SYNOPSIS
  Downloads a harmless file with certutil.
  MITRE ATT&CK T1105 | Detection rule SOC-010

.NOTES
  LAB VM ONLY. Run as Administrator. Use -Cleanup to undo.
  Atomic Red Team equivalent: Invoke-AtomicTest T1105 -ShowDetailsBrief
#>
[CmdletBinding()]
param([switch]$Cleanup)
$ErrorActionPreference = 'Continue'

# Safety guard: these scripts perform real attack techniques. They only run on the lab VM.
if ($env:COMPUTERNAME -ne 'SOCLAB-WIN01' -and $env:SOCLAB_ALLOW_SIMULATION -ne 'I-OWN-THIS-LAB-VM') {
    throw "Refusing to run: this is not the lab VM (SOCLAB-WIN01). Never run attack simulations on a machine you do not own."
}
$file = Join-Path $env:TEMP 'soclab-t1105.txt'
if ($Cleanup) {
    Remove-Item $file -Force -ErrorAction SilentlyContinue
    return
}
certutil.exe -urlcache -split -f "https://raw.githubusercontent.com/redcanaryco/atomic-red-team/master/README.md" $file
