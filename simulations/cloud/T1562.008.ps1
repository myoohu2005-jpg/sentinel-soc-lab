<#
.SYNOPSIS
  Tries to delete one of your own Sentinel analytics rules, the way an attacker with stolen
  Azure credentials would blind the SOC. Then puts the rule back.
  MITRE ATT&CK T1562.008 | Detection rule SOC-014

.NOTES
  Runs on YOUR LAPTOP against YOUR lab subscription only (needs `az login` and the .env values).
  With protect_data = true the delete lock should block the attempt. Both a blocked and a
  successful attempt should raise SOC-014. Run from the repo root.
#>
[CmdletBinding()]
param([string]$RuleId = 'SOC-001')
$ErrorActionPreference = 'Continue'

Write-Host "Attempting to delete Sentinel rule $RuleId ..."
python tools/deploy_rules.py --delete $RuleId
Write-Host "Restoring $RuleId ..."
python tools/deploy_rules.py --only $RuleId
Write-Host 'Done. Expect a SOC-014 alert within about 20 minutes (Azure activity log delay).'
