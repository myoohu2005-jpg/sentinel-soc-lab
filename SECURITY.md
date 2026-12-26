# Security of the lab itself

This lab runs real attack techniques on purpose. The controls below keep those attacks
inside one VM that I own, keep outsiders out, and keep every log, alert and decision.

No system can be made impossible to attack. The aim is to remove the common ways in, detect
the rest quickly, and make sure the evidence survives even if something goes wrong.

## Threat model

| Threat | Control | Where |
|---|---|---|
| Someone on the internet logs on to the VM (RDP brute force) | No inbound port is open by default (`rdp_access = "none"`). The VM is managed through `az vm run-command`, which goes through Azure, not the network. RDP can be opened to one /32 IP only, never a range. | `infra/main.tf`, `infra/variables.tf` |
| Password guessing works anyway | 24-character random admin password, account lockout after 10 failures, rules SOC-012 (guessing) and SOC-013 (guessing that succeeded) | `infra/main.tf`, `simulations/setup-vm.ps1`, `detections/` |
| The lab VM is used to attack other people | Outbound SSH, Telnet, SMTP, RPC, SMB, SQL, RDP and WinRM to the internet are blocked by the NSG | `infra/main.tf` |
| An attack script is run on the wrong machine (for example my own laptop) | Every simulation refuses to run unless the computer name is `SOCLAB-WIN01`. The push bundle refuses to install anywhere else. Tests in CI check the guard is the first thing each script does. | `simulations/`, `tools/push_simulations.py`, `tests/test_security.py` |
| Scripts are changed in transit to the VM | The push bundle checks the SHA-256 of every file after writing it | `tools/push_simulations.py` |
| VM disk or boot is tampered with | Trusted Launch (Secure Boot and vTPM), encryption at host, automatic OS patching, Defender cloud protection, firewall on for every profile | `infra/main.tf`, `simulations/setup-vm.ps1` |
| Logs are lost or deleted | 90-day workspace retention; continuous export to a storage account with versioning, 30-day soft delete and optional write-once (immutable) retention; delete locks on the workspace and the archive; larger local event logs so nothing is overwritten before it is sent | `infra/data_protection.tf` |
| An attacker with stolen Azure credentials blinds the SOC | The subscription activity log goes to Sentinel; rule SOC-014 alerts on deleting, or trying to delete, rules, connectors, the workspace, the export, locks or the archive | `infra/data_protection.tf`, `detections/SOC-014-*.yaml` |
| The archive is read by someone else | No shared keys (Entra ID only), no public blobs, TLS 1.2+, network access only from Azure services and my IP | `infra/data_protection.tf` |
| Incident data is sent to an outside AI service | The LLM must run on the same machine. Any other host is refused unless `SOCLAB_ALLOW_REMOTE_LLM=1` is set on purpose | `triage/llm.py` |
| Log text tricks the AI (prompt injection) | Data is fenced and labelled untrusted, output must match a fixed JSON schema, the model has no tools, and a human approves every draft | `triage/llm.py`, `triage/cli.py` |
| Log text injects HTML into Sentinel comments | Comments are HTML-escaped before posting | `triage/cli.py` |
| What the AI or analyst did is lost or disputed | Every draft, decision and posted comment is appended to `results/triage_audit.jsonl` | `triage/cli.py` |
| Secrets end up on GitHub | `.env`, `terraform.tfvars` and state are git-ignored; Gitleaks scans every push; CI deploys with OpenID Connect, so no Azure secret is stored | `.gitignore`, `.github/workflows/` |
| Insecure infrastructure change slips in | Checkov scans the Terraform on every push; accepted risks are written next to the resource with a reason | `.github/workflows/ci.yml`, `infra/` |
| Outdated dependencies | Dependabot for pip, GitHub Actions and Terraform | `.github/dependabot.yml` |
| Evidence disappears when the lab is deleted | `tools/export_evidence.py` saves incidents, alerts and tampering events with a SHA-256 manifest before teardown | `tools/export_evidence.py` |

## Accepted risks

- The VM has a public IP for outbound internet access (a NAT gateway costs more than the whole lab).
  Inbound is denied by the NSG and the Windows Firewall.
- The archive uses locally redundant storage and Microsoft-managed keys.
- The admin password is in the local Terraform state file. The state never leaves my laptop and is git-ignored.
- Microsoft Defender may block some simulations. It stays on; the attempt is still logged.

## Reporting a problem

Open a GitHub issue without exploit details, or contact me through my GitHub profile.
